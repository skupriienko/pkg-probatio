"""Hermetic package provenance auditor: archive safety, zero-fuzz patches, and license closure."""

from __future__ import annotations

import contextlib
import io
import json
import lzma
import os
import re
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANSION_RATIO,
    MAX_STDIN_BYTES,
    RECEIPT_SCHEMA_VERSION,
    canonical_json,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_bytes,
    sha256_text,
)
from pkg_probatio.payload_closure import (
    MAX_ARCHIVE_MEMBERS,
    MAX_TRUSTED_ARCHIVE_BYTES,
    _ArchiveEscapeError,
    _check_header_bomb,
    _DecompressionBombError,
    _has_drive_prefix,
    _is_escaping_link,
    _is_unsafe_member_path,
    _load_tar_raw_members,
    _RawMember,
    _read_bounded_stream,
    _read_source_bytes_bounded,
    _strip_dot_slash,
)
from pkg_probatio.rust_bridge import (
    call_rust_worker,
    find_worker_binary,
    invoke_kernel,
    register_python_fallback,
)

_RE_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_RE_GIT_MODE = re.compile(r"^(?:new file mode|old mode|new mode)\s+120000\b")
_RE_GIT_INDEX_SYMLINK = re.compile(r"^index\s+[0-9a-fA-F]+\.\.[0-9a-fA-F]+\s+120000\b")

_PERMISSIVE_TOKENS = frozenset(
    {
        "MIT",
        "MIT-0",
        "BSD",
        "APACHE-2.0",
        "APACHE2",
        "ISC",
        "ZLIB",
        "0BSD",
        "UNLICENSE",
        "CC0-1.0",
    }
)

_STRONG_COPYLEFT_MARKERS: tuple[str, ...] = (
    "GNU GENERAL PUBLIC LICENSE",
    "GNU AFFERO GENERAL PUBLIC LICENSE",
    "SERVER SIDE PUBLIC LICENSE",
    "AGPL-3",
    "GPL-3",
    "GPL-2",
)

_STRONG_COPYLEFT_EXEMPTIONS: tuple[str, ...] = (
    "CLASSPATH EXCEPTION",
    "GCC RUNTIME LIBRARY EXCEPTION",
)


@dataclass
class _ProvMember:
    path: str
    kind: str
    link_target: str
    data: bytes
    data_sha256: str = ""
    size: int = 0


def _basename(path: str) -> str:
    norm = _strip_dot_slash(path)
    return norm.rsplit("/", 1)[-1] if "/" in norm else norm


def _non_ws_len(data: bytes) -> int:
    return sum(1 for b in data if b not in b" \t\r\n\x0b\x0c")


def _compute_pre_ir_input_sha256(
    artifact_sha256: str,
    declared_license: str,
    require_thirdparty_on_static: bool,
) -> str:
    payload = {
        "artifact_sha256": artifact_sha256,
        "cmd": "prove_provenance",
        "declared_license": declared_license,
        "require_thirdparty_on_static": require_thirdparty_on_static,
    }
    return sha256_text(canonical_json(payload))


def _make_provenance_resp(
    *,
    artifact_sha256: str,
    input_sha256: str,
    verdict: str,
    reason_code: str,
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "artifact_sha256": artifact_sha256,
            "input_sha256": input_sha256,
            "reason_code": reason_code,
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "verdict": verdict,
            "witness": witness,
        }
    )


def _normalize_patches(patches: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if patches is None:
        return out
    if isinstance(patches, dict):
        for k in sorted(patches.keys()):
            out.append((str(k), str(patches[k])))
        return out
    if isinstance(patches, list | tuple):
        for idx, item in enumerate(patches):
            if isinstance(item, dict):
                name = str(item.get("name", f"patch_{idx}.patch"))
                content = str(item.get("content", item.get("diff", item.get("text", ""))))
                out.append((name, content))
            elif isinstance(item, str):
                out.append((f"patch_{idx}.patch", item))
    out.sort(key=lambda pair: pair[0])
    return out


def _normalize_source_files(source_files: Any) -> dict[str, str]:
    if not isinstance(source_files, dict):
        return {}
    return {_strip_dot_slash(str(k)): str(v) for k, v in sorted(source_files.items())}


def _normalize_disk_patch_names(disk_patch_names: Any) -> list[str]:
    if not isinstance(disk_patch_names, list | tuple):
        return []
    return [str(x) for x in disk_patch_names]


def _load_all_archive_members(
    source: Path | bytes,
    *,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> tuple[str, list[_ProvMember]]:
    raw = _read_source_bytes_bounded(source, max_archive_bytes)
    artifact_sha = sha256_bytes(raw)

    if raw.startswith(b"!<arch>\n"):
        pos = 8
        while pos + 60 <= len(raw):
            hdr = raw[pos : pos + 60]
            name = hdr[:16].decode("utf-8", errors="replace").strip().rstrip("/")
            size_str = hdr[48:58].decode("utf-8", errors="replace").strip()
            size = int(size_str) if size_str.isdigit() else 0
            body_start = pos + 60
            body_end = min(body_start + size, len(raw))
            if name.startswith("data.tar"):
                tar_members = _load_tar_raw_members(
                    raw[body_start:body_end],
                    compressed_ref=max(body_end - body_start, 1),
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                )
                return artifact_sha, [
                    _ProvMember(
                        path=m.path,
                        kind=m.kind,
                        link_target=m.link_target,
                        data=m.data,
                        data_sha256=sha256_bytes(m.data),
                        size=len(m.data),
                    )
                    for m in tar_members
                ]
            pos = body_end + (body_end % 2)
        return artifact_sha, []

    if raw.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            names = [info.filename for info in zf.infolist() if not info.is_dir()]
            is_conda_v2 = "metadata.json" in names and any(
                n.startswith("pkg-") and ".tar" in n for n in names
            )
            if is_conda_v2:
                comp_total = max(len(raw), 1)
                running = 0
                info_blobs: list[bytes] = []
                pkg_blobs: list[bytes] = []
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    attr_hi = info.external_attr >> 16
                    is_sym = (attr_hi & 0o170000) == 0o120000
                    if _is_unsafe_member_path(info.filename):
                        raise _ArchiveEscapeError(info.filename, "")
                    _check_header_bomb(
                        info.file_size,
                        info.compress_size,
                        max_archive_bytes=max_archive_bytes,
                        max_expansion_ratio=max_expansion_ratio,
                    )
                    with zf.open(info, "r") as fh:
                        blob, running = _read_bounded_stream(
                            fh,
                            compressed_ref=comp_total,
                            running_total=running,
                            max_archive_bytes=max_archive_bytes,
                            max_expansion_ratio=max_expansion_ratio,
                        )
                    if is_sym:
                        ltarget = blob.decode("utf-8", errors="replace")
                        if _is_escaping_link(info.filename, ltarget):
                            raise _ArchiveEscapeError(info.filename, ltarget)
                        continue
                    if info.filename.startswith("info-") and ".tar" in info.filename:
                        info_blobs.append(blob)
                    elif info.filename.startswith("pkg-") and ".tar" in info.filename:
                        pkg_blobs.append(blob)
                cum = [0, 0]
                all_raw: list[_RawMember] = []
                for blob in info_blobs + pkg_blobs:
                    all_raw.extend(
                        _load_tar_raw_members(
                            blob,
                            compressed_ref=len(blob),
                            max_archive_bytes=max_archive_bytes,
                            max_expansion_ratio=max_expansion_ratio,
                            cumulative_budget=cum,
                        )
                    )
                return artifact_sha, [
                    _ProvMember(
                        path=m.path,
                        kind=m.kind,
                        link_target=m.link_target,
                        data=m.data,
                        data_sha256=sha256_bytes(m.data),
                        size=len(m.data),
                    )
                    for m in all_raw
                ]

            comp_total = max(len(raw), 1)
            running = 0
            out_members: list[_ProvMember] = []
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if len(out_members) >= MAX_ARCHIVE_MEMBERS:
                    raise _DecompressionBombError("archive_expansion_limit_exceeded")
                attr_hi = info.external_attr >> 16
                is_sym = (attr_hi & 0o170000) == 0o120000
                if _is_unsafe_member_path(info.filename):
                    raise _ArchiveEscapeError(info.filename, "")
                _check_header_bomb(
                    info.file_size,
                    info.compress_size,
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                )
                with zf.open(info, "r") as fh:
                    blob, running = _read_bounded_stream(
                        fh,
                        compressed_ref=comp_total,
                        running_total=running,
                        max_archive_bytes=max_archive_bytes,
                        max_expansion_ratio=max_expansion_ratio,
                    )
                kind = "symlink" if is_sym else "file"
                ltarget = blob.decode("utf-8", errors="replace") if is_sym else ""
                data = b"" if is_sym else blob
                if is_sym and _is_escaping_link(info.filename, ltarget):
                    raise _ArchiveEscapeError(info.filename, ltarget)
                out_members.append(
                    _ProvMember(
                        path=info.filename,
                        kind=kind,
                        link_target=ltarget,
                        data=data,
                        data_sha256=sha256_bytes(data),
                        size=len(data),
                    )
                )
            return artifact_sha, out_members

    tar_members = _load_tar_raw_members(
        raw,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    return artifact_sha, [
        _ProvMember(
            path=m.path,
            kind=m.kind,
            link_target=m.link_target,
            data=m.data,
            data_sha256=sha256_bytes(m.data),
            size=len(m.data),
        )
        for m in tar_members
    ]


def _extract_declared_license_from_members(members: list[_ProvMember]) -> str:
    for target_name in ("info/about.json", "info/index.json"):
        for m in members:
            if m.kind == "file" and _strip_dot_slash(m.path) == target_name:
                try:
                    parsed = json.loads(m.data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(parsed, dict):
                    lic = parsed.get("license")
                    if isinstance(lic, str) and lic.strip():
                        return lic.strip()
    return ""


def _is_patch_path_unsafe(raw_path: str) -> bool:
    if not raw_path or raw_path == "/dev/null":
        return False
    if raw_path.startswith(("/", "\\")) or "\\" in raw_path or _has_drive_prefix(raw_path):
        return True
    return any(seg == ".." for seg in raw_path.split("/"))


def _strip_diff_ab_prefix(raw_path: str) -> str:
    p = raw_path.split("\t", 1)[0].strip()
    if p == "/dev/null":
        return p
    if p.startswith(("a/", "b/")):
        return p[2:]
    return p


def _check_patch_traversal(patches: list[tuple[str, str]]) -> dict[str, Any] | None:
    for patch_name, patch_text in patches:
        for line in patch_text.splitlines():
            if _RE_GIT_MODE.match(line) or _RE_GIT_INDEX_SYMLINK.match(line):
                return {
                    "detail": "symlink_mode_120000_forbidden",
                    "path": line.strip(),
                    "patch": patch_name,
                }
            if line.startswith("diff --git "):
                parts = line[len("diff --git ") :].split()
                for part in parts[:2]:
                    stripped = _strip_diff_ab_prefix(part)
                    if _is_patch_path_unsafe(stripped):
                        return {
                            "detail": "unsafe_diff_header_path",
                            "path": part,
                            "patch": patch_name,
                        }
            elif line.startswith(("--- ", "+++ ")):
                raw_target = line[4:]
                stripped = _strip_diff_ab_prefix(raw_target)
                if _is_patch_path_unsafe(stripped):
                    return {
                        "detail": "unsafe_patch_path",
                        "path": raw_target.split("\t", 1)[0].strip(),
                        "patch": patch_name,
                    }
            elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
                raw_target = line.split(" ", 2)[2].strip()
                if _is_patch_path_unsafe(raw_target):
                    return {
                        "detail": "unsafe_rename_or_copy_path",
                        "path": raw_target,
                        "patch": patch_name,
                    }
    return None


def _check_unreferenced_patches(
    patches: list[tuple[str, str]],
    disk_patch_names: list[str],
) -> dict[str, Any] | None:
    referenced = {name for name, _ in patches}
    referenced_list = sorted(referenced)
    for dname in disk_patch_names:
        if dname not in referenced:
            return {
                "patch": dname,
                "referenced_patches": referenced_list,
            }
    return None


def _split_source_lines(text: str) -> list[str]:
    if not text:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [ln[:-1] if ln.endswith("\r") else ln for ln in lines]


def _check_patch_hunk_anchoring(
    patches: list[tuple[str, str]],
    source_files: dict[str, str],
) -> dict[str, Any] | None:
    if not source_files or not patches:
        return None
    for patch_name, patch_text in patches:
        lines = _split_source_lines(patch_text)
        i = 0
        old_path = ""
        new_path = ""
        cumulative_delta = 0
        while i < len(lines):
            ln = lines[i]
            if ln.startswith("--- "):
                old_path = _strip_dot_slash(_strip_diff_ab_prefix(ln[4:]))
                cumulative_delta = 0
                i += 1
                continue
            if ln.startswith("+++ "):
                new_path = _strip_dot_slash(_strip_diff_ab_prefix(ln[4:]))
                cumulative_delta = 0
                i += 1
                continue
            m = _RE_HUNK_HEADER.match(ln)
            if m is None:
                i += 1
                continue
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1

            target = old_path if old_path and old_path != "/dev/null" else new_path
            if not target or target == "/dev/null":
                i += 1
                continue
            if target not in source_files:
                if old_path != "/dev/null":
                    return {
                        "detail": "missing_source_file",
                        "hunk": ln,
                        "patch": patch_name,
                        "target": target,
                    }
                i += 1
                continue

            if old_count > 0 and new_count > 0 and new_start != old_start + cumulative_delta:
                return {
                    "detail": "hunk_header_offset_drift",
                    "expected_new_start": old_start + cumulative_delta,
                    "hunk": ln,
                    "new_start": new_start,
                    "patch": patch_name,
                    "target": target,
                }

            src_lines = _split_source_lines(source_files[target])
            src_idx = old_start if old_count == 0 else old_start - 1
            if src_idx < 0 or src_idx > len(src_lines):
                return {
                    "detail": "hunk_start_out_of_bounds",
                    "hunk": ln,
                    "patch": patch_name,
                    "target": target,
                }

            seen_old = 0
            seen_new = 0
            j = i + 1
            while j < len(lines) and (seen_old < old_count or seen_new < new_count):
                hline = lines[j]
                if hline.startswith("\\"):
                    j += 1
                    continue
                if not hline:
                    return {
                        "detail": "unexpected_empty_hunk_line",
                        "hunk": ln,
                        "patch": patch_name,
                        "target": target,
                    }
                tag = hline[0]
                body = hline[1:]
                if tag == " ":
                    if src_idx >= len(src_lines) or src_lines[src_idx] != body:
                        return {
                            "detail": "context_line_mismatch",
                            "hunk": ln,
                            "line_number": src_idx + 1,
                            "patch": patch_name,
                            "target": target,
                        }
                    src_idx += 1
                    seen_old += 1
                    seen_new += 1
                elif tag == "-":
                    if src_idx >= len(src_lines) or src_lines[src_idx] != body:
                        return {
                            "detail": "deletion_line_mismatch",
                            "hunk": ln,
                            "line_number": src_idx + 1,
                            "patch": patch_name,
                            "target": target,
                        }
                    src_idx += 1
                    seen_old += 1
                elif tag == "+":
                    seen_new += 1
                else:
                    break
                j += 1

            if seen_old != old_count or seen_new != new_count:
                return {
                    "detail": "hunk_line_count_mismatch",
                    "hunk": ln,
                    "patch": patch_name,
                    "target": target,
                }
            cumulative_delta += new_count - old_count
            i = j
    return None


def _is_primary_license_path(path: str) -> bool:
    norm = _strip_dot_slash(path)
    lower = norm.lower()
    base = _basename(norm).lower()
    if lower.startswith("info/licenses/") and not lower.endswith("/"):
        return True
    if ".dist-info/licenses/" in lower and not lower.endswith("/"):
        return True
    return (
        base.startswith("license")
        or base.startswith("licence")
        or base == "copying"
        or base.startswith("copying.")
    )


def _is_thirdparty_notice_path(path: str) -> bool:
    base = _basename(path).lower()
    return (
        base.startswith("thirdparty")
        or base.startswith("third_party")
        or base.startswith("third-party")
        or base.startswith("notice")
        or base.startswith("bundle_licenses")
    )


def _is_apache_2(declared_license: str) -> bool:
    low = declared_license.lower()
    return "apache-2.0" in low or "apache 2.0" in low


def _is_purely_permissive_license(declared_license: str) -> bool:
    raw = declared_license.strip().upper()
    if not raw:
        return False
    for bad in ("GPL", "AGPL", "LGPL", "SSPL", "MPL", "COPYLEFT", "EPL", "CDDL"):
        if bad in raw:
            return False
    tokens = [
        tok.strip()
        for tok in re.split(r"(?:\bAND\b|\bOR\b|\bWITH\b|[(),/])", raw)
        if tok.strip()
    ]
    if not tokens:
        return False
    for tok in tokens:
        if tok in _PERMISSIVE_TOKENS:
            continue
        if tok.startswith("BSD"):
            continue
        return False
    return True


def _find_strong_copyleft_marker(text_upper: str) -> str | None:
    if any(ex in text_upper for ex in _STRONG_COPYLEFT_EXEMPTIONS):
        return None
    for marker in _STRONG_COPYLEFT_MARKERS:
        idx = text_upper.find(marker)
        while idx != -1:
            if marker in ("GPL-2", "GPL-3") and idx > 0 and text_upper[idx - 1] == "L":
                idx = text_upper.find(marker, idx + 1)
                continue
            return marker
    return None


def _detect_static_bundle(members: list[_ProvMember]) -> tuple[str, str] | None:
    for m in members:
        norm = _strip_dot_slash(m.path)
        if ".cargo/registry/src/" in norm:
            return ("cargo_registry_path", m.path)
        if "rustc/" in norm:
            return ("rustc_path", m.path)
        if norm == "go.mod" or norm.endswith("/go.mod"):
            return ("go_mod_path", m.path)
        if norm.endswith(".a"):
            return ("static_archive_a", m.path)
        if m.kind == "file" and m.data:
            if b".cargo/registry/src/" in m.data:
                return ("cargo_registry_bytes", m.path)
            if b"rustc/" in m.data:
                return ("rustc_bytes", m.path)
            if b"\xff Go buildinf:" in m.data:
                return ("go_buildinf_bytes", m.path)
    return None


def _audit_provenance_ir(
    *,
    artifact_sha256: str,
    input_sha256: str,
    members: list[_ProvMember],
    explicit_license_files: list[_ProvMember],
    declared_license: str,
    patches: list[tuple[str, str]],
    source_files: dict[str, str],
    disk_patch_names: list[str],
    require_thirdparty_on_static: bool,
) -> dict[str, Any]:
    # (1) Archive safety dominance
    for m in members:
        if _is_unsafe_member_path(m.path):
            return _make_provenance_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha256,
                verdict="BLACK",
                reason_code="BLACK_UNSAFE_MEMBER_PATH",
                witness={"link_target": m.link_target, "member": m.path},
            )
        if m.kind in ("symlink", "hardlink") and _is_escaping_link(m.path, m.link_target):
            return _make_provenance_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha256,
                verdict="BLACK",
                reason_code="BLACK_ESCAPING_LINK",
                witness={"link_target": m.link_target, "member": m.path},
            )

    # (2) Patch path traversal
    trav = _check_patch_traversal(patches)
    if trav is not None:
        return _make_provenance_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=input_sha256,
            verdict="BLACK",
            reason_code="BLACK_PATCH_PATH_TRAVERSAL",
            witness=trav,
        )

    # (3) Unreferenced disk patches
    unref = _check_unreferenced_patches(patches, disk_patch_names)
    if unref is not None:
        return _make_provenance_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=input_sha256,
            verdict="BLACK",
            reason_code="BLACK_UNREFERENCED_PATCH",
            witness=unref,
        )

    # (4) Exact zero-fuzz unified-diff hunk anchoring
    hunk_err = _check_patch_hunk_anchoring(patches, source_files)
    if hunk_err is not None:
        return _make_provenance_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=input_sha256,
            verdict="BLACK",
            reason_code="BLACK_PATCH_FUZZ_OR_DRIFT",
            witness=hunk_err,
        )

    # Collect license & notice files
    primary_licenses: list[_ProvMember] = []
    seen_lic_paths: set[str] = set()
    for m in explicit_license_files:
        norm = _strip_dot_slash(m.path)
        if norm not in seen_lic_paths:
            seen_lic_paths.add(norm)
            primary_licenses.append(m)
    for m in members:
        if m.kind == "file" and _is_primary_license_path(m.path):
            norm = _strip_dot_slash(m.path)
            if norm not in seen_lic_paths:
                seen_lic_paths.add(norm)
                primary_licenses.append(m)

    # (5) Primary license completeness
    complete_licenses = [m for m in primary_licenses if _non_ws_len(m.data) >= 64]
    if not complete_licenses:
        return _make_provenance_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=input_sha256,
            verdict="BLACK",
            reason_code="BLACK_LICENSE_INCOMPLETE",
            witness={
                "declared_license": declared_license,
                "detail": "no_complete_license_file_ge_64_bytes",
                "license_files": [m.path for m in primary_licenses],
            },
        )
    if _is_apache_2(declared_license):
        apache_ok = False
        for m in primary_licenses:
            txt = m.data.decode("utf-8", errors="replace")
            if "END OF TERMS AND CONDITIONS" in txt or (
                "Apache License" in txt and "Version 2.0" in txt and len(m.data) >= 500
            ):
                apache_ok = True
                break
        if not apache_ok:
            return _make_provenance_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha256,
                verdict="BLACK",
                reason_code="BLACK_LICENSE_INCOMPLETE",
                witness={
                    "declared_license": declared_license,
                    "detail": "apache_2_0_text_incomplete",
                    "license_files": [m.path for m in primary_licenses],
                },
            )

    # (6) Static-bundle third-party attribution
    static_hit = _detect_static_bundle(members)
    info_license_paths = {
        _strip_dot_slash(m.path)
        for m in members + explicit_license_files
        if m.kind == "file" and _strip_dot_slash(m.path).lower().startswith("info/licenses/")
    }
    if static_hit is not None and require_thirdparty_on_static:
        indicator, offending_member = static_hit
        has_notice = any(
            m.kind == "file" and _is_thirdparty_notice_path(m.path) and len(m.data) > 0
            for m in members + explicit_license_files
        )
        if not has_notice and len(info_license_paths) < 2:
            return _make_provenance_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha256,
                verdict="BLACK",
                reason_code="BLACK_UNATTRIBUTED_STATIC_BUNDLE",
                witness={
                    "indicator": indicator,
                    "info_license_count": len(info_license_paths),
                    "member": offending_member,
                },
            )

    # (7) License reciprocity conflict
    if _is_purely_permissive_license(declared_license):
        audit_docs: list[_ProvMember] = list(primary_licenses)
        seen_doc = {_strip_dot_slash(m.path) for m in audit_docs}
        for m in members:
            norm = _strip_dot_slash(m.path)
            if m.kind == "file" and norm not in seen_doc and _is_thirdparty_notice_path(m.path):
                seen_doc.add(norm)
                audit_docs.append(m)
        for doc in audit_docs:
            txt_upper = doc.data.decode("utf-8", errors="replace").upper()
            marker = _find_strong_copyleft_marker(txt_upper)
            if marker is not None:
                return _make_provenance_resp(
                    artifact_sha256=artifact_sha256,
                    input_sha256=input_sha256,
                    verdict="BLACK",
                    reason_code="BLACK_LICENSE_RECIPROCITY_CONFLICT",
                    witness={
                        "declared_license": declared_license,
                        "matched_copyleft": marker,
                        "member": doc.path,
                    },
                )

    # (8) Verified WHITE
    return _make_provenance_resp(
        artifact_sha256=artifact_sha256,
        input_sha256=input_sha256,
        verdict="WHITE",
        reason_code="WHITE_PROVENANCE_VERIFIED",
        witness={
            "declared_license": declared_license,
            "license_file_count": len(primary_licenses),
            "member_count": len(members),
            "patch_count": len(patches),
            "static_bundle_detected": static_hit is not None,
        },
    )


def _compute_ir_input_sha256(
    *,
    artifact_sha256: str,
    declared_license: str,
    members: list[_ProvMember],
    explicit_license_files: list[_ProvMember],
    patches: list[tuple[str, str]],
    source_files: dict[str, str],
    disk_patch_names: list[str],
    require_thirdparty_on_static: bool,
) -> str:
    mem_ir = [
        {
            "data_sha256": m.data_sha256 or sha256_bytes(m.data),
            "kind": m.kind,
            "link_target": m.link_target,
            "path": m.path,
            "size": len(m.data),
        }
        for m in members
    ]
    lic_ir = [
        {
            "data_sha256": m.data_sha256 or sha256_bytes(m.data),
            "path": m.path,
            "size": len(m.data),
        }
        for m in explicit_license_files
    ]
    patch_ir = [{"name": name, "sha256": sha256_text(txt)} for name, txt in patches]
    src_ir = [{"path": k, "sha256": sha256_text(v)} for k, v in sorted(source_files.items())]
    root = {
        "artifact_sha256": artifact_sha256,
        "cmd": "prove_provenance",
        "declared_license": declared_license,
        "disk_patch_names": disk_patch_names,
        "license_files": lic_ir,
        "members": mem_ir,
        "patches": patch_ir,
        "require_thirdparty_on_static": require_thirdparty_on_static,
        "source_files": src_ir,
    }
    return sha256_text(canonical_json(root))


def _parse_ir_members(raw_members: Any) -> list[_ProvMember]:
    out: list[_ProvMember] = []
    if not isinstance(raw_members, list):
        return out
    for item in raw_members:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path", ""))
        kind = str(item.get("kind", "file"))
        link_target = str(item.get("link_target", ""))
        if "data_hex" in item and item["data_hex"]:
            data = bytes.fromhex(str(item["data_hex"]))
        elif "text" in item and item["text"] is not None:
            data = str(item["text"]).encode("utf-8")
        else:
            data = b""
        dsha = str(item.get("data_sha256", "")) or sha256_bytes(data)
        out.append(
            _ProvMember(
                path=path,
                kind=kind,
                link_target=link_target,
                data=data,
                data_sha256=dsha,
                size=len(data),
            )
        )
    return out


def _parse_explicit_license_files(raw_lics: Any) -> list[_ProvMember]:
    out: list[_ProvMember] = []
    if isinstance(raw_lics, dict):
        for k in sorted(raw_lics.keys()):
            data = str(raw_lics[k]).encode("utf-8")
            out.append(
                _ProvMember(
                    path=str(k),
                    kind="file",
                    link_target="",
                    data=data,
                    data_sha256=sha256_bytes(data),
                    size=len(data),
                )
            )
    elif isinstance(raw_lics, list):
        for idx, item in enumerate(raw_lics):
            if isinstance(item, dict):
                path = str(item.get("path", f"LICENSE_{idx}"))
                data = str(item.get("text", item.get("content", ""))).encode("utf-8")
                out.append(
                    _ProvMember(
                        path=path,
                        kind="file",
                        link_target="",
                        data=data,
                        data_sha256=sha256_bytes(data),
                        size=len(data),
                    )
                )
            elif isinstance(item, str):
                data = item.encode("utf-8")
                out.append(
                    _ProvMember(
                        path=f"LICENSE_{idx}",
                        kind="file",
                        link_target="",
                        data=data,
                        data_sha256=sha256_bytes(data),
                        size=len(data),
                    )
                )
    return out


def _python_prove_provenance(ir: dict[str, Any]) -> dict[str, Any]:
    """Deterministic 1:1 Python fallback handler for prove_provenance."""
    artifact_sha256 = str(ir.get("artifact_sha256", ""))
    members = _parse_ir_members(ir.get("members"))
    explicit_lics = _parse_explicit_license_files(ir.get("license_files"))
    declared = str(ir.get("declared_license", "")).strip()
    if not declared:
        about = ir.get("about") if isinstance(ir.get("about"), dict) else ir.get("about_json")
        if isinstance(about, dict) and isinstance(about.get("license"), str):
            declared = about["license"].strip()
    if not declared:
        index = ir.get("index") if isinstance(ir.get("index"), dict) else ir.get("index_json")
        if isinstance(index, dict) and isinstance(index.get("license"), str):
            declared = index["license"].strip()
    if not declared:
        declared = _extract_declared_license_from_members(members)

    patches = _normalize_patches(ir.get("patches"))
    source_files = _normalize_source_files(ir.get("source_files"))
    disk_patch_names = _normalize_disk_patch_names(ir.get("disk_patch_names"))
    require_tp = bool(ir.get("require_thirdparty_on_static", True))

    input_sha256 = _compute_ir_input_sha256(
        artifact_sha256=artifact_sha256,
        declared_license=declared,
        members=members,
        explicit_license_files=explicit_lics,
        patches=patches,
        source_files=source_files,
        disk_patch_names=disk_patch_names,
        require_thirdparty_on_static=require_tp,
    )
    return _audit_provenance_ir(
        artifact_sha256=artifact_sha256,
        input_sha256=input_sha256,
        members=members,
        explicit_license_files=explicit_lics,
        declared_license=declared,
        patches=patches,
        source_files=source_files,
        disk_patch_names=disk_patch_names,
        require_thirdparty_on_static=require_tp,
    )


def _peek_magic(path: Path) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(6)
    except OSError:
        return b""


def _prove_archive_source(
    source: Path | bytes,
    *,
    declared_license: str,
    patches: list[tuple[str, str]],
    source_files: dict[str, str],
    disk_patch_names: list[str],
    require_thirdparty_on_static: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
    use_rust: bool,
) -> dict[str, Any]:
    if use_rust and find_worker_binary() is not None:
        patch_payload = [{"name": k, "content": v} for k, v in patches]
        if isinstance(source, Path):
            magic = _peek_magic(source)
            if not magic.startswith((b"BZh", b"\xfd7zXZ\x00")):
                req = {
                    "cmd": "prove_provenance",
                    "archive_path": str(source),
                    "declared_license": declared_license,
                    "patches": patch_payload,
                    "source_files": source_files,
                    "disk_patch_names": disk_patch_names,
                    "require_thirdparty_on_static": require_thirdparty_on_static,
                    "max_archive_bytes": max_archive_bytes,
                    "max_expansion_ratio": max_expansion_ratio,
                }
                try:
                    res = call_rust_worker(req, timeout=60.0)
                    if res is not None:
                        return res
                except ValueError as exc:
                    if "UNSUPPORTED_ARCHIVE_COMPRESSION" not in str(exc):
                        raise
        elif len(source) <= max_archive_bytes and not source.startswith((b"BZh", b"\xfd7zXZ\x00")):
            fd, tmp_arc = tempfile.mkstemp(prefix="probatio_prov_", suffix=".bin")
            try:
                os.chmod(tmp_arc, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(source)
                req = {
                    "cmd": "prove_provenance",
                    "archive_path": tmp_arc,
                    "declared_license": declared_license,
                    "patches": patch_payload,
                    "source_files": source_files,
                    "disk_patch_names": disk_patch_names,
                    "require_thirdparty_on_static": require_thirdparty_on_static,
                    "max_archive_bytes": max_archive_bytes,
                    "max_expansion_ratio": max_expansion_ratio,
                }
                try:
                    res = call_rust_worker(req, timeout=60.0)
                    if res is not None:
                        return res
                except ValueError as exc:
                    if "UNSUPPORTED_ARCHIVE_COMPRESSION" not in str(exc):
                        raise
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_arc)

    pre_art_sha = ""
    try:
        raw_bytes = _read_source_bytes_bounded(source, max_archive_bytes)
        pre_art_sha = sha256_bytes(raw_bytes)
        art_sha, members = _load_all_archive_members(
            raw_bytes,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
    except _DecompressionBombError as exc:
        return _make_provenance_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_pre_ir_input_sha256(
                pre_art_sha, declared_license.strip(), require_thirdparty_on_static
            ),
            verdict="BLACK",
            reason_code="BLACK_DECOMPRESSION_BOMB",
            witness={"detail": str(exc), "max_archive_bytes": max_archive_bytes},
        )
    except _ArchiveEscapeError as exc:
        rc = (
            "BLACK_UNSAFE_MEMBER_PATH"
            if _is_unsafe_member_path(exc.member)
            else "BLACK_ESCAPING_LINK"
        )
        return _make_provenance_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_pre_ir_input_sha256(
                pre_art_sha, declared_license.strip(), require_thirdparty_on_static
            ),
            verdict="BLACK",
            reason_code=rc,
            witness={"link_target": exc.link_target, "member": exc.member},
        )
    except (
        tarfile.TarError,
        zipfile.BadZipFile,
        lzma.LZMAError,
        zlib.error,
        EOFError,
        OSError,
    ):
        return _make_provenance_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_pre_ir_input_sha256(
                pre_art_sha, declared_license.strip(), require_thirdparty_on_static
            ),
            verdict="BLACK",
            reason_code="BLACK_MALFORMED_ARCHIVE",
            witness={"detail": "malformed_archive"},
        )

    eff_lic = declared_license.strip() or _extract_declared_license_from_members(members)
    input_sha256 = _compute_ir_input_sha256(
        artifact_sha256=art_sha,
        declared_license=eff_lic,
        members=members,
        explicit_license_files=[],
        patches=patches,
        source_files=source_files,
        disk_patch_names=disk_patch_names,
        require_thirdparty_on_static=require_thirdparty_on_static,
    )
    return _audit_provenance_ir(
        artifact_sha256=art_sha,
        input_sha256=input_sha256,
        members=members,
        explicit_license_files=[],
        declared_license=eff_lic,
        patches=patches,
        source_files=source_files,
        disk_patch_names=disk_patch_names,
        require_thirdparty_on_static=require_thirdparty_on_static,
    )


@invariant_contract(
    "archive_bytes <= 1073741824 and patch_hunk_fuzz == 0 and static_bundle_attributed",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff archive_safe and patch_safe and patch_anchored and license_complete "
    "and attributed and no_copyleft_conflict else BLACK",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
def prove_provenance(
    archive_or_manifest: Path | str | bytes | dict[str, Any],
    *,
    declared_license: str = "",
    patches: dict[str, str] | list[dict[str, Any]] | list[str] | None = None,
    source_files: dict[str, str] | None = None,
    disk_patch_names: list[str] | tuple[str, ...] | None = None,
    require_thirdparty_on_static: bool = True,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove archive safety, zero-fuzz patch anchoring, license completeness, and attribution."""
    if max_archive_bytes < 1 or max_archive_bytes > MAX_TRUSTED_ARCHIVE_BYTES:
        raise ValueError(
            f"max_archive_bytes must be in [1, {MAX_TRUSTED_ARCHIVE_BYTES}], "
            f"got {max_archive_bytes}"
        )
    if max_expansion_ratio < 1:
        raise ValueError(f"max_expansion_ratio must be >= 1, got {max_expansion_ratio}")

    if isinstance(archive_or_manifest, dict):
        manifest = archive_or_manifest
        eff_lic = declared_license or str(manifest.get("declared_license", ""))
        eff_patches = _normalize_patches(
            patches if patches is not None else manifest.get("patches")
        )
        eff_sources = _normalize_source_files(
            source_files if source_files is not None else manifest.get("source_files")
        )
        eff_disk_patches = _normalize_disk_patch_names(
            disk_patch_names
            if disk_patch_names is not None
            else manifest.get("disk_patch_names")
        )
        eff_req_tp = bool(
            manifest.get("require_thirdparty_on_static", require_thirdparty_on_static)
        )
        if manifest.get("archive_path"):
            return _prove_archive_source(
                Path(str(manifest["archive_path"])),
                declared_license=eff_lic,
                patches=eff_patches,
                source_files=eff_sources,
                disk_patch_names=eff_disk_patches,
                require_thirdparty_on_static=eff_req_tp,
                max_archive_bytes=int(manifest.get("max_archive_bytes", max_archive_bytes)),
                max_expansion_ratio=int(manifest.get("max_expansion_ratio", max_expansion_ratio)),
                use_rust=use_rust,
            )

        ir: dict[str, Any] = {
            "cmd": "prove_provenance",
            "artifact_sha256": str(manifest.get("artifact_sha256", "")),
            "declared_license": eff_lic,
            "patches": [{"name": k, "content": v} for k, v in eff_patches],
            "source_files": eff_sources,
            "disk_patch_names": eff_disk_patches,
            "require_thirdparty_on_static": eff_req_tp,
            "members": manifest.get("members", []),
            "license_files": manifest.get("license_files", []),
        }
        if isinstance(manifest.get("about"), dict):
            ir["about"] = manifest["about"]
        if isinstance(manifest.get("index"), dict):
            ir["index"] = manifest["index"]
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, wire_size + 4096)
        return invoke_kernel(
            ir,
            _python_prove_provenance,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )

    src: Path | bytes = (
        Path(archive_or_manifest)
        if isinstance(archive_or_manifest, str)
        else archive_or_manifest
    )
    return _prove_archive_source(
        src,
        declared_license=declared_license,
        patches=_normalize_patches(patches),
        source_files=_normalize_source_files(source_files),
        disk_patch_names=_normalize_disk_patch_names(disk_patch_names),
        require_thirdparty_on_static=require_thirdparty_on_static,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        use_rust=use_rust,
    )


register_python_fallback("prove_provenance", _python_prove_provenance)
