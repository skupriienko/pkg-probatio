"""Split-output package clobber, case-fold, prefix-orphan, and symlink-closure prover."""

from __future__ import annotations

import json
import lzma
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANSION_RATIO,
    RECEIPT_SCHEMA_VERSION,
    canonical_json,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_text,
)
from pkg_probatio.payload_closure import (
    MAX_TRUSTED_ARCHIVE_BYTES,
    _ArchiveEscapeError,
    _DecompressionBombError,
    _is_escaping_link,
    _is_unsafe_member_path,
    _load_archive_bundle,
    _strip_dot_slash,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback


@dataclass(frozen=True)
class _ParsedOutput:
    name: str
    files: tuple[str, ...]
    symlinks: tuple[tuple[str, str], ...]
    run_depends: tuple[str, ...]


def _normalize_rel_path(path: str) -> str:
    norm = _strip_dot_slash(path.strip())
    while norm.startswith("/"):
        norm = norm[1:]
    while norm.endswith("/") and len(norm) > 1:
        norm = norm[:-1]
    return norm


def _is_info_path(norm: str) -> bool:
    return norm == "info" or norm.startswith("info/")


def _extract_dep_name(spec: str) -> str:
    tok = spec.strip().split()[0] if spec.strip() else ""
    for sep in ("=", "<", ">", "!", "~", "["):
        if sep in tok:
            tok = tok.split(sep, 1)[0]
    return tok.strip()


def _resolve_posix_target(link_path: str, target: str) -> str:
    parts = [seg for seg in link_path.split("/") if seg and seg != "."]
    if parts:
        parts.pop()
    for seg in target.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _match_char_class(pat: str, idx: int, ch: str) -> tuple[bool, int]:
    """Match a bracket class [...] starting at pat[idx] == '['; return (matched, next_idx)."""
    n = len(pat)
    j = idx + 1
    neg = False
    if j < n and pat[j] in ("!", "^"):
        neg = True
        j += 1
    if j < n and pat[j] == "]":
        j += 1
    while j < n and pat[j] != "]":
        j += 1
    if j >= n:
        return (ch == "[", idx + 1)
    inner = pat[idx + 1 + (1 if neg else 0) : j]
    matched = False
    k = 0
    ilen = len(inner)
    while k < ilen:
        if k + 2 < ilen and inner[k + 1] == "-":
            lo, hi = inner[k], inner[k + 2]
            if lo <= ch <= hi:
                matched = True
            k += 3
        else:
            if ch == inner[k]:
                matched = True
            k += 1
    return ((not matched) if neg else matched, j + 1)


def _glob_match(pattern: str, text: str) -> bool:
    """Deterministic POSIX-style glob matcher (*, ?, [...]) matching Rust 1:1."""
    pi = 0
    ti = 0
    star_pi = -1
    star_ti = 0
    plen = len(pattern)
    tlen = len(text)
    while ti < tlen:
        if pi < plen and pattern[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif pi < plen and pattern[pi] == "?":
            pi += 1
            ti += 1
        elif pi < plen and pattern[pi] == "[":
            ok, next_pi = _match_char_class(pattern, pi, text[ti])
            if ok:
                pi = next_pi
                ti += 1
            elif star_pi >= 0:
                pi = star_pi + 1
                star_ti += 1
                ti = star_ti
            else:
                return False
        elif pi < plen and pattern[pi] == text[ti]:
            pi += 1
            ti += 1
        elif star_pi >= 0:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False
    while pi < plen and pattern[pi] == "*":
        pi += 1
    return pi == plen


def _normalize_symlinks(raw: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if isinstance(raw, dict):
        for path in sorted(raw):
            out.append({"path": str(path), "target": str(raw[path])})
    elif isinstance(raw, list | tuple):
        for item in raw:
            if isinstance(item, dict):
                out.append(
                    {
                        "path": str(item.get("path", "")),
                        "target": str(item.get("target", item.get("link_target", ""))),
                    }
                )
    return out


def _normalize_members(raw: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if isinstance(raw, list | tuple):
        for item in raw:
            if isinstance(item, dict):
                out.append(
                    {
                        "kind": str(item.get("kind", "file")),
                        "link_target": str(item.get("link_target", item.get("target", ""))),
                        "path": str(item.get("path", "")),
                    }
                )
    return out


def _canonicalize_ir(payload: dict[str, Any]) -> dict[str, Any]:
    raw_outputs = payload.get("outputs")
    canon_outputs: list[dict[str, Any]] = []
    if isinstance(raw_outputs, list | tuple):
        for idx, item in enumerate(raw_outputs):
            if isinstance(item, str | Path):
                arc = str(item)
                name = Path(arc).name or f"output_{idx}"
                canon_outputs.append(
                    {
                        "archive_path": arc,
                        "files": [],
                        "members": [],
                        "name": name,
                        "run_depends": [],
                        "symlinks": [],
                    }
                )
            elif isinstance(item, dict):
                arc = str(item.get("archive_path", ""))
                default_name = Path(arc).name if arc else f"output_{idx}"
                name = str(item.get("name") or default_name or f"output_{idx}")
                files = [str(f) for f in (item.get("files") or [])]
                members = _normalize_members(item.get("members"))
                symlinks = _normalize_symlinks(item.get("symlinks"))
                run_depends = [str(d) for d in (item.get("run_depends") or [])]
                canon_outputs.append(
                    {
                        "archive_path": arc,
                        "files": files,
                        "members": members,
                        "name": name,
                        "run_depends": run_depends,
                        "symlinks": symlinks,
                    }
                )

    raw_max_bytes = int(payload.get("max_archive_bytes", MAX_ARCHIVE_BYTES))
    raw_max_ratio = int(payload.get("max_expansion_ratio", MAX_EXPANSION_RATIO))
    return {
        "check_case_collisions": bool(payload.get("check_case_collisions", True)),
        "check_symlinks": bool(payload.get("check_symlinks", True)),
        "ignore_globs": [str(g) for g in (payload.get("ignore_globs") or [])],
        "max_archive_bytes": max(1, min(raw_max_bytes, MAX_TRUSTED_ARCHIVE_BYTES)),
        "max_expansion_ratio": max(1, raw_max_ratio),
        "outputs": canon_outputs,
        "prefix_files": [str(p) for p in (payload.get("prefix_files") or [])],
    }


def _make_clobber_resp(
    input_sha256: str,
    verdict: str,
    reason_code: str,
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "witness": witness,
        }
    )


def _load_and_audit_output(
    out_ir: dict[str, Any],
    input_sha256: str,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> tuple[_ParsedOutput | None, dict[str, Any] | None]:
    name = str(out_ir["name"])
    arc_path = str(out_ir["archive_path"])
    files_set: set[str] = set()
    symlink_map: dict[str, str] = {}
    run_deps: list[str] = [
        _extract_dep_name(d) for d in out_ir["run_depends"] if _extract_dep_name(d)
    ]

    has_inline = bool(out_ir["files"] or out_ir["members"] or out_ir["symlinks"])
    if arc_path and not has_inline:
        try:
            bundle = _load_archive_bundle(
                Path(arc_path),
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
        except _DecompressionBombError as exc:
            return None, _make_clobber_resp(
                input_sha256,
                "BLACK",
                "BLACK_DECOMPRESSION_BOMB",
                {
                    "archive_path": arc_path,
                    "detail": str(exc),
                    "max_archive_bytes": max_archive_bytes,
                    "output": name,
                },
            )
        except _ArchiveEscapeError as exc:
            if _is_unsafe_member_path(exc.member):
                return None, _make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    {"member": exc.member, "output": name},
                )
            return None, _make_clobber_resp(
                input_sha256,
                "BLACK",
                "BLACK_ESCAPING_LINK",
                {"link_target": exc.link_target, "member": exc.member, "output": name},
            )
        except (
            tarfile.TarError,
            zipfile.BadZipFile,
            lzma.LZMAError,
            zlib.error,
            json.JSONDecodeError,
            UnicodeDecodeError,
            EOFError,
            OSError,
        ):
            return None, _make_clobber_resp(
                input_sha256,
                "BLACK",
                "BLACK_MALFORMED_ARCHIVE",
                {"archive_path": arc_path, "detail": "malformed_archive", "output": name},
            )

        if bundle.is_conda and not run_deps:
            index_meta = bundle.conda_meta.get("index")
            if isinstance(index_meta, dict):
                for spec in index_meta.get("depends") or []:
                    dep = _extract_dep_name(str(spec))
                    if dep and dep not in run_deps:
                        run_deps.append(dep)

        for m in bundle.members:
            if _is_unsafe_member_path(m.path):
                return None, _make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    {"member": m.path, "output": name},
                )
            if m.kind in ("symlink", "hardlink") and _is_escaping_link(m.path, m.link_target):
                return None, _make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_ESCAPING_LINK",
                    {"link_target": m.link_target, "member": m.path, "output": name},
                )
            norm = _strip_dot_slash(m.path)
            if not norm or _is_info_path(norm) or m.kind == "dir":
                continue
            files_set.add(norm)
            if m.kind == "symlink":
                symlink_map[norm] = m.link_target
    else:
        for raw_m in out_ir["members"]:
            m_path = str(raw_m["path"])
            m_kind = str(raw_m["kind"])
            m_target = str(raw_m["link_target"])
            if _is_unsafe_member_path(m_path):
                return None, _make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    {"member": m_path, "output": name},
                )
            if m_kind in ("symlink", "hardlink") and _is_escaping_link(m_path, m_target):
                return None, _make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_ESCAPING_LINK",
                    {"link_target": m_target, "member": m_path, "output": name},
                )
            norm = _strip_dot_slash(m_path)
            if not norm or _is_info_path(norm) or m_kind == "dir":
                continue
            files_set.add(norm)
            if m_kind == "symlink":
                symlink_map[norm] = m_target

        for raw_f in out_ir["files"]:
            f_path = str(raw_f)
            if _is_unsafe_member_path(f_path):
                return None, _make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    {"member": f_path, "output": name},
                )
            norm = _strip_dot_slash(f_path)
            if norm and not _is_info_path(norm):
                files_set.add(norm)

        for raw_s in out_ir["symlinks"]:
            s_path = str(raw_s["path"])
            s_target = str(raw_s["target"])
            if _is_unsafe_member_path(s_path):
                return None, _make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    {"member": s_path, "output": name},
                )
            if _is_escaping_link(s_path, s_target):
                return None, _make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_ESCAPING_LINK",
                    {"link_target": s_target, "member": s_path, "output": name},
                )
            norm = _strip_dot_slash(s_path)
            if norm and not _is_info_path(norm):
                files_set.add(norm)
                symlink_map[norm] = s_target

    sorted_files = tuple(sorted(files_set))
    sorted_symlinks = tuple((k, symlink_map[k]) for k in sorted(symlink_map))
    sorted_deps = tuple(sorted(set(run_deps)))
    return _ParsedOutput(
        name=name,
        files=sorted_files,
        symlinks=sorted_symlinks,
        run_depends=sorted_deps,
    ), None


def _output_name_aliases(name: str) -> list[str]:
    aliases = [name]
    stem = name
    for ext in (".tar.zst", ".tar.gz", ".tar.bz2", ".conda", ".tar", ".whl", ".zip", ".deb"):
        if stem.endswith(ext):
            stem = stem[: -len(ext)]
            aliases.append(stem)
            break
    parts = stem.rsplit("-", 2)
    if len(parts) == 3 and parts[0]:
        aliases.append(parts[0])
    return aliases


def _target_exists_in_files(target: str, files: tuple[str, ...]) -> bool:
    if not target:
        return False
    if target in files:
        return True
    prefix = target + "/"
    return any(f.startswith(prefix) for f in files)


def _python_prove_clobber(payload: dict[str, Any]) -> dict[str, Any]:
    """1:1 pure-Python fallback kernel for prove_clobber."""
    canon = _canonicalize_ir(payload)
    input_sha256 = sha256_text(canonical_json(canon))

    outputs_ir: list[dict[str, Any]] = canon["outputs"]
    if not outputs_ir:
        return _make_clobber_resp(
            input_sha256,
            "BLACK",
            "BLACK_EMPTY_SPLIT_OUTPUTS",
            {"output_count": 0},
        )

    max_archive_bytes = int(canon["max_archive_bytes"])
    max_expansion_ratio = int(canon["max_expansion_ratio"])

    parsed_outputs: list[_ParsedOutput] = []
    for out_ir in outputs_ir:
        parsed, err_resp = _load_and_audit_output(
            out_ir,
            input_sha256,
            max_archive_bytes,
            max_expansion_ratio,
        )
        if err_resp is not None:
            return err_resp
        if parsed is not None:
            parsed_outputs.append(parsed)

    # (2) Exact path overlap (F_i \cap F_j != empty)
    path_owners: dict[str, list[str]] = {}
    for out in parsed_outputs:
        for path in out.files:
            path_owners.setdefault(path, []).append(out.name)

    exact_collisions = [
        (path, sorted(owners))
        for path, owners in sorted(path_owners.items())
        if len(owners) >= 2
    ]
    if exact_collisions:
        first_path, first_owners = exact_collisions[0]
        return _make_clobber_resp(
            input_sha256,
            "BLACK",
            "BLACK_PATH_CLOBBER",
            {
                "collision_count": len(exact_collisions),
                "outputs": first_owners,
                "path": first_path,
            },
        )

    # (3) Case-folded APFS/NTFS collision
    if canon["check_case_collisions"]:
        folded_map: dict[str, list[tuple[str, str]]] = {}
        for out in parsed_outputs:
            for path in out.files:
                folded_map.setdefault(path.lower(), []).append((out.name, path))

        case_collisions: list[tuple[str, list[str], list[str]]] = []
        for folded, entries in sorted(folded_map.items()):
            if len(entries) >= 2:
                paths = sorted({p for _, p in entries})
                owners = sorted({o for o, _ in entries})
                case_collisions.append((folded, paths, owners))

        if case_collisions:
            folded, paths, owners = case_collisions[0]
            return _make_clobber_resp(
                input_sha256,
                "BLACK",
                "BLACK_CASE_FOLD_CLOBBER",
                {
                    "collision_count": len(case_collisions),
                    "folded_path": folded,
                    "outputs": owners,
                    "paths": paths,
                },
            )

    # (4) Orphan $PREFIX build files
    claimed: set[str] = set()
    for out in parsed_outputs:
        claimed.update(out.files)

    ignore_globs: list[str] = canon["ignore_globs"]
    checked_prefix_files: list[str] = []
    if canon["prefix_files"]:
        for raw_p in canon["prefix_files"]:
            norm = _normalize_rel_path(raw_p)
            if not norm or _is_info_path(norm):
                continue
            if any(_glob_match(pat, norm) for pat in ignore_globs):
                continue
            checked_prefix_files.append(norm)

        orphans = sorted({p for p in checked_prefix_files if p not in claimed})
        if orphans:
            return _make_clobber_resp(
                input_sha256,
                "BLACK",
                "BLACK_ORPHAN_PREFIX_FILES",
                {
                    "orphan_count": len(orphans),
                    "orphan_files": orphans[:64],
                },
            )

    # (5) Intra-split symlink closure
    total_symlinks = sum(len(out.symlinks) for out in parsed_outputs)
    if canon["check_symlinks"]:
        by_name: dict[str, _ParsedOutput] = {}
        for out in parsed_outputs:
            for alias in _output_name_aliases(out.name):
                if alias not in by_name:
                    by_name[alias] = out

        for out in sorted(parsed_outputs, key=lambda o: o.name):
            for link_path, target in out.symlinks:
                resolved = _resolve_posix_target(link_path, target)
                satisfied = _target_exists_in_files(resolved, out.files)
                if not satisfied:
                    for dep_name in out.run_depends:
                        dep_out = by_name.get(dep_name)
                        if dep_out is not None and _target_exists_in_files(resolved, dep_out.files):
                            satisfied = True
                            break
                if not satisfied:
                    unlisted = ""
                    for other in sorted(parsed_outputs, key=lambda o: o.name):
                        if other.name != out.name and _target_exists_in_files(
                            resolved, other.files
                        ):
                            unlisted = other.name
                            break
                    return _make_clobber_resp(
                        input_sha256,
                        "BLACK",
                        "BLACK_DANGLING_SPLIT_SYMLINK",
                        {
                            "found_in_unlisted_output": unlisted,
                            "output": out.name,
                            "resolved_target": resolved,
                            "run_depends": list(out.run_depends),
                            "symlink": link_path,
                            "target": target,
                        },
                    )

    # (6) WHITE
    return _make_clobber_resp(
        input_sha256,
        "WHITE",
        "WHITE_SPLIT_PARTITION_DISJOINT",
        {
            "checked_prefix_files": len(set(checked_prefix_files)),
            "checked_symlinks": total_symlinks,
            "output_count": len(parsed_outputs),
            "total_files": len(claimed),
        },
    )


@invariant_contract(
    "outputs >= 1 and pairwise_disjoint(F_i) and case_fold_disjoint(F_i) "
    "and orphan_prefix_files == 0 and dangling_split_symlinks == 0",
)
@rule_contract(
    "WHITE iff outputs >= 1 and pairwise_disjoint and case_fold_disjoint "
    "and prefix_covered and symlink_closed else BLACK",
)
def prove_clobber(
    manifest_or_archives: list[Path | str] | tuple[Path | str, ...] | dict[str, Any],
    *,
    prefix_files: list[str] | tuple[str, ...] | None = None,
    ignore_globs: list[str] | tuple[str, ...] | None = None,
    check_case_collisions: bool = True,
    check_symlinks: bool = True,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove split-output disjointness, case-fold safety, prefix coverage, and symlink closure."""
    if max_archive_bytes < 1 or max_archive_bytes > MAX_TRUSTED_ARCHIVE_BYTES:
        raise ValueError(
            f"max_archive_bytes must be in [1, {MAX_TRUSTED_ARCHIVE_BYTES}], "
            f"got {max_archive_bytes}"
        )
    if max_expansion_ratio < 1:
        raise ValueError(f"max_expansion_ratio must be >= 1, got {max_expansion_ratio}")

    if isinstance(manifest_or_archives, list | tuple):
        ir: dict[str, Any] = {
            "cmd": "prove_clobber",
            "outputs": [str(item) for item in manifest_or_archives],
            "prefix_files": list(prefix_files) if prefix_files is not None else [],
            "ignore_globs": list(ignore_globs) if ignore_globs is not None else [],
            "check_case_collisions": bool(check_case_collisions),
            "check_symlinks": bool(check_symlinks),
            "max_archive_bytes": max_archive_bytes,
            "max_expansion_ratio": max_expansion_ratio,
        }
    elif isinstance(manifest_or_archives, dict):
        eff_prefix = (
            list(prefix_files)
            if prefix_files is not None
            else list(manifest_or_archives.get("prefix_files") or [])
        )
        eff_globs = (
            list(ignore_globs)
            if ignore_globs is not None
            else list(manifest_or_archives.get("ignore_globs") or [])
        )
        eff_case = (
            bool(manifest_or_archives.get("check_case_collisions", True))
            if check_case_collisions
            else False
        )
        eff_sym = (
            bool(manifest_or_archives.get("check_symlinks", True))
            if check_symlinks
            else False
        )
        ir = {
            "cmd": "prove_clobber",
            "outputs": list(manifest_or_archives.get("outputs") or []),
            "prefix_files": eff_prefix,
            "ignore_globs": eff_globs,
            "check_case_collisions": eff_case,
            "check_symlinks": eff_sym,
            "max_archive_bytes": int(
                manifest_or_archives.get("max_archive_bytes", max_archive_bytes)
            ),
            "max_expansion_ratio": int(
                manifest_or_archives.get("max_expansion_ratio", max_expansion_ratio)
            ),
        }
    else:
        raise TypeError(
            "manifest_or_archives must be a list/tuple of archive paths or a manifest dict"
        )

    return invoke_kernel(ir, _python_prove_clobber, use_rust=use_rust)


register_python_fallback("prove_clobber", _python_prove_clobber)
