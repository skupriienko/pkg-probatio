"""Stark monochrome (#000000/#FFFFFF) deterministic ASCII, SVG, and HTML dossier renderer."""

from __future__ import annotations

import html
from typing import Any

from pkg_probatio.contracts import is_bidi_codepoint

_STAGE_ORDER: tuple[str, ...] = (
    "recipe_galois",
    "build_autopsy",
    "payload_closure",
    "revdep_regress",
    "release_notary",
)


def _sanitize_text(val: Any) -> str:
    """Strip ASCII C0/DEL/C1 control chars and Unicode BiDi controls (CWE-150/Trojan Source)."""
    text = str(val)
    return "".join(
        ch
        for ch in text
        if ord(ch) >= 0x20
        and ord(ch) != 0x7F
        and not (0x80 <= ord(ch) <= 0x9F)
        and not is_bidi_codepoint(ord(ch))
    )


def _escape_markup(val: Any) -> str:
    return html.escape(_sanitize_text(val), quote=True)


def _extract_rows(result: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    stages = result.get("stages")
    if isinstance(stages, dict):
        rows: list[tuple[str, str, str, str]] = []
        for name in _STAGE_ORDER:
            st = stages.get(name)
            if isinstance(st, dict):
                rows.append(
                    (
                        _sanitize_text(name),
                        _sanitize_text(st.get("verdict", "BLACK")),
                        _sanitize_text(st.get("reason_code", "")),
                        _sanitize_text(st.get("receipt_sha256", ""))[:16],
                    )
                )
        return rows
    return [
        (
            "single_gate",
            _sanitize_text(result.get("verdict", "BLACK")),
            _sanitize_text(result.get("reason_code", "")),
            _sanitize_text(result.get("receipt_sha256", ""))[:16],
        )
    ]


def render_ascii_dossier(result: dict[str, Any]) -> str:
    """Render a deterministic monochrome ASCII release notarization dossier."""
    pkg = _sanitize_text(result.get("pkg_name", "pkg"))
    ver = _sanitize_text(result.get("version", "0.1.0"))
    verdict = _sanitize_text(result.get("verdict", "BLACK"))
    receipt = _sanitize_text(result.get("receipt_sha256", ""))
    border = "+" + "-" * 76 + "+"
    lines = [
        border,
        f"| PKG-PROBATIO NOTARY DOSSIER :: {pkg}@{ver:<20} [{verdict:<5}] |",
        border,
        f"| RECEIPT SHA-256: {receipt:<57} |",
        border,
        "| STAGE             | VERDICT | REASON CODE                        | RECEIPT |",
        border,
    ]
    for name, st_v, reason, short_sha in _extract_rows(result):
        lines.append(f"| {name:<17} | {st_v:<7} | {reason[:34]:<34} | {short_sha[:7]:<7} |")
    lines.append(border)
    return "\n".join(lines)


def render_svg_dossier(result: dict[str, Any]) -> str:
    """Render a standalone monochrome (#000000/#FFFFFF only) SVG dossier."""
    pkg = _escape_markup(result.get("pkg_name", "pkg"))
    ver = _escape_markup(result.get("version", "0.1.0"))
    raw_verdict = _sanitize_text(result.get("verdict", "BLACK"))
    verdict = html.escape(raw_verdict, quote=True)
    receipt = html.escape(_sanitize_text(result.get("receipt_sha256", ""))[:32], quote=True)
    rows = _extract_rows(result)
    height = 130 + len(rows) * 28
    is_white = raw_verdict == "WHITE"
    badge_bg = "#FFFFFF" if is_white else "#000000"
    badge_fg = "#000000" if is_white else "#FFFFFF"
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="680" height="{height}" '
        f'viewBox="0 0 680 {height}">',
        '<rect x="0" y="0" width="680" height="100%" fill="#FFFFFF" '
        'stroke="#000000" stroke-width="2"/>',
        f'<text x="16" y="34" fill="#000000" font-family="monospace" font-size="16" '
        f'font-weight="bold">PKG-PROBATIO :: {pkg}@{ver}</text>',
        f'<rect x="560" y="14" width="104" height="28" fill="{badge_bg}" '
        f'stroke="#000000" stroke-width="2"/>',
        f'<text x="612" y="33" fill="{badge_fg}" font-family="monospace" font-size="14" '
        f'font-weight="bold" text-anchor="middle">{verdict}</text>',
        f'<text x="16" y="58" fill="#000000" font-family="monospace" font-size="12">'
        f"RECEIPT: {receipt}...</text>",
        '<line x1="16" y1="72" x2="664" y2="72" stroke="#000000" stroke-width="1"/>',
    ]
    y = 98
    for name, st_v, reason, short_sha in rows:
        esc_line = html.escape(f"{name:<17} [{st_v:<5}] {reason[:32]:<32} {short_sha}", quote=True)
        parts.append(
            f'<text x="16" y="{y}" fill="#000000" font-family="monospace" '
            f'font-size="12">{esc_line}</text>'
        )
        y += 28
    parts.append("</svg>")
    return "\n".join(parts)


def render_html_dossier(result: dict[str, Any]) -> str:
    """Render a standalone monochrome (#000000/#FFFFFF only) HTML5 dossier with strict CSP."""
    pkg = _escape_markup(result.get("pkg_name", "pkg"))
    ver = _escape_markup(result.get("version", "0.1.0"))
    verdict = _escape_markup(result.get("verdict", "BLACK"))
    receipt = _escape_markup(result.get("receipt_sha256", ""))
    svg = render_svg_dossier(result)
    tr_list: list[str] = []
    for name, st_v, reason, short_sha in _extract_rows(result):
        tr_list.append(
            "<tr>"
            f"<td>{html.escape(name, quote=True)}</td>"
            f"<td>{html.escape(st_v, quote=True)}</td>"
            f"<td>{html.escape(reason, quote=True)}</td>"
            f"<td>{html.escape(short_sha, quote=True)}</td>"
            "</tr>"
        )
    rows_html = "\n".join(tr_list)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'\">\n"
        '<meta name="referrer" content="no-referrer">\n'
        f"<title>pkg-probatio :: {pkg}@{ver} [{verdict}]</title>\n"
        "<style>"
        "body{background:#FFFFFF;color:#000000;font-family:monospace;margin:24px;}"
        "table{border-collapse:collapse;width:100%;margin-top:16px;}"
        "th,td{border:1px solid #000000;padding:6px 10px;text-align:left;}"
        "th{background:#000000;color:#FFFFFF;}"
        "</style>\n</head>\n<body>\n"
        f"<h1>pkg-probatio Notary Dossier: {pkg}@{ver}</h1>\n"
        f"<p><strong>Verdict:</strong> {verdict} | <strong>Receipt:</strong> {receipt}</p>\n"
        f"{svg}\n"
        "<table><thead><tr><th>Stage</th><th>Verdict</th><th>Reason</th><th>Receipt</th></tr></thead>"
        f"<tbody>{rows_html}</tbody></table>\n"
        "</body>\n</html>"
    )
