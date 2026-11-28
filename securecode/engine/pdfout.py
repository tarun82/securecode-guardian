"""Dependency-free PDF export (FR-902): a paged, text-only report using the PDF core fonts (Helvetica)."""
from __future__ import annotations

import textwrap
from typing import List, Tuple

from . import TOOL_NAME, VERSION

PAGE_W, PAGE_H, MARGIN = 595, 842, 50
STYLES = {"h1": ("F2", 16), "h2": ("F2", 12), "b": ("F2", 9), "n": ("F1", 9), "s": ("F1", 8)}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _esc(s: str) -> str:
    s = s.encode("latin-1", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render(lines: List[Tuple[str, str]]) -> bytes:
    pages: List[List[str]] = [[]]
    y = PAGE_H - MARGIN
    for text, style in lines:
        font, size = STYLES.get(style, STYLES["n"])
        lead = size * 1.4 + (6 if style in ("h1", "h2") else 0)
        width = max(20, int((PAGE_W - 2 * MARGIN) / (size * 0.5)))
        for part in (textwrap.wrap(text, width, break_long_words=True, replace_whitespace=False) or [""]):
            if y - lead < MARGIN:
                pages.append([])
                y = PAGE_H - MARGIN
            y -= lead
            pages[-1].append(f"BT /{font} {size} Tf {MARGIN} {y:.1f} Td ({_esc(part)}) Tj ET")
    objs = ["<< /Type /Catalog /Pages 2 0 R >>", None,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
    kids = []
    for n, ops in enumerate(pages, 1):
        ops = ops + [f"BT /F1 7 Tf {MARGIN} 25 Td ({_esc(f'{TOOL_NAME} {VERSION} - page {n} of {len(pages)} - secrets are redacted')}) Tj ET"]
        stream = "\n".join(ops).encode("latin-1")
        objs.append(f"<< /Length {len(stream)} >>\nstream\n".encode("latin-1") + stream + b"\nendstream")
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                    f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {len(objs)} 0 R >>")
        kids.append(f"{len(objs)} 0 R")
    objs[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>"
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        body = o if isinstance(o, bytes) else o.encode("latin-1")
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += "".join(f"{off:010d} 00000 n \n" for off in offsets).encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def report_pdf(rep: dict, max_findings: int = 300) -> bytes:
    d, rs, r, s = rep["decision"], rep["risk_summary"], rep["repository"], rep["scan"]
    L: List[Tuple[str, str]] = [(f"{TOOL_NAME} security report", "h1"),
                                (f"Decision: {d['outcome']}   Scope: {d['scope']}   Risk score: {rs['repository_risk_score']}", "b"),
                                (f"Repository: {r.get('name')}   Branch: {r.get('branch')}   Commit: {(r.get('head_commit') or 'n/a')[:12]}", "n"),
                                (f"Scan: {s['id']}   {s['started']}   mode {s['mode']}   files {s['files_scanned']}   tier T{s.get('security_tier', '?')}", "n"),
                                (f"Open findings: {rs['open']}   " + "   ".join(f"{k}: {v}" for k, v in (rs.get("by_severity") or {}).items()), "n")]
    if d.get("justification"):
        L.append((d["justification"], "n"))
    for action in (d.get("required_actions") or [])[:15]:
        L.append((f"- {action}", "s"))
    findings = sorted(rep["findings"], key=lambda f: (SEV_ORDER.get(str(f["severity"]).lower(), 9), f["file"], f["line"]))
    L.append((f"Findings ({len(findings)})", "h2"))
    for f in findings[:max_findings]:
        ev, std, rem = f.get("evidence") or {}, f.get("standards") or {}, f.get("remediation") or {}
        L.append((f"[{str(f['severity']).upper()}] {f['finding_id']}  {f['title']}", "b"))
        L.append((f"{f['file']}:{f['line']}   action {f['policy']['action']}   rule {f['rule']['id']}   {std.get('cwe') or ''}   "
                  f"checklist {', '.join(str(c.get('id') if isinstance(c, dict) else c) for c in std.get('checklist') or [])}", "s"))
        if ev.get("vulnerable_code"):
            L.append((f"  {str(ev['vulnerable_code'])[:300]}", "s"))
        if rem.get("technical_explanation"):
            L.append((str(rem["technical_explanation"])[:600], "n"))
        steps = rem.get("developer_instructions") or []
        if steps:
            L.append((f"Fix: {str(steps[0])[:400]}", "n"))
    if len(findings) > max_findings:
        L.append((f"... {len(findings) - max_findings} more findings in scg-report.json", "n"))
    return render(L)
