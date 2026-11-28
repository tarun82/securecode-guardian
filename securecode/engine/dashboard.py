"""Security trend dashboard (FR-902) built from the hash-chained audit log: risk score, open findings by severity,
outcomes, recurring rules and fixed findings over time. Static HTML, no external assets; metadata only."""
from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path
from typing import List

from . import TOOL_NAME, VERSION, audit

SEVS = ("critical", "high", "medium", "low")
COLORS = {"critical": "#8b0000", "high": "#d9534f", "medium": "#f0ad4e", "low": "#5bc0de", "risk": "#333"}


def load(out: Path) -> List[dict]:
    path = out / "audit" / "audit-log.jsonl"
    if not path.exists():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event") in ("scan", "merge"):
            entries.append(e)
    return entries


def summarize(entries: List[dict]) -> dict:
    rows, prev = [], None
    for e in entries:
        sev = Counter(str(f.get("sev", "")).lower() for f in e.get("findings", []))
        fps = {f.get("fp") for f in e.get("findings", [])}
        full = "all" in str(e.get("mode", "")) or "ci" in str(e.get("mode", ""))
        fixed = len(prev - fps) if (prev is not None and full) else None
        rows.append({"timestamp": e.get("timestamp"), "event": e.get("event"), "mode": e.get("mode"), "outcome": e.get("outcome"),
                     "risk_score": e.get("risk_score", 0), "open": len(fps), "fixed": fixed,
                     "branch": (e.get("repository") or {}).get("branch"), "commit": ((e.get("repository") or {}).get("head_commit") or "")[:10],
                     **{s: sev.get(s, 0) for s in SEVS}})
        if full:
            prev = fps
    recurring = Counter(f.get("rule") for e in entries for f in e.get("findings", []))
    return {"scans": len(rows), "rows": rows, "outcomes": dict(Counter(r["outcome"] for r in rows)),
            "top_rules": recurring.most_common(15)}


def _svg(rows: List[dict], keys: List[str], height: int = 180, width: int = 760) -> str:
    if not rows:
        return ""
    peak = max([1] + [r[k] for r in rows for k in keys])
    step = width / max(1, len(rows) - 1)
    parts = [f'<svg viewBox="0 0 {width + 40} {height + 30}" width="100%" role="img">',
             f'<line x1="30" y1="{height}" x2="{width + 30}" y2="{height}" stroke="#ccc"/>',
             f'<text x="0" y="12" font-size="10">{peak}</text><text x="0" y="{height}" font-size="10">0</text>']
    for k in keys:
        pts = " ".join(f"{30 + i * step:.1f},{height - r[k] / peak * (height - 10):.1f}" for i, r in enumerate(rows))
        parts.append(f'<polyline fill="none" stroke="{COLORS.get(k, "#333")}" stroke-width="2" points="{pts}"><title>{k}</title></polyline>')
    parts.append("</svg>")
    legend = " ".join(f'<span style="color:{COLORS.get(k, "#333")}">&#9632; {k}</span>' for k in keys)
    return "".join(parts) + f"<div>{legend}</div>"


def render(summary: dict, chain: dict, repo_name: str) -> str:
    e = html.escape
    rows = summary["rows"][-200:]
    last = rows[-1] if rows else {}
    H = [f"<!doctype html><html><head><meta charset='utf-8'><title>{e(TOOL_NAME)} dashboard - {e(repo_name)}</title>",
         "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}table{border-collapse:collapse;font-size:12px}"
         "td,th{border:1px solid #ddd;padding:4px 8px}th{background:#f4f4f4}.k{display:inline-block;margin:0 24px 12px 0}"
         ".k b{font-size:22px;display:block}</style></head><body>",
         f"<h1>{e(TOOL_NAME)} security dashboard</h1><p>{e(repo_name)} - {summary['scans']} recorded scans - audit chain "
         f"{'verified' if chain.get('ok') else 'BROKEN at entry ' + str(chain.get('broken_at'))}</p>"]
    if not rows:
        H.append("<p>No scans recorded yet. Run <code>python .securecode/scg.py scan</code>.</p></body></html>")
        return "".join(H)
    H.append("".join(f"<div class='k'><b>{e(str(v))}</b>{e(k)}</div>" for k, v in
                     (("latest outcome", last.get("outcome")), ("risk score", last.get("risk_score")), ("open findings", last.get("open")),
                      ("critical+high", last.get("critical", 0) + last.get("high", 0)),
                      ("outcomes", ", ".join(f"{k} {v}" for k, v in summary["outcomes"].items())))))
    H.append("<h2>How to read these numbers</h2><ul>"
             "<li><b>Outcome</b> is the decision. BLOCK COMMIT fails the commit hook. SECURITY REVIEW REQUIRED means a person must look. "
             "PASS WITH WARNINGS allows the commit and still has warnings. PASS has nothing gating.</li>"
             "<li><b>Risk score</b> (0-100) adds severity weights of open findings whose action is not info "
             "(critical 40, high 15, medium 5, low 1), multiplies by 1 + (tier - 1) x 0.1, and caps at 100. "
             "It is how much gated risk is open, not a pass or fail by itself.</li>"
             "<li><b>Open</b> is the count of open findings in that scan. <b>Fixed since last full scan</b> is how many of those "
             "fingerprints were gone on the next full scan.</li></ul>")
    H.append("<h2>Risk score</h2>" + _svg(rows, ["risk_score"]))
    H.append("<h2>Open findings by severity</h2>" + _svg(rows, list(SEVS)))
    H.append("<h2>Most frequent rules</h2><table><tr><th>Rule</th><th>Occurrences</th></tr>" +
             "".join(f"<tr><td>{e(str(r))}</td><td>{n}</td></tr>" for r, n in summary["top_rules"]) + "</table>")
    H.append("<h2>Scan history</h2><table><tr><th>When</th><th>Event</th><th>Mode</th><th>Branch</th><th>Commit</th><th>Outcome</th>"
             "<th>Risk</th><th>Open</th>" + "".join(f"<th>{s}</th>" for s in SEVS) + "<th>Fixed since last full scan</th></tr>")
    for r in reversed(rows[-50:]):
        H.append("<tr>" + "".join(f"<td>{e(str(r.get(k) if r.get(k) is not None else ''))}</td>" for k in
                                  ("timestamp", "event", "mode", "branch", "commit", "outcome", "risk_score", "open", *SEVS, "fixed")) + "</tr>")
    H.append(f"</table><p><small>Generated by {e(TOOL_NAME)} {e(VERSION)} from the audit log (metadata and fingerprints only).</small></p></body></html>")
    return "".join(H)


def write(out: Path, repo_name: str) -> dict:
    summary = summarize(load(out))
    chain = audit.verify(out)
    path = out / "scg-dashboard.html"
    path.write_text(render(summary, chain, repo_name), encoding="utf-8")
    return {"path": str(path), "scans": summary["scans"], "audit_chain_ok": chain.get("ok"),
            "latest": summary["rows"][-1] if summary["rows"] else None}
