"""Self-contained HTML security report. No external fonts or assets."""
from __future__ import annotations

from html import escape as e
from typing import List

from . import TOOL_NAME, VERSION

CSS = """
:root{
  --bg:#0b1220; --panel:#121a2b; --panel2:#182236; --line:#243047;
  --text:#e8eef8; --muted:#93a0b8; --faint:#6b7a94;
  --accent:#2dd4bf; --accent2:#38bdf8;
  --crit:#f43f5e; --high:#fb923c; --med:#eab308; --low:#34d399; --info:#64748b;
  --pass:#34d399; --warn:#eab308; --review:#fb923c; --block:#f43f5e;
  --radius:14px; --shadow:0 18px 50px rgba(0,0,0,.35);
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --sans:"Segoe UI Variable","Segoe UI",system-ui,sans-serif;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;font:15px/1.55 var(--sans);color:var(--text);background:
  radial-gradient(1200px 600px at 10% -10%,rgba(45,212,191,.16),transparent 55%),
  radial-gradient(900px 500px at 100% 0%,rgba(56,189,248,.12),transparent 50%),
  var(--bg)}
a{color:var(--accent2);text-decoration:none}
a:hover{text-decoration:underline}
.wrap{max-width:1120px;margin:0 auto;padding:28px 20px 64px}
.hero{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:22px;
  background:linear-gradient(145deg,rgba(24,34,54,.95),rgba(12,18,32,.98));box-shadow:var(--shadow);padding:28px 28px 22px}
.hero:before{content:"";position:absolute;inset:auto -20% -40% 40%;height:220px;border-radius:50%;
  background:radial-gradient(circle,rgba(45,212,191,.25),transparent 70%);pointer-events:none}
.kicker{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:12px;letter-spacing:.08em;text-transform:uppercase}
.kicker .dot{width:8px;height:8px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 4px rgba(45,212,191,.15)}
h1{margin:10px 0 8px;font-size:28px;letter-spacing:-.02em}
.sub{color:var(--muted);max-width:70ch}
.outcome{display:inline-flex;align-items:center;gap:8px;margin-top:16px;padding:8px 14px;border-radius:999px;
  border:1px solid var(--line);background:rgba(255,255,255,.03);font-weight:650;font-size:13px}
.outcome .pill{width:10px;height:10px;border-radius:50%}
.meta{display:flex;flex-wrap:wrap;gap:8px 14px;margin-top:16px;color:var(--faint);font-size:12px}
.meta code{color:var(--muted);font-family:var(--mono);font-size:11px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:22px 0 8px}
.card{border:1px solid var(--line);border-radius:var(--radius);background:linear-gradient(180deg,var(--panel),var(--panel2));
  padding:14px 16px;min-height:88px}
.card .lbl{color:var(--muted);font-size:11px;letter-spacing:.06em;text-transform:uppercase}
.card .val{margin-top:8px;font-size:26px;font-weight:700;letter-spacing:-.03em}
.card .hint{margin-top:4px;color:var(--faint);font-size:12px}
.section{margin-top:34px}
.section h2{margin:0 0 12px;font-size:18px;letter-spacing:-.01em}
.panel{border:1px solid var(--line);border-radius:var(--radius);background:rgba(18,26,43,.85);overflow:hidden}
table{width:100%;border-collapse:collapse}
th,td{padding:10px 12px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line);font-size:13px}
th{color:var(--muted);font-weight:600;background:rgba(255,255,255,.02);font-size:11px;letter-spacing:.05em;text-transform:uppercase}
tr:last-child td{border-bottom:0}
tr:hover td{background:rgba(255,255,255,.02)}
code,pre{font-family:var(--mono)}
code{font-size:12px;color:#c7d2fe}
pre{margin:0;padding:12px;background:#0a101c;border:1px solid var(--line);border-radius:10px;overflow:auto;color:#dbe4f5;font-size:12px}
.b{display:inline-flex;align-items:center;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.02em;color:#0b1220}
.Critical,.BLOCK_COMMIT,.block{background:var(--crit);color:#fff}
.High,.SECURITY_REVIEW_REQUIRED,.review{background:var(--high);color:#1a0b00}
.Medium,.PASS_WITH_WARNINGS,.warn{background:var(--med);color:#1a1400}
.Low,.PASS,.pass{background:var(--low);color:#042f1c}
.info,.Info{background:var(--info);color:#fff}
.findings{display:flex;flex-direction:column;gap:10px}
details.finding{border:1px solid var(--line);border-radius:var(--radius);background:rgba(18,26,43,.9);overflow:hidden}
details.finding[open]{box-shadow:0 10px 30px rgba(0,0,0,.25)}
summary{list-style:none;cursor:pointer;padding:14px 16px;display:grid;grid-template-columns:auto 1fr auto;gap:12px;align-items:start}
summary::-webkit-details-marker{display:none}
.finding .title{font-weight:650}
.finding .loc{color:var(--muted);font-size:12px;margin-top:4px}
.finding .body{padding:0 16px 16px;border-top:1px solid var(--line)}
.kv{display:grid;grid-template-columns:140px 1fr;gap:6px 12px;margin:12px 0;font-size:13px}
.kv .k{color:var(--muted)}
.actions{margin:12px 0 0;padding:12px 14px;border-radius:12px;background:rgba(45,212,191,.08);border:1px solid rgba(45,212,191,.2)}
.actions b{color:var(--accent)}
.foot{margin-top:36px;color:var(--faint);font-size:12px;text-align:center}
.toc a{display:inline-block;margin:0 10px 8px 0;padding:6px 10px;border-radius:999px;border:1px solid var(--line);
  background:rgba(255,255,255,.03);color:var(--muted);font-size:12px}
.toc a:hover{color:var(--text);border-color:var(--accent)}
@media print{
  body{background:#fff;color:#111}
  .hero,.card,.panel,details.finding{box-shadow:none;background:#fff;color:#111;border-color:#ddd}
  .meta,.kicker,.card .lbl,.kv .k,th,summary .loc{color:#555}
  a{color:#0645ad}
}
@media (max-width:720px){
  .wrap{padding:16px 12px 40px} h1{font-size:22px}
  summary{grid-template-columns:1fr} .kv{grid-template-columns:1fr}
}
"""


def _badge(cls: str, text: str = None) -> str:
    return f'<span class="b {e(cls)}">{e(text or cls)}</span>'


def _outcome_color(outcome: str) -> str:
    return {"BLOCK_COMMIT": "var(--block)", "SECURITY_REVIEW_REQUIRED": "var(--review)",
            "PASS_WITH_WARNINGS": "var(--warn)", "PASS": "var(--pass)"}.get(outcome, "var(--info)")


def render(report: dict) -> str:
    d, rs, ctx, scan = report["decision"], report["risk_summary"], report["context"], report["scan"]
    repo = report["repository"]
    cards = [
        ("Risk score", f"{rs['repository_risk_score']}", "/100"),
        ("Security tier", f"T{ctx['risk_tier']['tier']}", ctx["risk_tier"]["label"]),
        ("Open findings", str(rs["open"]), f"C{rs['by_severity']['critical']} · H{rs['by_severity']['high']}"),
        ("Critical", str(rs["by_severity"]["critical"]), "must fix"),
        ("High", str(rs["by_severity"]["high"]), "priority"),
    ]
    for k, v in rs.get("domain_scores", {}).items():
        cards.append((k.replace("_", " ").title(), str(v["score"]), "/100"))

    u, ds, ex, dc, t = ctx["usage_classification"], ctx["distribution_scope"], ctx["exposure_level"], ctx["data_categories"], ctx["risk_tier"]
    class_rows = [
        ("Consumption scope", ctx["effective_scope"], ", ".join(ctx["consumption_scope"].get("evidence", []))),
        ("Usage", u["value"], ", ".join(u["labels"])),
        ("Distribution", ds["value"], ", ".join(ds["signals"])),
        ("Exposure", ex["value"], ", ".join(ex["signals"])),
        ("Data", ", ".join(dc["categories"]), ctx["data_classification"]["value"]),
        ("Security tier", f"T{t['tier']} {t['label']}", "; ".join(t["reasons"])),
        ("Artifacts / stack", ", ".join(ctx["artifact_types"]), ", ".join(ctx["tech_stack"])),
        ("Auth", ", ".join(ctx["auth_model"]), ""),
    ]

    H: List[str] = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>{e(TOOL_NAME)} · {e(str(repo.get('name') or 'report'))}</title>",
        f"<style>{CSS}</style></head><body><div class='wrap'>",
        "<section class='hero'>",
        "<div class='kicker'><span class='dot'></span> Security review report</div>",
        f"<h1>{e(TOOL_NAME)}</h1>",
        f"<p class='sub'>{e(d['justification'])}</p>",
        f"<div class='outcome'><span class='pill' style='background:{_outcome_color(d['outcome'])}'></span>"
        f"{_badge(d['outcome'], d['outcome'].replace('_', ' '))} · scope <code>{e(d['scope'])}</code></div>",
        f"<div class='meta'><span>Repo <code>{e(str(repo.get('name')))}</code></span>"
        f"<span>Branch <code>{e(str(repo.get('branch')))}</code></span>"
        f"<span>{scan['files_scanned']} files · {e(scan['mode'])}</span>"
        f"<span>{e(scan['started'])}</span>"
        f"<span>Rules {e(report['tool']['ruleset_version'])}</span></div></section>",
        "<div class='grid'>" + "".join(
            f"<div class='card'><div class='lbl'>{e(a)}</div><div class='val'>{e(b)}</div>"
            f"<div class='hint'>{e(c)}</div></div>" for a, b, c in cards) + "</div>",
        "<nav class='toc section' aria-label='Sections'>",
        "<a href='#classification'>Classification</a><a href='#findings'>Findings</a>"
        "<a href='#checklist'>Checklist</a>"
        + ("<a href='#actions'>Required actions</a>" if d.get("required_actions") else "") + "</nav>",
    ]

    H.append("<section class='section' id='classification'><h2>Classification</h2><div class='panel'>")
    H.append("<table><thead><tr><th>Dimension</th><th>Value</th><th>Signals</th></tr></thead><tbody>")
    H += [f"<tr><td>{e(a)}</td><td><b>{e(b)}</b></td><td>{e(c)}</td></tr>" for a, b, c in class_rows]
    H.append("</tbody></table></div></section>")

    plan = scan.get("check_plan") or []
    if plan:
        H.append("<section class='section'><h2>Checks for this tier</h2><div class='panel'>")
        H.append("<table><thead><tr><th>Group</th><th>Tier</th><th>Status</th></tr></thead><tbody>")
        H += [f"<tr><td>{e(g['title'])}</td><td>T{g['tier']}</td>"
              f"<td>{'run' if g['enabled'] else 'not required'}</td></tr>" for g in plan]
        H.append("</tbody></table></div></section>")

    if d.get("required_actions"):
        H.append("<section class='section' id='actions'><h2>Required actions</h2><div class='panel' style='padding:8px 4px'>")
        H.append("<ol>" + "".join(f"<li style='margin:8px 20px'>{e(a)}</li>" for a in d["required_actions"]) + "</ol></div></section>")

    findings = report["findings"]
    H.append(f"<section class='section' id='findings'><h2>Findings ({len(findings)})</h2>")
    if not findings:
        H.append("<div class='panel' style='padding:18px;color:var(--muted)'>No open findings.</div>")
    else:
        H.append("<div class='panel' style='margin-bottom:12px'><table><thead><tr>"
                 "<th>ID</th><th>Severity</th><th>Action</th><th>Risk</th><th>Title</th><th>Location</th></tr></thead><tbody>")
        for f in findings:
            H.append(
                f"<tr><td><a href='#{e(f['finding_id'])}'>{e(f['finding_id'])}</a></td>"
                f"<td>{_badge(f['severity'])}</td><td>{_badge(f['policy']['action'])}</td>"
                f"<td>{f.get('risk_score')}</td><td>{e(f['title'])}</td>"
                f"<td><code>{e(f['file'])}:{f['line']}</code></td></tr>")
        H.append("</tbody></table></div><div class='findings'>")
        for f in findings:
            if f["policy"]["action"] == "info":
                continue
            r, s, tr = f.get("remediation") or {}, f["standards"], f.get("traceability") or {}
            std = " · ".join(x for x in (s.get("cwe"), s.get("owasp"), s.get("owasp_llm"),
                                         ("NIST " + s["nist"]) if s.get("nist") else "",
                                         ("MITRE " + s["mitre"]) if s.get("mitre") else "") if x)
            H.append(f"<details class='finding' id='{e(f['finding_id'])}'>")
            H.append(f"<summary><div>{_badge(f['severity'])} {_badge(f['policy']['action'])}</div>"
                     f"<div><div class='title'>{e(f['finding_id'])} — {e(f['title'])}</div>"
                     f"<div class='loc'><code>{e(f['file'])}:{f['line']}</code> · "
                     f"{e(str(f.get('method') or 'module scope'))} · risk {f.get('risk_score')}/100</div></div>"
                     f"<div>{_badge(f['severity'], f['severity'])}</div></summary><div class='body'>")
            H.append("<div class='kv'>"
                     f"<div class='k'>Rule</div><div><code>{e(f['rule']['id'])}</code> v{e(str(f['rule']['version']))} · confidence {f['confidence']}</div>"
                     f"<div class='k'>Standards</div><div>{e(std)}</div>")
            if s.get("cosai_risks"):
                H.append(f"<div class='k'>CoSAI</div><div>{e(s['cosai_risks'])}<br><span style='color:var(--muted)'>{e(s.get('cosai_controls',''))}</span></div>")
            H.append(f"<div class='k'>Trace</div><div>commit {e(str(tr.get('commit_id')))} · "
                     f"{e(str(tr.get('introduced_by') or tr.get('developer')))} · {e(str(tr.get('timestamp')))}"
                     + (f" · AI-assisted ({e(tr['ai_assistant'])})" if tr.get("ai_assisted") else "") + "</div></div>")
            H.append(f"<pre>{e(f['evidence']['vulnerable_code'])}</pre>")
            if r.get("executive_explanation"):
                H.append(f"<p><b>Why it matters.</b> {e(r['executive_explanation'])}</p>")
            if r.get("explanation") or r.get("secure_code"):
                H.append("<div class='actions'><b>Fix</b> " + e(r.get("explanation", "")))
                if r.get("secure_code"):
                    H.append(f"<pre style='margin-top:10px'>{e(r['secure_code'])}</pre>")
                if r.get("validation_steps"):
                    H.append(f"<p style='margin:8px 0 0'><b>Validate</b> {e(' / '.join(r['validation_steps']))}</p>")
                H.append("</div>")
            H.append("</div></details>")
        H.append("</div>")
    H.append("</section>")

    cov = [c for c in report["controls_coverage"] if c["status"] != "not-applicable"]
    H.append("<section class='section' id='checklist'><h2>Guardrail checklist</h2><div class='panel'>")
    H.append("<table><thead><tr><th>Check</th><th>Title</th><th>Rule at scope</th><th>Status</th></tr></thead><tbody>")
    H += [f"<tr><td>{e(c['id'])}</td><td>{e(c['title'])}</td><td>{e(c['scope_rule'])}</td><td>{e(c['status'])}</td></tr>" for c in cov]
    H.append("</tbody></table></div></section>")
    H.append(f"<p class='foot'>Generated by {e(TOOL_NAME)} {e(VERSION)}. Secrets are redacted. "
             f"For a PDF, run <code>scan --pdf</code>.</p></div></body></html>")
    return "\n".join(H)
