"""Self-contained HTML security report. No external fonts or assets."""
from __future__ import annotations

from html import escape as e
from typing import List, Tuple

from . import TOOL_NAME, VERSION
from .questions import SCOPE_QUESTION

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
.scope-banner{margin:0 0 14px;padding:16px 18px;border-radius:var(--radius);border:1px solid rgba(45,212,191,.28);
  background:linear-gradient(135deg,rgba(45,212,191,.12),rgba(56,189,248,.06))}
.scope-banner h3{margin:0 0 6px;font-size:15px}
.scope-banner p{margin:0;color:var(--muted);font-size:13px}
.scope-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.scope-col h3{margin:0;padding:12px 14px;font-size:13px;letter-spacing:.04em;text-transform:uppercase;
  border-bottom:1px solid var(--line)}
.scope-col.in h3{color:var(--pass);background:rgba(52,211,153,.08)}
.scope-col.out h3{color:var(--faint);background:rgba(100,116,139,.1)}
.scope-col .empty{padding:14px;color:var(--muted);font-size:13px}
.tag-in{background:rgba(52,211,153,.18);color:#86efac}
.tag-out{background:rgba(100,116,139,.25);color:#cbd5e1}
.glossary td{vertical-align:top;font-size:13px}
.glossary td:first-child{white-space:nowrap}
@media (max-width:860px){.scope-grid{grid-template-columns:1fr}}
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


def glossary_html(intro: str, rows: List[Tuple[str, str, str, str]]) -> str:
    """Term, meaning, calculation, and why it matters. Shared by every HTML report."""
    body = "".join(
        f"<tr><td><b>{e(term)}</b></td><td>{e(means)}</td><td>{e(calc)}</td><td>{e(why)}</td></tr>"
        for term, means, calc, why in rows)
    return ("<section class='section' id='glossary'><h2>How to read this report</h2>"
            f"<p class='sub' style='margin-top:0'>{e(intro)}</p>"
            "<div class='panel glossary' style='overflow-x:auto'><table><thead><tr>"
            "<th>Term</th><th>What it means</th><th>How it is calculated</th><th>Why it matters</th>"
            f"</tr></thead><tbody>{body}</tbody></table></div></section>")


def glossary_md(intro: str, rows: List[Tuple[str, str, str, str]]) -> List[str]:
    L = ["## How to read this report", "", intro, "",
         "| Term | What it means | How it is calculated | Why it matters |", "|---|---|---|---|"]
    for term, means, calc, why in rows:
        cells = [c.replace("|", "/") for c in (term, means, calc, why)]
        L.append("| " + " | ".join(cells) + " |")
    L.append("")
    return L


SCAN_GLOSSARY_INTRO = (
    "Read the outcome first. It is the decision. The risk scores explain how serious the findings are; "
    "they do not, by themselves, block a commit. The action on each finding does."
)

# Kept next to the formulas in policy.decide / score_findings. Severity weights: critical 40, high 15,
# medium 5, low 1, info 0. Finding bases: critical 90, high 70, medium 45, low 20, info 5.
SCAN_GLOSSARY: List[Tuple[str, str, str, str]] = [
    ("Outcome",
     "The decision for this scan.",
     "BLOCK COMMIT when any open finding's action is block. SECURITY REVIEW REQUIRED when one needs a person and nothing blocks. PASS WITH WARNINGS when the open items are warnings only. PASS when nothing open warns, needs review, or blocks.",
     "BLOCK COMMIT fails the commit hook. The other three outcomes allow the commit. A review or a warning is still something to read."),
    ("Action",
     "What this use case does about one finding: block, review, warn, or info.",
     "Starts from the severity at the chosen use case, then follows that finding's guardrail cell (Block, Warn, or Skip). Critical findings always block. A high-confidence hardcoded secret blocks. Confidence under 0.5 cannot block and becomes review. An AI finding without verified evidence cannot block.",
     "Action is the gate. A High finding can warn on an internal prototype and block for a customer."),
    ("Severity",
     "How bad the issue is if the match is real: critical, high, medium, low, or info.",
     "Repository score weights: critical 40, high 15, medium 5, low 1, info 0.",
     "Severity is the size of the issue. Action is what your use case does about it."),
    ("Repository risk score",
     "One number, 0 to 100, for the open findings this scan is gating.",
     "Add the severity weights of open findings whose action is not info. Multiply by 1 + (tier - 1) x 0.1. Cap at 100. One High finding at T3 is 15 x 1.2 = 18.",
     "This is the headline on the report. It grows with more, or more severe, gated findings and with a higher tier. Info and accepted findings are not in it."),
    ("Finding risk score",
     "A 0 to 100 rank for a single finding.",
     "Start from a severity base (critical 90, high 70, medium 45, low 20, info 5) times (0.6 + 0.4 x confidence). Add (tier - 1) x 2 and an exposure bonus: internal network +1, VPN +2, external access +4, public API +6, internet or multi-tenant +8. Add 5 when the finding is checklist G4 (model output is executed). Subtract 15 in test code. Findings that are not open are multiplied by 0.3. Cap at 0 to 100.",
     "Use it to order findings. The action, not this number, decides whether the commit is blocked."),
    ("Confidence",
     "How sure the rule is that the match is real, from 0 to 1.",
     "Each rule sets its own confidence. Below 0.5, a block is lowered to review.",
     "A low-confidence match still appears, and it will not fail the commit by itself."),
    ("Security tier",
     "T1 to T5. How widely this code is exposed, and therefore how much of the check catalog runs.",
     "Derived from distribution, exposure, and data classification. A group's tier must be at or below the project tier for that group to run. Critical findings are reported at every tier.",
     "A higher tier turns more check groups on. It does not hide a critical finding on a lower tier."),
    ("Use case",
     "Who will run this code: Internal Prototype, Internal Store, Limited Partner, Customer, or Open Source.",
     "You confirm it in the Security Review picker. It selects the Block, Warn, or Skip cell on each guardrail.",
     "The same finding can be skipped for a prototype and blocking for a customer."),
    ("In scope and out of scope",
     "In scope means this scan applied the check or guardrail, and it can block or warn. Out of scope means it was intentionally not applied.",
     "A full scan uses the tier and the use-case Skip cells. A targeted scan (for example Secrets) keeps only the guardrails those check groups evaluate. Everything else is listed as out of scope for this selection.",
     "Out of scope is not a pass. It is a check this review did not run."),
    ("Security debt",
     "0 to 100. Risk you have already accepted.",
     "Half the severity weight of baselined, suppressed, or open warn and info findings, capped at 100.",
     "Debt is leftover risk, not a new block."),
    ("Domain score",
     "The repository risk formula counted only inside one area, such as dependency, agent, MCP, or supply chain.",
     "Same weights and tier factor as the repository score, using only findings whose rule belongs to that domain.",
     "A high domain score shows where the gated findings sit, even when the headline score is moderate."),
]


def _badge(cls: str, text: str = None) -> str:
    return f'<span class="b {e(cls)}">{e(text or cls)}</span>'


def _outcome_color(outcome: str) -> str:
    return {"BLOCK_COMMIT": "var(--block)", "SECURITY_REVIEW_REQUIRED": "var(--review)",
            "PASS_WITH_WARNINGS": "var(--warn)", "PASS": "var(--pass)"}.get(outcome, "var(--info)")


def _scope_label(scope: str) -> Tuple[str, str]:
    for o in SCOPE_QUESTION["options"]:
        if o["id"] == scope:
            label = o.get("label") or scope
            # Prefer short name before an em/en dash in the picker label.
            for sep in (" — ", " - ", "–"):
                if sep in label:
                    label = label.split(sep, 1)[0].strip()
                    break
            return label, o.get("description") or ""
    return scope or "unknown", ""


def _check_rows(plan: list, only: list, tier: int) -> Tuple[list, list]:
    """Split check groups into applied vs not applied for this scan / use-case tier."""
    only_set = set(only or [])
    inn, out = [], []
    for g in plan:
        if only_set:
            applied = g["id"] in only_set
            why = "selected for this targeted scan" if applied else "not in this targeted scan (still available in a full scan)"
        else:
            applied = bool(g.get("enabled"))
            why = (f"required at security tier T{g['tier']} (this project is T{tier})"
                   if applied else f"starts at T{g['tier']}; not required for this use-case tier (T{tier})")
        row = (g.get("title") or g["id"], f"T{g['tier']}", why)
        (inn if applied else out).append(row)
    return inn, out


def _rules_in_focus(control: dict, only: list) -> bool:
    """A guardrail is in a targeted scan only when one of its rules belongs to a selected check group."""
    if not only:
        return True
    wanted = set(only)
    groups = control.get("check_groups")
    if groups is not None:
        return any(g in wanted for g in groups)
    from .tiers import group_of
    for rid in control.get("deterministic_rules") or []:
        group = group_of(rid)
        if group and group.get("id") in wanted:
            return True
    return False


def _control_rows(coverage: list, only: list = None) -> Tuple[list, list]:
    """Split guardrails by use-case policy and, for a targeted scan, by the selected check groups."""
    inn, out = [], []
    focus = ", ".join(only or []) or "this scan"
    for c in coverage or []:
        rule = (c.get("scope_rule") or "").strip()
        status = c.get("status") or ""
        if only and not _rules_in_focus(c, only):
            out.append((c["id"], c["title"], rule or "—",
                        f"not part of this targeted scan ({focus})"))
        elif status == "not-applicable":
            out.append((c["id"], c["title"], rule or "—", "not applicable to this project's artifact types"))
        elif rule.lower().startswith("skip"):
            out.append((c["id"], c["title"], rule or "Skip",
                        "Skip at this consumption scope — not gated for the chosen use case"))
        else:
            inn.append((c["id"], c["title"], rule or "—", status.replace("-", " ")))
    return inn, out


def _scope_tables(H: List[str], plan: list, only: list, tier: int, coverage: list, scope_id: str, scope_src: str) -> None:
    label, blurb = _scope_label(scope_id)
    confirmed = "confirmed choice" if scope_src == "config" else "auto-detected (confirm if wrong)"
    focus = (", ".join(only) if only else "full check set for this tier")
    H.append("<section class='section' id='scope'><h2>In scope vs out of scope</h2>")
    H.append("<div class='scope-banner'>")
    H.append(f"<h3>Use case: {e(label)} <code>{e(scope_id)}</code> · {e(confirmed)}</h3>")
    H.append(f"<p>{e(blurb)}. Security tier <b>T{tier}</b>. Scan focus: <code>{e(focus)}</code>. "
             "Only <b>in scope</b> checks can block or warn for this choice; out-of-scope items are listed so you know what was intentionally not applied.</p></div>")

    inn_g, out_g = _check_rows(plan, only, tier)
    H.append("<div class='scope-grid'>")
    for kind, rows, title in (("in", inn_g, "In scope — check groups applied"),
                              ("out", out_g, "Out of scope — check groups not applied")):
        H.append(f"<div class='panel scope-col {kind}'><h3>{e(title)}</h3>")
        if not rows:
            H.append("<div class='empty'>None</div></div>")
            continue
        H.append("<table><thead><tr><th>Group</th><th>Tier</th><th>Why</th></tr></thead><tbody>")
        H += [f"<tr><td>{e(a)}</td><td>{e(b)}</td><td>{e(c)}</td></tr>" for a, b, c in rows]
        H.append("</tbody></table></div>")
    H.append("</div>")

    inn_c, out_c = _control_rows(coverage, only)
    H.append("<div class='scope-grid' style='margin-top:12px'>")
    out_title = ("Out of scope — not part of this scan" if only
                 else "Out of scope — skipped / not applicable")
    for kind, rows, title in (("in", inn_c, "In scope — guardrails gated here"),
                              ("out", out_c, out_title)):
        H.append(f"<div class='panel scope-col {kind}'><h3>{e(title)}</h3>")
        if not rows:
            H.append("<div class='empty'>None</div></div>")
            continue
        H.append("<table><thead><tr><th>ID</th><th>Title</th><th>Rule</th><th>Why</th></tr></thead><tbody>")
        tag = "tag-in" if kind == "in" else "tag-out"
        H += [f"<tr><td><code>{e(a)}</code></td><td>{e(b)}</td>"
              f"<td><span class='b {tag}'>{e(c)}</span></td><td>{e(d)}</td></tr>" for a, b, c, d in rows]
        H.append("</tbody></table></div>")
    H.append("</div></section>")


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
        "<a href='#glossary'>How to read this report</a>"
        "<a href='#classification'>Classification</a><a href='#scope'>In / out of scope</a>"
        "<a href='#findings'>Findings</a><a href='#checklist'>Checklist</a>"
        + ("<a href='#actions'>Required actions</a>" if d.get("required_actions") else "") + "</nav>",
        glossary_html(SCAN_GLOSSARY_INTRO, SCAN_GLOSSARY),
    ]

    H.append("<section class='section' id='classification'><h2>Classification</h2><div class='panel'>")
    H.append("<table><thead><tr><th>Dimension</th><th>Value</th><th>Signals</th></tr></thead><tbody>")
    H += [f"<tr><td>{e(a)}</td><td><b>{e(b)}</b></td><td>{e(c)}</td></tr>" for a, b, c in class_rows]
    H.append("</tbody></table></div></section>")

    plan = scan.get("check_plan") or []
    tier = int((ctx.get("risk_tier") or {}).get("tier") or scan.get("security_tier") or 0)
    scope_src = (ctx.get("consumption_scope") or {}).get("source") or ""
    _scope_tables(H, plan, scan.get("only") or [], tier, report.get("controls_coverage") or [],
                  d.get("scope") or ctx.get("effective_scope") or "", scope_src)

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

    inn_c, out_c = _control_rows(report.get("controls_coverage") or [], scan.get("only") or [])
    H.append("<section class='section' id='checklist'><h2>Guardrail checklist</h2>")
    focus_note = (f" A targeted scan ({e(', '.join(scan.get('only') or []))}) lists only the guardrails those check groups evaluate as in scope."
                  if scan.get("only") else "")
    H.append("<p class='sub' style='margin-top:0'>Same split as above, kept here for a flat audit trail. "
             f"Rule column is the policy cell for your chosen consumption scope.{focus_note}</p>")
    H.append("<div class='panel' style='margin-bottom:12px'><table><thead><tr>"
             "<th>Scope</th><th>Check</th><th>Title</th><th>Rule at scope</th><th>Status</th></tr></thead><tbody>")
    for a, b, c, dwhy in inn_c:
        H.append(f"<tr><td><span class='b tag-in'>In</span></td><td><code>{e(a)}</code></td>"
                 f"<td>{e(b)}</td><td>{e(c)}</td><td>{e(dwhy)}</td></tr>")
    for a, b, c, dwhy in out_c:
        H.append(f"<tr><td><span class='b tag-out'>Out</span></td><td><code>{e(a)}</code></td>"
                 f"<td>{e(b)}</td><td>{e(c)}</td><td>{e(dwhy)}</td></tr>")
    H.append("</tbody></table></div></section>")
    H.append(f"<p class='foot'>Generated by {e(TOOL_NAME)} {e(VERSION)}. Secrets are redacted. "
             f"For a PDF, run <code>scan --pdf</code>.</p></div></body></html>")
    return "\n".join(H)
