"""Deterministic multi-agent pipeline. Each stage maps to one agent in skill/agents/; the LLM halves only run on the brief."""
from __future__ import annotations

import re
import time
import uuid
from pathlib import Path
from typing import List, Optional

from . import (aichecks, audit, compliance, context, deps, files, gitinfo, policy, publishing, remediation, report, rules, scanner,
               secrets, tiers, traceability)
from .config import load_config, out_dir
from .util import read_json, truncate, write_json

ENTRY = re.compile(
    r"(@(?:app|router|bp|api)\.(?:get|post|put|patch|delete|route)\(|\b(?:app|router)\.(?:get|post|put|patch|delete|all)\s*\(\s*['\"]|"
    r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping|\[Http(?:Get|Post|Put|Delete|Patch)|http\.HandleFunc\(|@mcp\.tool|server\.tool\s*\(|"
    r"@tool\b|@function_tool|registerTool\(|def lambda_handler|module\.exports\.handler|@app\.(?:function_name|route)|func\s+\w+Handler\()"
)


SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CWE_FAMILY = {"CWE-95": "CWE-94", "CWE-259": "CWE-798", "CWE-321": "CWE-798", "CWE-1392": "CWE-798"}


def _dedupe(findings: List[dict]) -> List[dict]:
    """One finding per (file, line, weakness): keep the most severe/confident, remember the other rule IDs."""
    best = {}
    order = []
    for f in findings:
        weakness = "Secrets" if f["category"] == "Secrets" else CWE_FAMILY.get(f.get("cwe"), f.get("cwe")) or f["rule_id"]
        key = (f["file"], f["line"], weakness)
        cur = best.get(key)
        if cur is None:
            best[key] = f
            order.append(key)
            continue
        a = (SEV_ORDER[f["severity"]], f.get("confidence", 0))
        b = (SEV_ORDER[cur["severity"]], cur.get("confidence", 0))
        keep, drop = (f, cur) if a > b else (cur, f)
        keep.setdefault("also_matched", []).append(drop["rule_id"])
        keep["checklist"] = sorted(set(keep.get("checklist", [])) | set(drop.get("checklist", [])))
        best[key] = keep
    return [best[k] for k in order]


def _sanitize(findings: List[dict]) -> None:
    """Never echo invisible/bidi characters into reports or terminals."""
    show = lambda s: aichecks.HIDDEN.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", s) if isinstance(s, str) else s
    for f in findings:
        f["snippet"] = show(f.get("snippet", ""))
        f["matched"] = show(f.get("matched", ""))
        f["context"] = [show(c) for c in f.get("context", [])]


def _entry_points(targets) -> List[str]:
    eps = []
    for t in targets:
        if not t.lines:
            continue
        for i, line in enumerate(t.lines, 1):
            if t.changed is not None and i not in t.changed:
                continue
            if ENTRY.search(line):
                eps.append(f"{t.rel}:{i} {truncate(line.strip(), 60)}")
                if len(eps) >= 20:
                    return eps
    return eps


def _finalize(repo: Path, cfg: dict, ctx: dict, meta: dict, findings: List[dict], scan: dict, ruleset, ci: bool,
              notes: List[str], formats: List[str], event: str, ai_reviewed: Optional[List[str]] = None) -> dict:
    out = out_dir(repo)
    policy.assign_actions(findings, ctx, cfg, repo, ci)
    remediation.enrich(findings, cfg)
    decision = policy.decide(findings, ctx, cfg, ci)
    cov = policy.coverage(findings, ctx, ruleset, ci, ai_reviewed or [])
    rep = report.build(scan, meta, ctx, decision, findings, cov, ruleset, notes)
    paths = report.write_all(rep, out, cfg, formats)
    write_json(out / "raw-findings.json", {"scan": scan, "findings": findings})
    rep["audit"] = audit.append(out, event, rep)
    write_json(out / "scg-report.json", rep)
    rep["_paths"] = paths
    return rep


def run_scan(repo: Path, mode: str = "staged", ci: bool = False, online: Optional[bool] = None, paths: Optional[List[str]] = None,
             refresh_context: bool = False, formats: Optional[List[str]] = None, only: Optional[List[str]] = None,
             external_tools: Optional[List[str]] = None, sarif_in: Optional[List[str]] = None) -> dict:
    t0 = time.time()
    repo = repo.resolve()
    cfg = load_config(repo)
    online = cfg.get("online", False) if online is None else online
    formats = formats or ["json", "md", "sarif", "html"]
    git_ok = gitinfo.is_repo(repo)
    if not git_ok and mode in ("staged", "changed"):
        mode = "all"
    out = out_dir(repo)
    meta = gitinfo.metadata(repo) if git_ok else {"name": repo.name, "branch": "n/a", "head_commit": None, "developer": "unknown", "path": str(repo)}

    # 1. Repository Context Agent
    ctx = context.detect(repo, cfg, out, git_ok, refresh=refresh_context)
    # targets
    targets = files.collect(repo, mode, cfg, git_ok, paths)
    ruleset = rules.load()
    scanner.register_secret_rules(ruleset)
    full = mode in ("all", "paths")

    # 2. Secret Detection + core/infra/AI rule packs (single pass over files)
    findings = scanner.scan(targets, ruleset, ctx)
    findings += secrets.scan(targets, findings)
    # 3. Dependency Risk Agent
    dep_findings, notes = deps.scan(repo, targets, cfg, online)
    findings += dep_findings
    # AI/agent/MCP structural checks (feeds Threat Modeling + Compliance)
    findings += aichecks.scan(repo, targets, ctx, cfg, full)
    ext_tools = list(external_tools if external_tools is not None else cfg.get("external_tools", []))
    if ext_tools or sarif_in:
        from . import external
        ext, ext_notes = external.run(repo, targets, cfg, ext_tools, sarif_in or [], full)
        findings += ext
        notes = list(notes) + ext_notes
    tier = ctx["risk_tier"]["tier"]
    groups = tiers.resolve(only) if only else None
    pub_groups = {g["id"] for g in tiers.data()["groups"] if any(r.startswith("SCG-PUB-") for r in g["rules"])}
    if tier >= 5 or pub_groups & set(groups or []):
        findings += publishing.scan(repo, targets, ctx, context._list_files(repo, git_ok, cfg), full)
    findings = _dedupe(findings)
    findings, tier_skipped = tiers.select(findings, tier, groups)
    notes = list(notes)
    if groups:
        notes.append(f"Targeted scan (only: {', '.join(groups)}). Not a commit clearance; the commit hook and CI always run the full set.")
    _sanitize(findings)
    # 4. Traceability & Audit Agent  5. Compliance Agent
    traceability.enrich(findings, repo, meta, mode, targets, git_ok)
    compliance.enrich(findings)

    scan = {
        "id": str(uuid.uuid4()),
        "mode": mode + (" (ci)" if ci else ""),
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0)),
        "duration_ms": 0,
        "files_scanned": sum(1 for t in targets if t.text is not None),
        "files_skipped_binary_or_large": sum(1 for t in targets if t.binary),
        "online": bool(online),
        "entry_points": _entry_points(targets),
        "security_tier": tier,
        "check_plan": tiers.plan(tier),
        "findings_skipped_by_tier": tier_skipped,
        "only": groups,
    }
    if not targets:
        notes.append("No files in scope (nothing staged/changed?). Use --all for a full scan.")
    rep = _finalize(repo, cfg, ctx, meta, findings, scan, ruleset, ci, notes, formats, "scan")
    rep["scan"]["duration_ms"] = int((time.time() - t0) * 1000)
    write_json(out / "scg-report.json", {k: v for k, v in rep.items() if k != "_paths"})
    return rep


AI_ALLOWED_REMEDIATION = {"executive_explanation", "technical_explanation", "explanation", "secure_code", "developer_instructions",
                          "validation_steps", "unit_tests", "security_test_cases", "regression_test_cases"}


def _verify_evidence(repo: Path, rel: str, line: int, code: str) -> bool:
    fp = (repo / rel)
    try:
        lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    probe = re.sub(r"\s+", " ", (code or "").strip().splitlines()[0] if code and code.strip() else "").strip()
    if not probe or len(probe) < 6:
        return False
    lo, hi = max(0, line - 4), min(len(lines), line + 3)
    window = re.sub(r"\s+", " ", " ".join(lines[lo:hi]))
    return probe[:120] in window


def merge(repo: Path, ai_path: Optional[Path] = None, ci: bool = False) -> dict:
    """Fold AI agent output into the last deterministic scan. AI may ADD findings/evidence/fixes, never remove or downgrade."""
    repo = repo.resolve()
    cfg = load_config(repo)
    out = out_dir(repo)
    raw = read_json(out / "raw-findings.json")
    if not raw:
        raise SystemExit("No previous scan found. Run `scg.py scan` first.")
    ai = read_json(ai_path or (out / "ai-findings.json"), {}) or {}
    git_ok = gitinfo.is_repo(repo)
    meta = gitinfo.metadata(repo) if git_ok else {"name": repo.name, "branch": "n/a", "head_commit": None, "developer": "unknown"}
    ctx = context.detect(repo, cfg, out, git_ok)
    ruleset = rules.load()
    scanner.register_secret_rules(ruleset)
    findings = raw["findings"]
    for f in findings:
        f.pop("policy", None)
        f.pop("remediation", None)
    by_id = {f["finding_id"]: f for f in findings}
    notes = []

    new = []
    for i, a in enumerate(ai.get("findings", [])):
        rel, line = str(a.get("file", "")).replace("\\", "/"), int(a.get("line") or 0)
        if not rel or not (repo / rel).is_file():
            notes.append(f"AI finding #{i} rejected: file '{rel}' does not exist")
            continue
        code = (a.get("evidence") or {}).get("vulnerable_code", "")
        verified = _verify_evidence(repo, rel, line, code)
        sev = str(a.get("severity", "medium")).lower()
        sev = sev if sev in ("critical", "high", "medium", "low") else "medium"
        f = {
            "rule_id": "AI-" + re.sub(r"[^A-Z0-9\-]", "", str(a.get("rule_id", "REVIEW")).upper().replace("AI-", ""))[:24],
            "rule_pack": f"agent:{a.get('agent', 'unknown')}", "rule_version": "ai", "title": truncate(str(a.get("title", "AI finding")), 140),
            "category": a.get("category", "Authorization"), "severity": sev,
            "confidence": min(float(a.get("confidence", 0.5)), 0.9 if verified else 0.4),
            "classification": a.get("classification", "POSSIBLE") if verified else "POSSIBLE",
            "file": rel, "line": line, "column": 1, "language": "", "snippet": scanner.redact_text(truncate(code, 300)), "matched": "",
            "context": [], "message": truncate(str((a.get("evidence") or {}).get("detection_reason", "")), 600),
            "detection_logic": f"AI reasoning ({a.get('agent', 'agent')}); evidence {'verified at file:line' if verified else 'NOT verified'}",
            "detection_source": "ai", "evidence_verified": verified,
            "checklist": [c for c in a.get("checklist", []) if isinstance(c, str)], "cwe": a.get("cwe", ""), "owasp": a.get("owasp", ""),
            "owasp_llm": a.get("owasp_llm", ""), "tags": ["ai-reasoning"], "max_action": None, "in_test_code": False,
            "status": "open", "suppression_reason": None, "threat_model": a.get("threat_model"), "exploitability": a.get("exploitability"),
            "fix": {"summary": (a.get("remediation") or {}).get("explanation", ""), "secure_code": {"": (a.get("remediation") or {}).get("secure_code", "")},
                    "validation": (a.get("remediation") or {}).get("validation_steps")},
        }
        new.append(f)
    targets = files.collect(repo, "paths", cfg, git_ok, sorted({f["file"] for f in new})) if new else []
    traceability.enrich(new, repo, meta, "changed", targets, git_ok)
    compliance.enrich(new)
    findings = [f for f in findings if f.get("detection_source") != "ai"] + new
    traceability.assign_ids(findings)

    for fid, tm in (ai.get("threat_models") or {}).items():
        if fid in by_id:
            by_id[fid]["threat_model"] = tm
    triage = ai.get("triage") or {}
    for fid, t in triage.items():
        if fid in by_id:
            by_id[fid]["ai_triage"] = t  # recorded only; humans suppress with scg-ignore

    scan = dict(raw["scan"])
    scan["id"] = str(uuid.uuid4())
    scan["started"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    scan["mode"] = scan["mode"] + " + ai-merge"
    rep = _finalize(repo, cfg, ctx, meta, findings, scan, ruleset, ci, notes, ["json", "md", "sarif", "html"], "merge",
                    ai_reviewed=ai.get("controls_reviewed", []))
    rem = ai.get("remediations") or {}
    if rem:
        current = {f["finding_id"]: f for f in rep["findings"]}
        for fid, r in rem.items():
            if fid in current and isinstance(r, dict):
                current[fid]["remediation"].update({k: v for k, v in r.items() if k in AI_ALLOWED_REMEDIATION})
                current[fid]["remediation"]["ai_enrichment"] = "done"
        write_json(out / "scg-report.json", {k: v for k, v in rep.items() if k != "_paths"})
        (out / "scg-report.md").write_text(report.markdown(rep), encoding="utf-8")
        (out / "scg-report.html").write_text(report.html(rep), encoding="utf-8")
    return rep
