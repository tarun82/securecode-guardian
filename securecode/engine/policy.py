"""Policy Decision Agent - deliberately 100% deterministic code (Guidelines Law 1: prompts are not security boundaries).
AI agents can add evidence, never relax a decision."""
from __future__ import annotations

import re
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Dict, List

from .compliance import checklist
from .context import applicability_keys, scope_column
from .util import SEV_RANK, read_json

ACTION_RANK = {"info": 0, "warn": 1, "review": 2, "block": 3}
DEFAULT_ACTION = {
    "internal-proto": {"critical": "block", "high": "warn", "medium": "warn", "low": "info", "info": "info"},
    "internal-store": {"critical": "block", "high": "block", "medium": "warn", "low": "info", "info": "info"},
    "limited-partner": {"critical": "block", "high": "block", "medium": "warn", "low": "info", "info": "info"},
    "customer": {"critical": "block", "high": "block", "medium": "warn", "low": "info", "info": "info"},
    "open-source": {"critical": "block", "high": "block", "medium": "warn", "low": "info", "info": "info"},
}
WEIGHT = {"critical": 40, "high": 15, "medium": 5, "low": 1, "info": 0}
BASE_RISK = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 5}
DOMAINS = {
    "dependency": ["SCG-DEP-*"],
    "third_party": ["SCG-DEP-*", "SCG-CTR-001", "SCG-CTR-004", "SCG-CTR-007", "SCG-CI-003", "SCG-AI-006", "SCG-AI-E5-*", "SCG-AI-E1-REGISTRY", "SCG-PUB-*"],
    "agent": ["SCG-AI-0*", "SCG-AI-A5-*", "SCG-AI-TRIFECTA", "SCG-AI-B6-*", "AI-*"],
    "mcp": ["SCG-AI-E*", "SCG-AI-C1-MCPSECRET"],
    "supply_chain": ["SCG-DEP-*", "SCG-CTR-001", "SCG-CTR-004", "SCG-CTR-007", "SCG-CI-*", "SCG-AI-004", "SCG-AI-005", "SCG-AI-006", "SCG-AI-E5-*", "SCG-PUB-*"],
}
EXPOSURE_BONUS = {"Multi-Tenant": 8, "Internet Accessible": 8, "Public API": 6, "External Access": 4, "VPN Access": 2, "Internal Network": 1}


def score_findings(findings: List[dict], ctx: dict) -> None:
    """Per-finding risk score 0-100 (FR-800): severity x confidence, adjusted for tier, exposure and LLM reachability."""
    tier = ctx.get("risk_tier", {}).get("tier", 1)
    exposure = EXPOSURE_BONUS.get((ctx.get("exposure_level") or {}).get("value"), 0)
    for f in findings:
        s = BASE_RISK.get(f["severity"], 20) * (0.6 + 0.4 * float(f.get("confidence", 0.5)))
        s += (tier - 1) * 2 + exposure
        if "G4" in f.get("checklist", []):
            s += 5
        if f.get("in_test_code"):
            s -= 15
        if f.get("status") != "open":
            s *= 0.3
        f["risk_score"] = max(0, min(100, round(s)))
OUTCOME_EXIT = {"PASS": 0, "PASS_WITH_WARNINGS": 0, "SECURITY_REVIEW_REQUIRED": 0, "BLOCK_COMMIT": 1}


def parse_cell(cell: str, ci: bool) -> (str, str):
    m = re.match(r"^\s*(\w+)\s*(?:\(([^)]*)\))?", cell or "Skip")
    base, qual = m.group(1).lower(), (m.group(2) or "").strip().lower()
    if base == "block":
        if qual in ("", "unicode"):
            return "block", "enforced locally"
        if qual == "ci":
            return ("block", "enforced in CI") if ci else ("warn", "blocks in CI / PR gate")
        if qual == "attest":
            return "review", "requires attestation before delivery"
        return "warn", f"enforced at {qual} layer; fix in code where possible"
    if base == "warn":
        return "warn", qual or ""
    return "info", f"{base}{' (' + qual + ')' if qual else ''}: not gated at this scope"


def load_baseline(repo: Path) -> Dict[str, dict]:
    data = read_json(repo / ".securecode" / "baseline.json", {}) or {}
    return data.get("fingerprints", {})


def assign_actions(findings: List[dict], ctx: dict, cfg: dict, repo: Path, ci: bool) -> None:
    scope = ctx["effective_scope"]
    col = scope_column(scope)
    app_keys = applicability_keys(ctx)
    checks = checklist()
    baseline = load_baseline(repo)

    for f in findings:
        reasons = []
        if f["status"] == "suppressed":
            f["policy"] = {"action": "info", "reasons": [f"suppressed inline: {f.get('suppression_reason')}"], "scope": scope}
            continue
        if f.get("fingerprint") in baseline and f["category"] != "Secrets":
            f["status"] = "baselined"
            f["policy"] = {"action": "info", "reasons": ["accepted in .securecode/baseline.json"], "scope": scope}
            continue

        action = DEFAULT_ACTION[scope].get(f["severity"], "warn")
        reasons.append(f"severity {f['severity']} at scope {scope} -> {action}")
        applicable_refs = []
        for cid in f.get("checklist", []):
            chk = checks.get(cid)
            if not chk:
                continue
            if app_keys and not any(chk["applies"].get(k) for k in app_keys):
                reasons.append(f"{cid} not applicable to artifact {'/'.join(app_keys)}")
                continue
            a, why = parse_cell(chk["scope"][col], ci or bool(cfg.get("enforce_ci_blocks_locally")))
            applicable_refs.append((cid, a, why))
        if applicable_refs:
            cid, a, why = max(applicable_refs, key=lambda x: ACTION_RANK[x[1]])
            action = a
            reasons.append(f"checklist {cid} [{chk_cell(checks, cid, col)}] -> {a} ({why})")
        elif f.get("checklist") and not applicable_refs and f["severity"] not in ("critical",):
            action = min(action, "warn", key=lambda x: ACTION_RANK[x])

        if f["severity"] == "critical" and action != "block":
            action = "block"
            reasons.append("critical severity floor -> block")
        if f["category"] == "Secrets" and f["severity"] in ("critical", "high") and f.get("confidence", 0) >= 0.6:
            if action != "block":
                reasons.append("hardcoded secret floor -> block")
            action = "block"
        if f.get("max_action") and ACTION_RANK[action] > ACTION_RANK[f["max_action"]]:
            action = f["max_action"]
            reasons.append(f"rule caps action at {action}")
        if f.get("in_test_code") and action == "block" and f["category"] != "Secrets":
            action = "warn"
            reasons.append("in test code -> warn")
        if action == "block" and f.get("confidence", 1) < 0.5:
            action = "review"
            reasons.append(f"confidence {f.get('confidence')} < 0.5 -> human review")
        if f.get("detection_source") == "ai" and not f.get("evidence_verified", False):
            action = "review" if ACTION_RANK[action] >= ACTION_RANK["review"] else action
            reasons.append("AI finding without verified evidence -> cannot block")
        f["policy"] = {"action": action, "reasons": reasons, "scope": scope}


def decide(findings: List[dict], ctx: dict, cfg: dict, ci: bool) -> dict:
    scope = ctx["effective_scope"]
    open_f = [f for f in findings if f["status"] == "open"]
    counts = {s: sum(1 for f in open_f if f["severity"] == s) for s in WEIGHT}
    by_action = {a: sum(1 for f in open_f if f["policy"]["action"] == a) for a in ACTION_RANK}

    extra_block = []
    if scope == "internal-proto":
        highs = [f for f in open_f if f["severity"] == "high" and f["policy"]["action"] == "warn"]
        if len(highs) > int(cfg.get("high_threshold_internal_proto", 3)):
            for f in highs:
                f["policy"]["action"] = "block"
                f["policy"]["reasons"].append("high-finding threshold exceeded -> block")
            extra_block.append(f"{len(highs)} High findings exceed threshold {cfg.get('high_threshold_internal_proto', 3)}")
            by_action = {a: sum(1 for f in open_f if f["policy"]["action"] == a) for a in ACTION_RANK}

    blocking = [f for f in open_f if f["policy"]["action"] == "block"]
    review = [f for f in open_f if f["policy"]["action"] == "review"]
    warns = [f for f in open_f if f["policy"]["action"] == "warn"]
    if blocking:
        outcome = "BLOCK_COMMIT"
    elif review:
        outcome = "SECURITY_REVIEW_REQUIRED"
    elif warns:
        outcome = "PASS_WITH_WARNINGS"
    else:
        outcome = "PASS"

    tier = ctx.get("risk_tier", {}).get("tier", 1)
    score_findings(findings, ctx)
    gating = [f for f in open_f if f["policy"]["action"] != "info"]
    tier_factor = 1 + (tier - 1) * 0.1
    risk_score = min(100, round(sum(WEIGHT[f["severity"]] for f in gating) * tier_factor))
    domain_scores = {}
    for name, pats in DOMAINS.items():
        hit = [f for f in gating if any(fnmatchcase(f["rule_id"], p) for p in pats)]
        domain_scores[name] = {"score": min(100, round(sum(WEIGHT[f["severity"]] for f in hit) * tier_factor)), "findings": len(hit)}
    debt = [f for f in findings if f["status"] in ("baselined", "suppressed") or (f["status"] == "open" and f["policy"]["action"] in ("warn", "info"))]
    debt_index = min(100, round(sum(WEIGHT[f["severity"]] for f in debt) * 0.5))

    required, violations = [], set()
    for f in blocking + review:
        step = f["remediation"]["explanation"] if f.get("remediation") else f.get("message", "")
        required.append(f"{f['finding_id']} ({f['file']}:{f['line']}): {step}")
        for c in f.get("checklist", []):
            violations.add(c)
        if f["category"] == "Secrets":
            required.append(f"{f['finding_id']}: ROTATE/REVOKE the exposed credential - deleting it from code is not sufficient.")
    exit_code = OUTCOME_EXIT[outcome]
    if outcome == "SECURITY_REVIEW_REQUIRED" and cfg.get("block_on_review"):
        exit_code = 1

    justification = {
        "BLOCK_COMMIT": f"{len(blocking)} finding(s) violate blocking policy for scope '{scope}'." + (" " + "; ".join(extra_block) if extra_block else ""),
        "SECURITY_REVIEW_REQUIRED": f"{len(review)} finding(s) need human security review (low confidence, attestation, or unverified AI evidence).",
        "PASS_WITH_WARNINGS": f"No blocking issues; {len(warns)} warning(s) should be fixed or tracked.",
        "PASS": "No open findings at or above the gating threshold for this scope.",
    }[outcome]
    return {
        "outcome": outcome,
        "deployment_risk_level": {"BLOCK_COMMIT": "BLOCK COMMIT", "SECURITY_REVIEW_REQUIRED": "FAIL",
                                  "PASS_WITH_WARNINGS": "PASS WITH WARNINGS", "PASS": "PASS"}[outcome],
        "exit_code": exit_code,
        "scope": scope,
        "mode": "ci" if ci else "local",
        "blocking_findings": [f["finding_id"] for f in blocking],
        "review_findings": [f["finding_id"] for f in review],
        "justification": justification,
        "required_actions": required[:40],
        "policy_violations": sorted(violations),
        "risk_summary": {
            "by_severity": counts, "by_action": by_action, "open": len(open_f),
            "suppressed": sum(1 for f in findings if f["status"] == "suppressed"),
            "baselined": sum(1 for f in findings if f["status"] == "baselined"),
            "repository_risk_score": risk_score, "security_debt_index": debt_index,
            "dependency_risk_score": domain_scores["dependency"]["score"],
            "third_party_risk_score": domain_scores["third_party"]["score"],
            "agent_risk_score": domain_scores["agent"]["score"],
            "mcp_risk_score": domain_scores["mcp"]["score"],
            "supply_chain_risk_score": domain_scores["supply_chain"]["score"],
            "domain_scores": domain_scores,
            "risk_tier": ctx.get("risk_tier"),
        },
    }


def chk_cell(checks: dict, cid: str, col: str) -> str:
    return checks.get(cid, {}).get("scope", {}).get(col, "")


def coverage(findings: List[dict], ctx: dict, ruleset, ci: bool, ai_reviewed: List[str]) -> List[dict]:
    checks = checklist()
    app_keys = applicability_keys(ctx)
    col = scope_column(ctx["effective_scope"])
    rule_refs: Dict[str, List[str]] = {}
    for r in ruleset.rules:
        for c in r.checklist:
            rule_refs.setdefault(c, []).append(r.id)
    by_check: Dict[str, List[str]] = {}
    for f in findings:
        if f["status"] != "open":
            continue
        for c in f.get("checklist", []):
            by_check.setdefault(c, []).append(f["finding_id"])
    from .tiers import group_of
    rows = []
    for cid, chk in checks.items():
        applicable = (not app_keys) or any(chk["applies"].get(k) for k in app_keys)
        action, why = parse_cell(chk["scope"][col], ci)
        if not applicable:
            status = "not-applicable"
        elif cid in by_check:
            status = "finding"
        elif chk["enforcement"] == "external":
            status = "external-attestation" if action != "info" else "not-gated"
        elif action == "info":
            status = "not-gated"
        elif chk["enforcement"] == "hybrid" and chk.get("agent") and cid not in ai_reviewed:
            status = "pass-deterministic; ai-review-pending"
        else:
            status = "pass"
        groups = []
        for rid in rule_refs.get(cid, []):
            group = group_of(rid)
            if group and group["id"] not in groups:
                groups.append(group["id"])
        rows.append({"id": cid, "title": chk["title"], "domain": chk["domain"], "scope_rule": chk["scope"][col],
                     "action_here": action, "enforcement": chk["enforcement"], "status": status,
                     "findings": by_check.get(cid, [])[:10], "deterministic_rules": rule_refs.get(cid, [])[:10],
                     "check_groups": groups,
                     "agent": chk.get("agent"), "note": chk.get("note", "")})
    return rows
