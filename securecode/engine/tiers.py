"""FR-201 dynamic check selection: keep only findings from check groups enabled for the repository's security tier."""
from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Dict, List, Optional, Tuple

from .config import load_policy
from .util import SEV_RANK

_DATA: Optional[dict] = None


def data() -> dict:
    global _DATA
    if _DATA is None:
        _DATA = load_policy("tiers.json") or {"groups": [], "default_tier": 2}
    return _DATA


def group_of(rule_id: str) -> Optional[dict]:
    for g in data()["groups"]:
        if any(fnmatchcase(rule_id, p) for p in g["rules"]):
            return g
    return None


def plan(tier: int) -> List[dict]:
    """Every group with its run status for this tier (for reports and the brief)."""
    return [{"id": g["id"], "title": g["title"], "tier": g["tier"], "enabled": g["tier"] <= tier, "ai_agent": g.get("ai_agent")}
            for g in data()["groups"]]


def resolve(names: List[str]) -> List[str]:
    """Map --only names (group IDs or aliases such as 'secrets', 'deps', 'mcp') to group IDs."""
    ids = {g["id"] for g in data()["groups"]}
    aliases = data().get("aliases", {})
    out, unknown = [], []
    for n in names:
        for part in str(n).lower().replace(" ", ",").split(","):
            if not part:
                continue
            got = aliases.get(part) or ([part] if part in ids else [part.replace("-", "_")] if part.replace("-", "_") in ids else None)
            if got:
                out += [x for x in got if x not in out]
            else:
                unknown.append(part)
    if unknown:
        raise ValueError(f"unknown check group(s): {', '.join(unknown)}. Choose from: {', '.join(sorted(set(aliases) | ids))}")
    return out


def select(findings: List[dict], tier: int, only: Optional[List[str]] = None) -> Tuple[List[dict], Dict[str, int]]:
    """Keep findings for the tier; with `only`, keep exactly those groups (any tier). Critical findings always stay."""
    floor = SEV_RANK.get(data().get("safety_floor_severity", "critical"), 4)
    default = int(data().get("default_tier", 2))
    kept, skipped = [], {}
    for f in findings:
        g = group_of(f["rule_id"])
        need = g["tier"] if g else default
        wanted = ((g["id"] if g else "other") in only) if only else need <= tier
        if wanted:
            f["check_group"] = g["id"] if g else "other"
            kept.append(f)
        elif SEV_RANK.get(f["severity"], 0) >= floor:
            f["check_group"] = (g["id"] if g else "other") + " (safety floor)"
            kept.append(f)
        else:
            key = g["id"] if g else "other"
            skipped[key] = skipped.get(key, 0) + 1
    return kept, skipped
