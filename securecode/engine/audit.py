"""Hash-chained, append-only audit log (tamper-evident). Stores metadata + fingerprints only, never raw code or secrets."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

GENESIS = "0" * 64


def _last_hash(path: Path) -> str:
    if not path.exists():
        return GENESIS
    last = GENESIS
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    last = json.loads(line).get("entry_hash", last)
                except ValueError:
                    continue
    return last


def append(out: Path, event: str, report: dict) -> dict:
    path = out / "audit" / "audit-log.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "event": event,
        "scan_id": report["scan"]["id"],
        "timestamp": report["scan"]["started"],
        "tool_version": report["tool"]["version"],
        "ruleset": f"{report['tool']['ruleset_version']}#{report['tool']['ruleset_digest']}",
        "repository": {k: report["repository"].get(k) for k in ("name", "remote", "branch", "head_commit", "developer")},
        "mode": report["scan"]["mode"],
        "scope": report["decision"]["scope"],
        "outcome": report["decision"]["outcome"],
        "risk_score": report["risk_summary"]["repository_risk_score"],
        "findings": [{"id": f["finding_id"], "rule": f["rule"]["id"], "sev": f["severity"], "action": f["policy"]["action"],
                      "file": f["file"], "line": f["line"], "fp": f["fingerprint"], "src": f["detection_source"]} for f in report["findings"]],
        "suppressed": [{"id": f["finding_id"], "rule": f["rule"]["id"], "status": f["status"], "reason": f.get("suppression_reason")}
                       for f in report["suppressed_or_baselined"]],
        "prev_hash": _last_hash(path),
    }
    entry["entry_hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return {"path": str(path), "entry_hash": entry["entry_hash"]}


def verify(out: Path) -> dict:
    path = out / "audit" / "audit-log.jsonl"
    if not path.exists():
        return {"ok": True, "entries": 0}
    prev, n = GENESIS, 0
    with open(path, "r", encoding="utf-8") as fh:
        for n, line in enumerate((l for l in fh if l.strip()), 1):
            e = json.loads(line)
            h = e.pop("entry_hash")
            if e.get("prev_hash") != prev or hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest() != h:
                return {"ok": False, "entries": n, "broken_at": n}
            prev = h
    return {"ok": True, "entries": n}
