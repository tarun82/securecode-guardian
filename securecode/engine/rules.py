from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .config import KIT_DIR, LOCAL_DIR, overlay
from .util import lang_matches, sha256_text

VALID_SEV = {"critical", "high", "medium", "low", "info"}
VALID_CLASS = {"VERIFIED", "POSSIBLE", "BEST_PRACTICE"}


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: str
    pattern: Optional[re.Pattern]
    languages: List[str]
    raw: dict
    confidence: float = 0.8
    classification: str = "VERIFIED"
    rtype: str = "line"
    paths: List[str] = field(default_factory=list)
    exclude_paths: List[str] = field(default_factory=list)
    exclude: Optional[re.Pattern] = None
    file_requires: Optional[re.Pattern] = None
    file_excludes: Optional[re.Pattern] = None
    include_comments: bool = False
    secret_group: Optional[str] = None
    checklist: List[str] = field(default_factory=list)
    escalate: Optional[dict] = None
    max_action: Optional[str] = None
    pack: str = ""

    def applies_to_lang(self, lang: str) -> bool:
        return lang_matches(self.languages, lang)

    @property
    def detection_logic(self) -> str:
        return self.raw.get("detection") or {
            "line": f"Line regex match ({self.pack}/{self.id})",
            "multiline": f"Multi-line regex match ({self.pack}/{self.id})",
            "absent": f"Required safeguard pattern absent from file ({self.pack}/{self.id})",
        }[self.rtype]


def _compile(expr: Optional[str], rule_id: str, key: str) -> Optional[re.Pattern]:
    if not expr:
        return None
    try:
        return re.compile(expr, re.MULTILINE)
    except re.error as exc:
        raise ValueError(f"Rule {rule_id}: invalid regex in '{key}': {exc}") from exc


def _build(raw: dict, pack: str) -> Rule:
    rid = raw["id"]
    sev = raw.get("severity", "medium")
    if sev not in VALID_SEV:
        raise ValueError(f"Rule {rid}: invalid severity {sev}")
    cls = raw.get("classification", "VERIFIED")
    if cls not in VALID_CLASS:
        raise ValueError(f"Rule {rid}: invalid classification {cls}")
    esc = raw.get("escalate")
    if esc:
        esc = dict(esc)
        esc["_re"] = _compile(esc.get("file_requires"), rid, "escalate.file_requires")
    return Rule(
        id=rid, title=raw["title"], category=raw["category"], severity=sev,
        pattern=_compile(raw.get("pattern"), rid, "pattern"),
        languages=raw.get("languages", ["code"]), raw=raw,
        confidence=float(raw.get("confidence", 0.8)), classification=cls,
        rtype=raw.get("type", "line"), paths=raw.get("paths", []), exclude_paths=raw.get("exclude_paths", []),
        exclude=_compile(raw.get("exclude"), rid, "exclude"),
        file_requires=_compile(raw.get("file_requires"), rid, "file_requires"),
        file_excludes=_compile(raw.get("file_excludes"), rid, "file_excludes"),
        include_comments=bool(raw.get("include_comments", False)), secret_group=raw.get("secret_group"),
        checklist=raw.get("checklist") or ["B5"], escalate=esc, max_action=raw.get("max_action"), pack=pack,
    )


@dataclass
class RuleSet:
    rules: List[Rule]
    by_id: Dict[str, Rule]
    version: str
    digest: str

    def for_lang(self, lang: str) -> List[Rule]:
        return [r for r in self.rules if r.applies_to_lang(lang)]


_CACHE: Dict[str, RuleSet] = {}


def load(rules_dir: Optional[Path] = None) -> RuleSet:
    """Kit rule packs, then .securecode/local/rules/*.json: a local rule with a kit rule's id overrides only the
    fields it sets, {"id": X, "disabled": true} removes that rule, and new ids add rules."""
    local_dir = LOCAL_DIR / "rules" if rules_dir is None else None
    rules_dir = rules_dir or (KIT_DIR / "rules")
    key = str(rules_dir)
    if key in _CACHE:
        return _CACHE[key]
    blobs, versions = [], []

    def packs(folder: Path, prefix: str):
        for fp in sorted(folder.glob("*.json")):
            text = fp.read_text(encoding="utf-8")
            blobs.append(text)
            data = json.loads(text)
            versions.append(f"{prefix}{fp.stem}@{data.get('version', '0')}")
            yield fp.stem, data.get("rules", [])

    entries: Dict[str, tuple] = {}
    for pack, items in packs(rules_dir, ""):
        for raw in items:
            if raw["id"] in entries:
                raise ValueError(f"Duplicate rule id {raw['id']}")
            entries[raw["id"]] = (raw, pack)
    if local_dir is not None and local_dir.is_dir():
        seen = set()
        for pack, items in packs(local_dir, "local/"):
            for raw in items:
                rid = raw["id"]
                if rid in seen:
                    raise ValueError(f"Duplicate rule id {rid} in .securecode/local/rules")
                seen.add(rid)
                if raw.get("disabled"):
                    entries.pop(rid, None)
                elif rid in entries:
                    base, base_pack = entries[rid]
                    entries[rid] = (overlay(base, raw), f"{base_pack}+local")
                else:
                    entries[rid] = (raw, f"local/{pack}")
    rules: List[Rule] = [_build(raw, pack) for raw, pack in entries.values()]
    by_id = {}
    for r in rules:
        if r.id in by_id:
            raise ValueError(f"Duplicate rule id {r.id}")
        if r.pattern is None and r.rtype != "absent":
            raise ValueError(f"Rule {r.id}: missing pattern")
        by_id[r.id] = r
    rs = RuleSet(rules=rules, by_id=by_id, version=",".join(versions), digest=sha256_text("".join(blobs))[:16])
    _CACHE[key] = rs
    return rs
