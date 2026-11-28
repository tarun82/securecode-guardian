"""Deterministic rule execution shared by all rule packs (core, secrets, ai_agent, infra)."""
from __future__ import annotations

import re
from typing import List, Optional

from .files import Target
from .rules import Rule, RuleSet
from .util import is_comment, is_placeholder, path_matches, redact, truncate

SUPPRESS = re.compile(r"scg-ignore(?:\s*:\s*([A-Za-z0-9_,\- ]+?))?(?:\s+--\s*(.*))?\s*(?:\*/|-->)?\s*$")
MAX_PER_RULE_PER_FILE = 15

_SECRET_RULES: List[Rule] = []


def register_secret_rules(ruleset: RuleSet) -> None:
    _SECRET_RULES.clear()
    _SECRET_RULES.extend(r for r in ruleset.rules if r.secret_group and r.pattern is not None)


def redact_text(text: str) -> str:
    """Mask anything that looks like a credential before it is written to any report or log."""
    if not text:
        return text
    for rule in _SECRET_RULES:
        if not rule.pattern.search(text):
            continue

        def _sub(m: re.Match, g=rule.secret_group) -> str:
            try:
                val = m.group(g)
            except IndexError:
                return m.group(0)
            if not val or is_placeholder(val):
                return m.group(0)
            return m.group(0).replace(val, redact(val))

        text = rule.pattern.sub(_sub, text)
    return text


def suppression(lines: List[str], idx: int, rule_id: str) -> Optional[str]:
    for j in (idx, idx - 1):
        if 0 <= j < len(lines) and "scg-ignore" in lines[j]:
            m = SUPPRESS.search(lines[j])
            if not m:
                return "inline scg-ignore"
            ids = [x.strip() for x in (m.group(1) or "").replace(" ", ",").split(",") if x.strip()]
            if not ids or rule_id in ids:
                return (m.group(2) or "inline scg-ignore (no reason given)").strip()
    return None


def context_window(lines: List[str], idx: int, radius: int = 2) -> List[str]:
    lo, hi = max(0, idx - radius), min(len(lines), idx + radius + 1)
    return [f"{n + 1}: {truncate(redact_text(lines[n]), 200)}" for n in range(lo, hi)]


def make_finding(rule: Rule, t: Target, idx: int, match: Optional[re.Match], severity: str,
                 checklist: List[str], title: str, note: str = "") -> dict:
    line = t.lines[idx] if 0 <= idx < len(t.lines) else ""
    snippet = line
    matched = match.group(0) if match else ""
    if match is not None and rule.secret_group:
        try:
            secret = match.group(rule.secret_group)
        except IndexError:
            secret = None
        if secret:
            snippet = snippet.replace(secret, redact(secret))
            matched = matched.replace(secret, redact(secret))
    snippet = redact_text(snippet)
    matched = redact_text(matched)
    supp = suppression(t.lines, idx, rule.id) if t.lines else None
    return {
        "rule_id": rule.id,
        "rule_pack": rule.pack,
        "rule_version": rule.raw.get("version", "1"),
        "title": title,
        "category": rule.category,
        "severity": severity,
        "confidence": rule.confidence,
        "classification": rule.classification,
        "file": t.rel,
        "line": idx + 1,
        "column": (match.start() + 1) if match else 1,
        "language": t.lang,
        "snippet": truncate(snippet, 300),
        "matched": truncate(matched, 160),
        "context": context_window(t.lines, idx) if t.lines else [],
        "message": rule.raw.get("message", ""),
        "detection_logic": rule.detection_logic + (f"; {note}" if note else ""),
        "detection_source": "deterministic",
        "checklist": checklist,
        "cwe": rule.raw.get("cwe", ""),
        "owasp": rule.raw.get("owasp", ""),
        "owasp_llm": rule.raw.get("owasp_llm", ""),
        "tags": rule.raw.get("tags", []),
        "max_action": rule.max_action,
        "in_test_code": t.is_test,
        "status": "suppressed" if supp else "open",
        "suppression_reason": supp,
        "fix": rule.raw.get("fix"),
    }


def _resolve(rule: Rule, text: str):
    severity, checklist, title, note = rule.severity, list(rule.checklist), rule.title, ""
    esc = rule.escalate
    if esc and esc.get("_re") is not None and esc["_re"].search(text):
        severity = esc.get("severity", severity)
        checklist = sorted(set(checklist) | set(esc.get("checklist", [])))
        title = esc.get("title", title)
        note = esc.get("note", "escalated: file context matched")
    return severity, checklist, title, note


def _applicable(rule: Rule, ctx: dict) -> bool:
    scopes = rule.raw.get("only_scopes")
    if scopes and ctx.get("effective_scope") not in scopes:
        return False
    arts = rule.raw.get("only_artifacts")
    if arts and not set(arts) & set(ctx.get("artifact_types", [])):
        return False
    return True


def scan(targets: List[Target], ruleset: RuleSet, ctx: dict) -> List[dict]:
    findings: List[dict] = []
    for t in targets:
        if t.text is None:
            continue
        text = t.text
        for rule in ruleset.for_lang(t.lang):
            if rule.paths and not path_matches(t.rel, rule.paths):
                continue
            if rule.exclude_paths and path_matches(t.rel, rule.exclude_paths):
                continue
            if not _applicable(rule, ctx):
                continue
            if rule.file_requires is not None and not rule.file_requires.search(text):
                continue
            if rule.file_excludes is not None and rule.file_excludes.search(text):
                continue
            severity, checklist, title, note = _resolve(rule, text)

            if rule.rtype == "absent":
                if rule.pattern is not None and rule.pattern.search(text):
                    continue
                if t.changed is not None and not t.changed:
                    continue
                anchor = rule.file_requires.search(text) if rule.file_requires is not None else None
                idx = text.count("\n", 0, anchor.start()) if anchor else 0
                findings.append(make_finding(rule, t, idx, None, severity, checklist, title, note))
                continue

            if not rule.pattern.search(text):
                continue

            hits = 0
            if rule.rtype == "multiline":
                for m in rule.pattern.finditer(text):
                    idx = text.count("\n", 0, m.start())
                    if t.changed is not None and (idx + 1) not in t.changed:
                        continue
                    findings.append(make_finding(rule, t, idx, m, severity, checklist, title, note))
                    hits += 1
                    if hits >= MAX_PER_RULE_PER_FILE:
                        break
                continue

            for idx, line in enumerate(t.lines):
                if t.changed is not None and (idx + 1) not in t.changed:
                    continue
                if len(line) > 4000:
                    line = line[:4000]
                if not rule.include_comments and is_comment(line, t.lang):
                    continue
                m = rule.pattern.search(line)
                if not m:
                    continue
                if rule.exclude is not None and rule.exclude.search(line):
                    continue
                if rule.secret_group:
                    try:
                        val = m.group(rule.secret_group)
                    except IndexError:
                        val = None
                    if val and is_placeholder(val):
                        continue
                findings.append(make_finding(rule, t, idx, m, severity, checklist, title, note))
                hits += 1
                if hits >= MAX_PER_RULE_PER_FILE:
                    break
    return findings
