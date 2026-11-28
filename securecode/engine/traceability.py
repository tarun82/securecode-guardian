"""Traceability & Audit Agent (deterministic half): stable IDs, code location, git provenance."""
from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import gitinfo
from .files import Target
from .util import short_hash

PY_DEF = re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)")
PY_CLASS = re.compile(r"^(\s*)class\s+([A-Za-z_]\w*)")
BRACE_FUNC = [
    re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("),
    re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"),
    re.compile(r"^\s*(?:public|private|protected|internal|static|final|override|virtual|async|synchronized|abstract|\s)+[\w<>\[\],.? ]+\s+([A-Za-z_]\w*)\s*\([^;]*$"),
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("),
    re.compile(r"^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{\s*$"),
    re.compile(r"^\s*(?:pub\s+)?fn\s+([A-Za-z_]\w*)"),
]
BRACE_CLASS = re.compile(r"\b(?:class|interface|struct|record|impl)\s+([A-Za-z_]\w*)")
KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "function", "else", "new", "await", "typeof"}

_AI_NAMES = (r"copilot|claude|cursor|codex|chatgpt|gemini|jules|aider|devin|windsurf|codeium|cody|amazon q|codewhisperer|kiro|"
             r"tabnine|junie|antigravity|ai assistant")
AI_TRAILER = re.compile(r"(?im)^\s*(?:co-authored-by|generated-by|assisted-by|ai-assisted-by|made-with)\s*:\s*([^<\n]*?)\s*(?:<([^>\n]*)>)?\s*$")
AI_NAME = re.compile(rf"(?i)^({_AI_NAMES})(?:[ -](?:code|agent|cli|bot|ai|assistant|\[bot\])|\[bot\]|[ -]?\d[\w.]*)*$")
AI_EMAIL = re.compile(rf"(?i)(?:@(?:anthropic\.com|cursor\.com|openai\.com|codeium\.com|windsurf\.com|aider\.chat|devin\.ai)$|"
                      rf"(?:^|\+)(?:(?:{_AI_NAMES.replace(' ', '')})(?:agent)?|(?:{_AI_NAMES.replace(' ', '')})[\w-]*\[bot\])"
                      rf"@users\.noreply\.github\.com$)")
AI_GENERATED_LINE = re.compile(rf"(?im)\bgenerated (?:with|by) \[?({_AI_NAMES})\b")


def ai_assistant(message: Optional[str]) -> Optional[str]:
    """Name of the AI assistant credited by a commit (bot author, trailer or 'Generated with <assistant>' line), else None.
    A trailer counts only when its whole name is an assistant name or its email is an assistant address, so a human
    co-author who happens to be called Claude is not misread."""
    if not message:
        return None
    lines = message.splitlines() + ["", ""]
    people = [(lines[0].strip(), lines[1].strip())] + [(m.group(1).strip(), (m.group(2) or "").strip()) for m in AI_TRAILER.finditer(message)]
    for i, (name, email) in enumerate(people):
        n = AI_NAME.match(name) if i or "[bot]" in name.lower() else None
        if n or (email and AI_EMAIL.search(email)):
            if n:
                return n.group(1).lower().replace(" ", "")
            vendor = re.search(rf"(?i)\b({_AI_NAMES})\b", name) or re.search(rf"(?i)({_AI_NAMES.replace(' ', '')}|anthropic|openai)", email)
            return vendor.group(1).lower().replace(" ", "") if vendor else "ai-assistant"
    m = AI_GENERATED_LINE.search(message)
    return m.group(1).lower().replace(" ", "") if m else None


def enclosing(lines: List[str], idx: int, lang: str) -> Tuple[Optional[str], Optional[str]]:
    """Best-effort (function, class) containing line idx."""
    if not lines or idx >= len(lines):
        return None, None
    func = cls = None
    if lang == "python":
        cur_indent = len(lines[idx]) - len(lines[idx].lstrip())
        limit = cur_indent if lines[idx].strip() else 10 ** 6
        for j in range(idx, -1, -1):
            ln = lines[j]
            if not ln.strip():
                continue
            ind = len(ln) - len(ln.lstrip())
            m = PY_DEF.match(ln)
            if m and func is None and (ind < limit or j == idx):
                func, limit = m.group(2), ind
                continue
            m = PY_CLASS.match(ln)
            if m and ind < limit:
                cls = m.group(2)
                break
            if ind == 0 and func is not None and j != idx:
                break
        return func, cls
    if lang in ("javascript", "typescript", "java", "kotlin", "csharp", "go", "php", "rust", "scala", "swift", "c", "cpp", "groovy"):
        for j in range(idx, max(-1, idx - 400), -1):
            ln = lines[j]
            if func is None:
                for rx in BRACE_FUNC:
                    m = rx.search(ln)
                    if m and m.group(1) not in KEYWORDS:
                        func = m.group(1)
                        break
            m = BRACE_CLASS.search(ln)
            if m:
                cls = m.group(1)
                break
        return func, cls
    return None, None


def assign_ids(findings: List[dict]) -> None:
    seen: Dict[str, int] = {}
    for f in findings:
        norm = re.sub(r"\s+", " ", f.get("snippet", "")).strip()
        base = short_hash(f["rule_id"], f["file"], norm, n=12)
        n = seen.get(base, 0)
        seen[base] = n + 1
        fp = base if n == 0 else short_hash(base, str(n), n=12)
        f["fingerprint"] = fp
        f["finding_id"] = f"SCG-{fp[:8].upper()}"


def enrich(findings: List[dict], repo: Path, meta: dict, mode: str, targets: List[Target], git_ok: bool,
           blame_limit: int = 200) -> None:
    by_rel = {t.rel: t for t in targets}
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    head = meta.get("head_commit")
    developer = meta.get("developer", "unknown")
    blamed = 0
    assisted: Dict[str, Optional[str]] = {}
    untracked = gitinfo.untracked(repo) if git_ok and mode != "staged" else set()
    for f in findings:
        t = by_rel.get(f["file"])
        func, cls = enclosing(t.lines, f["line"] - 1, t.lang) if t and t.lines else (None, None)
        f["function"] = func
        f["method"] = f"{cls}.{func}" if cls and func else func
        f["class"] = cls
        f["source_path"] = str((repo / f["file"]).resolve()) if f["file"] not in (".", "") else str(repo)
        tr = {
            "repository": meta.get("name") or repo.name,
            "repository_remote": meta.get("remote"),
            "branch": meta.get("branch", "unknown"),
            "commit_id": None, "developer": developer, "timestamp": now,
            "introduced_by": None, "introduced_at": None, "ai_assisted": None, "ai_assistant": None,
        }
        if mode == "staged":
            tr["commit_id"] = f"STAGED (parent {head[:12]})" if head else "STAGED (initial commit)"
        elif f["file"] in untracked or not git_ok:
            tr["commit_id"] = "UNCOMMITTED (untracked)" if git_ok else "N/A (not a git repository)"
        else:
            tr["commit_id"] = head or "UNCOMMITTED (no commits yet)"
            if git_ok and head and blamed < blame_limit and t is not None and f.get("language") not in ("repo", "manifest"):
                b = gitinfo.blame(repo, f["file"], f["line"])
                blamed += 1
                if b:
                    tr["commit_id"] = b.get("commit_id", head)
                    if b.get("author"):
                        tr["introduced_by"] = f"{b.get('author')} {b.get('author_mail', '')}".strip()
                    if b.get("author_time"):
                        tr["introduced_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(b["author_time"])))
                    sha = b.get("commit_id", "")
                    if re.fullmatch(r"[0-9a-f]{40}", sha):
                        if sha not in assisted:
                            assisted[sha] = ai_assistant(gitinfo.commit_message(repo, sha))
                        tr["ai_assistant"] = assisted[sha]
                        tr["ai_assisted"] = assisted[sha] is not None
        f["traceability"] = tr
    assign_ids(findings)
