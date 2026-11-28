from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
from pathlib import Path
from typing import Iterable, Optional

LANG_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".vue": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "groovy", ".gradle": "groovy",
    ".cs": "csharp", ".vb": "vb", ".go": "go", ".rb": "ruby", ".php": "php", ".rs": "rust", ".swift": "swift",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "powershell", ".psm1": "powershell",
    ".bat": "batch", ".cmd": "batch",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".jsonc": "json", ".toml": "toml",
    ".ini": "ini", ".cfg": "ini", ".conf": "ini", ".properties": "properties", ".env": "dotenv",
    ".xml": "xml", ".csproj": "xml", ".config": "xml", ".tf": "terraform", ".tfvars": "terraform",
    ".hcl": "terraform", ".bicep": "bicep",
    ".md": "markdown", ".mdc": "markdown", ".markdown": "markdown", ".txt": "text", ".rst": "text",
    ".html": "html", ".htm": "html", ".sql": "sql", ".ipynb": "json",
}

CODE_LANGS = {
    "python", "javascript", "typescript", "java", "kotlin", "scala", "groovy", "csharp", "vb", "go",
    "ruby", "php", "rust", "swift", "c", "cpp", "shell", "powershell", "batch",
}
CONFIG_LANGS = {"yaml", "json", "toml", "ini", "properties", "dotenv", "xml", "terraform", "bicep", "dockerfile"}
LANG_GROUPS = {
    "code": CODE_LANGS,
    "config": CONFIG_LANGS,
    "iac": {"terraform", "bicep", "yaml", "json"},
    "javascript": {"javascript", "typescript"},
}
HASH_COMMENT = {"python", "shell", "yaml", "dockerfile", "toml", "dotenv", "ruby", "powershell", "properties", "terraform"}
SLASH_COMMENT = {"javascript", "typescript", "java", "kotlin", "scala", "groovy", "csharp", "go", "rust", "swift",
                 "c", "cpp", "php", "terraform", "bicep"}

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITIES = ["critical", "high", "medium", "low", "info"]

PLACEHOLDER_MARKERS = (
    "example", "xxxx", "dummy", "sample", "placeholder", "your_", "your-", "yourkey", "fake", "redacted",
    "<", ">", "${", "{{", "%s", "****", "insert", "replace_me", "replaceme", "todo",
)


def detect_language(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    low = name.lower()
    if low.startswith(("dockerfile", "containerfile")) or low.endswith(".dockerfile"):
        return "dockerfile"
    if low == ".env" or low.startswith(".env."):
        return "dotenv"
    if low in (".npmrc", ".pypirc", "pip.conf", "pip.ini", ".yarnrc", ".gitconfig"):
        return "ini"
    if low in (".cursorrules", ".windsurfrules", ".clinerules", "codeowners"):
        return "markdown"
    if low == "jenkinsfile":
        return "groovy"
    return LANG_BY_EXT.get(os.path.splitext(low)[1], "text")


def lang_matches(rule_langs: Iterable[str], lang: str) -> bool:
    for rl in rule_langs:
        if rl == "any" or rl == lang:
            return True
        group = LANG_GROUPS.get(rl)
        if group and lang in group:
            return True
    return False


def is_comment(line: str, lang: str) -> bool:
    s = line.lstrip()
    if not s:
        return False
    if lang in HASH_COMMENT and s.startswith("#") and not s.startswith("#!"):
        return True
    if lang in SLASH_COMMENT and (s.startswith("//") or s.startswith("/*") or s.startswith("* ") or s == "*"):
        return True
    if lang == "sql" and s.startswith("--"):
        return True
    if lang in ("html", "xml", "markdown") and s.startswith("<!--"):
        return False  # hidden HTML comments matter for prompt-injection checks
    if lang == "batch" and s.lower().startswith("rem "):
        return True
    return False


def path_matches(rel: str, patterns: Iterable[str]) -> bool:
    base = rel.rsplit("/", 1)[-1]
    for p in patterns:
        if not p:
            continue
        if p.endswith("/"):
            d = p.rstrip("/")
            if rel == d or rel.startswith(d + "/") or ("/" + d + "/") in ("/" + rel):
                return True
        elif "/" in p:
            if fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(rel, "*/" + p):
                return True
        elif fnmatch.fnmatchcase(base, p):
            return True
    return False


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def decode(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    return text[1:] if text.startswith("\ufeff") else text


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def short_hash(*parts: str, n: int = 10) -> str:
    return hashlib.sha1("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()[:n]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_placeholder(value: str) -> bool:
    v = value.lower()
    if len(set(v)) <= 3:
        return True
    return any(m in v for m in PLACEHOLDER_MARKERS)


def redact(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****[redacted len={len(value)}]"


def levenshtein(a: str, b: str, limit: int = 2) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > limit:
            return limit + 1
        prev = cur
    return prev[-1]


def read_json(path: Path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)


def truncate(s: Optional[str], n: int) -> str:
    if not s:
        return ""
    s = s.strip()
    return s if len(s) <= n else s[: n - 3] + "..."
