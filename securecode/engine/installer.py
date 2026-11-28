"""Install IDE adapters, git hook, CI workflow and templates into a target repository."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from . import gitinfo
from .config import KIT_DIR
from .util import read_json, write_json

MARK_START = "<!-- securecode-guardian:start -->"
MARK_END = "<!-- securecode-guardian:end -->"
IDES = ["cursor", "vscode", "claude", "antigravity", "windsurf", "gemini", "codex", "jetbrains", "roo", "continue", "cline"]
DEFAULT_IDES = ["cursor", "vscode", "antigravity", "gemini", "claude", "codex"]

AGENTS_BLOCK = f"""{MARK_START}
## Security gate (SecureCode Guardian)
Before committing, or when asked for a security review, use the `securecode-guardian` skill
(`.securecode/skill/SKILL.md`). Never weaken its policy decision; fix or escalate blocking findings.
When writing code, follow `.securecode/skill/rules/secure-coding.md` (and `mcp-security.md` for MCP servers
and configs) unless your IDE already loaded them as rules.
{MARK_END}
"""

MCP_GLOBS = ["**/mcp.json", "**/.mcp.json", "**/*mcp*/**", "**/*mcp*.py", "**/*mcp*.ts", "**/*mcp*.js", "**/*mcp*.go"]
CODE_GLOBS = [f"**/*.{x}" for x in ("py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "java", "kt", "cs", "go", "rs", "rb", "php",
                                       "c", "cc", "cpp", "h", "swift", "scala", "sh", "ps1", "tf", "bicep")]
# Neither rule is always-on: IDEs that support model-decided rules load them when the description matches the task;
# the others attach them only when matching files are in context.
WRITE_RULES = [("secure-coding", "Use when writing or changing code that handles credentials, cryptography, hashing, "
                                 "random values, certificates or TLS", CODE_GLOBS),
               ("mcp-security", "Use when writing or changing an MCP server, MCP client or MCP configuration", MCP_GLOBS)]


def _rule_file(ide: str, name: str, description: str, globs, body: str):
    """Shallow per-IDE wrapper over a canonical write-time rule: frontmatter only, body unchanged."""
    if ide == "cursor":
        return f".cursor/rules/scg-{name}.mdc", f"---\ndescription: {description}\nalwaysApply: false\n---\n\n{body}"
    if ide == "vscode":
        return (f".github/instructions/scg-{name}.instructions.md",
                f"---\ndescription: {description}\napplyTo: \"{','.join(globs)}\"\n---\n\n{body}")
    if ide == "claude":
        return f".claude/rules/scg-{name}.md", "---\npaths:\n" + "".join(f"  - \"{g}\"\n" for g in globs) + "---\n\n" + body
    if ide in ("antigravity", "windsurf"):
        return (f"{'.agent' if ide == 'antigravity' else '.windsurf'}/rules/scg-{name}.md",
                f"---\ntrigger: model_decision\ndescription: {description}\n---\n\n{body}")
    return None


def install_rules(repo: Path, ides: List[str]) -> List[str]:
    log = []
    for name, description, globs in WRITE_RULES:
        body = (KIT_DIR / "skill" / "rules" / f"{name}.md").read_text(encoding="utf-8")
        for ide in ides:
            if ide == "cline" and (repo / ".clinerules").is_file():
                continue
            spec = _rule_file(ide, name, description, globs, body)
            if spec:
                log.append(_write(repo / spec[0], spec[1]))
    return log


def _write(path: Path, content: str, overwrite: bool = True) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        return f"kept   {path}"
    path.write_text(content, encoding="utf-8", newline="\n")
    return f"wrote  {path}"


def _upsert_block(path: Path, block: str, start: str = MARK_START, end: str = MARK_END) -> str:
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    if start in text and end in text:
        pre, rest = text.split(start, 1)
        post = rest.split(end, 1)[1]
        text = pre + block.strip() + post
    else:
        text = (text.rstrip() + "\n\n" if text.strip() else "") + block
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return f"update {path}"


def _tpl(name: str) -> str:
    return (KIT_DIR / "adapters" / name).read_text(encoding="utf-8")


def install_ides(repo: Path, ides: List[str]) -> List[str]:
    log = []
    skill = (KIT_DIR / "skill" / "SKILL.md").read_text(encoding="utf-8")
    command = _tpl("security-review.command.md")
    ext_command = _tpl("extension-check.command.md")
    ext_workflow = _tpl("extension-check.workflow.md")
    rules_md = _tpl("rules.md")
    for ide in ides:
        if ide == "cursor":
            log.append(_write(repo / ".cursor/skills/securecode-guardian/SKILL.md", skill))
            log.append(_write(repo / ".cursor/commands/security-review.md", command))
            log.append(_write(repo / ".cursor/commands/extension-check.md", ext_command))
            ask_rule = (KIT_DIR / "adapters" / "cursor-ask-before-scan.mdc").read_text(encoding="utf-8")
            log.append(_write(repo / ".cursor/rules/scg-ask-before-scan.mdc", ask_rule))
        elif ide == "vscode":
            log.append(_write(repo / ".github/skills/securecode-guardian/SKILL.md", skill))
            log.append(_write(repo / ".github/prompts/security-review.prompt.md", _tpl("security-review.prompt.md")))
            log.append(_write(repo / ".github/prompts/extension-check.prompt.md", _tpl("extension-check.prompt.md")))
            log.append(_write(repo / ".vscode/tasks.json", _tpl("vscode-tasks.json"), overwrite=False))
        elif ide == "claude":
            log.append(_write(repo / ".claude/skills/securecode-guardian/SKILL.md", skill))
            log.append(_write(repo / ".claude/commands/security-review.md", command))
            log.append(_write(repo / ".claude/commands/extension-check.md", ext_command))
            log.append(_upsert_block(repo / "CLAUDE.md", AGENTS_BLOCK))
        elif ide == "antigravity":
            log.append(_write(repo / ".agent/skills/securecode-guardian/SKILL.md", skill))
            log.append(_write(repo / ".agent/workflows/security-review.md", _tpl("workflow.md")))
            log.append(_write(repo / ".agent/workflows/extension-check.md", ext_workflow))
        elif ide == "windsurf":
            log.append(_write(repo / ".windsurf/workflows/security-review.md", _tpl("workflow.md")))
            log.append(_write(repo / ".windsurf/workflows/extension-check.md", ext_workflow))
        elif ide == "gemini":
            log.append(_upsert_block(repo / "GEMINI.md", AGENTS_BLOCK))
        elif ide == "codex":
            pass  # Codex CLI reads AGENTS.md
        elif ide == "jetbrains":
            log.append(_upsert_block(repo / ".junie/guidelines.md", AGENTS_BLOCK))
            log.append(_write(repo / ".aiassistant/rules/securecode-guardian.md", rules_md))
        elif ide == "roo":
            log.append(_write(repo / ".roo/rules/securecode-guardian.md", rules_md))
            log.append(_write(repo / ".roo/commands/security-review.md", command))
            log.append(_write(repo / ".roo/commands/extension-check.md", ext_command))
        elif ide == "continue":
            log.append(_write(repo / ".continue/rules/securecode-guardian.md", rules_md))
            log.append(_write(repo / ".continue/prompts/security-review.md", _tpl("continue-prompt.md")))
        elif ide == "cline":
            if (repo / ".clinerules").is_file():
                log.append(_upsert_block(repo / ".clinerules", AGENTS_BLOCK))
            else:
                log.append(_write(repo / ".clinerules/securecode-guardian.md", rules_md))
                log.append(_write(repo / ".clinerules/workflows/security-review.md", _tpl("workflow.md")))
    log += install_rules(repo, ides)
    log.append(_upsert_block(repo / "AGENTS.md", AGENTS_BLOCK))
    return log


HOOK = """#!/bin/sh
# SecureCode Guardian pre-commit gate: deterministic, staged diff only, no LLM calls (checklist B5 / SS5).
ROOT="$(git rev-parse --show-toplevel)"
SCG="$ROOT/.securecode/scg.py"
[ -f "$SCG" ] || exit 0
PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
  echo "SecureCode Guardian: Python 3.8+ not found; local gate skipped (CI still enforces)."
  exit 0
fi
"$PY" "$SCG" scan --staged --hook --repo "$ROOT"
status=$?
HOOKDIR="$(dirname "$0")"
if [ $status -eq 0 ] && [ -x "$HOOKDIR/pre-commit.local" ]; then
  "$HOOKDIR/pre-commit.local" "$@" || exit $?
fi
exit $status
"""


def install_hook(repo: Path) -> List[str]:
    if not gitinfo.is_repo(repo):
        return ["skip   git hook (not a git repository - run `git init` first)"]
    rel = (gitinfo.git(repo, "rev-parse", "--git-path", "hooks") or ".git/hooks").strip()
    hooks = (repo / rel) if not os.path.isabs(rel) else Path(rel)
    hooks.mkdir(parents=True, exist_ok=True)
    target = hooks / "pre-commit"
    log = []
    if target.exists() and "SecureCode Guardian" not in target.read_text(encoding="utf-8", errors="replace"):
        shutil.move(str(target), str(hooks / "pre-commit.local"))
        log.append(f"moved  existing hook -> {hooks / 'pre-commit.local'} (chained)")
    target.write_text(HOOK, encoding="utf-8", newline="\n")
    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    log.append(f"wrote  {target}")
    return log


CI_TARGETS = {
    "github": (".github/workflows/securecode.yml", "github-actions.yml"),
    "azure": ("azure-pipelines.securecode.yml", "azure-pipelines.yml"),
    "gitlab": (".gitlab/securecode.gitlab-ci.yml", "gitlab-ci.yml"),
    "jenkins": ("Jenkinsfile.securecode", "Jenkinsfile"),
}


def install_ci(repo: Path, providers: List[str] = None) -> List[str]:
    providers = list(CI_TARGETS) if not providers or "all" in providers else providers
    log = [_write(repo / CI_TARGETS[p][0], _tpl(CI_TARGETS[p][1]), overwrite=False) for p in providers]
    if "gitlab" in providers:
        log.append("note   GitLab: add `include: { local: .gitlab/securecode.gitlab-ci.yml }` to .gitlab-ci.yml")
    if "jenkins" in providers:
        log.append("note   Jenkins: call the stage from your Jenkinsfile or point a pipeline job at Jenkinsfile.securecode")
    return log


def install_codeowners(repo: Path) -> List[str]:
    start, end = "# securecode-guardian:start", "# securecode-guardian:end"
    block = f"{start}\n{_tpl('CODEOWNERS.template').strip()}\n{end}\n"
    for p in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"):
        if (repo / p).exists():
            return [_upsert_block(repo / p, block, start, end)]
    return [_write(repo / ".github/CODEOWNERS", block)]


def ignore_outputs(repo: Path) -> str:
    gi = repo / ".gitignore"
    text = gi.read_text(encoding="utf-8") if gi.exists() else ""
    if ".securecode/out/" in text:
        return f"kept   {gi}"
    gi.write_text((text.rstrip() + "\n\n" if text.strip() else "") + "# SecureCode Guardian local reports\n.securecode/out/\n",
                  encoding="utf-8", newline="\n")
    return f"update {gi} (.securecode/out/)"


MANAGED = ("engine", "rules", "policy", "skill", "adapters")
MANIFEST = "kit-manifest.json"
IDE_MARKERS = {
    "cursor": ".cursor/skills/securecode-guardian/SKILL.md",
    "vscode": ".github/skills/securecode-guardian/SKILL.md",
    "claude": ".claude/skills/securecode-guardian/SKILL.md",
    "antigravity": ".agent/skills/securecode-guardian/SKILL.md",
    "windsurf": ".windsurf/workflows/security-review.md",
    "gemini": "GEMINI.md",
    "jetbrains": ".aiassistant/rules/securecode-guardian.md",
    "roo": ".roo/rules/securecode-guardian.md",
    "continue": ".continue/rules/securecode-guardian.md",
    "cline": ".clinerules",
}


class KitChanged(Exception):
    """The installed kit has team edits that an update would overwrite."""


def _digest(path: Path) -> str:
    # Line endings are normalised so a Windows checkout (core.autocrlf) does not look like an edit.
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def kit_files(root: Path) -> Dict[str, str]:
    files = {}
    for sub in MANAGED:
        for p in sorted((root / sub).rglob("*")) if (root / sub).is_dir() else []:
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc":
                files[p.relative_to(root).as_posix()] = _digest(p)
    if (root / "scg.py").is_file():
        files["scg.py"] = _digest(root / "scg.py")
    return files


def installed_version(dest: Path) -> str:
    m = re.search(r'VERSION = "([^"]+)"', (dest / "engine" / "__init__.py").read_text(encoding="utf-8")) \
        if (dest / "engine" / "__init__.py").is_file() else None
    return m.group(1) if m else "unknown"


def kit_changes(dest: Path, incoming: Dict[str, str] = None) -> dict:
    """Team changes to the kit folders since the last install. Without a manifest (deleted, or never written) edits cannot
    be told apart from release changes, so rules/ and policy/ files that differ from the incoming release are
    reported as unsure."""
    manifest = read_json(dest / MANIFEST, None)
    current = kit_files(dest)
    if manifest and isinstance(manifest.get("files"), dict):
        known = manifest["files"]
        return {"exact": True,
                "added": sorted(f for f in current if f not in known),
                "edited": sorted(f for f in current if f in known and current[f] != known[f]),
                "removed": sorted(f for f in known if f not in current)}
    incoming = incoming if incoming is not None else kit_files(KIT_DIR)
    current = {f: h for f, h in current.items() if f.startswith(("rules/", "policy/"))}
    return {"exact": False,
            "added": sorted(f for f in current if f not in incoming),
            "edited": sorted(f for f in current if f in incoming and current[f] != incoming[f]),
            "removed": []}


def _overlay_target(rel: str) -> bool:
    return (rel.startswith("rules/") and rel.count("/") == 1 and rel.endswith(".json")) or \
        (rel.startswith("policy/") and not rel.startswith("policy/catalogues/"))


def copy_kit(target: Path, force: bool = False) -> List[str]:
    dest = target / ".securecode"
    if dest.resolve() == KIT_DIR.resolve():
        return [f"kit already at {dest}"]
    log = []
    if any((dest / sub).exists() for sub in MANAGED):
        incoming = kit_files(KIT_DIR)
        ch = kit_changes(dest, incoming)
        if ch["exact"] and (ch["edited"] or ch["removed"]) and not force:
            lines = [f"  edited   .securecode/{f}" for f in ch["edited"]] + [f"  removed  .securecode/{f}" for f in ch["removed"]]
            raise KitChanged("These kit files were changed since the last install, and the update would overwrite them:\n"
                             + "\n".join(lines) + "\nMove your changes into .securecode/local/ (see README, \"Your own rules "
                             "and policy\") and run again, or re-run with --force to back them up and continue.")
        backup = dest / "backup" / f"{installed_version(dest)}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        for rel in ch["added"]:
            moved = dest / "local" / rel
            if ch["exact"] and _overlay_target(rel) and not moved.exists():
                moved.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(dest / rel), str(moved))
                log.append(f"moved  .securecode/{rel} -> .securecode/local/{rel} (still active)")
            else:
                (backup / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dest / rel, backup / rel)
        for rel in ch["edited"]:
            (backup / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest / rel, backup / rel)
        if backup.exists():
            log.append(f"backup {backup} ({'your edited files' if ch['exact'] else 'files that differ from this release'})")
            if not ch["exact"]:
                log.append("note   If you customised any of them, move those changes into .securecode/local/ (see README).")
    keep = dest / "config.json"
    saved = keep.read_text(encoding="utf-8") if keep.exists() else None
    for sub in MANAGED:
        if (dest / sub).exists():
            shutil.rmtree(dest / sub)
        shutil.copytree(KIT_DIR / sub, dest / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copy2(KIT_DIR / "scg.py", dest / "scg.py")
    if saved is None:
        shutil.copy2(KIT_DIR / "config.json", keep)
    write_json(dest / MANIFEST, {"version": installed_version(dest), "files": kit_files(dest)})
    log.append(f"copied kit -> {dest}")
    return log


def detect_ides(repo: Path) -> List[str]:
    found = [ide for ide, marker in IDE_MARKERS.items() if (repo / marker).exists()]
    return found + ["codex"] if found else list(DEFAULT_IDES)


def record_install(repo: Path, ides: List[str], hook: bool) -> None:
    path = repo / ".securecode" / MANIFEST
    data = read_json(path, None)
    if data is not None:
        before = (data.get("install") or {}).get("ides", [])
        data["install"] = {"ides": before + [i for i in ides if i not in before], "hook": hook}
        write_json(path, data)
