from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Set

_HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@")


def git(repo: Path, *args: str, binary: bool = False, timeout: int = 30):
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=off", *args],
            cwd=str(repo), capture_output=True, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout if binary else proc.stdout.decode("utf-8", "replace")


def is_repo(repo: Path) -> bool:
    out = git(repo, "rev-parse", "--is-inside-work-tree")
    return bool(out and out.strip() == "true")


def toplevel(path: Path) -> Optional[Path]:
    out = git(path, "rev-parse", "--show-toplevel")
    return Path(out.strip()) if out else None


def _redact_remote(url: str) -> str:
    return re.sub(r"//[^@/]+@", "//", url)


def metadata(repo: Path) -> dict:
    head = (git(repo, "rev-parse", "HEAD") or "").strip() or None
    branch = (git(repo, "rev-parse", "--abbrev-ref", "HEAD") or "").strip()
    if not branch or branch == "HEAD":
        branch = (git(repo, "symbolic-ref", "--short", "HEAD") or "").strip() or ("DETACHED" if head else "unknown")
    remote = (git(repo, "config", "--get", "remote.origin.url") or "").strip()
    name = (git(repo, "config", "user.name") or "").strip()
    email = (git(repo, "config", "user.email") or "").strip()
    repo_name = remote.rstrip("/").rsplit("/", 1)[-1] if remote else repo.name
    if repo_name.endswith(".git"):
        repo_name = repo_name[:-4]
    return {
        "name": repo_name,
        "remote": _redact_remote(remote) if remote else None,
        "branch": branch,
        "head_commit": head,
        "developer": f"{name} <{email}>" if (name or email) else "unknown",
        "path": str(repo),
    }


def _split_z(out: Optional[str]) -> List[str]:
    return [p for p in (out or "").split("\0") if p]


def staged_files(repo: Path) -> List[str]:
    return _split_z(git(repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"))


def worktree_changed(repo: Path) -> List[str]:
    tokens = _split_z(git(repo, "status", "--porcelain", "-z", "--untracked-files=all"))
    files, i = [], 0
    while i < len(tokens):
        tok = tokens[i]
        status, path = tok[:2], tok[3:]
        if "R" in status or "C" in status:
            i += 1
        if status.strip() != "D" and "D" not in status[1:]:
            files.append(path)
        i += 1
    return files


def untracked(repo: Path) -> Set[str]:
    return set(_split_z(git(repo, "ls-files", "--others", "--exclude-standard", "-z")))


def all_files(repo: Path) -> List[str]:
    return _split_z(git(repo, "ls-files", "-co", "--exclude-standard", "-z"))


def changed_lines(repo: Path, staged: bool) -> Optional[Dict[str, Set[int]]]:
    args = ["diff", "--cached"] if staged else ["diff", "HEAD"]
    out = git(repo, *args, "-U0", "--no-color", "--no-ext-diff")
    if out is None:
        return None
    result: Dict[str, Set[int]] = {}
    current = None
    for line in out.splitlines():
        if line.startswith("+++ "):
            p = line[4:].strip()
            current = None if p == "/dev/null" else (p[2:] if p.startswith("b/") else p)
            if current is not None:
                result.setdefault(current, set())
        elif line.startswith("@@") and current is not None:
            m = _HUNK.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                result[current].update(range(start, start + count))
    return result


def show_staged(repo: Path, rel: str) -> Optional[bytes]:
    return git(repo, "show", f":{rel}", binary=True)


def commit_message(repo: Path, sha: str) -> Optional[str]:
    """Author name, author email and full message of one commit (used for AI-assistant trailers)."""
    return git(repo, "show", "-s", "--format=%an%n%ae%n%B", sha, timeout=10)


def blame(repo: Path, rel: str, line: int) -> Optional[dict]:
    out = git(repo, "blame", "-L", f"{line},{line}", "--porcelain", "--", rel, timeout=10)
    if not out:
        return None
    info = {}
    lines = out.splitlines()
    if lines:
        info["commit_id"] = lines[0].split(" ", 1)[0]
    for ln in lines[1:]:
        if ln.startswith("author "):
            info["author"] = ln[7:]
        elif ln.startswith("author-mail "):
            info["author_mail"] = ln[12:]
        elif ln.startswith("author-time "):
            info["author_time"] = ln[12:]
    if info.get("commit_id", "").startswith("0000000"):
        info["commit_id"] = "UNCOMMITTED"
    return info
