from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Set

from . import gitinfo
from .util import decode, detect_language, is_binary, path_matches


@dataclass
class Target:
    rel: str
    lang: str
    text: Optional[str]
    changed: Optional[Set[int]] = None  # None = every line is in scope
    binary: bool = False
    size: int = 0
    is_test: bool = False
    lines: List[str] = field(default_factory=list)


def _walk(root: Path, base: Path) -> List[str]:
    rels = []
    if root.is_file():
        return [root.relative_to(base).as_posix()]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".venv", "__pycache__")]
        for fn in filenames:
            rels.append((Path(dirpath) / fn).relative_to(base).as_posix())
    return rels


def collect(repo: Path, mode: str, cfg: dict, git_ok: bool, paths: Optional[List[str]] = None) -> List[Target]:
    changed_map = None
    if mode == "staged":
        rels = gitinfo.staged_files(repo)
        changed_map = gitinfo.changed_lines(repo, staged=True) or {}
    elif mode == "changed":
        rels = gitinfo.worktree_changed(repo)
        changed_map = gitinfo.changed_lines(repo, staged=False)
        new_files = gitinfo.untracked(repo)
        if changed_map is not None:
            for rel in new_files:
                changed_map.pop(rel, None)
    elif mode == "paths" and paths:
        rels = []
        for p in paths:
            ap = (repo / p).resolve() if not os.path.isabs(p) else Path(p)
            if ap.exists():
                rels.extend(_walk(ap, repo))
    else:
        rels = gitinfo.all_files(repo) if git_ok else _walk(repo, repo)

    max_bytes = int(cfg.get("max_file_kb", 1024)) * 1024
    targets: List[Target] = []
    for rel in sorted(set(rels))[: int(cfg.get("max_files", 20000))]:
        if path_matches(rel, cfg.get("exclude", [])):
            continue
        data: Optional[bytes] = None
        if mode == "staged":
            data = gitinfo.show_staged(repo, rel)
        else:
            fp = repo / rel
            try:
                if fp.is_file() and fp.stat().st_size <= max_bytes:
                    data = fp.read_bytes()
                elif fp.is_file():
                    data = b""
            except OSError:
                data = None
        if data is None:
            continue
        lang = detect_language(rel)
        t = Target(rel=rel, lang=lang, text=None, size=len(data), is_test=path_matches(rel, cfg.get("test_paths", [])))
        if len(data) > max_bytes or is_binary(data):
            t.binary = True
        else:
            t.text = decode(data)
            t.lines = t.text.splitlines()
        if changed_map is not None:
            t.changed = changed_map.get(rel)  # None (new/untracked) => whole file
        targets.append(t)
    return targets
