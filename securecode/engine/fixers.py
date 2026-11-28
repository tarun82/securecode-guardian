"""Deterministic auto-fixes (checklist 'Auto_Fix_Available = Yes' items) and baseline management."""
from __future__ import annotations

import time
from pathlib import Path
from typing import List

from . import gitinfo
from .aichecks import HIDDEN
from .config import load_config, out_dir
from .util import path_matches, read_json, write_json

AI_IGNORE_BLOCK = """# --- SecureCode Guardian: keep secrets out of AI assistant context (checklist C1 / SS7) ---
.env
.env.*
!.env.example
*.pem
*.key
*.pfx
*.p12
*.jks
*.kdbx
*secret*
*secrets*
*credential*
id_rsa*
id_ed25519*
.aws/
.azure/
.ssh/
*.tfstate
*.tfstate.*
.securecode/out/
# --- end SecureCode Guardian ---
"""
GITIGNORE_BLOCK = """# --- SecureCode Guardian ---
.env
.env.*
!.env.example
*.pem
*.pfx
*.p12
.securecode/out/
# --- end SecureCode Guardian ---
"""


def _append_block(path: Path, block: str) -> bool:
    existing = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    if "SecureCode Guardian" in existing:
        return False
    sep = "" if not existing or existing.endswith("\n") else "\n"
    path.write_text(existing + sep + block, encoding="utf-8")
    return True


def fix_ignore_files(repo: Path) -> List[str]:
    changed = []
    for name in (".cursorignore", ".aiignore", ".codeiumignore", ".geminiignore"):
        if _append_block(repo / name, AI_IGNORE_BLOCK):
            changed.append(name)
    if _append_block(repo / ".gitignore", GITIGNORE_BLOCK):
        changed.append(".gitignore")
    return changed


def fix_unicode(repo: Path, paths: List[str] = None) -> List[str]:
    cfg = load_config(repo)
    if paths:
        rels = paths
    elif gitinfo.is_repo(repo):
        rels = gitinfo.all_files(repo)
    else:
        rels = [p.relative_to(repo).as_posix() for p in repo.rglob("*") if p.is_file()]
    fixed = []
    for rel in rels:
        if path_matches(rel, cfg.get("exclude", [])):
            continue
        fp = repo / rel
        try:
            data = fp.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:8192] or len(data) > 2_000_000:
            continue
        text = data.decode("utf-8", "replace")
        bom = text.startswith("\ufeff")
        body = text[1:] if bom else text
        cleaned = []
        for i, ch in enumerate(body):
            if HIDDEN.match(ch):
                if ch == "\u200d" and i > 0 and (ord(body[i - 1]) >= 0x1F000 or 0x2600 <= ord(body[i - 1]) <= 0x27BF):
                    cleaned.append(ch)
                continue
            cleaned.append(ch)
        new = ("\ufeff" if bom else "") + "".join(cleaned)
        if new != text:
            fp.write_text(new, encoding="utf-8", newline="")
            fixed.append(rel)
    return fixed


def baseline(repo: Path, reason: str, who: str) -> dict:
    out = out_dir(repo)
    rep = read_json(out / "scg-report.json")
    if not rep:
        raise SystemExit("Run a scan first (scg.py scan --all).")
    path = repo / ".securecode" / "baseline.json"
    data = read_json(path, {"fingerprints": {}}) or {"fingerprints": {}}
    added, skipped = 0, 0
    for f in rep["findings"]:
        if f["category"] == "Secrets":
            skipped += 1
            continue
        data["fingerprints"][f["fingerprint"]] = {"rule": f["rule"]["id"], "file": f["file"], "title": f["title"],
                                                  "accepted_by": who, "accepted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "reason": reason}
        added += 1
    write_json(path, data)
    return {"path": str(path), "added": added, "skipped_secrets": skipped}
