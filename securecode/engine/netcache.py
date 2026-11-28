"""Small JSON cache for online lookups (OSV advisories, registry metadata) shared across repositories (FR-603).

Stored in ~/.securecode/cache/net-cache.json. Only public package coordinates and public metadata are cached,
never repository content. Falls back to an in-memory cache when the home directory is not writable."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional

_DATA: Optional[Dict[str, Any]] = None
_DIRTY = False
MAX_ENTRIES = 20000


def _path() -> Path:
    return Path(os.environ.get("SCG_CACHE_DIR") or (Path.home() / ".securecode" / "cache")) / "net-cache.json"


def reset() -> None:
    global _DATA, _DIRTY
    _DATA, _DIRTY = None, False


def _load() -> Dict[str, Any]:
    global _DATA
    if _DATA is None:
        try:
            _DATA = json.loads(_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            _DATA = {}
    return _DATA


def get(key: str, ttl_seconds: int) -> Any:
    entry = _load().get(key)
    if entry and time.time() - entry.get("t", 0) < ttl_seconds:
        return entry.get("v")
    return None


def put(key: str, value: Any) -> None:
    global _DIRTY
    _load()[key] = {"t": int(time.time()), "v": value}
    _DIRTY = True


def stats() -> Dict[str, int]:
    return {"entries": len(_load())}


def save() -> None:
    global _DIRTY
    if not _DIRTY:
        return
    data = _load()
    if len(data) > MAX_ENTRIES:
        for k in sorted(data, key=lambda k: data[k].get("t", 0))[: len(data) - MAX_ENTRIES]:
            del data[k]
    try:
        path = _path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, path)
        _DIRTY = False
    except OSError:
        pass
