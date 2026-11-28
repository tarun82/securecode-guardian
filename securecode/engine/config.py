from __future__ import annotations

import copy
from pathlib import Path

from .util import read_json, write_json

KIT_DIR = Path(__file__).resolve().parent.parent
# Team overrides for rules/ and policy/. Updates replace the kit folders but never touch this one.
LOCAL_DIR = KIT_DIR / "local"

SCOPES = ["internal-proto", "internal-store", "limited-partner", "customer", "open-source"]
SCOPE_STRICTNESS = {"internal-proto": 0, "internal-store": 1, "limited-partner": 2, "customer": 3, "open-source": 3}
ARTIFACT_TYPES = ["script", "skill", "agent", "mcp-server", "app"]
DATA_CLASSES = ["public", "internal", "confidential", "restricted"]

DEFAULT_CONFIG = {
    "profile": "",
    "consumption_scope": "auto",
    "artifact_type": "auto",
    "data_classification": "auto",
    "autonomy_tier": "auto",
    "default_scope_if_unknown": "internal-store",
    "high_threshold_internal_proto": 3,
    "enforce_ci_blocks_locally": False,
    "block_on_review": False,
    "online": False,
    "remediation_ai_min_severity": "high",
    "max_ai_findings_per_run": 10,
    "max_file_kb": 1024,
    "max_files": 20000,
    "exclude": [
        ".git/", "node_modules/", ".venv/", "venv/", "env/", "__pycache__/", "dist/", "build/", "target/",
        "bin/", "obj/", ".next/", ".nuxt/", "vendor/", "coverage/", ".securecode/", ".idea/", ".terraform/",
        "*.min.js", "*.min.css", "*.map", "*.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
        "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.svg", "*.pdf", "*.zip", "*.gz", "*.woff", "*.woff2",
    ],
    "test_paths": [
        "test/", "tests/", "__tests__/", "spec/", "testdata/", "fixtures/", "test_*.py", "*_test.py",
        "*.test.js", "*.test.ts", "*.spec.js", "*.spec.ts", "*Test.java", "*Tests.cs", "*_test.go",
    ],
    "approved_llm_endpoints": [],
    "approved_model_aliases": [],
    "approved_registries": [],
    "approved_mcp_packages": [],
    "internal_markers": [],
    "codenames": [],
    "app_registry_id_pattern": "",
    "update_repo": "",
    "update_check": True,
}


ADDITIVE_LISTS = ("exclude", "test_paths")


def _merge(base: dict, override: dict) -> dict:
    for k, v in (override or {}).items():
        if k.startswith("_"):
            continue
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        elif k in ADDITIVE_LISTS and isinstance(v, list) and isinstance(base.get(k), list):
            base[k] = base[k] + [x for x in v if x not in base[k]]
        else:
            base[k] = v
    return base


def overlay(base, local):
    """Apply a local override to kit data. Objects merge key by key, lists of plain values gain the local entries,
    lists of objects with an "id" merge by id ({"id": X, "$remove": true} drops one), and {"$replace": value}
    replaces the kit value outright."""
    if isinstance(local, dict) and "$replace" in local:
        return copy.deepcopy(local["$replace"])
    if isinstance(base, dict) and isinstance(local, dict):
        out = dict(base)
        for k, v in local.items():
            out[k] = overlay(base[k], v) if k in base else (copy.deepcopy(v["$replace"]) if isinstance(v, dict) and "$replace" in v else v)
        return out
    if isinstance(base, list) and isinstance(local, list):
        if all(isinstance(x, dict) and "id" in x for x in base + local):
            out = {x["id"]: x for x in base}
            for x in local:
                if x.get("$remove"):
                    out.pop(x["id"], None)
                else:
                    out[x["id"]] = overlay(out[x["id"]], x) if x["id"] in out else x
            return list(out.values())
        if not any(isinstance(x, (dict, list)) for x in base + local):
            return base + [x for x in local if x not in base]
    return local


def load_policy(rel: str) -> dict:
    """A policy file from the kit with the matching .securecode/local/policy/ file applied on top."""
    base = read_json(KIT_DIR / "policy" / rel, None)
    local = read_json(LOCAL_DIR / "policy" / rel, None)
    if local is None:
        return base or {}
    return overlay(base or {}, local)


def repo_config_path(repo: Path) -> Path:
    return repo / ".securecode" / "config.json"


def load_config(repo: Path) -> dict:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    sources = [KIT_DIR / "config.json"]
    rc = repo_config_path(repo)
    if rc.resolve() != sources[0].resolve():
        sources.append(rc)
    layered = {}
    for src in sources:
        _merge(layered, read_json(src, {}) or {})
    profile = layered.get("profile") or ""
    if profile:
        _merge(cfg, load_policy(f"profiles/{profile}.json"))
    _merge(cfg, layered)
    return cfg


def set_values(repo: Path, values: dict) -> Path:
    path = repo_config_path(repo)
    data = read_json(path, {}) or {}
    data.update(values)
    write_json(path, data)
    return path


def out_dir(repo: Path) -> Path:
    d = repo / ".securecode" / "out"
    d.mkdir(parents=True, exist_ok=True)
    return d
