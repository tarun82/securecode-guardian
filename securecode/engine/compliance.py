"""Compliance Agent (deterministic half): map every finding to CWE / OWASP / NIST / MITRE ATT&CK and ATLAS / CoSAI /
SDL / ASVS / CAPEC and checklist."""
from __future__ import annotations

from typing import Dict, List

from .config import KIT_DIR, load_policy
from .util import read_json

_MAP = None
_CHECKS = None
_CATALOGUES = None


def catalogues() -> dict:
    """Pinned CoSAI Risk Map and MITRE ATLAS subsets (policy/catalogues/, provenance inside each file)."""
    global _CATALOGUES
    if _CATALOGUES is None:
        base = KIT_DIR / "policy" / "catalogues"
        _CATALOGUES = {"cosai": read_json(base / "cosai-risk-map.json", {}) or {},
                       "atlas": read_json(base / "mitre-atlas.json", {}) or {}}
    return _CATALOGUES


def _ai_mappings(f: dict, cmap: dict) -> Dict[str, str]:
    """From the primary (first) checklist ID only, so secondary governance links never pull in loose AI risks."""
    by_check = cmap.get("ai_by_checklist", {})
    risks, techs = [], []
    for c in f.get("checklist", [])[:1]:
        for r in by_check.get(c, {}).get("cosai", []):
            if r not in risks:
                risks.append(r)
        for t in by_check.get(c, {}).get("atlas", []):
            if t not in techs:
                techs.append(t)
    cat = catalogues()
    crisks, ctrls, ttl = cat["cosai"].get("risks", {}), cat["cosai"].get("controls", {}), cat["atlas"].get("techniques", {})
    controls = []
    for r in risks:
        for c in crisks.get(r, {}).get("controls", []):
            if c not in controls:
                controls.append(c)
    release = cat["atlas"].get("release", "")
    commit = (cat["cosai"].get("commit") or "")[:12]
    return {
        "mitre_atlas": "; ".join(f"{t} {ttl.get(t, '')}".strip() for t in techs) + (f" (ATLAS {release})" if techs and release else ""),
        "cosai_risks": "; ".join(f"{r} ({crisks.get(r, {}).get('title', '?')})" for r in risks) + (f" (CoSAI Risk Map @{commit})" if risks and commit else ""),
        "cosai_controls": "; ".join(f"{c} ({ctrls.get(c, '?')})" for c in controls),
    }


def compliance_map() -> dict:
    global _MAP
    if _MAP is None:
        _MAP = load_policy("compliance_map.json")
    return _MAP


def checklist() -> Dict[str, dict]:
    global _CHECKS
    if _CHECKS is None:
        data = load_policy("checklist.json")
        _CHECKS = {c["id"]: c for c in data.get("checks", [])}
    return _CHECKS


OWASP_LLM_BY_CHECK = [
    ("G4", "LLM05:2025 Improper Output Handling"), ("B6", "LLM01:2025 Prompt Injection"), ("C7", "LLM07:2025 System Prompt Leakage"),
    ("E4", "LLM06:2025 Excessive Agency"), ("G1", "LLM06:2025 Excessive Agency"), ("A5", "LLM06:2025 Excessive Agency"),
    ("D4", "LLM10:2025 Unbounded Consumption"), ("F2", "LLM04:2025 Data and Model Poisoning"),
    ("F1", "LLM08:2025 Vector and Embedding Weaknesses"), ("G2", "LLM09:2025 Misinformation"),
    ("D2", "LLM03:2025 Supply Chain"), ("D3", "LLM03:2025 Supply Chain"), ("E5", "LLM03:2025 Supply Chain"),
    ("C6", "LLM02:2025 Sensitive Information Disclosure"),
]


def _owasp_llm(f: dict) -> str:
    refs = set(f.get("checklist", []))
    return next((v for c, v in OWASP_LLM_BY_CHECK if c in refs), "")


def enrich(findings: List[dict]) -> None:
    cmap = compliance_map()
    cats = cmap.get("categories", {})
    cwes = cmap.get("cwe", {})
    checks = checklist()
    for f in findings:
        cat = cats.get(f.get("category"), cats.get("Governance", {}))
        cwe = f.get("cwe") or ""
        ai = _ai_mappings(f, cmap)
        f["standards"] = {
            "cwe": cwe,
            "owasp": f.get("owasp") or "",
            "owasp_llm": f.get("owasp_llm") or _owasp_llm(f),
            "nist": ", ".join(cat.get("nist", [])),
            "nist_csf": cat.get("nist_csf", ""),
            "mitre": "; ".join(cat.get("mitre", []) + ([ai["mitre_atlas"]] if ai["mitre_atlas"] else [])),
            **ai,
            "microsoft_sdl": cat.get("sdl", ""),
            "owasp_asvs": cat.get("asvs", ""),
            "capec": cwes.get(cwe, {}).get("capec", ""),
            "iso27001": cat.get("iso27001", ""),
            "soc2": cat.get("soc2", ""),
            "checklist": [{"id": c, "title": checks[c]["title"], "domain": checks[c]["domain"]} for c in f.get("checklist", []) if c in checks],
        }
