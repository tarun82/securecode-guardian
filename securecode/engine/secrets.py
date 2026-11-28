"""Secret Detection Agent (deterministic half): entropy-based generic secrets + sensitive files.
Provider-specific patterns live in rules/secrets.json and run through the shared scanner."""
from __future__ import annotations

import re
from typing import List, Set, Tuple

from .files import Target
from .scanner import context_window, redact_text, suppression
from .util import is_placeholder, path_matches, redact, shannon_entropy, truncate

GENERIC = re.compile(
    r"(?i)\b([\w.\-]*(?:secret|token|passwd|password|pwd|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|client[_\-]?secret|auth[_\-]?key|signing[_\-]?key)[\w.\-]*)"
    r"\b['\"]?\s*[:=]\s*[rbuf]?['\"`](?P<secret>[^'\"`\s]{16,})['\"`]"
)
SAFE_VALUE = re.compile(r"(?i)^(?:https?://|/|\./|\$|\{|%|process\.env|os\.environ|[a-z_]+\.[a-z_]+\(|true|false|null|none)")
ENV_FILE_OK = (".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults")
KEY_FILES = ["*.pem", "*.key", "*.pfx", "*.p12", "*.jks", "*.keystore", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
             "*.ppk", "*.kdbx", "*.ovpn", "credentials.json", "service-account*.json", ".htpasswd", ".netrc", ".pgpass"]


def _finding(rule_id, title, severity, t: Target, idx: int, snippet: str, message: str, confidence: float,
             detection: str, cwe="CWE-798", classification="VERIFIED") -> dict:
    supp = suppression(t.lines, idx, rule_id) if t.lines else None
    return {
        "rule_id": rule_id, "rule_pack": "secrets", "rule_version": "1.0.0", "title": title, "category": "Secrets",
        "severity": severity, "confidence": confidence, "classification": classification,
        "file": t.rel, "line": idx + 1, "column": 1, "language": t.lang,
        "snippet": truncate(snippet, 300), "matched": "", "context": context_window(t.lines, idx) if t.lines else [],
        "message": message, "detection_logic": detection, "detection_source": "deterministic",
        "checklist": ["C1"], "cwe": cwe, "owasp": "A07:2021-Identification and Authentication Failures", "owasp_llm": "",
        "tags": [], "max_action": None, "in_test_code": t.is_test,
        "status": "suppressed" if supp else "open", "suppression_reason": supp,
    }


def scan(targets: List[Target], already: List[dict]) -> List[dict]:
    seen: Set[Tuple[str, int]] = {(f["file"], f["line"]) for f in already if f["category"] == "Secrets"}
    out: List[dict] = []
    for t in targets:
        base = t.rel.rsplit("/", 1)[-1].lower()
        if (base == ".env" or base.startswith(".env.")) and base not in ENV_FILE_OK:
            out.append(_finding("SCG-SEC-020", "Environment file committed to repository", "high", t, 0,
                                f"{t.rel} (file)", "Committed .env files leak every credential they contain and are read into AI assistant context.",
                                0.9, "File-name rule: .env* (excluding .env.example/.sample/.template)", cwe="CWE-538"))
        if path_matches(t.rel, KEY_FILES):
            is_pub = t.text is not None and "PRIVATE KEY" not in t.text and base.endswith((".pem", ".key")) and "CERTIFICATE" in (t.text or "")
            if not is_pub:
                out.append(_finding("SCG-SEC-021", "Key / credential store file committed", "critical", t, 0, f"{t.rel} (file)",
                                    "Key stores, private keys and credential files must never be committed.",
                                    0.85, "File-name rule: key/keystore/credential file patterns", cwe="CWE-321"))
        if t.text is None or "secret" in (t.lang or "") or base.endswith((".lock", ".sum")):
            continue
        for idx, line in enumerate(t.lines):
            if t.changed is not None and (idx + 1) not in t.changed:
                continue
            if (t.rel, idx + 1) in seen or len(line) > 2000:
                continue
            m = GENERIC.search(line)
            if not m:
                continue
            val = m.group("secret")
            if is_placeholder(val) or SAFE_VALUE.search(val):
                continue
            ent = shannon_entropy(val)
            if ent < 3.5:
                continue
            conf = round(min(0.9, 0.45 + (ent - 3.5) * 0.25), 2)
            if t.lang == "markdown":
                conf = round(conf * 0.6, 2)
            snippet = redact_text(line.replace(val, redact(val)))
            out.append(_finding("SCG-SEC-030", f"High-entropy value assigned to '{m.group(1)[:40]}'", "high", t, idx, snippet,
                                "A high-entropy string is assigned to a credential-like name; likely a real secret.",
                                conf, f"Credential-name assignment + Shannon entropy {ent:.2f} >= 3.5",
                                classification="VERIFIED" if conf >= 0.7 else "POSSIBLE"))
    return out
