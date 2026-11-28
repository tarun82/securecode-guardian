"""Optional external deterministic engines (FR-400): Semgrep, Bandit, Trivy, and SARIF import (CodeQL or any tool).

Opt-in only (`scan --external`, `--sarif-in`, or config `external_tools`), never in the commit hook: the hook must stay
fast and dependency-free. Tools run locally against the repository; only tools already installed on PATH are used.
Results become ordinary findings (detection_source `external:<tool>`) and go through the same policy, tiering,
traceability and compliance mapping as built-in findings."""
from __future__ import annotations

import json
import posixpath
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .files import Target
from .scanner import context_window, redact_text
from .util import truncate

TOOLS = ("semgrep", "bandit", "trivy")
SEV_BY_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "low"}


def _sev(props: dict, level: str) -> str:
    score = props.get("security-severity")
    try:
        s = float(score)
        return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
    except (TypeError, ValueError):
        return SEV_BY_LEVEL.get(level or "warning", "medium")


def _category(text: str) -> Tuple[str, List[str]]:
    t = text.lower()
    for keys, cat, chk in ((("secret", "credential", "password", "token", "api-key", "apikey"), "Secrets", ["C1"]),
                           (("cve-", "ghsa-", "vuln", "dependency", "package"), "Dependency Security", ["B4"]),
                           (("crypto", "hash", "md5", "sha1", "cipher", "random"), "Cryptography", ["B5"]),
                           (("tls", "ssl", "certificate", "verify"), "Transport Security", ["B5"]),
                           (("dockerfile", "kubernetes", "k8s", "container"), "Container Security", ["B5"]),
                           (("terraform", "cloudformation", "azure", "aws", "gcp", "iam", "bucket", "misconfig"), "Cloud Configuration", ["B5"]),
                           (("license",), "Governance", ["A3", "B4"]),
                           (("auth", "jwt", "session", "csrf"), "Authentication", ["B5"]),
                           (("log",), "Logging", ["B5"])):
        if any(k in t for k in keys):
            return cat, chk
    return "Input Validation", ["B5"]


def _finding(tool: str, rule: str, title: str, message: str, severity: str, rel: str, line: int, target: Optional[Target],
             cwe: str, help_text: str) -> dict:
    lines = target.lines if target else []
    snippet = lines[line - 1] if 0 < line <= len(lines) else ""
    cat, checklist = _category(f"{rule} {title} {message}")
    rid = "EXT-" + tool.upper() + "-" + re.sub(r"[^A-Za-z0-9_.\-]+", "-", rule)[:60]
    return {
        "rule_id": rid, "rule_pack": f"external:{tool}", "rule_version": "external", "title": truncate(f"{title}", 140),
        "category": cat, "severity": severity, "confidence": 0.8 if tool in ("trivy", "codeql") else 0.7,
        "classification": "VERIFIED" if tool in ("trivy", "codeql") else "LIKELY",
        "file": rel, "line": max(1, line), "column": 1, "language": target.lang if target else "repo",
        "snippet": truncate(redact_text(snippet.strip()), 300), "matched": "", "context": context_window(lines, line - 1) if lines else [],
        "message": truncate(message, 600), "detection_logic": f"{tool} rule {rule}", "detection_source": f"external:{tool}",
        "checklist": checklist, "cwe": cwe, "owasp": "", "owasp_llm": "", "tags": [tool], "max_action": None,
        "in_test_code": bool(target and target.is_test), "status": "open", "suppression_reason": None,
        "fix": {"summary": truncate(help_text or f"See the {tool} rule {rule} documentation.", 400)},
    }


def parse_sarif(data: dict, tool_hint: str, repo: Path, by_rel: Dict[str, Target], scope: Optional[Set[str]]) -> List[dict]:
    out = []
    for run in data.get("runs", []) or []:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool = (tool_hint or driver.get("name") or "sarif").lower().split()[0]
        rules = {r.get("id"): r for r in driver.get("rules", []) or []}
        for res in run.get("results", []) or []:
            rule_id = res.get("ruleId") or (res.get("rule") or {}).get("id") or "rule"
            meta = rules.get(rule_id, {})
            props = {**(meta.get("properties") or {}), **(res.get("properties") or {})}
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = ((loc.get("artifactLocation") or {}).get("uri") or "").replace("\\", "/")
            uri = re.sub(r"^file:/*(?=[A-Za-z]:|/)", "", uri)
            try:
                p = Path(uri)
                rel = p.resolve().relative_to(repo.resolve()).as_posix() if p.is_absolute() else posixpath.normpath(uri)
            except ValueError:
                continue
            if not rel or rel == "." or rel.startswith("../") or rel == ".." or (scope is not None and rel not in scope):
                continue
            line = int((loc.get("region") or {}).get("startLine") or 1)
            tags = " ".join(str(t) for t in props.get("tags", []) or [])
            cwe = next((f"CWE-{int(m)}" for m in re.findall(r"CWE-(\d+)", tags + " " + json.dumps(meta.get("properties") or {}), re.I)), "")
            title = ((meta.get("shortDescription") or {}).get("text") or (res.get("message") or {}).get("text") or rule_id).split("\n")[0]
            msg = (res.get("message") or {}).get("text") or title
            help_text = (meta.get("help") or {}).get("text") or (meta.get("fullDescription") or {}).get("text") or ""
            out.append(_finding(tool, rule_id, title, msg, _sev(props, res.get("level") or (meta.get("defaultConfiguration") or {}).get("level")),
                                rel, line, by_rel.get(rel), cwe, help_text))
    return out


def _bandit_json(data: dict, repo: Path, by_rel: Dict[str, Target], scope: Optional[Set[str]]) -> List[dict]:
    out = []
    for r in data.get("results", []) or []:
        try:
            rel = Path(r.get("filename", "")).resolve().relative_to(repo.resolve()).as_posix()
        except ValueError:
            continue
        if scope is not None and rel not in scope:
            continue
        sev = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(str(r.get("issue_severity", "")).upper(), "medium")
        cwe = (r.get("issue_cwe") or {}).get("id")
        out.append(_finding("bandit", r.get("test_id", "B000"), r.get("test_name", "bandit finding"), r.get("issue_text", ""), sev, rel,
                            int(r.get("line_number") or 1), by_rel.get(rel), f"CWE-{cwe}" if cwe else "", r.get("more_info", "")))
    return out


def _run(cmd: List[str], repo: Path, timeout: int) -> Tuple[Optional[str], Optional[str]]:
    try:
        proc = subprocess.run(cmd, cwd=str(repo), capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, exc.__class__.__name__
    text = proc.stdout.decode("utf-8", "replace")
    if not text.strip():
        return None, f"exit {proc.returncode}, no output"
    return text, None


def run(repo: Path, targets: List[Target], cfg: dict, tools: List[str], sarif_in: List[str], full: bool) -> Tuple[List[dict], List[str]]:
    by_rel = {t.rel: t for t in targets}
    scope = None if full else set(by_rel)
    out: List[dict] = []
    notes: List[str] = []
    timeout = int(cfg.get("external_timeout_s", 300))
    wanted = [t for t in (TOOLS if "all" in tools else tools) if t in TOOLS]
    for tool in wanted:
        exe = shutil.which(tool)
        if not exe:
            notes.append(f"external: {tool} not installed; skipped")
            continue
        if tool == "semgrep":
            cmd = [exe, "scan", "--config", str(cfg.get("semgrep_config", "p/default")), "--sarif", "--quiet", "--metrics=off", "."]
        elif tool == "bandit":
            cmd = [exe, "-r", ".", "-f", "json", "-q", "-x", ".git,.venv,node_modules,.securecode"]
        else:
            cmd = [exe, "fs", "--scanners", "vuln,secret,misconfig", "--format", "sarif", "--quiet", "."]
        text, err = _run(cmd, repo, timeout)
        if err:
            notes.append(f"external: {tool} failed ({err})")
            continue
        try:
            data = json.loads(text)
        except ValueError:
            notes.append(f"external: {tool} returned non-JSON output")
            continue
        got = _bandit_json(data, repo, by_rel, scope) if tool == "bandit" else parse_sarif(data, tool, repo, by_rel, scope)
        notes.append(f"external: {tool} {len(got)} finding(s)")
        out += got
    for path in sarif_in or []:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            notes.append(f"external: could not read SARIF {path} ({exc.__class__.__name__})")
            continue
        got = parse_sarif(data, "", repo, by_rel, scope)
        notes.append(f"external: imported {len(got)} finding(s) from {Path(path).name}")
        out += got
    return out, notes
