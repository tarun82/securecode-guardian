"""Tier-5 release-readiness checks (FR-201 tier 5): publisher, provenance, package integrity, code signing,
marketplace compliance, third-party trust. Repo-level, deterministic, offline. Capped at 'review' - they gate a
publication, not an everyday commit."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List

from .files import Target
from .util import path_matches

PUBLISH_FILES = ["package.json", "pyproject.toml", "setup.py", "setup.cfg", "Cargo.toml", "*.csproj", "*.nuspec", "pom.xml",
                 "build.gradle*", "SKILL.md", "plugin.xml", "manifest.json", ".github/workflows/*", ".gitlab-ci.yml",
                 "azure-pipelines*.yml", "Jenkinsfile", "LICENSE*", "SECURITY.md", "CHANGELOG*", "*.lock", "package-lock.json",
                 "requirements*.txt", "pnpm-lock.yaml", "yarn.lock"]
PROVENANCE = re.compile(r"(?i)(--provenance|attest-build-provenance|slsa-github-generator|slsa-framework|cosign attest|in-toto|"
                        r"gh attestation|pypa/gh-action-pypi-publish)")
SIGNING = re.compile(r"(?i)(cosign sign|sigstore|gpg (?:--batch )?(?:--detach-sign|--sign|-s?ab)|signtool|jarsigner|"
                     r"vsce [^\n]*--sign|azure/trusted-signing|notation sign|codesign\b|osslsigncode|nuget sign)")
SBOM = re.compile(r"(?i)(cyclonedx|anchore/sbom-action|\bsyft\b|spdx|npm sbom|microsoft/sbom-tool|sbom-tool)")
TELEMETRY = re.compile(r"(?i)(telemetry|applicationinsights|appinsights|posthog|segment\.io|mixpanel|google-analytics|sentry)")


def _f(rule_id, title, rel, snippet, message, checklist, cwe, severity="medium", fix=""):
    return {
        "rule_id": rule_id, "rule_pack": "publishing", "rule_version": "1.0.0", "title": title, "category": "Supply Chain Governance",
        "severity": severity, "confidence": 0.8, "classification": "VERIFIED", "file": rel, "line": 1, "column": 1, "language": "repo",
        "snippet": snippet, "matched": "", "context": [], "message": message, "detection_logic": f"Release-readiness check {rule_id} (tier 5)",
        "detection_source": "deterministic", "checklist": checklist, "cwe": cwe, "owasp": "A08:2021-Software and Data Integrity Failures",
        "owasp_llm": "LLM03:2025 Supply Chain", "tags": ["tier5"], "max_action": "review", "in_test_code": False,
        "status": "open", "suppression_reason": None, "fix": {"summary": fix},
    }


def scan(repo: Path, targets: List[Target], ctx: dict, files: List[str], full: bool) -> List[dict]:
    if ctx.get("risk_tier", {}).get("tier", 0) < 5:
        return []
    if not full and not any(path_matches(t.rel, PUBLISH_FILES) for t in targets):
        return []
    read = lambda rel, n=200_000: (repo / rel).read_text(encoding="utf-8", errors="replace")[:n] if (repo / rel).is_file() else ""
    has = lambda pats: [f for f in files if path_matches(f, pats)]
    pipelines = has([".github/workflows/*", ".gitlab-ci.yml", "azure-pipelines*.yml", "Jenkinsfile", ".circleci/*"])
    pipe_text = "\n".join(read(p) for p in pipelines[:20])
    out: List[dict] = []

    # PUB-001 publisher verification
    missing = []
    if "package.json" in files:
        try:
            pkg = json.loads(read("package.json") or "{}")
        except ValueError:
            pkg = {}
        if not pkg.get("private"):
            need = ["author", "repository", "license"] + (["publisher"] if isinstance(pkg.get("engines"), dict) and "vscode" in pkg["engines"] else [])
            missing += [f"package.json:{k}" for k in need if not pkg.get(k)]
    if "pyproject.toml" in files:
        py = read("pyproject.toml")
        if re.search(r"(?m)^\[project\]", py):
            missing += [f"pyproject.toml:{k}" for k, rx in (("authors", r"(?m)^authors\s*="), ("urls", r"(?m)^\[project\.urls\]"), ("license", r"(?m)^license\s*="))
                        if not re.search(rx, py)]
    for sk in has(["SKILL.md"])[:3]:
        if not re.search(r"(?m)^\s*owner\s*:", read(sk, 5000)):
            missing.append(f"{sk}:owner")
    if missing:
        out.append(_f("SCG-PUB-001", "Publisher identity metadata incomplete for a published artifact", missing[0].split(":")[0],
                      "missing: " + ", ".join(missing[:8]),
                      "Consumers of public packages, extensions and MCP servers verify who published them. Missing author/publisher/repository/owner "
                      "metadata blocks marketplace verification and makes impersonation easier.", ["A4"], "CWE-1059",
                      fix="Fill author/publisher, repository URL and license in the manifest; use a verified publisher / org account on the registry."))

    # PUB-002 provenance
    if not PROVENANCE.search(pipe_text):
        out.append(_f("SCG-PUB-002", "No build provenance attestation for released artifacts", pipelines[0] if pipelines else ".github/workflows",
                      "no SLSA / npm --provenance / attest-build-provenance / trusted publishing found" if pipelines else "no release pipeline found",
                      "Without provenance, consumers cannot verify that a published artifact was built from this repository by CI rather than a developer laptop.",
                      ["D3"], "CWE-494", "high",
                      fix="Publish from CI only. GitHub: permissions id-token: write + actions/attest-build-provenance, `npm publish --provenance`, PyPI trusted publishing."))

    # PUB-003 package integrity
    integrity = []
    if "package.json" in files and not has(["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb"]):
        integrity.append("npm lockfile missing")
    py_manifests = has(["requirements*.txt", "pyproject.toml"])
    if py_manifests and not has(["uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock"]) and not any("--hash=" in read(r) for r in has(["requirements*.txt"])):
        integrity.append("Python dependencies not hash-locked (no uv/poetry lock, no --hash)")
    if integrity:
        out.append(_f("SCG-PUB-003", "Package integrity not enforced for a published artifact", (py_manifests or ["package.json"])[0],
                      "; ".join(integrity), "Published releases must resolve exactly the dependency bytes that were reviewed; hash-locked installs stop "
                      "substituted or compromised versions.", ["B4"], "CWE-353", "high",
                      fix="Commit a lockfile with integrity hashes (npm ci / uv lock / pip-compile --generate-hashes) and install with it in CI."))

    # PUB-004 code signing
    if not SIGNING.search(pipe_text):
        out.append(_f("SCG-PUB-004", "Released artifacts are not signed", pipelines[0] if pipelines else ".github/workflows",
                      "no cosign / sigstore / signtool / gpg / notation signing step in pipelines",
                      "Unsigned binaries, containers and extensions cannot be verified after download; marketplaces and enterprise allow-lists increasingly require signatures.",
                      ["D3"], "CWE-347",
                      fix="Sign in CI: containers with cosign (keyless), Windows binaries with signtool / Trusted Signing, packages via registry signing."))

    # PUB-005 marketplace compliance
    gaps = [n for n, pats in (("LICENSE", ["LICENSE", "LICENSE.*", "COPYING"]), ("SECURITY.md (vulnerability disclosure)", ["SECURITY.md", ".github/SECURITY.md"]),
                              ("README", ["README*"]), ("CHANGELOG", ["CHANGELOG*", "HISTORY*"])) if not has(pats)]
    code_text = "\n".join(read(f, 50_000) for f in files if f.endswith((".py", ".js", ".ts")) and "/test" not in f)[:2_000_000]
    if TELEMETRY.search(code_text) and not has(["PRIVACY*", "privacy*"]) and "telemetry" not in read(next(iter(has(["README*"])), ""), 100_000).lower():
        gaps.append("telemetry disclosure (PRIVACY.md or README section)")
    if gaps:
        out.append(_f("SCG-PUB-005", "Marketplace / public release compliance items missing", ".", "missing: " + ", ".join(gaps),
                      "Public marketplaces and registries expect license, security contact, documentation, change history and telemetry disclosure.",
                      ["A3"], "CWE-1059", fix="Add the missing files; declare telemetry and provide an opt-out."))

    # PUB-006 third-party trust
    if not SBOM.search(pipe_text):
        out.append(_f("SCG-PUB-006", "No SBOM generated for third-party components", pipelines[0] if pipelines else ".github/workflows",
                      "no CycloneDX / SPDX / syft / sbom-tool step",
                      "An SBOM lets consumers and your own incident response see every third-party component shipped, and is required by many customer and government buyers.",
                      ["B4"], "CWE-1395", fix="Generate an SBOM in the release job (e.g. anchore/sbom-action or cyclonedx-py / cyclonedx-npm) and attach it to the release."))
    return out
