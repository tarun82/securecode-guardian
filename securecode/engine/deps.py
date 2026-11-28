"""Dependency Risk Agent (deterministic half): manifests and lockfiles for npm, PyPI, Go, Cargo, NuGet, Maven and Gradle;
registries, typo/slop-squatting, malicious packages, obfuscation (rule packs), licences; optional OSV and registry
reputation (age, maintainers, repository), cached in ~/.securecode/cache."""
from __future__ import annotations

import datetime
import json
import re
import urllib.error
import urllib.request
from fnmatch import fnmatch
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import netcache
from .config import load_policy
from .files import Target
from .util import levenshtein, path_matches, truncate

NODE_LOCKS = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json"]
PY_LOCKS = ["poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "requirements.lock", "requirements-lock.txt"]
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*(.*)$")
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
NUGET_FILES = ["*.csproj", "*.fsproj", "*.vbproj", "packages.config", "Directory.Packages.props"]
GRADLE_FILES = ["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"]
OSV_TTL = 24 * 3600
META_TTL = 7 * 24 * 3600


def _finding(rule_id, title, severity, rel, line, snippet, message, checklist, cwe, confidence=0.8,
             classification="VERIFIED", extra=None) -> dict:
    f = {
        "rule_id": rule_id, "rule_pack": "deps", "rule_version": "1.0.0", "title": title, "category": "Dependency Security",
        "severity": severity, "confidence": confidence, "classification": classification,
        "file": rel, "line": line, "column": 1, "language": "manifest", "snippet": truncate(snippet, 300), "matched": "",
        "context": [], "message": message, "detection_logic": f"Manifest analysis ({rule_id})", "detection_source": "deterministic",
        "checklist": checklist, "cwe": cwe, "owasp": "A06:2021-Vulnerable and Outdated Components", "owasp_llm": "LLM03:2025 Supply Chain",
        "tags": [], "max_action": None, "in_test_code": False, "status": "open", "suppression_reason": None,
    }
    if extra:
        f.update(extra)
    return f


def _line_of(lines: List[str], needle: str) -> int:
    for i, l in enumerate(lines, 1):
        if needle in l:
            return i
    return 1


def parse_requirements(t: Target) -> List[Tuple[str, str, int]]:
    deps = []
    for i, raw in enumerate(t.lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "-c", "-e", "--")):
            continue
        if line.startswith(("git+", "http://", "https://", "file:")) or " @ " in line:
            deps.append((line, "url", i))
            continue
        m = REQ_LINE.match(line)
        if m:
            deps.append((m.group(1).lower(), m.group(3).strip(), i))
    return deps


def parse_package_json(t: Target) -> Tuple[List[Tuple[str, str, int]], Dict[str, str]]:
    try:
        data = json.loads(t.text or "{}")
    except ValueError:
        return [], {}
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            deps.append((name, str(spec), _line_of(t.lines, f'"{name}"')))
    return deps, data.get("scripts") or {}


PEP508 = re.compile(r"['\"]([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*([^'\"]*)['\"]")


def parse_pyproject(t: Target) -> List[Tuple[str, str, int]]:
    deps: List[Tuple[str, str, int]] = []
    section, in_list = "", False
    for i, raw in enumerate(t.lines, 1):
        s = raw.split("#", 1)[0].strip()
        if s.startswith("[") and not in_list:
            section = s
            continue
        if in_list:
            body = s
        elif section in ("[project]", "[project.optional-dependencies]", "[dependency-groups]") and re.match(r"^[\w\-]+\s*=\s*\[", s):
            if section == "[project]" and not s.startswith(("dependencies", "optional-dependencies")):
                continue
            body, in_list = s.split("[", 1)[1], True
        elif section.startswith("[tool.poetry") and "dependencies" in section:
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*=\s*(.+)$", s)
            if m and m.group(1).lower() != "python":
                spec = m.group(2).strip().strip("\"'")
                deps.append((m.group(1).lower(), "==" + spec if re.match(r"^\d", spec) else spec, i))
            continue
        else:
            continue
        for m in PEP508.finditer(body):
            deps.append((m.group(1).lower(), m.group(3).strip(), i))
        if body.rstrip().endswith("]"):
            in_list = False
    return deps


def parse_go_mod(t: Target) -> List[Tuple[str, str, int]]:
    deps, block = [], False
    for i, raw in enumerate(t.lines, 1):
        s = raw.split("//", 1)[0].strip()
        if s.startswith("require ("):
            block = True
            continue
        if block and s == ")":
            block = False
            continue
        m = re.match(r"^(?:require\s+)?([\w.\-~/]+\.[\w.\-~/]+)\s+(v[\w.\-+]+)$", s) if (block or s.startswith("require ")) else None
        if m:
            deps.append((m.group(1), m.group(2), i))
    return deps


def parse_cargo(t: Target) -> List[Tuple[str, str, int]]:
    deps, section, table_dep = [], "", None
    for i, raw in enumerate(t.lines, 1):
        s = raw.split("#", 1)[0].strip()
        if s.startswith("["):
            section, table_dep = s, None
            m = re.match(r"^\[(?:.*\.)?(?:dev-|build-)?dependencies\.([\w\-]+)\]$", s)
            if m:
                table_dep = m.group(1)
            continue
        if table_dep:
            m = re.match(r"^(version|git|path)\s*=\s*\"([^\"]*)\"", s)
            if m and m.group(1) != "path":
                deps.append((table_dep, m.group(2) if m.group(1) == "version" else "url", i))
                table_dep = None
            continue
        if not re.match(r"^\[(?:.*\.)?(?:dev-|build-)?dependencies\]$", section):
            continue
        m = re.match(r"^([\w\-]+)\s*=\s*(.+)$", s)
        if not m:
            continue
        name, val = m.group(1), m.group(2).strip()
        if val.startswith("\""):
            deps.append((name, val.strip("\""), i))
        elif "git" in val and re.search(r"\bgit\s*=", val):
            deps.append((name, "url", i))
        elif not re.search(r"\bpath\s*=", val) and not re.search(r"\bworkspace\s*=\s*true", val):
            v = re.search(r"\bversion\s*=\s*\"([^\"]*)\"", val)
            deps.append((name, v.group(1) if v else "", i))
    return deps


def cargo_lock_versions(path: Path) -> Dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    return {m.group(1): m.group(2) for m in re.finditer(r'\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"', text)}


def parse_nuget(t: Target) -> List[Tuple[str, str, int]]:
    deps = []
    for i, line in enumerate(t.lines, 1):
        m = re.search(r"<(?:PackageReference|PackageVersion|GlobalPackageReference)\s+[^>]*?(?:Include|Update)\s*=\s*\"([^\"]+)\"", line, re.I)
        if not m:
            m2 = re.search(r"<package\s+[^>]*?id\s*=\s*\"([^\"]+)\"[^>]*?version\s*=\s*\"([^\"]*)\"", line, re.I)
            if m2:
                deps.append((m2.group(1), m2.group(2), i))
            continue
        v = re.search(r"\bVersion\s*=\s*\"([^\"]*)\"", line, re.I)
        if not v:
            nxt = " ".join(t.lines[i:i + 3])
            v = re.search(r"<Version>\s*([^<]+?)\s*</Version>", nxt, re.I)
        if v:
            deps.append((m.group(1), v.group(1), i))
    return deps


def parse_maven(t: Target) -> List[Tuple[str, str, int]]:
    text = t.text or ""
    props = {m.group(1): m.group(2).strip() for m in re.finditer(r"<([\w.\-]+)>([^<${}]+)</\1>",
                                                                  (re.search(r"<properties>(.*?)</properties>", text, re.S) or [None, ""])[1])}
    deps = []
    for m in re.finditer(r"<(dependency|plugin)>(.*?)</\1>", text, re.S):
        body = m.group(2)
        g, a = re.search(r"<groupId>\s*([^<]+?)\s*</groupId>", body), re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", body)
        v = re.search(r"<version>\s*([^<]+?)\s*</version>", body)
        if not (g and a):
            continue
        ver = v.group(1) if v else ""
        ver = re.sub(r"\$\{([\w.\-]+)\}", lambda x: props.get(x.group(1), x.group(0)), ver)
        line = text.count("\n", 0, m.start() + body.find("<artifactId>")) + 1
        deps.append((f"{g.group(1)}:{a.group(1)}", ver if v else "managed", line))
    return deps


GRADLE_DEP = re.compile(r"\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor|"
                        r"kapt|ksp|classpath|compile|testCompile)\s*\(?\s*[\"']([\w.\-]+):([\w.\-]+):([^\"'@:]+)[\"']")


def parse_gradle(t: Target) -> List[Tuple[str, str, int]]:
    return [(f"{m.group(1)}:{m.group(2)}", m.group(3).strip(), i) for i, line in enumerate(t.lines, 1) for m in GRADLE_DEP.finditer(line)]


def _floating(eco: str, spec: str) -> bool:
    s = spec.strip()
    if s == "managed":
        return False
    if eco == "Maven":
        return (not s or s.upper() in ("LATEST", "RELEASE") or "+" in s or s.startswith("latest.") or s.endswith("-SNAPSHOT")
                or "${" in s or (s[:1] in "[(" and "," in s))
    if eco == "NuGet":
        return "*" in s or (s[:1] in "[(" and "," in s)
    if eco == "crates.io":
        return s in ("", "*") or s.startswith(">")
    return False


def _insecure_repos(t: Target) -> List[dict]:
    """Plain-HTTP package feeds and repositories (MITM can swap any dependency)."""
    base = t.rel.rsplit("/", 1)[-1].lower()
    if not (base in ("nuget.config", "pom.xml", "settings.xml", ".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", "uv.toml")
            or path_matches(t.rel, GRADLE_FILES + ["requirements*.txt"])):
        return []
    out = []
    for i, line in enumerate(t.lines, 1):
        m = re.search(r"http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])[\w.\-]+(?::\d+)?[^\s\"'<>)]*", line)
        if m and re.search(r"(?i)registry|index|<url>|url\s*[=(:]|uri\s*\(|<add\s|value\s*=|repositor|maven", line):
            out.append(_finding("SCG-DEP-012", "Package repository over plain HTTP", "high", t.rel, i, line.strip(),
                                "Dependencies fetched over HTTP can be replaced in transit; every build would run the attacker's code.",
                                ["B4"], "CWE-494", 0.85, extra={"url": m.group(0)}))
    return out


def _known() -> dict:
    return load_policy("known_packages.json")


def _squat(name: str, eco: str, known: dict) -> Optional[str]:
    popular = known.get("popular", {}).get(eco, [])
    if name in popular or len(name) < 5:
        return None
    for p in popular:
        if abs(len(p) - len(name)) <= 1 and levenshtein(name, p, 1) == 1:
            return p
        if len(p) == len(name):
            diff = [i for i in range(len(p)) if p[i] != name[i]]
            if len(diff) == 2 and diff[1] == diff[0] + 1 and p[diff[0]] == name[diff[1]] and p[diff[1]] == name[diff[0]]:
                return p
        if name.replace("-", "").replace("_", "") == p.replace("-", "").replace("_", "") and name != p:
            return p
    return None


def _check_registry_config(t: Target, cfg: dict) -> List[dict]:
    out = []
    approved = [a.lower() for a in cfg.get("approved_registries", [])]
    for i, line in enumerate(t.lines, 1):
        m = re.search(r"(?i)(?:^\s*(?:registry|index-url|index_url|extra-index-url|url)\s*[=:]\s*|--(?:extra-)?index-url\s+)(\S+)", line)
        if not m:
            continue
        url = m.group(1).strip("\"'")
        if "extra-index-url" in line.lower():
            out.append(_finding("SCG-DEP-007", "--extra-index-url enables dependency confusion", "high", t.rel, i, line.strip(),
                                "pip resolves the highest version across ALL indexes, so an attacker can publish your internal package name on PyPI.",
                                ["B4"], "CWE-427", 0.85))
        elif approved and not any(a in url.lower() for a in approved):
            out.append(_finding("SCG-DEP-008", "Package registry is not an approved internal mirror", "medium", t.rel, i, line.strip(),
                                "Installs bypass the internal proxy (quarantine window, malware scanning, license checks).",
                                ["B4"], "CWE-829", 0.8))
    return out


def _osv(batch: List[Tuple[str, str, str]]) -> Dict[int, List[dict]]:
    """OSV advisories per batch index; results are cached for a day per package@version."""
    found: Dict[int, List[dict]] = {}
    todo = []
    for i, (n, v, e) in enumerate(batch):
        hit = netcache.get(f"osv|{e}|{n}|{v}", OSV_TTL)
        if hit is None:
            todo.append(i)
        elif hit:
            found[i] = hit
    for start in range(0, len(todo), 500):
        chunk = todo[start:start + 500]
        queries = [{"package": {"name": batch[i][0], "ecosystem": batch[i][2]}, "version": batch[i][1]} for i in chunk]
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps({"queries": queries}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:  # nosec - fixed https endpoint
            results = json.loads(resp.read().decode()).get("results", [])
        for i, r in zip(chunk, results):
            vulns = [{"id": x.get("id")} for x in r.get("vulns", []) or []]
            netcache.put(f"osv|{batch[i][2]}|{batch[i][0]}|{batch[i][1]}", vulns)
            if vulns:
                found[i] = vulns
    return found


def _get_json(url: str, limit: int = 8 * 1024 * 1024):
    req = urllib.request.Request(url, headers={"User-Agent": "securecode-guardian (dependency reputation check)", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=8) as resp:  # nosec - fixed https registry endpoints
        return json.loads(resp.read(limit + 1)[:limit].decode("utf-8", "replace"))


def _days_since(stamp: str) -> Optional[int]:
    try:
        d = datetime.datetime.strptime(stamp[:19].replace(" ", "T"), "%Y-%m-%dT%H:%M:%S")
    except (ValueError, TypeError):
        return None
    return max(0, (datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - d).days)


def _meta(name: str, eco: str) -> Optional[dict]:
    """Public registry facts for one package: exists, age, maintainers, versions, repository, licence. None = unknown."""
    key = f"meta|{eco}|{name}"
    cached = netcache.get(key, META_TTL)
    if cached is not None:
        return cached
    try:
        if eco == "npm":
            d = _get_json(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
            lic = d.get("license")
            info = {"exists": True, "created": (d.get("time") or {}).get("created"), "maintainers": len(d.get("maintainers") or []),
                    "versions": len(d.get("versions") or {}), "repository": bool(d.get("repository")),
                    "license": lic.get("type") if isinstance(lic, dict) else lic}
        elif eco == "PyPI":
            d = _get_json(f"https://pypi.org/pypi/{name}/json")
            inf = d.get("info") or {}
            uploads = [f.get("upload_time_iso_8601") or f.get("upload_time") for rel in (d.get("releases") or {}).values() for f in rel]
            urls = " ".join(str(v) for v in (inf.get("project_urls") or {}).values()) + " " + str(inf.get("home_page") or "")
            classifiers = [c.split("::")[-1].strip() for c in inf.get("classifiers") or [] if c.startswith("License ::")]
            lic = inf.get("license_expression") or (classifiers[0] if classifiers else "") or (inf.get("license") or "")[:60]
            info = {"exists": True, "created": min([u for u in uploads if u] or [None]) if any(uploads) else None,
                    "maintainers": None, "versions": len(d.get("releases") or {}),
                    "repository": bool(re.search(r"github\.com|gitlab\.com|bitbucket\.org|codeberg\.org", urls)), "license": lic}
        elif eco == "crates.io":
            d = _get_json(f"https://crates.io/api/v1/crates/{name}")
            c = d.get("crate") or {}
            vers = d.get("versions") or []
            info = {"exists": True, "created": c.get("created_at"), "maintainers": None, "versions": len(vers),
                    "repository": bool(c.get("repository")), "license": (vers[0].get("license") if vers else None)}
        else:
            return None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            info = {"exists": False}
        else:
            return None
    except (urllib.error.URLError, OSError, ValueError):
        return None
    netcache.put(key, info)
    return info


def _licence_class(lic: Optional[str], policy: dict) -> Optional[str]:
    if lic is None:
        return None
    text = str(lic).strip() or "Unknown"
    parts = [p.strip("() ") for p in re.split(r"\s+OR\s+", text)] if " OR " in text else [text]
    def cls(p: str) -> Optional[str]:
        if any(fnmatch(p.lower(), pat.lower()) for pat in policy.get("deny", [])):
            return "deny"
        if any(fnmatch(p.lower(), pat.lower()) for pat in policy.get("review", [])):
            return "review"
        return None
    results = [cls(p) for p in parts]
    if None in results:
        return None  # an OR choice includes an acceptable licence
    return "deny" if "deny" in results else "review"


def _licence_finding(name: str, eco: str, lic: str, level: str, rel: str, line: int, source: str) -> dict:
    sev = "high" if level == "deny" else "medium"
    what = "is not allowed for distribution" if level == "deny" else "needs legal review before distribution"
    return _finding("SCG-DEP-014", f"Dependency licence '{truncate(str(lic), 40)}' {what}: {name}", sev, rel, line, f"{name} ({lic})",
                    f"{eco} package licence from {source}. Copyleft, network-copyleft, source-available or unknown licences can "
                    "oblige you to publish your code or forbid commercial use once the software is shared outside the company.",
                    ["A3", "B4"], "CWE-1104", 0.8,
                    extra={"license": lic, "ecosystem": eco, "category": "Governance", "owasp": "", "owasp_llm": ""})


def scan(repo: Path, targets: List[Target], cfg: dict, online: bool) -> Tuple[List[dict], List[str]]:
    out: List[dict] = []
    notes: List[str] = []
    known = _known()
    bad = known.get("malicious", {})
    pinned_for_osv: List[Tuple[str, str, str, str, int]] = []
    to_verify: List[Tuple[str, str, str, int]] = []
    lic_policy = load_policy("licenses.json")
    lic_findings: List[dict] = []

    for t in targets:
        if t.text is None:
            continue
        base = t.rel.rsplit("/", 1)[-1]
        folder = repo / (t.rel.rsplit("/", 1)[0] if "/" in t.rel else "")
        if base in (".npmrc", "pip.conf", "pip.ini", "uv.toml", ".yarnrc", ".yarnrc.yml") or path_matches(t.rel, ["requirements*.txt"]):
            out.extend(_check_registry_config(t, cfg))
        out.extend(_insecure_repos(t))
        if base == "package.json":
            for lock in ("package-lock.json", "npm-shrinkwrap.json"):
                lp = folder / lock
                if lp.is_file() and lp.stat().st_size <= 32 * 1024 * 1024:
                    rel = (t.rel.rsplit("/", 1)[0] + "/" if "/" in t.rel else "") + lock
                    lic_findings.extend(_lockfile_licences(lp.read_text(encoding="utf-8", errors="replace"), rel, lic_policy))
                    break

        eco, deps, scripts = None, [], {}
        lock_versions: Dict[str, str] = {}
        if base == "package.json":
            eco = "npm"
            deps, scripts = parse_package_json(t)
            if deps and not any((folder / l).exists() for l in NODE_LOCKS):
                out.append(_finding("SCG-DEP-002", "No lockfile for npm dependencies", "medium", t.rel, 1, base,
                                    "Without a lockfile every install can resolve different (possibly malicious) transitive versions.",
                                    ["B4"], "CWE-1357"))
            for s in INSTALL_SCRIPTS:
                if s in scripts:
                    out.append(_finding("SCG-DEP-004", f"Install-time script '{s}' in package.json", "medium", t.rel, _line_of(t.lines, f'"{s}"'),
                                        f'"{s}": "{truncate(scripts[s], 120)}"', "Install hooks run arbitrary code on every developer and CI machine.",
                                        ["B4"], "CWE-829", 0.6, "POSSIBLE"))
        elif path_matches(t.rel, ["requirements*.txt"]):
            eco, deps = "PyPI", parse_requirements(t)
        elif base == "pyproject.toml":
            eco, deps = "PyPI", parse_pyproject(t)
            if deps and not any((folder / l).exists() for l in PY_LOCKS):
                out.append(_finding("SCG-DEP-002", "No lockfile for Python project dependencies", "low", t.rel, 1, base,
                                    "Use uv.lock / poetry.lock with hashes for reproducible, tamper-evident installs.", ["B4"], "CWE-1357", 0.7))
        elif base == "go.mod":
            eco, deps = "Go", parse_go_mod(t)
            if deps and not (folder / "go.sum").exists():
                out.append(_finding("SCG-DEP-002", "No go.sum for Go module dependencies", "medium", t.rel, 1, base,
                                    "go.sum pins the hash of every module; without it downloads are not verified.", ["B4"], "CWE-1357", 0.8))
        elif base == "Cargo.toml":
            eco, deps = "crates.io", parse_cargo(t)
            lock_versions = cargo_lock_versions(folder / "Cargo.lock")
            if deps and not lock_versions and not (repo / "Cargo.lock").exists():
                out.append(_finding("SCG-DEP-002", "No Cargo.lock for Rust dependencies", "low", t.rel, 1, base,
                                    "Commit Cargo.lock so builds use the reviewed, checksummed crate versions.", ["B4"], "CWE-1357", 0.7))
        elif path_matches(t.rel, NUGET_FILES):
            eco, deps = "NuGet", parse_nuget(t)
        elif base == "pom.xml":
            eco, deps = "Maven", parse_maven(t)
        elif path_matches(t.rel, GRADLE_FILES):
            eco, deps = "Maven", parse_gradle(t)
        if not eco:
            continue

        unpinned = []
        first_unpinned_line = 0
        for name, spec, line in deps:
            if spec == "url" or re.match(r"^(git\+|https?:|file:|github:|git:|link:)", spec) or name.startswith(("git+", "http")):
                out.append(_finding("SCG-DEP-003", "Dependency installed from URL / git instead of registry", "medium", t.rel, line,
                                    f"{name} {spec if spec != 'url' else ''}".strip(), "Bypasses registry provenance, quarantine and vulnerability scanning.",
                                    ["B4"], "CWE-829"))
                continue
            key = name.lower()
            bad_versions = bad.get(eco, {}).get(key)
            if bad_versions is not None:
                if bad_versions == "*" or any(v in spec for v in bad_versions):
                    out.append(_finding("SCG-DEP-006", f"Known malicious package '{name}'", "critical", t.rel, line, f"{name} {spec}",
                                        "This package (or version) is a documented malware/typosquat.", ["B4"], "CWE-506", 0.95))
                    continue
            target = _squat(key, eco, known)
            if target:
                out.append(_finding("SCG-DEP-005", f"Possible typosquat / slopsquat: '{name}' (did you mean '{target}'?)", "high", t.rel, line,
                                    f"{name} {spec}", "Name is one edit away from a popular package. AI assistants hallucinate such names and attackers register them.",
                                    ["B4"], "CWE-1357", 0.45, "POSSIBLE"))
            if eco == "PyPI":
                if not re.match(r"^===?\s*[\w.]+", spec):
                    unpinned.append(name)
                else:
                    pinned_for_osv.append((name, re.sub(r"^===?\s*", "", spec).split(";")[0].strip(), eco, t.rel, line))
            elif eco == "npm":
                if spec in ("*", "latest", "", "x") or spec.startswith(">") or "||" in spec:
                    unpinned.append(name)
                else:
                    ver = re.sub(r"^[\^~=v]", "", spec)
                    if re.match(r"^\d+\.\d+\.\d+", ver):
                        pinned_for_osv.append((name, ver, eco, t.rel, line))
            elif eco == "Go":
                pinned_for_osv.append((name, spec.lstrip("v").replace("+incompatible", ""), eco, t.rel, line))
            elif _floating(eco, spec):
                unpinned.append(name)
                first_unpinned_line = first_unpinned_line or line
            else:
                if eco == "crates.io":
                    ver = lock_versions.get(name) or (spec.lstrip("= ") if spec.startswith("=") else "")
                else:
                    ver = re.sub(r"^[\[= ]+|\]$", "", spec)
                if re.match(r"^\d+\.\d+(\.\d+)?", ver):
                    pinned_for_osv.append((name, ver, eco, t.rel, line))
            if eco in ("npm", "PyPI", "crates.io") and key not in known.get("popular", {}).get(eco, []):
                to_verify.append((name, eco, t.rel, line))
        if unpinned:
            sev = "medium" if eco in ("npm", "Maven", "NuGet") else "low"
            out.append(_finding("SCG-DEP-001", f"{len(unpinned)} unpinned dependenc{'y' if len(unpinned) == 1 else 'ies'} in {base}", sev, t.rel,
                                first_unpinned_line or _line_of(t.lines, unpinned[0]), ", ".join(unpinned[:12]) + (" ..." if len(unpinned) > 12 else ""),
                                "Floating versions pull whatever is newest at install time (including freshly published malicious releases).",
                                ["B4"], "CWE-1357", 0.85, extra={"packages": unpinned}))

    if online and (pinned_for_osv or to_verify):
        try:
            batch = pinned_for_osv[:500]
            vulns = _osv([(n, v, e) for n, v, e, _, _ in batch])
            for i, vlist in vulns.items():
                n, v, e, rel, line = batch[i]
                ids = ", ".join(x.get("id", "") for x in vlist[:5])
                out.append(_finding("SCG-DEP-010", f"Known vulnerabilities in {n}@{v}", "high", rel, line, f"{n}=={v}",
                                    f"OSV reports {len(vlist)} advisory(ies): {ids}", ["B4"], "CWE-1395", 0.95,
                                    extra={"advisories": [x.get("id") for x in vlist]}))
        except Exception as exc:  # network is optional
            notes.append(f"OSV lookup skipped: {exc.__class__.__name__}")
        th = cfg.get("dependency_reputation", {}) or {}
        new_days, very_new_days = int(th.get("new_package_days", 90)), int(th.get("very_new_package_days", 30))
        seen = set()
        for name, eco, rel, line in to_verify[: int(th.get("max_lookups", 150))]:
            if (eco, name) in seen:
                continue
            seen.add((eco, name))
            meta = _meta(name, eco)
            if meta is None:
                continue
            if not meta.get("exists"):
                out.append(_finding("SCG-DEP-011", f"Package '{name}' does not exist on public registry (hallucinated?)", "high", rel, line, name,
                                    "LLM-suggested packages that do not exist can be registered by attackers (slopsquatting). Verify it exists in the approved internal mirror.",
                                    ["B4"], "CWE-1357", 0.45, "POSSIBLE"))
                continue
            age = _days_since(meta.get("created") or "")
            signals = []
            if age is not None and age < new_days:
                signals.append(f"first published {age} day(s) ago")
            if meta.get("maintainers") == 1:
                signals.append("single maintainer")
            if meta.get("versions") is not None and meta["versions"] <= 2:
                signals.append(f"only {meta['versions']} release(s)")
            if not meta.get("repository"):
                signals.append("no linked source repository")
            very_new = age is not None and age < very_new_days
            if very_new or len(signals) >= 2:
                out.append(_finding("SCG-DEP-013", f"Low-reputation dependency '{name}': {', '.join(signals)}", "medium" if very_new or len(signals) >= 3 else "low",
                                    rel, line, name, "New, single-maintainer or source-less packages are where most malicious and slopsquatted "
                                    "packages live. Confirm the package is the one you meant, review its code, or wait out the internal quarantine window.",
                                    ["B4"], "CWE-1357", 0.5, "POSSIBLE", extra={"reputation": {"age_days": age, **{k: meta.get(k) for k in ("maintainers", "versions", "repository")}}}))
            level = _licence_class(meta.get("license"), lic_policy)
            if level and not any(f.get("ecosystem") == eco and f["title"].endswith(f": {name}") for f in lic_findings):
                lic_findings.append(_licence_finding(name, eco, meta.get("license") or "Unknown", level, rel, line, "the public registry"))
        netcache.save()
    out.extend(lic_findings[: int(lic_policy.get("max_findings", 50))])
    return out, notes


def _lockfile_licences(text: str, rel: str, policy: dict) -> List[dict]:
    """npm lockfiles (v2/v3) record each installed package's licence: an offline licence check."""
    try:
        packages = (json.loads(text or "{}").get("packages") or {})
    except ValueError:
        return []
    lines = text.splitlines()
    out = []
    for path, info in packages.items():
        if not path or not isinstance(info, dict) or "license" not in info:
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        lic = info.get("license")
        lic = lic.get("type") if isinstance(lic, dict) else lic
        level = _licence_class(lic, policy)
        if level:
            out.append(_licence_finding(name, "npm", lic, level, rel, _line_of(lines, f'"{path}"'), "the lockfile"))
    return out
