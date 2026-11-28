"""IDE extension analysis (FR-300): inventory, static permission / data-flow hints, marketplace reputation, red flags.

Machine-level and advisory: results never gate a commit. Offline by default; --online sends only extension and
publisher IDs to the VS Code Marketplace, Open VSX and (for open-source repositories) the GitHub API.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Dict, List, Optional

from .config import load_policy
from .util import read_json, truncate, write_json

EDITORS = [
    ("vscode", "VS Code", ".vscode/extensions", "marketplace"),
    ("vscode-insiders", "VS Code Insiders", ".vscode-insiders/extensions", "marketplace"),
    ("cursor", "Cursor", ".cursor/extensions", "openvsx"),
    ("antigravity", "Antigravity", ".antigravity/extensions", "openvsx"),
    ("windsurf", "Windsurf", ".windsurf/extensions", "openvsx"),
    ("vscodium", "VSCodium", ".vscode-oss/extensions", "openvsx"),
    ("kiro", "Kiro", ".kiro/extensions", "openvsx"),
]
# App-data folder name for each editor. Enablement (enabled / disabled) lives there, not in the install folder.
USER_DATA = {
    "vscode": "Code", "vscode-insiders": "Code - Insiders", "cursor": "Cursor",
    "antigravity": "Antigravity", "windsurf": "Windsurf", "vscodium": "VSCodium", "kiro": "Kiro",
}
STATUS_LABEL = {"enabled": "Enabled", "disabled": "Disabled", "disabled-workspace": "Disabled here"}
# A disabled extension is still on disk. Global disable cuts the score to a quarter and, unless it is
# known malicious or denied by policy, drops attention to Low because the editor will not run it.
DISABLED_RISK = 0.25
WORKSPACE_DISABLED_RISK = 0.6
GALLERY = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
OPENVSX = "https://open-vsx.org/api"
MALICIOUS_LIST = "https://main.vscode-cdn.net/extensions/marketplace.json"
SKIP_DIRS = {"test", "tests", "__tests__", ".git", "typings", "@types", "docs", "examples"}
CODE_EXT = (".js", ".cjs", ".mjs")
NATIVE_EXT = (".node", ".exe", ".dll", ".so", ".dylib")
# This product. An installed copy is sideloaded, so reviewing it flags our own scanner.
SELF_ID = "pqe-security.securecode-guardian"

FLAG_LABELS = {
    "known_malicious": "Known malicious (VS Code Marketplace takedown list)",
    "denied_by_policy": "Denied by organisation policy",
    "newly_created_publisher": "Newly created publisher",
    "publisher_recently_changed": "Publisher recently changed",
    "multiple_abandoned_plugins": "Multiple abandoned plugins",
    "no_verifiable_identity": "No verifiable identity",
    "not_in_marketplace": "Not found in any marketplace (sideloaded or removed)",
    "deprecated": "Deprecated by its publisher",
}


def policy() -> dict:
    return load_policy("extensions.json")


def state_path() -> Path:
    return Path.home() / ".securecode" / "extensions-state.json"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _days_since(iso: Optional[str]) -> Optional[int]:
    try:
        dt = datetime.strptime(str(iso)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return max(0, (_now() - dt).days)


def _jsonc(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    text = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", text, flags=re.S)
    text = re.sub(r",\s*([}\]])", r"\1", text)
    try:
        return json.loads(text)
    except ValueError:
        return {}


# ---------------------------------------------------------------- inventory

def inventory(home: Path = None, editors: List[str] = None, extra: List[str] = None) -> List[dict]:
    home = home or Path.home()
    roots = [(key, name, home / rel, market) for key, name, rel, market in EDITORS if not editors or key in editors]
    roots += [("custom", "Custom", Path(p), "marketplace") for p in (extra or [])]
    out = []
    for key, name, root, market in roots:
        if not root.is_dir():
            continue
        meta = {}
        for e in read_json(root / "extensions.json", []) or []:
            rel = e.get("relativeLocation") or Path(((e.get("location") or {}).get("path") or "")).name
            meta[rel] = e
        obsolete = read_json(root / ".obsolete", {}) or {}
        for d in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
            if d.name in obsolete:
                continue
            man = read_json(d / "package.json", None)
            if not isinstance(man, dict) or not man.get("publisher") or not man.get("name"):
                continue
            m = (meta.get(d.name) or {}).get("metadata") or {}
            disp = man.get("displayName") or man["name"]
            if isinstance(disp, str) and disp.startswith("%") and disp.endswith("%"):
                nls = read_json(d / "package.nls.json", {}) or {}
                disp = nls.get(disp.strip("%")) or man["name"]
                disp = disp.get("message", man["name"]) if isinstance(disp, dict) else disp
            out.append({
                "id": f"{man['publisher']}.{man['name']}".lower(), "display_name": disp,
                "version": man.get("version", "?"), "editor": key, "editor_name": name, "market": market, "path": str(d),
                "source": m.get("source") or ("vsix" if meta and d.name not in meta else "unknown"),
                "local_publisher_id": m.get("publisherId"), "local_publisher_name": m.get("publisherDisplayName"),
                "installed": datetime.fromtimestamp(m["installedTimestamp"] / 1000, timezone.utc).date().isoformat()
                if m.get("installedTimestamp") else None, "manifest": man,
            })
    return out


def _user_data(editor_key: str) -> Optional[Path]:
    app = USER_DATA.get(editor_key)
    if not app:
        return None
    if sys.platform == "win32":
        base = os.environ.get("APPDATA")
        return Path(base) / app / "User" if base else None
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / app / "User"
    return Path.home() / ".config" / app / "User"


def disabled_ids(db: Path) -> set:
    """Ids in an editor state database under extensionsIdentifiers/disabled. Missing or locked db means none."""
    if not db.is_file():
        return set()
    try:
        con = sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)
        row = con.execute("SELECT value FROM ItemTable WHERE key=?", ("extensionsIdentifiers/disabled",)).fetchone()
        con.close()
    except sqlite3.Error:
        return set()
    if not row or row[0] is None:
        return set()
    raw = row[0].decode("utf-8", "replace") if isinstance(row[0], bytes) else row[0]
    try:
        data = json.loads(raw)
    except ValueError:
        return set()
    ids = set()
    if isinstance(data, list):
        for item in data:
            if isinstance(item, str) and "." in item:
                ids.add(item.lower())
            elif isinstance(item, dict) and item.get("id"):
                ids.add(str(item["id"]).lower())
    return ids


def _file_uri_path(uri: str) -> Optional[Path]:
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme != "file":
        return None
    raw = urllib.parse.unquote(parsed.path)
    if os.name == "nt" and raw.startswith("/") and len(raw) > 2 and raw[2] == ":":
        raw = raw[1:]
    return Path(raw)


def workspace_disabled(storage: Path, repo: Path) -> set:
    """Extensions disabled only in the workspace that matches this repository."""
    if not storage.is_dir():
        return set()
    try:
        want = repo.resolve()
    except OSError:
        want = repo
    found = set()
    for folder in storage.iterdir():
        meta = folder / "workspace.json"
        if not meta.is_file():
            continue
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        path = _file_uri_path(data.get("folder") or "")
        if path is None:
            continue
        try:
            same = path.resolve() == want
        except OSError:
            same = os.path.normcase(str(path)) == os.path.normcase(str(want))
        if same:
            found |= disabled_ids(folder / "state.vscdb")
    return found


def load_enablement(editor_key: str, repo: Optional[Path]) -> tuple:
    """(globally disabled ids, disabled-in-this-workspace ids) for one editor."""
    user = _user_data(editor_key)
    if user is None:
        return set(), set()
    global_ids = disabled_ids(user / "globalStorage" / "state.vscdb")
    local_ids = workspace_disabled(user / "workspaceStorage", repo) if repo else set()
    return global_ids, local_ids - global_ids


def enablement_of(ext_id: str, global_ids: set, workspace_ids: set) -> str:
    if ext_id in global_ids:
        return "disabled"
    if ext_id in workspace_ids:
        return "disabled-workspace"
    return "enabled"


def adjust_for_enablement(risk: int, level: str, blocked: bool, enablement: str):
    """Lower current harm when the editor will not run the extension. Malicious stays High."""
    if enablement == "disabled":
        risk = round(risk * DISABLED_RISK)
        if not blocked:
            level = "Low"
    elif enablement == "disabled-workspace":
        risk = round(risk * WORKSPACE_DISABLED_RISK)
    return max(0, min(100, risk)), level


def recommended(repo: Path) -> List[str]:
    ids = list((_jsonc(repo / ".vscode" / "extensions.json")).get("recommendations") or [])
    for p in (repo / ".devcontainer" / "devcontainer.json", repo / ".devcontainer.json"):
        dc = _jsonc(p)
        ids += (((dc.get("customizations") or {}).get("vscode") or {}).get("extensions") or []) + (dc.get("extensions") or [])
    return sorted({i.lower() for i in ids if isinstance(i, str) and "." in i})


# ---------------------------------------------------------------- static analysis

def _manifest_signals(man: dict) -> dict:
    act = man.get("activationEvents") or []
    caps = man.get("capabilities") or {}
    untrusted = caps.get("untrustedWorkspaces")
    contrib = man.get("contributes") or {}
    repo = man.get("repository")
    repo = repo.get("url") if isinstance(repo, dict) else repo
    return {
        "always_on": "*" in act or "onStartupFinished" in act,
        "runs_in_untrusted_workspaces": bool(untrusted is True or (isinstance(untrusted, dict) and untrusted.get("supported") is True)),
        "authentication_provider": bool(contrib.get("authentication")),
        "chat_or_lm_tools": bool(contrib.get("chatParticipants") or contrib.get("languageModelTools")),
        "proposed_apis": list(man.get("enabledApiProposals") or [])[:10],
        "depends_on": list(man.get("extensionDependencies") or [])[:10],
        "repository": repo if isinstance(repo, str) else None,
        "homepage": man.get("homepage"),
        "license": man.get("license"),
    }


def _code_files(root: Path, man: dict) -> List[Path]:
    entries = []
    for k in ("main", "browser"):
        if man.get(k):
            p = (root / man[k]).resolve()
            for c in (p, p.with_suffix(".js"), p / "index.js"):
                if c.is_file() and c not in entries:
                    entries.append(c)
    rest = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
        rest += [Path(dirpath) / f for f in files if f.endswith(CODE_EXT) and not f.endswith(".min.map")]
    return entries + sorted((p for p in rest if p.resolve() not in entries), key=lambda p: (len(p.parts), str(p)))


def analyze_code(root: Path, man: dict, pol: dict) -> dict:
    th = pol["thresholds"]
    pats = {k: re.compile(v["pattern"]) for k, v in pol["permissions"].items()}
    pats["bulk_env"] = re.compile(pol["bulk_env"]["pattern"])
    pats.update({k: re.compile(v["pattern"]) for k, v in pol["data_flows"].items() if v.get("pattern")})
    near = {k: (v["near"], v.get("distance", 1500)) for k, v in pol["data_flows"].items() if v.get("near")}
    url_re, api_re = re.compile(pol["url_pattern"], re.I), re.compile(pol["api_path_pattern"], re.I)
    known = [h.lower() for h in pol["known_hosts"]]
    hits: Dict[str, List[str]] = {}
    api_hosts, budget, partial, scanned = set(), th["max_bytes_per_extension"], False, 0
    for f in _code_files(root, man):
        if budget <= 0:
            partial = True
            break
        try:
            size = f.stat().st_size
            with open(f, "rb") as fh:
                text = fh.read(min(th["max_bytes_per_file"], budget)).decode("utf-8", "replace")
        except OSError:
            continue
        partial = partial or size > th["max_bytes_per_file"]
        budget -= len(text)
        scanned += 1
        rel = f.relative_to(root).as_posix()
        for k, rx in pats.items():
            if len(hits.get(k, [])) >= 2:
                continue
            if k in near:
                other, dist = pats[near[k][0]], near[k][1]
                m = next((x for _, x in zip(range(300), rx.finditer(text))
                          if other.search(text, max(0, x.start() - dist), x.end() + dist)), None)
            else:
                m = rx.search(text)
            if m:
                s = text[max(0, m.start() - 30): m.end() + 30].replace("\n", " ").replace("\r", " ")
                hits.setdefault(k, []).append(f"{rel}: {truncate(s, 110)}")
        for m in url_re.finditer(text):
            host, path = m.group(1).lower(), m.group(2) or ""
            if any(host == k or host.endswith("." + k) for k in known):
                continue
            if host.startswith("api.") or api_re.search(path):
                api_hosts.add(host)
    natives = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
        natives += [(Path(dirpath) / f).relative_to(root).as_posix() for f in files if f.lower().endswith(NATIVE_EXT)]
    if api_hosts:
        hits["calls_unknown_apis"] = sorted(api_hosts)[:10]
    for k, v in pol["data_flows"].items():
        if v.get("needs") and k in hits and v["needs"] not in hits:
            hits.pop(k)
    return {"hits": hits, "native_binaries": natives[:10], "files_scanned": scanned, "partial": partial}


# ---------------------------------------------------------------- online reputation

def _http(url: str, body: dict = None, headers: dict = None, timeout: int = 15):
    h = {"Accept": "application/json", "User-Agent": "securecode-guardian"}
    h.update(headers or {})
    data = None
    if body is not None:
        data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:  # nosec - fixed https endpoints
            return json.load(r)
    except urllib.error.HTTPError as exc:
        return {"_status": exc.code}
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _gallery(criteria: List[dict], size: int) -> List[dict]:
    body = {"filters": [{"criteria": criteria, "pageSize": size}], "flags": 0x100 | 0x200}
    d = _http(GALLERY, body, {"Accept": "application/json;api-version=3.0-preview.1"})
    try:
        return d["results"][0]["extensions"]
    except (TypeError, KeyError, IndexError):
        return []


def _stats(e: dict) -> dict:
    return {s["statisticName"]: s["value"] for s in e.get("statistics") or []}


def _market_info(e: dict) -> dict:
    s, pub = _stats(e), e.get("publisher") or {}
    return {"source": "VS Code Marketplace", "publisher_name": pub.get("publisherName"), "publisher_display": pub.get("displayName"),
            "publisher_id": pub.get("publisherId"), "verified": "verified" in (pub.get("flags") or ""),
            "domain": pub.get("domain"), "domain_verified": bool(pub.get("isDomainVerified")),
            "installs": int(s.get("install", 0)), "downloads": int(s.get("install", 0) + s.get("downloadCount", 0)),
            "rating": round(s["averagerating"], 2) if "averagerating" in s else None, "rating_count": int(s.get("ratingcount", 0)),
            "weighted_rating": round(s["weightedRating"], 2) if "weightedRating" in s else None,
            "trending_monthly": round(s.get("trendingmonthly", 0.0), 2), "trending_weekly": round(s.get("trendingweekly", 0.0), 2),
            "published": e.get("publishedDate"), "last_updated": e.get("lastUpdated"), "deprecated": False, "published_by": None}


def _openvsx_info(e: dict) -> dict:
    pb = e.get("publishedBy") or {}
    return {"source": "Open VSX", "publisher_name": e.get("namespace"), "publisher_display": e.get("namespaceDisplayName") or e.get("namespace"),
            "publisher_id": e.get("namespace"), "verified": bool(e.get("verified")), "domain": None, "domain_verified": False,
            "installs": None, "downloads": int(e.get("downloadCount") or 0), "rating": e.get("averageRating"),
            "rating_count": int(e.get("reviewCount") or 0), "weighted_rating": None, "trending_monthly": None, "trending_weekly": None,
            "published": None, "last_updated": e.get("timestamp"), "deprecated": bool(e.get("deprecated")),
            "published_by": pb.get("loginName"), "repository": e.get("repository"), "license": e.get("license")}


def _publisher_market(name: str) -> dict:
    exts = _gallery([{"filterType": 18, "value": name}, {"filterType": 8, "value": "Microsoft.VisualStudio.Code"}], 200)
    return {"extensions": len(exts), "total_installs": int(sum(_stats(x).get("install", 0) for x in exts)),
            "first_published": min((x.get("publishedDate") for x in exts if x.get("publishedDate")), default=None),
            "last_updated": [x.get("lastUpdated") for x in exts]}


def _publisher_openvsx(ns: str) -> dict:
    d = _http(f"{OPENVSX}/-/query?namespaceName={ns}&size=200") or {}
    latest: Dict[str, dict] = {}
    for x in d.get("extensions") or []:
        cur = latest.get(x.get("name"))
        if not cur or (x.get("timestamp") or "") > (cur.get("timestamp") or ""):
            latest[x.get("name")] = x
    first = min((x.get("timestamp") for x in d.get("extensions") or [] if x.get("timestamp")), default=None)
    return {"extensions": len(latest), "total_installs": int(sum(x.get("downloadCount") or 0 for x in latest.values())),
            "first_published": first, "last_updated": [x.get("timestamp") for x in latest.values()]}


def _github(url: Optional[str]) -> Optional[dict]:
    m = re.search(r"github\.com[/:]([^/\s]+)/([^/\s#?]+?)(?:\.git)?(?:[/#?].*)?$", url or "")
    if not m:
        return None
    tok = os.environ.get("GITHUB_TOKEN")
    d = _http(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}", headers={"Authorization": f"Bearer {tok}"} if tok else None)
    if not d or "_status" in d:
        return {"status": (d or {}).get("_status", "unreachable")}
    return {"archived": d.get("archived"), "pushed_at": d.get("pushed_at"), "stars": d.get("stargazers_count"),
            "owner_type": (d.get("owner") or {}).get("type"), "created_at": d.get("created_at")}


def reputation(ids: List[str]) -> dict:
    """Return {id: {"marketplace": info|None, "openvsx": info|None}} plus publisher data and the takedown list."""
    found = {f"{x['publisher']['publisherName']}.{x['extensionName']}".lower(): x
             for i in range(0, len(ids), 50) for x in _gallery([{"filterType": 7, "value": v} for v in ids[i:i + 50]], 50)}

    def ovsx(i):
        ns, _, n = i.partition(".")
        return i, _http(f"{OPENVSX}/{ns}/{n}")
    with ThreadPoolExecutor(8) as pool:
        ov = dict(pool.map(ovsx, ids))
    out: Dict[str, dict] = {}
    for i in ids:
        out[i] = {"marketplace": _market_info(found[i]) if i in found else None,
                  "openvsx": _openvsx_info(ov[i]) if ov.get(i) and "_status" not in ov[i] else None}
    pubs = {(v["source"], v["publisher_name"]) for both in out.values() for v in both.values() if v}

    def pub(k):
        return k, (_publisher_market(k[1]) if k[0] == "VS Code Marketplace" else _publisher_openvsx(k[1]))
    with ThreadPoolExecutor(8) as pool:
        out["_publishers"] = {f"{s}|{n}": v for (s, n), v in pool.map(pub, pubs)}
    mal = _http(MALICIOUS_LIST) or {}
    out["_malicious"] = {str(x).lower() for x in (mal.get("malicious") or []) if isinstance(x, str)}
    out["_malicious_list_ok"] = bool(mal.get("malicious"))
    return out


def _select(both: dict, market: str, publishers: dict):
    """Pick the marketplace the editor installs from; fill gaps from the other one."""
    m, o = both.get("marketplace"), both.get("openvsx")
    primary = dict(((o or m) if market == "openvsx" else (m or o)) or {})
    if not primary:
        return {"source": None}, None
    if o and primary["source"] == "VS Code Marketplace":
        primary.update({"published_by": o["published_by"], "deprecated": o["deprecated"],
                        "repository": o.get("repository"), "license": o.get("license")})
    primary["also_on"] = [x["source"] for x in (m, o) if x and x["source"] != primary["source"]]
    pinfo = dict(publishers.get(f"{primary['source']}|{primary['publisher_name']}") or {})
    firsts = [p.get("first_published") for p in (publishers.get(f"{x['source']}|{x['publisher_name']}") for x in (m, o) if x)
              if p and p.get("first_published")]
    firsts += [x["published"] for x in (m, o) if x and x.get("published")]
    if pinfo:
        pinfo["first_published"] = min(firsts) if firsts else None
    return primary, pinfo


# ---------------------------------------------------------------- scoring

def _bucket(n: Optional[int]) -> str:
    if n is None:
        return "unknown"
    for limit, label in ((1_000_000, "Very high"), (100_000, "High"), (10_000, "Medium"), (1_000, "Low")):
        if n >= limit:
            return label
    return "Very low"


def _review_quality(rep: dict) -> str:
    n = rep.get("rating_count") or 0
    if not rep.get("source"):
        return "unknown"
    if n < 5:
        return f"Insufficient ({n} ratings)"
    if n < 20:
        return f"Limited ({n} ratings)"
    if rep.get("weighted_rating") is not None and rep.get("rating") is not None and abs(rep["rating"] - rep["weighted_rating"]) > 0.5:
        return f"Skewed ({n} ratings; weighted {rep['weighted_rating']})"
    return f"Adequate ({n} ratings)"


def _growth(rep: dict) -> str:
    t = rep.get("trending_monthly")
    if t is None:
        return "unknown (not published by this marketplace)"
    label = "Strong growth" if t >= 5 else "Growing" if t >= 0.5 else "Flat" if t > 0 else "No recent growth"
    return f"{label} (monthly trend {t})"


def _open_source(sig: dict, rep: dict, gh: Optional[dict]) -> str:
    repo = sig.get("repository") or rep.get("repository")
    lic = next((x.strip() for x in (sig.get("license"), rep.get("license")) if x and not x.strip().startswith("%")), "")
    if not repo:
        return "No public repository"
    closed = lic.upper() in ("", "UNLICENSED", "PROPRIETARY", "SEE LICENSE IN LICENSE", "SEE LICENSE IN LICENSE.TXT")
    s = f"{'Source available' if closed else 'Open source'} ({lic or 'no license declared'})"
    if gh and "archived" in gh:
        age = _days_since(gh.get("pushed_at"))
        s += f"; {gh.get('stars', 0)} stars; last push {age} days ago" + ("; ARCHIVED" if gh.get("archived") else "")
    return s


def assess(ext: dict, static: dict, rep: dict, pubinfo: Optional[dict], prev: Optional[dict], gh: Optional[dict],
           pol: dict, online: bool, malicious: set) -> dict:
    th, sig = pol["thresholds"], _manifest_signals(ext["manifest"])
    hits = static["hits"]
    perms = {k: bool(hits.get(k)) for k in pol["permissions"]}
    flows = {k: bool(hits.get(k)) for k in pol["data_flows"]}
    sideloaded = ext.get("source") == "vsix"
    first_party = ext["manifest"].get("publisher", "").lower() in (pol.get("first_party_publishers") or {}).get(ext["editor"], [])

    flags: Dict[str, str] = {}
    if ext["id"] in malicious:
        flags["known_malicious"] = "Listed in the VS Code Marketplace malicious-extension list"
    if any(fnmatchcase(ext["id"], p.lower()) for p in pol.get("deny") or []):
        flags["denied_by_policy"] = "Matches policy/extensions.json deny list"
    if online:
        if not rep.get("source") and not first_party:
            flags["not_in_marketplace"] = "Sideloaded VSIX" if sideloaded else "Installed from a gallery but no longer listed (possibly taken down)"
        if rep.get("deprecated"):
            flags["deprecated"] = "Marked deprecated in Open VSX"
        if pubinfo:
            age = _days_since(pubinfo.get("first_published"))
            if age is not None and age < th["new_publisher_days"]:
                flags["newly_created_publisher"] = f"Publisher's first extension was published {age} days ago"
            stale = [d for d in (_days_since(x) for x in pubinfo.get("last_updated") or []) if d is not None and d > th["abandoned_days"]]
            if len(stale) >= th["abandoned_plugins_min"] and len(stale) >= th["abandoned_plugins_ratio"] * max(1, pubinfo["extensions"]) \
                    and not rep.get("domain_verified"):
                flags["multiple_abandoned_plugins"] = f"{len(stale)} of the publisher's {pubinfo['extensions']} extensions not updated in over {th['abandoned_days'] // 365} years"
        if rep.get("source") and not rep.get("verified") and not rep.get("domain_verified") and not (sig["repository"] or rep.get("repository")):
            flags["no_verifiable_identity"] = "Publisher not verified, no verified domain and no source repository"
    elif sideloaded and not sig["repository"]:
        flags["no_verifiable_identity"] = "Sideloaded VSIX with no source repository"
    changed = []
    if online and rep.get("publisher_id") and ext.get("local_publisher_id") and rep["source"] == "VS Code Marketplace" \
            and rep["publisher_id"] != ext["local_publisher_id"]:
        changed.append("marketplace publisher differs from the one recorded at install time")
    if prev:
        for k in ("publisher_id", "published_by"):
            if prev.get(k) and rep.get(k) and prev[k] != rep[k]:
                changed.append(f"{k.replace('_', ' ')} changed from '{prev[k]}' to '{rep[k]}' since last check")
    if changed:
        flags["publisher_recently_changed"] = "; ".join(changed)

    # Trust score (0-100): identity, adoption, maintenance. Offline it is a rough estimate from local metadata.
    if first_party and not rep.get("source"):
        t = 80
    elif online and rep.get("source"):
        t = 20 + (20 if rep.get("verified") else 0) + (10 if rep.get("domain_verified") else 0)
        n = rep.get("installs") if rep.get("installs") is not None else rep.get("downloads")
        t += 20 if n >= 1_000_000 else 15 if n >= 100_000 else 8 if n >= 10_000 else 3 if n >= 1_000 else 0
        r, rc = rep.get("rating") or 0, rep.get("rating_count") or 0
        t += 10 if (r >= 4 and rc >= 20) else 5 if (r >= 3.5 and rc >= 5) else -10 if (r and r < 3 and rc >= 10) else 0
        upd, pubd = _days_since(rep.get("last_updated")), _days_since(rep.get("published"))
        t += 8 if upd is not None and upd <= th["recently_updated_days"] else -10 if upd is not None and upd > th["abandoned_days"] else 0
        t += 5 if pubd is not None and pubd > 365 else -10 if pubd is not None and pubd < th["new_extension_days"] else 0
    else:
        t = 30 + (10 if ext.get("source") == "gallery" else 0)
    t += (8 if (sig["repository"] or rep.get("repository")) else 0) + (4 if (sig["license"] or rep.get("license")) else 0)
    if gh and gh.get("archived"):
        t -= 15
    t -= 10 * len(flags)
    if "not_in_marketplace" in flags or "known_malicious" in flags:
        t = min(t, 10)
    trust = max(0, min(100, t))

    w = {**{k: v["weight"] for k, v in pol["permissions"].items()}, **{k: v["weight"] for k, v in pol["data_flows"].items()}}
    risk = sum(w[k] for k, v in {**perms, **flows}.items() if v)
    risk += (pol["bulk_env"]["weight"] if hits.get("bulk_env") else 0) + (5 if sig["always_on"] else 0) \
        + (5 if sig["runs_in_untrusted_workspaces"] else 0) + (5 if static["native_binaries"] else 0) + (15 if sideloaded else 0)
    risk = min(100, risk + 20 * len(flags))

    allowed = any(fnmatchcase(ext["id"], p.lower()) for p in pol.get("allow") or [])
    if "known_malicious" in flags or "denied_by_policy" in flags or len(flags) >= 2 or (online and risk >= 60 and trust < 50):
        level = "High"
    elif flags or (risk >= 40 and trust < 70) or trust < 40:
        level = "Medium"
    else:
        level = "Low"
    if allowed and level != "High":
        level = "Low"
    enablement = ext.get("enablement") or "enabled"
    risk, level = adjust_for_enablement(
        risk, level, bool(flags.get("known_malicious") or flags.get("denied_by_policy")), enablement)

    pre = ext.get("pre_install")
    advice = []
    if "known_malicious" in flags:
        advice.append("Do not install; tell the security team." if pre else
                      "Uninstall now and tell the security team; rotate any credentials used in this IDE.")
    elif level == "High":
        advice.append("Do not install until the publisher and its need for these permissions are confirmed." if pre else
                      "Review before keeping: confirm the publisher and why it needs these permissions, or uninstall.")
    elif pre and level == "Medium":
        advice.append("Install only if you need it; check the red flags and permissions first.")
    elif pre:
        advice.append("No red flags found; fine to install from the marketplace.")
    if flows["code_upload"] or flows["prompt_forwarding"]:
        advice.append("May send code or prompts off the machine: do not use it on confidential repositories unless approved.")
    if perms["access_credentials"] and trust < 70:
        advice.append("Reads credential stores or tokens and the publisher is not well established.")
    if sideloaded:
        advice.append(("A VSIX file" if pre else "Installed from a VSIX file") +
                      ": prefer the marketplace version so updates and takedowns apply.")
    if not online:
        advice.append("Run with --online for publisher, download, rating and red-flag checks.")
    if enablement == "disabled":
        advice.insert(0, "Disabled in this editor, so it is not running. It is still installed; enabling it restores this risk.")
    elif enablement == "disabled-workspace":
        advice.insert(0, "Disabled in this workspace only. It still runs in other folders opened in this editor.")

    na = "n/a (run with --online)" if not online else "unknown"
    if first_party and not rep.get("source"):
        na = f"n/a (first-party {ext['editor_name']} extension, not in a public marketplace)"
    pubinfo = pubinfo or {}
    reputation_out = {
        "marketplace": rep.get("source") or (na if not online or first_party else "not found"),
        "publisher": rep.get("publisher_display") or ext.get("local_publisher_name") or ext["manifest"].get("publisher"),
        "publisher_verified": rep.get("verified") if online else None, "domain_verified": rep.get("domain_verified") if online else None,
        "publisher_trust_score": trust, "publisher_popularity": _bucket(pubinfo.get("total_installs")) if online else na,
        "publisher_extensions": pubinfo.get("extensions"), "open_source_maintainer": _open_source(sig, rep, gh),
        "total_downloads": rep.get("downloads") if online else na,
        "active_install_base": (rep.get("installs") if rep.get("installs") is not None else "not published by Open VSX") if online and rep.get("source") else na,
        "user_rating": (f"{rep['rating']} / 5 ({rep.get('rating_count', 0)} ratings)" if rep.get("rating") is not None else "no ratings") if online and rep.get("source") else na,
        "review_quality": _review_quality(rep) if online else na, "usage_growth": _growth(rep) if online and rep.get("source") else na,
        "last_updated": rep.get("last_updated"), "first_published": rep.get("published"),
    }
    return {
        "id": ext["id"], "name": ext["display_name"], "version": ext["version"], "editor": ext["editor_name"],
        "install_source": ext.get("source"), "installed": ext.get("installed"), "path": ext["path"], "allowlisted": allowed, "first_party": first_party,
        "attention": level, "risk_score": risk, "trust_score": trust, "enablement": enablement,
        "reputation": reputation_out,
        "permissions": {pol["permissions"][k]["label"]: v for k, v in perms.items()},
        "data_flows": {pol["data_flows"][k]["label"]: v for k, v in flows.items()},
        "red_flags": {FLAG_LABELS[k]: v for k, v in flags.items()},
        "manifest_signals": sig, "evidence": hits, "native_binaries": static["native_binaries"],
        "analysis": {"files_scanned": static["files_scanned"], "partial": static["partial"],
                     "method": "static pattern hints from shipped JavaScript; minified or native code can hide behaviour"},
        "advice": advice,
        "_state": {"publisher_id": rep.get("publisher_id"), "published_by": rep.get("published_by")},
    }


# ---------------------------------------------------------------- orchestration

def run(repo: Optional[Path], online: bool = False, editors: List[str] = None, extra: List[str] = None,
        home: Path = None, only: List[str] = None) -> dict:
    pol = policy()
    exts = inventory(home, editors, extra)
    if only:
        exts = [e for e in exts if any(fnmatchcase(e["id"], p.lower()) for p in only)]
    omitted_self = any(e["id"] == SELF_ID for e in exts)
    exts = [e for e in exts if e["id"] != SELF_ID]
    recs = [i for i in (recommended(repo) if repo else []) if i != SELF_ID]
    installed_ids = {e["id"] for e in exts}
    sp = state_path() if home is None else home / ".securecode" / "extensions-state.json"
    state = read_json(sp, {}) or {}
    cache, prev_pub = state.get("static_cache", {}), state.get("publishers", {})

    statics = {}
    for e in exts:
        key = f"{e['path']}@{e['version']}@{pol.get('version')}"
        statics[e["path"]] = cache.get(key) or analyze_code(Path(e["path"]), e["manifest"], pol)
        cache[key] = statics[e["path"]]

    ids = sorted(installed_ids | set(recs))
    rep, gh = {}, {}
    if online and ids:
        rep = reputation(ids)
        repos = {}
        for e in exts:
            both = rep.get(e["id"]) or {}
            repos[e["id"]] = _manifest_signals(e["manifest"])["repository"] or ((both.get("openvsx") or {}).get("repository"))
        with ThreadPoolExecutor(8) as pool:
            gh = dict(zip(repos, pool.map(_github, list(repos.values())[:60])))
    malicious = rep.get("_malicious", set())

    results = []
    enablement_cache = {}
    for e in exts:
        if e["editor"] not in enablement_cache:
            enablement_cache[e["editor"]] = load_enablement(e["editor"], repo)
        global_ids, workspace_ids = enablement_cache[e["editor"]]
        e["enablement"] = enablement_of(e["id"], global_ids, workspace_ids)
        r, pinfo = _select(rep.get(e["id"]) or {}, e["market"], rep.get("_publishers") or {}) if online else ({}, None)
        results.append(assess(e, statics[e["path"]], r, pinfo, prev_pub.get(f"{e['id']}|{r.get('source')}"),
                              gh.get(e["id"]), pol, online, malicious))
        results[-1]["_state_key"] = f"{e['id']}|{r.get('source')}"
    rec_out = []
    for i in recs:
        r, _ = _select(rep.get(i) or {}, "marketplace", {}) if online else ({}, None)
        rec_out.append({"id": i, "installed": i in installed_ids, "known_malicious": i in malicious,
                        "denied_by_policy": any(fnmatchcase(i, p.lower()) for p in pol.get("deny") or []),
                        "marketplace": r.get("source") or ("not found" if online else "n/a (run with --online)"),
                        "publisher_verified": r.get("verified"), "installs": r.get("installs"), "downloads": r.get("downloads")})

    for res in results:
        st, key = res.pop("_state"), res.pop("_state_key")
        if online and st.get("publisher_id"):
            prev_pub[key] = {**st, "seen": _now().date().isoformat()}
    live = {f"{e['path']}@{e['version']}@{pol.get('version')}" for e in exts}
    write_json(sp, {"publishers": prev_pub, "static_cache": {k: v for k, v in cache.items() if k in live}})

    order = {"High": 0, "Medium": 1, "Low": 2}
    results.sort(key=lambda x: (order[x["attention"]], -x["risk_score"], x["id"]))
    return {
        "generated": _now().isoformat(timespec="seconds"), "online": online,
        "malicious_list_checked": bool(rep.get("_malicious_list_ok")),
        "editors_found": sorted({r["editor"] for r in results}),
        "summary": {"extensions": len(results), "high": sum(r["attention"] == "High" for r in results),
                    "medium": sum(r["attention"] == "Medium" for r in results), "low": sum(r["attention"] == "Low" for r in results),
                    "red_flags": sum(len(r["red_flags"]) for r in results),
                    "disabled": sum(r.get("enablement") == "disabled" for r in results),
                    "disabled_workspace": sum(r.get("enablement") == "disabled-workspace" for r in results)},
        "extensions": results, "repo_recommendations": rec_out,
        "omitted_self": omitted_self,
        "note": "Advisory only; never blocks a commit. Permissions are static hints from shipped code, not runtime proof."
        + (" SecureCode Guardian is this scanner and is not included." if omitted_self else ""),
    }


# ---------------------------------------------------------------- pre-install check

MAX_VSIX_BYTES = 150_000_000
KEEP_IN_VSIX = CODE_EXT + ("package.json", "package.nls.json")


def _platform() -> str:
    import platform
    import sys
    osn = {"win32": "win32", "darwin": "darwin"}.get(sys.platform, "linux")
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
    return f"{osn}-{arch}"


def _download_url(ext_id: str, market: str) -> Optional[str]:
    ns, _, name = ext_id.partition(".")
    if market == "openvsx":
        d = _http(f"{OPENVSX}/{ns}/{name}") or {}
        if (d.get("files") or {}).get("download"):
            return d["files"]["download"]
    body = {"filters": [{"criteria": [{"filterType": 7, "value": ext_id}], "pageSize": 1}], "flags": 0x1 | 0x2 | 0x200}
    d = _http(GALLERY, body, {"Accept": "application/json;api-version=3.0-preview.1"}) or {}
    try:
        versions = d["results"][0]["extensions"][0]["versions"]
    except (KeyError, IndexError, TypeError):
        return None if market == "openvsx" else _download_url(ext_id, "openvsx")
    plat = _platform()
    v = next((x for x in versions if x.get("targetPlatform") in (None, plat)), versions[0])
    return next((f["source"] for f in v.get("files") or [] if f.get("assetType") == "Microsoft.VisualStudio.Services.VSIXPackage"), None)


def _fetch(url: str, dest: Path) -> bool:
    import gzip
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "securecode-guardian"}), timeout=120) as r:  # nosec
            data = r.read(MAX_VSIX_BYTES + 1)
    except (urllib.error.URLError, OSError):
        return False
    if len(data) > MAX_VSIX_BYTES:
        return False
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    dest.write_bytes(data)
    return True


def _unpack(vsix: Path, dest: Path) -> Optional[dict]:
    """Extract only code and manifests from extension/ ; never trust member paths."""
    import zipfile
    natives = []
    try:
        with zipfile.ZipFile(vsix) as z:
            for info in z.infolist():
                name = info.filename.replace("\\", "/")
                if not name.startswith("extension/") or info.is_dir():
                    continue
                rel = name[len("extension/"):]
                parts = [p for p in rel.split("/") if p]
                if not parts or any(p in ("..", ".") or ":" in p for p in parts) or rel.startswith("/"):
                    continue
                if rel.lower().endswith(NATIVE_EXT):
                    natives.append(rel)
                    continue
                if not rel.endswith(KEEP_IN_VSIX) or info.file_size > 20_000_000:
                    continue
                out = dest.joinpath(*parts)
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(z.read(info))
    except (zipfile.BadZipFile, OSError):
        return None
    man = read_json(dest / "package.json", None)
    if not isinstance(man, dict) or not man.get("publisher") or not man.get("name"):
        return None
    for n in natives[:10]:
        p = dest.joinpath(*n.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"")
    return man


def check(ids: List[str] = None, vsix: List[str] = None, editor: str = "vscode", online: bool = True,
          home: Path = None) -> dict:
    """Assess extensions before installing them: by marketplace ID (downloaded, never installed) or by VSIX file."""
    import tempfile
    import shutil
    pol = policy()
    market = next((m for k, _, _, m in EDITORS if k == editor), "marketplace")
    editor_name = next((n for k, n, _, _ in EDITORS if k == editor), editor)
    work = Path(tempfile.mkdtemp(prefix="scg-extcheck-"))
    items, problems = [], []
    try:
        sources = [("id", i.lower()) for i in ids or []] + [("vsix", str(Path(p).resolve())) for p in vsix or []]
        for n, (kind, val) in enumerate(sources):
            pkg = Path(val) if kind == "vsix" else work / f"{n}.vsix"
            if kind == "id":
                if not online:
                    problems.append(f"{val}: checking by ID needs --online (or pass the .vsix file with --vsix)")
                    continue
                url = _download_url(val, market)
                if not url or not _fetch(url, pkg):
                    problems.append(f"{val}: not found in {'Open VSX' if market == 'openvsx' else 'the VS Code Marketplace'} or download failed")
                    items.append({"id": val, "missing": True})
                    continue
            dest = work / f"x{n}"
            man = _unpack(pkg, dest)
            if not man:
                problems.append(f"{val}: not a valid VSIX package")
                continue
            items.append({"id": f"{man['publisher']}.{man['name']}".lower(), "display_name": man.get("displayName") or man["name"],
                          "version": man.get("version", "?"), "editor": editor, "editor_name": f"{editor_name} (not installed)",
                          "market": market, "path": str(dest), "source": "vsix" if kind == "vsix" else "gallery",
                          "local_publisher_id": None, "local_publisher_name": None, "installed": None, "manifest": man,
                          "pre_install": True, "origin": val if kind == "vsix" else None})
        found = [x for x in items if not x.get("missing") and x.get("id") != SELF_ID]
        omitted_self = any(x.get("id") == SELF_ID and not x.get("missing") for x in items)
        rep = reputation(sorted({x["id"] for x in items})) if online and items else {}
        malicious = rep.get("_malicious", set())
        sp = state_path() if home is None else home / ".securecode" / "extensions-state.json"
        prev_pub = (read_json(sp, {}) or {}).get("publishers", {})
        results = []
        for e in found:
            r, pinfo = _select(rep.get(e["id"]) or {}, market, rep.get("_publishers") or {}) if online else ({}, None)
            static = analyze_code(Path(e["path"]), e["manifest"], pol)
            res = assess(e, static, r, pinfo, prev_pub.get(f"{e['id']}|{r.get('source')}"), None, pol, online, malicious)
            res.pop("_state", None)
            res["path"] = e["origin"] or "(downloaded to a temporary folder and deleted)"
            results.append(res)
        for x in items:
            if x.get("missing") and x["id"] in malicious:
                problems.append(f"{x['id']}: listed as MALICIOUS by the VS Code Marketplace. Do not install.")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    order = {"High": 0, "Medium": 1, "Low": 2}
    results.sort(key=lambda x: (order[x["attention"]], -x["risk_score"]))
    return {
        "generated": _now().isoformat(timespec="seconds"), "online": online, "mode": "pre-install",
        "malicious_list_checked": bool(rep.get("_malicious_list_ok")), "editors_found": [editor_name],
        "summary": {"extensions": len(results), "high": sum(r["attention"] == "High" for r in results),
                    "medium": sum(r["attention"] == "Medium" for r in results), "low": sum(r["attention"] == "Low" for r in results),
                    "red_flags": sum(len(r["red_flags"]) for r in results),
                    "disabled": sum(r.get("enablement") == "disabled" for r in results),
                    "disabled_workspace": sum(r.get("enablement") == "disabled-workspace" for r in results)},
        "extensions": results, "repo_recommendations": [], "problems": problems, "omitted_self": omitted_self,
        "note": "Pre-install check: the package was analysed without installing it. Advisory only; permissions are static hints."
        + (" SecureCode Guardian is this scanner and is not included." if omitted_self else ""),
    }


# ---------------------------------------------------------------- reports

def _box(v) -> str:
    return "[x]" if v else "[ ]"


EXTENSION_GLOSSARY_INTRO = (
    "Read Attention first. It is the decision. Trust is the publisher (higher is safer). "
    "Risk is what the extension can do (higher means more access). "
    "Risk 100 with Trust 100 and no red flags is Low attention. "
    "The same capabilities with a low Trust, or any red flag, are Medium or High."
)

# Kept next to assess(). Trust starts at 20 when the extension is listed online.
# Risk adds each detected capability, then 20 per red flag, and is capped at 100.
EXTENSION_GLOSSARY = [
    ("Attention",
     "What to do with this row: High, Medium, or Low.",
     "High: known malicious, denied by policy, two or more red flags, or (when online) risk is 60 or more and trust is under 50. Medium: any red flag, or risk is 40 or more with trust under 70, or trust is under 40. Otherwise Low. An extension on the allow list is Low unless it is already High.",
     "Attention is the decision. Do not sort your worry by the Risk number alone. A powerful extension from a trusted publisher stays Low."),
    ("Trust",
     "0 to 100. How established and identifiable the publisher is. Higher is safer.",
     "Listed online: start at 20. Add 20 if the publisher is verified and 10 if the domain is verified. Installs add 20 at 1,000,000 or more, 15 at 100,000, 8 at 10,000, 3 at 1,000. Rating adds 10 when it is 4 or more with at least 20 ratings, 5 when it is 3.5 or more with at least 5 ratings, and subtracts 10 when it is under 3 with at least 10 ratings. Updated within a year adds 8; not updated in 2 years subtracts 10. Published more than a year adds 5; newer than 90 days subtracts 10. A source repository adds 8 and a licence adds 4. An archived GitHub repo subtracts 15. Each red flag subtracts 10. Not in any marketplace, or known malicious, is capped at 10. A first-party editor extension with no public listing starts at 80. Offline with no listing starts at 30, plus 10 if it came from a gallery. Clamped to 0-100.",
     "Trust is about the publisher, not the permissions. 100 is a verified, widely used, maintained publisher. 10 means sideloaded or no longer listed."),
    ("Risk",
     "0 to 100. How much the extension is able to touch, from static hints in the shipped code. Higher means more capability, not that the publisher is hostile.",
     "Add the weight of each capability found: read files 2, write files 3, delete files 5, execute commands 10, spawn processes 5, clipboard 5, terminal 5, browser 3, network 5, credentials 15, environment variables 2, reads the whole environment 10. Data flows: sends data externally 5, unknown APIs 10, telemetry 2, cloud upload 10, analytics 5, prompt forwarding 10, code upload 20. Also add 5 if it activates on startup, 5 if it runs in untrusted workspaces, 5 if it ships native binaries, 15 if it is a sideloaded VSIX, and 20 for each red flag. Cap at 100.",
     "A trusted publisher can score 100 and stay Low attention. Risk 32 with one red flag is Medium, because the publisher signal failed even though the extension itself does little."),
    ("Status",
     "Enabled, Disabled, or Disabled here.",
     "Read from that editor's own state, not from the install folder. Disabled means turned off for every folder in that editor. Disabled here means turned off only in the workspace that was scanned. Enabled extensions are installed and will run.",
     "Disabled cuts the risk score to a quarter and sets attention to Low, unless the extension is known malicious or denied by policy, because the editor will not run it. It is still installed. Disabled here cuts the risk score to 60 percent and leaves attention as calculated, because the extension still runs in other folders."),
    ("Red flag",
     "A specific fact about the publisher or the install.",
     "Each flag subtracts 10 from Trust and adds 20 to Risk. One flag is enough for Medium attention. Two or more, or known-malicious or a policy deny, is High. Not found in any marketplace also caps Trust at 10.",
     "Flags are the reason a low-capability extension can still need a look, and the reason a sideloaded extension is not treated as trusted."),
    ("Permissions and data flows",
     "Checkboxes for capabilities the static scan saw in the shipped JavaScript.",
     "A checked box means a code pattern matched (for example child_process, a credential file, or a POST of editor text). It is a hint, not proof the extension does that on every run. Minified or native code can hide behaviour.",
     "Use the checked boxes to see why Risk is high, then decide whether that publisher should have those capabilities."),
]


def _shown(rep: dict):
    """Drop this scanner from a report, including one written before that filter existed."""
    exts = [r for r in rep.get("extensions") or [] if r.get("id") != SELF_ID]
    recs = [r for r in rep.get("repo_recommendations") or [] if r.get("id") != SELF_ID]
    omitted = bool(rep.get("omitted_self")) or len(exts) != len(rep.get("extensions") or [])
    summary = {
        "extensions": len(exts),
        "high": sum(r["attention"] == "High" for r in exts),
        "medium": sum(r["attention"] == "Medium" for r in exts),
        "low": sum(r["attention"] == "Low" for r in exts),
        "red_flags": sum(len(r["red_flags"]) for r in exts),
        "disabled": sum(r.get("enablement") == "disabled" for r in exts),
        "disabled_workspace": sum(r.get("enablement") == "disabled-workspace" for r in exts),
    }
    note = rep.get("note") or ""
    if omitted and "not included" not in note:
        note = (note + " SecureCode Guardian is this scanner and is not included.").strip()
    return exts, recs, summary, note


def markdown(rep: dict) -> str:
    from .report_html import glossary_md
    exts, recs, s, note = _shown(rep)
    L = ["# IDE extension review", "",
         f"Generated {rep['generated']} | {'online' if rep['online'] else 'offline (run with --online for reputation data)'} | "
         f"editors: {', '.join(rep['editors_found']) or 'none found'}", "",
         f"**{s['extensions']} extensions:** {s['high']} high, {s['medium']} medium, {s['low']} low attention; "
         f"{s['red_flags']} red flags; {s['disabled']} disabled"
         + (f"; {s['disabled_workspace']} disabled in this workspace" if s["disabled_workspace"] else "") + ".", ""]
    L += glossary_md(EXTENSION_GLOSSARY_INTRO, EXTENSION_GLOSSARY)
    L += ["| Attention | Extension | Editor | Status | Trust | Risk | Red flags |", "|---|---|---|---|---|---|---|"]
    for r in exts:
        L.append(f"| {r['attention']} | `{r['id']}` {r['version']} | {r['editor']} | {STATUS_LABEL.get(r.get('enablement'), 'Enabled')} | "
                 f"{r['trust_score']} | {r['risk_score']} | {'; '.join(r['red_flags']) or '-'} |")
    for r in exts:
        rp = r["reputation"]
        L += ["", f"## {r['name']} (`{r['id']}` {r['version']}, {r['editor']}) - {r['attention']} attention", "",
              f"- Publisher Trust Score: {rp['publisher_trust_score']}/100 ({rp['publisher']}"
              f"{', verified' if rp['publisher_verified'] else ''}{', domain verified' if rp['domain_verified'] else ''})",
              f"- Publisher Popularity: {rp['publisher_popularity']}" + (f" ({rp['publisher_extensions']} extensions)" if rp['publisher_extensions'] else ""),
              f"- Open Source Maintainer: {rp['open_source_maintainer']}",
              f"- Total Downloads: {rp['total_downloads']}", f"- Active Install Base: {rp['active_install_base']}",
              f"- User Rating: {rp['user_rating']}", f"- Review Quality: {rp['review_quality']}", f"- Usage Growth: {rp['usage_growth']}",
              f"- Installed from: {r['install_source']} on {r['installed'] or 'unknown date'}", "", "**Permissions (static hints)**", ""]
        L += [f"- {_box(v)} {k}" for k, v in r["permissions"].items()]
        L += ["", "**Data flows (static hints)**", ""]
        L += [f"- {_box(v)} {k}" for k, v in r["data_flows"].items()]
        L += ["", "**Red flags**", ""]
        L += [f"- RED FLAG {k}: {v}" for k, v in r["red_flags"].items()] or ["- none"]
        sig = r["manifest_signals"]
        extra = [x for x, on in (("activates on startup", sig["always_on"]), ("runs in untrusted workspaces", sig["runs_in_untrusted_workspaces"]),
                                 ("ships native binaries", r["native_binaries"]), ("uses proposed APIs", sig["proposed_apis"])) if on]
        if extra:
            L += ["", f"Also: {', '.join(extra)}."]
        if r["evidence"].get("calls_unknown_apis"):
            L += [f"Unknown API hosts: {', '.join(r['evidence']['calls_unknown_apis'])}"]
        if r["advice"]:
            L += ["", "**What to do:** " + " ".join(r["advice"])]
    if recs:
        L += ["", "## Extensions recommended by this repository", "", "| Extension | Installed | Marketplace | Verified | Flags |", "|---|---|---|---|---|"]
        for x in recs:
            fl = ", ".join(k for k in ("known_malicious", "denied_by_policy") if x[k]) or "-"
            L.append(f"| `{x['id']}` | {'yes' if x['installed'] else 'no'} | {x['marketplace']} | {x['publisher_verified']} | {fl} |")
    L += ["", f"_{note} Evidence for every checkbox is in scg-extensions.json._", ""]
    return "\n".join(L)


def html(rep: dict) -> str:
    from html import escape as e
    from .report_html import CSS, glossary_html
    exts, _, s, note = _shown(rep)
    H = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>IDE extension review</title><style>{CSS}"
         ".ok{color:var(--low)}.no{color:var(--faint)}.flag{color:var(--crit);font-weight:600}"
         "ul{margin:8px 0 0;padding-left:0;list-style:none;display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:4px 12px}"
         "h4{margin:14px 0 4px;font-size:13px;color:var(--muted);letter-spacing:.04em;text-transform:uppercase}</style></head><body>",
         "<div class='wrap'><section class='hero'><div class='kicker'><span class='dot'></span> Extension review</div>",
         "<h1>IDE extension review</h1>",
         f"<p class='sub'>{e(rep['generated'])} · {'online' if rep['online'] else 'offline — run with --online for reputation data'} · "
         f"{s['extensions']} extensions: <b>{s['high']} high</b>, {s['medium']} medium, {s['low']} low; "
         f"{s['red_flags']} red flags; {s['disabled']} disabled"
         + (f"; {s['disabled_workspace']} disabled in this workspace" if s['disabled_workspace'] else "")
         + "</p></section>",
         glossary_html(EXTENSION_GLOSSARY_INTRO, EXTENSION_GLOSSARY),
         "<section class='section'><div class='panel'><table><thead><tr><th>Attention</th><th>Extension</th><th>Editor</th>"
         "<th>Status</th><th>Trust</th><th>Risk</th><th>Red flags</th></tr></thead><tbody>"]
    for r in exts:
        H.append(f"<tr><td>{e(r['attention'])}</td><td><code>{e(r['id'])}</code> {e(r['version'])}</td><td>{e(r['editor'])}</td>"
                 f"<td>{e(STATUS_LABEL.get(r.get('enablement'), 'Enabled'))}</td>"
                 f"<td>{r['trust_score']}</td><td>{r['risk_score']}</td><td class='flag'>{e('; '.join(r['red_flags']))}</td></tr>")
    H.append("</tbody></table></div></section><section class='section findings'>")

    def boxes(d):
        return "".join(f"<li class='{'ok' if v else 'no'}'>{'&#9745;' if v else '&#9744;'} {e(k)}</li>" for k, v in d.items())
    for r in exts:
        rp = r["reputation"]
        rows = "".join(f"<tr><th>{e(k)}</th><td>{e(str(rp[f]))}</td></tr>" for k, f in (
            ("Publisher Trust Score", "publisher_trust_score"), ("Publisher", "publisher"), ("Publisher Popularity", "publisher_popularity"),
            ("Open Source Maintainer", "open_source_maintainer"), ("Total Downloads", "total_downloads"),
            ("Active Install Base", "active_install_base"), ("User Rating", "user_rating"), ("Review Quality", "review_quality"),
            ("Usage Growth", "usage_growth")))
        flags = "".join(f"<li class='flag'>&#128681; {e(k)}: {e(v)}</li>" for k, v in r["red_flags"].items()) or "<li>none</li>"
        H.append(f"<details class='finding'{' open' if r['attention'] == 'High' else ''}><summary>"
                 f"<div class='title'>{e(r['name'])} <code>{e(r['id'])}</code></div>"
                 f"<div class='loc'>{e(r['editor'])} · {e(STATUS_LABEL.get(r.get('enablement'), 'Enabled'))} · {e(r['attention'])} attention</div></summary><div class='body'>"
                 f"<div class='panel'><table>{rows}</table></div>"
                 f"<h4>Permissions</h4><ul>{boxes(r['permissions'])}</ul><h4>Data flows</h4><ul>{boxes(r['data_flows'])}</ul>"
                 f"<h4>Red flags</h4><ul>{flags}</ul><div class='actions'>{e(' '.join(r['advice']))}</div></div></details>")
    H.append(f"</section><p class='foot'>{e(note)}</p></div></body></html>")
    return "".join(H)


def write(rep: dict, out: Path) -> Dict[str, Path]:
    out.mkdir(parents=True, exist_ok=True)
    stem = "scg-extension-check" if rep.get("mode") == "pre-install" else "scg-extensions"
    paths = {k: out / f"{stem}.{k}" for k in ("json", "md", "html")}
    write_json(paths["json"], rep)
    paths["md"].write_text(markdown(rep), encoding="utf-8", newline="\n")
    paths["html"].write_text(html(rep), encoding="utf-8", newline="\n")
    return paths


def console(rep: dict, paths: Dict[str, Path], limit: int = 12) -> str:
    exts, _, s, _ = _shown(rep)
    if rep.get("mode") == "pre-install":
        L = [f"SecureCode Guardian extension check (before install): {s['extensions']} checked | high {s['high']} | "
             f"medium {s['medium']} | low {s['low']} | red flags {s['red_flags']}" + ("" if rep["online"] else " | offline")]
    else:
        L = [f"SecureCode Guardian extensions: {s['extensions']} found ({', '.join(rep['editors_found']) or 'no supported editor folders'}) | "
             f"high {s['high']} | medium {s['medium']} | low {s['low']} | red flags {s['red_flags']}"
             + ("" if rep["online"] else " | offline: add --online for reputation")]
    L += [f"  problem: {p}" for p in rep.get("problems", [])]
    for r in exts[:limit]:
        perms = [k for k, v in {**r["permissions"], **r["data_flows"]}.items() if v and k not in ("Read Files", "Access Environment Variables")]
        L.append(f"  {r['attention']:<6} {STATUS_LABEL.get(r.get('enablement'), 'Enabled'):<14} trust {r['trust_score']:>3} risk {r['risk_score']:>3}  {r['id']} ({r['editor']})"
                 + (f"  FLAGS: {'; '.join(r['red_flags'])}" if r["red_flags"] else "")
                 + (f"\n           {', '.join(perms[:6])}" if perms else "")
                 + (f"\n           advice: {' '.join(r['advice'])}" if rep.get("mode") == "pre-install" and r["advice"] else ""))
    if len(rep["extensions"]) > limit:
        L.append(f"  ... +{len(rep['extensions']) - limit} more")
    L.append(f"  report: {paths['html']}")
    return "\n".join(L)
