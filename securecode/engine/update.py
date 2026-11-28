"""Check for and install newer SecureCode Guardian releases from the team's release repository (GitHub or GitHub
Enterprise Server). Only release metadata and the release zip are downloaded; nothing about the project is sent."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Optional, Tuple
from urllib.parse import urlparse

from . import TOOL_NAME, VERSION, installer, netcache
from .config import load_config, set_values
from .util import read_json

CHECK_TTL = 24 * 3600
MAX_ZIP = 50 * 1024 * 1024
MAX_UNPACKED = 200 * 1024 * 1024
ASSET = re.compile(r"securecode-guardian-v?\d[\w.\-]*\.zip$")


class UpdateError(Exception):
    pass


def parse_version(v: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", v or "")[:3]]
    return tuple(nums + [0] * (3 - len(nums)))


def current_version(repo: Path) -> str:
    dest = repo / ".securecode"
    return installer.installed_version(dest) if (dest / "engine").is_dir() else VERSION


def _api(repo_url: str) -> Tuple[str, str]:
    u = urlparse((repo_url or "").strip())
    parts = [p for p in u.path.strip("/").split("/") if p]
    if u.scheme != "https" or not u.netloc or len(parts) < 2:
        raise UpdateError(f"update_repo must be the https address of the release repository, "
                          f"e.g. https://github.example.com/org/securecode-guardian (got '{repo_url}')")
    owner, name = parts[0], parts[1][:-4] if parts[1].endswith(".git") else parts[1]
    host = u.netloc.lower()
    api = "https://api.github.com" if host in ("github.com", "www.github.com") else f"https://{u.netloc}/api/v3"
    return f"{api}/repos/{owner}/{name}", "github.com" if host == "www.github.com" else host


def _token(host: str) -> Optional[str]:
    names = ["SCG_UPDATE_TOKEN"] + (["GH_TOKEN", "GITHUB_TOKEN"] if host == "github.com"
                                    else ["GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GITHUB_TOKEN"])
    for n in names:
        if os.environ.get(n):
            return os.environ[n]
    gh = shutil.which("gh")
    if gh:
        try:
            r = subprocess.run([gh, "auth", "token", "--hostname", host], capture_output=True, text=True, timeout=10)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def _get(url: str, token: Optional[str], accept: str, timeout: float, limit: int, host: str) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": f"securecode-guardian/{VERSION}",
                                               "X-GitHub-Api-Version": "2022-11-28"})
    if token:
        # Unredirected: release downloads redirect to a storage host that must not receive the token.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403, 404):
            raise UpdateError(f"cannot read the release repository (HTTP {e.code}). It is internal, so sign in first: "
                              f"`gh auth login --hostname {host}`, or set SCG_UPDATE_TOKEN to a token that can read it.")
        raise UpdateError(f"{host} answered HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise UpdateError(f"cannot reach {host}: {getattr(e, 'reason', e)}")
    if len(data) > limit:
        raise UpdateError(f"download from {host} is larger than {limit // (1024 * 1024)} MB")
    return data


def latest(repo_url: str, timeout: float = 20) -> dict:
    api, host = _api(repo_url)
    raw = _get(f"{api}/releases/latest", _token(host), "application/vnd.github+json", timeout, 2 * 1024 * 1024, host)
    try:
        rel = json.loads(raw)
    except ValueError:
        raise UpdateError(f"unexpected answer from {host} (not JSON)")
    assets = rel.get("assets") or []
    asset = next((a for a in assets if ASSET.search(a.get("name", ""))), None) or \
        next((a for a in assets if a.get("name", "").endswith(".zip")), None)
    return {"version": (rel.get("tag_name") or "").lstrip("v"), "page": rel.get("html_url", ""), "host": host,
            "asset_url": (asset or {}).get("url"), "digest": (asset or {}).get("digest"), "zipball_url": rel.get("zipball_url")}


def check(cfg: dict, current: str, cached: bool = True, timeout: float = 3) -> dict:
    url = cfg.get("update_repo") or ""
    key = f"scg-update:{url}"
    info = netcache.get(key, CHECK_TTL) if cached else None
    if info is None:
        try:
            rel = latest(url, timeout)
            info = {"latest": rel["version"], "page": rel["page"]}
        except UpdateError as e:
            info = {"error": str(e)}
        netcache.put(key, info)
        netcache.save()
    if "latest" in info:
        return {**info, "newer": parse_version(info["latest"]) > parse_version(current)}
    return info


def notice(repo: Path) -> Optional[str]:
    """One line for interactive scans when a newer release exists. Checked at most once a day, never in CI."""
    if os.environ.get("CI") or os.environ.get("SCG_NO_UPDATE_CHECK"):
        return None
    try:
        cfg = load_config(repo)
        if not cfg.get("update_repo") or not cfg.get("update_check", True):
            return None
        current = current_version(repo)
        info = check(cfg, current)
    except Exception:  # an update hint must never break a scan
        return None
    if info.get("newer"):
        return f"Update available: {TOOL_NAME} {info['latest']} (you have {current}). Run: python .securecode/scg.py update"
    return None


def _download(rel: dict) -> bytes:
    token = _token(rel["host"])
    if rel.get("asset_url"):
        data = _get(rel["asset_url"], token, "application/octet-stream", 120, MAX_ZIP, rel["host"])
        digest = rel.get("digest") or ""
        if digest.startswith("sha256:") and hashlib.sha256(data).hexdigest() != digest.split(":", 1)[1].lower():
            raise UpdateError("the downloaded zip does not match the checksum published with the release; not installing it")
        return data
    if rel.get("zipball_url"):
        return _get(rel["zipball_url"], token, "application/vnd.github+json", 120, MAX_ZIP, rel["host"])
    raise UpdateError("the latest release has no zip to download")


def _extract(data: bytes, into: Path) -> Path:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise UpdateError("the release download is not a valid zip")
    with z:
        for info in z.infolist():
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in PurePosixPath(name).parts or ":" in name:
                raise UpdateError(f"unsafe path in the release zip: {info.filename}")
        if sum(i.file_size for i in z.infolist()) > MAX_UNPACKED:
            raise UpdateError("the release zip unpacks to more than 200 MB; not installing it")
        z.extractall(into)
    return _find_kit(into)


def _find_kit(folder: Path) -> Path:
    """The kit folder (the one holding scg.py and engine/) inside an unpacked release."""
    found = [p.parent for p in folder.rglob("scg.py")
             if (p.parent / "engine" / "__init__.py").is_file() and p.parent.name != ".securecode"]
    if not found:
        raise UpdateError(f"no SecureCode Guardian kit found in {folder}")
    return min(found, key=lambda p: len(p.parts))


def _ci_drift(repo: Path) -> list:
    adapters = repo / ".securecode" / "adapters"
    notes = []
    for target, tpl in installer.CI_TARGETS.values():
        t, new = repo / target, adapters / tpl
        if t.is_file() and new.is_file() and installer._digest(t) != installer._digest(new):
            notes.append(f"kept   {target} (this release ships a different template: .securecode/adapters/{tpl}; "
                         "compare them and copy over what you want)")
    return notes


def run(repo: Path, source: Optional[str] = None, url: Optional[str] = None, check_only: bool = False,
        reinstall: bool = False, force: bool = False, allow_downgrade: bool = False) -> int:
    try:
        return _run(repo, source, url, check_only, reinstall, force, allow_downgrade)
    except UpdateError as e:
        print(f"Update failed: {e}")
        return 2


def _run(repo, source, url, check_only, reinstall, force, allow_downgrade) -> int:
    current = current_version(repo)
    cfg = load_config(repo)
    if url:
        _api(url)
        print(f"Release repository saved to {set_values(repo, {'update_repo': url})}")
        cfg["update_repo"] = url
    with tempfile.TemporaryDirectory(prefix="scg-update-") as tmp:
        if source:
            src = Path(source).expanduser().resolve()
            if src.is_file():
                kit = _extract(src.read_bytes(), Path(tmp))
            elif src.is_dir():
                kit = _find_kit(src)
            else:
                raise UpdateError(f"{source} is neither a release zip nor a folder")
            origin = str(src)
            new_version = installer.installed_version(kit)
            print(f"{TOOL_NAME}: installed {current}, {origin} has {new_version}")
            if check_only:
                return 0
        else:
            if not cfg.get("update_repo"):
                print("No release repository is set. Run once with --url https://<github-host>/<org>/securecode-guardian, "
                      "or install a downloaded release with --from <zip or folder>.")
                return 2
            rel = latest(cfg["update_repo"])
            netcache.put(f"scg-update:{cfg['update_repo']}", {"latest": rel["version"], "page": rel["page"]})
            netcache.save()
            newer = parse_version(rel["version"]) > parse_version(current)
            print(f"{TOOL_NAME}: installed {current}, latest release {rel['version'] or '?'} {rel['page']}".rstrip())
            if check_only:
                print("Update available. Run: python .securecode/scg.py update" if newer else "Up to date.")
                return 0
            if not newer and not reinstall:
                print("Already up to date.")
                return 0
            kit = _extract(_download(rel), Path(tmp))
            origin, new_version = rel["page"] or cfg["update_repo"], installer.installed_version(kit)
        if parse_version(new_version) < parse_version(current) and not allow_downgrade:
            print(f"Not installing {new_version}: it is older than the installed {current}. Use --allow-downgrade if you mean it.")
            return 2
        inst = (read_json(repo / ".securecode" / installer.MANIFEST, {}) or {}).get("install") or {}
        ides = inst.get("ides") if "ides" in inst else installer.detect_ides(repo)
        args = [sys.executable, str(kit / "scg.py"), "install", "--repo", str(repo), "--copy-kit", "--ignore-files"]
        args += ["--ide", *ides] if ides else ["--no-ide"]
        args += (["--no-hook"] if inst.get("hook") is False else []) + (["--force"] if force else [])
        print(f"Installing {new_version} from {origin}\n")
        r = subprocess.run(args)
        if r.returncode != 0:
            return r.returncode
    for n in _ci_drift(repo):
        print(n)
    print(f"\nUpdated {current} -> {new_version}. Check the changes with `git status`, then commit .securecode/ and the "
          "IDE files so everyone on the project gets this version.")
    return 0
