from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import TOOL_NAME, VERSION, audit, gitinfo
from .config import SCOPES, load_config, out_dir, set_values
from .util import read_json


def _repo(arg: str) -> Path:
    p = Path(arg or ".").resolve()
    top = gitinfo.toplevel(p)
    return top or p


def cmd_scan(a) -> int:
    from .pipeline import run_scan
    from .report import console
    mode = "staged" if a.staged else "changed" if a.changed else "paths" if a.path else "all" if a.all else ("all" if a.ci else "changed")
    if a.only and (a.hook or a.ci):
        print("--only is for on-demand checks; the commit hook and CI always run the full set.")
        return 2
    formats = ["json", "md", "sarif", "html"] + (["pdf"] if a.pdf else [])
    ext = [] if a.hook else None if a.external is None else (a.external or ["all"])
    try:
        rep = run_scan(_repo(a.repo), mode=mode, ci=a.ci, online=True if a.online else None, paths=a.path,
                       refresh_context=a.refresh_context, formats=formats, only=a.only,
                       external_tools=ext, sarif_in=None if a.hook else a.sarif_in)
    except ValueError as exc:
        print(exc)
        return 2
    if a.json:
        print(json.dumps({k: v for k, v in rep.items() if k != "_paths"}, indent=2))
    elif a.brief:
        print(Path(rep["_paths"]["brief"]).read_text(encoding="utf-8"))
    elif not (a.hook and rep["decision"]["outcome"] == "PASS"):
        print(console(rep, rep["_paths"], a.hook))
    if not (a.hook or a.ci or a.json or a.brief):
        from . import update
        hint = update.notice(_repo(a.repo))
        if hint:
            print(f"\n{hint}")
    return rep["decision"]["exit_code"] if (a.hook or a.ci or a.fail_on_block) else 0


def cmd_merge(a) -> int:
    from .pipeline import merge
    from .report import console
    rep = merge(_repo(a.repo), Path(a.ai) if a.ai else None, ci=a.ci)
    print(console(rep, rep["_paths"], False))
    for n in rep.get("notes", []):
        print(f"  note: {n}")
    return 0


def cmd_explain(a) -> int:
    from . import compliance
    rep = read_json(out_dir(_repo(a.repo)) / "scg-report.json")
    check = compliance.checklist().get(a.finding_id.upper())
    if check:
        cov = next((c for c in (rep or {}).get("controls_coverage", []) if c["id"] == a.finding_id.upper()), None)
        print(json.dumps({"checklist_id": a.finding_id.upper(), **check, "coverage_in_last_scan": cov}, indent=2))
        return 0
    if not rep:
        print("No report yet. Run: python .securecode/scg.py scan")
        return 2
    for f in rep["findings"] + rep.get("suppressed_or_baselined", []):
        if f["finding_id"] == a.finding_id or f.get("fingerprint", "").startswith(a.finding_id.lower()):
            print(json.dumps(f, indent=2))
            return 0
    print(f"Finding {a.finding_id} not found in last report.")
    return 2


def cmd_context(a) -> int:
    repo = _repo(a.repo)
    if a.set:
        vals = {}
        for kv in a.set:
            k, _, v = kv.partition("=")
            k, v = k.strip(), v.strip()
            if k == "consumption_scope" and v not in SCOPES + ["auto"]:
                print(f"Invalid scope '{v}'. Choose: {', '.join(SCOPES)}")
                return 2
            vals[k] = int(v) if v.isdigit() else (v.lower() == "true" if v.lower() in ("true", "false") else v)
        print(f"Updated {set_values(repo, vals)}: {vals}")
    from . import context
    ctx = context.detect(repo, load_config(repo), out_dir(repo), gitinfo.is_repo(repo), refresh=bool(a.refresh or a.set))
    print(json.dumps({k: v for k, v in ctx.items() if not k.startswith("_")}, indent=2))
    return 0


def cmd_fix(a) -> int:
    from . import fixers
    repo = _repo(a.repo)
    did = False
    if a.unicode:
        print("Stripped hidden Unicode from:", fixers.fix_unicode(repo, a.path) or "nothing to fix")
        did = True
    if a.ignore_files:
        print("Updated ignore files:", fixers.fix_ignore_files(repo) or "already present")
        did = True
    if not did:
        print("Choose --unicode and/or --ignore-files")
    return 0


def cmd_install(a) -> int:
    from . import installer
    repo = _repo(a.repo)
    log = []
    if a.copy_kit:
        try:
            log += installer.copy_kit(repo, force=a.force)
        except installer.KitChanged as exc:
            print(exc)
            return 3
    log.append(installer.ignore_outputs(repo))
    ides = installer.DEFAULT_IDES if not a.ide else installer.IDES if "all" in a.ide else a.ide
    if not a.no_ide:
        log += installer.install_ides(repo, ides)
    if not a.no_hook:
        log += installer.install_hook(repo)
    installer.record_install(repo, [] if a.no_ide else ides, not a.no_hook)
    if a.ci:
        log += installer.install_ci(repo, a.ci_provider)
    if a.codeowners:
        log += installer.install_codeowners(repo)
    if a.ignore_files:
        from . import fixers
        log.append(f"ignore files: {fixers.fix_ignore_files(repo) or 'already present'}")
    print("\n".join(log))
    print(f"\n{TOOL_NAME} installed. Next: python .securecode/scg.py context  (confirm consumption scope), then commit as usual.")
    return 0


def cmd_extensions(a) -> int:
    from . import extensions
    repo = _repo(a.repo)
    if a.check or a.vsix:
        rep = extensions.check(a.check, a.vsix, editor=(a.editor or ["vscode"])[0], online=a.online or bool(a.check))
    else:
        rep = extensions.run(repo, online=a.online, editors=a.editor, extra=a.path, only=a.id)
    out = out_dir(repo) if (repo / ".securecode").is_dir() else Path.home() / ".securecode" / "out"
    paths = extensions.write(rep, out)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(extensions.console(rep, paths))
    return 1 if (a.fail_on_high and rep["summary"]["high"]) else 0


def cmd_baseline(a) -> int:
    from . import fixers
    res = fixers.baseline(_repo(a.repo), a.reason, gitinfo.metadata(_repo(a.repo)).get("developer", "unknown"))
    print(f"Baselined {res['added']} finding(s) into {res['path']} (secrets are never baselined: {res['skipped_secrets']} skipped).")
    return 0


def cmd_dashboard(a) -> int:
    from . import dashboard
    repo = _repo(a.repo)
    res = dashboard.write(out_dir(repo), repo.name)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Dashboard: {res['path']} ({res['scans']} scans, audit chain {'verified' if res['audit_chain_ok'] else 'BROKEN'})")
    return 0 if res["audit_chain_ok"] else 1


def cmd_doctor(a) -> int:
    repo = _repo(a.repo)
    from .rules import load
    rs = load()
    ok = sys.version_info >= (3, 8)
    print(f"{TOOL_NAME} {VERSION}")
    print(f"  python      {sys.version.split()[0]} {'OK' if ok else 'NEEDS 3.8+'}")
    print(f"  git repo    {gitinfo.is_repo(repo)} ({repo})")
    print(f"  rules       {len(rs.rules)} loaded ({rs.version}) digest {rs.digest}")
    hook = repo / ".git" / "hooks" / "pre-commit"
    print(f"  hook        {'installed' if hook.exists() and 'SecureCode' in hook.read_text(errors='replace') else 'not installed'}")
    print(f"  audit log   {audit.verify(out_dir(repo))}")
    from . import installer, update
    dest = repo / ".securecode"
    if (dest / "engine").is_dir():
        ch = installer.kit_changes(dest)
        n = len(ch["added"]) + len(ch["edited"]) + len(ch["removed"])
        print(f"  kit files   {installer.installed_version(dest)}, " + (
            "no install manifest (re-run the installer to create it)" if not ch["exact"] else "unchanged since install" if not n else
            f"{n} changed since install; move the changes into .securecode/local/ before updating"))
        local = [p for p in (dest / "local").rglob("*.json")] if (dest / "local").is_dir() else []
        print(f"  local       {len(local)} override file(s) in .securecode/local/")
    cfg = load_config(repo)
    if not cfg.get("update_repo"):
        print("  update      no release repository set (update_repo in .securecode/config.json)")
    else:
        info = update.check(cfg, update.current_version(repo), cached=False, timeout=5)
        print("  update      " + (f"check failed: {info['error']}" if "error" in info else
                                  f"{info['latest']} available (run: python .securecode/scg.py update)" if info["newer"] else
                                  f"up to date (latest {info['latest']})"))
    return 0 if ok else 1


def _wait_review(repo: Path, timeout: float) -> int:
    """Block until the extension writes the picker result. Keeps the agent chat open."""
    path = out_dir(repo) / "review-result.json"
    deadline = time.time() + max(0.0, timeout)
    while time.time() < deadline:
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            try:
                path.unlink()
            except OSError:
                pass
            print(text)
            return 0
        time.sleep(0.3)
    print(json.dumps({"status": "timeout"}))
    return 2


def cmd_request_review(a) -> int:
    """Signal the IDE extension to open native QuickPicks, then wait for the selection."""
    repo = _repo(a.repo)
    out = out_dir(repo)
    out.mkdir(parents=True, exist_ok=True)
    result = out / "review-result.json"
    if result.exists():
        try:
            result.unlink()
        except OSError:
            pass
    (out / "request-review.json").write_text(
        json.dumps({"kind": "security-review", "at": time.time()}), encoding="utf-8")
    print("REQUEST_REVIEW", flush=True)
    if a.no_wait:
        return 0
    return _wait_review(repo, a.timeout)


def cmd_wait_review(a) -> int:
    return _wait_review(_repo(a.repo), a.timeout)


def cmd_update(a) -> int:
    from . import update
    return update.run(_repo(a.repo), source=a.source, url=a.url, check_only=a.check, reinstall=a.reinstall,
                      force=a.force, allow_downgrade=a.allow_downgrade)


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(prog="scg", description=f"{TOOL_NAME} {VERSION} - pre-commit security gate for AI-generated code")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="Run deterministic agents and write reports to .securecode/out/")
    s.add_argument("--repo", default=".")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--staged", action="store_true", help="Only staged changes (pre-commit)")
    g.add_argument("--changed", action="store_true", help="Staged + unstaged + untracked changes (default)")
    g.add_argument("--all", action="store_true", help="Whole repository")
    g.add_argument("--path", nargs="+", help="Specific files/folders")
    s.add_argument("--ci", action="store_true", help="CI mode: 'Block (CI)' checks become blocking; exit 1 on BLOCK")
    s.add_argument("--online", action="store_true", help="Query OSV + registries (vulns, hallucinated packages)")
    s.add_argument("--hook", action="store_true", help="Git hook mode: quiet on PASS, exit 1 on BLOCK")
    s.add_argument("--fail-on-block", action="store_true")
    s.add_argument("--refresh-context", action="store_true")
    s.add_argument("--only", nargs="+", metavar="GROUP",
                   help="Run only these check groups, e.g. secrets deps mcp ai injection web publishing (see docs/CHECK_CATALOG.md)")
    s.add_argument("--external", nargs="*", choices=["all", "semgrep", "bandit", "trivy"], metavar="TOOL",
                   help="Also run installed external engines (semgrep bandit trivy; no value = all). Not used by the commit hook")
    s.add_argument("--sarif-in", nargs="+", metavar="FILE", help="Import SARIF results (e.g. CodeQL) as findings")
    s.add_argument("--pdf", action="store_true", help="Also write scg-report.pdf")
    s.add_argument("--json", action="store_true", help="Print full JSON report")
    s.add_argument("--brief", action="store_true", help="Print the token-lean agent brief")
    s.set_defaults(func=cmd_scan)

    m = sub.add_parser("merge", help="Merge AI agent findings (.securecode/out/ai-findings.json) and re-decide")
    m.add_argument("--repo", default=".")
    m.add_argument("--ai")
    m.add_argument("--ci", action="store_true")
    m.set_defaults(func=cmd_merge)

    e = sub.add_parser("explain", help="Print one finding in full (token-efficient lookup)")
    e.add_argument("finding_id")
    e.add_argument("--repo", default=".")
    e.set_defaults(func=cmd_explain)

    c = sub.add_parser("context", help="Show or set repository context (consumption scope etc.)")
    c.add_argument("--repo", default=".")
    c.add_argument("--set", nargs="+", metavar="KEY=VALUE")
    c.add_argument("--refresh", action="store_true")
    c.set_defaults(func=cmd_context)

    f = sub.add_parser("fix", help="Deterministic auto-fixes")
    f.add_argument("--repo", default=".")
    f.add_argument("--unicode", action="store_true", help="Strip hidden/bidi Unicode (B6)")
    f.add_argument("--ignore-files", action="store_true", help="Write .cursorignore/.aiignore/.gitignore secret patterns (C1)")
    f.add_argument("--path", nargs="+")
    f.set_defaults(func=cmd_fix)

    i = sub.add_parser("install", help="Install IDE adapters + git hook into a repo")
    i.add_argument("--repo", default=".")
    i.add_argument("--ide", nargs="+", choices=["all", "cursor", "vscode", "claude", "antigravity", "windsurf", "gemini", "codex",
                                                 "jetbrains", "roo", "continue", "cline"],
                   help="IDE adapters to install (default: cursor vscode antigravity gemini claude codex; 'all' for every IDE)")
    i.add_argument("--ci-provider", nargs="+", choices=["all", "github", "azure", "gitlab", "jenkins"], default=["github"],
                   help="CI templates to add with --ci (default: github)")
    i.add_argument("--copy-kit", action="store_true", help="Copy this kit into <repo>/.securecode")
    i.add_argument("--force", action="store_true",
                   help="With --copy-kit: replace kit files your team edited (they are backed up to .securecode/backup/)")
    i.add_argument("--no-ide", action="store_true")
    i.add_argument("--no-hook", action="store_true")
    i.add_argument("--ci", action="store_true", help="Add .github/workflows/securecode.yml")
    i.add_argument("--codeowners", action="store_true", help="Add CODEOWNERS template for AI/guardrail files")
    i.add_argument("--ignore-files", action="store_true", help="Add AI ignore files")
    i.set_defaults(func=cmd_install)

    b = sub.add_parser("baseline", help="Accept current non-secret findings as known debt (net-new only gating)")
    b.add_argument("--repo", default=".")
    b.add_argument("--reason", required=True)
    b.set_defaults(func=cmd_baseline)

    x = sub.add_parser("extensions", help="Review installed IDE extensions: permissions, data flows, publisher trust, red flags")
    x.add_argument("--repo", default=".")
    x.add_argument("--online", action="store_true",
                   help="Look up publisher, downloads, ratings and takedowns (sends extension IDs to VS Code Marketplace / Open VSX / GitHub)")
    x.add_argument("--editor", nargs="+", choices=["vscode", "vscode-insiders", "cursor", "antigravity", "windsurf", "vscodium", "kiro"],
                   help="Limit to these editors (default: all found)")
    x.add_argument("--path", nargs="+", help="Extra extension folders to scan")
    x.add_argument("--id", nargs="+", help="Only these installed extension IDs (fnmatch patterns allowed)")
    x.add_argument("--check", nargs="+", metavar="PUBLISHER.NAME",
                   help="Before installing: download and analyse these marketplace extensions without installing them (implies --online)")
    x.add_argument("--vsix", nargs="+", metavar="FILE", help="Before installing: analyse these .vsix files (add --online for reputation)")
    x.add_argument("--json", action="store_true")
    x.add_argument("--fail-on-high", action="store_true", help="Exit 1 if any extension needs high attention")
    x.set_defaults(func=cmd_extensions)

    db = sub.add_parser("dashboard", help="Write a security trend dashboard (HTML) from the audit log")
    db.add_argument("--repo", default=".")
    db.add_argument("--json", action="store_true")
    db.set_defaults(func=cmd_dashboard)

    d = sub.add_parser("doctor", help="Check installation health")
    d.add_argument("--repo", default=".")
    d.set_defaults(func=cmd_doctor)

    u = sub.add_parser("update", help="Install the latest release from your release repository (or a downloaded zip)")
    u.add_argument("--repo", default=".")
    u.add_argument("--check", action="store_true", help="Only report whether a newer release exists")
    u.add_argument("--from", dest="source", metavar="ZIP_OR_FOLDER", help="Install from a downloaded release instead of online")
    u.add_argument("--url", help="Release repository, e.g. https://github.example.com/org/securecode-guardian (saved to config)")
    u.add_argument("--reinstall", action="store_true", help="Install even if already on the latest version")
    u.add_argument("--force", action="store_true", help="Replace kit files your team edited (they are backed up first)")
    u.add_argument("--allow-downgrade", action="store_true")
    u.set_defaults(func=cmd_update)

    rq = sub.add_parser("request-review", help="Open native Security Review pickers and wait for the selection")
    rq.add_argument("--repo", default=".")
    rq.add_argument("--no-wait", action="store_true", help="Only write the signal file")
    rq.add_argument("--timeout", type=float, default=180)
    rq.set_defaults(func=cmd_request_review)
    wr = sub.add_parser("wait-review", help="Wait until a Security Review picker selection finishes")
    wr.add_argument("--repo", default=".")
    wr.add_argument("--timeout", type=float, default=180)
    wr.set_defaults(func=cmd_wait_review)

    args = p.parse_args(argv)
    if not args.cmd:
        p.print_help()
        return 0
    return args.func(args)
