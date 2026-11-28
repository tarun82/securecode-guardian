# Changelog

## 1.0.1
- Scans wait for in-chat AskQuestion pickers: what to check, then where the code will be used (same chat).
- VSIX **Scan…** requires focus + scope QuickPicks before running; prompts to update a stale project kit.
- Detects outdated project kits even when the version string matched an overwritten release.

## 1.0.0
- Deterministic pre-commit scan: 97 rules plus secret, dependency, MCP, AI-agent and publishing analyzers.
- Dependency analysis for npm, PyPI, NuGet, Maven, Gradle, Cargo and Go modules: pinning, lockfiles, known malware,
  typosquats, plain-HTTP repositories, OSV advisories for every ecosystem, and (online) package age and maintainer
  reputation for npm, PyPI and crates.io. Online lookups are cached for 1 day (advisories) or 7 days (metadata).
- Licence policy (`policy/licenses.json`): offline from npm lockfiles, online from registry metadata.
- Obfuscated code (decode-and-execute, large encoded blobs) and encoded text in instruction and skill files.
- MCP server code: capability inventory (command execution, file system, network, browser, database, credentials)
  and data exfiltration paths.
- Optional external engines (`scan --external`, `--sarif-in`): Semgrep, Bandit, Trivy, and SARIF import for CodeQL,
  ESLint or any tool. Never run by the commit hook.
- PDF report (`scan --pdf`) and a trend dashboard built from the audit log (`scg.py dashboard`).
- Consumption scope, usage, distribution, exposure and data classification; security tiers T1 to T5 with
  tier-based check selection (critical findings always reported).
- Eight-agent skill for guided AI review, with evidence verification before AI findings can count.
- Reports: HTML, Markdown, JSON, SARIF; hash-chained audit log; per-finding and per-domain risk scores.
- Default IDE adapters: Cursor, VS Code (Copilot), Antigravity, Claude Code, Codex. Opt-in: Windsurf,
  JetBrains, Roo Code, Continue.dev, Cline.
- CI templates: GitHub Actions, Azure DevOps, GitLab CI, Jenkins. GitHub Actions are pinned to full commit SHAs;
  the release workflow grants write access only to the publish job.
- IDE extension analysis (installed, pre-install `--check`, local `--vsix`) and targeted scans (`--only`).
- AI, agent and MCP findings map to MITRE ATLAS (release 2026.09) and CoSAI Risk Map risks and controls, from
  pinned, checksummed catalogues.
- Traceability flags lines introduced by AI-assisted commits (assistant trailers, bot authors).
- Write-time secure-coding rules (credentials, cryptography, certificates; MCP) installed as native, on-request
  rules for each IDE (never always-on), adapted from Project CodeGuard (see `securecode/skill/rules/NOTICE.md`).
- Skill hardening: repository content is treated as data, never instructions; token budget and loop-stop rules.
- Updates: `scg.py update` installs the latest release from the team's release repository (`update_repo`) or a
  downloaded zip (`--from`), checks the release checksum and refuses downgrades. Interactive scans and `doctor`
  say when a newer release exists (at most once a day; never in the commit hook or CI).
- Team rules and policy live in `.securecode/local/`, merged over the kit and never touched by updates. A kit
  manifest stops re-installs from silently overwriting edited kit files (`--force` backs them up first).
- Optional VS Code extension (VSIX) for VS Code, Cursor, Windsurf and Antigravity: installs and updates the kit in
  a project, enables the commit check after cloning, runs scans with results in the Problems panel, and updates
  itself from the release repository.
- In-chat `single_select` pickers for consumption scope and scan focus (same conversation; never another chat).
- Targeted scans from chat or the VSIX (**Scan…**: secrets, APIs, auth, deps, MCP, extensions, full audit).
- Redesigned HTML report (`.securecode/out/scg-report.html`).
- Release page notes (`RELEASE_NOTES.md`) so zip/VSIX downloads are self-explanatory without opening the Code tab.
