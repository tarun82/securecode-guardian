# Changelog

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
- HTML / Markdown reports show **in scope vs out of scope** check groups and guardrails for the chosen use case
  (Internal Prototype, Internal Store, Limited Partner, Customer, Open Source) and any targeted scan focus.
- Security Review asks two native QuickPicks every time — what to check, then where the code will be used — even when a scope was saved earlier. A targeted scan's guardrail tables list only the controls that selection evaluates.
- Reports include a glossary: what each score means, how it is calculated, and why it matters. The extension review leaves out SecureCode Guardian itself.
- Extension review has a Status column (Enabled, Disabled, Disabled here). A globally disabled extension's risk is cut to a quarter and its attention drops to Low, unless it is known malicious or denied by policy. An extension disabled only in the scanned workspace keeps its attention and its risk is cut to 60 percent. Enabled extensions are scored exactly as before.
- `/security-review` keeps the chat open until those pickers finish, then continues from the brief. Works with any model.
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
  the open project, runs scans, opens the HTML report, and can self-update from the release repository.
