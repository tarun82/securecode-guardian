# SecureCode Guardian

A security check that runs **before you commit** code written with AI assistants: scripts, IDE skills, AI agents,
MCP servers and apps. It works in **Cursor, VS Code (Copilot), Antigravity, Claude Code and Codex** (and,
opt-in, Windsurf, JetBrains, Roo Code, Continue.dev and Cline).

- **Fast and free to run:** the scan is plain Python, takes about a second, and uses no AI tokens.
- **Smart where it matters:** your IDE's AI assistant only reviews what the scan flags, from a short brief
  (about 1K tokens), instead of reading the whole repository.
- **Knows where your code is going:** it works out whether the code is for you, your team, the company, a
  partner or the public, and applies the matching rules.
- **Explains and fixes:** every finding has the file and line, why it matters, the standards it maps to
  (CWE, OWASP, NIST, MITRE) and a concrete fix.
- **Private:** nothing leaves your machine. Secrets are redacted in every report.

---

## 1. Requirements

| Need | Notes |
|---|---|
| Python 3.8 or newer | https://www.python.org/downloads/ . On Windows tick **"Add python.exe to PATH"**. No packages needed. |
| Git | Needed for the automatic check on commit. The manual scan also works without git. |
| An AI IDE (optional) | For the guided review and fixes. Any model your IDE offers works; a mid-tier or better model gives better fix suggestions. Use the chat's agent mode (Cursor Agent, Copilot Agent mode): the assistant has to run terminal commands. Without an AI IDE everything that decides pass or block still works; see [Without an AI assistant](#without-an-ai-assistant-terminal-only). |

Check Python with `python --version` (Windows: `py -3 --version`).

## 2. Download

This repository is internal: sign in to the company GitHub to see it. The kit and its reports reference
internal systems, so do not copy it to public repositories or share it with partners.

Pick **one** of these. Both put the same kit into each project; the VSIX is just an easier way to install and
update it from the IDE.

| Option | Best for | How to get it |
|---|---|---|
| **VS Code / Cursor extension (VSIX)** | VS Code, Cursor, Windsurf or Antigravity | Open the **Releases** page, download `securecode-guardian-vX.Y.Z.vsix`. In the IDE: Extensions → `...` → **Install from VSIX**. Then Command Palette → **SecureCode: Install into This Project**. |
| **Release zip** | Any editor, CI, or people who prefer the terminal | Download `securecode-guardian-vX.Y.Z.zip`, unzip it anywhere (for example `C:\tools\securecode-guardian`), then run the installer in section 3. |
| **Git clone** | Maintainers | `git clone <this-repository-url> securecode-guardian`, then run the installer in section 3. |

You only need the download once. The kit is copied into each project (`.securecode/`). Later versions arrive with
the extension's update check, or with `scg.py update` (section 9).

### Why both?
The **project kit** (`.securecode/`) is what actually scans and gates commits; CI and teammates without the
extension use it too. The **VSIX** is optional: it installs and updates that kit from the IDE, shows findings in
the Problems panel, and can update itself. Sideloading a VSIX does not use the public Marketplace; the extension
checks your release repository once a day and offers to install a newer VSIX (checksum verified). If your company
later hosts it on a private Marketplace or Open VSX, turn off `securecodeGuardian.checkForUpdates` and let the
IDE's own update UI handle it.

## 3. Install it into your project

### From the VSIX (VS Code / Cursor / Windsurf / Antigravity)
1. Install the VSIX (section 2).
2. Open your project folder.
3. Command Palette → **SecureCode: Install into This Project**.
4. Commit `.securecode/` and the IDE files so your team gets the same version. Done.

Commands: **Scan Changed Files**, **Scan Whole Project**, **Open Report**, **Update This Project**,
**Enable Commit Check in This Clone**, **Check for Extension Updates**.

### Windows (non-engineers, zip)
1. Open the unzipped folder in File Explorer.
2. Right-click `install.ps1`, choose **Run with PowerShell**.
   If Windows blocks it, open PowerShell in that folder and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Target "C:\path\to\your\project"
   ```
3. Open your project in your IDE. Done.

### Windows (engineers)
```powershell
.\install.ps1 -Target C:\src\my-agent              # IDE adapters + git hook
.\install.ps1 -Target C:\src\my-agent -CI          # also add a GitHub Actions workflow
.\install.ps1 -Target C:\src\my-agent -CI -CIProvider azure,gitlab,jenkins
.\install.ps1 -Target C:\src\my-agent -Ide all     # every supported IDE, not just the defaults
```

### macOS / Linux / WSL / Git Bash
```sh
chmod +x install.sh
./install.sh ~/src/my-agent                 # IDE adapters + git hook
./install.sh ~/src/my-agent --ci            # also add a GitHub Actions workflow
./install.sh ~/src/my-agent --ide all       # every supported IDE
```

### What the installer adds to your project

| Added | Purpose |
|---|---|
| `.securecode/` | The kit itself, plus `kit-manifest.json` (installed version and file checksums, used by updates). **Commit it**, so your whole team uses the same version. |
| `.git/hooks/pre-commit` | Runs the scan on every commit. An existing hook is kept and chained. |
| Cursor: `.cursor/skills/`, `.cursor/commands/`, `.cursor/rules/scg-*.mdc` | `/security-review` and `/extension-check` in Cursor chat |
| VS Code: `.github/skills/`, `.github/prompts/`, `.github/instructions/scg-*`, `.vscode/tasks.json` | `/security-review` and `/extension-check` in Copilot chat, and a "SecureCode" task |
| Antigravity: `.agent/skills/`, `.agent/workflows/`, `.agent/rules/scg-*`, `GEMINI.md` | `/security-review` and `/extension-check` workflows |
| Claude Code: `.claude/skills/`, `.claude/commands/`, `.claude/rules/scg-*`, `CLAUDE.md` | `/security-review` and `/extension-check` |
| Codex: `AGENTS.md` | Ask "run a security review" or "is extension X safe?" |
| Secure-coding rules (`scg-secure-coding`, `scg-mcp-security`) | Guide the assistant while it writes code: no hard-coded credentials, approved cryptography, certificate checks, and MCP hardening. Not always-on: loaded only when the task is about that topic (Cursor, Antigravity) or when matching code or MCP files are in context (VS Code, Claude Code), so ordinary chats cost nothing extra. |
| `.cursorignore`, `.aiignore`, `.geminiignore`, `.codeiumignore` | Keep secret files out of AI context |
| `.gitignore` entry | Keeps local reports (`.securecode/out/`) out of git |
| `-CI`: `.github/workflows/securecode.yml` (or Azure / GitLab / Jenkins) | Server-side check on every pull request |

Instruction files such as `AGENTS.md` get a small marked block; your own content is left untouched.

## 4. Use it

### In your IDE (recommended)
Type **`/security-review`** in the AI chat, or just ask *"run a security review"*. The assistant will:
1. if you did not name a focus, ask **in this chat** what to check (changes, secrets, APIs, auth, deps, MCP,
   extensions, or whole project) — pick one option; do not open another chat;
2. run the scan (about 1 second);
3. the first time only, ask **where the code will be used** with the same in-chat picker; the answer is saved;
4. review only the flagged items, then tell you in plain language what is risky and how to fix it;
5. offer to apply the fixes. It shows you the change first and applies it only if you agree.

With the VSIX, Command Palette → **SecureCode: Scan…** offers the same focus list without using the AI chat.

### Ask for just what you need
You do not have to run everything. Say what you want and the assistant picks the matching command:

| You say | What runs |
|---|---|
| `/security-review` or "check my changes" | Changed files, all checks for your project's tier |
| "only check for secrets", `/security-review secrets only` | `scan --only secrets` |
| "just the dependencies" / "only MCP config" / "prompt injection only" | `--only deps` / `--only mcp` / `--only prompt-injection` |
| "full audit before I share this with a partner" | `scan --all` |
| "check licences" / "check package reputation" | `scan --only license` / `scan --all --online` (asks before going online) |
| "include Semgrep / CodeQL results" | `scan --all --external` / `scan --all --sarif-in codeql.sarif` |
| "give me a PDF" / "show the security trend" | `scan --all --pdf` / `dashboard` |
| "is the extension `publisher.name` safe to install?", `/extension-check publisher.name` | `extensions --check publisher.name` (downloads and analyses it, does **not** install it) |
| "check this .vsix file" | `extensions --vsix file.vsix` |
| "are my installed extensions safe?" | `extensions` (asks before going online) |
| "why was my commit blocked?" | `explain <ID>`; no new scan |

Other `--only` groups: `ai`, `agent`, `injection`, `web`, `api`, `auth`, `crypto`, `infra`, `files`, `logging`,
`supply-chain`, `malware`, `publishing`, or any group ID in `docs/CHECK_CATALOG.md`. A targeted check still shows
critical issues from other groups, and it is not a commit clearance: the commit check always runs the full set.

### On every commit (automatic)
Just `git commit` as usual. The scan checks only what you are committing. If something serious is found the
commit stops and the terminal shows what and where. Fix it (or ask your IDE: *"fix the blocked commit"*) and
commit again.

### From the terminal
```sh
python .securecode/scg.py scan                  # files you changed
python .securecode/scg.py scan --all            # whole project
python .securecode/scg.py explain SCG-1A2B3C4D  # one finding in full: evidence, standards, fix, tests
python .securecode/scg.py context               # show where the kit thinks your code is going
python .securecode/scg.py context --set consumption_scope=limited-partner
python .securecode/scg.py fix --unicode --ignore-files   # safe automatic fixes
python .securecode/scg.py doctor                # health check, installed and latest version
python .securecode/scg.py update                # install the latest release (section 9)
python .securecode/scg.py scan --all --online   # adds advisories, package age/reputation and registry licences
python .securecode/scg.py scan --all --pdf      # also writes a PDF report
python .securecode/scg.py scan --all --external # also runs Semgrep / Bandit / Trivy if installed
python .securecode/scg.py scan --all --sarif-in results.sarif   # import CodeQL, ESLint or other SARIF
python .securecode/scg.py dashboard             # trend dashboard from past scans
```
On Windows use `py -3` if `python` is not found.

### Without an AI assistant (terminal only)
Everything that decides pass or block is plain Python, so Command Prompt, PowerShell or any terminal is enough.
Install as in section 3 (from Command Prompt:
`powershell -ExecutionPolicy Bypass -File C:\tools\securecode-guardian\install.ps1 -Target C:\src\my-project`), then:

```bat
cd C:\src\my-project
py -3 .securecode\scg.py context --set consumption_scope=internal-store
py -3 .securecode\scg.py scan
py -3 .securecode\scg.py explain SCG-1A2B3C4D
git commit -m "..."
```

- `context --set`: say where the code is going. In the IDE the assistant asks this; here you set it once.
- `scan`: results in the terminal; open `.securecode\out\scg-report.html` for the full report.
- `explain`: one finding in full, with the fix, secure example code and how to test it.
- `git commit`: the hook runs the same check from any git client.

| Works without an AI assistant | Needs an AI assistant in the IDE |
|---|---|
| Every `scan` option, and the same pass/block result | `/security-review`, the guided review of flagged items |
| The commit check and CI | Plain-language summary of what is risky |
| `explain` (fix text, example code, tests) | Writing and applying fixes for you (after you agree) |
| `fix --unicode --ignore-files` (safe automatic fixes) | Extra findings from the AI review (`merge`) |
| `context`, `baseline`, `extensions`, `dashboard`, `doctor`, `update` | Being asked where the code is going (use `context --set` instead) |
| HTML, PDF, SARIF, Markdown and JSON reports | Secure-coding rules guiding the assistant while it writes code |

Dependency checks cover npm, PyPI, NuGet, Maven, Gradle, Cargo and Go modules. `--online` sends only package
names and versions to OSV and the public registries, and caches answers in `~/.securecode/cache/` (advisories for
1 day, metadata for 7). External engines run only when you ask, only if already installed, and never during
commits. Licence rules are in `.securecode/policy/licenses.json`.

### Check your installed IDE extensions
```sh
python .securecode/scg.py extensions            # offline: what each extension's code can do
python .securecode/scg.py extensions --online   # adds publisher trust, downloads, ratings, red flags
python .securecode/scg.py extensions --check publisher.name   # BEFORE installing: downloads and analyses, never installs
python .securecode/scg.py extensions --check publisher.name --editor cursor   # use the Open VSX listing (Cursor, Antigravity, Windsurf)
python .securecode/scg.py extensions --vsix ./downloaded.vsix  # BEFORE installing a VSIX file
```
Or ask your IDE: *"are my extensions safe?"*. It reads the extensions installed for VS Code, Cursor,
Antigravity, Windsurf, VSCodium and Kiro. Claude Code and Codex are command-line tools without extensions;
their MCP servers are covered by the normal scan. For each extension you get:

| Group | What you see |
|---|---|
| Reputation (`--online`) | Publisher Trust Score (0-100), Publisher Popularity, Open Source Maintainer, Total Downloads, Active Install Base, User Rating, Review Quality, Usage Growth |
| Permissions | Read / Write / Delete Files, Execute Commands, Spawn Processes, Access Clipboard, Terminal, Browser, Network, Credentials, Environment Variables |
| Data flows | Sends Data Externally, Calls Unknown APIs, Telemetry, Cloud Upload, Analytics, Prompt Forwarding, Code Upload |
| Red flags | Known malicious (Microsoft takedown list), Newly created publisher, Publisher recently changed, Multiple abandoned plugins, No verifiable identity, Not in any marketplace, Deprecated |

Each extension gets an attention level (High, Medium, Low) and plain-language advice. Reports go to
`scg-extensions.html` / `.md` / `.json` in `.securecode/out/` (or `~/.securecode/out/` outside a project).

Good to know:
- Permissions and data flows are **hints from the extension's shipped code**, not proof. Large bundles
  include libraries, so well-known extensions often tick many boxes; read them together with the trust score.
- `--online` sends only extension and publisher IDs to the VS Code Marketplace, Open VSX and GitHub. Set
  `GITHUB_TOKEN` to avoid GitHub's limit of 60 lookups per hour.
- "Publisher recently changed" compares with your previous `--online` run, so it gets better over time.
- The check is advisory and never blocks a commit. Your organisation can add allow and deny lists in
  `.securecode/policy/extensions.json`; `--fail-on-high` returns exit code 1 for scripted use.

## 5. Results

The one-line result is one of:

| Result | Meaning |
|---|---|
| `PASS` | Nothing found |
| `PASS_WITH_WARNINGS` | Commit allowed; improvements suggested |
| `SECURITY_REVIEW_REQUIRED` | Commit allowed locally; a reviewer must sign off before release |
| `BLOCK_COMMIT` | Commit stopped until the blocking items are fixed |

Full reports are written to `.securecode/out/` (not committed):

| File | Open it when |
|---|---|
| `scg-report.html` | You want a readable report. Open in a browser. |
| `scg-report.pdf` | You want a file to share (`scan --pdf`) |
| `scg-dashboard.html` | You want trends: risk score, findings by severity, outcomes, recurring rules (`dashboard`) |
| `scg-report.md` | You want to paste findings into a pull request |
| `scg-report.sarif` | Your IDE's Problems panel or GitHub code scanning shows it automatically |
| `scg-report.json` | You want the machine-readable data (finding ID, severity, file, line, evidence, standards, exploitability, remediation, traceability) |

Standards on each finding include CWE, OWASP (and OWASP LLM), NIST 800-53 and CSF, MITRE ATT&CK, and for AI,
agent and MCP findings also **MITRE ATLAS** techniques and **CoSAI Risk Map** risks and controls. The ATLAS and
CoSAI entries come from pinned copies (release, upstream commit and file hash are recorded in
`.securecode/policy/catalogues/`). Traceability names the commit and author that introduced each line and marks it
**AI-assisted** when that commit credits an AI assistant (for example a `Co-authored-by` trailer).

## 6. Fixing findings and false positives

- **Fix:** run `explain <ID>` or ask your IDE. Each finding includes secure example code and how to test it.
- **Leaked secret:** remove it **and rotate it** (create a new key, revoke the old one). Git history keeps the old value.
- **False positive:** add a comment on the line, or the line above, with a reason:
  `# scg-ignore: SCG-RULE-ID -- reason`. It is recorded in the report for reviewers.
  The AI assistant never adds this by itself; a person decides.
- **Old project with many existing issues:** `python .securecode/scg.py baseline --reason "legacy, TICKET-123"`
  makes the check gate only new issues. Secrets are never baselined.

## 7. How strict is it?

Two things decide strictness, both shown in every report with the reasons:

- **Consumption scope:** `internal-proto` (you or your team), `internal-store` (shared in the company),
  `limited-partner`, `customer`, `open-source`. Wider distribution means stricter rules.
- **Security tier** T1 to T5: from a personal script (secrets, malware and dependency checks) up to a public
  marketplace or SaaS product (adds supply chain, provenance and signing checks).

**Critical issues are always reported**, whatever the scope or tier. To correct a wrong guess:
`python .securecode/scg.py context --set consumption_scope=<scope>` or `--set security_tier=<1-5>`.

## 8. For teams

- **Commit `.securecode/`** so everyone uses the same pinned version and rules.
- **Add CI** (`-CI` / `--ci`). The local hook can be skipped with `git commit --no-verify`; CI cannot.
  Make the CI check required in your branch protection.
- **Update:** see section 9. One person updates the project and commits it; everyone else gets it with `git pull`.
- **GitHub Enterprise Server:** the workflow uses `actions/checkout`, `actions/setup-python`,
  `actions/upload-artifact` and `github/codeql-action`. Your admins must make these available (GitHub Connect
  or synced copies), and `ubuntu-latest` must match a runner label in your instance. Code-scanning upload
  needs GitHub Advanced Security; without it that step is skipped and the report is still attached to the run.
  The actions are pinned to full commit SHAs (with the version in a comment); if your admins sync copies, keep
  the same SHAs or update the pins together.
- **Customise:** put your changes in `.securecode/local/` (next section), not in the kit folders: updates replace
  those. See `docs/CHECK_CATALOG.md` for every control and `docs/ARCHITECTURE.md` for how it works.

### Your own rules and policy
Files in `.securecode/local/` are merged over the kit, and updates never touch that folder. Use the same file
names as the kit:

| Put it in | It is merged over | Use it for |
|---|---|---|
| `local/rules/<any-name>.json` | `rules/*.json` | A rule with a kit rule's `id` changes only the fields you give (for example `{"id": "SCG-...", "severity": "critical"}`); `{"id": "SCG-...", "disabled": true}` turns a rule off; new ids add your own rules (same format as `rules/core.json`). |
| `local/policy/profiles/<name>.json` | `policy/profiles/<name>.json` | Approved endpoints, registries, internal markers. A new name is a new profile (`context --set profile=<name>`). |
| `local/policy/checklist.json`, `tiers.json`, `licenses.json`, `extensions.json`, `known_packages.json`, `compliance_map.json` | the kit file of the same name | Which control blocks at which scope, licence and extension allow / deny lists, and so on. |

How files merge: objects merge key by key; lists of plain values (licence lists, hosts, approved endpoints) gain
your entries; lists of objects with an `id` (checklist checks, tier groups) merge by `id`, and
`{"id": "X", "$remove": true}` drops one; `{"$replace": <value>}` replaces the kit value outright, for example
`"deny": {"$replace": ["AGPL*"]}`. Example `local/policy/licenses.json`: `{"deny": ["EUPL*"]}`.

Changed rules show as `<pack>+local` in reports, and `doctor` counts your override files. Changes to
`.securecode/` (including `local/`) need security owner review if you use the CODEOWNERS template.

## 9. Updating

The kit is copied into each project, so each project stays on the version that was last installed and committed.
One person updates the project and commits it; everyone else gets it with `git pull`.

### With the VSIX
The extension checks the release repository once a day and offers **Install update** when a newer VSIX is there
(checksum verified; needs GitHub sign-in or **SecureCode: Set Release Repository Token**). After you reload, it
offers to update the open project's kit. You can also run **SecureCode: Check for Extension Updates** /
**Update This Project** yourself. If a private Marketplace or Open VSX hosts the extension, turn off
`securecodeGuardian.checkForUpdates` and use the IDE's Extensions update UI instead.

### From the terminal (zip / any editor)
```sh
python .securecode/scg.py update --check   # is there a newer release?
python .securecode/scg.py update           # install it
git add -A && git commit -m "Update SecureCode Guardian"
```

- **Where it looks:** the release repository in `update_repo` in `.securecode/config.json`. Set it once with
  `update --url https://<github-host>/<org>/securecode-guardian`. The repository is internal, so sign in first
  with `gh auth login --hostname <github-host>`, or set `SCG_UPDATE_TOKEN` to a token that can read it.
- **Offline or without GitHub access:** download the release zip or VSIX and run
  `update --from <zip or unzipped folder>`, or install the new VSIX and run **Update This Project**.
  Re-running the installer from the new release (section 3) does the same.
- **What it does:** downloads the release, checks it against the checksum published with the release, refuses
  older versions (`--allow-downgrade` to override), and re-installs the IDE files you already have and the git
  hook. `config.json`, `baseline.json`, `local/` and your reports are kept. CI files are never overwritten; if the
  new release ships a different CI template, `update` tells you which file to compare.
- **Edited kit files:** if someone changed or deleted files in the kit folders, the update stops and lists them.
  Move those changes into `.securecode/local/` and run again, or add `--force` to save them to
  `.securecode/backup/` and continue. Files you added under `rules/` or `policy/` are moved into `local/` and stay
  active.
- **Update notice:** after `scan` in a terminal you see "Update available" when there is a newer release. It is
  checked at most once a day, sends only a request for the latest release to your release repository, and never
  runs in the commit hook, in CI or with `--brief`. Turn it off with `context --set update_check=false` or
  `SCG_NO_UPDATE_CHECK=1`. `doctor` always shows the installed and latest versions.
- **For maintainers:** set `update_repo` in `securecode/config.json` to the release repository before building a
  release, so new installs and the VSIX know where to look. Each tagged release should attach both the zip and the
  VSIX (the release workflow does this).

## 10. Uninstall

Delete `.securecode/`, the files listed in section 3 (including the `scg-secure-coding` and `scg-mcp-security`
rule files), and the marked `securecode-guardian` blocks in
`AGENTS.md`, `CLAUDE.md` and `GEMINI.md`. If you had a previous git hook it was saved as
`.git/hooks/pre-commit.local`; rename it back to `pre-commit`. To remove the optional IDE extension, uninstall
**SecureCode Guardian** from the Extensions view.

## 11. Troubleshooting

| Problem | Fix |
|---|---|
| "Python 3.8+ is required" | Install Python and tick "Add to PATH", then open a new terminal |
| PowerShell says scripts are disabled | `powershell -ExecutionPolicy Bypass -File .\install.ps1 ...`, or `Unblock-File .\install.ps1` once |
| `/security-review` does not appear | Reload the IDE window. In Codex ask "run a security review" instead. |
| Commit blocked and you are unsure why | `python .securecode/scg.py explain <ID>` or open `.securecode/out/scg-report.html` |
| Hook did not run | The project must be a git repository when you install. Run `git init`, then the installer again. |
| Install or update stopped: "kit files were changed" | Move those changes into `.securecode/local/` (section 8), or re-run with `--force` (installer: `-Force` / VSIX: Continue with backup) to back them up and continue |
| `update` / the VSIX cannot read the release repository | Sign in with `gh auth login` or the IDE's GitHub sign-in, or set a token (`SCG_UPDATE_TOKEN` / **SecureCode: Set Release Repository Token**); or install from a downloaded zip/VSIX |
| VSIX install blocked / "not trusted" | Trust the workspace when asked. The extension runs `.securecode/scg.py`, so it needs a trusted folder. |
| Health check | `python .securecode/scg.py doctor` |

## FAQ

**Does it send my code anywhere?** No. The scan is local. The AI review uses the assistant already in your IDE,
under your existing IDE agreement. `scan --online` (used in CI) only sends package names and versions to the OSV
vulnerability database; `extensions --online` only sends extension and publisher IDs to the marketplaces.

**Does it need a specific AI model?** No. The scan and the commit check use no AI. The guided review works with
any model your IDE offers, in the chat's agent mode (the assistant needs to run terminal commands).

**How do updates reach my project?** The project kit does not update by itself: one person updates and commits,
everyone else `git pull`s. With the VSIX, the IDE offers an extension update from your release repository (or from
a private Marketplace if you publish it there); after that it can update the open project's kit. Without the VSIX,
run `scg.py update` (section 9). Scans and `doctor` also say when a newer release exists.

**Can the AI wave a finding through?** No. The pass/block decision is made by the scan, not the AI. The AI can add
findings, but anything it cannot point to in the code is ignored for blocking.

**How long does it take?** The scan takes about a second for a typical project. A guided AI review usually
takes a minute or two.
