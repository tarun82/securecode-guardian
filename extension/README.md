# SecureCode Guardian for VS Code

Optional companion to the SecureCode Guardian kit, for VS Code, Cursor, Windsurf and Antigravity. The security
check itself still lives in each project (`.securecode/`, the git hook and CI), so teammates without the extension
and your CI are covered too. The extension makes that kit easier to install, keep up to date and use.

## What it does
- **Install into This Project**: copies the kit bundled in the extension into the open project, with the IDE
  files and the git hook.
- **Keeps projects current**: when the project's kit is older than the extension's, it offers to update it
  (your settings, `.securecode/local/` rules and policy, and baseline are kept). Commit the result.
- **Enables the commit check after cloning**: git hooks are not shared by `git clone`; the extension notices and
  offers to enable it.
- **Security Review…** (recommended): native IDE QuickPicks for what to check and where it will be used, then
  scan. Works with **any chat model** (Cursor Auto / Composer / Grok, VS Code Copilot, etc.) because pickers are
  the editor’s QuickPick UI — not an LLM tool. After the scan you can paste the copied AI follow-up prompt into
  chat for remediation (answers already included).
- **Scan…**: same QuickPicks without the AI follow-up handoff. Findings appear in the Problems panel;
  **Open Report** shows the HTML report.
- **Set Where This Code Will Be Used**: in-IDE picker for consumption scope.
- **Updates itself**: checks your release repository once a day and offers to install a newer version (checksum
  verified), then offers to update the open project.

Chat commands like `/security-review` should defer to **Security Review…** for pickers. The extension does not
run the LLM; AI follow-up is optional in chat after the native pickers + scan.

## Settings
| Setting | Purpose |
|---|---|
| `securecodeGuardian.updateRepo` | Release repository for updates (default: the one built into the extension) |
| `securecodeGuardian.checkForUpdates` | Daily update check (turn off if a marketplace updates the extension) |
| `securecodeGuardian.promptProjectUpdate` | Offer to update older project kits |
| `securecodeGuardian.promptCommitCheck` | Offer to enable the commit check in clones without the hook |
| `securecodeGuardian.pythonPath` | Python 3.8+ to use |

The release repository is internal: the extension uses your IDE's GitHub sign-in, or a token you enter with
**SecureCode: Set Release Repository Token** (kept in the IDE's secret storage). It needs Python 3.8+ and a
trusted workspace, because it runs the project's `.securecode/scg.py`.

Internal use only: do not publish this extension to a public marketplace.
