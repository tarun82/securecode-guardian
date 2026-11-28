# SecureCode Guardian 1.0.0

Pre-commit security gate for AI-written code (scripts, skills, agents, MCP servers and apps).

**Download one of these assets — not “Source code (zip)”.**

| File | Use when |
|---|---|
| `securecode-guardian-v1.0.0.vsix` | You use **VS Code, Cursor, Windsurf or Antigravity** |
| `securecode-guardian-v1.0.0.zip` | You prefer the terminal, CI, or another editor |

Full documentation lives in the repository README after install, and in the cloned/zipped kit.

---

## Option A — VSIX (recommended for VS Code / Cursor)

1. Download `securecode-guardian-v1.0.0.vsix` from this release.
2. In the IDE: **Extensions** → `...` → **Install from VSIX…** → pick the file.
3. Open your project folder.
4. Command Palette → **SecureCode: Install into This Project**.
5. Commit `.securecode/` and the IDE files so your team shares the same version.

Useful commands: **SecureCode: Security Review…** (native IDE QuickPicks — works with any model in Cursor or
VS Code), **Scan…**, **Update This Project**, **Open Report**.

Pickers are **not** chat-model features. Cursor Auto (Composer/Grok) and VS Code Copilot use the same VSIX
QuickPick UI. Chat `/security-review` keeps that chat open while the IDE asks what to check and where the
code will be used (Internal Prototype, Internal Store, Limited Partner, Customer, or Open Source). A saved
scope is not assumed. After the scan, the same chat continues from the brief.

After installing a newer VSIX, run **SecureCode: Update This Project**, then reload.

## Option B — Zip (terminal / any editor)

1. Download `securecode-guardian-v1.0.0.zip` and unzip it (for example `C:\tools\securecode-guardian`).
2. Install into your project:

```powershell
# Windows
.\install.ps1 -Target C:\path\to\your\project
```

```sh
# macOS / Linux
./install.sh ~/path/to/your/project
```

3. Open the project in your IDE, or from the project folder:

```sh
python .securecode/scg.py scan
python .securecode/scg.py scan --only secrets
python .securecode/scg.py extensions
```

Needs **Python 3.8+** (no packages) and **Git** for the commit check.

## Updates

You do not need to hunt for this page again. After install, the kit knows this repository:

- Terminal: `python .securecode/scg.py update` (or the notice after `scan` / `doctor`)
- VSIX: **SecureCode: Check for Extension Updates**, then **Update This Project**
- Team: one person updates and commits; everyone else `git pull`s

## What “Source code” means

GitHub’s **Source code (zip/tar.gz)** is a raw dump of the git tree. Prefer the named `.zip` / `.vsix`
assets above — they are the supported installers.
