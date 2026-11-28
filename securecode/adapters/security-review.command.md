Run a SecureCode Guardian security review. Follow `.securecode/skill/SKILL.md`.

**Important:** `/security-review` is a chat slash command. It cannot draw IDE QuickPicks by itself.
Pickers live in the VSIX (`securecode.securityReview`) so they work with any model.

## First response rules
1. If `$ARGUMENTS` already names a focus (`secrets`, `all`, `scan_focus=…`, etc.) **or** this message is an
   extension “AI follow-up” paste → skip pickers; go to scan/agents/`merge` as in SKILL.md.
2. Otherwise your **entire first reply** must be only this (no option menus, no AskQuestion, no scan yet):

Click the link to open **native IDE pickers** (works with Cursor Auto / Composer / Grok and VS Code Copilot):

[SecureCode: Security Review…](command:securecode.securityReview)

Or Command Palette → **SecureCode: Security Review…** / status-bar shield.

When that finishes, paste the extension’s **AI follow-up** prompt here (or say `continue`). Then I will read
`.securecode/out/scg-brief.md`, run listed agents, `merge`, and summarize — without asking focus/scope again.

3. If `consumption_scope` is already set in config, never ask scope.
4. Never write “Reply with one of these” or a bullet list of focus options.

My request: $ARGUMENTS
