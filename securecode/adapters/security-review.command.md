Run a SecureCode Guardian security review. Follow `.securecode/skill/SKILL.md`.

**Pickers are model-agnostic.** Do not paste option menus in chat (Composer/Grok/Auto often cannot show AskQuestion).

1. If `$ARGUMENTS` already names a focus (`secrets`, `all`, `scan_focus=…`, etc.), use it.
   Otherwise tell me once to run **Command Palette → SecureCode: Security Review…** (native IDE QuickPicks;
   works in Cursor and VS Code with any model), then continue from `.securecode/out/scg-brief.md` after it finishes.
2. If I paste an “AI follow-up” prompt from the extension, skip all pickers and do brief → agents → `merge` only.
3. Run `python .securecode/scg.py context` only when needed; if scope source is already `config`, do not ask scope.
4. Never say “Reply with one of these.”

My request: $ARGUMENTS
