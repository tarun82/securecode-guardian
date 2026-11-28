---
description: SecureCode Guardian security review
---
Do **not** scan until the user answers via the AskQuestion picker in this chat:
1. Call AskQuestion `scan_focus` (exact args in `.securecode/skill/SKILL.md`) unless they already named a focus.
   Do not paste an option menu in chat text.
2. `python .securecode/scg.py context` — if scope source is already `config`, skip; else AskQuestion
   `consumption_scope`, then `context --set consumption_scope=<id>`.
3. Run the matching `python .securecode/scg.py …` command; follow `.securecode/skill/SKILL.md`.
4. Open `.securecode/out/scg-report.html` when reporting results.
