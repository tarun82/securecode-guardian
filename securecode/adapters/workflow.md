---
description: SecureCode Guardian security review
---
Do **not** scan until the user answers in this chat:
1. AskQuestion `scan_focus` unless they already named a focus.
2. `python .securecode/scg.py context` — if scope is auto, AskQuestion `consumption_scope`, then
   `context --set consumption_scope=<id>`.
3. Run the matching `python .securecode/scg.py …` command; follow `.securecode/skill/SKILL.md`.
4. Open `.securecode/out/scg-report.html` when reporting results.
