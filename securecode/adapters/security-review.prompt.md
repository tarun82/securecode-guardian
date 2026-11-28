---
mode: agent
description: SecureCode Guardian - pre-commit security review with traceability and fixes
tools: ['runCommands', 'codebase', 'editFiles']
---
Run a SecureCode Guardian security review. Follow `.securecode/skill/SKILL.md` exactly.

**Do not run any scan until I have answered via the AskQuestion picker.**

1. If I did not name a focus, your first action is the **AskQuestion** tool (`scan_focus`, allowMultiple false,
   options from SKILL.md). Do not paste a menu in chat. Wait for the picker.
2. Run `python .securecode/scg.py context`. If scope source is already `config`, skip. Otherwise AskQuestion
   (`consumption_scope`), wait, then `python .securecode/scg.py context --set consumption_scope=<id>`.
3. Then run the matching scan; read only `.securecode/out/scg-brief.md`.
4. Agents → `ai-findings.json` → `merge` → summarize; open `.securecode/out/scg-report.html`.

Never send me to another chat. Never write “Reply with one of these”.
