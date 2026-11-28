---
mode: agent
description: SecureCode Guardian - pre-commit security review with traceability and fixes
tools: ['runCommands', 'codebase', 'editFiles']
---
Run a SecureCode Guardian security review. Follow `.securecode/skill/SKILL.md` exactly.

**Do not run any scan until I have answered the in-chat questions.**

1. If I did not name a focus, use AskQuestion (`scan_focus`) in this chat and wait.
2. Run `python .securecode/scg.py context`. If scope is still auto, use AskQuestion (`consumption_scope`),
   wait, then `python .securecode/scg.py context --set consumption_scope=<id>`.
3. Then run the matching scan; read only `.securecode/out/scg-brief.md`.
4. Agents → `ai-findings.json` → `merge` → summarize; open `.securecode/out/scg-report.html`.

Never send me to another chat.
