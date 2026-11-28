---
description: SecureCode Guardian security review
---
1. If the user did not name a focus (secrets, APIs, extensions, …), ask in this chat with the scan-focus picker from
   `.securecode/skill/SKILL.md` and wait. Then run the matching
   `python .securecode/scg.py …` command (default for changes: `scan --changed --brief`).
2. Read only `.securecode/out/scg-brief.md`. If it contains a consumption-scope `single_select`, ask in this chat,
   wait, run `python .securecode/scg.py context --set consumption_scope=<id>`, then repeat step 1. Never ask the
   user to open another chat.
3. Follow `.securecode/skill/SKILL.md` for agents, `ai-findings.json`, and `merge`.
4. Report the decision and blocking findings; open `.securecode/out/scg-report.html`; offer fixes after asking.
