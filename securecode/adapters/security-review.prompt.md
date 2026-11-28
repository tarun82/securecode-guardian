---
mode: agent
description: SecureCode Guardian - pre-commit security review with traceability and fixes
tools: ['runCommands', 'codebase', 'editFiles']
---
Run a SecureCode Guardian security review.

Follow the skill in `.securecode/skill/SKILL.md` exactly:
1. If I did not name a focus (secrets, APIs, extensions, …), ask **in this chat** with the skill's scan-focus
   `single_select` and wait, then run the matching command. If I named a focus, use that row from the skill table.
   Default for "check my changes": `python .securecode/scg.py scan --changed --brief`. Read only
   `.securecode/out/scg-brief.md`.
2. If the brief asks to confirm consumption scope, ask **in this chat** with the brief's `single_select` JSON.
   Wait, then `python .securecode/scg.py context --set consumption_scope=<id>` and re-scan. Never ask me to open
   another chat.
3. Load only the agent files the brief lists, write `.securecode/out/ai-findings.json`, then run
   `python .securecode/scg.py merge`.
4. Summarize: decision, blocking findings (ID, file:line, why, fix). Open or link `.securecode/out/scg-report.html`.
   Offer to apply fixes and ask before editing.

Findings also appear in the Problems panel if the SARIF Viewer extension opens `.securecode/out/scg-report.sarif`.
