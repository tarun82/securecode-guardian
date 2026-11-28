Run a SecureCode Guardian security review.

Follow `.securecode/skill/SKILL.md` exactly:
1. If I did not name a focus, ask in this chat with the skill's scan-focus `single_select` and wait; otherwise use
   the matching row. Then run `python .securecode/scg.py …` and read only `.securecode/out/scg-brief.md`.
2. If the brief asks to confirm consumption scope, ask in this chat with the brief's `single_select`, wait, then
   `python .securecode/scg.py context --set consumption_scope=<id>` and re-scan. Never send me to another chat.
3. Load only listed agents, write `.securecode/out/ai-findings.json`, run `python .securecode/scg.py merge`.
4. Summarize decision and blocking findings; point to `.securecode/out/scg-report.html`; offer fixes after asking.
