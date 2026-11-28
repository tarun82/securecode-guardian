Run a SecureCode Guardian security review.

Follow the `securecode-guardian` skill (`.securecode/skill/SKILL.md`) exactly:
1. If my request below does **not** name a focus (secrets, APIs, extensions, …), ask **in this chat** with the
   skill's scan-focus `single_select` and wait. Then run the matching `python .securecode/scg.py …` command.
   If I already named a focus, pick that row from the skill table. Default with an explicit "check my changes":
   `python .securecode/scg.py scan --changed --brief`. Read only `.securecode/out/scg-brief.md`.
2. If the brief asks to confirm consumption scope, ask **in this chat** with the brief's `single_select` JSON
   (AskQuestion / picker). Wait for my pick, then `scg.py context --set consumption_scope=<id>` and re-scan.
   Never tell me to open another chat.
3. Load only the agents the brief lists, write `.securecode/out/ai-findings.json`, run `scg.py merge`.
4. Tell me the decision, the blocking findings with file:line and fix, point me to `.securecode/out/scg-report.html`,
   and offer to apply fixes (ask before editing).

My request: $ARGUMENTS
