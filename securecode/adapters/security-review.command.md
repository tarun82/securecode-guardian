Run a SecureCode Guardian security review.

Follow `.securecode/skill/SKILL.md` exactly. **Do not scan yet.**

1. If my request below does not already name a focus, call **AskQuestion** in this chat
   (`scan_focus`: changes / secrets / APIs / auth / deps / MCP / extensions / whole project) and wait.
2. Run `python .securecode/scg.py context`. If consumption scope is still auto, call **AskQuestion**
   (`consumption_scope`) in this chat, wait, then
   `python .securecode/scg.py context --set consumption_scope=<id>`.
3. Only after both answers: run the matching `python .securecode/scg.py …` command. Read only
   `.securecode/out/scg-brief.md`.
4. Load only listed agents, write `ai-findings.json`, run `merge`. Summarize and open
   `.securecode/out/scg-report.html`. Offer fixes after asking.

Never ask me to open another chat.

My request: $ARGUMENTS
