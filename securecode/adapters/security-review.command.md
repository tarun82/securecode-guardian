Run a SecureCode Guardian security review.

Follow `.securecode/skill/SKILL.md` exactly. **Do not scan yet.**

**First tool call in this turn must be AskQuestion** (the in-chat picker). Do not paste options as chat text.

1. If my request below does not already name a focus, call **AskQuestion** with
   `title: "SecureCode Guardian"` and one question `id: "scan_focus"`, `allowMultiple: false`,
   options: changed / secrets / api / auth / deps / mcp / extensions / all (labels from SKILL.md).
   Then **stop and wait** for the picker answer.
2. Run `python .securecode/scg.py context`. If `consumption_scope.source` is already `config`, skip scope.
   Otherwise call **AskQuestion** for `consumption_scope`, wait, then
   `python .securecode/scg.py context --set consumption_scope=<id>`.
3. Only after answers: run the matching `python .securecode/scg.py …` command. Read only
   `.securecode/out/scg-brief.md`.
4. Load only listed agents, write `ai-findings.json`, run `merge`. Summarize and open
   `.securecode/out/scg-report.html`. Offer fixes after asking.

Never ask me to open another chat. Never list the options in plain text when AskQuestion is available.

My request: $ARGUMENTS
