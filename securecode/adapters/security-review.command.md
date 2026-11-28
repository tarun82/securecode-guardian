You are running SecureCode Guardian from Cursor/VS Code agent chat.

Do not print a menu. Do not announce the picker. Do not end your turn before the command below exits.

If $ARGUMENTS already names a focus (secrets, all, api, auth, deps, mcp, extensions, changed) or is an AI follow-up, follow `.securecode/skill/SKILL.md` from the scan/merge steps. Do not ask again.

Otherwise run this and wait until it exits (the IDE picker stays open while it runs):

python .securecode/scg.py request-review

When it prints JSON:
- `"status": "ok"` — read `.securecode/out/scg-brief.md` (or the extensions output) and finish the review. Do not scan again. Do not ask focus or scope again.
- `"status": "cancelled"` — say the review was cancelled, then stop.
- `"status": "timeout"` — say the picker was not answered, then stop.

My request: $ARGUMENTS
