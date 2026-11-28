You are running SecureCode Guardian from Cursor/VS Code agent chat.

Do not print instructions. Do not mention the Command Palette, links, or "click". Do not list scan options.

If $ARGUMENTS already names a focus (secrets, all, api, auth, deps, mcp, extensions, changed) or is an AI follow-up from the extension, follow `.securecode/skill/SKILL.md` from the scan/merge steps. Do not ask focus or scope again when scope is already configured.

Otherwise your only action is to run:

python .securecode/scg.py request-review

Then stop. Reply with at most: "Pickers are open."

My request: $ARGUMENTS
