---
mode: agent
description: SecureCode Guardian - pre-commit security review with traceability and fixes
tools: ['runCommands', 'codebase', 'editFiles']
---
Run a SecureCode Guardian security review. Follow `.securecode/skill/SKILL.md`.

Chat prompts cannot show pickers. Prefer the VSIX QuickPick command (any model):

[SecureCode: Security Review…](command:securecode.securityReview)

If focus/scope are already in this prompt (or an extension AI follow-up was pasted), do not ask again —
read `.securecode/out/scg-brief.md`, run listed agents, `merge`, summarize, open the HTML report.

Never paste “Reply with one of these” option menus in chat.
