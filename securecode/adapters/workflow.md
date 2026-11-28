---
description: SecureCode Guardian security review
---
Pickers are **IDE QuickPicks** (model-agnostic), not chat text.

1. Prefer `[SecureCode: Security Review…](command:securecode.securityReview)` or the Command Palette equivalent.
2. If focus/scope already provided (including extension AI follow-up prompt), skip asking.
3. Otherwise follow `.securecode/skill/SKILL.md`. Never paste option menus in chat.
4. Open `.securecode/out/scg-report.html` when reporting results.
