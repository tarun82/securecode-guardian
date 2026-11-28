---
name: SecureCode Guardian security gate
description: Use for security reviews and before committing. Runs the deterministic SecureCode Guardian scan and its targeted AI review.
alwaysApply: false
---
# Security gate (SecureCode Guardian)

When the user asks for a security review or scan, before committing, or when a commit is blocked by SecureCode Guardian:

1. Follow `.securecode/skill/SKILL.md` exactly. It is the orchestrator.
2. Start with `python .securecode/scg.py scan --changed --brief` and read only `.securecode/out/scg-brief.md`.
3. Load agent files from `.securecode/skill/agents/` only when the brief lists them.
4. The engine's policy decision is final. Fix or escalate blocking findings; never lower severity, remove findings,
   or bypass the git hook.
