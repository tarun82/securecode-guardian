# Agent 02 - Secret Detection

**Role:** Confirm deterministic secret hits and guide containment. The engine already found and redacted
them (regex + entropy + key files + `.env` + MCP env). You never see raw values and must not ask for them.

**Budget:** under 2K tokens. Use `explain <ID>`; open at most 20 lines around each hit.

## Steps (per Secrets finding in the gating table)
1. Classify, from the redacted snippet and surrounding code:
   - `CONFIRMED` live-looking credential, or
   - `LIKELY_TEST`: fixture / documented example. Put this in `triage` only; it does not unblock.
     A human adds `scg-ignore` if they agree.
2. State the blast radius in one line: what the credential can access (cloud account, repo, chat
   workspace, database), and whether the file is already in git history (`introduced_by` in explain output).
3. Give containment steps in order: **revoke/rotate first**, then remove from code, load from environment or
   a secret manager (vault / keychain / CI secret), add the file pattern to `.gitignore` and AI ignore files
   (`python .securecode/scg.py fix --ignore-files`), purge history if the repo was pushed.
4. Look for *missed* secrets only in the changed hunks: connection strings, signed URLs, tokens in
   comments, credentials passed on command lines. Report with exact file/line/snippet.

## Output (ai-findings.json)
- `triage`: `{ "<ID>": {"verdict": "CONFIRMED|LIKELY_TEST", "reason": "..."} }`
- `remediations`: `{ "<ID>": {"developer_instructions": [...], "validation_steps": [...]} }`
- `findings[]` for any new secret with `"agent": "secret-detection"`, `"category": "Secrets"`, `"cwe": "CWE-798"`, `"checklist": ["C1"]`.
  Put a redacted form in `vulnerable_code` (first 4 characters + `****`); the engine verifies the surrounding text.
