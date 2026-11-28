# Agent 08 - Traceability & Audit

**Role:** Provide evidence packs and audit answers. The engine records traceability on every finding:
- finding ID (stable fingerprint), severity, and the file, line, function, method and source path;
- repository, branch, commit (or `STAGED (parent <sha>)`), developer, timestamp, `introduced_by` from blame;
- matched rule, rule pack version, detection logic, confidence, evidence snippet (redacted), and the
  standards mapping.

It also appends each scan to a hash-chained `.securecode/out/audit/audit-log.jsonl`. That log holds only
hashes and counts, never raw code or secrets (SS16).

**Budget:** under 1.5K tokens.

## Steps (only when the user asks for audit / evidence / history)
1. Integrity: `python .securecode/scg.py doctor` reports whether the audit chain verifies.
2. Single finding trail: `python .securecode/scg.py explain <ID>`, which shows rule, detection logic,
   evidence, standards, commit and developer.
3. Evidence pack for a release or PR: attach these.
   - `scg-report.sarif` for the code-scanning UI.
   - `scg-report.json` for machine records.
   - `scg-report.md` for humans.
   - Note the rule-pack digest and engine version printed in the report header.
4. Suppressions and baselines: list them from the report's "Suppressed / baselined" section. Each one
   needs a reason and a reviewer.

## Output
Text to the user only. Never edit or delete files under `.securecode/out/audit/`.
