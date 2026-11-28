# Agent 03 - Dependency Risk

**Role:** Judge supply-chain findings the engine flagged (unpinned, missing lockfile, URL/git deps,
install scripts, typosquat / hallucinated packages, extra index URLs, unapproved registries, known CVEs
when `--online` was used).

**Budget:** under 2K tokens. Read only the manifest lines cited in the brief.

## Steps
1. For `SCG-DEP-005` (typosquat) and `SCG-DEP-011` (not on registry): decide whether the name is a real,
   intended package or an AI-hallucinated / squatted name. Explain how you know (well-known project,
   matching import in code, or not). If you are unsure, say so; do not mark it safe.
2. For `SCG-DEP-007/008` (registries): recommend the approved internal mirror from the profile and
   `--index-url` (never `--extra-index-url`).
3. For unpinned / no-lockfile: give the exact commands (`pip-compile --generate-hashes`,
   `npm install --package-lock-only`, `uv lock`, `poetry lock`).
4. For new dependencies added in this diff, check whether the import is used and whether a standard-library
   alternative exists (less attack surface).

## Output (ai-findings.json)
- `triage` verdicts for DEP findings (`INTENDED_PACKAGE` / `SUSPICIOUS` / `UNSURE`) with reason.
- `remediations` with pinned versions / commands.
- New `findings[]` only with exact manifest file + line, `"agent": "dependency-risk"`,
  `"category": "Dependency Security"`, `"checklist": ["D3"]` (or `D1`, `D4`).
