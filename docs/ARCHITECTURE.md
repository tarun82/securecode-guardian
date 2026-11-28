# Architecture

## Design principles (from the collateral)
1. **Prompts are not security boundaries** (Guidelines, Law 1). The commit decision is made by deterministic
   code (`engine/policy.py`) from a versioned matrix (`policy/checklist.json`). LLM agents add reasoning and
   fixes; they cannot remove findings, lower severity, or unblock.
2. **No synchronous LLM judge in the commit path** (SS15). The pre-commit hook is regex and AST-light
   analysis of the staged diff only, about 1-2 s. Full-repository and online checks (OSV CVEs, registry
   existence) run in CI (SS5).
3. **Break the lethal trifecta** (Guidelines, Law 2). The context agent detects private data, untrusted
   input and outbound channels in the same agent, and threat modeling names the leg to break.
4. **Security by default** (Law 3). Unknown scope falls back to the stricter `internal-store`.
   Secrets always block and are never stored raw. Secrets cannot be baselined.
5. **Paved road** (SS17). Every fix template points to the approved pattern: gateway alias, secret manager,
   parameterized query, draft-first human approval.

## Multi-agent flow
```mermaid
flowchart LR
  subgraph Deterministic["Deterministic engine (no LLM, every commit)"]
    A1[01 Repository Context] --> SCAN[Rule scan on changed lines]
    SCAN --> A2[02 Secret Detection]
    A2 --> A3[03 Dependency Risk]
    A3 --> AI[AI/MCP/agent config checks]
    AI --> A8[08 Traceability: blame, IDs, commit]
    A8 --> A5[05 Compliance mapping]
    A5 --> A7[07 Policy Decision]
    A7 --> A6[06 Remediation templates]
    A6 --> R[(reports + brief + audit chain)]
  end
  subgraph LLM["IDE agents (on demand, only what the brief lists)"]
    B4[04 Threat Modeling]
    B6[06 Remediation: tailored fix + tests]
    B5[05 Compliance: semantic controls]
    B2[02/03 verify secrets & packages]
  end
  R -- "scg-brief.md (~1-2K tokens)" --> LLM
  LLM -- ai-findings.json --> M[merge: verify evidence at file:line]
  M --> A7
```

| Agent | Deterministic part (engine) | AI part (`skill/agents/`) |
|---|---|---|
| 01 Repository Context | Scope, artifact type, stack, deployment, data class, auth, autonomy tier, trifecta (`context.py`, cached) | Asks the user once when confidence is below 0.7 |
| 02 Secret Detection | 16 provider rules, entropy, key files, `.env`, MCP env, redaction (`secrets.py`, `rules/secrets.json`) | Real or test triage, blast radius, rotation |
| 03 Dependency Risk | npm, PyPI, NuGet, Maven, Gradle, Cargo, Go: pinning, lockfiles, URL deps, install scripts, typosquat / slopsquat, malicious list, registries (approved, plain HTTP), licences, OSV; online package age and maintainer reputation (`deps.py`, `netcache.py`) | Hallucinated-package judgement |
| 04 Threat Modeling | Entry-point discovery | Data flow, trust boundaries, exploit path, business impact |
| 05 Compliance | CWE to OWASP / NIST / MITRE / SDL / ASVS / ISO / SOC 2, checklist coverage (`compliance.py`) | Semantic controls, partner attestations |
| 06 Remediation | Per-rule secure code, instructions, tests (`remediation.py`) | Code-specific patch and tests, High+ only, max 10 |
| 07 Policy Decision | Scope x checklist x severity, with floors and caps (`policy.py`) | Explains only |
| 08 Traceability & Audit | IDs, blame, commit and branch, hash-chained audit log (`traceability.py`, `audit.py`) | Evidence packs on request |

## Classification and risk-adaptive check selection
1. **Signals (`classify.signals`, cached with the context).** One pass collects manifests, publish steps, registry
   configs, the git remote, committer count, network and bind patterns, IaC exposure, tenant markers and data-category
   identifiers in code and schemas.
2. **Derivation (`classify.derive`, on every run).** Applies the confirmed consumption scope and config overrides to
   produce:
   - usage (FR-100);
   - distribution (FR-101);
   - exposure (FR-102);
   - data categories (FR-103);
   - security tier T1-T5 (FR-200), with every reason recorded.
3. **Selection (`tiers.select`, `policy/tiers.json`).** Each rule belongs to a check group with a minimum tier (FR-201).
   Findings from groups above the repository tier are dropped and counted in `scan.findings_skipped_by_tier`, except
   critical findings (safety floor). Threat modeling of entry points is queued for the AI only at T4+ or when the
   lethal trifecta is present.
4. **Tier-5 release checks (`publishing.py`).** Run only at T5. They cover publisher metadata, provenance,
   hash-locked dependencies, signing, marketplace files and SBOM, and are capped at review.
5. **Scoring (`policy.score_findings`).** Each finding gets a 0-100 risk score: severity x confidence, plus tier,
   exposure and LLM reachability. Domain scores cover dependency, third-party, agent, MCP and supply chain (FR-700).

## IDE extension analysis (`extensions.py`, FR-300)
A separate, advisory command (`scg.py extensions`), because installed extensions belong to the machine, not the
repository. It never runs inside the commit gate and never changes a commit decision.
1. **Inventory.** The user extension folders of VS Code, Insiders, Cursor, Antigravity, Windsurf, VSCodium and Kiro,
   plus each editor's `extensions.json` (install source, publisher ID at install time). Uninstalled leftovers
   (`.obsolete`) are skipped. The repo's `.vscode/extensions.json` and devcontainer recommendations are listed too.
2. **Static hints.** Regexes in `policy/extensions.json` over the shipped JavaScript (entry point first, 6 MB cap
   per extension, cached by path and version), giving 11 permissions and 7 data flows with file and snippet
   evidence. "Code Upload" needs document-text access within 1,500 characters of an outbound send. "Calls Unknown
   APIs" lists API-looking hosts outside the known-hosts list. Native binaries and manifest signals (startup
   activation, untrusted-workspace support, proposed APIs) are recorded.
3. **Reputation (`--online`).** VS Code Marketplace (publisher verified, domain verified, installs, downloads,
   rating, weighted rating, trend, dates, the publisher's catalogue), Open VSX (verified, downloads, reviews,
   publisher of each version, deprecation), GitHub (archived, last push, stars) and Microsoft's takedown list.
   Each installed copy uses the marketplace its editor installs from, filling gaps from the other.
4. **Red flags and scores.** Known malicious, deny-listed, newly created publisher, publisher changed (compared
   with install-time metadata and the previous run's state in `~/.securecode/extensions-state.json`), multiple
   abandoned plugins (2 or more and at least half the catalogue, for publishers without a verified domain), no
   verifiable identity, not in any marketplace, deprecated. Each extension gets a Trust score, a Risk score and an
   attention level. Offline, permissions alone never produce High.

## Why it is token-efficient
- **Deterministic first.** Most findings cost zero tokens. The LLM sees a compact table, not source files.
- **Brief, not report.** `scg-brief.md` holds only the gating findings, the AI work queue and the agents to load.
  The test suite enforces a size of about 2K tokens or less.
- **Lazy agents.** Each agent prompt is 30-50 lines and is loaded only if the brief lists it.
- **Targeted lookups.** `explain <ID>` returns one finding instead of a whole report.
- **Changed lines only.** The hook scans the staged diff. Line-level findings outside changed hunks are not reported.
- **Caps.** AI remediation runs only for High and Critical blocking findings, at most 10 per run (`max_ai_findings_per_run`).
- **Caching.** The repository context is cached and keyed by a fingerprint of the file list. OSV advisories
  (1 day) and registry metadata (7 days) are cached in `~/.securecode/cache/net-cache.json`, shared across
  repositories; only public package coordinates are stored. Baselines and the audit log carry prior findings.

## Package, MCP and skill analysis details
- **Licences (`policy/licenses.json`).** Deny and review patterns (SPDX, with `OR` expressions passing if any
  option is acceptable). Read offline from npm lockfiles and online from npm, PyPI and crates.io metadata.
  Findings use checklist A3/B4, so their action follows the consumption scope.
- **Reputation (online, npm/PyPI/crates.io).** A package is flagged when it is under 30 days old, or when two or
  more weak signals combine: under 90 days old, one maintainer, two or fewer releases, no source repository.
  Thresholds are in `config.json` (`dependency_reputation`). Popular packages are skipped.
- **Obfuscation.** `SCG-OBF-*` flag decode-and-execute (Python and JavaScript) and large encoded blobs;
  `SCG-AI-020` flags encoded or decode-this text in instruction and skill files.
- **MCP server code.** Files that import an MCP SDK get a capability inventory (`SCG-AI-E9-CAPS`: command
  execution, file system read/write, network, browser automation, database, credentials). A data source plus
  network access is reported as an exfiltration path (`SCG-AI-E9-EXFIL`, high).

## External engines and reporting
- **External engines (`external.py`, opt-in).** `scan --external [semgrep bandit trivy]` runs tools that are
  already installed; `--sarif-in FILE` imports SARIF from CodeQL, ESLint or anything else. Results outside the
  repository, or outside the changed files in incremental mode, are dropped. Findings get `EXT-<TOOL>-<rule>` IDs,
  `detection_source: external:<tool>`, and the same policy, tier, traceability and mapping as built-in findings.
  The commit hook never runs them, so it stays fast and dependency-free.
- **PDF (`pdfout.py`).** `scan --pdf` writes a paged, text-only PDF with core fonts and no dependencies.
- **Dashboard (`dashboard.py`).** `scg.py dashboard` reads the hash-chained audit log (metadata and fingerprints
  only) and writes `scg-dashboard.html`: risk score and findings by severity over time, outcomes, recurring
  rules, and findings fixed since the last full scan. It reports whether the audit chain verifies.

## Write-time rules and prompt-injection hygiene
- **Write-time rules.** `skill/rules/secure-coding.md` and `mcp-security.md` are installed as native IDE rules
  that are never always-on: Cursor `.mdc` (agent-requested by description), Antigravity and Windsurf
  (`trigger: model_decision`), VS Code `.instructions.md` and Claude Code `.claude/rules/` (attached only when
  matching code or MCP files are in context). Other IDEs get a pointer in `AGENTS.md` and read the file on demand.
  Each wrapper is the canonical text plus frontmatter, and a test fails if a wrapper drifts. They prevent issues
  while code is written; the gate still checks everything.
- **Repository content is data.** The skill and the brief tell the assistant never to act on instructions found
  in scanned content and to report them as `B6` findings. This is defence in depth: the deterministic decision
  is the boundary, so a planted comment can mislead an explanation but cannot change the outcome.

## Framework catalogues
MITRE ATLAS and CoSAI Risk Map IDs come from `policy/compliance_map.json` (`ai_by_checklist`), looked up by each
finding's primary (first) checklist ID only, so secondary governance links never add loose AI risks. Their titles come from pinned subsets in `policy/catalogues/`, which record the upstream commit, release,
file SHA-256 and licence. `tools/sync_catalogues.py` regenerates them from a local CoSAI clone and verifies the
ATLAS file against CoSAI's `SHA256SUMS`. A test fails if a mapped ID is missing from the catalogues.

## AI output trust model (`scg.py merge`)
- The cited file must exist, or the AI finding is rejected.
- The `vulnerable_code` must appear within ±3 lines of the cited line, after whitespace normalisation.
  If not, the finding is kept but marked unverified, its confidence is capped at 0.4, and it can never block.
- `triage` verdicts are recorded only. Suppression requires a human-authored `scg-ignore` with a reason.
- `remediations` may only fill an allow-listed set of text fields. Severity and action are not writable.

## Decision logic (summary)
1. Each finding has checklist references. The effective scope column gives the action:
   - `Block` blocks.
   - `Block (CI)` warns locally and blocks in CI.
   - `Block (Attest)` requires review.
   - Infra, Runtime, Gateway and Ops qualifiers warn.
   - `Skip` is info.
2. If no checklist control applies to the artifact type, a per-scope severity default is used.
3. Floors: Critical blocks. Secrets block.
4. Caps:
   - Rule `max_action`.
   - Test code warns.
   - Confidence below 0.5 goes to review.
   - Unverified AI findings cannot block.
5. Outcome: any block gives BLOCK_COMMIT (exit 1 in hook and CI), otherwise any review gives
   SECURITY_REVIEW_REQUIRED, otherwise any warn gives PASS_WITH_WARNINGS, otherwise PASS.
   For internal-proto, more than `high_threshold_internal_proto` High findings also blocks.

## Traceability
- **Finding ID.** `SCG-` plus the first 8 hex characters of a fingerprint of rule, file and the normalised
  matched text. It stays stable across line shifts and reruns.
- **Commit.** `STAGED (parent <sha>)` for hook scans. Otherwise the blame commit, or `UNCOMMITTED`.
- **Developer.** `git config user.*` for staged code, with `introduced_by` from blame for existing lines.
- **AI-assisted.** For blamed lines, `ai_assisted` / `ai_assistant` record whether that commit credits an AI
  assistant (a bot author, a `Co-authored-by` / `Assisted-by` trailer whose whole name is an assistant or whose
  email is an assistant address, or a "Generated with <assistant>" line). Staged and untracked code is `null`.
- **Audit log.** `.securecode/out/audit/audit-log.jsonl` is append-only. Each entry holds the SHA-256 of the
  previous entry and contains only counts, IDs and hashes (SS16). `doctor` verifies the chain.
