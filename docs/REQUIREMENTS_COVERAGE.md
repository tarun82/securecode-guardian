# Requirements coverage

Assessment of SecureCode Guardian 1.0.0 against *Requirements Checklist: AI Security Orchestration Agent for
IDEs* (FR-001 to FR-902). **Met** means implemented and covered by tests; **Partly met** lists what is missing.

Summary: 28 of 30 requirements met, 2 partly met (FR-301 reputation for some ecosystems, FR-302 MCP source
verification).

## 1. Objective
| ID | Status | How |
|---|---|---|
| FR-001 Purpose | Met | IDE adapters for Cursor, VS Code, Windsurf, JetBrains, Claude Code, Roo Code, Continue.dev, Cline, Antigravity, Gemini CLI and Codex. Evaluates code, agents, skills, MCP servers, IDE extensions (`scg.py extensions`) and release metadata before commit or publication. |
| FR-002 Risk-adaptive | Met | Security tier T1-T5 selects check groups (`policy/tiers.json`); critical findings are always reported. |
| FR-003 Optimization | Met | Deterministic engine first (zero tokens); the AI reads a brief of about 1-2K tokens and loads agents only on demand. |

## 2. Classification
| ID | Status | How |
|---|---|---|
| FR-100 Usage | Met | `classify.py` derives a usage label from manifests, packaging and skill/MCP signals, with evidence; overridable with `context --set`. |
| FR-101 Distribution | Met | Local device through public registry, from remotes, publish config, registries and committer count. |
| FR-102 Exposure | Met | Offline through multi-tenant, from bind addresses, IaC exposure, auth and tenant markers. |
| FR-103 Data sensitivity | Met | Per-category detection (personal, employee, customer, credentials, API keys, PII, PHI, financial, IP, source code). |

## 3. Risk-based orchestration
| ID | Status | How |
|---|---|---|
| FR-200 Tier assignment | Met | Checklist mapping; exposure and sensitive data raise the tier; every reason recorded. |
| FR-201 Dynamic checks | Met | Each rule belongs to a group with a minimum tier. Tier 5 adds publisher, provenance, integrity, signing, marketplace and third-party trust checks (`publishing.py`). See `docs/CHECK_CATALOG.md`. |

## 4. Third-party component governance
| ID | Status | How |
|---|---|---|
| FR-300 Extensions | Met | `scg.py extensions`: publisher and marketplace verification, installs, release recency, update history, permissions, external connections, telemetry, access scope; also before install (`--check`, `--vsix`). |
| FR-301 Packages | Partly met | All seven sources (npm, PyPI, NuGet, Maven, Gradle, Cargo, Go modules): pinning, lockfiles, known malicious packages, typosquats, install scripts, plain-HTTP repositories, OSV CVE analysis. Obfuscated code (`SCG-OBF-*`). Package age and maintainer reputation (`SCG-DEP-013`, online) for npm, PyPI and crates.io only. **Missing:** age and maintainer reputation for NuGet, Maven and Go. |
| FR-302 MCP servers | Partly met | Config: unpinned packages and images, approved MCP registry, privileged containers, filesystem root, plaintext or unauthenticated remote servers, secrets in env. Code: capability inventory (command execution, file system, credentials, browser, database, network) and exfiltration paths (`SCG-AI-E9-*`). **Missing:** online repository and open-source availability checks for MCP packages (the approved-registry list covers source verification offline). |
| FR-303 AI skills | Met | Hidden Unicode, injection phrasing (`SCG-AI-019`), encoded content (`SCG-AI-020`), over-broad tools, secrets in prompts, auto-approve settings, missing loop limits, HITL gaps, exfiltration links, external endpoints. |

## 5. Deterministic analysis
| ID | Status | How |
|---|---|---|
| FR-400 Deterministic first | Met | Built in: regex rule packs, structural checks, dependency, licence and policy engines. Optional (`scan --external`, `--sarif-in`): Semgrep, Bandit, Trivy, and SARIF import for CodeQL and ESLint security. AST-level analysis comes from those engines; the built-in engine has no AST parser. |
| FR-401 Categories | Met | Secrets, API keys, connection strings, unsafe crypto, injection, dependency vulnerabilities, dangerous APIs, privilege escalation, unsafe file and network operations, licence violations (`SCG-DEP-014`, `policy/licenses.json`). |

## 6. AI-assisted review
| ID | Status | How |
|---|---|---|
| FR-500 Controlled invocation | Met | The brief's AI queue lists only findings the engine cannot conclude. |
| FR-501 Scope | Met | Eight agents limited to auth logic, data flow, prompt injection, tool abuse, multi-agent, MCP workflow and trust boundaries. |
| FR-502 Validation | Met | AI verdicts, attack paths, fixes and confidence are recorded after evidence verification. By design AI cannot suppress, downgrade or unblock; a human adds `scg-ignore`. |

## 7. Token optimization
| ID | Status | How |
|---|---|---|
| FR-600 Incremental | Met | Staged diff, modified, added and untracked files; dependency checks when manifests change. |
| FR-601 Context reduction | Met | Changed lines only, `explain <ID>` lookups, hotspot queue. |
| FR-602 Escalation | Met | Stage 1 engine, stage 2 validation of flagged findings, stage 3 threat modeling only at T4+ or with the lethal trifecta. |
| FR-603 Caching | Met | Repository context cache; dependency cache for OSV and registry metadata (`~/.securecode/cache`, 1 and 7 day TTL); findings carried by baselines and the audit log; approved components via `approved_*` lists and the extension state file. |

## 8. Governance
| ID | Status | How |
|---|---|---|
| FR-700 Risk scoring | Met | Repository, dependency, third-party, agent, MCP and supply-chain scores, plus a 0-100 score per finding. |
| FR-701 Decisions | Met | PASS, PASS_WITH_WARNINGS, SECURITY_REVIEW_REQUIRED, BLOCK_COMMIT. |
| FR-702 Auto-blocking | Met | Secrets, critical vulnerabilities, auth bypass, RCE, sensitive data exposure, unauthorized data access, known malicious dependencies, high-risk MCP servers (privileged, exfiltration paths). |

## 9. Traceability
| ID | Status | How |
|---|---|---|
| FR-800 Traceability | Met | ID, timestamp, repository, branch, commit, developer, file, line, rule ID and version, confidence, severity, risk score; AI-assisted commits flagged. |
| FR-801 Evidence | Met | Code reference, detection method, rule trigger, redacted snippet, impact, fix and tests. |

## 10. Operations
| ID | Status | How |
|---|---|---|
| FR-900 IDEs | Met | All eight listed IDEs, plus Antigravity, Gemini CLI and Codex. |
| FR-901 Pipelines | Met | Pre-commit hook (and pre-commit framework), GitHub Actions, Azure DevOps, GitLab CI, Jenkins; any other CI via the CLI exit code. |
| FR-902 Reporting | Met | JSON, SARIF, HTML, Markdown, PDF (`scan --pdf`), trend dashboard from the audit log (`scg.py dashboard`). |

## Success criteria
All ten are met: the project is classified before scanning, the tier selects controls, third-party packages,
extensions and MCP servers are analysed, deterministic checks run first, AI is used selectively within a small
brief, findings are traceable with remediation, the pre-commit hook enforces the decision, and tiers scale from
personal scripts (T1) to marketplace releases (T5).
