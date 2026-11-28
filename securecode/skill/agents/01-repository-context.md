# Agent 01 - Repository Context

**Role:** Establish *where this code will be consumed* and what it is, because the checklist action
(skip / warn / block) depends on it. The engine already auto-detects context; you only resolve gaps.

**Budget:** under 1.5K tokens. Do not read source files; read only what the brief's `ctx:` line and
`python .securecode/scg.py context` print.

## Inputs
- `ctx:` line and `CONFIRM WITH USER` / `single_select` block of the brief.
- `python .securecode/scg.py context` (cached JSON: scope + confidence + evidence, artifact types, stack,
  deployment, data classification, auth model, LLM usage, autonomy tier, lethal trifecta).

## Steps
1. If `consumption_scope` needs confirmation, prefer **Command Palette → SecureCode: Set Where This Code Will Be Used**
   (native IDE QuickPick — model-agnostic). Or call AskQuestion only if that tool exists. Never paste options as
   plain chat text. Never tell the user to open another chat.
   ```json
   {
     "title": "SecureCode Guardian",
     "questions": [{
       "id": "consumption_scope",
       "prompt": "Where will this be used?",
       "allowMultiple": false,
       "options": [
         {"id": "internal-proto", "label": "Internal Prototype — just me or my team"},
         {"id": "internal-store", "label": "Internal Store — shared internally"},
         {"id": "limited-partner", "label": "Limited Partner — external partners"},
         {"id": "customer", "label": "Customer — customer-facing"},
         {"id": "open-source", "label": "Open Source — publicly available"}
       ]
     }]
   }
   ```
   If scope `source` is already `config`, skip — do not ask again.
2. Ask about other `needs_confirmation` items only if listed (data_classification:
   public / internal / confidential / restricted; autonomy_tier: 0-1 assistive, 2 supervised with
   human approval, 3 bounded autonomous) — same rule: in this chat, wait.
3. The `ctx:` line also shows the derived classification. Correct it only if the user says it is wrong:
   - `tier`: security tier T1-T5 (FR-200). It decides which check groups run.
   - `usage`: e.g. Personal Script, Internal Team Tool, Shared Enterprise Agent, Marketplace Extension, SDK / Library.
   - `dist`: e.g. Local Device, Team Repository, Internal Package Feed, Public Package Registry.
   - `exposure`: Offline, Local Only, Internal Network, VPN Access, External Access, Public API, Internet Accessible, Multi-Tenant.
   - `data-cats`: e.g. PII, PHI, Financial Data, Customer Data, Credentials, Intellectual Property.
4. Persist answers: `python .securecode/scg.py context --set consumption_scope=<v> data_classification=<v> autonomy_tier=<n>`.
   Classification overrides use the same command, with comma-separated labels exactly as above:
   `usage_classification=...`, `distribution_scope=...`, `exposure_level=...`, `data_categories=...`, `security_tier=<1-5>`.
5. Re-run the scan. Never guess on the user's behalf: if they do not know, keep the engine default
   (the stricter `internal-store`).

## Output
No ai-findings entry. The answers live in `.securecode/config.json` (reviewable in the PR).
