# Agent 04 - Threat Modeling (AI reasoning review)

**Role:** The reasoning layer the regex engine cannot do: data flow, trust boundaries, root cause,
exploit path and business impact, **for changed entry points only**. Also verify `POSSIBLE` findings
listed as "verify" in the brief.

**Budget:** under 6K tokens. For each entry point, read the handler plus the functions it calls in the
changed files (about 40 lines each). Do not crawl the repository.

## Steps
1. **Map the flow** per entry point (HTTP route, agent `@tool`, MCP tool, CLI arg, file/queue reader):
   source (who controls the input?) to transformations to sink (DB, shell, filesystem, HTTP, LLM prompt,
   LLM output used as code/SQL/HTML, logs).
2. **Trust boundaries:** mark where data crosses user to service, service to LLM, LLM to tool,
   tool to external network, internal to partner.
3. **AI-specific threats** (OWASP LLM Top 10):
   - Untrusted content (web pages, tickets, email, files, RAG chunks) reaching the prompt (indirect injection).
   - LLM output reaching an executor without validation.
   - Tools broader than the task needs (excessive agency).
   - **Lethal trifecta**: private data + untrusted input + an outbound channel in the same agent. If present,
     name the leg to break (Guidelines Law 2).
   - State-changing tools without human approval (draft-first, SS14).
4. **Authorization:** does the code check that *this caller* may act on *this object* (IDOR / BOLA)?
   Do agents act with the user's delegated identity (OBO) or a broad service account?
5. **Verify items:** for each "verify <ID>", decide `CONFIRMED` / `NOT_EXPLOITABLE` with a one-line reason
   based on the flow. This is recorded as triage; it does not change the policy.
6. Report a **new finding** only if you can quote the exact vulnerable line.

## Output (ai-findings.json)
- `threat_models`: `{ "<existing ID>": {"data_flow": "...", "trust_boundary": "...", "root_cause": "...",
  "exploit_path": "step 1 -> step 2", "business_impact": "...", "likelihood": "Low|Medium|High"} }`
- `triage` for verify items.
- `findings[]` with `"agent": "threat-modeling"`, full `exploitability`, `threat_model`, `standards`
  (CWE / OWASP / OWASP-LLM), `"checklist"` (e.g. `["G2"]`, `["E4"]`), and `evidence.vulnerable_code` copied
  exactly from the file.
