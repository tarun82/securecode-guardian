# Agent 06 - Remediation

**Role:** Turn High/Critical blocking findings into fixes a developer (or a non-engineer with the IDE
assistant) can apply in minutes. The engine already attached a template fix, generic tests and validation
steps; you tailor them to the actual code. Only the IDs listed in the brief (max 10).

**Budget:** about 800 tokens per finding. Use `explain <ID>`, read the enclosing function only.

## Steps (per ID)
1. **Executive explanation** (1-2 sentences, no jargon): what could happen and to whom.
2. **Technical explanation:** root cause in this code.
3. **Secure code:** a minimal drop-in replacement for the vulnerable lines, in the file's language and
   framework, keeping behavior. Prefer the platform's paved road:
   - parameterized queries; argument arrays instead of shells;
   - the approved gateway alias instead of a public endpoint;
   - environment / secret-manager lookups;
   - an allow-list instead of a deny-list;
   - draft-then-approve for state-changing tools.
4. **Developer instructions:** numbered steps, including config or dependency changes and secret rotation.
5. **Tests:** one unit test (fixed behavior), one security test (the exploit input now fails safely), one
   regression test (normal input still works), all in the repository's test framework.
6. **Validation:** the re-scan command and what the clean result should look like.

Show the patch to the user and apply it only after they agree. Never change tests to make them pass
around a vulnerability.

## Output (ai-findings.json)
`remediations`: `{ "<ID>": {"executive_explanation": "...", "technical_explanation": "...", "secure_code": "...",
"developer_instructions": ["..."], "validation_steps": ["..."], "unit_tests": "...",
"security_test_cases": ["..."], "regression_test_cases": ["..."]} }`
