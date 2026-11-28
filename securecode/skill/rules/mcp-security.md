# MCP server and client security (write-time)

Apply when you write or change an MCP server, an MCP client or an MCP configuration file.

## Configuration (mcp.json and friends)
- Pin every server: an exact package version (`@scope/server@1.4.2`, `pkg==1.4.2`) or a container digest
  (`image@sha256:...`); never `@latest` or an unversioned `npx`/`uvx` package. Prefer servers from the
  internal MCP registry.
- Scope local servers to the workspace folder (`${workspaceFolder}` or `.`), never `/`, `~` or a drive root.
- No secrets in `env` or `headers`; reference environment variables or IDE input prompts.
- Remote servers: HTTPS only, with authentication (OAuth 2.1, mTLS or enterprise SSO) and an explicit allowlist.
  Prefer stdio for local servers; it avoids DNS-rebinding exposure.
- Containers: no `--privileged`, no host network, read-only filesystem where possible.

## Server code
- Treat every tool argument, resource, prompt, tool schema and upstream response as untrusted input. Validate
  with strict schemas and allowlists at each boundary; canonicalise file paths and keep them inside the
  allowed root; use parameterised queries; encode output for its sink (SQL, shell, HTML).
- One narrow purpose per tool; separate read tools from write tools. No "run any command" or "any SQL" tools.
- Never use the model for authorisation or validation decisions; enforce them in code.
- High-impact actions (delete, pay, send, deploy, permission changes) use two steps: draft or preview, then an
  explicit confirmation, with an undo or rollback path. Do not rely on approval prompts alone.
- Run with least privilege and a sandbox (container, seccomp or equivalent) and an egress allowlist when the
  server touches files, processes or the network. Model-generated code never runs with full user privileges.
- HTTP transport: payload size limits, rate limits, CORS and CSRF protection, replay protection.
- Return only the fields the caller needs and redact personal data and secrets from tool output.
- Log tool name, parameters (redacted), caller identity and the originating request, to an append-only store.

---
Adapted and condensed from Project CodeGuard rule `codeguard-0-mcp-security` (https://github.com/project-codeguard/rules),
which is based on the CoSAI MCP security guidance. See `.securecode/skill/rules/NOTICE.md`.
