"""Structural AI / agent / MCP / skill checks that need parsing rather than a single regex."""
from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path
from typing import List, Optional

from .files import Target
from .scanner import context_window, redact_text, suppression
from .util import is_placeholder, path_matches, redact, truncate

INSTRUCTION_FILES = [
    "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules", ".cursor/rules/*",
    ".github/copilot-instructions.md", ".github/instructions/*", ".github/prompts/*", ".github/agents/*",
    ".github/chatmodes/*", "SKILL.md", "skill.yaml", "skill.yml", ".agent/*", ".windsurf/*", ".claude/*",
    "*.prompt.md", "*.instructions.md", "*.mdc", ".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json",
    ".clinerules/*", ".roo/*", ".roomodes", ".continue/*", ".junie/*", ".aiassistant/*", ".kiro/*", ".roo/mcp.json",
]
MCP_FILES = [".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "claude_desktop_config.json", ".gemini/settings.json"]
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u180e\U000e0000-\U000e007f]")
ROOT_PATHS = re.compile(r"""^(?:/|[A-Za-z]:[\\/]?|~|~/|\$HOME|\$\{HOME\}|%USERPROFILE%|\$\{userHome\}|/Users/?|/home/?|[A-Za-z]:[\\/]Users[\\/]?)$""")
SECRET_KEY_NAME = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|apikey|private[_-]?key|credential|auth)")
ENV_REF = re.compile(r"^\$\{(?:env:|input:)?[\w.\-]+\}$|^\$[A-Z_][A-Z0-9_]*$|^%[A-Z_]+%$")
PRIVATE_IP = re.compile(r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b")
INTERNAL_HOST = re.compile(r"(?i)(?:(?<=//)|(?<=@)|(?<![\w/\\.$-]))(?![\w-]*(?:env|settings|config|pre-commit|appsettings|compose)\.)"
                           r"[\w-]+(?:\.[\w-]+)*\.(?:corp|internal|intranet|lan|local)\b(?![.\w])")


def _f(rule_id, title, category, severity, t: Optional[Target], rel: str, idx: int, snippet: str, message: str,
       checklist, cwe, confidence=0.8, classification="VERIFIED", owasp="", owasp_llm="", max_action=None,
       detection="", fix=None, extra=None) -> dict:
    lines = t.lines if t else []
    supp = suppression(lines, idx, rule_id) if lines else None
    f = {
        "rule_id": rule_id, "rule_pack": "aichecks", "rule_version": "1.0.0", "title": title, "category": category,
        "severity": severity, "confidence": confidence, "classification": classification,
        "file": rel, "line": idx + 1, "column": 1, "language": t.lang if t else "repo",
        "snippet": truncate(redact_text(snippet), 300), "matched": "", "context": context_window(lines, idx) if lines else [],
        "message": message, "detection_logic": detection or f"Structural check {rule_id}", "detection_source": "deterministic",
        "checklist": list(checklist), "cwe": cwe, "owasp": owasp, "owasp_llm": owasp_llm, "tags": [],
        "max_action": max_action, "in_test_code": bool(t and t.is_test),
        "status": "suppressed" if supp else "open", "suppression_reason": supp,
    }
    if fix:
        f["fix"] = fix
    if extra:
        f.update(extra)
    return f


def _line_of(lines: List[str], needle: str, default: int = 0) -> int:
    for i, l in enumerate(lines):
        if needle in l:
            return i
    return default


# ---------------------------------------------------------------- B6 hidden unicode
def hidden_unicode(t: Target) -> List[dict]:
    out = []
    if t.text is None or not HIDDEN.search(t.text):
        return out
    instr = path_matches(t.rel, INSTRUCTION_FILES)
    for idx, line in enumerate(t.lines):
        if t.changed is not None and (idx + 1) not in t.changed:
            continue
        found = []
        for m in HIDDEN.finditer(line):
            ch, pos = m.group(0), m.start()
            if ch == "\u200d" and pos > 0 and (ord(line[pos - 1]) >= 0x1F000 or 0x2600 <= ord(line[pos - 1]) <= 0x27BF):
                continue  # emoji ZWJ sequence
            found.append(f"U+{ord(ch):04X} {unicodedata.name(ch, 'UNNAMED')}")
        if not found:
            continue
        visible = HIDDEN.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", line)
        out.append(_f("SCG-AI-B6-UNICODE", "Hidden / bidirectional Unicode characters" + (" in AI instruction file" if instr else ""),
                      "Prompt & Instruction Integrity", "critical" if instr else "high", t, t.rel, idx, visible,
                      "Invisible characters (" + ", ".join(sorted(set(found))[:4]) + ") can hide instructions from human reviewers "
                      "while AI assistants still read them (Trojan Source / ASCII smuggling).",
                      ["B6"], "CWE-1007", 0.95, owasp="A08:2021-Software and Data Integrity Failures",
                      owasp_llm="LLM01:2025 Prompt Injection", detection="Codepoint scan: zero-width, bidi override, tag (U+E0000-E007F) characters",
                      fix={"summary": "Strip the characters: python .securecode/scg.py fix --unicode", "auto_fix": "python .securecode/scg.py fix --unicode"}))
    return out


# ---------------------------------------------------------------- E1/E2/E5/C1 MCP configs
def _lenient_json(text: str):
    text = re.sub(r"^\s*//.*$", "", text, flags=re.M)
    text = re.sub(r",(\s*[}\]])", r"\1", text)
    return json.loads(text)


def mcp_config(t: Target, cfg: dict) -> List[dict]:
    out = []
    if t.text is None or not path_matches(t.rel, MCP_FILES):
        return out
    try:
        data = _lenient_json(t.text)
    except ValueError:
        return out
    servers = data.get("mcpServers") or data.get("servers") or (data.get("mcp") or {}).get("servers") or {}
    approved = [a.lower() for a in cfg.get("approved_mcp_packages", [])]
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        idx = _line_of(t.lines, f'"{name}"')
        cmd = str(spec.get("command", ""))
        args = [str(a) for a in spec.get("args", []) or []]
        url = str(spec.get("url", "") or spec.get("serverUrl", ""))
        base_cmd = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower().replace(".cmd", "").replace(".exe", "")

        if base_cmd in ("npx", "bunx", "pnpx", "uvx", "pipx") or (base_cmd in ("pnpm", "yarn") and "dlx" in args):
            pkgs = [a for a in args if not a.startswith("-") and a not in ("dlx", "run", "exec")]
            pkg = pkgs[0] if pkgs else ""
            pinned = bool(re.search(r"(?:^@?[^@]+@\d[\w.\-]*$|==\d)", pkg))
            if pkg and ("@latest" in pkg or not pinned):
                out.append(_f("SCG-AI-E5-UNPINNED", f"MCP server '{name}' runs an unpinned package ({pkg})", "MCP Security",
                              "high" if "@latest" in pkg else "medium", t, t.rel, _line_of(t.lines, pkg, idx), f"{cmd} {' '.join(args)}",
                              "Unpinned MCP packages are fetched fresh at every launch, so a compromised release (tool rug-pull) is executed automatically with your IDE's privileges.",
                              ["E5"], "CWE-1357", 0.9, owasp="A08:2021-Software and Data Integrity Failures", owasp_llm="LLM03:2025 Supply Chain",
                              fix={"summary": "Pin an exact version from the internal MCP registry, e.g. npx -y @scope/server@1.4.2, and verify the tool schema hash at startup."}))
            if approved and pkg and not any(pkg.lower().startswith(a) for a in approved):
                out.append(_f("SCG-AI-E1-REGISTRY", f"MCP server '{name}' not in approved MCP registry", "MCP Security", "medium", t, t.rel, idx,
                              f"{cmd} {' '.join(args)}", "Only MCP servers from the curated internal registry are allowed.", ["E1"], "CWE-829", 0.85))
        if base_cmd == "docker" and any(re.match(r"^[\w./\-]+(:latest)?$", a) and "/" in a for a in args) and not any("@sha256:" in a for a in args):
            out.append(_f("SCG-AI-E5-UNPINNED", f"MCP server '{name}' uses an unpinned container image", "MCP Security", "medium", t, t.rel, idx,
                          f"{cmd} {' '.join(args)}", "Pin MCP container images by digest.", ["E5"], "CWE-1357", 0.8))
        if base_cmd == "docker" and any(a in ("--privileged", "--network=host") for a in args):
            out.append(_f("SCG-AI-E6-PRIV", f"MCP server '{name}' container runs privileged / host network", "MCP Security", "high", t, t.rel, idx,
                          f"{cmd} {' '.join(args)}", "Removes sandbox isolation for the tool process.", ["E6", "E2"], "CWE-250", 0.9))

        for a in args:
            val = (a.split("=", 1)[-1] if a.startswith("--") and "=" in a else a).strip()
            if ROOT_PATHS.match(val) or (len(val) > 1 and ROOT_PATHS.match(val.rstrip("/\\"))):
                out.append(_f("SCG-AI-E2-ROOT", f"MCP server '{name}' granted filesystem root / home directory ({val})", "MCP Security", "high",
                              t, t.rel, _line_of(t.lines, json.dumps(a)[1:-1], idx), f"{cmd} {' '.join(args)}",
                              "Local MCP servers must be scoped to the project folder. Home/root access exposes SSH keys, cloud credentials and other repos.",
                              ["E2"], "CWE-732", 0.9, owasp="A01:2021-Broken Access Control", owasp_llm="LLM06:2025 Excessive Agency",
                              fix={"summary": "Scope to the workspace: use ${workspaceFolder} (VS Code/Cursor) or '.' instead of / , ~ or C:\\."}))
                break

        for section in ("env", "headers"):
            for k, v in (spec.get(section) or {}).items():
                v = str(v)
                if not v or ENV_REF.match(v.strip()) or "${" in v or is_placeholder(v):
                    continue
                if SECRET_KEY_NAME.search(k) or re.search(r"(?i)^bearer\s+\S{12,}", v):
                    out.append(_f("SCG-AI-C1-MCPSECRET", f"Hardcoded credential in MCP server '{name}' {section} ({k})", "Secrets", "critical",
                                  t, t.rel, _line_of(t.lines, f'"{k}"', idx), f'"{k}": "{redact(v)}"',
                                  "MCP configs are shared, synced and read by agents; secrets here leak to every collaborator and tool.",
                                  ["C1", "E2"], "CWE-798", 0.9, owasp="A07:2021-Identification and Authentication Failures",
                                  fix={"summary": "Reference an env var or input prompt instead: \"" + k + "\": \"${env:" + k.upper() + "}\" (VS Code: ${input:...})."}))
        if url:
            if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
                out.append(_f("SCG-AI-E1-TLS", f"Remote MCP server '{name}' over plaintext HTTP", "MCP Security", "high", t, t.rel, _line_of(t.lines, url, idx),
                              url, "Remote MCP traffic (tool calls, data, tokens) must use TLS.", ["E1"], "CWE-319", 0.9))
            elif url.startswith("https://"):
                hdrs = {k.lower() for k in (spec.get("headers") or {})}
                if not ({"authorization", "x-api-key"} & hdrs) and not spec.get("oauth") and not spec.get("auth"):
                    out.append(_f("SCG-AI-E1-AUTH", f"Remote MCP server '{name}' has no visible authentication", "MCP Security", "medium", t, t.rel,
                                  _line_of(t.lines, url, idx), url,
                                  "Remote/shared MCP servers require OAuth 2.1 / mTLS / enterprise SSO. Verify the server enforces auth (it may use OAuth discovery).",
                                  ["E1"], "CWE-306", 0.5, "POSSIBLE"))
    return out


# ---------------------------------------------------------------- A4 skill inventory metadata
def skill_metadata(t: Target) -> List[dict]:
    if t.text is None or not path_matches(t.rel, ["SKILL.md", "skill.yaml", "skill.yml"]):
        return []
    text = t.text
    front = text
    if t.rel.endswith(".md"):
        m = re.match(r"^---\s*\n(.*?)\n---", text, re.S)
        front = m.group(1) if m else ""
    missing = [k for k, rx in (("name", r"(?m)^\s*name\s*:"), ("description", r"(?m)^\s*description\s*:"),
                               ("owner", r"(?m)^\s*owner\s*:"), ("data_classification", r"(?m)^\s*data_classification\s*:"))
               if not re.search(rx, front)]
    if not missing:
        return []
    return [_f("SCG-AI-A4-META", f"Skill manifest missing inventory metadata: {', '.join(missing)}", "Governance", "medium", t, t.rel, 0,
               t.lines[0] if t.lines else t.rel,
               "Every shared skill must declare an accountable owner and data-classification ceiling so it can be auto-inventoried (A4/SS3).",
               ["A4"], "CWE-1059", 0.9, owasp="A04:2021-Insecure Design", max_action="warn",
               fix={"summary": "Add to frontmatter:\nmetadata:\n  owner: team-or-person@company.com\n  data_classification: internal\n  autonomy_tier: 1"})]


# ---------------------------------------------------------------- partner / public leakage
def partner_leak(t: Target, cfg: dict, ctx: dict) -> List[dict]:
    if t.text is None or ctx.get("effective_scope") not in ("limited-partner", "customer", "open-source"):
        return []
    pats = [re.compile(p) for p in cfg.get("internal_markers", []) if p]
    names = [n for n in cfg.get("codenames", []) if n]
    if names:
        pats.append(re.compile(r"(?i)\b(?:" + "|".join(re.escape(n) for n in names) + r")\b"))
    pats += [PRIVATE_IP, INTERNAL_HOST]
    out = []
    for idx, line in enumerate(t.lines):
        if t.changed is not None and (idx + 1) not in t.changed:
            continue
        for rx in pats:
            m = rx.search(line)
            if m:
                out.append(_f("SCG-PL-001", f"Internal reference in partner/public deliverable: '{truncate(m.group(0), 50)}'", "Data Protection", "high",
                              t, t.rel, idx, line, "Internal hostnames, IPs, ticket/registry IDs, artifact proxies or codenames must not ship to partners, customers or public repos.",
                              ["PARTNER_LEAK"], "CWE-200", 0.75, owasp="A01:2021-Broken Access Control",
                              detection="Partner-scope leakage scan (internal_markers, codenames, private IPs, internal TLDs)",
                              fix={"summary": "Replace with configuration/env values or public equivalents; scrub history before delivery."}))
                break
        if len(out) >= 15:
            break
    return out


# ---------------------------------------------------------------- repo-level governance checks
def _exists_any(repo: Path, names: List[str]) -> Optional[Path]:
    for n in names:
        p = repo / n
        if p.exists():
            return p
    return None


def repo_level(repo: Path, targets: List[Target], ctx: dict, cfg: dict, full: bool) -> List[dict]:
    out: List[dict] = []
    rels = [t.rel for t in targets]
    scope = ctx.get("effective_scope")
    store_plus = scope != "internal-proto"
    agentic = ctx.get("agent_artifact")

    def touched(patterns) -> bool:
        return full or any(path_matches(r, patterns) for r in rels)

    # C1 / SS7: AI ignore files covering secrets
    if touched([".env*", ".gitignore", ".cursorignore", ".aiignore", "*.pem", "*.key"] + INSTRUCTION_FILES):
        ai_ignore = _exists_any(repo, [".cursorignore", ".aiignore", ".codeiumignore", ".geminiignore", ".aiexclude"])
        content = ai_ignore.read_text(encoding="utf-8", errors="replace") if ai_ignore else ""
        missing = [p for p in (".env", "*.pem", "*.pfx", "*secret*") if p not in content]
        if missing:
            out.append(_f("SCG-AI-C1-IGNORE", "AI context ignore file missing secret patterns" if ai_ignore else "No AI context ignore file (.cursorignore / .aiignore)",
                          "Secrets", "medium", None, ai_ignore.name if ai_ignore else ".cursorignore", 0,
                          f"missing patterns: {', '.join(missing)}",
                          ".gitignore stops git pushes, but local coding agents and MCP servers still read .env / key files into prompt context (SS7).",
                          ["C1"], "CWE-538", 0.9, owasp="A05:2021-Security Misconfiguration", max_action="warn",
                          fix={"summary": "Generate defaults: python .securecode/scg.py fix --ignore-files", "auto_fix": "python .securecode/scg.py fix --ignore-files"}))

    # B7: CODEOWNERS protects instruction / guardrail files
    instr_present = any(path_matches(r, INSTRUCTION_FILES) for r in rels)
    if store_plus and instr_present and touched(INSTRUCTION_FILES + [".github/workflows/*", "CODEOWNERS"]):
        co = _exists_any(repo, ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"])
        if co is None:
            out.append(_f("SCG-AI-B7-CODEOWNERS", "No CODEOWNERS protecting AI instruction / guardrail files", "Governance", "low", None, ".github/CODEOWNERS", 0,
                          "CODEOWNERS file not found", "Changes to agent instructions, skills, MCP configs and security tests must require security review (B7).",
                          ["B7", "A4"], "CWE-1059", 0.85, max_action="warn",
                          fix={"summary": "python .securecode/scg.py install --codeowners  (writes a CODEOWNERS template)", "auto_fix": "python .securecode/scg.py install --codeowners"}))

    # A1 / B5: SAST workflow + application registry id for deployable apps/agents
    arts = set(ctx.get("artifact_types", []))
    if store_plus and arts & {"app", "agent", "mcp-server"} and touched([".github/workflows/*", "Dockerfile*", "*.bicep", "*.tf", "package.json", "pyproject.toml", "requirements*.txt"]):
        wf_dir = repo / ".github" / "workflows"
        has_sast = False
        if wf_dir.is_dir():
            for wf in list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")):
                txt = wf.read_text(encoding="utf-8", errors="replace").lower()
                if "semgrep" in txt or "codeql" in txt or "securecode" in txt:
                    has_sast = True
                    break
        if not has_sast:
            out.append(_f("SCG-AI-A1-SAST", "No SAST / security workflow in CI for a deployable AI app or agent", "Governance", "medium", None,
                          ".github/workflows", 0, "no semgrep / codeql / securecode workflow found",
                          "Store/partner-scope apps must run the reusable Semgrep/CodeQL PR workflow so full scans run asynchronously and block on net-new High/Critical (A1, B5, SS5).",
                          ["A1", "B5"], "CWE-1059", 0.85, max_action="warn",
                          fix={"summary": "python .securecode/scg.py install --ci  (adds .github/workflows/securecode.yml)", "auto_fix": "python .securecode/scg.py install --ci"}))
        pat = cfg.get("app_registry_id_pattern")
        if pat:
            rx = re.compile(pat, re.I)
            found = any(rx.search((repo / n).read_text(encoding="utf-8", errors="replace")) for n in
                        ("README.md", "catalog-info.yaml", ".securecode/config.json", "package.json", "pyproject.toml") if (repo / n).is_file())
            if not found:
                out.append(_f("SCG-AI-A1-REGISTRY", "Application registry ID (e.g. IAPM) not declared", "Governance", "medium", None, "README.md", 0,
                              f"pattern {pat} not found", "Register the solution and record its ID (A1) before store/partner distribution.",
                              ["A1"], "CWE-1059", 0.8, max_action="warn"))

    # A5 / Lethal trifecta for agents
    agent_changed = full or any(t.text and re.search(r"(?i)(@tool\b|tool_calls|AgentExecutor|StateGraph|server\.tool|@mcp\.tool|openai|anthropic|langchain)", t.text) for t in targets)
    if agentic and agent_changed:
        at = ctx.get("autonomy_tier", {})
        det, dec = at.get("detected", 0), at.get("declared")
        ev_file = (at.get("evidence") or ctx.get("llm_usage", {}).get("agent_framework_files") or ["."])[0]
        if dec is not None and det > dec:
            out.append(_f("SCG-AI-A5-TIER", f"Agent behaves as autonomy Tier {det} but is declared Tier {dec}", "Governance", "high", None, ev_file, 0,
                          f"declared={dec} detected={det}", "Write/exec tools found beyond the declared autonomy tier; required controls for the higher tier (HITL, sandbox, kill-switch) apply.",
                          ["A5", "E4"], "CWE-269", 0.7, "POSSIBLE", owasp_llm="LLM06:2025 Excessive Agency"))
        elif dec is None and det >= 2 and store_plus:
            out.append(_f("SCG-AI-A5-TIER", f"Autonomy tier not declared (detected Tier {det})", "Governance", "medium", None, ev_file, 0,
                          f"detected={det}", "Declare autonomy_tier in .securecode/config.json (0-1 assistive, 2 supervised+HITL, 3 bounded autonomous) so required controls can be enforced.",
                          ["A5"], "CWE-1059", 0.7, "POSSIBLE", max_action="warn",
                          fix={"summary": "python .securecode/scg.py context --set autonomy_tier=2"}))
        tri = ctx.get("lethal_trifecta", {})
        if tri.get("present"):
            evs = tri.get("evidence", {})
            out.append(_f("SCG-AI-TRIFECTA", "Lethal trifecta: agent combines private data + untrusted input + external communication", "Authorization", "high", None,
                          (evs.get("external_comms") or ["."])[0], 0,
                          f"private_data={evs.get('private_data')} untrusted_input={evs.get('untrusted_input')} external_comms={evs.get('external_comms')}",
                          "A single prompt-injected document/email can make this agent exfiltrate private data (EchoLeak pattern). Break the trifecta with isolation or a deterministic HITL gate.",
                          ["A5", "E4", "G1"], "CWE-201", 0.6, "POSSIBLE", owasp_llm="LLM06:2025 Excessive Agency",
                          detection="Context signals: data-store clients + untrusted-input sources + outbound write/send capabilities in agent code"))
    return out


# ---------------------------------------------------------------- E2/E4/E6 MCP server capability inventory (FR-302)
MCP_SDK = re.compile(r"(?:\bfrom\s+(?:mcp|fastmcp)(?:\.\w+)*\s+import\b|\bimport\s+(?:mcp|fastmcp)\b|@modelcontextprotocol/sdk|"
                     r"\bFastMCP\s*\(|github\.com/(?:mark3labs/mcp-go|modelcontextprotocol/go-sdk)|\bModelContextProtocol\b|io\.modelcontextprotocol)")
MCP_CAPS = [
    ("command execution", re.compile(r"\b(?:subprocess\.\w+|os\.(?:system|popen|exec\w*|spawn\w*)|child_process|execSync|spawnSync|"
                                     r"exec\.Command|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|Process\.Start)\b")),
    ("file system write/delete", re.compile(r"(?:\bopen\s*\([^)]*['\"][wax]b?\+?['\"]|\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|"
                                            r"Path\([^)]*\)\.(?:write_text|write_bytes|unlink)|\.write_text\(|\.write_bytes\(|"
                                            r"fs\.(?:writeFile|appendFile|rm|rmSync|unlink|unlinkSync|writeFileSync)|os\.(?:WriteFile|Remove|RemoveAll)|"
                                            r"File\.(?:Delete|WriteAll\w*)|Files\.(?:write|delete))\b)")),
    ("file system read", re.compile(r"(?:\bopen\s*\(|\.read_text\(|\.read_bytes\(|\bfs\.(?:readFile|readFileSync|createReadStream)|"
                                    r"os\.ReadFile|File\.ReadAll\w*|Files\.read\w*)")),
    ("network access", re.compile(r"\b(?:requests\.\w+|httpx\.\w+|aiohttp|urllib\.request|urlopen|axios|node-fetch|got\(|"
                                  r"http\.(?:Get|Post|NewRequest)|HttpClient|WebClient|socket\.socket|websocket)\b|(?<![.\w])fetch\s*\(")),
    ("browser automation", re.compile(r"\b(?:playwright|puppeteer|selenium|webdriver|chromedp|pyppeteer|browser-use|CDP)\b", re.I)),
    ("database access", re.compile(r"\b(?:sqlite3|psycopg2?|asyncpg|pymysql|mysql\.connector|sqlalchemy|pymongo|motor|redis|"
                                   r"mysql2|pg\.(?:Pool|Client)|mongodb|mongoose|prisma|knex|sequelize|typeorm|database/sql|"
                                   r"SqlConnection|DriverManager\.getConnection)\b")),
    ("credential access", re.compile(r"(?:\bkeyring\b|\.ssh/|\.aws/|\.kube/config|\.netrc|\bgetpass\b|credential|"
                                     r"os\.environ(?!\.get\(\s*['\"](?:PORT|HOST|LOG_LEVEL|DEBUG)['\"])|process\.env(?!\.(?:PORT|HOST|NODE_ENV)\b)|"
                                     r"os\.Getenv|Environment\.GetEnvironmentVariable)", re.I)),
]


def mcp_server_caps(t: Target) -> List[dict]:
    """Inventory what an MCP server's code can do, and flag high-risk combinations (exfiltration path, host control)."""
    if t.text is None or t.lang not in ("python", "javascript", "typescript", "go", "java", "kotlin", "csharp", "rust") \
            or not MCP_SDK.search(t.text):
        return []
    hits = {}
    for idx, line in enumerate(t.lines):
        if line.lstrip().startswith(("#", "//")):
            continue
        for name, rx in MCP_CAPS:
            if name not in hits and rx.search(line):
                hits[name] = idx
    if not hits or (t.changed is not None and not any(i + 1 in t.changed for i in hits.values())):
        return []
    caps = sorted(hits, key=hits.get)
    nouns = {"credential access": "credentials", "file system read": "local files", "database access": "databases",
             "browser automation": "browser sessions"}
    source = [nouns[c] for c in nouns if c in hits]
    exfil = bool(source) and "network access" in hits
    host = [c for c in ("command execution", "file system write/delete", "browser automation") if c in hits]
    first = min(hits.values())
    summary = "; ".join(f"{c} (line {hits[c] + 1})" for c in caps)
    out = [_f("SCG-AI-E9-CAPS", f"MCP server capabilities: {', '.join(caps)}", "MCP Security", "medium" if host else "low", t, t.rel, first,
              t.lines[first], f"Tool code can reach: {summary}. Every capability is available to whatever prompt reaches the model; "
              "keep tools single-purpose, scope paths and hosts, and require confirmation for state-changing actions.",
              ["E4", "E6"], "CWE-250", 0.7, "POSSIBLE", owasp_llm="LLM06:2025 Excessive Agency", max_action="warn",
              detection="MCP SDK import + capability API inventory (FR-302)", extra={"capabilities": caps},
              fix={"summary": "Split broad tools, allowlist paths/hosts/queries, run the server sandboxed with an egress allowlist, "
                              "and add a two-step confirm for writes, deletes, commands and browser actions."})]
    if exfil:
        idx = hits["network access"]
        out.append(_f("SCG-AI-E9-EXFIL", f"MCP server can read {', '.join(source)} and send data over the network", "MCP Security", "high", t,
                      t.rel, idx, t.lines[idx], "A prompt-injected tool call can read local data and send it out in one step (data exfiltration "
                      "path; with untrusted input this completes the lethal trifecta).", ["E6", "E2"], "CWE-200", 0.6, "POSSIBLE",
                      owasp_llm="LLM02:2025 Sensitive Information Disclosure", detection="MCP capability combination: data source + network",
                      extra={"capabilities": caps},
                      fix={"summary": "Restrict outbound hosts to an allowlist, return only required fields, redact secrets/PII from tool output, "
                                      "and keep read and send in separate tools with user confirmation."}))
    return out


def scan(repo: Path, targets: List[Target], ctx: dict, cfg: dict, full: bool) -> List[dict]:
    out: List[dict] = []
    for t in targets:
        out.extend(hidden_unicode(t))
        out.extend(mcp_config(t, cfg))
        out.extend(mcp_server_caps(t))
        out.extend(skill_metadata(t))
        out.extend(partner_leak(t, cfg, ctx))
    out.extend(repo_level(repo, targets, ctx, cfg, full))
    return out
