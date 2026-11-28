"""Repository Context Agent (deterministic half): who consumes this code, what it is, where it runs."""
from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Dict, List

from . import classify, gitinfo
from .config import SCOPE_STRICTNESS, SCOPES
from .util import CODE_LANGS, detect_language, path_matches, read_json, sha256_text, write_json

CACHE_FILE = "context.json"
MAX_CONTENT_FILES = 1500
MAX_CONTENT_BYTES = 200_000

MANIFESTS = {
    "package.json": "node", "requirements.txt": "python", "pyproject.toml": "python", "Pipfile": "python",
    "setup.py": "python", "pom.xml": "java", "build.gradle": "java", "build.gradle.kts": "kotlin",
    "go.mod": "go", "Cargo.toml": "rust", "Gemfile": "ruby", "composer.json": "php",
}
STACK_BY_LANG = {"python": "Python", "javascript": "Node.js/JavaScript", "typescript": "TypeScript", "java": "Java",
                 "kotlin": "Kotlin", "csharp": ".NET", "go": "Golang", "rust": "Rust", "ruby": "Ruby", "php": "PHP",
                 "powershell": "PowerShell", "shell": "Shell"}

SIG = {
    "react": re.compile(r"from ['\"]react['\"]|require\(['\"]react['\"]\)|\"react\"\s*:"),
    "angular": re.compile(r"@angular/core"),
    "vue": re.compile(r"from ['\"]vue['\"]|\"vue\"\s*:"),
    "web_framework": re.compile(r"(?i)\b(flask|fastapi|django|express\(\)|from ['\"]express['\"]|koa|nestjs|spring-boot|@RestController|Microsoft\.AspNetCore|gin\.Default|http\.HandleFunc|streamlit|gradio)\b"),
    "agent_framework": re.compile(r"(?i)\b(langchain|langgraph|llama_index|llamaindex|autogen|crewai|semantic_kernel|Microsoft\.SemanticKernel|openai\.agents|from agents import|azure\.ai\.projects|azure-ai-projects|@openai/agents|mastra|pydantic_ai|smolagents|AgentExecutor|create_react_agent)\b"),
    "mcp_server": re.compile(r"(?i)(@modelcontextprotocol/sdk|from mcp(\.server)?\s+import|import mcp\b|fastmcp|FastMCP\(|McpServer\(|server\.tool\(|@mcp\.tool)"),
    "llm_client": re.compile(r"(?i)\b(openai|anthropic|google\.generativeai|google\.genai|vertexai|bedrock-runtime|ollama|litellm|AzureOpenAI|ChatOpenAI|ChatAnthropic|generate_content|chat\.completions)\b"),
    "tool_defs": re.compile(r"(@tool\b|@function_tool|StructuredTool|@mcp\.tool|server\.tool\s*\(|registerTool|kernel_function|tools\s*=\s*\[)"),
    "write_tools": re.compile(r"(?i)(requests\.(post|put|patch|delete)|axios\.(post|put|delete)|smtplib|send_?mail|subprocess|os\.system|child_process|DELETE\s+FROM|DROP\s+TABLE|INSERT\s+INTO|UPDATE\s+\w+\s+SET|\.delete\(|\.write_text\(|open\([^)]*['\"]w)"),
    "hitl": re.compile(r"(?i)(human_in_the_loop|require_approval|requires_approval|interrupt_before|approval_gate|confirm_action|hitl)"),
    "private_data": re.compile(r"(?i)(sqlalchemy|psycopg|pymongo|mysql|sqlite3|pyodbc|mssql|cosmos|dynamodb|BlobServiceClient|boto3|graph\.microsoft\.com|sharepoint|confluence|jira|hsd|snowflake|databricks|bigquery|\.read_csv\(|vectorstore|chromadb|pinecone|qdrant|weaviate|faiss|AzureSearch|SearchClient)"),
    "untrusted_input": re.compile(r"(?i)(request\.(args|form|json|files)|req\.(body|query|params)|imaplib|exchangelib|/messages|WebBaseLoader|BeautifulSoup|playwright|selenium|requests\.get\(|fetch\(|urlopen\(|UploadFile|multer|PyPDFLoader|UnstructuredLoader|github\.com/.*/issues)"),
    "external_comms": re.compile(r"(?i)(requests\.(post|put)|axios\.post|fetch\([^)]*method\s*:\s*['\"]POST|smtplib|send_?mail|webhook|slack_sdk|teams|twilio|sendgrid|!\[[^\]]*\]\(http|subprocess|INSERT\s+INTO|UPDATE\s+\w+\s+SET)"),
    "pii": re.compile(r"(?i)\b(ssn|social_security|date_of_birth|dob|passport_no|national_id|credit_card|card_number|cvv|iban|patient|diagnosis|medical_record|phi\b|salary|home_address)\b"),
    "classification_label": re.compile(r"(?i)\b(top secret|restricted|highly confidential|intel confidential|confidential)\b"),
    "auth_oidc": re.compile(r"(?i)(openid|oidc|msal|@azure/msal|azure\.identity|DefaultAzureCredential|next-auth|authlib|passport-azure-ad|Microsoft\.Identity\.Web|AddMicrosoftIdentityWebApi)"),
    "auth_oauth": re.compile(r"(?i)(oauth2|OAuth2PasswordBearer|passport-oauth|authorization_code|client_credentials)"),
    "auth_saml": re.compile(r"(?i)(saml2|python3-saml|passport-saml|Sustainsys\.Saml2)"),
    "auth_basic": re.compile(r"(?i)(HTTPBasicAuth|basic_auth|BasicAuthentication|['\"]Basic \s*['\"]|express-basic-auth)"),
    "auth_apikey": re.compile(r"(?i)(x-api-key|api_key_header|APIKeyHeader)"),
    "auth_jwt": re.compile(r"(?i)\b(jsonwebtoken|pyjwt|jwt\.decode|jwt\.verify|JwtBearer)\b"),
    "partner_words": re.compile(r"(?i)\b(partner|customer|external (?:users|customers|delivery)|odm|supplier|distribut(?:e|ion) to|third[- ]party delivery|shipped to)\b"),
    "store_words": re.compile(r"(?i)\b(ai store|skill store|marketplace|shared skill|org-wide|enterprise-wide|internal store)\b"),
}

DEPLOY_FILES = [
    ("container", ["Dockerfile", "Dockerfile.*", "*.dockerfile", "docker-compose*.yml", "docker-compose*.yaml", "compose.yaml", "Containerfile"]),
    ("kubernetes", ["helm/", "charts/", "k8s/", "kustomization.yaml", "Chart.yaml", "skaffold.yaml"]),
    ("azure", ["azure.yaml", "*.bicep", "azure-pipelines*.yml", "host.json", "local.settings.json", "azuredeploy.json"]),
    ("aws", ["serverless.yml", "template.yaml", "samconfig.toml", "cdk.json", "buildspec.yml", "appspec.yml"]),
    ("gcp", ["app.yaml", "cloudbuild.yaml", ".gcloudignore"]),
    ("terraform", ["*.tf"]),
]
OSI = re.compile(r"(?i)(MIT License|Apache License|BSD \d-Clause|GNU (?:Lesser )?General Public License|Mozilla Public License)")
SKILL_FILES = ["SKILL.md", "skill.yaml", "skill.yml", "plugin.json", "marketplace.json"]
MCP_FILES = [".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "claude_desktop_config.json"]


def _fingerprint(files: List[str]) -> str:
    keyish = [f for f in files if path_matches(f, list(MANIFESTS) + SKILL_FILES + MCP_FILES + ["Dockerfile*", "*.tf", "*.bicep", "LICENSE*", "README*", "CODEOWNERS", ".github/workflows/*"])]
    return sha256_text(f"v2|{len(files)}|" + "|".join(sorted(keyish)))[:16]


def _read(repo: Path, rel: str, limit: int = MAX_CONTENT_BYTES) -> str:
    try:
        with open(repo / rel, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


KIT_OWNED = ["*/securecode-guardian/*", "*/securecode-guardian.md", "*/security-review.md", "*/security-review.prompt.md",
             "*/extension-check.md", "*/extension-check.prompt.md", "*/scg-secure-coding.*", "*/scg-mcp-security.*",
             ".github/workflows/securecode.yml", "azure-pipelines.securecode.yml", ".gitlab/securecode.gitlab-ci.yml", "Jenkinsfile.securecode"]
KIT_BLOCK = re.compile(r"<!-- securecode-guardian:start -->.*?<!-- securecode-guardian:end -->", re.S)


def _list_files(repo: Path, git_ok: bool, cfg: dict) -> List[str]:
    if git_ok:
        files = gitinfo.all_files(repo)
    else:
        files = [p.relative_to(repo).as_posix() for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts]
    return [f for f in files if not path_matches(f, cfg.get("exclude", []) + KIT_OWNED)]


def detect(repo: Path, cfg: dict, out: Path, git_ok: bool, refresh: bool = False) -> dict:
    files = _list_files(repo, git_ok, cfg)
    fp = _fingerprint(files)
    cached = read_json(out / CACHE_FILE)
    if cached and not refresh and cached.get("_fingerprint") == fp:
        return _apply_overrides(cached, cfg)

    evidence: Dict[str, List[str]] = {}
    hits = {k: set() for k in SIG}
    langs: Dict[str, int] = {}
    content_files = 0
    for rel in files:
        lang = detect_language(rel)
        langs[lang] = langs.get(lang, 0) + 1
        base = rel.rsplit("/", 1)[-1]
        if (lang in CODE_LANGS or base in MANIFESTS or lang in ("yaml", "json", "toml", "markdown", "xml")) and content_files < MAX_CONTENT_FILES:
            text = KIT_BLOCK.sub("", _read(repo, rel))
            content_files += 1
            for key, rx in SIG.items():
                if key in ("partner_words", "store_words", "classification_label") and lang != "markdown" and base not in ("package.json", "pyproject.toml"):
                    continue
                if key in ("private_data", "untrusted_input", "external_comms") and lang not in CODE_LANGS:
                    continue
                if rx.search(text):
                    hits[key].add(rel)

    def ev(key: str, n: int = 3) -> List[str]:
        return sorted(hits[key])[:n]

    stack = sorted({STACK_BY_LANG[l] for l, c in langs.items() if l in STACK_BY_LANG and c > 0})
    for fw, label in (("react", "React"), ("angular", "Angular"), ("vue", "Vue")):
        if hits[fw]:
            stack.append(label)

    deployment = []
    for label, pats in DEPLOY_FILES:
        matched = [f for f in files if path_matches(f, pats)]
        if label == "kubernetes" and not matched:
            matched = [f for f in files if f.endswith((".yaml", ".yml")) and "apiVersion:" in _read(repo, f, 4000) and "kind:" in _read(repo, f, 4000)][:3]
        if matched:
            deployment.append(label)
            evidence[f"deployment:{label}"] = matched[:3]
    if not deployment:
        deployment = ["local"]

    artifacts = []
    skill_files = [f for f in files if path_matches(f, SKILL_FILES)]
    mcp_files = [f for f in files if path_matches(f, MCP_FILES)]
    if skill_files:
        artifacts.append("skill")
        evidence["artifact:skill"] = skill_files[:3]
    if hits["mcp_server"]:
        artifacts.append("mcp-server")
        evidence["artifact:mcp-server"] = ev("mcp_server")
    if hits["agent_framework"] or (hits["llm_client"] and hits["tool_defs"]):
        artifacts.append("agent")
        evidence["artifact:agent"] = ev("agent_framework") or ev("tool_defs")
    if hits["web_framework"] or hits["react"] or hits["angular"] or hits["vue"] or (deployment != ["local"] and "terraform" not in deployment):
        artifacts.append("app")
        evidence["artifact:app"] = ev("web_framework") or ev("react") or evidence.get(f"deployment:{deployment[0]}", [])
    if not artifacts:
        artifacts.append("script")

    auth = [label for key, label in (("auth_oidc", "OIDC/Entra ID"), ("auth_oauth", "OAuth2"), ("auth_saml", "SAML"),
                                     ("auth_basic", "Basic"), ("auth_apikey", "API Key"), ("auth_jwt", "JWT")) if hits[key]]
    if not auth:
        auth = ["None detected"]

    # --- consumption scope -------------------------------------------------
    scope, conf, why = "internal-proto", 0.3, ["default: no distribution signals found"]
    readme_meta = [f for f in hits["partner_words"]]
    if skill_files or hits["store_words"]:
        scope, conf, why = "internal-store", 0.5, ["skill/plugin manifest or store wording: " + ", ".join((skill_files or sorted(hits["store_words"]))[:2])]
    if any(d in deployment for d in ("container", "kubernetes", "azure", "aws", "gcp")):
        if SCOPE_STRICTNESS[scope] < 1:
            scope, conf, why = "internal-store", 0.5, ["deployable artifacts present: " + ", ".join(d for d in deployment)]
    if readme_meta:
        scope, conf, why = "limited-partner", 0.55, ["partner/customer wording in: " + ", ".join(sorted(readme_meta)[:2])]
    lic = [f for f in files if path_matches(f, ["LICENSE", "LICENSE.*", "COPYING"])]
    if lic and OSI.search(_read(repo, lic[0], 5000)):
        remote = (gitinfo.git(repo, "config", "--get", "remote.origin.url") or "") if git_ok else ""
        if "github.com" in remote and "enterprise" not in remote:
            scope, conf, why = "open-source", 0.6, [f"OSI license ({lic[0]}) and public-host remote"]
        else:
            why.append(f"OSI license present ({lic[0]})")

    # --- data classification ------------------------------------------------
    data_cls, data_ev = "internal", ["default"]
    if hits["pii"]:
        data_cls, data_ev = "confidential", ["PII/PHI markers: " + ", ".join(ev("pii", 2))]
    labels = sorted(hits["classification_label"])
    if labels:
        txt = " ".join(_read(repo, f, 20000).lower() for f in labels[:3])
        if "restricted" in txt or "top secret" in txt:
            data_cls, data_ev = "restricted", ["classification label in: " + ", ".join(labels[:2])]
        elif data_cls == "internal":
            data_cls, data_ev = "confidential", ["classification label in: " + ", ".join(labels[:2])]

    # --- autonomy tier & lethal trifecta (agents only) ---------------------
    is_agentic = bool({"agent", "mcp-server"} & set(artifacts))
    tier = 0
    if is_agentic:
        tier = 1
        if hits["write_tools"] & (hits["tool_defs"] | hits["agent_framework"] | hits["mcp_server"]):
            tier = 2 if hits["hitl"] else 3
    trifecta = {
        "private_data": bool(hits["private_data"]), "untrusted_input": bool(hits["untrusted_input"]),
        "external_comms": bool(hits["external_comms"]),
        "evidence": {"private_data": ev("private_data", 2), "untrusted_input": ev("untrusted_input", 2), "external_comms": ev("external_comms", 2)},
    }
    trifecta["present"] = is_agentic and all(trifecta[k] for k in ("private_data", "untrusted_input", "external_comms"))

    code_files = [f for f in files if detect_language(f) in CODE_LANGS][:MAX_CONTENT_FILES]
    doc_files = sorted(f for f in files if path_matches(f, ["README*", "docs/*.md", "*.md"]) and f.count("/") <= 1)
    cls_signals = classify.signals(files, lambda rel, n: KIT_BLOCK.sub("", _read(repo, rel, n)), code_files, doc_files,
                                   lambda *a: gitinfo.git(repo, *a), git_ok)

    detected = {
        "_fingerprint": fp,
        "_generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "consumption_scope": {"value": scope, "confidence": conf, "evidence": why, "source": "auto"},
        "artifact_types": artifacts,
        "tech_stack": stack or ["Unknown"],
        "deployment": deployment,
        "data_classification": {"value": data_cls, "evidence": data_ev, "source": "auto"},
        "auth_model": auth,
        "llm_usage": {"llm_client_files": ev("llm_client"), "agent_framework_files": ev("agent_framework"), "mcp_config_files": mcp_files[:5]},
        "autonomy_tier": {"detected": tier, "declared": None, "evidence": ev("write_tools", 2) if tier >= 2 else []},
        "lethal_trifecta": trifecta,
        "classification_signals": cls_signals,
        "files_indexed": len(files),
        "evidence": evidence,
    }
    write_json(out / CACHE_FILE, detected)
    return _apply_overrides(detected, cfg)


def _apply_overrides(ctx: dict, cfg: dict) -> dict:
    ctx = dict(ctx)
    scope_cfg = cfg.get("consumption_scope", "auto")
    sc = dict(ctx["consumption_scope"])
    if scope_cfg in SCOPES:
        sc.update({"value": scope_cfg, "confidence": 1.0, "source": "config", "evidence": ["set in .securecode/config.json"]})
    ctx["consumption_scope"] = sc
    art = cfg.get("artifact_type", "auto")
    if art and art != "auto":
        ctx["artifact_types"] = [a.strip() for a in art.split(",") if a.strip()]
    dc = cfg.get("data_classification", "auto")
    if dc and dc != "auto":
        ctx["data_classification"] = {"value": dc, "evidence": ["set in config"], "source": "config"}
    at = dict(ctx.get("autonomy_tier", {}))
    if str(cfg.get("autonomy_tier", "auto")) != "auto":
        at["declared"] = int(cfg["autonomy_tier"])
    ctx["autonomy_tier"] = at

    needs = []
    if sc["source"] != "config" and sc["confidence"] < 0.7:
        needs.append("consumption_scope")
        fallback = cfg.get("default_scope_if_unknown", "internal-store")
        effective = max(sc["value"], fallback, key=lambda s: SCOPE_STRICTNESS.get(s, 0))
    else:
        effective = sc["value"]
    if ctx["data_classification"].get("source") != "config" and ctx["data_classification"]["value"] in ("confidential", "restricted"):
        needs.append("data_classification")
    ctx["effective_scope"] = effective
    ctx["needs_confirmation"] = needs

    ctx["agent_artifact"] = bool({"agent", "mcp-server"} & set(ctx["artifact_types"]))
    classify.derive(ctx, cfg)
    return ctx


def applicability_keys(ctx: dict) -> List[str]:
    keys = set()
    for a in ctx.get("artifact_types", []):
        keys.add({"script": "script", "skill": "skill", "agent": "agent", "mcp-server": "agent", "app": "app"}.get(a, "script"))
    return sorted(keys)


def scope_column(scope: str) -> str:
    return {"internal-proto": "internal_proto", "internal-store": "internal_store"}.get(scope, "limited_partner")
