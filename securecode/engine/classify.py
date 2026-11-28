"""Consumption, distribution, exposure and data-sensitivity classification (FR-100..103) and security tier (FR-200).

`signals()` runs once per repository state inside context.detect (cached). `derive()` runs on every load so config
overrides and the confirmed consumption scope are always reflected.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List

USAGE_LABELS = ["Personal Script", "Personal Automation", "Prototype / Experimental", "Internal Team Tool",
                "Enterprise Internal Solution", "Shared Enterprise Agent", "Partner Distribution", "Customer-Facing Application",
                "Public SaaS", "Marketplace Extension", "Open Source Project", "SDK / Library", "MCP Server", "AI Skill Pack",
                "Agent Framework"]
DISTRIBUTION_LEVELS = ["Local Device", "Private Repository", "Team Repository", "Enterprise Repository", "Internal Package Feed",
                       "Partner Distribution", "Customer Deployment", "Public Marketplace", "Public Package Registry",
                       "Public Source Repository"]
EXPOSURE_LEVELS = ["Offline", "Local Only", "Internal Network", "VPN Access", "External Access", "Public API",
                   "Internet Accessible", "Multi-Tenant"]
DATA_CATEGORIES = ["No Sensitive Data", "Personal Data", "Employee Data", "Enterprise Data", "Customer Data", "Source Code",
                   "Credentials", "API Keys", "PII", "PHI", "Financial Data", "Intellectual Property"]
TIER_LABELS = {1: "Personal / Local Automation", 2: "Internal Team Tool", 3: "Enterprise Shared / Internal AI Agent",
               4: "Partner / Customer Solution", 5: "Public Marketplace / SaaS / Open Source / Published MCP"}

CODE_SIG = {
    # exposure
    "net_any": r"(?i)\b(requests|urllib|httpx|aiohttp|axios|fetch\(|http\.client|socket\.|grpc|boto3|azure\.|openai|anthropic|HttpClient|net/http|websocket)\b",
    "bind_local": r"(?i)(host\s*=\s*['\"](?:127\.0\.0\.1|localhost)['\"]|listen\(\s*\d+\s*,\s*['\"](?:127\.0\.0\.1|localhost)|StdioServerTransport|stdio_server|transport\s*=\s*['\"]stdio)",
    "bind_all": r"(?i)(host\s*=\s*['\"]0\.0\.0\.0['\"]|0\.0\.0\.0:\d+|listen\(\s*\d+\s*\)|--host\s+0\.0\.0\.0|ports:\s*\n\s*-\s*['\"]?\d+:\d+)",
    "api_routes": r"(@(?:app|router|bp)\.(?:get|post|put|delete|patch|route)\(|\b(?:app|router)\.(?:get|post|put|delete|patch)\(\s*['\"]/|@(?:Get|Post|Put|Delete)Mapping|@RestController|\[Http(?:Get|Post)\]|openapi|swagger)",
    "internet": r"(?i)(kind:\s*Ingress|type:\s*LoadBalancer|public_network_access_enabled\s*=\s*true|publicNetworkAccess['\"]?\s*[:=]\s*['\"]?Enabled|aws_api_gateway|aws_cloudfront|azurerm_(?:linux_|windows_)?web_app|azurerm_app_service|azurerm_container_app|google_cloud_run|vercel\.json|netlify\.toml|fly\.toml|ngrok)",
    "internal_net": r"(?i)(\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b|\.corp\b|\.internal\b|\.intranet\b|type:\s*ClusterIP|internal-load-balancer|private_endpoint)",
    "vpn": r"(?i)\b(vpn|zscaler|wireguard|openvpn|globalprotect|anyconnect)\b",
    "multi_tenant": r"(?i)\b(tenant_id|tenantId|multi[_-]?tenant|x-tenant-id|tenant_context|organization_id|org_id)\b",
    # usage
    "scheduler": r"(?i)(schedule\.every|APScheduler|BlockingScheduler|node-cron|crontab|Register-ScheduledTask|schtasks|on:\s*\n\s*schedule:|cron:\s*['\"])",
    "cli": r"(?i)(argparse|click\.command|typer\.|commander|yargs|System\.CommandLine|cobra\.Command|param\s*\()",
    # data categories (code + schemas only)
    "d_personal": r"(?i)\b(first_?name|last_?name|full_?name|email_?address|phone(?:_?number)?|date_of_birth|home_address|user_profile)\b",
    "d_employee": r"(?i)\b(employee(?:_?id)?|wwid|workday|payroll|hris|headcount|manager_id|performance_review)\b",
    "d_enterprise": r"(?i)\b(sharepoint|confluence|jira|servicenow|sap\b|hsd|onedrive|graph\.microsoft\.com|teams_channel|internal_docs)\b",
    "d_customer": r"(?i)\b(customer(?:_?id|_?data|s)?|crm|salesforce|dynamics365|hubspot|account_owner)\b",
    "d_source": r"(?i)(git\.Repo|GitPython|git clone|clone_from|PyGithub|octokit|api\.github\.com|repos/[^\s]+/contents|gitlab\.Gitlab|read_text\([^)]*\.py)",
    "d_credentials": r"(?i)\b(password|passwd|credential|secret_?key|private_?key|keyvault|key_vault|secretsmanager|hashicorp|vault_token)\b",
    "d_apikeys": r"(?i)\b(api[_-]?key|x-api-key|access_token|bearer|client_secret)\b",
    "d_pii": r"(?i)\b(ssn|social_security|passport(?:_?no|_?number)?|national_id|driver_?licen[cs]e|tax_id|aadhaar|biometric)\b",
    "d_phi": r"(?i)\b(patient|diagnosis|medical_record|mrn|hipaa|icd[-_]?10|prescription|health_record|fhir)\b",
    "d_financial": r"(?i)\b(credit_?card|card_?number|cvv|iban|swift|account_number|routing_number|invoice|payment|stripe|ledger|pci)\b",
    "d_ip": r"(?i)\b(proprietary|trade secret|patent|roadmap|design_spec|tapeout|netlist|confidential)\b",
}
DATA_KEYS = [("d_personal", "Personal Data"), ("d_employee", "Employee Data"), ("d_enterprise", "Enterprise Data"),
             ("d_customer", "Customer Data"), ("d_source", "Source Code"), ("d_credentials", "Credentials"),
             ("d_apikeys", "API Keys"), ("d_pii", "PII"), ("d_phi", "PHI"), ("d_financial", "Financial Data"),
             ("d_ip", "Intellectual Property")]
SENSITIVE = {"PII", "PHI", "Financial Data", "Customer Data", "Employee Data", "Intellectual Property"}
DOC_SIG = {
    "prototype": r"(?i)\b(prototype|proof[- ]of[- ]concept|\bpoc\b|experimental|spike|hackathon|demo only|throwaway)\b",
    "saas": r"(?i)\b(saas|sign[- ]?up|subscription plan|pricing|self[- ]serve)\b",
}
PUBLISH = re.compile(r"(?i)(npm publish|yarn publish|pnpm publish|twine upload|pypa/gh-action-pypi-publish|poetry publish|uv publish|"
                     r"vsce publish|ovsx publish|dotnet nuget push|nuget push|cargo publish|mvn (?:-\S+ )*deploy|gradle\w* publish|"
                     r"docker push|helm push|gh release create|softprops/action-gh-release)")
INTERNAL_FEED = re.compile(r"(?i)(artifactory|jfrog|nexus|pkgs\.dev\.azure\.com|\.corp\b|\.internal\b|intranet|codeartifact|devpi)")
PUBLIC_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")
CONFIG_FILES = [".npmrc", "pip.conf", "pip.ini", ".pypirc", "nuget.config", "NuGet.Config", "settings.xml", ".yarnrc.yml"]
SCHEMA_EXT = (".sql", ".prisma", ".graphql", ".gql", ".proto", ".avsc")


def _rx(d: Dict[str, str]) -> Dict[str, re.Pattern]:
    return {k: re.compile(v) for k, v in d.items()}


CODE_RX, DOC_RX = _rx(CODE_SIG), _rx(DOC_SIG)


def signals(files: List[str], read: Callable[[str, int], str], code_files: List[str], doc_files: List[str],
            git: Callable[..., str], git_ok: bool) -> dict:
    """Collect raw evidence. `read(rel, limit)` returns text; `git(*args)` runs git in the repo."""
    hits: Dict[str, List[str]] = {k: [] for k in list(CODE_SIG) + list(DOC_SIG)}
    for rel in code_files + [f for f in files if f.endswith(SCHEMA_EXT) or "/workflows/" in f or f.endswith((".tf", ".bicep", ".yaml", ".yml"))]:
        text = read(rel, 200_000)
        for k, rx in CODE_RX.items():
            if len(hits[k]) < 5 and rx.search(text):
                hits[k].append(rel)
    for rel in doc_files[:20]:
        text = read(rel, 50_000)
        for k, rx in DOC_RX.items():
            if len(hits[k]) < 3 and rx.search(text):
                hits[k].append(rel)

    pkg = {}
    if "package.json" in files:
        import json
        try:
            pkg = json.loads(read("package.json", 500_000) or "{}")
        except ValueError:
            pkg = {}
    base = {f.rsplit("/", 1)[-1] for f in files}
    pyproject = read("pyproject.toml", 100_000) if "pyproject.toml" in files else ""
    cargo = read("Cargo.toml", 50_000) if "Cargo.toml" in files else ""
    csproj = [f for f in files if f.endswith(".csproj")][:3]
    nupkg = any("<PackageId>" in read(f, 50_000) or "<IsPackable>true" in read(f, 50_000) for f in csproj)

    marketplace = []
    if isinstance(pkg.get("engines"), dict) and "vscode" in pkg["engines"]:
        marketplace.append("package.json (VS Code extension)")
    if any(f.endswith("plugin.xml") and "<idea-plugin" in read(f, 20_000) for f in files if f.endswith("plugin.xml")):
        marketplace.append("plugin.xml (JetBrains plugin)")
    if "manifest.json" in files and '"manifest_version"' in read("manifest.json", 20_000):
        marketplace.append("manifest.json (browser extension)")
    if any(f.endswith("marketplace.json") for f in files):
        marketplace.append("marketplace.json")

    library = []
    if pkg and not pkg.get("private") and (pkg.get("main") or pkg.get("exports") or pkg.get("module") or pkg.get("types")):
        library.append("package.json main/exports")
    if re.search(r"(?m)^\[project\]", pyproject) or "setup.py" in base:
        library.append("pyproject [project] / setup.py")
    if re.search(r"(?m)^\[lib\]", cargo):
        library.append("Cargo.toml [lib]")
    if nupkg:
        library.append(".csproj PackageId")

    workflows = [f for f in files if f.startswith((".github/workflows/", ".gitlab-ci", "azure-pipelines", "Jenkinsfile")) or f in (".gitlab-ci.yml", "Jenkinsfile")]
    publish, internal_feed = [], []
    for f in workflows + [f for f in files if f.rsplit("/", 1)[-1] in CONFIG_FILES]:
        text = read(f, 100_000)
        if PUBLISH.search(text):
            publish.append(f)
        if INTERNAL_FEED.search(text):
            internal_feed.append(f)
    pc = pkg.get("publishConfig") or {}
    if isinstance(pc, dict) and pc.get("registry"):
        (internal_feed if INTERNAL_FEED.search(str(pc["registry"])) else publish).append("package.json publishConfig")

    remote = (git("config", "--get", "remote.origin.url") or "").strip() if git_ok else ""
    authors = set()
    if git_ok:
        authors = {a.strip().lower() for a in (git("log", "-n", "300", "--format=%ae") or "").splitlines() if a.strip()}

    return {"hits": hits, "marketplace": marketplace, "library": library, "publish": publish[:3], "internal_feed": internal_feed[:3],
            "package_private": bool(pkg.get("private")), "remote_host": _host(remote), "committers": len(authors)}


def _host(remote: str) -> str:
    m = re.search(r"(?:@|//)([^/:@]+)[:/]", remote or "")
    return m.group(1).lower() if m else ""


def _labels(cfg_val, allowed: List[str]) -> List[str]:
    if not cfg_val or cfg_val == "auto":
        return []
    vals = cfg_val if isinstance(cfg_val, list) else [v.strip() for v in str(cfg_val).split(",")]
    low = {a.lower(): a for a in allowed}
    return [low[v.lower()] for v in vals if v.lower() in low]


def derive(ctx: dict, cfg: dict) -> None:
    s = ctx.get("classification_signals") or {}
    h = s.get("hits", {})
    arts = set(ctx.get("artifact_types", []))
    scope = ctx.get("effective_scope", "internal-store")
    deploy = set(ctx.get("deployment", []))
    team = s.get("committers", 0) > 1
    public_host = s.get("remote_host", "") in PUBLIC_HOSTS

    # FR-102 exposure
    exp_ev: Dict[str, List[str]] = {}
    if not h.get("net_any") and not (arts & {"app", "mcp-server"}):
        exp_ev["Offline"] = ["no network libraries detected"]
    if h.get("bind_local") or (arts & {"script", "skill"} and not (arts & {"app"})):
        exp_ev["Local Only"] = h.get("bind_local") or ["CLI/script/skill artifact"]
    if h.get("internal_net"):
        exp_ev["Internal Network"] = h["internal_net"]
    if h.get("vpn"):
        exp_ev["VPN Access"] = h["vpn"]
    if h.get("bind_all") or deploy & {"container", "kubernetes"}:
        exp_ev["External Access"] = h.get("bind_all") or ["container/kubernetes deployment"]
    if h.get("api_routes") and (h.get("bind_all") or h.get("internet") or deploy & {"azure", "aws", "gcp", "kubernetes"}):
        exp_ev["Public API"] = h["api_routes"]
    if h.get("internet"):
        exp_ev["Internet Accessible"] = h["internet"]
    if h.get("multi_tenant") and "app" in arts:
        exp_ev["Multi-Tenant"] = h["multi_tenant"]
    forced = _labels(cfg.get("exposure_level"), EXPOSURE_LEVELS)
    if forced:
        exposure = {"value": forced[0], "signals": forced, "evidence": {"config": ["set in .securecode/config.json"]}, "source": "config"}
    else:
        levels = [l for l in EXPOSURE_LEVELS if l in exp_ev] or ["Local Only"]
        exposure = {"value": levels[-1], "signals": levels, "evidence": exp_ev, "source": "auto"}

    # FR-101 distribution
    dist: Dict[str, List[str]] = {}
    host = s.get("remote_host", "")
    if not host:
        dist["Local Device"] = ["no git remote"]
    elif public_host:
        dist["Team Repository" if team else "Private Repository"] = [f"remote {host}, {s.get('committers', 0)} committer(s)"]
    else:
        dist["Enterprise Repository"] = [f"remote {host}"]
    if s.get("internal_feed"):
        dist["Internal Package Feed"] = s["internal_feed"]
    if scope == "limited-partner":
        dist["Partner Distribution"] = ["consumption scope limited-partner"]
    if scope == "customer":
        dist["Customer Deployment"] = ["consumption scope customer"]
    if s.get("marketplace") and (s.get("publish") or scope in ("open-source", "customer")):
        dist["Public Marketplace"] = s["marketplace"] + s.get("publish", [])
    if s.get("publish") and not s.get("internal_feed") and not s.get("package_private") and s.get("library"):
        dist["Public Package Registry"] = s["publish"]
    if scope == "open-source" or (public_host and ctx.get("consumption_scope", {}).get("value") == "open-source"):
        dist["Public Source Repository"] = [f"open-source scope, remote {host or 'n/a'}"]
    forced = _labels(cfg.get("distribution_scope"), DISTRIBUTION_LEVELS)
    if forced:
        distribution = {"value": forced[-1], "signals": forced, "evidence": {"config": ["set in .securecode/config.json"]}, "source": "config"}
    else:
        levels = [l for l in DISTRIBUTION_LEVELS if l in dist]
        distribution = {"value": levels[-1], "signals": levels, "evidence": dist, "source": "auto"}

    # FR-103 data categories
    forced = _labels(cfg.get("data_categories"), DATA_CATEGORIES)
    if forced:
        data = {"categories": forced, "evidence": {"config": ["set in .securecode/config.json"]}, "source": "config"}
    else:
        ev = {label: h[k][:3] for k, label in DATA_KEYS if h.get(k)}
        data = {"categories": [l for _, l in DATA_KEYS if l in ev] or ["No Sensitive Data"], "evidence": ev, "source": "auto"}

    # FR-100 usage
    use: Dict[str, List[str]] = {}
    only_script = arts <= {"script"}
    if scope == "internal-proto":
        if h.get("prototype"):
            use["Prototype / Experimental"] = h["prototype"]
        if only_script and h.get("scheduler"):
            use["Personal Automation"] = h["scheduler"]
        elif only_script and not team:
            use["Personal Script"] = ["script artifact, single committer"]
        if team or arts & {"app", "agent", "mcp-server"}:
            use["Internal Team Tool"] = [f"{s.get('committers', 0)} committers" if team else "app/agent artifact"]
    if scope == "internal-store":
        if "agent" in arts or "mcp-server" in arts:
            use["Shared Enterprise Agent"] = ctx.get("evidence", {}).get("artifact:agent") or ["agent artifact"]
        use["Enterprise Internal Solution"] = ctx["consumption_scope"].get("evidence", [])[:1] or ["internal-store scope"]
    if scope == "limited-partner":
        use["Partner Distribution"] = ["consumption scope limited-partner"]
    if scope == "customer" and "app" in arts:
        use["Customer-Facing Application"] = ["customer scope app"]
    multi_internet = {"Multi-Tenant", "Internet Accessible"} <= set(exposure["signals"])
    if (multi_internet and scope in ("customer", "open-source")) or (h.get("saas") and "app" in arts and scope == "customer"):
        use["Public SaaS"] = (h.get("saas") or []) + exposure["evidence"].get("Multi-Tenant", [])
    if s.get("marketplace"):
        use["Marketplace Extension"] = s["marketplace"]
    if scope == "open-source":
        use["Open Source Project"] = ctx["consumption_scope"].get("evidence", [])[:1]
    if s.get("library"):
        use["SDK / Library"] = s["library"]
    if "mcp-server" in arts:
        use["MCP Server"] = ctx.get("evidence", {}).get("artifact:mcp-server", [])
    if "skill" in arts:
        use["AI Skill Pack"] = ctx.get("evidence", {}).get("artifact:skill", [])
    if "agent" in arts and s.get("library"):
        use["Agent Framework"] = s["library"]
    forced = _labels(cfg.get("usage_classification"), USAGE_LABELS)
    if forced:
        usage = {"value": forced[0], "labels": forced, "evidence": {"config": ["set in .securecode/config.json"]}, "source": "config"}
    else:
        labels = [l for l in USAGE_LABELS if l in use] or (["Personal Script"] if only_script else ["Internal Team Tool"])
        usage = {"value": labels[0], "labels": labels, "evidence": use, "source": "auto"}

    ctx["usage_classification"] = usage
    ctx["distribution_scope"] = distribution
    ctx["exposure_level"] = exposure
    ctx["data_categories"] = data
    ctx["risk_tier"] = security_tier(ctx, cfg)


def security_tier(ctx: dict, cfg: dict) -> dict:
    """FR-200. Highest tier any signal justifies; every step is recorded as a reason."""
    reasons: List[str] = []
    scope = ctx.get("effective_scope", "internal-store")
    arts = set(ctx.get("artifact_types", []))
    usage = set(ctx["usage_classification"]["labels"])
    dist = set(ctx["distribution_scope"]["signals"])
    exp = set(ctx["exposure_level"]["signals"])
    data = set(ctx["data_categories"]["categories"])
    autonomy = (ctx.get("autonomy_tier") or {}).get("detected", 0)

    tier = 1
    def bump(t: int, why: str):
        nonlocal tier
        if t > tier:
            tier = t
            reasons.append(f"T{t}: {why}")

    if usage & {"Internal Team Tool"} or ("Team Repository" in dist) or arts & {"app"}:
        bump(2, "team tool / shared repository / app")
    if scope == "internal-proto" and arts & {"agent", "mcp-server"}:
        bump(2, "internal AI agent or MCP server")
        if autonomy >= 3:
            bump(3, f"agent autonomy tier {autonomy} (write tools, no approval gate)")
    if scope == "internal-store":
        bump(3, "enterprise shared (internal-store scope)")
    if scope in ("limited-partner", "customer") or usage & {"Customer-Facing Application", "Partner Distribution"}:
        bump(4, f"{scope} distribution")
    if dist & {"Public Marketplace", "Public Package Registry", "Public Source Repository"} or usage & {"Public SaaS", "Marketplace Extension", "Open Source Project"} \
            or scope == "open-source" or ("mcp-server" in arts and dist & {"Public Package Registry", "Public Marketplace"}):
        bump(5, "public marketplace / registry / SaaS / open source")
    if exp & {"Internet Accessible", "Multi-Tenant"}:
        bump(4, "internet-accessible or multi-tenant exposure")
    elif exp & {"External Access", "Public API"}:
        bump(3, "externally reachable service")
    if data & {"PHI", "PII", "Financial Data"} and tier < 3:
        bump(tier + 1, f"sensitive data: {', '.join(sorted(data & {'PHI', 'PII', 'Financial Data'}))}")
    if not reasons:
        reasons.append("T1: personal script / local automation")
    source = "auto"
    if str(cfg.get("security_tier", "auto")).isdigit():
        forced = max(1, min(5, int(cfg["security_tier"])))
        reasons.append(f"T{forced}: set in .securecode/config.json (auto was T{tier})")
        tier, source = forced, "config"
    return {"tier": tier, "label": TIER_LABELS[tier], "reasons": reasons, "source": source}
