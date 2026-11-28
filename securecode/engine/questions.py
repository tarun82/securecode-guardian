"""In-chat picker contracts the IDE agent (or VS Code extension) must show in the same conversation.

Agents must emit these and WAIT for the answer in this chat. Never tell the user to open another chat."""
from __future__ import annotations

import json

SCOPE_QUESTION = {
    "type": "single_select",
    "id": "consumption_scope",
    "question": "Where will this be used?",
    "options": [
        {"id": "internal-proto", "label": "Internal Prototype", "description": "Just me or my team"},
        {"id": "internal-store", "label": "Internal Store", "description": "Shared internally in the company"},
        {"id": "limited-partner", "label": "Limited Partner", "description": "Shared with external partners"},
        {"id": "customer", "label": "Customer", "description": "Customer-facing"},
        {"id": "open-source", "label": "Open Source", "description": "Publicly available"},
    ],
}

# Shown when the user asks for a security review without naming a target.
FOCUS_QUESTION = {
    "type": "single_select",
    "id": "scan_focus",
    "question": "What do you want to check?",
    "options": [
        {"id": "changed", "label": "My changes (full checks)", "description": "Changed files, all checks for this project's tier",
         "run": "scan --changed --brief"},
        {"id": "secrets", "label": "Secrets & credentials only", "description": "Hard-coded keys, tokens, passwords",
         "run": "scan --changed --only secrets --brief"},
        {"id": "api", "label": "APIs & web security", "description": "SSRF, API auth, injection, OWASP-style web issues",
         "run": "scan --changed --only api web injection --brief"},
        {"id": "auth", "label": "Authentication & authorization", "description": "Login, JWT, RBAC, access control",
         "run": "scan --changed --only auth --brief"},
        {"id": "deps", "label": "Dependencies & licences", "description": "Typosquats, malware, pinning, licence policy",
         "run": "scan --changed --only deps license --brief"},
        {"id": "mcp", "label": "MCP / agent tools", "description": "MCP servers, tool permissions, prompt injection",
         "run": "scan --changed --only mcp agent prompt-injection --brief"},
        {"id": "extensions", "label": "Installed IDE extensions", "description": "Permissions, data flows, publisher trust",
         "run": "extensions"},
        {"id": "all", "label": "Whole project (full audit)", "description": "Every file; use before sharing with a partner",
         "run": "scan --all --brief"},
    ],
}


def as_json(question: dict) -> str:
    return json.dumps(question, indent=2)


def brief_block(question: dict) -> str:
    """Markdown block the agent reads: use AskQuestion when available, otherwise this picker in-chat."""
    return (
        "ASK USER IN THIS CHAT (do not open another chat; wait for the answer):\n"
        "Use your IDE's AskQuestion / picker if you have one; otherwise show the options and wait.\n"
        "```json\n" + as_json(question) + "\n```\n"
    )
