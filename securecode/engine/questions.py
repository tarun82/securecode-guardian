"""In-chat picker contracts the IDE agent (or VS Code extension) must show in the same conversation.

Agents must call AskQuestion / AskUserQuestion and WAIT. Never paste option menus as plain chat text."""
from __future__ import annotations

import json

SCOPE_QUESTION = {
    "type": "single_select",
    "id": "consumption_scope",
    "question": "Where will this be used?",
    "options": [
        {"id": "internal-proto", "label": "Internal Prototype — just me or my team",
         "description": "Just me or my team"},
        {"id": "internal-store", "label": "Internal Store — shared internally",
         "description": "Shared internally in the company"},
        {"id": "limited-partner", "label": "Limited Partner — external partners",
         "description": "Shared with external partners"},
        {"id": "customer", "label": "Customer — customer-facing",
         "description": "Customer-facing"},
        {"id": "open-source", "label": "Open Source — publicly available",
         "description": "Publicly available"},
    ],
}

# Shown when the user asks for a security review without naming a target.
FOCUS_QUESTION = {
    "type": "single_select",
    "id": "scan_focus",
    "question": "What do you want to check?",
    "options": [
        {"id": "changed", "label": "My changes (full checks)",
         "run": "scan --changed --brief"},
        {"id": "secrets", "label": "Secrets & credentials only",
         "run": "scan --changed --only secrets --brief"},
        {"id": "api", "label": "APIs & web security",
         "run": "scan --changed --only api web injection --brief"},
        {"id": "auth", "label": "Authentication & authorization",
         "run": "scan --changed --only auth --brief"},
        {"id": "deps", "label": "Dependencies & licences",
         "run": "scan --changed --only deps license --brief"},
        {"id": "mcp", "label": "MCP / agent tools",
         "run": "scan --changed --only mcp agent prompt-injection --brief"},
        {"id": "extensions", "label": "Installed IDE extensions",
         "run": "extensions"},
        {"id": "all", "label": "Whole project (full audit)",
         "run": "scan --all --brief"},
    ],
}


def ask_question_args(question: dict, title: str = "SecureCode Guardian") -> dict:
    """Cursor AskQuestion / ask_question tool arguments (picker UI)."""
    return {
        "title": title,
        "questions": [{
            "id": question["id"],
            "prompt": question["question"],
            "allowMultiple": False,
            "options": [{"id": o["id"], "label": o["label"]} for o in question["options"]],
        }],
    }


def as_json(question: dict) -> str:
    return json.dumps(ask_question_args(question), indent=2)


def brief_block(question: dict) -> str:
    """Markdown block for the brief: call AskQuestion with this payload; never paste a chat menu."""
    return (
        "ASK USER IN THIS CHAT via the AskQuestion tool (do not open another chat; do not paste options as text).\n"
        "Call AskQuestion with these arguments, then wait for the picker result:\n"
        "```json\n" + as_json(question) + "\n```\n"
    )
