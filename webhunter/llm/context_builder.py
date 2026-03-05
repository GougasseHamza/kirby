from __future__ import annotations

import os
from pathlib import Path

from webhunter.knowledge.wordlist_catalog import WordlistCatalog
from webhunter.mcp.client import load_server_configs
from webhunter.mcp.fuzzforge_server import FuzzForgeMCPServer
from webhunter.perception.browser_manager import BrowserManager


class PromptContextBuilder:
    def __init__(self, project_root: str | Path | None = None) -> None:
        self.project_root = Path(project_root) if project_root else Path(__file__).resolve().parents[1]

    def environment_context(self, hints: dict | None = None) -> dict[str, object]:
        hints = hints or {}
        wordlist_root = str(hints.get("wordlist_root") or "/usr/share/wordlists")
        wordlists = WordlistCatalog(wordlist_root)
        browser = BrowserManager()
        return {
            "cwd": str(Path.cwd()),
            "project_root": str(self.project_root),
            "wordlist_root": wordlist_root,
            "wordlists": wordlists.inventory(["common_paths", "api_endpoints", "parameter_names", "xss", "sqli", "path_traversal"]),
            "chromium_available": bool(browser.binary),
            "active_http_probing": bool(hints.get("active_http_probing") or False),
            "browser_capture": bool(hints.get("browser_capture") or False),
            "proxy_listener": bool(hints.get("proxy_listener") or False),
            "request_scheme": str(hints.get("request_scheme") or "https"),
        }

    def tool_inventory(self) -> dict[str, object]:
        mcp_config_path = self.project_root / "config" / "mcp_servers.json"
        servers = load_server_configs(mcp_config_path)
        native_tools = [
            {
                "name": "http_client",
                "description": "Raw HTTP requests with query/body/header control",
                "prefer_mcp_module": "http-request-mcp",
            },
            {
                "name": "request_workbench",
                "description": "Replay, diff, and repeater-style request queue",
                "prefer_mcp_module": "request-replay-mcp",
            },
            {"name": "traffic_capture", "description": "Session-based request/response capture", "prefer_mcp_module": "traffic-capture-mcp"},
            {"name": "local_proxy", "description": "Local HTTP proxy listener with CONNECT tunneling", "prefer_mcp_module": "local-proxy-mcp"},
            {"name": "browser_manager", "description": "Chromium headless DOM dump and screenshot capture", "prefer_mcp_module": "browser-manager-mcp"},
            {"name": "screenshot_manager", "description": "Screenshot path reservation and browser capture", "prefer_mcp_module": "screenshot-manager-mcp"},
            {"name": "vision_analyzer", "description": "Lightweight screenshot inspection and dimensions"},
            {"name": "wordlist_catalog", "description": "System and repo wordlist discovery", "prefer_mcp_module": "wordlist-catalog-mcp"},
            {"name": "evidence_collector", "description": "Persist request/response pairs and diffs", "prefer_mcp_module": "evidence-collector-mcp"},
        ]
        return {
            "native_tools": native_tools,
            "mcp_modules": [
                {
                    "name": spec.name,
                    "description": spec.description,
                    "preferred_when": spec.preferred_when,
                }
                for spec in FuzzForgeMCPServer.TOOL_SPECS
            ],
            "configured_mcp_servers": [
                {"name": server.name, "command": server.command, "cwd": server.cwd}
                for server in servers
            ],
            "env_flags": {
                "WEBHUNTER_LLM_BASE_URL": bool(os.getenv("WEBHUNTER_LLM_BASE_URL")),
                "WEBHUNTER_LLM_MODEL": bool(os.getenv("WEBHUNTER_LLM_MODEL")),
                "WEBHUNTER_LLM_API_KEY": bool(os.getenv("WEBHUNTER_LLM_API_KEY")),
            },
            "selection_policy": [
                "Prefer MCP modules when the action should be isolated behind the server boundary or explicitly orchestrated as a tool call.",
                "Prefer native tools for lightweight local introspection when no mediated execution is needed.",
            ],
        }
