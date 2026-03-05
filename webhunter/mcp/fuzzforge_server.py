from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any

from webhunter.execution.tool_executor import ToolExecutor


@dataclass(frozen=True, slots=True)
class MCPToolSpec:
    name: str
    native_name: str
    description: str
    preferred_when: str


class FuzzForgeMCPServer:
    TOOL_SPECS: tuple[MCPToolSpec, ...] = (
        MCPToolSpec(
            "http-client-mcp",
            "http_client",
            "Expose raw HTTP client capabilities and proxy state.",
            "The coordinator needs capability discovery without sending traffic.",
        ),
        MCPToolSpec(
            "http-request-mcp",
            "http_request",
            "Send a concrete HTTP request through the MCP boundary and return request/response traces.",
            "The coordinator wants isolated request execution or a server-mediated HTTP action.",
        ),
        MCPToolSpec(
            "request-workbench-mcp",
            "request_workbench",
            "Expose replay, diff, and repeater-style request queue capabilities.",
            "The coordinator needs replay/diff capabilities but not an immediate replay.",
        ),
        MCPToolSpec(
            "request-replay-mcp",
            "request_replay",
            "Replay a captured request with optional overrides and optional baseline diff.",
            "A solver already has a request trace and wants MCP-mediated replay or diffing.",
        ),
        MCPToolSpec(
            "traffic-capture-mcp",
            "traffic_capture",
            "Inspect or initialize capture sessions for requests and responses.",
            "The coordinator wants session-level traffic context from prior MCP actions.",
        ),
        MCPToolSpec(
            "local-proxy-mcp",
            "local_proxy",
            "Expose local proxy listener capabilities and bind configuration.",
            "A solver needs to know whether proxy mediation is available before probing.",
        ),
        MCPToolSpec(
            "browser-manager-mcp",
            "browser_manager",
            "Report browser automation and screenshot capabilities.",
            "The coordinator needs browser capability discovery before assigning visual checks.",
        ),
        MCPToolSpec(
            "screenshot-manager-mcp",
            "screenshot_manager",
            "Reserve screenshot paths for browser capture.",
            "The solver wants MCP-mediated artifact reservation before browser capture.",
        ),
        MCPToolSpec(
            "wordlist-catalog-mcp",
            "wordlist_catalog",
            "Inventory available system and repo wordlists.",
            "The coordinator wants server-mediated wordlist discovery or payload inventory.",
        ),
        MCPToolSpec(
            "evidence-collector-mcp",
            "evidence_collector",
            "Expose evidence storage location for captured artifacts.",
            "The coordinator wants to persist or reference output paths via MCP.",
        ),
    )

    def __init__(self) -> None:
        self.executor = ToolExecutor()
        self.tool_map = {spec.name: spec for spec in self.TOOL_SPECS}

    def run(self) -> int:
        for line in sys.stdin:
            payload = line.strip()
            if not payload:
                continue
            try:
                request = json.loads(payload)
                response = self.handle(request)
            except Exception as exc:  # pragma: no cover - defensive server boundary
                response = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"message": str(exc)},
                }
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
        return 0

    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": spec.name,
                            "description": spec.description,
                            "inputSchema": {
                                "type": "object",
                                "additionalProperties": True,
                                "properties": {
                                    "preferred_when": {"type": "string"},
                                },
                            },
                            "annotations": {"preferred_when": spec.preferred_when},
                        }
                        for spec in self.TOOL_SPECS
                    ]
                },
            }

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            arguments = params.get("arguments") or {}
            if tool_name not in self.tool_map:
                return self._error(req_id, f"Unknown tool '{tool_name}'")
            spec = self.tool_map[tool_name]
            result = self.executor.execute_native_plan([spec.native_name], self._normalize_arguments(arguments))
            item = result[0]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "name": item.name,
                    "status": item.status,
                    "output": item.output,
                    "preferred_when": spec.preferred_when,
                },
            }

        return self._error(req_id, f"Unsupported method '{method}'")

    def _normalize_arguments(self, arguments: Any) -> dict[str, Any]:
        if isinstance(arguments, dict):
            return dict(arguments)
        return {}

    def _error(self, req_id: Any, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"message": message},
        }


def main() -> int:
    return FuzzForgeMCPServer().run()


if __name__ == "__main__":
    raise SystemExit(main())
