from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from webhunter.mcp.client import MCPClient, MCPError


@dataclass(slots=True)
class ToolDefinition:
    server_name: str
    name: str
    description: str
    input_schema: dict[str, Any]


class ToolRegistry:
    def __init__(self, clients: dict[str, MCPClient] | None = None) -> None:
        self.clients = clients or {}

    def discover(self) -> list[ToolDefinition]:
        tools: list[ToolDefinition] = []
        for server_name, client in self.clients.items():
            try:
                result = client.request("tools/list")
            except MCPError:
                continue
            for item in result.get("tools", []):
                tools.append(
                    ToolDefinition(
                        server_name=server_name,
                        name=str(item.get("name") or ""),
                        description=str(item.get("description") or ""),
                        input_schema=dict(item.get("inputSchema") or {}),
                    )
                )
        return tools

    def call(self, server_name: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        client = self.clients.get(server_name)
        if client is None:
            raise MCPError(f"Unknown MCP server: {server_name}")
        return client.request("tools/call", {"name": tool_name, "arguments": arguments})
