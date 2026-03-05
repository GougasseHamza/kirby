from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from webhunter.mcp.client import MCPError
from webhunter.mcp.tool_registry import ToolRegistry


@dataclass(slots=True)
class FuzzForgeExecution:
    module: str
    status: str
    output: dict[str, Any]


class FuzzForgeBridge:
    """Convenience wrapper around a ToolRegistry for FuzzForge-like modules."""

    def __init__(self, registry: ToolRegistry, server_name: str = "fuzzforge") -> None:
        self.registry = registry
        self.server_name = server_name

    def list_modules(self) -> list[str]:
        modules = []
        for tool in self.registry.discover():
            if tool.server_name == self.server_name:
                modules.append(tool.name)
        return sorted(modules)

    def execute_module(self, module: str, arguments: dict[str, Any]) -> FuzzForgeExecution:
        try:
            output = self.registry.call(self.server_name, module, arguments)
            return FuzzForgeExecution(module=module, status="ok", output=output)
        except MCPError as exc:
            return FuzzForgeExecution(module=module, status="error", output={"error": str(exc)})
