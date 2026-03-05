from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class AccessibilityNode:
    role: str
    name: str | None = None
    ref: str | None = None
    children: list["AccessibilityNode"] = field(default_factory=list)


class AccessibilityTreeParser:
    """Normalizes accessibility tree snapshots to compact nodes."""

    def from_snapshot(self, raw: dict[str, Any]) -> AccessibilityNode:
        def convert(node: dict[str, Any]) -> AccessibilityNode:
            return AccessibilityNode(
                role=str(node.get("role", "unknown")),
                name=node.get("name"),
                ref=node.get("ref") or node.get("nodeId"),
                children=[convert(child) for child in node.get("children") or []],
            )

        return convert(raw)
