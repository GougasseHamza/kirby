from __future__ import annotations

import json
import subprocess
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class MCPServerConfig:
    name: str
    command: list[str]
    cwd: str | None = None


class MCPError(RuntimeError):
    pass


class MCPClient:
    """Minimal JSON-RPC MCP client over stdio."""

    def __init__(self, config: MCPServerConfig, autostart: bool = True) -> None:
        self.config = config
        self._proc: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        if autostart:
            self.start()

    def start(self) -> None:
        if self._proc is not None:
            return
        self._proc = subprocess.Popen(
            self.config.command,
            cwd=self.config.cwd,
            text=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=1,
        )

    def stop(self) -> None:
        if self._proc is None:
            return
        if self._proc.stdin is not None:
            self._proc.stdin.close()
        if self._proc.stdout is not None:
            self._proc.stdout.close()
        if self._proc.stderr is not None:
            self._proc.stderr.close()
        self._proc.terminate()
        self._proc.wait(timeout=3)
        self._proc = None

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise MCPError("MCP process is not running")

        req_id = str(uuid.uuid4())
        request = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        }

        with self._lock:
            self._proc.stdin.write(json.dumps(request) + "\n")
            self._proc.stdin.flush()
            line = self._proc.stdout.readline()

        if not line:
            raise MCPError(f"No response from MCP server '{self.config.name}'")

        payload = json.loads(line)
        if "error" in payload:
            raise MCPError(str(payload["error"]))
        return payload.get("result") or {}


def load_server_configs(path: str | Path) -> list[MCPServerConfig]:
    file_path = Path(path)
    if not file_path.exists():
        return []
    with file_path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)

    configs: list[MCPServerConfig] = []
    for item in raw.get("servers", []):
        if not isinstance(item, dict):
            continue
        command = item.get("command") or []
        if not command:
            continue
        configs.append(
            MCPServerConfig(
                name=str(item.get("name") or "unnamed"),
                command=[str(part) for part in command],
                cwd=item.get("cwd"),
            )
        )
    return configs
