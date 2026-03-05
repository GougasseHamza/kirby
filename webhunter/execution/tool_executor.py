from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from webhunter.knowledge.wordlist_catalog import WordlistCatalog
from webhunter.mcp.client import MCPClient, MCPError, load_server_configs
from webhunter.mcp.fuzzforge_bridge import FuzzForgeBridge
from webhunter.models import RequestTrace, ResponseTrace
from webhunter.mcp.tool_registry import ToolRegistry
from webhunter.perception.browser_manager import BrowserManager
from webhunter.perception.http_client import HttpClient
from webhunter.perception.local_proxy import LocalProxyServer
from webhunter.perception.request_workbench import ReplayOverride, RequestWorkbench
from webhunter.perception.traffic_capture import TrafficCapture
from webhunter.reporting.screenshot_manager import ScreenshotManager
from webhunter.validation.evidence_collector import EvidenceCollector


@dataclass(slots=True)
class ToolExecutionResult:
    name: str
    kind: str
    status: str
    output: dict[str, Any]


class ToolExecutor:
    def __init__(
        self,
        *,
        capture: TrafficCapture | None = None,
        http_client: HttpClient | None = None,
        browser: BrowserManager | None = None,
        screenshot_manager: ScreenshotManager | None = None,
        evidence_collector: EvidenceCollector | None = None,
        project_root: str | Path | None = None,
    ) -> None:
        self.logger = logging.getLogger("webhunter.tools")
        self.capture = capture or TrafficCapture()
        self.http_client = http_client or HttpClient(capture=self.capture)
        self.browser = browser or BrowserManager()
        self.screenshot_manager = screenshot_manager or ScreenshotManager()
        self.evidence_collector = evidence_collector or EvidenceCollector()
        self.project_root = Path(project_root) if project_root else Path(__file__).resolve().parents[1]

    def execute_native_plan(self, tool_names: list[str], hints: dict[str, Any] | None = None) -> list[ToolExecutionResult]:
        hints = hints or {}
        results: list[ToolExecutionResult] = []
        for name in tool_names:
            self.logger.info("native tool start name=%s", name)
            executor = getattr(self, f"_native_{name}", None)
            if executor is None:
                self.logger.warning("native tool unavailable name=%s", name)
                results.append(
                    ToolExecutionResult(
                        name=name,
                        kind="native",
                        status="unavailable",
                        output={"error": f"Unknown native tool '{name}'"},
                    )
                )
                continue
            try:
                output = executor(hints)
                self.logger.info("native tool finish name=%s status=ok", name)
                results.append(ToolExecutionResult(name=name, kind="native", status="ok", output=output))
            except Exception as exc:  # pragma: no cover - defensive
                self.logger.warning("native tool finish name=%s status=error error=%s", name, exc)
                results.append(ToolExecutionResult(name=name, kind="native", status="error", output={"error": str(exc)}))
        return results

    def execute_mcp_modules(self, modules: list[str], hints: dict[str, Any] | None = None) -> list[ToolExecutionResult]:
        hints = hints or {}
        if not modules:
            return []

        config_path = self.project_root / "config" / "mcp_servers.json"
        server_configs = load_server_configs(config_path)
        clients: dict[str, MCPClient] = {}
        try:
            for config in server_configs:
                try:
                    clients[config.name] = MCPClient(config, autostart=True)
                except OSError as exc:
                    return [
                        ToolExecutionResult(
                            name=module,
                            kind="mcp",
                            status="error",
                            output={"error": f"Failed to start MCP server '{config.name}': {exc}"},
                        )
                        for module in modules
                    ]

            registry = ToolRegistry(clients)
            bridge = FuzzForgeBridge(registry)
            available = set(bridge.list_modules())
            results: list[ToolExecutionResult] = []
            for module in modules:
                self.logger.info("mcp module start name=%s", module)
                if module not in available:
                    self.logger.warning("mcp module unavailable name=%s", module)
                    results.append(
                        ToolExecutionResult(
                            name=module,
                            kind="mcp",
                            status="unavailable",
                            output={"available_modules": sorted(available)},
                        )
                    )
                    continue
                execution = bridge.execute_module(module, hints.get("module_arguments", {}).get(module, {}))
                self.logger.info("mcp module finish name=%s status=%s", module, execution.status)
                results.append(
                    ToolExecutionResult(
                        name=module,
                        kind="mcp",
                        status=execution.status,
                        output=execution.output,
                    )
                )
            return results
        finally:
            for client in clients.values():
                try:
                    client.stop()
                except Exception:
                    continue

    def _native_wordlist_catalog(self, hints: dict[str, Any]) -> dict[str, Any]:
        catalog = WordlistCatalog(str(hints.get("wordlist_root") or "/usr/share/wordlists"))
        categories = hints.get("wordlist_categories") or ["common_paths", "api_endpoints", "parameter_names", "subdomains", "xss", "sqli"]
        return {
            "inventory": catalog.inventory([str(item) for item in categories]),
            "samples": {str(category): catalog.sample(str(category), limit=5) for category in categories},
        }

    def _native_http_client(self, hints: dict[str, Any]) -> dict[str, Any]:
        return {
            "timeout_seconds": self.http_client.timeout_seconds,
            "proxy_url": self.http_client.proxy_url,
            "supports": ["query_params", "form_body", "json_body", "custom_headers"],
        }

    def _native_http_request(self, hints: dict[str, Any]) -> dict[str, Any]:
        url = str(hints.get("url") or "")
        if not url:
            raise ValueError("http_request requires a url")
        session_name = str(hints.get("capture_session") or "")
        if session_name:
            self.capture.activate(session_name)
        result = self.http_client.request(
            method=str(hints.get("method") or "GET"),
            url=url,
            headers=self._as_dict(hints.get("headers")),
            params=self._as_dict(hints.get("params")),
            body=hints.get("body"),
        )
        return {
            "request": self._serialize_request(result.request),
            "response": self._serialize_response(result.response),
            "capture": self.capture.summary(session_name or "default"),
        }

    def _native_request_workbench(self, hints: dict[str, Any]) -> dict[str, Any]:
        workbench = RequestWorkbench(self.http_client)
        session = workbench.new_session("tool-plan")
        return {
            "supports": ["replay", "diff", "queued_repeater"],
            "session_name": session.name,
        }

    def _native_request_replay(self, hints: dict[str, Any]) -> dict[str, Any]:
        trace_payload = hints.get("trace")
        if not isinstance(trace_payload, dict):
            raise ValueError("request_replay requires a trace object")
        session_name = str(hints.get("capture_session") or "")
        if session_name:
            self.capture.activate(session_name)
        workbench = RequestWorkbench(self.http_client)
        trace = self._request_trace_from_dict(trace_payload)
        override = self._override_from_dict(hints.get("override"))
        result = workbench.replay(trace, override)
        output: dict[str, Any] = {
            "request": self._serialize_request(result.request),
            "response": self._serialize_response(result.response),
            "capture": self.capture.summary(session_name or "default"),
        }
        baseline_trace_payload = hints.get("baseline_trace")
        if isinstance(baseline_trace_payload, dict):
            baseline_trace = self._request_trace_from_dict(baseline_trace_payload)
            baseline_result = workbench.replay(baseline_trace)
            diff = workbench.diff(
                baseline_result.response,
                result.response,
                markers=[str(item) for item in (hints.get("markers") or [])],
            )
            output["baseline_response"] = self._serialize_response(baseline_result.response)
            output["diff"] = {
                "status_changed": diff.status_changed,
                "body_changed": diff.body_changed,
                "body_length_delta": diff.body_length_delta,
                "elapsed_ms_delta": diff.elapsed_ms_delta,
                "similarity": diff.similarity,
                "added_headers": diff.added_headers,
                "removed_headers": diff.removed_headers,
                "changed_headers": diff.changed_headers,
                "new_reflections": diff.new_reflections,
                "notes": diff.notes,
            }
        return output

    def _native_traffic_capture(self, hints: dict[str, Any]) -> dict[str, Any]:
        session_name = str(hints.get("capture_session") or "default")
        self.capture.use_session(session_name)
        return self.capture.summary(session_name)

    def _native_local_proxy(self, hints: dict[str, Any]) -> dict[str, Any]:
        proxy = LocalProxyServer(
            capture=self.capture,
            host=str(hints.get("proxy_host") or "127.0.0.1"),
            port=int(hints.get("proxy_port") or 0),
        )
        return {
            "host": proxy.host,
            "port": proxy.port,
            "supports": ["http_forwarding", "connect_tunneling"],
        }

    def _native_browser_manager(self, hints: dict[str, Any]) -> dict[str, Any]:
        return {
            "chromium_available": bool(self.browser.binary),
            "binary": self.browser.binary or "",
            "supports": ["dump_dom", "screenshot", "accessibility_snapshot"] if self.browser.binary else [],
        }

    def _native_screenshot_manager(self, hints: dict[str, Any]) -> dict[str, Any]:
        finding_id = str(hints.get("finding_id") or "preview")
        return {"reserved_path": str(self.screenshot_manager.reserve_path(finding_id))}

    def _native_evidence_collector(self, hints: dict[str, Any]) -> dict[str, Any]:
        return {"output_dir": str(self.evidence_collector.output_dir)}

    @staticmethod
    def _as_dict(value: Any) -> dict[str, Any]:
        return dict(value) if isinstance(value, dict) else {}

    @staticmethod
    def _serialize_request(trace: RequestTrace) -> dict[str, Any]:
        return {
            "method": trace.method,
            "url": trace.url,
            "headers": trace.headers,
            "body": trace.body,
            "timestamp": trace.timestamp,
        }

    @staticmethod
    def _serialize_response(trace: ResponseTrace) -> dict[str, Any]:
        return {
            "status_code": trace.status_code,
            "headers": trace.headers,
            "body": trace.body,
            "elapsed_ms": trace.elapsed_ms,
            "timestamp": trace.timestamp,
        }

    @staticmethod
    def _request_trace_from_dict(payload: dict[str, Any]) -> RequestTrace:
        return RequestTrace(
            method=str(payload.get("method") or "GET"),
            url=str(payload.get("url") or ""),
            headers={str(key): str(value) for key, value in dict(payload.get("headers") or {}).items()},
            body=None if payload.get("body") is None else str(payload.get("body")),
        )

    @staticmethod
    def _override_from_dict(payload: Any) -> ReplayOverride:
        if not isinstance(payload, dict):
            return ReplayOverride()
        return ReplayOverride(
            method=str(payload.get("method")) if payload.get("method") else None,
            url=str(payload.get("url")) if payload.get("url") else None,
            headers={str(key): str(value) for key, value in dict(payload.get("headers") or {}).items()},
            params=dict(payload.get("params") or {}),
            body_fields=dict(payload.get("body_fields") or {}),
            json_fields=dict(payload.get("json_fields") or {}),
            body=payload.get("body"),
        )
