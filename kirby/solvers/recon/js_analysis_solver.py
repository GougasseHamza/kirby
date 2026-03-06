from __future__ import annotations

import ast
from urllib.parse import urlsplit

from kirby.models import ActionResult, SolverTask
from kirby.perception.js_analyzer import JSAnalyzer
from kirby.solvers.base_solver import BaseSolver, SolverState


class JSAnalysisSolver(BaseSolver):
    def __init__(self, limiter) -> None:
        super().__init__("js_analysis", limiter, max_iterations=2)
        self.analyzer = JSAnalyzer()

    def observe(self, task: SolverTask, state: SolverState) -> str:
        return "Extracting endpoint patterns from JavaScript sources"

    def hypothesize(self, task: SolverTask, state: SolverState) -> str:
        return "Client-side source often reveals hidden API routes"

    def decide_action(self, task: SolverTask, state: SolverState, hypothesis: str) -> dict:
        return {"action": "extract_js_endpoints"}

    def act(self, task: SolverTask, state: SolverState, action: dict) -> ActionResult:
        js_sources = task.hints.get("js_sources") or []
        prompt_bundle = self.prompt_bundle(task, {"js_source_count": len(js_sources)})
        guidance = self.request_guidance(task, {"js_source_count": len(js_sources)}) or {}
        tool_results = self.execute_tool_plan(task, {"js_source_count": len(js_sources)})
        endpoints: set[str] = set()
        profiles = []
        for source in js_sources:
            endpoints.update(self.analyzer.extract_endpoints(str(source)))
            profiles.extend(self.analyzer.extract_endpoint_profiles(str(source)))
        for item in guidance.get("queries") or []:
            if candidate := self._guided_endpoint(item):
                endpoints.add(candidate)
        state.context["endpoints"] = sorted(endpoints)
        state.context["endpoint_profiles"] = [
            {
                "endpoint": profile.endpoint,
                "method": profile.method,
                "params": profile.params,
                "context": profile.context,
            }
            for profile in profiles
        ]
        state.context["prompt_bundle"] = prompt_bundle
        state.context["solver_guidance"] = guidance
        state.context["tool_results"] = tool_results
        state.context["completed"] = True
        return ActionResult(
            success=True,
            summary=f"Extracted {len(endpoints)} endpoints from JavaScript",
            data={"endpoints": sorted(endpoints)},
            progress_made=bool(endpoints),
        )

    def analyze(self, task: SolverTask, state: SolverState, action_result: ActionResult) -> None:
        state.observations.append(action_result.summary)

    def is_confirmed(self, task: SolverTask, state: SolverState) -> bool:
        return bool(state.context.get("completed"))

    def collect_findings(self, state: SolverState) -> list:
        return []

    def _guided_endpoint(self, item: object) -> str | None:
        if isinstance(item, dict):
            for key in ("endpoint", "url", "path"):
                value = item.get(key)
                if isinstance(value, str) and value.strip():
                    return self._guided_endpoint(value)
            return None

        if not isinstance(item, str):
            return None

        value = item.strip()
        if not value:
            return None
        if value.startswith("{") and "url" in value:
            try:
                parsed = ast.literal_eval(value)
            except (ValueError, SyntaxError):
                parsed = None
            if isinstance(parsed, dict):
                return self._guided_endpoint(parsed)
            return None
        if value.startswith(("http://", "https://")):
            split = urlsplit(value)
            path = split.path or "/"
            if split.query:
                return f"{path}?{split.query}"
            return path
        if value.startswith("/"):
            return value
        return None
