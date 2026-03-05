from __future__ import annotations

from webhunter.models import ActionResult, SolverTask
from webhunter.solvers.base_solver import BaseSolver, SolverState


class GoogleDorkSolver(BaseSolver):
    def __init__(self, limiter) -> None:
        super().__init__("google_dork", limiter, max_iterations=2)

    def observe(self, task: SolverTask, state: SolverState) -> str:
        return f"Building dork set for {task.target_domain}"

    def hypothesize(self, task: SolverTask, state: SolverState) -> str:
        return "Target-specific dorks can uncover exposed files and admin panels"

    def decide_action(self, task: SolverTask, state: SolverState, hypothesis: str) -> dict:
        return {"action": "generate_dorks", "hypothesis": hypothesis}

    def act(self, task: SolverTask, state: SolverState, action: dict) -> ActionResult:
        target = task.target_domain
        queries = [
            f"site:{target} filetype:env",
            f"site:{target} filetype:yml \"password\"",
            f"site:{target} intitle:\"index of\" \".git\"",
            f"site:{target} inurl:admin",
            f"site:{target} intext:\"sql syntax\"",
            f"\"{target}\" \"password\" site:pastebin.com",
            f"\"{target}\" \"api_key\" site:github.com",
        ]
        prompt_bundle = self.prompt_bundle(task, {"default_queries": queries})
        guidance = self.request_guidance(task, {"default_queries": queries}) or {}
        tool_results = self.execute_tool_plan(task, {"query_seed": queries})
        queries = self._guided_queries(queries, guidance)
        state.context["queries"] = queries
        state.context["prompt_bundle"] = prompt_bundle
        state.context["solver_guidance"] = guidance
        state.context["tool_results"] = tool_results
        state.context["completed"] = True
        return ActionResult(success=True, summary=f"Generated {len(queries)} dorks", data={"queries": queries}, progress_made=True)

    def analyze(self, task: SolverTask, state: SolverState, action_result: ActionResult) -> None:
        state.observations.append(action_result.summary)

    def is_confirmed(self, task: SolverTask, state: SolverState) -> bool:
        return bool(state.context.get("completed"))

    def collect_findings(self, state: SolverState) -> list:
        return []

    def _guided_queries(self, default_queries: list[str], guidance: dict) -> list[str]:
        guided = guidance.get("queries") or guidance.get("payloads") or []
        if not isinstance(guided, list):
            return default_queries
        normalized = [str(item) for item in guided if str(item).strip()]
        return list(dict.fromkeys(normalized + default_queries))[:12] if normalized else default_queries
