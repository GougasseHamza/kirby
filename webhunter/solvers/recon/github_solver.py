from __future__ import annotations

from webhunter.models import ActionResult, SolverTask
from webhunter.solvers.base_solver import BaseSolver, SolverState


class GitHubSolver(BaseSolver):
    def __init__(self, limiter) -> None:
        super().__init__("github", limiter, max_iterations=2)

    def observe(self, task: SolverTask, state: SolverState) -> str:
        return f"Preparing GitHub secret search strategy for {task.target_domain}"

    def hypothesize(self, task: SolverTask, state: SolverState) -> str:
        return "Code and commit-history searches can reveal leaked credentials"

    def decide_action(self, task: SolverTask, state: SolverState, hypothesis: str) -> dict:
        return {"action": "build_github_queries"}

    def act(self, task: SolverTask, state: SolverState, action: dict) -> ActionResult:
        target = task.target_domain
        queries = [
            f'"{target}" password language:python',
            f'"{target}" api_key language:javascript',
            f'"{target}" secret_key filename:.env',
            f'"{target}" "BEGIN RSA PRIVATE KEY"',
            f'"{target}" "jdbc:" language:java',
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
        return ActionResult(success=True, summary=f"Prepared {len(queries)} GitHub search queries", data={"queries": queries}, progress_made=True)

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
