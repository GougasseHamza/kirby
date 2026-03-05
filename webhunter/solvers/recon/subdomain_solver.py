from __future__ import annotations

from webhunter.knowledge.wordlist_catalog import WordlistCatalog
from webhunter.models import ActionResult, SolverTask
from webhunter.solvers.base_solver import BaseSolver, SolverState


class SubdomainSolver(BaseSolver):
    COMMON_PREFIXES = [
        "www",
        "api",
        "app",
        "admin",
        "staging",
        "dev",
        "cdn",
        "status",
    ]

    def __init__(self, limiter) -> None:
        super().__init__("subdomain", limiter, max_iterations=2)

    def observe(self, task: SolverTask, state: SolverState) -> str:
        return f"Enumerating subdomain candidates for {task.target_domain}"

    def hypothesize(self, task: SolverTask, state: SolverState) -> str:
        return "Passive naming patterns identify a useful initial asset list"

    def decide_action(self, task: SolverTask, state: SolverState, hypothesis: str) -> dict:
        return {"action": "enumerate_subdomains"}

    def act(self, task: SolverTask, state: SolverState, action: dict) -> ActionResult:
        domain = task.target_domain
        wordlists = WordlistCatalog(str(task.hints.get("wordlist_root") or "/usr/share/wordlists"))
        external_prefixes = [item.split(".", 1)[0] for item in wordlists.sample("subdomains", limit=10)]
        candidates = [f"{prefix}.{domain}" for prefix in list(dict.fromkeys(self.COMMON_PREFIXES + external_prefixes))]
        prompt_bundle = self.prompt_bundle(task, {"default_candidates": candidates})
        guidance = self.request_guidance(task, {"default_candidates": candidates}) or {}
        tool_results = self.execute_tool_plan(task, {"wordlist_categories": ["subdomains"]})
        candidates = self._guided_candidates(domain, candidates, guidance)
        state.context["subdomains"] = candidates
        state.context["prompt_bundle"] = prompt_bundle
        state.context["solver_guidance"] = guidance
        state.context["tool_results"] = tool_results
        state.context["completed"] = True
        return ActionResult(success=True, summary=f"Generated {len(candidates)} subdomain candidates", data={"subdomains": candidates}, progress_made=True)

    def analyze(self, task: SolverTask, state: SolverState, action_result: ActionResult) -> None:
        state.observations.append(action_result.summary)

    def is_confirmed(self, task: SolverTask, state: SolverState) -> bool:
        return bool(state.context.get("completed"))

    def collect_findings(self, state: SolverState) -> list:
        return []

    def _guided_candidates(self, domain: str, default_candidates: list[str], guidance: dict) -> list[str]:
        guided = guidance.get("queries") or guidance.get("payloads") or []
        if not isinstance(guided, list):
            return default_candidates
        normalized = []
        for item in guided:
            value = str(item).strip()
            if not value:
                continue
            normalized.append(value if "." in value else f"{value}.{domain}")
        return list(dict.fromkeys(normalized + default_candidates))[:20] if normalized else default_candidates
