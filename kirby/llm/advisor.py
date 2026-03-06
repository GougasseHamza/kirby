from __future__ import annotations

import json
import logging
from typing import Any

from kirby.execution.resource_limiter import ResourceLimiter, ResourceLimitExceeded
from kirby.llm.context_builder import PromptContextBuilder
from kirby.llm.openai_compat import OpenAICompatLLM
from kirby.llm.prompt_loader import PromptLoader
from kirby.models import AttackSurfaceMap, SolverTask, TargetConfig


class PromptAdvisor:
    def __init__(
        self,
        loader: PromptLoader | None = None,
        context_builder: PromptContextBuilder | None = None,
        client: OpenAICompatLLM | None = None,
    ) -> None:
        self.logger = logging.getLogger("kirby.llm.advisor")
        self.loader = loader or PromptLoader()
        self.context_builder = context_builder or PromptContextBuilder()
        self.client = client or OpenAICompatLLM()

    @property
    def enabled(self) -> bool:
        return self.client.configured

    def coordinator_bundle(
        self,
        target: TargetConfig,
        attack_surface: AttackSurfaceMap | None,
        hints: dict | None = None,
    ) -> dict[str, Any]:
        return {
            "system_prompt": self.loader.coordinator_prompt(),
            "environment": self.context_builder.environment_context(hints),
            "tools": self.context_builder.tool_inventory(),
            "target": {
                "name": target.name,
                "domains": target.scope.domains,
                "exclude": target.scope.exclude,
                "priority_vulns": target.preferences.priority_vulns,
                "skip_vulns": target.preferences.skip_vulns,
            },
            "attack_surface": {
                "endpoint_count": len(attack_surface.endpoints) if attack_surface else 0,
                "endpoints": [
                    {
                        "endpoint": item.endpoint,
                        "method": item.method,
                        "params": item.params,
                        "context": item.context,
                    }
                    for item in (attack_surface.endpoints[:20] if attack_surface else [])
                ],
            },
        }

    def coordinator_advice(
        self,
        target: TargetConfig,
        attack_surface: AttackSurfaceMap | None,
        hints: dict | None = None,
        limiter: ResourceLimiter | None = None,
    ) -> dict[str, Any] | None:
        bundle = self.coordinator_bundle(target, attack_surface, hints)
        if not self.enabled:
            return None
        user_prompt = (
            "Given the coordinator context below, return JSON with keys "
            "`priority_vulns`, `solver_order`, `recon_focus`, `solver_hints`, `tool_plan`, `mcp_modules`, "
            "`follow_up_recon`, `follow_up_exploitation`, `follow_up_solvers`, `report_focus`, and `notes`. "
            "Only include vulnerability classes that exist in this codebase. "
            "When a mediated or isolated action is appropriate, prefer concrete `mcp_modules` over native `tool_plan` entries.\n\n"
            f"{json.dumps(bundle, indent=2)}"
        )
        try:
            return self.client.chat_json(
                system_prompt=bundle["system_prompt"],
                user_prompt=user_prompt,
                actor_name="coordinator",
                limiter=limiter,
            )
        except ResourceLimitExceeded as exc:
            self.logger.warning("coordinator advice skipped: %s", exc)
            return None

    def solver_bundle(
        self,
        solver_name: str,
        task: SolverTask,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        extra = extra or {}
        return {
            "system_prompt": self.loader.solver_prompt(solver_name),
            "environment": self.context_builder.environment_context(task.hints),
            "tools": self.context_builder.tool_inventory(),
            "orchestrator_context": {
                "coordinator_guidance": task.hints.get("coordinator_guidance") or {},
                "target_domain": task.target_domain,
                "phase": task.phase,
            },
            "task": {
                "solver_name": solver_name,
                "target_domain": task.target_domain,
                "attack_surface": [
                    {
                        "endpoint": item.endpoint,
                        "method": item.method,
                        "params": item.params,
                        "context": item.context,
                    }
                    for item in (task.attack_surface.endpoints[:20] if task.attack_surface else [])
                ],
            },
            "extra": extra,
        }

    def solver_guidance(
        self,
        solver_name: str,
        task: SolverTask,
        *,
        extra: dict[str, Any] | None = None,
        limiter: ResourceLimiter | None = None,
    ) -> dict[str, Any] | None:
        bundle = self.solver_bundle(solver_name, task, extra)
        if not self.enabled or not bundle["system_prompt"]:
            return None
        user_prompt = (
            "Given this solver context, return JSON with keys "
            "`hypothesis`, `next_action`, `payloads`, `queries`, `transport`, `stop_conditions`, `evidence_focus`, and `tool_plan`. "
            "Use only tools/capabilities present in the context. "
            "Prefer MCP-backed actions when the context shows a matching module for the action you want.\n\n"
            f"{json.dumps(bundle, indent=2)}"
        )
        try:
            return self.client.chat_json(
                system_prompt=bundle["system_prompt"],
                user_prompt=user_prompt,
                actor_name=solver_name,
                limiter=limiter,
            )
        except ResourceLimitExceeded as exc:
            self.logger.warning("solver guidance skipped solver=%s reason=%s", solver_name, exc)
            return None
