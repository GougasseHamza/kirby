from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from webhunter.execution.resource_limiter import ResourceLimitExceeded, ResourceLimiter
from webhunter.execution.tool_executor import ToolExecutor
from webhunter.llm.advisor import PromptAdvisor
from webhunter.models import ActionResult, SolverResult, SolverStatus, SolverTask


@dataclass(slots=True)
class SolverState:
    iteration: int = 0
    no_progress_streak: int = 0
    observations: list[str] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)


class BaseSolver(ABC):
    """Abstract solver implementing a ReAct-style execution loop."""

    def __init__(self, name: str, limiter: ResourceLimiter, max_iterations: int = 30, prompt_advisor: PromptAdvisor | None = None) -> None:
        self.name = name
        self.limiter = limiter
        self.max_iterations = max_iterations
        self.logger = logging.getLogger(f"solver.{name}")
        self.prompt_advisor = prompt_advisor or PromptAdvisor()
        self.tool_executor = ToolExecutor()

    def prompt_bundle(self, task: SolverTask, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.prompt_advisor.solver_bundle(self.name, task, extra)

    def request_guidance(self, task: SolverTask, extra: dict[str, Any] | None = None) -> dict[str, Any] | None:
        return self.prompt_advisor.solver_guidance(
            self.name,
            task,
            extra=extra,
            limiter=self.limiter,
        )

    def execute_tool_plan(self, task: SolverTask, extra_hints: dict[str, Any] | None = None) -> dict[str, Any]:
        hints = dict(task.hints)
        if extra_hints:
            hints.update(extra_hints)
        native_plan = [str(item) for item in (task.hints.get("tool_plan") or [])]
        mcp_modules = [str(item) for item in (task.hints.get("mcp_modules") or [])]
        native_results = self.tool_executor.execute_native_plan(native_plan, hints)
        mcp_results = self.tool_executor.execute_mcp_modules(mcp_modules, hints)
        return {
            "native": [
                {"name": item.name, "status": item.status, "output": item.output}
                for item in native_results
            ],
            "mcp": [
                {"name": item.name, "status": item.status, "output": item.output}
                for item in mcp_results
            ],
        }

    def run(self, task: SolverTask) -> SolverResult:
        state = SolverState()
        started_at = datetime.now(tz=timezone.utc)
        self.logger.info(
            "solver start phase=%s target=%s max_iterations=%d",
            task.phase,
            task.target_domain,
            self.max_iterations,
        )

        try:
            while state.iteration < self.max_iterations:
                state.iteration += 1
                self.limiter.assert_solver_can_continue(self.name)

                observation = self.observe(task, state)
                if observation:
                    state.observations.append(observation)
                    self.logger.debug("iteration=%d observation=%s", state.iteration, observation)

                hypothesis = self.hypothesize(task, state)
                self.logger.debug("iteration=%d hypothesis=%s", state.iteration, hypothesis)
                action = self.decide_action(task, state, hypothesis)
                self.logger.info("iteration=%d action=%s", state.iteration, action.get("action", "unknown"))
                result = self.act(task, state, action)
                self.logger.info(
                    "iteration=%d result success=%s progress=%s summary=%s",
                    state.iteration,
                    result.success,
                    result.progress_made,
                    result.summary,
                )
                self.analyze(task, state, result)

                if result.progress_made:
                    state.no_progress_streak = 0
                else:
                    state.no_progress_streak += 1

                if self.is_confirmed(task, state):
                    return self._build_result(SolverStatus.CONFIRMED, state, started_at)

                if state.no_progress_streak >= self.limiter.per_solver_limit.early_stop_after_no_progress:
                    return self._build_result(SolverStatus.EXHAUSTED, state, started_at)

            return self._build_result(SolverStatus.EXHAUSTED, state, started_at)
        except ResourceLimitExceeded as exc:
            state.observations.append(str(exc))
            return self._build_result(SolverStatus.TIMEOUT, state, started_at)
        except Exception as exc:  # pragma: no cover - defensive guardrail
            self.logger.exception("Unhandled solver error")
            state.observations.append(f"Unhandled error: {exc}")
            return self._build_result(SolverStatus.ERROR, state, started_at)

    def _build_result(self, status: SolverStatus, state: SolverState, started_at: datetime) -> SolverResult:
        ended_at = datetime.now(tz=timezone.utc)
        findings = self.collect_findings(state)
        metadata = {
            "iterations": state.iteration,
            "duration_seconds": int((ended_at - started_at).total_seconds()),
            "context": dict(state.context),
        }
        self.logger.info(
            "solver finish status=%s iterations=%d findings=%d duration_seconds=%d",
            status.value,
            state.iteration,
            len(findings),
            metadata["duration_seconds"],
        )
        return SolverResult(
            solver_name=self.name,
            status=status,
            observations=state.observations,
            findings=findings,
            metadata=metadata,
        )

    @abstractmethod
    def observe(self, task: SolverTask, state: SolverState) -> str:
        raise NotImplementedError

    @abstractmethod
    def hypothesize(self, task: SolverTask, state: SolverState) -> str:
        raise NotImplementedError

    @abstractmethod
    def decide_action(self, task: SolverTask, state: SolverState, hypothesis: str) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def act(self, task: SolverTask, state: SolverState, action: dict[str, Any]) -> ActionResult:
        raise NotImplementedError

    @abstractmethod
    def analyze(self, task: SolverTask, state: SolverState, action_result: ActionResult) -> None:
        raise NotImplementedError

    @abstractmethod
    def is_confirmed(self, task: SolverTask, state: SolverState) -> bool:
        raise NotImplementedError

    @abstractmethod
    def collect_findings(self, state: SolverState) -> list:
        raise NotImplementedError
