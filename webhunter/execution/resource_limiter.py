from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from webhunter.models import GlobalLimit, SolverLimit


class ResourceLimitExceeded(RuntimeError):
    pass


@dataclass(slots=True)
class BudgetState:
    llm_calls: int = 0
    http_requests: int = 0
    cost_usd: float = 0.0
    started_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))


class ResourceLimiter:
    """Tracks and enforces global and per-solver budgets."""

    def __init__(self, global_limit: GlobalLimit, per_solver_limit: SolverLimit) -> None:
        self.global_limit = global_limit
        self.per_solver_limit = per_solver_limit
        self.global_state = BudgetState()
        self.solver_states: dict[str, BudgetState] = {}

    def _solver_state(self, solver_name: str) -> BudgetState:
        if solver_name not in self.solver_states:
            self.solver_states[solver_name] = BudgetState()
        return self.solver_states[solver_name]

    def _is_timed_out(self, state: BudgetState, max_minutes: int) -> bool:
        return datetime.now(tz=timezone.utc) - state.started_at > timedelta(minutes=max_minutes)

    def assert_solver_can_continue(self, solver_name: str) -> None:
        state = self._solver_state(solver_name)

        if self.global_state.llm_calls >= self.global_limit.max_llm_calls:
            raise ResourceLimitExceeded("Global LLM call budget exceeded")
        if self.global_state.http_requests >= self.global_limit.max_http_requests:
            raise ResourceLimitExceeded("Global HTTP request budget exceeded")
        if self.global_state.cost_usd >= self.global_limit.max_cost_usd:
            raise ResourceLimitExceeded("Global cost budget exceeded")
        if self._is_timed_out(self.global_state, self.global_limit.max_wall_time_minutes):
            raise ResourceLimitExceeded("Global wall-time budget exceeded")

        if state.llm_calls >= self.per_solver_limit.max_llm_calls:
            raise ResourceLimitExceeded(f"Solver {solver_name} LLM call budget exceeded")
        if state.http_requests >= self.per_solver_limit.max_http_requests:
            raise ResourceLimitExceeded(f"Solver {solver_name} HTTP request budget exceeded")
        if self._is_timed_out(state, self.per_solver_limit.max_wall_time_minutes):
            raise ResourceLimitExceeded(f"Solver {solver_name} wall-time budget exceeded")

    def record_llm_call(self, solver_name: str, estimated_cost_usd: float = 0.0) -> None:
        self.global_state.llm_calls += 1
        self.global_state.cost_usd += estimated_cost_usd

        state = self._solver_state(solver_name)
        state.llm_calls += 1

    def record_http_request(self, solver_name: str) -> None:
        self.global_state.http_requests += 1
        state = self._solver_state(solver_name)
        state.http_requests += 1

    def snapshot(self) -> dict[str, object]:
        return {
            "global": {
                "llm_calls": self.global_state.llm_calls,
                "http_requests": self.global_state.http_requests,
                "cost_usd": round(self.global_state.cost_usd, 4),
            },
            "solvers": {
                name: {
                    "llm_calls": state.llm_calls,
                    "http_requests": state.http_requests,
                }
                for name, state in self.solver_states.items()
            },
        }
