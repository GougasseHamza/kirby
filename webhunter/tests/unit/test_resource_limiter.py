import unittest

from webhunter.execution.resource_limiter import ResourceLimitExceeded, ResourceLimiter
from webhunter.models import GlobalLimit, SolverLimit


class ResourceLimiterTest(unittest.TestCase):
    def test_blocks_when_solver_http_budget_exceeded(self) -> None:
        limiter = ResourceLimiter(
            global_limit=GlobalLimit(max_llm_calls=100, max_http_requests=100, max_wall_time_minutes=60, max_cost_usd=1),
            per_solver_limit=SolverLimit(max_llm_calls=10, max_http_requests=1, max_wall_time_minutes=60, early_stop_after_no_progress=2),
        )

        limiter.record_http_request("xss")
        with self.assertRaises(ResourceLimitExceeded):
            limiter.assert_solver_can_continue("xss")


if __name__ == "__main__":
    unittest.main()
