import unittest
import os
from unittest.mock import PropertyMock, patch

from kirby.execution.resource_limiter import ResourceLimitExceeded
from kirby.execution.resource_limiter import ResourceLimiter
from kirby.execution.tool_executor import ToolExecutor
from kirby.mcp.fuzzforge_server import FuzzForgeMCPServer
from kirby.llm.advisor import PromptAdvisor
from kirby.llm.openai_compat import OpenAICompatLLM
from kirby.llm.context_builder import PromptContextBuilder
from kirby.llm.prompt_loader import PromptLoader
from kirby.models import AttackSurfaceItem, AttackSurfaceMap, GlobalLimit, RequestTrace, ResponseTrace, SolverLimit, SolverTask
from kirby.perception.http_client import HttpResult
from kirby.solvers.exploitation.xss_solver import XSSSolver
from kirby.config_loader import load_target_config
from kirby.solvers.recon.google_dork_solver import GoogleDorkSolver
from kirby.coordinator.planner import Planner


class PromptRuntimeTest(unittest.TestCase):
    def test_openai_compat_includes_reasoning_effort_when_configured(self) -> None:
        with patch.dict(
            os.environ,
            {
                "KIRBY_LLM_BASE_URL": "https://api.openai.com/v1",
                "KIRBY_LLM_MODEL": "gpt-5",
                "KIRBY_LLM_REASONING_EFFORT": "high",
            },
            clear=False,
        ):
            client = OpenAICompatLLM()

        self.assertEqual(client.model, "gpt-5")
        self.assertEqual(client.reasoning_effort, "high")

    def test_prompt_loader_reads_coordinator_and_solver_prompts(self) -> None:
        loader = PromptLoader()

        self.assertIn("Kirby Coordinator", loader.coordinator_prompt())
        self.assertIn("expert XSS researcher", loader.solver_prompt("xss"))

    def test_context_builder_exposes_environment_and_tool_inventory(self) -> None:
        builder = PromptContextBuilder()
        environment = builder.environment_context({"wordlist_root": "/usr/share/wordlists"})
        tools = builder.tool_inventory()

        self.assertEqual(environment["wordlist_root"], "/usr/share/wordlists")
        self.assertIn("native_tools", tools)
        self.assertIn("mcp_modules", tools)
        self.assertIn("configured_mcp_servers", tools)
        self.assertIn("selection_policy", tools)

    def test_solver_metadata_contains_prompt_bundle_without_llm_backend(self) -> None:
        solver = XSSSolver(ResourceLimiter(GlobalLimit(), SolverLimit()))
        task = SolverTask(
            phase="exploitation",
            solver_name="xss",
            target_domain="example.test",
            attack_surface=AttackSurfaceMap(endpoints=[AttackSurfaceItem(endpoint="/search", method="GET", params=["q"])]),
            hints={"wordlist_root": "/usr/share/wordlists"},
        )

        findings = solver.generate_findings(task)

        self.assertEqual(len(findings), 1)
        self.assertIn("prompt_bundle", findings[0].metadata)
        self.assertIn("system_prompt", findings[0].metadata["prompt_bundle"])

    def test_coordinator_bundle_contains_tool_inventory(self) -> None:
        advisor = PromptAdvisor()
        target = load_target_config("kirby/config/target.yml")
        bundle = advisor.coordinator_bundle(target, None, {"wordlist_root": "/usr/share/wordlists"})

        self.assertIn("tools", bundle)
        self.assertIn("native_tools", bundle["tools"])

    def test_prompt_advisor_degrades_gracefully_when_llm_budget_is_exhausted(self) -> None:
        advisor = PromptAdvisor()
        target = load_target_config("kirby/config/target.yml")
        task = SolverTask(
            phase="exploitation",
            solver_name="xss",
            target_domain="example.test",
            attack_surface=AttackSurfaceMap(endpoints=[AttackSurfaceItem(endpoint="/search", method="GET", params=["q"])]),
            hints={},
        )

        with (
            patch.object(type(advisor.client), "configured", new_callable=PropertyMock, return_value=True),
            patch.object(advisor.client, "chat_json", side_effect=ResourceLimitExceeded("Solver coordinator wall-time budget exceeded")),
        ):
            self.assertIsNone(advisor.coordinator_advice(target, None))
            self.assertIsNone(advisor.solver_guidance("xss", task))

    def test_tool_plan_execution_returns_native_results(self) -> None:
        solver = GoogleDorkSolver(ResourceLimiter(GlobalLimit(), SolverLimit()))
        task = SolverTask(
            phase="passive_recon",
            solver_name="google_dork",
            target_domain="example.test",
            hints={"tool_plan": ["wordlist_catalog"], "wordlist_root": "/usr/share/wordlists"},
        )

        results = solver.execute_tool_plan(task)

        self.assertIn("native", results)
        self.assertEqual(results["native"][0]["name"], "wordlist_catalog")

    def test_planner_can_build_follow_up_tasks(self) -> None:
        target = load_target_config("kirby/config/target.yml")
        planner = Planner(ResourceLimiter(GlobalLimit(), SolverLimit()))

        tasks = planner.build_follow_up_tasks(target, ["xss", "ssrf"])

        self.assertEqual([task.solver_name for task in tasks], ["xss", "ssrf"])

    def test_planner_can_split_follow_up_plan_by_phase(self) -> None:
        target = load_target_config("kirby/config/target.yml")
        planner = Planner(ResourceLimiter(GlobalLimit(), SolverLimit()))

        plan = planner.build_follow_up_plan(
            target,
            {
                "follow_up_recon": ["js_analysis", "subdomain"],
                "follow_up_exploitation": ["xss", "ssrf"],
            },
        )

        self.assertEqual([task.solver_name for task in plan.passive_recon], ["js_analysis", "subdomain"])
        self.assertEqual([task.solver_name for task in plan.exploitation], ["xss", "ssrf"])

    def test_tool_executor_can_call_real_mcp_module(self) -> None:
        executor = ToolExecutor(project_root="kirby")

        results = executor.execute_mcp_modules(["http-client-mcp"], {})

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].name, "http-client-mcp")
        self.assertEqual(results[0].status, "ok")
        self.assertIn("supports", results[0].output.get("output", {}))

    def test_mcp_server_can_handle_active_request_replay_module(self) -> None:
        server = FuzzForgeMCPServer()
        mock_result = HttpResult(
            request=RequestTrace(method="GET", url="https://example.test/search?q=probe", headers={"User-Agent": "Kirby/0.1"}, body=None),
            response=ResponseTrace(status_code=200, headers={"Content-Type": "text/html"}, body="probe reflected", elapsed_ms=12),
        )

        with patch.object(server.executor.http_client, "request", return_value=mock_result):
            response = server.handle(
                {
                    "jsonrpc": "2.0",
                    "id": "1",
                    "method": "tools/call",
                    "params": {
                        "name": "request-replay-mcp",
                        "arguments": {
                            "trace": {
                                "method": "GET",
                                "url": "https://example.test/search?q=base",
                                "headers": {},
                                "body": None,
                            },
                            "override": {"params": {"q": "probe"}},
                            "baseline_trace": {
                                "method": "GET",
                                "url": "https://example.test/search?q=base",
                                "headers": {},
                                "body": None,
                            },
                            "markers": ["probe"],
                        },
                    },
                }
            )

        self.assertEqual(response["result"]["name"], "request_replay")
        self.assertEqual(response["result"]["status"], "ok")
        self.assertIn("response", response["result"]["output"])
        self.assertIn("diff", response["result"]["output"])
