import unittest
from unittest.mock import patch

from kirby.config_loader import load_resource_limits, load_target_config
from kirby.coordinator.aggregator import Aggregator
from kirby.coordinator.dispatcher import Dispatcher
from kirby.coordinator.planner import Planner
from kirby.execution.resource_limiter import ResourceLimiter


class PipelineTest(unittest.TestCase):
    def test_pipeline_mvp_runs(self) -> None:
        target = load_target_config("kirby/config/target.yml")
        limits = load_resource_limits("kirby/config/resource_limits.yml")
        limiter = ResourceLimiter(limits.global_limit, limits.per_solver)

        planner = Planner(limiter)
        dispatcher = Dispatcher(limiter)
        aggregator = Aggregator()

        plan = planner.build_plan(target)
        self.assertEqual(plan.exploitation[0].hints["base_url"], "")
        self.assertEqual(plan.exploitation[0].hints["wordlist_root"], "/usr/share/wordlists")
        self.assertFalse(plan.exploitation[0].hints["active_http_probing"])
        self.assertFalse(plan.exploitation[0].hints["browser_capture"])
        self.assertFalse(plan.exploitation[0].hints["proxy_listener"])
        self.assertIn("coordinator_bundle", plan.exploitation[0].hints)
        recon_results = dispatcher.run_tasks(plan.passive_recon)
        aggregated = aggregator.merge_recon(recon_results)

        exploit_plan = planner.build_plan(target, attack_surface=aggregated.attack_surface)
        exploit_results = dispatcher.run_tasks(exploit_plan.exploitation)
        aggregated = aggregator.merge_findings(exploit_results, aggregated)

        self.assertTrue(aggregated.attack_surface.endpoints)
        self.assertIn("probe_location", aggregated.attack_surface.endpoints[0].context)
        self.assertIsInstance(aggregated.findings, list)

    def test_planner_applies_coordinator_guidance_to_order_and_hints(self) -> None:
        target = load_target_config("kirby/config/target.yml")
        limits = load_resource_limits("kirby/config/resource_limits.yml")
        limiter = ResourceLimiter(limits.global_limit, limits.per_solver)
        planner = Planner(limiter)

        guidance = {
            "priority_vulns": ["ssrf", "xss"],
            "solver_order": ["js_analysis", "google_dork"],
            "solver_hints": {"xss": {"active_http_probing": True}},
            "tool_plan": {"xss": ["request_workbench", "browser_manager"]},
            "mcp_modules": {"ssrf": ["http-client-mcp"]},
        }

        with patch.object(planner.prompt_advisor, "coordinator_advice", return_value=guidance):
            plan = planner.build_plan(target)

        self.assertEqual(plan.passive_recon[0].solver_name, "js_analysis")
        self.assertEqual(plan.exploitation[0].solver_name, "ssrf")
        self.assertTrue(plan.exploitation[1].hints["active_http_probing"])
        self.assertEqual(plan.exploitation[1].hints["tool_plan"], ["request_workbench", "browser_manager"])
        self.assertEqual(plan.exploitation[0].hints["mcp_modules"], ["http-client-mcp"])
        self.assertIn("basic_web", [task.solver_name for task in plan.exploitation])

    def test_planner_handles_dict_follow_up_solver_entries(self) -> None:
        target = load_target_config("kirby/config/target.yml")
        limits = load_resource_limits("kirby/config/resource_limits.yml")
        limiter = ResourceLimiter(limits.global_limit, limits.per_solver)
        planner = Planner(limiter)

        plan = planner.build_follow_up_plan(
            target,
            {
                "follow_up_recon": [{"solver": "js_analysis"}, {"name": "subdomain"}],
                "follow_up_exploitation": [{"solver_name": "xss"}, {"type": "ssrf"}, {}],
            },
        )

        self.assertEqual([task.solver_name for task in plan.passive_recon], ["js_analysis", "subdomain"])
        self.assertEqual([task.solver_name for task in plan.exploitation], ["xss", "ssrf"])

    def test_planner_extracts_solver_names_from_follow_up_bullets(self) -> None:
        target = load_target_config("kirby/config/target.yml")
        limits = load_resource_limits("kirby/config/resource_limits.yml")
        limiter = ResourceLimiter(limits.global_limit, limits.per_solver)
        planner = Planner(limiter)

        plan = planner.build_follow_up_plan(
            target,
            {
                "follow_up_exploitation": [
                    "SQLi (artists listing):",
                    "- True test: GET /artists.php?artist=1 OR 1=1",
                    "- False test: GET /artists.php?artist=1 AND 1=2",
                    "Stored XSS (guestbook):",
                    "- POST name=Kirby&text=<script>alert(1)</script>",
                    "HPP (/hpp/params.php):",
                ],
            },
        )

        self.assertEqual([task.solver_name for task in plan.exploitation], ["sqli", "xss"])


if __name__ == "__main__":
    unittest.main()
