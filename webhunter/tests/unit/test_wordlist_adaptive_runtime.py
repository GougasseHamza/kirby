import unittest
from unittest.mock import patch

from webhunter.knowledge.wordlist_catalog import WordlistCatalog
from webhunter.execution.resource_limiter import ResourceLimiter
from webhunter.models import RequestTrace, ResponseTrace
from webhunter.perception.http_client import HttpResult
from webhunter.perception.request_workbench import ReplayOverride, RequestWorkbench
from webhunter.models import AttackSurfaceItem, AttackSurfaceMap, GlobalLimit, SolverLimit, SolverTask
from webhunter.solvers.exploitation.adaptive_payloads import AdaptiveContext, AdaptivePayloadPlanner
from webhunter.solvers.exploitation.xss_solver import XSSSolver
from webhunter.solvers.recon.google_dork_solver import GoogleDorkSolver


class FakeHttpClient:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def request(self, method: str, url: str, headers: dict | None = None, params: dict | None = None, body=None) -> HttpResult:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": headers or {},
                "params": params or {},
                "body": body,
            }
        )
        return HttpResult(
            request=RequestTrace(method=method, url=url, headers=headers or {}, body=body if isinstance(body, str) else None),
            response=self._response_for_call(method, url, params or {}, headers or {}),
        )

    def _response_for_call(self, method: str, url: str, params: dict, headers: dict) -> ResponseTrace:
        marker = next(iter(params.values()), "")
        if not marker and headers.get("X-Test"):
            marker = headers["X-Test"]
        if not marker and headers.get("X-Api-Version"):
            marker = headers["X-Api-Version"]
        if not marker and self.calls[-1]["body"]:
            marker = self.calls[-1]["body"]
        if "baseline" in str(marker):
            return ResponseTrace(status_code=200, headers={"Content-Type": "text/html"}, body="baseline response", elapsed_ms=10)
        return ResponseTrace(
            status_code=500 if "<" in str(marker) else 200,
            headers={"Content-Type": "text/html", "X-Probe": "1"},
            body=f"reflected {marker}",
            elapsed_ms=42,
        )


class WordlistAdaptiveRuntimeTest(unittest.TestCase):
    def test_wordlist_catalog_reads_from_usr_share_wordlists(self) -> None:
        catalog = WordlistCatalog("/usr/share/wordlists")

        sources = catalog.sources_for("xss")
        samples = catalog.sample("xss", limit=4)

        self.assertTrue(sources)
        self.assertTrue(any(str(source.path).startswith("/usr/share/wordlists/") for source in sources))
        self.assertTrue(samples)

    def test_adaptive_payload_planner_combines_wordlists_with_crafted_followups(self) -> None:
        planner = AdaptivePayloadPlanner(WordlistCatalog("/usr/share/wordlists"))
        context = AdaptiveContext(
            attempted_payloads=["<svg onload=alert(1)>"],
            reflected_markers=["canary"],
            likely_json=True,
        )

        plan = planner.build("xss", "/profile/redirect", ["redirect_uri"], context)

        self.assertTrue(plan.wordlist_sources)
        self.assertTrue(plan.seed_payloads)
        self.assertTrue(plan.crafted_payloads)
        self.assertIn("javascript:alert(1)", [candidate.value for candidate in plan.crafted_payloads])

    def test_request_workbench_replays_with_overrides(self) -> None:
        client = FakeHttpClient()
        workbench = RequestWorkbench(client)
        trace = RequestTrace(
            method="POST",
            url="https://example.test/api/search?q=test",
            headers={"Cookie": "a=b"},
            body="name=test",
        )

        workbench.replay(
            trace,
            ReplayOverride(
                method="GET",
                headers={"X-Test": "1"},
                params={"q": "mutated", "page": "2"},
            ),
        )

        self.assertEqual(client.calls[0]["method"], "GET")
        self.assertEqual(client.calls[0]["url"], "https://example.test/api/search")
        self.assertEqual(client.calls[0]["params"]["q"], "mutated")
        self.assertEqual(client.calls[0]["params"]["page"], "2")
        self.assertEqual(client.calls[0]["headers"]["X-Test"], "1")

    def test_request_workbench_can_mutate_form_and_json_bodies(self) -> None:
        client = FakeHttpClient()
        workbench = RequestWorkbench(client)

        form_trace = RequestTrace(
            method="POST",
            url="https://example.test/api/update",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body="name=test",
        )
        workbench.replay(form_trace, ReplayOverride(body_fields={"name": "mutated", "role": "admin"}))

        json_trace = RequestTrace(
            method="POST",
            url="https://example.test/api/update",
            headers={"Content-Type": "application/json"},
            body='{"name":"test"}',
        )
        workbench.replay(json_trace, ReplayOverride(json_fields={"name": "mutated"}))

        self.assertEqual(client.calls[0]["body"], "name=mutated&role=admin")
        self.assertEqual(client.calls[1]["body"], '{"name": "mutated"}')

    def test_repeater_session_runs_queued_requests(self) -> None:
        client = FakeHttpClient()
        workbench = RequestWorkbench(client)
        session = workbench.new_session("xss")
        trace = RequestTrace(method="GET", url="https://example.test/search", headers={}, body=None)

        session.enqueue(trace, ReplayOverride(params={"q": "one"}), name="first")
        session.enqueue(trace, ReplayOverride(params={"q": "two"}), name="second")
        results = session.run_all()

        self.assertEqual(len(results), 2)
        self.assertEqual(client.calls[0]["params"]["q"], "one")
        self.assertEqual(client.calls[1]["params"]["q"], "two")

    def test_request_workbench_diff_detects_status_and_reflection_changes(self) -> None:
        workbench = RequestWorkbench(FakeHttpClient())
        baseline = ResponseTrace(status_code=200, headers={"Content-Type": "text/plain"}, body="hello", elapsed_ms=10)
        candidate = ResponseTrace(status_code=500, headers={"Content-Type": "text/html"}, body="hello canary", elapsed_ms=40)

        diff = workbench.diff(baseline, candidate, markers=["canary"])

        self.assertTrue(diff.status_changed)
        self.assertTrue(diff.body_changed)
        self.assertIn("canary", diff.new_reflections)
        self.assertTrue(diff.notes)

    def test_xss_solver_can_run_opt_in_active_probe_and_capture_attempts(self) -> None:
        solver = XSSSolver(ResourceLimiter(GlobalLimit(), SolverLimit()))
        solver.workbench = RequestWorkbench(FakeHttpClient())
        task = SolverTask(
            phase="exploitation",
            solver_name="xss",
            target_domain="example.test",
            attack_surface=AttackSurfaceMap(endpoints=[AttackSurfaceItem(endpoint="/search", method="GET", params=["q"])]),
            hints={
                "active_http_probing": True,
                "request_scheme": "https",
                "wordlist_root": "/usr/share/wordlists",
            },
        )

        findings = solver.generate_findings(task)

        self.assertEqual(len(findings), 1)
        self.assertIn("active_probe", findings[0].metadata)
        self.assertTrue(findings[0].metadata["active_probe"]["attempts"])

    def test_xss_solver_guidance_can_override_transport_payloads_and_stop_conditions(self) -> None:
        solver = XSSSolver(ResourceLimiter(GlobalLimit(), SolverLimit()))
        client = FakeHttpClient()
        solver.workbench = RequestWorkbench(client)
        guidance = {
            "payloads": [{"value": "guided-canary", "source": "guided", "rationale": "custom"}],
            "transport": "header",
            "stop_conditions": {"max_attempts": 1},
        }
        with patch.object(solver.prompt_advisor, "solver_guidance", return_value=guidance):
            task = SolverTask(
                phase="exploitation",
                solver_name="xss",
                target_domain="example.test",
                attack_surface=AttackSurfaceMap(endpoints=[AttackSurfaceItem(endpoint="/search", method="GET", params=["q"])]),
                hints={
                    "active_http_probing": True,
                    "request_scheme": "https",
                    "wordlist_root": "/usr/share/wordlists",
                },
            )
            findings = solver.generate_findings(task)

        active = findings[0].metadata["active_probe"]
        self.assertEqual(active["location"], "header")
        self.assertEqual(len(active["attempts"]), 1)
        self.assertEqual(active["attempts"][0]["payload"], "guided-canary")

    def test_google_dork_solver_uses_guided_queries(self) -> None:
        solver = GoogleDorkSolver(ResourceLimiter(GlobalLimit(), SolverLimit()))
        with patch.object(solver.prompt_advisor, "solver_guidance", return_value={"queries": ["site:example.test ext:bak"]}):
            result = solver.run(SolverTask(phase="passive_recon", solver_name="google_dork", target_domain="example.test"))

        self.assertIn("site:example.test ext:bak", result.metadata["context"]["queries"])
        self.assertIn("tool_results", result.metadata["context"])

    def test_xss_solver_uses_json_probe_location_when_endpoint_context_requests_it(self) -> None:
        solver = XSSSolver(ResourceLimiter(GlobalLimit(), SolverLimit()))
        client = FakeHttpClient()
        solver.workbench = RequestWorkbench(client)
        task = SolverTask(
            phase="exploitation",
            solver_name="xss",
            target_domain="example.test",
            attack_surface=AttackSurfaceMap(
                endpoints=[
                    AttackSurfaceItem(
                        endpoint="/profile/preview",
                        method="POST",
                        params=["title"],
                        context={"content_type": "application/json", "probe_location": "json"},
                    )
                ]
            ),
            hints={
                "active_http_probing": True,
                "request_scheme": "https",
                "wordlist_root": "/usr/share/wordlists",
            },
        )

        findings = solver.generate_findings(task)

        self.assertEqual(findings[0].metadata["active_probe"]["location"], "json")
        self.assertIn('"title":', str(client.calls[0]["body"]))
