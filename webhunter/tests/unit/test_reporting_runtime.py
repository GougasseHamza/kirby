import unittest

from webhunter.models import AttackSurfaceItem, AttackSurfaceMap, Finding, IntelligenceReport, Severity
from webhunter.reporting.report_generator import ReportGenerator
from webhunter.validation.poc_generator import PoCGenerator


class ReportingRuntimeTest(unittest.TestCase):
    def test_poc_generator_surfaces_tool_probe_and_browser_metadata(self) -> None:
        finding = Finding(
            id="xss-1",
            title="Reflected XSS in search",
            vuln_type="xss",
            severity=Severity.HIGH,
            endpoint="/search",
            evidence=["reflection observed"],
            reproduction_steps=["Visit /search?q=payload"],
            metadata={
                "tool_results": {
                    "native": [{"name": "wordlist_catalog", "status": "ok", "output": {"inventory": {}}}],
                    "mcp": [{"name": "http-client-mcp", "status": "unavailable", "output": {}}],
                },
                "active_probe": {
                    "parameter": "q",
                    "location": "query",
                    "capture": {"session": "xss:/search", "count": 3},
                    "proxy": {"enabled": True, "url": "http://127.0.0.1:8080"},
                    "baseline": {"status_code": 200, "likely_json": False, "has_stacktrace": False},
                    "attempts": [{"payload": "<svg>", "source": "wordlist", "status_code": 200}],
                },
                "screenshot_path": "browser_artifacts/xss-1.png",
                "vision_summary": "search box visible",
                "vision_labels": ["input", "button"],
                "solver_guidance": {"transport": "query", "stop_conditions": {"max_attempts": 2}},
                "prompt_bundle": {
                    "system_prompt": "loaded",
                    "environment": {"wordlist_root": "/usr/share/wordlists"},
                    "tools": {"native_tools": ["request_workbench"], "configured_mcp_servers": ["stub"]},
                    "orchestrator_context": {"phase": "exploitation"},
                },
            },
        )

        markdown = PoCGenerator().generate_markdown(finding)

        self.assertIn("Tool Results:", markdown)
        self.assertIn("wordlist_catalog: ok", markdown)
        self.assertIn("Active Probe:", markdown)
        self.assertIn("Proxy: http://127.0.0.1:8080", markdown)
        self.assertIn("Browser Artifacts:", markdown)
        self.assertIn("Screenshot: browser_artifacts/xss-1.png", markdown)
        self.assertIn("Solver Guidance:", markdown)
        self.assertIn("\"system_prompt_loaded\": true", markdown)

    def test_report_generator_surfaces_coordination_guidance(self) -> None:
        report = ReportGenerator().generate(
            target_name="example",
            intelligence=IntelligenceReport(assets=["api.example"], services=["443"], attack_surface_score=5.0),
            attack_surface=AttackSurfaceMap(endpoints=[AttackSurfaceItem(endpoint="/search", method="GET", params=["q"])]),
            findings=[],
            budget_snapshot={"http_requests": 5},
            coordination_log=[
                {
                    "phase": "post-recon-planning",
                    "solver_order": ["js_analysis", "xss"],
                    "coordinator_guidance": {
                        "priority_vulns": ["xss", "ssrf"],
                        "follow_up_recon": ["subdomain"],
                        "follow_up_exploitation": ["ssrf"],
                        "report_focus": ["tool_results", "browser_artifacts"],
                        "notes": "Confirm reflected content before escalation.",
                    },
                }
            ],
        )

        self.assertIn("Priority vulns: xss, ssrf", report)
        self.assertIn("Follow-up recon: subdomain", report)
        self.assertIn("Follow-up exploitation: ssrf", report)
        self.assertIn("Report focus: tool_results, browser_artifacts", report)
        self.assertIn("Notes: Confirm reflected content before escalation.", report)


if __name__ == "__main__":
    unittest.main()
