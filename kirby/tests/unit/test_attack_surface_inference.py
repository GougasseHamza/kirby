import unittest

from kirby.coordinator.aggregator import Aggregator
from kirby.models import AttackSurfaceItem, DiscoveryResult, Finding, Severity, SolverResult, SolverStatus
from kirby.perception.attack_surface_inference import infer_attack_surface_item
from kirby.perception.js_analyzer import JSAnalyzer


class AttackSurfaceInferenceTest(unittest.TestCase):
    def test_infer_attack_surface_item_sets_json_probe_context_for_post_api_routes(self) -> None:
        item = infer_attack_surface_item(
            AttackSurfaceItem(endpoint="/api/profile/update", method="POST", params=["name"])
        )

        self.assertEqual(item.context["probe_location"], "json")
        self.assertEqual(item.context["content_type"], "application/json")
        self.assertIn("name", item.context["candidate_params"])

    def test_js_analyzer_extracts_fetch_profiles(self) -> None:
        analyzer = JSAnalyzer()
        source = """
        fetch('/api/profile/preview', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({title: titleValue, html: editorHtml})
        })
        """

        profiles = analyzer.extract_endpoint_profiles(source)

        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].method, "POST")
        self.assertEqual(profiles[0].context["probe_location"], "json")
        self.assertIn("title", profiles[0].params)
        self.assertIn("html", profiles[0].params)

    def test_aggregator_uses_js_profiles_to_preserve_probe_context(self) -> None:
        result = SolverResult(
            solver_name="js_analysis",
            status=SolverStatus.CONFIRMED,
            metadata={
                "context": {
                    "endpoint_profiles": [
                        {
                            "endpoint": "/api/profile/preview",
                            "method": "POST",
                            "params": ["title"],
                            "context": {"content_type": "application/json", "probe_location": "json"},
                        }
                    ]
                }
            },
        )

        aggregated = Aggregator().merge_recon([result])

        self.assertEqual(aggregated.attack_surface.endpoints[0].context["probe_location"], "json")
        self.assertEqual(aggregated.attack_surface.endpoints[0].method, "POST")

    def test_aggregator_promotes_discovery_site_map_urls_to_attack_surface(self) -> None:
        result = SolverResult(
            solver_name="discovery",
            status=SolverStatus.CONFIRMED,
            metadata={
                "context": {
                    "discovery_result": DiscoveryResult(
                        site_map=["http://example.test/products?id=1"],
                    )
                }
            },
        )

        aggregated = Aggregator().merge_discovery([result])

        endpoints = {item.endpoint for item in aggregated.attack_surface.endpoints}
        self.assertIn("/products?id=1", endpoints)

    def test_aggregator_normalizes_stringified_request_dict_endpoint(self) -> None:
        result = SolverResult(
            solver_name="js_analysis",
            status=SolverStatus.CONFIRMED,
            metadata={
                "context": {
                    "endpoints": [
                        "{'method': 'POST', 'url': 'http://example.test/search.php?test=query', 'headers': {}, 'body': 'q=1'}"
                    ]
                }
            },
        )

        aggregated = Aggregator().merge_recon([result])

        self.assertEqual(aggregated.attack_surface.endpoints[0].endpoint, "/search.php?test=query")

    def test_merge_findings_preserves_existing_findings(self) -> None:
        state = Aggregator().merge_recon([])
        state.findings = [
            Finding(
                id="existing-1",
                title="Existing",
                vuln_type="xss",
                severity=Severity.MEDIUM,
                endpoint="/a",
                evidence=["e"],
                reproduction_steps=["s"],
            )
        ]
        new_results = [
            SolverResult(
                solver_name="xss",
                status=SolverStatus.CONFIRMED,
                findings=[
                    Finding(
                        id="new-1",
                        title="New",
                        vuln_type="xss",
                        severity=Severity.MEDIUM,
                        endpoint="/b",
                        evidence=["e"],
                        reproduction_steps=["s"],
                    )
                ],
            )
        ]

        merged = Aggregator().merge_findings(new_results, state)

        self.assertEqual({f.id for f in merged.findings}, {"existing-1", "new-1"})
