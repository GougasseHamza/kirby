import unittest

from webhunter.coordinator.aggregator import Aggregator
from webhunter.models import AttackSurfaceItem, SolverResult, SolverStatus
from webhunter.perception.attack_surface_inference import infer_attack_surface_item
from webhunter.perception.js_analyzer import JSAnalyzer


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
