import unittest

from webhunter.config_loader import load_resource_limits, load_target_config


class ConfigLoaderTest(unittest.TestCase):
    def test_load_target_config(self) -> None:
        cfg = load_target_config("webhunter/config/target.yml")
        self.assertEqual(cfg.name, "Example Corp")
        self.assertTrue(cfg.scope.domains)
        self.assertIn("idor", cfg.preferences.priority_vulns)
        self.assertEqual(cfg.preferences.base_url, "")
        self.assertEqual(cfg.preferences.wordlist_root, "/usr/share/wordlists")
        self.assertFalse(cfg.preferences.active_http_probing)
        self.assertEqual(cfg.preferences.request_scheme, "https")
        self.assertFalse(cfg.preferences.browser_capture)
        self.assertFalse(cfg.preferences.proxy_listener)
        self.assertEqual(cfg.preferences.proxy_host, "127.0.0.1")

    def test_load_juice_shop_config(self) -> None:
        cfg = load_target_config("webhunter/config/juice_shop.yml")
        self.assertEqual(cfg.name, "OWASP Juice Shop")
        self.assertEqual(cfg.preferences.base_url, "http://127.0.0.1:3000")
        self.assertTrue(cfg.preferences.active_http_probing)
        self.assertTrue(cfg.preferences.browser_capture)
        self.assertTrue(cfg.preferences.proxy_listener)
        self.assertEqual(cfg.preferences.proxy_port, 8089)

    def test_load_resource_limits(self) -> None:
        limits = load_resource_limits("webhunter/config/resource_limits.yml")
        self.assertEqual(limits.global_limit.max_llm_calls, 500)
        self.assertEqual(limits.per_solver.max_http_requests, 500)


if __name__ == "__main__":
    unittest.main()
