import unittest
import os
import tempfile
from pathlib import Path

from kirby.config_loader import load_env_exports, load_resource_limits, load_target_config


class ConfigLoaderTest(unittest.TestCase):
    def test_load_target_config(self) -> None:
        cfg = load_target_config("kirby/config/target.yml")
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
        cfg = load_target_config("kirby/config/juice_shop.yml")
        self.assertEqual(cfg.name, "OWASP Juice Shop")
        self.assertEqual(cfg.preferences.base_url, "http://127.0.0.1:3000")
        self.assertTrue(cfg.preferences.active_http_probing)
        self.assertTrue(cfg.preferences.browser_capture)
        self.assertTrue(cfg.preferences.proxy_listener)
        self.assertEqual(cfg.preferences.proxy_port, 8089)

    def test_load_resource_limits(self) -> None:
        limits = load_resource_limits("kirby/config/resource_limits.yml")
        self.assertEqual(limits.global_limit.max_llm_calls, 500)
        self.assertEqual(limits.per_solver.max_http_requests, 500)

    def test_load_env_exports_parses_export_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env.kirby"
            env_path.write_text(
                'export KIRBY_LLM_MODEL="gpt-5"\n'
                "KIRBY_LLM_TIMEOUT=120\n"
                "# comment\n",
                encoding="utf-8",
            )
            for key in ("KIRBY_LLM_MODEL", "KIRBY_LLM_TIMEOUT"):
                os.environ.pop(key, None)

            loaded = load_env_exports(env_path)

            self.assertEqual(loaded, 2)
            self.assertEqual(os.environ.get("KIRBY_LLM_MODEL"), "gpt-5")
            self.assertEqual(os.environ.get("KIRBY_LLM_TIMEOUT"), "120")


if __name__ == "__main__":
    unittest.main()
