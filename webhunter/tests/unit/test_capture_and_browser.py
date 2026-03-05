import unittest
from pathlib import Path
from unittest.mock import patch

from webhunter.models import RequestTrace, ResponseTrace
from webhunter.perception.browser_manager import BrowserManager
from webhunter.perception.http_client import HttpClient
from webhunter.perception.local_proxy import LocalProxyServer
from webhunter.perception.traffic_capture import TrafficCapture
from webhunter.perception.vision_analyzer import VisionAnalyzer


class _FakeServer:
    def __init__(self, address, handler) -> None:
        self.server_address = ("127.0.0.1", 18080)
        self.timeout_seconds = 15
        self.capture = None
        self.assume_https = False

    def serve_forever(self) -> None:
        return

    def shutdown(self) -> None:
        return

    def server_close(self) -> None:
        return


class CaptureAndBrowserTest(unittest.TestCase):
    def test_traffic_capture_records_http_client_activity(self) -> None:
        capture = TrafficCapture()
        capture.activate("test")
        client = HttpClient(capture=capture)
        client._record(  # type: ignore[attr-defined]
            RequestTrace(method="GET", url="https://example.test", headers={}, body=None),
            ResponseTrace(status_code=200, headers={}, body="ok", elapsed_ms=1),
        )

        summary = capture.summary("test")

        self.assertEqual(summary["count"], 1)
        self.assertEqual(summary["status_codes"], [200])

    def test_browser_manager_can_connect_with_chromium_binary(self) -> None:
        browser = BrowserManager()
        if not browser.binary:
            self.skipTest("No Chromium binary installed")
        browser.connect()
        browser.close()
        self.assertFalse(browser.connected)

    def test_vision_analyzer_reads_png_dimensions(self) -> None:
        path = Path("screenshots/test-dimensions.png")
        path.parent.mkdir(parents=True, exist_ok=True)
        png = (
            b"\x89PNG\r\n\x1a\n"
            b"\x00\x00\x00\rIHDR"
            b"\x00\x00\x00\x02"
            b"\x00\x00\x00\x03"
            b"\x08\x02\x00\x00\x00"
            b"\x00\x00\x00\x00"
        )
        path.write_bytes(png)

        result = VisionAnalyzer().analyze(path)

        self.assertEqual(result.dimensions, (2, 3))
        self.assertIn("png", result.labels)

    def test_local_proxy_server_exposes_proxy_url_when_started(self) -> None:
        capture = TrafficCapture()
        proxy = LocalProxyServer(capture=capture)

        with patch("webhunter.perception.local_proxy._ThreadingProxyServer", _FakeServer):
            proxy_url = proxy.start()
            metadata = proxy.proxy_url
            proxy.stop()

        self.assertEqual(proxy_url, "http://127.0.0.1:18080")
        self.assertEqual(metadata, "http://127.0.0.1:18080")

    def test_http_client_builds_proxy_opener_when_configured(self) -> None:
        client = HttpClient(proxy_url="http://127.0.0.1:8080")

        with patch("webhunter.perception.http_client.build_opener") as build_opener:
            client._build_opener()

        handler = build_opener.call_args.args[0]
        self.assertEqual(handler.proxies["http"], "http://127.0.0.1:8080")
        self.assertEqual(handler.proxies["https"], "http://127.0.0.1:8080")
