from __future__ import annotations

import socket
import socketserver
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from webhunter.models import RequestTrace, ResponseTrace
from webhunter.perception.traffic_capture import TrafficCapture


@dataclass(slots=True)
class ProxyCapture:
    request: RequestTrace
    response: ResponseTrace


HOP_BY_HOP_HEADERS = {
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailers",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
}


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_CONNECT(self) -> None:  # noqa: N802
        start = time.perf_counter()
        host, _, port_text = self.path.partition(":")
        port = int(port_text or "443")
        try:
            upstream = socket.create_connection((host, port), timeout=self.server.timeout_seconds)
        except OSError as exc:
            self.send_error(502, explain=str(exc))
            response = ResponseTrace(status_code=502, headers={}, body=str(exc), elapsed_ms=int((time.perf_counter() - start) * 1000))
            self.server.capture.record(
                RequestTrace(method="CONNECT", url=self.path, headers=self._headers_dict(), body=None),
                response,
                label=f"CONNECT {self.path}",
            )
            return

        self.send_response(200, "Connection Established")
        self.end_headers()
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        self.server.capture.record(
            RequestTrace(method="CONNECT", url=self.path, headers=self._headers_dict(), body=None),
            ResponseTrace(status_code=200, headers={}, body="", elapsed_ms=elapsed_ms),
            label=f"CONNECT {self.path}",
        )

        sockets = [self.connection, upstream]
        try:
            self.connection.setblocking(False)
            upstream.setblocking(False)
            deadline = time.time() + self.server.timeout_seconds
            while time.time() < deadline:
                for source, destination in ((self.connection, upstream), (upstream, self.connection)):
                    try:
                        chunk = source.recv(65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        return
                    destination.sendall(chunk)
        finally:
            upstream.close()

    def do_GET(self) -> None:  # noqa: N802
        self._forward()

    def do_POST(self) -> None:  # noqa: N802
        self._forward()

    def do_PUT(self) -> None:  # noqa: N802
        self._forward()

    def do_PATCH(self) -> None:  # noqa: N802
        self._forward()

    def do_DELETE(self) -> None:  # noqa: N802
        self._forward()

    def do_HEAD(self) -> None:  # noqa: N802
        self._forward()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._forward()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def _forward(self) -> None:
        start = time.perf_counter()
        target_url = self.path if self.path.startswith(("http://", "https://")) else self._absolute_url()
        body = self._read_body()
        headers = self._filtered_headers()
        trace_request = RequestTrace(
            method=self.command,
            url=target_url,
            headers=headers,
            body=body.decode("utf-8", errors="replace") if body else None,
        )

        request = Request(target_url, data=body or None, headers=headers, method=self.command)
        opener = build_opener(ProxyHandler({}))
        try:
            with opener.open(request, timeout=self.server.timeout_seconds) as resp:
                payload = resp.read()
                elapsed_ms = int((time.perf_counter() - start) * 1000)
                response_headers = dict(resp.headers.items())
                trace_response = ResponseTrace(
                    status_code=resp.getcode(),
                    headers=response_headers,
                    body=payload.decode("utf-8", errors="replace"),
                    elapsed_ms=elapsed_ms,
                )
                self._write_response(resp.getcode(), response_headers, payload)
        except HTTPError as exc:
            payload = exc.read() if exc.fp else b""
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            response_headers = dict(exc.headers.items()) if exc.headers else {}
            trace_response = ResponseTrace(
                status_code=exc.code,
                headers=response_headers,
                body=payload.decode("utf-8", errors="replace"),
                elapsed_ms=elapsed_ms,
            )
            self._write_response(exc.code, response_headers, payload)
        except URLError as exc:
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            trace_response = ResponseTrace(
                status_code=502,
                headers={},
                body=str(exc.reason),
                elapsed_ms=elapsed_ms,
            )
            error_payload = str(exc.reason).encode("utf-8", errors="replace")
            self._write_response(502, {"Content-Type": "text/plain; charset=utf-8"}, error_payload)

        self.server.capture.record(trace_request, trace_response, label=f"{self.command} {target_url}")

    def _write_response(self, status_code: int, headers: dict[str, str], payload: bytes) -> None:
        self.send_response(status_code)
        for key, value in headers.items():
            if key.lower() in HOP_BY_HOP_HEADERS:
                continue
            if key.lower() == "content-length":
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _filtered_headers(self) -> dict[str, str]:
        return {
            key: value
            for key, value in self._headers_dict().items()
            if key.lower() not in HOP_BY_HOP_HEADERS
        }

    def _headers_dict(self) -> dict[str, str]:
        return {key: value for key, value in self.headers.items()}

    def _absolute_url(self) -> str:
        host = self.headers.get("Host", "")
        scheme = "https" if self.server.assume_https else "http"
        return f"{scheme}://{host}{self.path}"

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""


class _ThreadingProxyServer(ThreadingHTTPServer):
    timeout_seconds: int = 15
    capture: TrafficCapture
    assume_https: bool = False


class LocalProxyServer:
    def __init__(
        self,
        capture: TrafficCapture,
        host: str = "127.0.0.1",
        port: int = 0,
        timeout_seconds: int = 15,
        assume_https: bool = False,
    ) -> None:
        self.capture = capture
        self.host = host
        self.port = port
        self.timeout_seconds = timeout_seconds
        self.assume_https = assume_https
        self._server: _ThreadingProxyServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def proxy_url(self) -> str:
        if self._server is None:
            raise RuntimeError("Proxy server is not running")
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self) -> str:
        if self._server is not None:
            return self.proxy_url
        server = _ThreadingProxyServer((self.host, self.port), _ProxyHandler)
        server.timeout_seconds = self.timeout_seconds
        server.capture = self.capture
        server.assume_https = self.assume_https
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self.proxy_url

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self._server = None
        self._thread = None
