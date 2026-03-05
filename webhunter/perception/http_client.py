from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Callable
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

from webhunter.models import RequestTrace, ResponseTrace
from webhunter.perception.traffic_capture import TrafficCapture


@dataclass(slots=True)
class HttpResult:
    request: RequestTrace
    response: ResponseTrace


class HttpClient:
    """Raw HTTP layer with deterministic request/response tracing."""

    def __init__(
        self,
        timeout_seconds: int = 15,
        user_agent: str = "WebHunter/0.1",
        capture: TrafficCapture | None = None,
        proxy_url: str | None = None,
        request_hook: Callable[[], None] | None = None,
    ) -> None:
        self.logger = logging.getLogger("webhunter.http")
        self.timeout_seconds = timeout_seconds
        self.user_agent = user_agent
        self.capture = capture
        self.proxy_url = proxy_url
        self.request_hook = request_hook

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        body: str | bytes | None = None,
    ) -> HttpResult:
        method = method.upper()
        merged_headers = {"User-Agent": self.user_agent, **(headers or {})}

        encoded_params = urlencode(params or {}, doseq=True)
        request_url = f"{url}?{encoded_params}" if encoded_params else url

        body_bytes: bytes | None
        if body is None:
            body_bytes = None
            body_repr = None
        elif isinstance(body, bytes):
            body_bytes = body
            body_repr = body.decode("utf-8", errors="replace")
        else:
            body_bytes = body.encode("utf-8")
            body_repr = body

        trace_req = RequestTrace(
            method=method,
            url=request_url,
            headers=merged_headers,
            body=body_repr,
        )
        self.logger.info("http request method=%s url=%s", method, request_url)
        if self.request_hook is not None:
            self.request_hook()

        request = Request(request_url, data=body_bytes, headers=merged_headers, method=method)
        opener = self._build_opener()
        start = time.perf_counter()
        try:
            with opener.open(request, timeout=self.timeout_seconds) as resp:
                elapsed_ms = int((time.perf_counter() - start) * 1000)
                payload = resp.read().decode("utf-8", errors="replace")
                trace_resp = ResponseTrace(
                    status_code=resp.getcode(),
                    headers=dict(resp.headers.items()),
                    body=payload,
                    elapsed_ms=elapsed_ms,
                )
                self.logger.info(
                    "http response method=%s url=%s status=%s elapsed_ms=%s",
                    method,
                    request_url,
                    trace_resp.status_code,
                    elapsed_ms,
                )
                self._record(trace_req, trace_resp)
                return HttpResult(request=trace_req, response=trace_resp)
        except HTTPError as exc:
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            payload = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            trace_resp = ResponseTrace(
                status_code=exc.code,
                headers=dict(exc.headers.items()) if exc.headers else {},
                body=payload,
                elapsed_ms=elapsed_ms,
            )
            self.logger.info(
                "http response method=%s url=%s status=%s elapsed_ms=%s",
                method,
                request_url,
                trace_resp.status_code,
                elapsed_ms,
            )
            self._record(trace_req, trace_resp)
            return HttpResult(request=trace_req, response=trace_resp)
        except URLError as exc:
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            trace_resp = ResponseTrace(
                status_code=0,
                headers={},
                body=str(exc.reason),
                elapsed_ms=elapsed_ms,
            )
            self.logger.warning(
                "http response method=%s url=%s status=error elapsed_ms=%s error=%s",
                method,
                request_url,
                elapsed_ms,
                exc.reason,
            )
            self._record(trace_req, trace_resp)
            return HttpResult(request=trace_req, response=trace_resp)

    def _record(self, request: RequestTrace, response: ResponseTrace) -> None:
        if self.capture is not None:
            self.capture.record(request, response)

    def set_proxy(self, proxy_url: str | None) -> None:
        self.proxy_url = proxy_url

    def _build_opener(self):
        if self.proxy_url:
            return build_opener(ProxyHandler({"http": self.proxy_url, "https": self.proxy_url}))
        return build_opener(ProxyHandler({}))
