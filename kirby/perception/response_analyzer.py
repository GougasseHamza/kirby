from __future__ import annotations

from dataclasses import dataclass

from kirby.models import ResponseTrace


@dataclass(slots=True)
class ResponseSignals:
    is_error: bool
    has_stacktrace: bool
    reflected_markers: list[str]
    likely_json: bool


class ResponseAnalyzer:
    STACKTRACE_MARKERS = [
        "Traceback",
        "Exception",
        "stack trace",
        "SQL syntax",
        "warning:",
        "fatal error",
        "open_basedir restriction",
        " at ",
    ]

    def classify(self, response: ResponseTrace, markers: list[str] | None = None) -> ResponseSignals:
        body = response.body or ""
        reflected = [marker for marker in (markers or []) if marker in body]
        return ResponseSignals(
            is_error=response.status_code >= 400 or response.status_code == 0,
            has_stacktrace=any(m.lower() in body.lower() for m in self.STACKTRACE_MARKERS),
            reflected_markers=reflected,
            likely_json=("application/json" in (response.headers.get("Content-Type", "").lower())
                         or body.strip().startswith(("{", "["))),
        )
