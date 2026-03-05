from __future__ import annotations

import json
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from webhunter.models import RequestTrace, ResponseTrace
from webhunter.perception.http_client import HttpClient, HttpResult


@dataclass(slots=True)
class ReplayOverride:
    method: str | None = None
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    params: dict[str, Any] = field(default_factory=dict)
    body_fields: dict[str, Any] = field(default_factory=dict)
    json_fields: dict[str, Any] = field(default_factory=dict)
    body: str | bytes | None = None


@dataclass(slots=True)
class ResponseDiff:
    status_changed: bool
    body_changed: bool
    body_length_delta: int
    elapsed_ms_delta: int
    similarity: float
    added_headers: list[str]
    removed_headers: list[str]
    changed_headers: list[str]
    new_reflections: list[str]
    notes: list[str]


@dataclass(slots=True)
class RepeaterEntry:
    name: str
    trace: RequestTrace
    override: ReplayOverride = field(default_factory=ReplayOverride)
    last_result: HttpResult | None = None


class RepeaterSession:
    def __init__(self, workbench: "RequestWorkbench", name: str = "default") -> None:
        self.workbench = workbench
        self.name = name
        self.entries: list[RepeaterEntry] = []

    def enqueue(self, trace: RequestTrace, override: ReplayOverride | None = None, name: str | None = None) -> RepeaterEntry:
        entry = RepeaterEntry(name=name or f"request-{len(self.entries) + 1}", trace=trace, override=override or ReplayOverride())
        self.entries.append(entry)
        return entry

    def run(self, index: int) -> HttpResult:
        entry = self.entries[index]
        entry.last_result = self.workbench.replay(entry.trace, entry.override)
        return entry.last_result

    def run_all(self) -> list[HttpResult]:
        results: list[HttpResult] = []
        for index in range(len(self.entries)):
            results.append(self.run(index))
        return results


class RequestWorkbench:
    def __init__(self, client: HttpClient | None = None) -> None:
        self.client = client or HttpClient()

    def replay(self, trace: RequestTrace, override: ReplayOverride | None = None) -> HttpResult:
        override = override or ReplayOverride()
        method = (override.method or trace.method).upper()
        headers = dict(trace.headers)
        headers.update(override.headers)

        url = override.url or trace.url
        split_url = urlsplit(url)
        merged_params = dict(parse_qsl(split_url.query, keep_blank_values=True))
        merged_params.update(override.params)
        clean_url = urlunsplit((split_url.scheme, split_url.netloc, split_url.path, "", split_url.fragment))

        content_type = headers.get("Content-Type", "")
        body = override.body if override.body is not None else trace.body
        if override.body_fields:
            fields = dict(parse_qsl(str(body or ""), keep_blank_values=True))
            fields.update(override.body_fields)
            body = self._encode_form(fields)
            if content_type:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif override.json_fields:
            payload = self._decode_json_body(body)
            payload.update(override.json_fields)
            body = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        return self.client.request(method=method, url=clean_url, headers=headers, params=merged_params, body=body)

    def new_session(self, name: str = "default") -> RepeaterSession:
        return RepeaterSession(self, name)

    def diff(
        self,
        baseline: ResponseTrace,
        candidate: ResponseTrace,
        *,
        markers: list[str] | None = None,
    ) -> ResponseDiff:
        baseline_headers = baseline.headers
        candidate_headers = candidate.headers
        baseline_keys = set(baseline_headers)
        candidate_keys = set(candidate_headers)

        changed_headers = sorted(
            key for key in baseline_keys.intersection(candidate_keys)
            if baseline_headers.get(key) != candidate_headers.get(key)
        )
        added_headers = sorted(candidate_keys - baseline_keys)
        removed_headers = sorted(baseline_keys - candidate_keys)
        similarity = SequenceMatcher(a=baseline.body, b=candidate.body).ratio()
        reflections = [marker for marker in (markers or []) if marker in candidate.body and marker not in baseline.body]

        notes: list[str] = []
        if baseline.status_code != candidate.status_code:
            notes.append(f"Status changed: {baseline.status_code} -> {candidate.status_code}")
        if similarity < 0.98:
            notes.append(f"Body similarity dropped to {similarity:.2f}")
        if reflections:
            notes.append(f"New reflections observed: {', '.join(reflections)}")
        if changed_headers:
            notes.append(f"Headers changed: {', '.join(changed_headers[:5])}")

        return ResponseDiff(
            status_changed=baseline.status_code != candidate.status_code,
            body_changed=baseline.body != candidate.body,
            body_length_delta=len(candidate.body) - len(baseline.body),
            elapsed_ms_delta=candidate.elapsed_ms - baseline.elapsed_ms,
            similarity=similarity,
            added_headers=added_headers,
            removed_headers=removed_headers,
            changed_headers=changed_headers,
            new_reflections=reflections,
            notes=notes,
        )

    @staticmethod
    def _decode_json_body(body: str | bytes | None) -> dict[str, Any]:
        if body is None or body == "":
            return {}
        text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else str(body)
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return {}
        return payload if isinstance(payload, dict) else {}

    @staticmethod
    def _encode_form(fields: dict[str, Any]) -> str:
        parts = []
        for key, value in fields.items():
            parts.append(f"{key}={value}")
        return "&".join(parts)
