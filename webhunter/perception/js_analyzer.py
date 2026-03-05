from __future__ import annotations

import re
from dataclasses import dataclass, field


class JSAnalyzer:
    """Extracts URL-like endpoints from JavaScript source files."""

    ENDPOINT_RE = re.compile(r"['\"](/[^'\"\s]{2,})['\"]")
    FETCH_START_RE = re.compile(r"fetch\(\s*['\"](?P<endpoint>/[^'\"\s]{2,})['\"]\s*,\s*(?P<options>\{)", re.DOTALL)
    METHOD_RE = re.compile(r"method\s*:\s*['\"](?P<method>[A-Za-z]+)['\"]", re.IGNORECASE)
    CONTENT_TYPE_RE = re.compile(r"Content-Type['\"]?\s*:\s*['\"](?P<ctype>[^'\"]+)['\"]", re.IGNORECASE)
    JSON_BODY_RE = re.compile(r"JSON\.stringify\(\s*\{(?P<body>.*?)\}\s*\)", re.DOTALL)
    BODY_KEY_RE = re.compile(r"(?P<key>[A-Za-z0-9_]+)\s*:")

    @dataclass(slots=True)
    class EndpointProfile:
        endpoint: str
        method: str = "GET"
        params: list[str] = field(default_factory=list)
        context: dict[str, str | list[str]] = field(default_factory=dict)

    def extract_endpoints(self, source: str) -> list[str]:
        return sorted({match.group(1) for match in self.ENDPOINT_RE.finditer(source)})

    def extract_endpoint_profiles(self, source: str) -> list[EndpointProfile]:
        profiles: dict[str, JSAnalyzer.EndpointProfile] = {}
        for endpoint, options in self._iter_fetch_calls(source):
            method_match = self.METHOD_RE.search(options)
            method = method_match.group("method").upper() if method_match else "GET"
            content_type_match = self.CONTENT_TYPE_RE.search(options)
            content_type = content_type_match.group("ctype") if content_type_match else ""
            params = _extract_query_params(endpoint)
            context: dict[str, str | list[str]] = {}
            if content_type:
                context["content_type"] = content_type
                if "application/json" in content_type.lower():
                    context["probe_location"] = "json"
            body_match = self.JSON_BODY_RE.search(options)
            if body_match:
                body_keys = [item.group("key") for item in self.BODY_KEY_RE.finditer(body_match.group("body"))]
                if body_keys:
                    params.extend(body_keys)
                    context["probe_location"] = "json"
            profiles[endpoint] = JSAnalyzer.EndpointProfile(
                endpoint=endpoint,
                method=method,
                params=list(dict.fromkeys(params)),
                context=context,
            )

        for endpoint in self.extract_endpoints(source):
            profiles.setdefault(endpoint, JSAnalyzer.EndpointProfile(endpoint=endpoint))

        return sorted(profiles.values(), key=lambda item: item.endpoint)

    def _iter_fetch_calls(self, source: str) -> list[tuple[str, str]]:
        calls: list[tuple[str, str]] = []
        for match in self.FETCH_START_RE.finditer(source):
            endpoint = match.group("endpoint")
            options_start = match.start("options")
            options = _extract_balanced_braces(source, options_start)
            if options:
                calls.append((endpoint, options))
        return calls


def _extract_query_params(endpoint: str) -> list[str]:
    if "?" not in endpoint:
        return []
    query = endpoint.split("?", 1)[1]
    names = []
    for part in query.split("&"):
        name = part.split("=", 1)[0].strip()
        if name:
            names.append(name)
    return list(dict.fromkeys(names))


def _extract_balanced_braces(source: str, start: int) -> str:
    depth = 0
    for index in range(start, len(source)):
        char = source[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    return source[start:]
