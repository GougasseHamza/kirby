from __future__ import annotations

import ast
from dataclasses import dataclass, field

from urllib.parse import urlparse

from kirby.models import (
    AttackSurfaceItem,
    AttackSurfaceMap,
    DiscoveredForm,
    DiscoveryResult,
    Finding,
    IntelligenceReport,
    SolverResult,
)
from kirby.perception.attack_surface_inference import infer_attack_surface_item


def _to_relative(url: str) -> str:
    """Convert an absolute URL to a relative path for endpoint storage."""
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _normalize_endpoint_candidate(candidate: object) -> str | None:
    if isinstance(candidate, dict):
        for key in ("endpoint", "url", "path"):
            value = candidate.get(key)
            if isinstance(value, str) and value.strip():
                return _normalize_endpoint_candidate(value)
        return None

    if not isinstance(candidate, str):
        return None

    value = candidate.strip()
    if not value:
        return None

    # Sometimes an LLM returns a stringified request dict. Attempt to recover the URL.
    if value.startswith("{") and "url" in value:
        try:
            parsed = ast.literal_eval(value)
        except (ValueError, SyntaxError):
            parsed = None
        if isinstance(parsed, dict):
            return _normalize_endpoint_candidate(parsed)
        return None

    if value.startswith(("http://", "https://")):
        return _to_relative(value)
    if value.startswith("/"):
        return value
    return None


@dataclass(slots=True)
class AggregatedState:
    intelligence: IntelligenceReport = field(default_factory=IntelligenceReport)
    attack_surface: AttackSurfaceMap = field(default_factory=AttackSurfaceMap)
    findings: list[Finding] = field(default_factory=list)


class Aggregator:
    def merge_discovery(self, results: list[SolverResult], state: AggregatedState | None = None) -> AggregatedState:
        state = state or AggregatedState()

        for result in results:
            if result.solver_name != "discovery":
                continue
            context = result.metadata.get("context") or {}
            discovery: DiscoveryResult | None = context.get("discovery_result")
            if discovery is None:
                continue

            # Store discovery result on attack surface
            state.attack_surface.discovery = discovery

            # Merge tech stack
            if discovery.tech_stack:
                existing = set(state.attack_surface.tech_stack)
                for tech in discovery.tech_stack:
                    if tech not in existing:
                        state.attack_surface.tech_stack.append(tech)

            # Convert discovered forms to AttackSurfaceItem entries
            for form in discovery.forms:
                state.attack_surface.endpoints.append(
                    infer_attack_surface_item(
                        AttackSurfaceItem(
                            endpoint=_to_relative(form.action),
                            method=form.method,
                            params=list(form.input_names),
                            context={"source": "discovery_form", "page_url": form.page_url},
                        )
                    )
                )

            # Convert JS endpoint profiles to AttackSurfaceItem entries
            endpoint_profiles = context.get("endpoint_profiles") or []
            for profile in endpoint_profiles:
                if not isinstance(profile, dict):
                    continue
                raw_endpoint = _normalize_endpoint_candidate(profile.get("endpoint") or "/")
                if not raw_endpoint:
                    continue
                state.attack_surface.endpoints.append(
                    infer_attack_surface_item(
                        AttackSurfaceItem(
                            endpoint=raw_endpoint,
                            method=str(profile.get("method") or "GET"),
                            params=[str(p) for p in (profile.get("params") or [])],
                            context={"source": "discovery_js", **dict(profile.get("context") or {})},
                        )
                    )
                )

            # Add site map URLs to intelligence assets
            for url in discovery.site_map:
                if url not in state.intelligence.assets:
                    state.intelligence.assets.append(url)
                state.attack_surface.endpoints.append(
                    infer_attack_surface_item(
                        AttackSurfaceItem(
                            endpoint=_to_relative(url),
                            method="GET",
                            params=[],
                            context={"source": "discovery_site_map"},
                        )
                    )
                )

        # Deduplicate endpoints
        deduped: dict[tuple[str, str, tuple[str, ...]], AttackSurfaceItem] = {}
        for item in state.attack_surface.endpoints:
            key = (item.method.upper(), item.endpoint, tuple(item.params))
            deduped[key] = infer_attack_surface_item(item)
        state.attack_surface.endpoints = list(deduped.values())

        return state

    def merge_recon(self, results: list[SolverResult], state: AggregatedState | None = None) -> AggregatedState:
        state = state or AggregatedState()

        for result in results:
            context = result.metadata.get("context") or {}
            if result.solver_name == "subdomain":
                state.intelligence.assets.extend(context.get("subdomains") or [])
            elif result.solver_name == "shodan":
                state.intelligence.services.extend(context.get("queries") or [])
            elif result.solver_name in {"google_dork", "github"}:
                state.intelligence.sources.extend(context.get("queries") or [])
            elif result.solver_name == "js_analysis":
                endpoint_profiles = context.get("endpoint_profiles") or []
                if endpoint_profiles:
                    for profile in endpoint_profiles:
                        if not isinstance(profile, dict):
                            continue
                        normalized_endpoint = _normalize_endpoint_candidate(profile.get("endpoint") or "/")
                        if not normalized_endpoint:
                            continue
                        state.attack_surface.endpoints.append(
                            infer_attack_surface_item(
                                AttackSurfaceItem(
                                    endpoint=normalized_endpoint,
                                    method=str(profile.get("method") or "GET"),
                                    params=[str(param) for param in (profile.get("params") or [])],
                                    context=dict(profile.get("context") or {}),
                                )
                            )
                        )
                else:
                    endpoints = context.get("endpoints") or []
                    for endpoint in endpoints:
                        normalized_endpoint = _normalize_endpoint_candidate(endpoint)
                        if not normalized_endpoint:
                            continue
                        state.attack_surface.endpoints.append(
                            infer_attack_surface_item(
                                AttackSurfaceItem(endpoint=normalized_endpoint, method="GET", params=[])
                            )
                        )

        # Deduplicate lists while preserving order.
        state.intelligence.assets = list(dict.fromkeys(state.intelligence.assets))
        state.intelligence.services = list(dict.fromkeys(state.intelligence.services))
        state.intelligence.sources = list(dict.fromkeys(state.intelligence.sources))

        if not state.attack_surface.endpoints:
            # Baseline fallback map for exploitation solvers in dry mode.
            state.attack_surface.endpoints.extend(
                [
                    AttackSurfaceItem(endpoint="/api/users/{id}", method="GET", params=["id"]),
                    AttackSurfaceItem(endpoint="/api/search", method="GET", params=["q", "page"]),
                    AttackSurfaceItem(endpoint="/api/profile/update", method="POST", params=["name", "avatar"]),
                    AttackSurfaceItem(endpoint="/api/webhook/test", method="POST", params=["url"]),
                ]
            )
            state.attack_surface.endpoints = [
                infer_attack_surface_item(item) for item in state.attack_surface.endpoints
            ]
        else:
            state.attack_surface.endpoints = [
                infer_attack_surface_item(item) for item in state.attack_surface.endpoints
            ]

        deduped_endpoints: dict[tuple[str, str, tuple[str, ...]], AttackSurfaceItem] = {}
        for item in state.attack_surface.endpoints:
            key = (item.method.upper(), item.endpoint, tuple(item.params))
            deduped_endpoints[key] = infer_attack_surface_item(item)
        state.attack_surface.endpoints = list(deduped_endpoints.values())

        state.attack_surface.tech_stack = ["unknown"]
        state.attack_surface.notes = ["MVP attack surface synthesized from recon outputs"]
        state.intelligence.attack_surface_score = round(min(10.0, len(state.attack_surface.endpoints) / 2), 2)

        return state

    def merge_findings(self, results: list[SolverResult], state: AggregatedState) -> AggregatedState:
        findings: list[Finding] = list(state.findings)
        for result in results:
            findings.extend(result.findings)

        # Deduplicate by id.
        deduped: dict[str, Finding] = {finding.id: finding for finding in findings}
        state.findings = list(deduped.values())
        return state
