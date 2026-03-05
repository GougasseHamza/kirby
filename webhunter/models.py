from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SolverStatus(str, Enum):
    CONFIRMED = "confirmed"
    EXHAUSTED = "exhausted"
    TIMEOUT = "timeout"
    ERROR = "error"


@dataclass(slots=True)
class TargetScope:
    domains: list[str]
    exclude: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Credential:
    username: str
    password: str
    session_cookie: str | None = None


@dataclass(slots=True)
class ProgramConfig:
    platform: str = "custom"
    program_handle: str = ""
    bounty_table: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class Preferences:
    priority_vulns: list[str] = field(default_factory=list)
    skip_vulns: list[str] = field(default_factory=list)
    max_requests_per_second: int = 10
    respect_robots_txt: bool = False
    stealth_mode: bool = False
    base_url: str = ""
    wordlist_root: str = "/usr/share/wordlists"
    active_http_probing: bool = False
    request_scheme: str = "https"
    browser_capture: bool = False
    proxy_listener: bool = False
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 0


@dataclass(slots=True)
class TargetConfig:
    name: str
    scope: TargetScope
    credentials: dict[str, Credential] = field(default_factory=dict)
    program: ProgramConfig = field(default_factory=ProgramConfig)
    preferences: Preferences = field(default_factory=Preferences)


@dataclass(slots=True)
class GlobalLimit:
    max_llm_calls: int = 500
    max_http_requests: int = 10_000
    max_wall_time_minutes: int = 120
    max_cost_usd: float = 50.0


@dataclass(slots=True)
class SolverLimit:
    max_llm_calls: int = 50
    max_http_requests: int = 500
    max_wall_time_minutes: int = 15
    early_stop_after_no_progress: int = 10


@dataclass(slots=True)
class PhaseLimit:
    max_time_minutes: int


@dataclass(slots=True)
class ResourceLimits:
    global_limit: GlobalLimit = field(default_factory=GlobalLimit)
    per_solver: SolverLimit = field(default_factory=SolverLimit)
    per_phase: dict[str, PhaseLimit] = field(default_factory=dict)


@dataclass(slots=True)
class AttackSurfaceItem:
    endpoint: str
    method: str
    params: list[str] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DiscoveredForm:
    page_url: str
    action: str
    method: str
    input_names: list[str] = field(default_factory=list)
    input_types: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PageSnapshot:
    url: str
    status_code: int
    title: str = ""
    links: list[str] = field(default_factory=list)
    forms: list[DiscoveredForm] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)


@dataclass(slots=True)
class DiscoveryResult:
    pages: list[PageSnapshot] = field(default_factory=list)
    site_map: list[str] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    forms: list[DiscoveredForm] = field(default_factory=list)
    js_sources: list[str] = field(default_factory=list)
    robots_entries: list[str] = field(default_factory=list)
    sitemap_entries: list[str] = field(default_factory=list)
    response_headers: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class AttackSurfaceMap:
    endpoints: list[AttackSurfaceItem] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    discovery: DiscoveryResult | None = None


@dataclass(slots=True)
class SolverTask:
    phase: str
    solver_name: str
    target_domain: str
    attack_surface: AttackSurfaceMap | None = None
    hints: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ActionResult:
    success: bool
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    progress_made: bool = False


@dataclass(slots=True)
class SolverResult:
    solver_name: str
    status: SolverStatus
    observations: list[str] = field(default_factory=list)
    findings: list["Finding"] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Finding:
    id: str
    title: str
    vuln_type: str
    severity: Severity
    endpoint: str
    evidence: list[str]
    reproduction_steps: list[str]
    created_at: str = field(default_factory=utc_now_iso)
    tags: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    validated: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class IntelligenceReport:
    assets: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    discovered_secrets: list[str] = field(default_factory=list)
    attack_surface_score: float = 0.0
    sources: list[str] = field(default_factory=list)


@dataclass(slots=True)
class RequestTrace:
    method: str
    url: str
    headers: dict[str, str]
    body: str | None
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass(slots=True)
class ResponseTrace:
    status_code: int
    headers: dict[str, str]
    body: str
    elapsed_ms: int
    timestamp: str = field(default_factory=utc_now_iso)
