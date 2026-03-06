from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from kirby.models import (
    Credential,
    GlobalLimit,
    PhaseLimit,
    Preferences,
    ProgramConfig,
    ResourceLimits,
    SolverLimit,
    TargetConfig,
    TargetScope,
)


class ConfigError(ValueError):
    pass


def load_env_exports(path: str | Path, *, override: bool = False) -> int:
    """Load KEY=VALUE or export KEY=VALUE lines into os.environ."""
    file_path = Path(path)
    if not file_path.exists():
        return 0

    loaded = 0
    for raw_line in file_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if value[:1] in {'"', "'"} and value[-1:] == value[:1]:
            value = value[1:-1]

        if override or key not in os.environ:
            os.environ[key] = value
            loaded += 1

    return loaded


def _read_yaml(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.exists():
        raise ConfigError(f"Config file not found: {file_path}")
    with file_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"Expected mapping in {file_path}, got {type(data).__name__}")
    return data


def load_target_config(path: str | Path) -> TargetConfig:
    raw = _read_yaml(path)
    target = raw.get("target")
    if not isinstance(target, dict):
        raise ConfigError("target.yml must include a 'target' object")

    name = str(target.get("name") or "Unknown Target")
    scope_raw = target.get("scope") or {}
    domains = list(scope_raw.get("domains") or [])
    exclude = list(scope_raw.get("exclude") or [])
    if not domains:
        raise ConfigError("target.scope.domains must contain at least one domain")

    creds: dict[str, Credential] = {}
    credentials_raw = target.get("credentials") or {}
    for alias, value in credentials_raw.items():
        if not isinstance(value, dict):
            continue
        creds[str(alias)] = Credential(
            username=str(value.get("username") or ""),
            password=str(value.get("password") or ""),
            session_cookie=value.get("session_cookie"),
        )

    program_raw = target.get("program") or {}
    program = ProgramConfig(
        platform=str(program_raw.get("platform") or "custom"),
        program_handle=str(program_raw.get("program_handle") or ""),
        bounty_table=dict(program_raw.get("bounty_table") or {}),
    )

    pref_raw = target.get("preferences") or {}
    prefs = Preferences(
        priority_vulns=list(pref_raw.get("priority_vulns") or []),
        skip_vulns=list(pref_raw.get("skip_vulns") or []),
        max_requests_per_second=int(pref_raw.get("max_requests_per_second") or 10),
        respect_robots_txt=bool(pref_raw.get("respect_robots_txt") or False),
        stealth_mode=bool(pref_raw.get("stealth_mode") or False),
        base_url=str(pref_raw.get("base_url") or ""),
        wordlist_root=str(pref_raw.get("wordlist_root") or "/usr/share/wordlists"),
        active_http_probing=bool(pref_raw.get("active_http_probing") or False),
        request_scheme=str(pref_raw.get("request_scheme") or "https"),
        browser_capture=bool(pref_raw.get("browser_capture") or False),
        proxy_listener=bool(pref_raw.get("proxy_listener") or False),
        proxy_host=str(pref_raw.get("proxy_host") or "127.0.0.1"),
        proxy_port=int(pref_raw.get("proxy_port") or 0),
    )

    return TargetConfig(
        name=name,
        scope=TargetScope(domains=domains, exclude=exclude),
        credentials=creds,
        program=program,
        preferences=prefs,
    )


def load_resource_limits(path: str | Path) -> ResourceLimits:
    raw = _read_yaml(path)

    global_raw = raw.get("global") or {}
    global_limit = GlobalLimit(
        max_llm_calls=int(global_raw.get("max_llm_calls") or 500),
        max_http_requests=int(global_raw.get("max_http_requests") or 10_000),
        max_wall_time_minutes=int(global_raw.get("max_wall_time_minutes") or 120),
        max_cost_usd=float(global_raw.get("max_cost_usd") or 50.0),
    )

    per_solver_raw = raw.get("per_solver") or {}
    per_solver = SolverLimit(
        max_llm_calls=int(per_solver_raw.get("max_llm_calls") or 50),
        max_http_requests=int(per_solver_raw.get("max_http_requests") or 500),
        max_wall_time_minutes=int(per_solver_raw.get("max_wall_time_minutes") or 15),
        early_stop_after_no_progress=int(per_solver_raw.get("early_stop_after_no_progress") or 10),
    )

    phase_limits: dict[str, PhaseLimit] = {}
    for phase_name, cfg in (raw.get("per_phase") or {}).items():
        if not isinstance(cfg, dict):
            continue
        phase_limits[str(phase_name)] = PhaseLimit(
            max_time_minutes=int(cfg.get("max_time_minutes") or 30)
        )

    return ResourceLimits(
        global_limit=global_limit,
        per_solver=per_solver,
        per_phase=phase_limits,
    )
