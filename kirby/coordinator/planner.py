from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from kirby.execution.resource_limiter import ResourceLimiter
from kirby.llm.advisor import PromptAdvisor
from kirby.models import AttackSurfaceMap, SolverTask, TargetConfig


@dataclass(slots=True)
class Plan:
    passive_recon: list[SolverTask]
    exploitation: list[SolverTask]


class Planner:
    RECON_SOLVERS = ["discovery", "google_dork", "github", "shodan", "subdomain", "js_analysis"]

    VULN_TO_SOLVER = {
        "basic_web": "basic_web",
        "xss": "xss",
        "sqli": "sqli",
        "idor": "idor",
        "ssti": "ssti",
        "ssrf": "ssrf",
        "path_traversal": "path_traversal",
        "upload": "upload",
        "auth_bypass": "auth_bypass",
        "secret_validation": "secret_validation",
    }

    def __init__(self, limiter: ResourceLimiter | None = None, prompt_advisor: PromptAdvisor | None = None) -> None:
        self.limiter = limiter
        self.prompt_advisor = prompt_advisor or PromptAdvisor()

    def build_plan(
        self,
        target: TargetConfig,
        attack_surface: AttackSurfaceMap | None = None,
        recon_hints: dict | None = None,
    ) -> Plan:
        passive_tasks: list[SolverTask] = []
        exploitation_tasks: list[SolverTask] = []

        root_domain = self._primary_domain(target)
        base_hints = self._default_hints(target)
        if recon_hints:
            base_hints.update(recon_hints)
        coordinator_bundle = self.prompt_advisor.coordinator_bundle(target, attack_surface, base_hints)
        base_hints["coordinator_bundle"] = coordinator_bundle
        coordinator_guidance = self.prompt_advisor.coordinator_advice(
            target=target,
            attack_surface=attack_surface,
            hints=base_hints,
            limiter=self.limiter,
        )
        if coordinator_guidance:
            base_hints["coordinator_guidance"] = coordinator_guidance
        for solver_name in self._ordered_recon_solvers(coordinator_guidance):
            task_hints = self._task_hints(base_hints, coordinator_guidance, solver_name)
            passive_tasks.append(
                SolverTask(
                    phase="passive_recon",
                    solver_name=solver_name,
                    target_domain=root_domain,
                    hints=task_hints,
                )
            )

        selected_vulns = [
            vuln
            for vuln in (target.preferences.priority_vulns or list(self.VULN_TO_SOLVER.keys()))
            if vuln not in set(target.preferences.skip_vulns or [])
        ]
        selected_vulns = self._prioritize_with_guidance(selected_vulns, coordinator_guidance)

        for vuln in selected_vulns:
            solver_name = self.VULN_TO_SOLVER.get(vuln)
            if not solver_name:
                continue
            task_hints = self._task_hints(base_hints, coordinator_guidance, solver_name)
            exploitation_tasks.append(
                SolverTask(
                    phase="exploitation",
                    solver_name=solver_name,
                    target_domain=root_domain,
                    attack_surface=attack_surface,
                    hints=task_hints,
                )
            )

        # Always run baseline hardening checks unless explicitly skipped.
        if "basic_web" not in set(target.preferences.skip_vulns or []) and not any(
            task.solver_name == "basic_web" for task in exploitation_tasks
        ):
            exploitation_tasks.append(
                SolverTask(
                    phase="exploitation",
                    solver_name="basic_web",
                    target_domain=root_domain,
                    attack_surface=attack_surface,
                    hints=self._task_hints(base_hints, coordinator_guidance, "basic_web"),
                )
            )

        return Plan(passive_recon=passive_tasks, exploitation=exploitation_tasks)

    def build_follow_up_tasks(
        self,
        target: TargetConfig,
        solver_names: list[str],
        attack_surface: AttackSurfaceMap | None = None,
        recon_hints: dict | None = None,
    ) -> list[SolverTask]:
        root_domain = self._primary_domain(target)
        base_hints = self._default_hints(target)
        if recon_hints:
            base_hints.update(recon_hints)
        guidance = base_hints.get("coordinator_guidance") if isinstance(base_hints.get("coordinator_guidance"), dict) else None
        tasks: list[SolverTask] = []
        for solver_name in solver_names:
            normalized = self._normalize_solver_name(solver_name)
            if not normalized:
                continue
            tasks.append(
                SolverTask(
                    phase=self._phase_for_solver(normalized),
                    solver_name=normalized,
                    target_domain=root_domain,
                    attack_surface=attack_surface,
                    hints=self._task_hints(base_hints, guidance, normalized),
                )
            )
        return tasks

    def build_follow_up_plan(
        self,
        target: TargetConfig,
        guidance: dict | None,
        attack_surface: AttackSurfaceMap | None = None,
        recon_hints: dict | None = None,
    ) -> Plan:
        guidance = guidance or {}
        passive_recon = self.build_follow_up_tasks(
            target=target,
            solver_names=[str(item) for item in self._guided_follow_up_solvers(guidance, phase="passive_recon")],
            attack_surface=attack_surface,
            recon_hints=recon_hints,
        )
        exploitation = self.build_follow_up_tasks(
            target=target,
            solver_names=[str(item) for item in self._guided_follow_up_solvers(guidance, phase="exploitation")],
            attack_surface=attack_surface,
            recon_hints=recon_hints,
        )
        return Plan(
            passive_recon=[task for task in passive_recon if task.phase == "passive_recon"],
            exploitation=[task for task in exploitation if task.phase == "exploitation"],
        )

    def _primary_domain(self, target: TargetConfig) -> str:
        domain = target.scope.domains[0]
        return domain.lstrip("*.")

    def _default_hints(self, target: TargetConfig) -> dict:
        prefs = target.preferences
        return {
            "base_url": prefs.base_url,
            "wordlist_root": prefs.wordlist_root,
            "active_http_probing": prefs.active_http_probing,
            "request_scheme": prefs.request_scheme,
            "browser_capture": prefs.browser_capture,
            "proxy_listener": prefs.proxy_listener,
            "proxy_host": prefs.proxy_host,
            "proxy_port": prefs.proxy_port,
        }

    def _prioritize_with_guidance(self, selected_vulns: list[str], guidance: dict | None) -> list[str]:
        if not guidance:
            return selected_vulns
        desired = [str(item) for item in (guidance.get("priority_vulns") or [])]
        ordered = [vuln for vuln in desired if vuln in selected_vulns]
        ordered.extend(vuln for vuln in selected_vulns if vuln not in ordered)
        return ordered

    def _ordered_recon_solvers(self, guidance: dict | None) -> list[str]:
        # Exclude discovery — it runs in its own phase via build_discovery_plan()
        base = [s for s in self.RECON_SOLVERS if s != "discovery"]
        if not guidance:
            return base
        desired = [str(item) for item in (guidance.get("solver_order") or guidance.get("recon_focus") or [])]
        ordered = [solver for solver in desired if solver in base]
        ordered.extend(solver for solver in base if solver not in ordered)
        return ordered

    def _task_hints(self, base_hints: dict, guidance: dict | None, solver_name: str) -> dict:
        hints = dict(base_hints)
        guidance = guidance or {}
        solver_hints = guidance.get("solver_hints") or {}
        tool_plan = guidance.get("tool_plan") or {}
        mcp_modules = guidance.get("mcp_modules") or {}
        if isinstance(solver_hints, dict):
            solver_hint = solver_hints.get(solver_name)
            if isinstance(solver_hint, dict):
                hints.update(solver_hint)
                hints["solver_hint"] = solver_hint
        if isinstance(tool_plan, dict):
            hints["tool_plan"] = tool_plan.get(solver_name) or []
        if isinstance(mcp_modules, dict):
            hints["mcp_modules"] = mcp_modules.get(solver_name) or []
        return hints

    def _guided_follow_up_solvers(self, guidance: dict, phase: str) -> list[str]:
        explicit_key = "follow_up_recon" if phase == "passive_recon" else "follow_up_exploitation"
        explicit = guidance.get(explicit_key) or []
        if isinstance(explicit, list):
            normalized = [name for item in explicit if (name := self._normalize_solver_name(item))]
        else:
            normalized = []
        if normalized:
            return list(dict.fromkeys(normalized))
        fallback = guidance.get("follow_up_solvers") or []
        if not isinstance(fallback, list):
            return []
        filtered = [
            name
            for item in fallback
            if (name := self._normalize_solver_name(item)) and self._phase_for_solver(name) == phase
        ]
        return list(dict.fromkeys(filtered))

    def _normalize_solver_name(self, solver_name: Any) -> str:
        if isinstance(solver_name, dict):
            for key in ("solver", "solver_name", "name", "vuln_type", "vulnerability", "type"):
                value = solver_name.get(key)
                if isinstance(value, str) and value:
                    solver_name = value
                    break
            else:
                return ""
        if not isinstance(solver_name, str):
            return ""
        normalized = solver_name.strip()
        if not normalized:
            return ""
        canonical = normalized.lower().replace("-", "_").replace(" ", "_")
        direct = self.VULN_TO_SOLVER.get(canonical)
        if direct:
            return direct

        known = set(self.RECON_SOLVERS) | set(self.VULN_TO_SOLVER.values())
        if canonical in known:
            return canonical

        aliases = {
            "sqli": "sqli",
            "sql injection": "sqli",
            "xss": "xss",
            "cross site scripting": "xss",
            "idor": "idor",
            "insecure direct object reference": "idor",
            "ssrf": "ssrf",
            "server side request forgery": "ssrf",
            "basic web": "basic_web",
        }
        lowered = normalized.lower()
        for alias, mapped in aliases.items():
            if alias in lowered:
                return mapped
        return ""

    def build_discovery_plan(self, target: TargetConfig) -> Plan:
        root_domain = self._primary_domain(target)
        base_hints = self._default_hints(target)
        task = SolverTask(
            phase="discovery",
            solver_name="discovery",
            target_domain=root_domain,
            hints=base_hints,
        )
        return Plan(passive_recon=[task], exploitation=[])

    def _phase_for_solver(self, solver_name: str) -> str:
        if solver_name == "discovery":
            return "discovery"
        return "passive_recon" if solver_name in self.RECON_SOLVERS else "exploitation"
