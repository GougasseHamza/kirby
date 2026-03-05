from __future__ import annotations

import json
from collections import Counter

from webhunter.models import AttackSurfaceMap, Finding, IntelligenceReport
from webhunter.validation.poc_generator import PoCGenerator


class ReportGenerator:
    def __init__(self) -> None:
        self.poc_generator = PoCGenerator()

    def generate(
        self,
        target_name: str,
        intelligence: IntelligenceReport,
        attack_surface: AttackSurfaceMap,
        findings: list[Finding],
        budget_snapshot: dict,
        coordination_log: list[dict[str, object]] | None = None,
    ) -> str:
        severity_counts = Counter(f.severity.value for f in findings)

        lines: list[str] = []
        lines.append(f"# WebHunter Report: {target_name}")
        lines.append("")
        lines.append("## Executive Summary")
        lines.append(f"- Findings: {len(findings)}")
        lines.append(f"- Assets discovered: {len(intelligence.assets)}")
        lines.append(f"- Endpoints mapped: {len(attack_surface.endpoints)}")
        lines.append(f"- Attack surface score: {intelligence.attack_surface_score}")
        lines.append("")
        lines.append("## Severity Breakdown")
        for severity in ["critical", "high", "medium", "low", "info"]:
            lines.append(f"- {severity}: {severity_counts.get(severity, 0)}")
        lines.append("")
        lines.append("## Recon Intelligence")
        lines.append("- Assets:")
        lines.extend([f"  - {asset}" for asset in intelligence.assets] or ["  - none"])
        lines.append("- Services/queries:")
        lines.extend([f"  - {service}" for service in intelligence.services[:15]] or ["  - none"])
        lines.append("")
        lines.append("## Coordination")
        for item in coordination_log or []:
            lines.append(f"- Phase: {item.get('phase')}")
            solver_order = item.get("solver_order") or []
            if solver_order:
                lines.append(f"  - Solver order: {', '.join(str(solver) for solver in solver_order)}")
            guidance = item.get("coordinator_guidance") or {}
            if isinstance(guidance, dict) and guidance:
                priority_vulns = guidance.get("priority_vulns") or []
                if priority_vulns:
                    lines.append(f"  - Priority vulns: {', '.join(str(vuln) for vuln in priority_vulns)}")
                follow_up_recon = guidance.get("follow_up_recon") or []
                if follow_up_recon:
                    lines.append(f"  - Follow-up recon: {', '.join(str(solver) for solver in follow_up_recon)}")
                follow_up_exploitation = guidance.get("follow_up_exploitation") or guidance.get("follow_up_solvers") or []
                if follow_up_exploitation:
                    lines.append(
                        f"  - Follow-up exploitation: {', '.join(str(solver) for solver in follow_up_exploitation)}"
                    )
                report_focus = guidance.get("report_focus") or []
                if report_focus:
                    lines.append(f"  - Report focus: {', '.join(str(item) for item in report_focus)}")
                notes = guidance.get("notes")
                if notes:
                    lines.append(f"  - Notes: {notes}")
        if not coordination_log:
            lines.append("- none")
        lines.append("")
        lines.append("## Findings")
        if not findings:
            lines.append("No validated findings in this run.")
        for finding in findings:
            lines.append(self.poc_generator.generate_markdown(finding))
        lines.append("")
        lines.append("## Resource Usage")
        lines.append(f"```json\n{json.dumps(budget_snapshot, indent=2, default=str)}\n```")
        return "\n".join(lines)
