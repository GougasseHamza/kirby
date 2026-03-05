from __future__ import annotations

import json

from webhunter.models import Finding


class PoCGenerator:
    def generate_markdown(self, finding: Finding) -> str:
        steps = "\n".join(f"- {step}" for step in finding.reproduction_steps)
        evidence = "\n".join(f"- {item}" for item in finding.evidence)
        metadata_sections = self._metadata_sections(finding.metadata)
        return (
            f"### {finding.title}\n"
            f"- Type: {finding.vuln_type}\n"
            f"- Severity: {finding.severity.value}\n"
            f"- Endpoint: `{finding.endpoint}`\n"
            f"\nEvidence:\n{evidence}\n\n"
            f"Reproduction:\n{steps}\n"
            f"{metadata_sections}"
        )

    def _metadata_sections(self, metadata: dict) -> str:
        sections: list[str] = []
        tool_results = metadata.get("tool_results")
        if tool_results:
            sections.append("Tool Results:")
            sections.extend(self._tool_result_lines(tool_results))
        active_probe = metadata.get("active_probe")
        if active_probe:
            sections.append("Active Probe:")
            sections.extend(self._active_probe_lines(active_probe))
        browser_artifacts = {
            key: metadata.get(key)
            for key in ["screenshot_path", "accessibility_snapshot", "vision_summary", "vision_labels", "vision_dimensions"]
            if key in metadata
        }
        if browser_artifacts:
            sections.append("Browser Artifacts:")
            sections.extend(self._browser_lines(browser_artifacts))
        solver_guidance = metadata.get("solver_guidance")
        if solver_guidance:
            sections.append("Solver Guidance:")
            sections.append(f"```json\n{json.dumps(solver_guidance, indent=2, default=str)}\n```")
        prompt_bundle = metadata.get("prompt_bundle")
        if prompt_bundle:
            sections.append("Prompt Context:")
            sections.append(f"```json\n{json.dumps(self._prompt_bundle_summary(prompt_bundle), indent=2, default=str)}\n```")
        return ("\n" + "\n".join(sections) + "\n") if sections else ""

    def _tool_result_lines(self, tool_results: dict) -> list[str]:
        lines: list[str] = []
        for kind in ("native", "mcp"):
            entries = tool_results.get(kind) or []
            if not entries:
                continue
            lines.append(f"- {kind}:")
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = entry.get("name", "unknown")
                status = entry.get("status", "unknown")
                output = entry.get("output") or {}
                summary = self._tool_output_summary(output)
                if summary:
                    lines.append(f"  - {name}: {status} ({summary})")
                else:
                    lines.append(f"  - {name}: {status}")
        lines.append(f"```json\n{json.dumps(tool_results, indent=2, default=str)}\n```")
        return lines

    def _active_probe_lines(self, active_probe: dict) -> list[str]:
        lines: list[str] = []
        parameter = active_probe.get("parameter")
        location = active_probe.get("location")
        if parameter or location:
            lines.append(f"- Target: {parameter or 'unknown'} via {location or 'unknown'}")
        baseline = active_probe.get("baseline") or {}
        if baseline:
            lines.append(
                f"- Baseline: status {baseline.get('status_code', 'unknown')}, "
                f"json={baseline.get('likely_json', False)}, stacktrace={baseline.get('has_stacktrace', False)}"
            )
        capture = active_probe.get("capture") or {}
        if capture:
            lines.append(
                f"- Capture: session {capture.get('session', 'unknown')} with {capture.get('count', 0)} requests"
            )
        proxy = active_probe.get("proxy") or {}
        if proxy and proxy.get("enabled"):
            lines.append(f"- Proxy: {proxy.get('url', 'enabled')}")
        attempts = active_probe.get("attempts") or []
        if attempts:
            lines.append("- Attempts:")
            for attempt in attempts[:5]:
                if not isinstance(attempt, dict):
                    continue
                lines.append(
                    f"  - {attempt.get('source', 'unknown')} payload `{attempt.get('payload', '')}` -> "
                    f"{attempt.get('status_code', 'unknown')}"
                )
        lines.append(f"```json\n{json.dumps(active_probe, indent=2, default=str)}\n```")
        return lines

    def _browser_lines(self, browser_artifacts: dict) -> list[str]:
        lines: list[str] = []
        screenshot_path = browser_artifacts.get("screenshot_path")
        if screenshot_path:
            lines.append(f"- Screenshot: {screenshot_path}")
        vision_summary = browser_artifacts.get("vision_summary")
        if vision_summary:
            lines.append(f"- Vision: {vision_summary}")
        labels = browser_artifacts.get("vision_labels") or []
        if labels:
            lines.append(f"- Labels: {', '.join(str(label) for label in labels)}")
        lines.append(f"```json\n{json.dumps(browser_artifacts, indent=2, default=str)}\n```")
        return lines

    def _prompt_bundle_summary(self, prompt_bundle: dict) -> dict:
        tools = prompt_bundle.get("tools") or {}
        return {
            "system_prompt_loaded": bool(prompt_bundle.get("system_prompt")),
            "environment": prompt_bundle.get("environment") or {},
            "orchestrator_context": prompt_bundle.get("orchestrator_context") or {},
            "native_tools": tools.get("native_tools") or [],
            "mcp_modules": tools.get("mcp_modules") or [],
            "configured_mcp_servers": tools.get("configured_mcp_servers") or [],
        }

    def _tool_output_summary(self, output: dict) -> str:
        if not isinstance(output, dict):
            return ""
        response = output.get("response")
        if isinstance(response, dict) and "status_code" in response:
            return f"status {response.get('status_code')}"
        diff = output.get("diff")
        if isinstance(diff, dict):
            notes = diff.get("notes") or []
            if notes:
                return str(notes[0])
            if "similarity" in diff:
                return f"similarity {diff.get('similarity')}"
        supports = output.get("supports")
        if isinstance(supports, list) and supports:
            return ", ".join(str(item) for item in supports[:3])
        inventory = output.get("inventory")
        if isinstance(inventory, dict):
            return f"{len(inventory)} categories"
        error = output.get("error")
        if error:
            return str(error)
        return ""
