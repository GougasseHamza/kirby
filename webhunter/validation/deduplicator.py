from __future__ import annotations

from webhunter.models import Finding


class Deduplicator:
    def deduplicate(self, findings: list[Finding]) -> list[Finding]:
        deduped: dict[tuple[str, str], Finding] = {}
        for finding in findings:
            key = (finding.vuln_type, finding.endpoint)
            deduped.setdefault(key, finding)
        return list(deduped.values())
