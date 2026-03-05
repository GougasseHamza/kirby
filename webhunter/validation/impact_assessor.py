from __future__ import annotations

from webhunter.models import Finding, Severity


class ImpactAssessor:
    DEFAULT_CVSS = {
        Severity.CRITICAL: 9.4,
        Severity.HIGH: 8.1,
        Severity.MEDIUM: 6.4,
        Severity.LOW: 3.8,
        Severity.INFO: 0.0,
    }

    def assess(self, finding: Finding) -> Finding:
        if finding.cvss_score is None:
            finding.cvss_score = self.DEFAULT_CVSS[finding.severity]
        return finding
