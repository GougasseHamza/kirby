from __future__ import annotations

from pathlib import Path


class PromptLoader:
    def __init__(self, root: str | Path | None = None) -> None:
        package_root = Path(__file__).resolve().parents[1]
        self.root = Path(root) if root else package_root
        self.coordinator_dir = self.root / "coordinator" / "prompts"
        self.solver_dir = self.root / "solvers" / "prompts"

    def coordinator_prompt(self) -> str:
        return self._read(self.coordinator_dir / "coordinator_system.md")

    def solver_prompt(self, solver_name: str) -> str:
        mapping = {
            "discovery": "discovery_system.md",
            "google_dork": "recon_system.md",
            "github": "recon_system.md",
            "shodan": "recon_system.md",
            "subdomain": "recon_system.md",
            "js_analysis": "recon_system.md",
            "xss": "xss_system.md",
            "sqli": "sqli_system.md",
            "idor": "idor_system.md",
            "ssti": "ssti_system.md",
            "ssrf": "ssrf_system.md",
        }
        filename = mapping.get(solver_name)
        if not filename:
            return ""
        return self._read(self.solver_dir / filename)

    def _read(self, path: Path) -> str:
        if not path.exists():
            return ""
        return path.read_text(encoding="utf-8").strip()
