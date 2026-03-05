from __future__ import annotations

from dataclasses import dataclass
from itertools import islice
from pathlib import Path


@dataclass(slots=True)
class WordlistSource:
    category: str
    name: str
    path: Path
    origin: str


class WordlistCatalog:
    LOCAL_ROOT = Path(__file__).resolve().parent / "wordlists"

    CATEGORY_PATHS: dict[str, list[tuple[str, str, str]]] = {
        "common_paths": [
            ("repo-common-paths", "local", "common_paths.txt"),
            ("common", "global", "common/common.txt"),
            ("dirbuster-medium", "global", "dirbuster/directory-list-2.3-medium.txt"),
        ],
        "api_endpoints": [
            ("repo-api-endpoints", "local", "api_endpoints.txt"),
        ],
        "parameter_names": [
            ("repo-parameter-names", "local", "parameter_names.txt"),
        ],
        "subdomains": [
            ("seclists-subdomains-top5000", "global", "SecLists/Discovery/DNS/subdomains-top1million-5000.txt"),
        ],
        "xss": [
            ("xss-portswigger", "global", "SecLists/Fuzzing/XSS/robot-friendly/XSS-Cheat-Sheet-PortSwigger.txt"),
            ("xss-polyglots", "global", "SecLists/Fuzzing/XSS/Polyglots/XSS-Polyglots.txt"),
        ],
        "sqli": [
            ("sqli-generic", "global", "SecLists/Fuzzing/Databases/SQLi/Generic-SQLi.txt"),
            ("sqli-polyglots", "global", "SecLists/Fuzzing/Databases/SQLi/SQLi-Polyglots.txt"),
            ("sqli-auth-bypass", "global", "SecLists/Fuzzing/Databases/SQLi/sqli.auth.bypass.txt"),
        ],
        "path_traversal": [
            ("lfi-jhaddix", "global", "SecLists/Fuzzing/LFI/LFI-Jhaddix.txt"),
            ("lfi-linux-windows", "global", "SecLists/Fuzzing/LFI/LFI-linux-and-windows_by-1N3@CrowdShield.txt"),
        ],
        "jwt_secrets": [
            ("jwt-secrets", "global", "SecLists/Passwords/scraped-JWT-secrets.txt"),
        ],
    }

    def __init__(self, root: str | Path = "/usr/share/wordlists") -> None:
        self.root = Path(root)

    def sources_for(self, category: str) -> list[WordlistSource]:
        entries = self.CATEGORY_PATHS.get(category, [])
        sources: list[WordlistSource] = []
        for name, location, relative_path in entries:
            base = self.LOCAL_ROOT if location == "local" else self.root
            path = base / relative_path
            if path.exists():
                origin = "repo" if location == "local" else "system"
                sources.append(WordlistSource(category=category, name=name, path=path, origin=origin))
        return sources

    def sample(self, category: str, limit: int = 12, per_source_limit: int = 8) -> list[str]:
        samples: list[str] = []
        for source in self.sources_for(category):
            samples.extend(self._read_wordlist(source.path, per_source_limit))
            if len(samples) >= limit:
                break
        return list(dict.fromkeys(samples))[:limit]

    def inventory(self, categories: list[str] | None = None) -> dict[str, list[str]]:
        selected = categories or sorted(self.CATEGORY_PATHS)
        return {
            category: [str(source.path) for source in self.sources_for(category)]
            for category in selected
        }

    def _read_wordlist(self, path: Path, limit: int) -> list[str]:
        entries: list[str] = []
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in islice(handle, 0, 20_000):
                candidate = line.strip()
                if not candidate or candidate.startswith("#"):
                    continue
                entries.append(candidate)
                if len(entries) >= limit:
                    break
        return entries
