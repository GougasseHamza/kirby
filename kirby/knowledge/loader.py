from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path


PATTERN_DIR = Path(__file__).resolve().parent / "vuln_patterns"


@lru_cache(maxsize=None)
def load_pattern_file(filename: str) -> dict[str, list[str]]:
    path = PATTERN_DIR / filename
    with path.open(encoding="utf-8") as handle:
        raw = json.load(handle)

    if not isinstance(raw, dict):
        return {}

    normalized: dict[str, list[str]] = {}
    for key, value in raw.items():
        if isinstance(value, list):
            normalized[str(key)] = [str(entry) for entry in value]
    return normalized
