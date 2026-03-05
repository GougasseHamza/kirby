from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class VisionResult:
    summary: str
    labels: list[str]
    dimensions: tuple[int, int] | None = None


class VisionAnalyzer:
    """Lightweight screenshot inspector for evidence summaries."""

    def analyze(self, screenshot_path: str | Path) -> VisionResult:
        path = Path(screenshot_path)
        exists = path.exists()
        if not exists:
            return VisionResult(summary="screenshot missing", labels=["missing"], dimensions=None)

        dimensions = self._png_dimensions(path)
        labels = ["ui", "evidence", "png"]
        if dimensions:
            summary = f"screenshot present ({dimensions[0]}x{dimensions[1]})"
        else:
            summary = "screenshot present"
        return VisionResult(summary=summary, labels=labels, dimensions=dimensions)

    def _png_dimensions(self, path: Path) -> tuple[int, int] | None:
        with path.open("rb") as handle:
            header = handle.read(24)
        if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n":
            return None
        width, height = struct.unpack(">II", header[16:24])
        return width, height
