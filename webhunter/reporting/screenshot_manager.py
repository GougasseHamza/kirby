from __future__ import annotations

from pathlib import Path

from webhunter.perception.browser_manager import BrowserManager


class ScreenshotManager:
    def __init__(self, base_dir: str | Path = "screenshots") -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def reserve_path(self, finding_id: str) -> Path:
        return self.base_dir / f"{finding_id}.png"

    def capture(self, browser: BrowserManager, url: str, finding_id: str) -> Path:
        path = self.reserve_path(finding_id)
        browser.capture_screenshot(url, path)
        return path
