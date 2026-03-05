from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path


class _TitleParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.title = ""

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() == "title":
            self.in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title and not self.title:
            self.title = data.strip()


@dataclass(slots=True)
class BrowserEvent:
    type: str
    payload: dict


@dataclass(slots=True)
class BrowserSnapshot:
    url: str
    title: str
    dom_path: str | None
    screenshot_path: str | None


class BrowserManager:
    """Chromium-backed browser helper with graceful fallback."""

    def __init__(self, binary: str | None = None, workdir: str | Path = "browser_artifacts") -> None:
        self.binary = binary or shutil.which("chromium-browser") or shutil.which("chromium")
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.connected = False

    def connect(self) -> None:
        if not self.binary:
            raise RuntimeError("No Chromium binary available for browser automation")
        self.connected = True

    def close(self) -> None:
        self.connected = False

    def snapshot_accessibility_tree(self, url: str) -> dict:
        if not self.connected:
            raise RuntimeError("Browser not connected")
        dom = self.dump_dom(url)
        parser = _TitleParser()
        parser.feed(dom)
        return {"role": "document", "name": parser.title or url, "children": []}

    def dump_dom(self, url: str, output_path: str | Path | None = None) -> str:
        if not self.connected:
            raise RuntimeError("Browser not connected")
        completed = subprocess.run(
            [self.binary, "--headless", "--disable-gpu", "--dump-dom", url],
            text=True,
            capture_output=True,
            check=False,
            timeout=20,
        )
        dom = completed.stdout or ""
        if output_path is not None:
            Path(output_path).write_text(dom, encoding="utf-8")
        return dom

    def capture_screenshot(self, url: str, output_path: str | Path, window_size: tuple[int, int] = (1440, 900)) -> Path:
        if not self.connected:
            raise RuntimeError("Browser not connected")
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        width, height = window_size
        subprocess.run(
            [
                self.binary,
                "--headless",
                "--disable-gpu",
                f"--window-size={width},{height}",
                f"--screenshot={output}",
                url,
            ],
            text=True,
            capture_output=True,
            check=False,
            timeout=25,
        )
        return output

    def snapshot_page(self, url: str, stem: str = "page") -> BrowserSnapshot:
        if not self.connected:
            raise RuntimeError("Browser not connected")
        dom_path = self.workdir / f"{stem}.html"
        screenshot_path = self.workdir / f"{stem}.png"
        dom = self.dump_dom(url, dom_path)
        self.capture_screenshot(url, screenshot_path)
        parser = _TitleParser()
        parser.feed(dom)
        return BrowserSnapshot(
            url=url,
            title=parser.title or url,
            dom_path=str(dom_path),
            screenshot_path=str(screenshot_path) if screenshot_path.exists() else None,
        )
