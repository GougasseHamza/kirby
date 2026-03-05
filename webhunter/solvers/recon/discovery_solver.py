from __future__ import annotations

import logging
import re
from collections import deque
from typing import Any
from urllib.parse import urlparse, urljoin

from webhunter.models import (
    ActionResult,
    DiscoveredForm,
    DiscoveryResult,
    PageSnapshot,
    SolverTask,
)
from webhunter.perception.browser_manager import BrowserManager
from webhunter.perception.html_parser import ParsedPage, parse_html
from webhunter.perception.http_client import HttpClient, HttpResult
from webhunter.perception.js_analyzer import JSAnalyzer
from webhunter.perception.tech_fingerprinter import fingerprint
from webhunter.solvers.base_solver import BaseSolver, SolverState

MAX_PAGES = 50
MAX_DEPTH = 3

COMMON_PATHS = [
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/login",
    "/admin",
    "/api",
    "/swagger.json",
    "/graphql",
]

DISCOVERY_TIMEOUT = 8

_STATIC_EXT = frozenset({
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".zip", ".gz", ".tar",
})

_SITEMAP_LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.IGNORECASE)
_ROBOTS_PATH_RE = re.compile(r"^(?:Disallow|Allow):\s*(\S+)", re.MULTILINE | re.IGNORECASE)


class DiscoverySolver(BaseSolver):
    """Visits the target, crawls pages, fingerprints tech, discovers forms/endpoints."""

    def __init__(self, limiter) -> None:
        super().__init__("discovery", limiter, max_iterations=6)
        self.logger = logging.getLogger("solver.discovery")

    def observe(self, task: SolverTask, state: SolverState) -> str:
        actions = [
            "Fetching homepage and common paths",
            "Crawling discovered links within scope",
            "Parsing robots.txt and sitemap.xml",
            "Capturing screenshots of key pages",
            "Analyzing discovered JavaScript sources",
            "Finalizing discovery results",
        ]
        idx = state.iteration - 1
        return actions[idx] if idx < len(actions) else "Continuing discovery"

    def hypothesize(self, task: SolverTask, state: SolverState) -> str:
        return "Direct site interaction reveals real attack surface"

    def decide_action(self, task: SolverTask, state: SolverState, hypothesis: str) -> dict[str, Any]:
        actions = [
            "fetch_homepage_and_common",
            "crawl_links",
            "parse_robots_sitemap",
            "capture_screenshots",
            "analyze_js",
            "finalize",
        ]
        idx = state.iteration - 1
        action = actions[idx] if idx < len(actions) else "finalize"
        return {"action": action}

    def act(self, task: SolverTask, state: SolverState, action: dict[str, Any]) -> ActionResult:
        name = action.get("action", "")
        dispatch = {
            "fetch_homepage_and_common": self._fetch_homepage_and_common,
            "crawl_links": self._crawl_links,
            "parse_robots_sitemap": self._parse_robots_sitemap,
            "capture_screenshots": self._capture_screenshots,
            "analyze_js": self._analyze_js,
            "finalize": self._finalize,
        }
        handler = dispatch.get(name, self._finalize)
        return handler(task, state)

    def analyze(self, task: SolverTask, state: SolverState, action_result: ActionResult) -> None:
        state.observations.append(action_result.summary)

    def is_confirmed(self, task: SolverTask, state: SolverState) -> bool:
        return bool(state.context.get("completed"))

    def collect_findings(self, state: SolverState) -> list:
        return []

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _base_url(self, task: SolverTask) -> str:
        base = task.hints.get("base_url", "")
        if base:
            return base.rstrip("/")
        scheme = task.hints.get("request_scheme", "https")
        return f"{scheme}://{task.target_domain}"

    def _in_scope(self, url: str, task: SolverTask) -> bool:
        parsed = urlparse(url)
        if not parsed.scheme.startswith("http"):
            return False
        host = parsed.netloc.split(":")[0]
        domain = task.target_domain
        if host != domain and not host.endswith(f".{domain}"):
            return False
        for excl in task.hints.get("exclude", []) or []:
            if excl in url:
                return False
        return True

    def _is_static(self, url: str) -> bool:
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in _STATIC_EXT)

    def _make_client(self, task: SolverTask) -> HttpClient:
        proxy_url = None
        if task.hints.get("proxy_listener"):
            host = task.hints.get("proxy_host", "127.0.0.1")
            port = task.hints.get("proxy_port", 0)
            if port:
                proxy_url = f"http://{host}:{port}"
        return HttpClient(
            timeout_seconds=DISCOVERY_TIMEOUT,
            proxy_url=proxy_url,
            request_hook=lambda: self.limiter.record_http_request(self.name),
        )

    def _fetch_and_parse(self, client: HttpClient, url: str) -> tuple[HttpResult | None, ParsedPage | None]:
        try:
            result = client.request("GET", url)
        except Exception as exc:
            self.logger.warning("fetch failed url=%s error=%s", url, exc)
            return None, None
        if result.response.status_code == 0:
            return result, None
        parsed = parse_html(result.response.body, url)
        return result, parsed

    def _snapshot_from(self, url: str, result: HttpResult, parsed: ParsedPage) -> PageSnapshot:
        forms = [
            DiscoveredForm(
                page_url=url,
                action=f.action,
                method=f.method,
                input_names=f.input_names,
                input_types=f.input_types,
            )
            for f in parsed.forms
        ]
        return PageSnapshot(
            url=url,
            status_code=result.response.status_code,
            title=parsed.title,
            links=parsed.links,
            forms=forms,
            scripts=parsed.scripts,
        )

    # ------------------------------------------------------------------
    # Iteration actions
    # ------------------------------------------------------------------

    def _fetch_homepage_and_common(self, task: SolverTask, state: SolverState) -> ActionResult:
        client = self._make_client(task)
        base = self._base_url(task)
        pages: list[PageSnapshot] = []
        all_tech: list[str] = []
        all_forms: list[DiscoveredForm] = []
        all_scripts: list[str] = []
        all_links: list[str] = []
        first_headers: dict[str, str] = {}
        raw_responses: dict[str, str] = {}

        for path in COMMON_PATHS:
            url = f"{base}{path}" if path != "/" else base
            result, parsed = self._fetch_and_parse(client, url)
            if result is None:
                continue
            # Cache raw body for robots.txt / sitemap.xml reuse in iteration 3
            # Store even for non-200 so we don't re-fetch known 404s
            if path in ("/robots.txt", "/sitemap.xml"):
                raw_responses[path] = result.response.body if result.response.status_code == 200 else ""
            if not first_headers and result.response.headers:
                first_headers = dict(result.response.headers)
            tech = fingerprint(result.response.headers, result.response.body)
            all_tech.extend(tech)
            if parsed:
                snapshot = self._snapshot_from(url, result, parsed)
                pages.append(snapshot)
                all_forms.extend(snapshot.forms)
                all_scripts.extend(parsed.scripts)
                all_links.extend(parsed.links)
                self.logger.info(
                    "fetched url=%s status=%d title=%s links=%d forms=%d scripts=%d",
                    url, result.response.status_code, parsed.title,
                    len(parsed.links), len(parsed.forms), len(parsed.scripts),
                )

        state.context["pages"] = pages
        state.context["tech_stack"] = list(dict.fromkeys(all_tech))
        state.context["forms"] = all_forms
        state.context["js_sources"] = list(dict.fromkeys(all_scripts))
        state.context["links"] = list(dict.fromkeys(all_links))
        state.context["response_headers"] = first_headers
        state.context["visited"] = {p.url for p in pages}
        state.context["raw_responses"] = raw_responses

        return ActionResult(
            success=True,
            summary=f"Fetched {len(pages)} pages, {len(all_forms)} forms, {len(all_tech)} tech signals",
            data={"pages_fetched": len(pages)},
            progress_made=bool(pages),
        )

    def _crawl_links(self, task: SolverTask, state: SolverState) -> ActionResult:
        client = self._make_client(task)
        visited: set[str] = state.context.get("visited", set())
        seed_links: list[str] = state.context.get("links", [])
        pages: list[PageSnapshot] = state.context.get("pages", [])
        all_forms: list[DiscoveredForm] = state.context.get("forms", [])
        all_scripts: list[str] = list(state.context.get("js_sources", []))
        all_tech: list[str] = list(state.context.get("tech_stack", []))

        queue: deque[tuple[str, int]] = deque()
        for link in seed_links:
            if link not in visited and self._in_scope(link, task) and not self._is_static(link):
                queue.append((link, 1))

        crawled = 0
        while queue and len(visited) < MAX_PAGES:
            url, depth = queue.popleft()
            if url in visited:
                continue
            visited.add(url)

            result, parsed = self._fetch_and_parse(client, url)
            if result is None or parsed is None:
                continue

            snapshot = self._snapshot_from(url, result, parsed)
            pages.append(snapshot)
            all_forms.extend(snapshot.forms)
            all_scripts.extend(parsed.scripts)
            all_tech.extend(fingerprint(result.response.headers, result.response.body))
            crawled += 1

            if depth < MAX_DEPTH:
                for link in parsed.links:
                    if link not in visited and self._in_scope(link, task) and not self._is_static(link):
                        queue.append((link, depth + 1))

        state.context["pages"] = pages
        state.context["forms"] = all_forms
        state.context["js_sources"] = list(dict.fromkeys(all_scripts))
        state.context["tech_stack"] = list(dict.fromkeys(all_tech))
        state.context["visited"] = visited

        return ActionResult(
            success=True,
            summary=f"Crawled {crawled} additional pages, total {len(pages)} pages visited",
            data={"crawled": crawled, "total_pages": len(pages)},
            progress_made=crawled > 0,
        )

    def _parse_robots_sitemap(self, task: SolverTask, state: SolverState) -> ActionResult:
        base = self._base_url(task)
        robots_entries: list[str] = []
        sitemap_entries: list[str] = []
        raw_responses: dict[str, str] = state.context.get("raw_responses", {})

        # Reuse cached bodies from iteration 1 if available, otherwise fetch
        robots_body = raw_responses.get("/robots.txt")
        if robots_body is None:
            client = self._make_client(task)
            robots_result, _ = self._fetch_and_parse(client, f"{base}/robots.txt")
            if robots_result and robots_result.response.status_code == 200:
                robots_body = robots_result.response.body
        if robots_body:
            for match in _ROBOTS_PATH_RE.finditer(robots_body):
                path = match.group(1).strip()
                if path and path != "/":
                    robots_entries.append(path)

        sitemap_body = raw_responses.get("/sitemap.xml")
        if sitemap_body is None:
            client = self._make_client(task)
            sitemap_result, _ = self._fetch_and_parse(client, f"{base}/sitemap.xml")
            if sitemap_result and sitemap_result.response.status_code == 200:
                sitemap_body = sitemap_result.response.body
        if sitemap_body:
            for match in _SITEMAP_LOC_RE.finditer(sitemap_body):
                loc = match.group(1).strip()
                if loc:
                    sitemap_entries.append(loc)

        state.context["robots_entries"] = list(dict.fromkeys(robots_entries))
        state.context["sitemap_entries"] = list(dict.fromkeys(sitemap_entries))

        # Add robots/sitemap paths to crawl queue for link discovery
        visited: set[str] = state.context.get("visited", set())
        new_urls = []
        for path in robots_entries:
            url = urljoin(base + "/", path)
            if url not in visited and self._in_scope(url, task):
                new_urls.append(url)
        for url in sitemap_entries:
            if url not in visited and self._in_scope(url, task):
                new_urls.append(url)
        existing_links: list[str] = state.context.get("links", [])
        existing_links.extend(new_urls)
        state.context["links"] = list(dict.fromkeys(existing_links))

        return ActionResult(
            success=True,
            summary=f"Found {len(robots_entries)} robots.txt entries, {len(sitemap_entries)} sitemap entries",
            data={"robots": len(robots_entries), "sitemap": len(sitemap_entries)},
            progress_made=bool(robots_entries or sitemap_entries),
        )

    def _capture_screenshots(self, task: SolverTask, state: SolverState) -> ActionResult:
        if not task.hints.get("browser_capture"):
            return ActionResult(
                success=True,
                summary="Screenshot capture disabled (browser_capture=false)",
                progress_made=False,
            )

        pages: list[PageSnapshot] = state.context.get("pages", [])
        key_pages = [p for p in pages if p.forms or p.url.endswith(("/login", "/admin", "/"))][:5]
        if not key_pages:
            key_pages = pages[:3]

        screenshot_paths: list[str] = []
        try:
            browser = BrowserManager()
            browser.connect()
            try:
                for i, page in enumerate(key_pages):
                    path = browser.capture_screenshot(
                        page.url, f"browser_artifacts/discovery_{i}.png"
                    )
                    screenshot_paths.append(str(path))
                    self.logger.info("screenshot captured url=%s path=%s", page.url, path)
            finally:
                browser.close()
        except RuntimeError as exc:
            self.logger.warning("browser capture failed: %s", exc)

        state.context["screenshot_paths"] = screenshot_paths

        return ActionResult(
            success=True,
            summary=f"Captured {len(screenshot_paths)} screenshots",
            data={"screenshots": len(screenshot_paths)},
            progress_made=bool(screenshot_paths),
        )

    def _analyze_js(self, task: SolverTask, state: SolverState) -> ActionResult:
        js_sources: list[str] = state.context.get("js_sources", [])
        if not js_sources:
            return ActionResult(
                success=True,
                summary="No JavaScript sources to analyze",
                progress_made=False,
            )

        client = self._make_client(task)
        analyzer = JSAnalyzer()
        all_endpoints: set[str] = set()
        all_profiles: list[dict[str, Any]] = []

        for src_url in js_sources[:20]:
            if not self._in_scope(src_url, task):
                continue
            try:
                result = client.request("GET", src_url)
            except Exception:
                continue
            if result.response.status_code != 200:
                continue
            body = result.response.body
            endpoints = analyzer.extract_endpoints(body)
            profiles = analyzer.extract_endpoint_profiles(body)
            all_endpoints.update(endpoints)
            for p in profiles:
                all_profiles.append({
                    "endpoint": p.endpoint,
                    "method": p.method,
                    "params": p.params,
                    "context": p.context,
                })

        state.context["js_endpoints"] = sorted(all_endpoints)
        state.context["js_endpoint_profiles"] = all_profiles
        self.logger.info("JS analysis found %d endpoints, %d profiles", len(all_endpoints), len(all_profiles))

        return ActionResult(
            success=True,
            summary=f"Extracted {len(all_endpoints)} endpoints from {len(js_sources)} JS sources",
            data={"js_endpoints": len(all_endpoints)},
            progress_made=bool(all_endpoints),
        )

    def _finalize(self, task: SolverTask, state: SolverState) -> ActionResult:
        pages: list[PageSnapshot] = state.context.get("pages", [])
        site_map = sorted({p.url for p in pages})

        discovery = DiscoveryResult(
            pages=pages,
            site_map=site_map,
            tech_stack=state.context.get("tech_stack", []),
            forms=state.context.get("forms", []),
            js_sources=state.context.get("js_sources", []),
            robots_entries=state.context.get("robots_entries", []),
            sitemap_entries=state.context.get("sitemap_entries", []),
            response_headers=state.context.get("response_headers", {}),
        )
        state.context["discovery_result"] = discovery
        state.context["endpoint_profiles"] = state.context.get("js_endpoint_profiles", [])
        state.context["completed"] = True

        self.logger.info(
            "discovery finalized pages=%d forms=%d tech=%s js_endpoints=%d robots=%d sitemap=%d",
            len(pages),
            len(discovery.forms),
            discovery.tech_stack,
            len(state.context.get("js_endpoints", [])),
            len(discovery.robots_entries),
            len(discovery.sitemap_entries),
        )

        return ActionResult(
            success=True,
            summary=(
                f"Discovery complete: {len(pages)} pages, {len(discovery.forms)} forms, "
                f"tech={discovery.tech_stack}, {len(discovery.js_sources)} JS sources"
            ),
            data={"pages": len(pages), "forms": len(discovery.forms)},
            progress_made=True,
        )
