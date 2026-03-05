from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin


@dataclass(slots=True)
class ParsedForm:
    action: str
    method: str
    input_names: list[str] = field(default_factory=list)
    input_types: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ParsedPage:
    url: str
    title: str = ""
    links: list[str] = field(default_factory=list)
    forms: list[ParsedForm] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    meta: dict[str, str] = field(default_factory=dict)


class _PageParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__()
        self.base_url = base_url
        self.title = ""
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.meta: dict[str, str] = {}
        self.forms: list[ParsedForm] = []
        self._in_title = False
        self._current_form: ParsedForm | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs if v is not None}

        if tag == "title":
            self._in_title = True
            return

        if tag == "a" and "href" in attr_map:
            resolved = urljoin(self.base_url, attr_map["href"])
            self.links.append(resolved)

        elif tag == "link" and "href" in attr_map:
            resolved = urljoin(self.base_url, attr_map["href"])
            self.links.append(resolved)

        elif tag == "script" and "src" in attr_map:
            resolved = urljoin(self.base_url, attr_map["src"])
            self.scripts.append(resolved)

        elif tag == "meta":
            name = attr_map.get("name") or attr_map.get("property", "")
            content = attr_map.get("content", "")
            if name and content:
                self.meta[name] = content

        elif tag == "form":
            action = urljoin(self.base_url, attr_map.get("action", ""))
            method = (attr_map.get("method") or "GET").upper()
            self._current_form = ParsedForm(action=action, method=method)

        elif tag in {"input", "textarea", "select"} and self._current_form is not None:
            name = attr_map.get("name", "")
            if name:
                self._current_form.input_names.append(name)
                self._current_form.input_types.append(attr_map.get("type", "text"))

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title and not self.title:
            self.title = data.strip()


def parse_html(html: str, base_url: str) -> ParsedPage:
    parser = _PageParser(base_url)
    parser.feed(html)
    return ParsedPage(
        url=base_url,
        title=parser.title,
        links=list(dict.fromkeys(parser.links)),
        forms=parser.forms,
        scripts=list(dict.fromkeys(parser.scripts)),
        meta=parser.meta,
    )
