from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from webhunter.models import RequestTrace, ResponseTrace


@dataclass(slots=True)
class TrafficEntry:
    label: str
    request: RequestTrace
    response: ResponseTrace


@dataclass(slots=True)
class CaptureSession:
    name: str
    entries: list[TrafficEntry] = field(default_factory=list)

    def add(self, label: str, request: RequestTrace, response: ResponseTrace) -> None:
        self.entries.append(TrafficEntry(label=label, request=request, response=response))


class TrafficCapture:
    def __init__(self) -> None:
        self.sessions: dict[str, CaptureSession] = {}
        self._active_session: str | None = None

    def start_session(self, name: str) -> CaptureSession:
        session = CaptureSession(name=name)
        self.sessions[name] = session
        self._active_session = name
        return session

    def use_session(self, name: str) -> CaptureSession:
        return self.sessions.get(name) or self.start_session(name)

    def record(self, request: RequestTrace, response: ResponseTrace, label: str = "") -> None:
        if self._active_session is None:
            self.start_session("default")
        session = self.sessions[self._active_session]
        session.add(label=label or f"{request.method} {request.url}", request=request, response=response)

    def activate(self, name: str) -> None:
        self.use_session(name)
        self._active_session = name

    def list_entries(self, name: str) -> list[TrafficEntry]:
        session = self.sessions.get(name)
        return list(session.entries) if session else []

    def summary(self, name: str) -> dict[str, object]:
        entries = self.list_entries(name)
        statuses = [entry.response.status_code for entry in entries]
        return {
            "session": name,
            "count": len(entries),
            "status_codes": statuses,
            "labels": [entry.label for entry in entries],
        }
