from __future__ import annotations

from pathlib import Path

from webhunter.models import RequestTrace, ResponseTrace
from webhunter.perception.request_workbench import ResponseDiff


class EvidenceCollector:
    def __init__(self, output_dir: str | Path = "evidence") -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def save_pair(self, request: RequestTrace, response: ResponseTrace, name: str) -> Path:
        path = self.output_dir / f"{name}.http"
        content = [
            f"{request.method} {request.url}",
            *[f"{k}: {v}" for k, v in request.headers.items()],
            "",
            request.body or "",
            "",
            f"HTTP {response.status_code}",
            *[f"{k}: {v}" for k, v in response.headers.items()],
            "",
            response.body,
        ]
        path.write_text("\n".join(content), encoding="utf-8")
        return path

    def save_comparison(
        self,
        baseline_request: RequestTrace,
        baseline_response: ResponseTrace,
        candidate_request: RequestTrace,
        candidate_response: ResponseTrace,
        diff: ResponseDiff,
        name: str,
    ) -> Path:
        path = self.output_dir / f"{name}.diff"
        content = [
            "[baseline]",
            f"{baseline_request.method} {baseline_request.url}",
            f"status={baseline_response.status_code} elapsed_ms={baseline_response.elapsed_ms}",
            "",
            "[candidate]",
            f"{candidate_request.method} {candidate_request.url}",
            f"status={candidate_response.status_code} elapsed_ms={candidate_response.elapsed_ms}",
            "",
            "[diff]",
            f"status_changed={diff.status_changed}",
            f"body_changed={diff.body_changed}",
            f"body_length_delta={diff.body_length_delta}",
            f"elapsed_ms_delta={diff.elapsed_ms_delta}",
            f"similarity={diff.similarity:.4f}",
            f"added_headers={','.join(diff.added_headers)}",
            f"removed_headers={','.join(diff.removed_headers)}",
            f"changed_headers={','.join(diff.changed_headers)}",
            f"new_reflections={','.join(diff.new_reflections)}",
            *diff.notes,
        ]
        path.write_text("\n".join(content), encoding="utf-8")
        return path
