from __future__ import annotations

import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class ScriptExecutionResult:
    language: str
    exit_code: int
    stdout: str
    stderr: str


class ScriptRunner:
    """Executes generated scripts with time limits."""

    def __init__(self, workdir: str | Path = ".", timeout_seconds: int = 60) -> None:
        self.workdir = Path(workdir)
        self.timeout_seconds = timeout_seconds

    def run_inline(self, code: str, language: str = "python") -> ScriptExecutionResult:
        if language not in {"python", "node"}:
            raise ValueError(f"Unsupported language: {language}")

        suffix = ".py" if language == "python" else ".js"
        executable = "python3" if language == "python" else "node"

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=suffix,
            prefix="webhunter_",
            delete=False,
            dir=self.workdir,
            encoding="utf-8",
        ) as handle:
            script_path = Path(handle.name)
            handle.write(code)

        try:
            completed = subprocess.run(
                [executable, str(script_path)],
                cwd=self.workdir,
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            return ScriptExecutionResult(
                language=language,
                exit_code=completed.returncode,
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        finally:
            script_path.unlink(missing_ok=True)
