from __future__ import annotations

import subprocess
from dataclasses import dataclass


@dataclass(slots=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str


class DockerSandbox:
    """Thin wrapper for isolated command execution in Docker."""

    def __init__(self, image: str = "python:3.11-slim", enabled: bool = False) -> None:
        self.image = image
        self.enabled = enabled

    def run(self, command: list[str], timeout_seconds: int = 120) -> SandboxResult:
        if not self.enabled:
            return SandboxResult(
                exit_code=0,
                stdout="Sandbox disabled; command not executed.",
                stderr="",
            )

        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            self.image,
            *command,
        ]
        completed = subprocess.run(
            docker_cmd,
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
        return SandboxResult(
            exit_code=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
