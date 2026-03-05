from __future__ import annotations

import json
import logging
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from webhunter.execution.resource_limiter import ResourceLimiter


class OpenAICompatLLM:
    def __init__(self) -> None:
        self.logger = logging.getLogger("webhunter.llm.openai")
        self.base_url = os.getenv("WEBHUNTER_LLM_BASE_URL", "").rstrip("/")
        self.model = os.getenv("WEBHUNTER_LLM_MODEL", "")
        self.api_key = os.getenv("WEBHUNTER_LLM_API_KEY", "")
        self.timeout_seconds = int(os.getenv("WEBHUNTER_LLM_TIMEOUT", "30"))
        self.temperature = os.getenv("WEBHUNTER_LLM_TEMPERATURE")
        self.reasoning_effort = os.getenv("WEBHUNTER_LLM_REASONING_EFFORT", "").strip()

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.model)

    def chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        actor_name: str,
        limiter: ResourceLimiter | None = None,
    ) -> dict[str, Any] | None:
        if not self.configured:
            return None

        if limiter is not None:
            limiter.assert_solver_can_continue(actor_name)
            limiter.record_llm_call(actor_name)
        self.logger.info(
            "llm request actor=%s model=%s reasoning_effort=%s",
            actor_name,
            self.model,
            self.reasoning_effort or "default",
        )

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
        }
        if self.temperature not in (None, ""):
            payload["temperature"] = float(self.temperature)
        if self.reasoning_effort:
            payload["reasoning_effort"] = self.reasoning_effort
        data = json.dumps(payload).encode("utf-8")
        request = Request(
            f"{self.base_url}/chat/completions",
            data=data,
            headers={
                "Content-Type": "application/json",
                **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}),
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                raw = json.loads(response.read().decode("utf-8"))
                self.logger.info("llm response actor=%s status=ok", actor_name)
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
            self.logger.warning("llm response actor=%s status=error error=%s", actor_name, exc)
            return None

        try:
            content = raw["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return None
        if not isinstance(content, str):
            return None
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            self.logger.warning("llm response actor=%s status=invalid-json", actor_name)
            return None
