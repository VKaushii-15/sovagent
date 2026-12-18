"""Cloud model served by Groq (OpenAI-compatible API)."""

import os
from typing import Optional

import httpx

from sovagent.core.executor.base import ExecutorError, ModelExecutor

GROQ_URL = "https://api.groq.com/openai/v1"
DEFAULT_CLOUD_MODEL = "openai/gpt-oss-120b"
DEFAULT_CLOUD_REGION = "US"


class GroqExecutor(ModelExecutor):
    """
    The API key is read from GROQ_API_KEY and never appears in logs or errors.
    SOVAGENT_CLOUD_MODEL and SOVAGENT_CLOUD_REGION override the defaults.
    """

    name = "groq"

    def __init__(
        self,
        model: Optional[str] = None,
        region: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_s: float = 120.0,
        http_client: Optional[httpx.Client] = None,
    ):
        self.model = model or os.environ.get("SOVAGENT_CLOUD_MODEL") or DEFAULT_CLOUD_MODEL
        self.region = region or os.environ.get("SOVAGENT_CLOUD_REGION") or DEFAULT_CLOUD_REGION
        self._key = api_key if api_key is not None else os.environ.get("GROQ_API_KEY", "")
        self._http = http_client or httpx.Client(timeout=timeout_s)

    def available(self) -> bool:
        return bool(self._key)

    def generate(self, prompt: str) -> str:
        if not self._key:
            raise ExecutorError("GROQ_API_KEY is not set")
        try:
            r = self._http.post(
                f"{GROQ_URL}/chat/completions",
                headers={"Authorization": f"Bearer {self._key}"},
                json={"model": self.model, "messages": [{"role": "user", "content": prompt}]},
            )
            r.raise_for_status()
            answer = r.json()["choices"][0]["message"]["content"]
        except httpx.HTTPStatusError as e:
            raise ExecutorError(f"Groq ({self.model}) returned HTTP {e.response.status_code}") from e
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as e:
            raise ExecutorError(f"Groq ({self.model}) failed: {type(e).__name__}") from e
        if not answer:
            raise ExecutorError(f"Groq ({self.model}) returned an empty answer")
        return answer
