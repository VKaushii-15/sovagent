"""Local model served by Ollama."""

import os
from typing import Optional

import httpx

from sovagent.core.executor.base import ExecutorError, ModelExecutor

DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_LOCAL_MODEL = "llama3.2"


class OllamaExecutor(ModelExecutor):
    """
    Raw, unmasked text is sent here, so the URL must point to a machine you
    control. Set SOVAGENT_OLLAMA_URL / SOVAGENT_LOCAL_MODEL to change it.
    """

    name = "ollama"
    region = "LOCAL"

    def __init__(
        self,
        model: Optional[str] = None,
        url: Optional[str] = None,
        timeout_s: float = 300.0,
        http_client: Optional[httpx.Client] = None,
    ):
        self.model = model or os.environ.get("SOVAGENT_LOCAL_MODEL") or DEFAULT_LOCAL_MODEL
        self.url = (url or os.environ.get("SOVAGENT_OLLAMA_URL") or DEFAULT_OLLAMA_URL).rstrip("/")
        # trust_env=False: never route unmasked text through an HTTP proxy.
        self._http = http_client or httpx.Client(timeout=timeout_s, trust_env=False)

    def generate(self, prompt: str) -> str:
        try:
            r = self._http.post(f"{self.url}/api/chat", json={
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
            })
            r.raise_for_status()
            answer = r.json()["message"]["content"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            raise ExecutorError(f"Ollama ({self.model}) failed: {type(e).__name__}") from e
        if not answer:
            raise ExecutorError(f"Ollama ({self.model}) returned an empty answer")
        return answer
