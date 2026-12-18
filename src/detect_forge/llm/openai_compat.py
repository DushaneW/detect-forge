"""Backend for any server that speaks the OpenAI chat completions API.

That covers OpenAI itself, Azure OpenAI, OpenRouter, Gemini's compatibility
endpoint, and local servers such as Ollama, LM Studio, llama.cpp and vLLM.
"""

from __future__ import annotations

from typing import Any

import httpx

from .base import DRAFT_SCHEMA, SYSTEM_PROMPT, RuleDraft, WriterError, parse_draft

# Local models on CPU can take minutes per answer.
TIMEOUT_SECONDS = 600


class OpenAICompatibleWriter:
    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        structured_output: bool = True,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._model = model
        self._structured_output = structured_output
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._http = http_client or httpx.Client(timeout=TIMEOUT_SECONDS)
        self._messages: list[dict[str, Any]] = []

    def start(self, prompt: str) -> RuleDraft:
        self._messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ]
        return self._ask()

    def revise(self, feedback: str) -> RuleDraft:
        if not self._messages:
            raise WriterError("revise() called before start()")
        self._messages.append({"role": "user", "content": feedback})
        return self._ask()

    def _ask(self) -> RuleDraft:
        body: dict[str, Any] = {"model": self._model, "messages": self._messages}
        if self._structured_output:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "rule_draft", "schema": DRAFT_SCHEMA, "strict": True},
            }

        try:
            response = self._http.post(self._url, json=body, headers=self._headers)
        except httpx.HTTPError as exc:
            raise WriterError(f"could not reach {self._url}: {exc}") from exc
        if response.is_error:
            raise WriterError(f"{self._url} returned {response.status_code}: {response.text[:500]}")

        try:
            choice = response.json()["choices"][0]
            message = choice["message"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise WriterError(f"unexpected response shape from {self._url}") from exc

        if message.get("refusal"):
            raise WriterError(f"model declined the request: {message['refusal']}")
        if choice.get("finish_reason") == "length":
            raise WriterError("response was cut off by the output token limit")
        content = message.get("content")
        if not isinstance(content, str):
            raise WriterError("response had no text content")

        self._messages.append({"role": "assistant", "content": content})
        return parse_draft(content)
