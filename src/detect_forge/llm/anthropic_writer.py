"""Backend for Claude through the Anthropic SDK."""

from __future__ import annotations

from typing import Literal

import anthropic
from anthropic.types.beta import BetaMessageParam, BetaOutputConfigParam

from .base import DRAFT_SCHEMA, SYSTEM_PROMPT, RuleDraft, WriterError, parse_draft

DEFAULT_MODEL = "claude-opus-5-5"

Effort = Literal["low", "medium", "high", "xhigh", "max"]
EFFORTS: tuple[Effort, ...] = ("low", "medium", "high", "xhigh", "max")


class AnthropicRuleWriter:
    def __init__(self, client: anthropic.Anthropic, model: str = DEFAULT_MODEL, effort: Effort = "high") -> None:
        self._client = client
        self._model = model
        self._effort = effort
        self._messages: list[BetaMessageParam] = []

    def start(self, prompt: str) -> RuleDraft:
        self._messages = [{"role": "user", "content": prompt}]
        return self._ask()

    def revise(self, feedback: str) -> RuleDraft:
        if not self._messages:
            raise WriterError("revise() called before start()")
        self._messages.append({"role": "user", "content": feedback})
        return self._ask()

    def _ask(self) -> RuleDraft:
        output_config: BetaOutputConfigParam = {
            "effort": self._effort,
            "format": {"type": "json_schema", "schema": DRAFT_SCHEMA},
        }
        try:
            response = self._client.beta.messages.create(
                model=self._model,
                max_tokens=16000,
                system=SYSTEM_PROMPT,
                messages=self._messages,
                output_config=output_config,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.APIStatusError as exc:
            raise WriterError(f"Anthropic API returned {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise WriterError(f"could not reach the Anthropic API: {exc}") from exc

        if response.stop_reason == "refusal":
            category = response.stop_details.category if response.stop_details else None
            raise WriterError(f"model declined the request (category: {category})")
        if response.stop_reason == "max_tokens":
            raise WriterError("response hit max_tokens before the draft was complete")

        # Keep the whole content, thinking blocks included: the API checks
        # replayed blocks against the turn that produced them.
        self._messages.append({"role": "assistant", "content": response.content})

        text = next((block.text for block in response.content if block.type == "text"), None)
        if text is None:
            raise WriterError("response had no text block")
        return parse_draft(text)
