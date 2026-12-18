"""Model backends that draft and revise rules."""

from __future__ import annotations

import os

from .base import RuleDraft, RuleWriter, WriterError, require_secure_transport
from .openai_compat import OpenAICompatibleWriter

PROVIDERS = ("anthropic", "openai-compatible")

__all__ = ["PROVIDERS", "RuleDraft", "RuleWriter", "WriterError", "make_writer"]


def make_writer(
    provider: str,
    model: str | None = None,
    *,
    base_url: str | None = None,
    api_key_env: str | None = None,
    effort: str = "high",
    structured_output: bool = True,
) -> RuleWriter:
    api_key = _read_key(api_key_env)
    if base_url and (api_key or provider == "anthropic"):
        require_secure_transport(base_url)

    if provider == "anthropic":
        return _anthropic_writer(model, base_url, api_key, effort)
    if provider == "openai-compatible":
        if not base_url or not model:
            raise WriterError("openai-compatible needs --base-url and --model")
        return OpenAICompatibleWriter(base_url, model, api_key, structured_output)
    raise WriterError(f"unknown provider {provider!r}, expected one of: {', '.join(PROVIDERS)}")


def _read_key(env_name: str | None) -> str | None:
    if env_name is None:
        return None
    value = os.environ.get(env_name)
    if not value:
        raise WriterError(f"environment variable {env_name} is not set")
    return value


def _anthropic_writer(model: str | None, base_url: str | None, api_key: str | None, effort: str) -> RuleWriter:
    # Imported here so the package works without the optional anthropic extra.
    try:
        import anthropic

        from .anthropic_writer import DEFAULT_MODEL, EFFORTS, AnthropicRuleWriter
    except ImportError as exc:
        raise WriterError('the anthropic provider needs: pip install "detect-forge[anthropic]"') from exc

    if effort not in EFFORTS:
        raise WriterError(f"unknown effort {effort!r}, expected one of: {', '.join(EFFORTS)}")

    # Without an explicit key the SDK resolves credentials itself
    # (ANTHROPIC_API_KEY, then a profile from `ant auth login`).
    client = anthropic.Anthropic(api_key=api_key, base_url=base_url)
    return AnthropicRuleWriter(client, model or DEFAULT_MODEL, effort)
