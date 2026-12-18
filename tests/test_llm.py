import json
from types import SimpleNamespace

import httpx
import pytest

from detect_forge.llm import WriterError, make_writer
from detect_forge.llm.anthropic_writer import AnthropicRuleWriter
from detect_forge.llm.base import parse_draft
from detect_forge.llm.openai_compat import OpenAICompatibleWriter


def draft_json(rule="title: t"):
    return json.dumps({"rule_yaml": rule, "rationale": "because"})


class FakeMessages:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def create(self, **kwargs):
        # Copy: the writer keeps appending to the same list after the call.
        self.calls.append({**kwargs, "messages": list(kwargs["messages"])})
        return self._responses.pop(0)


def anthropic_response(text=None, stop_reason="end_turn", stop_details=None):
    content = [SimpleNamespace(type="thinking", thinking="")]
    if text is not None:
        content.append(SimpleNamespace(type="text", text=text))
    return SimpleNamespace(content=content, stop_reason=stop_reason, stop_details=stop_details)


def anthropic_writer(*responses):
    messages = FakeMessages(responses)
    client = SimpleNamespace(beta=SimpleNamespace(messages=messages))
    return AnthropicRuleWriter(client), messages


def test_anthropic_keeps_full_assistant_content_between_turns():
    writer, messages = anthropic_writer(
        anthropic_response(draft_json("first")), anthropic_response(draft_json("second"))
    )

    assert writer.start("task").rule_yaml == "first"
    assert writer.revise("feedback").rule_yaml == "second"

    second_call = messages.calls[1]["messages"]
    assert [m["role"] for m in second_call] == ["user", "assistant", "user"]
    assert [b.type for b in second_call[1]["content"]] == ["thinking", "text"]
    assert messages.calls[0]["output_config"]["format"]["type"] == "json_schema"


def test_anthropic_refusal_and_truncation_raise():
    details = SimpleNamespace(category="cyber", explanation="")
    writer, _ = anthropic_writer(anthropic_response(stop_reason="refusal", stop_details=details))
    with pytest.raises(WriterError, match="cyber"):
        writer.start("task")

    writer, _ = anthropic_writer(anthropic_response('{"rule_yaml": "ti', stop_reason="max_tokens"))
    with pytest.raises(WriterError, match="max_tokens"):
        writer.start("task")


def openai_writer(handler, **kwargs):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return OpenAICompatibleWriter("http://localhost:11434/v1/", "llama3", http_client=client, **kwargs)


def chat_response(content, finish_reason="stop", refusal=None):
    message = {"role": "assistant", "content": content, "refusal": refusal}
    return httpx.Response(200, json={"choices": [{"message": message, "finish_reason": finish_reason}]})


def test_openai_compatible_conversation():
    requests = []

    def handler(request):
        requests.append(json.loads(request.content))
        return chat_response(draft_json(f"rule {len(requests)}"))

    writer = openai_writer(handler)
    assert writer.start("task").rule_yaml == "rule 1"
    assert writer.revise("feedback").rule_yaml == "rule 2"

    first, second = requests
    assert first["model"] == "llama3"
    assert first["response_format"]["type"] == "json_schema"
    assert [m["role"] for m in second["messages"]] == ["system", "user", "assistant", "user"]


def test_openai_compatible_without_structured_output_accepts_fenced_json():
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return chat_response(f"```json\n{draft_json('fenced')}\n```")

    writer = openai_writer(handler, structured_output=False)
    assert writer.start("task").rule_yaml == "fenced"
    assert "response_format" not in seen


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(401, text="bad key"), "401"),
        (httpx.Response(200, json={"choices": []}), "unexpected response shape"),
        (httpx.Response(200, text="not json"), "unexpected response shape"),
        (chat_response(None, refusal="no"), "declined"),
        (chat_response('{"rule_yaml": "x', finish_reason="length"), "cut off"),
        (chat_response("plain prose"), "schema"),
    ],
)
def test_openai_compatible_errors(response, message):
    writer = openai_writer(lambda request: response)
    with pytest.raises(WriterError, match=message):
        writer.start("task")


def test_openai_compatible_connection_error():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(WriterError, match="could not reach"):
        openai_writer(handler).start("task")


def test_parse_draft_rejects_missing_fields():
    with pytest.raises(WriterError):
        parse_draft('{"rule": "x"}')


def test_make_writer_requires_base_url_and_model():
    with pytest.raises(WriterError, match="--base-url and --model"):
        make_writer("openai-compatible", "llama3")


def test_make_writer_rejects_key_over_plain_http(monkeypatch):
    monkeypatch.setenv("TEST_KEY", "secret")
    with pytest.raises(WriterError, match="plain http"):
        make_writer("openai-compatible", "m", base_url="http://api.example.com/v1", api_key_env="TEST_KEY")
    assert make_writer("openai-compatible", "m", base_url="http://127.0.0.1:8000/v1", api_key_env="TEST_KEY")
    assert make_writer("openai-compatible", "m", base_url="http://api.example.com/v1")


def test_make_writer_missing_key_env(monkeypatch):
    monkeypatch.delenv("TEST_KEY", raising=False)
    with pytest.raises(WriterError, match="TEST_KEY is not set"):
        make_writer("openai-compatible", "m", base_url="https://x/v1", api_key_env="TEST_KEY")


def test_revise_before_start_raises():
    writer, _ = anthropic_writer()
    with pytest.raises(WriterError):
        writer.revise("feedback")
    with pytest.raises(WriterError):
        openai_writer(lambda r: chat_response("")).revise("feedback")
