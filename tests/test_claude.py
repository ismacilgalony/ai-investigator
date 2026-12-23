import json

import anthropic
import httpx2
import pytest

from investigator.analysts import ClaudeAnalyst, OfflineAnalyst
from investigator.errors import ProviderError
from investigator.models import Status
from investigator.pipeline import Pipeline


def analyst(handler):
    http_client = anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler))
    client = anthropic.Anthropic(api_key="test", max_retries=0, http_client=http_client)
    return ClaudeAnalyst("claude-opus-5-6", client)


def message(text, stop_reason="end_turn", **usage):
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-6",
        "content": [{"type": "text", "text": text}],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 1000, "output_tokens": 500} | usage,
    }


def test_full_run_through_the_sdk(store, new_run):
    requests = []
    run = new_run(provider="claude")

    def handler(request):
        body = json.loads(request.content)
        requests.append((request, body))
        step = "diagnose" if len(requests) == 1 else "plan"
        output, _ = OfflineAnalyst().analyze(step, run)
        return httpx2.Response(200, json=message(output.model_dump_json()))

    result = Pipeline(store, analyst(handler)).advance(run)
    assert result.status is Status.AWAITING_APPROVAL
    assert result.cost_usd == pytest.approx(0.028)
    request, body = requests[0]
    assert "server-side-fallback-2026-07-01" in request.headers["anthropic-beta"]
    assert body["fallbacks"] == "default"
    assert body["output_config"]["format"]["schema"]["additionalProperties"] is False
    assert "example.com" not in request.content.decode()


def test_fallback_attempts_are_priced_separately(store, new_run):
    counts = {"cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    iterations = [
        {"type": "message", "model": "claude-opus-5-6", "input_tokens": 1000, "output_tokens": 0},
        {
            "type": "fallback_message",
            "model": "claude-opus-4-8",
            "input_tokens": 1000,
            "output_tokens": 100,
        },
    ]
    body = message("{}", iterations=[item | counts for item in iterations])
    subject = analyst(lambda request: httpx2.Response(200, json=body))
    run = Pipeline(store, OfflineAnalyst()).advance(new_run())
    with pytest.raises(ProviderError) as caught:
        subject.analyze("diagnose", run)
    assert [usage.cost_usd for usage in caught.value.usage] == pytest.approx([0.004, 0.0075])


@pytest.mark.parametrize(
    ("status", "transient"), [(400, False), (401, False), (429, True), (500, True), (529, True)]
)
def test_http_errors(store, new_run, status, transient):
    body = {"type": "error", "error": {"type": "api_error", "message": "no"}}
    subject = analyst(
        lambda request: httpx2.Response(status, json=body, headers={"retry-after": "3"})
    )
    with pytest.raises(ProviderError) as caught:
        subject.analyze("diagnose", new_run())
    assert caught.value.transient is transient
    if transient:
        assert caught.value.retry_after == 3


@pytest.mark.parametrize(
    ("reason", "transient"),
    [("refusal", False), ("max_tokens", False), ("schema_enforcement_failed", True)],
)
def test_stop_reasons_keep_usage(store, new_run, reason, transient):
    subject = analyst(lambda request: httpx2.Response(200, json=message("", reason)))
    with pytest.raises(ProviderError) as caught:
        subject.analyze("diagnose", new_run())
    assert caught.value.transient is transient
    assert caught.value.usage[0].cost_usd > 0
