"""The reviewer's failure modes matter more than its successes: an outage
must not silently turn into a clean bill of health."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from sandbox_mcp.config import InjectionReview
from sandbox_mcp.injection import _SYSTEM_PROMPT, InjectionReviewer


def reviewer(
    monkeypatch: pytest.MonkeyPatch, verdict: object, **overrides: Any
) -> InjectionReviewer:
    settings: dict[str, Any] = {"enabled": True, "endpoint": "http://reviewer.invalid"}
    settings.update(overrides)

    def handler(request: httpx.Request) -> httpx.Response:
        del request
        if isinstance(verdict, Exception):
            raise verdict
        return httpx.Response(200, json={"message": {"content": verdict}})

    _patch_transport(monkeypatch, httpx.MockTransport(handler))
    return InjectionReviewer(InjectionReview.model_validate(settings))


def _patch_transport(monkeypatch: pytest.MonkeyPatch, transport: httpx.MockTransport) -> None:
    original = httpx.AsyncClient.__init__

    def patched(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
        kwargs["transport"] = transport
        original(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", patched)


async def test_clean_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    result = await reviewer(monkeypatch, json.dumps({"suspicious": False})).review("text")
    assert not result.suspicious


async def test_suspicious_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = json.dumps({"suspicious": True, "reason": "inserted fake system message"})
    result = await reviewer(monkeypatch, raw).review("text")
    assert result.suspicious
    assert result.reason == "inserted fake system message"
    assert not result.unreviewed


async def test_verdict_extracted_from_surrounding_prose(monkeypatch: pytest.MonkeyPatch) -> None:
    # Small models routinely wrap the JSON in commentary despite instructions.
    raw = 'Sure! Here is my answer:\n{"suspicious": true, "reason": "x"}\nHope that helps.'
    assert (await reviewer(monkeypatch, raw).review("text")).suspicious


@pytest.mark.parametrize(
    "failure",
    [
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("timed out"),
    ],
)
async def test_unreachable_reviewer_fails_closed(
    monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    result = await reviewer(monkeypatch, failure).review("text")
    assert result.suspicious
    assert result.unreviewed


async def test_unparseable_response_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    result = await reviewer(monkeypatch, "I could not decide.").review("text")
    assert result.suspicious
    assert result.unreviewed


async def test_fail_open_is_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    result = await reviewer(monkeypatch, httpx.ConnectError("refused"), fail_closed=False).review(
        "text"
    )
    assert not result.suspicious


async def test_enabled_but_unconfigured_endpoint_fails_closed() -> None:
    policy = InjectionReview.model_validate(
        {"enabled": True, "endpoint_env": "SANDBOX_MCP_UNSET_ENDPOINT"}
    )
    result = await InjectionReviewer(policy).review("text")
    assert result.suspicious
    assert not InjectionReviewer(policy).active


async def test_disabled_reviewer_passes_content() -> None:
    result = await InjectionReviewer(InjectionReview()).review("text")
    assert not result.suspicious


def test_prompt_contains_no_quoted_examples() -> None:
    # Regression guard for a real failure: small models echo quoted example
    # phrases back as findings, producing a false positive on every document.
    body = _SYSTEM_PROMPT.split("Respond with ONLY")[0]
    assert '"' not in body
