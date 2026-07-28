"""fetch_server's approval-gated new-domain path.

fetch_url itself is a FastMCP closure, exercised end-to-end only by the
container suite (test_container_fetch.py). This unit-tests the piece that
actually decides approve/deny/retry, `_try_approval`, in isolation.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from sandbox_mcp.approval import ApprovalGate, FileQueue
from sandbox_mcp.audit import AuditLog
from sandbox_mcp.config import ApprovalPolicy, ApprovalProviderName, FetchPolicy
from sandbox_mcp.fetcher import Fetcher, RateLimiter
from sandbox_mcp.injection import InjectionReviewer
from sandbox_mcp.servers.fetch_server import _APPROVAL_KIND, _Deps, _try_approval

ALLOW = ["*.wikipedia.org"]


def _policy(**overrides: object) -> FetchPolicy:
    base: dict[str, object] = {"allow": ALLOW}
    base.update(overrides)
    return FetchPolicy.model_validate(base)


def _deps(policy: FetchPolicy, transport: httpx.MockTransport, tmp_path: Path) -> _Deps:
    return _Deps(
        policy=policy,
        fetcher=Fetcher(policy, transport=transport),
        reviewer=InjectionReviewer(policy.injection_review),
        limiter=RateLimiter(policy.limits.rate_per_minute),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        gate=ApprovalGate(policy.approval),
    )


def _ok_transport() -> httpx.MockTransport:
    return httpx.MockTransport(
        lambda r: httpx.Response(200, text="ok", headers={"content-type": "text/plain"})
    )


async def test_no_approval_configured_returns_none(tmp_path: Path) -> None:
    deps = _deps(_policy(), _ok_transport(), tmp_path)
    assert await _try_approval(deps, "https://example.com/x") is None


async def test_approved_domain_is_fetched(tmp_path: Path) -> None:
    queue = tmp_path / "approvals"
    policy = _policy(
        approval=ApprovalPolicy(
            provider=ApprovalProviderName.FILE_QUEUE,
            required_for=frozenset({_APPROVAL_KIND}),
            queue_dir=queue,
            timeout_seconds=5,
        )
    )
    deps = _deps(policy, _ok_transport(), tmp_path)

    task = asyncio.create_task(_try_approval(deps, "https://example.com/x"))
    pending = await _wait_for_pending(queue)
    payload_host = pending.read_text(encoding="utf-8")
    assert "example.com" in payload_host
    (queue / "decisions" / pending.name).write_text('{"approved": true}', encoding="utf-8")

    result = await task
    assert result is not None
    doc, verdict = result
    assert doc.text == "ok"
    assert not verdict.suspicious


async def test_denied_domain_returns_none(tmp_path: Path) -> None:
    queue = tmp_path / "approvals"
    policy = _policy(
        approval=ApprovalPolicy(
            provider=ApprovalProviderName.FILE_QUEUE,
            required_for=frozenset({_APPROVAL_KIND}),
            queue_dir=queue,
            timeout_seconds=5,
        )
    )
    deps = _deps(policy, _ok_transport(), tmp_path)

    task = asyncio.create_task(_try_approval(deps, "https://example.com/x"))
    pending = await _wait_for_pending(queue)
    (queue / "decisions" / pending.name).write_text('{"approved": false}', encoding="utf-8")

    assert await task is None


async def test_timeout_denies_by_default(tmp_path: Path) -> None:
    queue = tmp_path / "approvals"
    policy = _policy(
        approval=ApprovalPolicy(
            provider=ApprovalProviderName.FILE_QUEUE,
            required_for=frozenset({_APPROVAL_KIND}),
            queue_dir=queue,
            timeout_seconds=1,
        )
    )
    deps = _deps(policy, _ok_transport(), tmp_path)
    assert await _try_approval(deps, "https://example.com/x") is None


async def _wait_for_pending(queue: Path) -> Path:
    pending_dir = queue / "pending"
    for _ in range(100):
        if pending_dir.exists():
            files = list(pending_dir.glob("*.json"))
            if files:
                return files[0]
        await asyncio.sleep(0.05)
    pytest.fail("no pending approval request appeared")
