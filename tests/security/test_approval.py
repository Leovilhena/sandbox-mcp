"""Approval must fail closed: anything other than an explicit yes is a no."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from sandbox_mcp.approval import ApprovalGate, ApprovalRequest, FileQueue
from sandbox_mcp.config import ApprovalPolicy, ApprovalProviderName

REQ = ApprovalRequest(tool="run_command", summary="run something", detail="rm -rf /")


@pytest.fixture
def queue(tmp_path: Path) -> Path:
    return tmp_path / "approvals"


class TestFailClosed:
    async def test_deny_all_is_the_default_provider(self) -> None:
        gate = ApprovalGate(ApprovalPolicy(required_for=frozenset({"run_command"})))
        assert not (await gate.check(REQ)).approved

    async def test_timeout_denies(self, queue: Path) -> None:
        # Nothing ever writes a decision file.
        decision = await FileQueue(queue).request(REQ, timeout_seconds=1)
        assert not decision.approved
        assert "timeout" in decision.reason

    async def test_unwritable_queue_denies(self, tmp_path: Path) -> None:
        blocked = tmp_path / "blocked"
        blocked.write_text("not a directory", encoding="utf-8")
        decision = await FileQueue(blocked).request(REQ, timeout_seconds=1)
        assert not decision.approved

    async def test_malformed_decision_denies(self, queue: Path) -> None:
        provider = FileQueue(queue)
        task = asyncio.create_task(provider.request(REQ, timeout_seconds=5))
        path = await _wait_for_pending(queue)
        (queue / "decisions" / path.name).write_text("{not json", encoding="utf-8")
        assert not (await task).approved

    async def test_decision_without_approved_key_denies(self, queue: Path) -> None:
        provider = FileQueue(queue)
        task = asyncio.create_task(provider.request(REQ, timeout_seconds=5))
        path = await _wait_for_pending(queue)
        (queue / "decisions" / path.name).write_text('{"reason": "hi"}', encoding="utf-8")
        assert not (await task).approved

    async def test_explicit_denial_is_honoured(self, queue: Path) -> None:
        provider = FileQueue(queue)
        task = asyncio.create_task(provider.request(REQ, timeout_seconds=5))
        path = await _wait_for_pending(queue)
        (queue / "decisions" / path.name).write_text('{"approved": false}', encoding="utf-8")
        assert not (await task).approved


class TestApprovalFlow:
    async def test_explicit_approval_is_honoured(self, queue: Path) -> None:
        provider = FileQueue(queue)
        task = asyncio.create_task(provider.request(REQ, timeout_seconds=5))
        path = await _wait_for_pending(queue)
        (queue / "decisions" / path.name).write_text(
            '{"approved": true, "reason": "ok"}', encoding="utf-8"
        )
        decision = await task
        assert decision.approved
        assert decision.reason == "ok"

    async def test_pending_request_describes_the_action(self, queue: Path) -> None:
        provider = FileQueue(queue)
        task = asyncio.create_task(provider.request(REQ, timeout_seconds=5))
        path = await _wait_for_pending(queue)
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload["tool"] == "run_command"
        assert payload["detail"] == "rm -rf /"
        assert payload["request_id"]
        (queue / "decisions" / path.name).write_text('{"approved": true}', encoding="utf-8")
        await task

    async def test_pending_file_is_cleaned_up(self, queue: Path) -> None:
        provider = FileQueue(queue)
        task = asyncio.create_task(provider.request(REQ, timeout_seconds=5))
        path = await _wait_for_pending(queue)
        (queue / "decisions" / path.name).write_text('{"approved": true}', encoding="utf-8")
        await task
        assert not path.exists()

    async def test_requests_get_distinct_ids(self) -> None:
        assert REQ.with_id().request_id != REQ.with_id().request_id


class TestGateScope:
    async def test_tool_not_in_required_for_skips_the_provider(self) -> None:
        # deny_all would refuse if consulted; it must not be consulted here.
        gate = ApprovalGate(ApprovalPolicy(provider=ApprovalProviderName.DENY_ALL))
        assert (await gate.check(ApprovalRequest("read_file", "read", "x"))).approved

    def test_requires_approval_reflects_policy(self) -> None:
        gate = ApprovalGate(ApprovalPolicy(required_for=frozenset({"run_command"})))
        assert gate.requires_approval("run_command")
        assert not gate.requires_approval("read_file")


async def _wait_for_pending(queue: Path, timeout: float = 5.0) -> Path:
    pending = queue / "pending"
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        files = list(pending.glob("*.json")) if pending.exists() else []
        if files:
            (queue / "decisions").mkdir(parents=True, exist_ok=True)
            return files[0]
        await asyncio.sleep(0.05)
    msg = "no pending approval request appeared"
    raise AssertionError(msg)
