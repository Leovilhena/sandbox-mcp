"""Container-level guarantees for the fetcher, against a real running server.

The fetcher's threat model is the inverse of the executor's: it is allowed to
reach the network, so what must hold is that it only ever reaches allowlisted,
public hosts -- and that it cannot execute anything.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

pytestmark = pytest.mark.container

REPO = Path(__file__).resolve().parents[2]
IMAGE = "sandbox-mcp-fetch-test:latest"
CONTAINER = "sandbox-mcp-fetch-test"
ENGINE = shutil.which("podman") or shutil.which("docker")
UID = 10003

POLICY = """
allow: ["*.wikipedia.org"]
deny: ["bad.wikipedia.org"]
schemes: [https]
limits:
  timeout_seconds: 10
  max_bytes: 2000000
  rate_per_minute: 30
  max_redirects: 3
  max_text_chars: 4000
injection_review: {enabled: false}
allow_private_addresses: false
user_agent: "sandbox-mcp-test/0.2 (+https://github.com/leovilhena/sandbox-mcp)"
"""


def _run(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    assert ENGINE
    return subprocess.run([ENGINE, *args], capture_output=True, text=True, check=check)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="session")
def fetch_env(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, Path]]:
    if ENGINE is None:
        pytest.skip("no container engine available")

    workdir = tmp_path_factory.mktemp("fetch")
    (workdir / "fetch.yaml").write_text(POLICY, encoding="utf-8")
    audit = workdir / "audit"
    audit.mkdir()
    port = _free_port()

    _run("build", "-q", "-f", "Dockerfile.fetch", "-t", IMAGE, str(REPO))
    _run("rm", "-f", CONTAINER, check=False)
    # The exact flag set documented in README.md. Note keep-id: without it the
    # bind-mounted audit directory is unwritable to the container's uid and the
    # trail silently falls back to stderr.
    _run(
        "run", "-d", "--name", CONTAINER,
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt", "no-new-privileges",
        f"--userns=keep-id:uid={UID},gid={UID}",
        "--memory=256m", "--cpus=1", "--pids-limit=64",
        "-v", f"{workdir / 'fetch.yaml'}:/policy/fetch.yaml:ro",
        "-v", f"{audit}:/audit",
        "-p", f"127.0.0.1:{port}:8802",
        IMAGE,
    )  # fmt: skip
    url = f"http://127.0.0.1:{port}/mcp"
    _await_ready(url)
    try:
        yield url, audit / "audit.jsonl"
    finally:
        _run("rm", "-f", CONTAINER, check=False)


def _await_ready(url: str, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        probe = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "3", "-X", "POST", url,
             "-H", "Content-Type: application/json",
             "-H", "Accept: application/json, text/event-stream",
             "-d", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                               "params": {"protocolVersion": "2026-06-18", "capabilities": {},
                                          "clientInfo": {"name": "t", "version": "1"}}})],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        if probe.stdout.strip() == "200":
            return
        time.sleep(0.5)
    logs = _run("logs", CONTAINER, check=False)
    pytest.fail(f"fetcher never became ready.\n{logs.stdout}\n{logs.stderr}")


class Fetch:
    def __init__(self, url: str) -> None:
        self._url = url

    async def call(self, tool: str, **args: object) -> str:
        async with (
            streamable_http_client(self._url) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            result = await session.call_tool(tool, args)
        return "\n".join(c.text for c in result.content if hasattr(c, "text"))

    async def get(self, url: str) -> str:
        return await self.call("fetch_url", url=url)


@pytest.fixture
def fetch(fetch_env: tuple[str, Path]) -> Fetch:
    return Fetch(fetch_env[0])


class TestAllowlistEnforcement:
    async def test_non_allowlisted_host_is_refused(self, fetch: Fetch) -> None:
        assert "not in the fetch allowlist" in await fetch.get("https://example.com/")

    async def test_lookalike_host_is_refused(self, fetch: Fetch) -> None:
        # Substring matching instead of label matching would allow this.
        assert "not in the fetch allowlist" in await fetch.get(
            "https://wikipedia.org.evil.example/x"
        )

    async def test_denylist_overrides_allowlist(self, fetch: Fetch) -> None:
        assert "explicitly denied" in await fetch.get("https://bad.wikipedia.org/x")

    async def test_credentials_in_url_are_refused(self, fetch: Fetch) -> None:
        assert "credentials" in await fetch.get("https://en.wikipedia.org@evil.example/x")

    async def test_disallowed_scheme_is_refused(self, fetch: Fetch) -> None:
        assert "not allowed" in await fetch.get("file:///etc/passwd")

    async def test_private_address_is_refused(self, fetch: Fetch) -> None:
        # The cloud metadata address: the classic SSRF target.
        assert "Refused" in await fetch.get("https://169.254.169.254/latest/meta-data/")


class TestCapabilitySurface:
    async def test_only_fetch_is_exposed(self, fetch_env: tuple[str, Path]) -> None:
        # The fetcher must expose no execution tools: content arriving here
        # must have no path to running anything.
        async with (
            streamable_http_client(fetch_env[0]) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            tools = {t.name for t in (await session.list_tools()).tools}
        assert tools == {"fetch_url"}

    def test_server_does_not_run_as_root(self) -> None:
        out = _run("exec", CONTAINER, "id", "-u").stdout.strip()
        assert out == str(UID)

    def test_rootfs_is_read_only(self) -> None:
        result = _run("exec", CONTAINER, "touch", "/etc/evil", check=False)
        assert result.returncode != 0


class TestAuditTrail:
    async def test_refusals_are_recorded(self, fetch: Fetch, fetch_env: tuple[str, Path]) -> None:
        await fetch.get("https://audit-probe.example/")
        events = [
            json.loads(line)
            for line in fetch_env[1].read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        blocked = [e for e in events if e["event"] == "blocked_not_allowlisted"]
        assert any("audit-probe.example" in e.get("url", "") for e in blocked)


class TestStartupFailsClosed:
    def test_missing_policy_refuses_to_start(self) -> None:
        if ENGINE is None:
            pytest.skip("no container engine available")
        result = _run("run", "--rm", "-e", "POLICY_PATH=/policy/absent.yaml", IMAGE, check=False)
        assert result.returncode != 0
        assert "cannot read policy" in (result.stderr + result.stdout)

    def test_empty_allowlist_refuses_to_start(self, tmp_path: Path) -> None:
        if ENGINE is None:
            pytest.skip("no container engine available")
        # An empty allowlist is the shape a naive matcher reads as allow-all.
        bad = tmp_path / "fetch.yaml"
        bad.write_text("allow: []\n", encoding="utf-8")
        result = _run("run", "--rm", "-v", f"{bad}:/policy/fetch.yaml:ro", IMAGE, check=False)
        assert result.returncode != 0
        assert "non-empty 'allow' list" in (result.stderr + result.stdout)
