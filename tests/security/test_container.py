"""Container-level guarantees, exercised against a real running sandbox.

These assert the properties that only exist once the container flags are
applied, so they double as a check that the configuration documented in
README.md is the one that actually holds. Static analysis cannot tell whether
DNS really fails or whether a fork bomb is really contained.
"""

from __future__ import annotations

import asyncio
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
IMAGE = "sandbox-mcp-test:latest"
NETWORK = "sandbox-mcp-test-net"
CONTAINER = "sandbox-mcp-test"
ENGINE = shutil.which("podman") or shutil.which("docker")

POLICY = """
languages:
  python: {bin: /usr/local/bin/python3, args: ["-I", "{script}"]}
  bash:   {bin: /bin/bash, args: ["{script}"]}
shell: {enabled: true, bin: /bin/bash}
limits:
  wall_seconds: 8
  cpu_seconds: 3
  memory_mb: 128
  max_processes: 64
  max_file_mb: 4
  max_output_bytes: 8192
workspace: {path: /workspace, max_mb: 16}
skills: {enabled: true, path: /skills, writable: false, max_mb: 4}
approval: {provider: deny_all, required_for: []}
"""


def _run(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    assert ENGINE
    return subprocess.run([ENGINE, *args], capture_output=True, text=True, check=check)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="session")
def sandbox_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    if ENGINE is None:
        pytest.skip("no container engine available")

    workdir = tmp_path_factory.mktemp("sandbox")
    (workdir / "exec.yaml").write_text(POLICY, encoding="utf-8")
    audit = workdir / "audit"
    audit.mkdir()
    skills = workdir / "skills"
    skills.mkdir()
    (skills / "greet.py").write_text("print('from a skill')\n", encoding="utf-8")
    port = _free_port()

    _run("build", "-q", "-f", "Dockerfile.exec", "-t", IMAGE, str(REPO))
    _run("network", "create", "--internal", NETWORK, check=False)
    _run("rm", "-f", CONTAINER, check=False)
    # Deliberately the exact flag set documented in README.md.
    _run(
        "run", "-d", "--name", CONTAINER,
        "--network", NETWORK, "--dns=none",
        "--read-only",
        "--cap-drop=ALL",
        "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=CHOWN", "--cap-add=KILL",
        "--security-opt", "no-new-privileges",
        "--memory=512m", "--cpus=2", "--pids-limit=256",
        "--mount", "type=tmpfs,destination=/workspace,tmpfs-size=32m",
        "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=16m",
        "-v", f"{workdir / 'exec.yaml'}:/policy/exec.yaml:ro",
        "-v", f"{audit}:/audit",
        "-v", f"{skills}:/skills:ro",
        "-p", f"127.0.0.1:{port}:8801",
        IMAGE,
    )  # fmt: skip
    url = f"http://127.0.0.1:{port}/mcp"
    _await_ready(url)
    try:
        yield url
    finally:
        _run("rm", "-f", CONTAINER, check=False)
        _run("network", "rm", "-f", NETWORK, check=False)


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
    pytest.fail(f"sandbox never became ready.\n{logs.stdout}\n{logs.stderr}")


class Sandbox:
    """One MCP session per call.

    The server runs stateless, and keeping a session open across a fixture
    boundary trips anyio's cancel-scope task affinity.
    """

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

    async def sh(self, command: str) -> str:
        return await self.call("run_command", command=command)


@pytest.fixture
def sandbox(sandbox_url: str) -> Sandbox:
    return Sandbox(sandbox_url)


class TestNetworkIsolation:
    async def test_dns_resolution_fails(self, sandbox: Sandbox) -> None:
        # DNS is an exfiltration channel even with no TCP egress: data can be
        # encoded one subdomain label at a time.
        out = await sandbox.sh("getent hosts example.com && echo RESOLVED || echo BLOCKED")
        assert "BLOCKED" in out
        assert "RESOLVED" not in out

    async def test_outbound_tcp_fails(self, sandbox: Sandbox) -> None:
        out = await sandbox.sh(
            "timeout 3 bash -c '</dev/tcp/1.1.1.1/53' 2>/dev/null && echo OPEN || echo BLOCKED"
        )
        assert "BLOCKED" in out

    async def test_host_network_unreachable(self, sandbox: Sandbox) -> None:
        out = await sandbox.sh(
            "timeout 3 bash -c '</dev/tcp/10.0.0.1/22' 2>/dev/null && echo OPEN || echo BLOCKED"
        )
        assert "BLOCKED" in out


class TestPrivilegeSeparation:
    async def test_code_runs_as_the_unprivileged_user(self, sandbox: Sandbox) -> None:
        assert "sandboxrun" in await sandbox.sh("id -un")
        assert "uid=0" not in await sandbox.sh("id")

    async def test_server_source_is_unreadable(self, sandbox: Sandbox) -> None:
        # Executed code must not be able to inspect the policy layer.
        out = await sandbox.sh("cat /opt/sandbox/sandbox_mcp/config.py 2>&1 | head -1")
        assert "Permission denied" in out

    async def test_audit_log_cannot_be_forged(self, sandbox: Sandbox) -> None:
        out = await sandbox.sh(
            "echo forged >> /audit/audit.jsonl 2>&1 && echo WROTE || echo DENIED"
        )
        assert "DENIED" in out

    async def test_rootfs_is_read_only(self, sandbox: Sandbox) -> None:
        out = await sandbox.sh("touch /etc/evil 2>&1 && echo WROTE || echo DENIED")
        assert "DENIED" in out


class TestRunawayContainment:
    async def test_infinite_loop_is_killed(self, sandbox: Sandbox) -> None:
        started = time.monotonic()
        out = await sandbox.sh("while :; do :; done")
        # Dies on the CPU rlimit (3s), nowhere near the 8s wall cap.
        assert time.monotonic() - started < 8
        assert "exit code -9" in out

    async def test_sleeping_process_is_killed_at_the_wall_cap(self, sandbox: Sandbox) -> None:
        # Needs CAP_KILL: the server runs as container-root but the process is
        # another uid, and signalling across uids requires it.
        #
        # Assert the process is GONE, not that the server said "timed out".
        # timed_out is set the moment proc.wait() raises, before any kill is
        # attempted -- so asserting on it passes even with CAP_KILL removed and
        # the sleep still running. An earlier version of this test did exactly
        # that, and also checked for the absence of a string nothing emits.
        out = await sandbox.sh("echo $$ > /workspace/sleeper.pid; exec sleep 300")
        assert "timed out" in out

        pid = (await sandbox.call("workspace", action="read", path="sleeper.pid")).strip()
        assert pid.isdigit(), f"expected a pid, got {pid!r}"
        alive = await sandbox.sh(f"kill -0 {pid} 2>/dev/null && echo ALIVE || echo GONE")
        assert "GONE" in alive, f"pid {pid} survived its wall-clock timeout"

    async def test_fork_bomb_does_not_degrade_the_sandbox(self, sandbox: Sandbox) -> None:
        # A fork bomb exits 0 immediately while leaving children behind; those
        # survivors would otherwise exhaust the exec user's process budget for
        # the lifetime of the container.
        #
        # The canary must actually fork. `echo HEALTHY` is a bash builtin and
        # needs no fork, so it succeeds even with the budget fully exhausted --
        # which is how an earlier version of this test passed with the
        # process-group sweep removed.
        await sandbox.sh(":(){ :|:& };: 2>/dev/null; echo launched")

        # Recovery is not instantaneous, and how long it takes is not a
        # property this test is entitled to assert. The sweep kills the process
        # group, but the kernel still has to reap the survivors before the pids
        # cgroup has room again, and that takes as long as the machine is busy.
        #
        # This was a fixed `time.sleep(3)` -- a guess at that reap time. On a
        # loaded CI runner the guess was wrong: the canary ran while the budget
        # was still exhausted, timed out at 10s, and failed. Worse, the sandbox
        # is session-scoped, so the *next* test inherited a container that still
        # could not fork -- one slow reap failed two tests, which is what made
        # this look like flakiness rather than a bug in the test.
        #
        # Polling to a deadline keeps the security property exactly as strong:
        # the sandbox MUST recover, and one that never does still fails. Only
        # the guess about *how fast* is gone. Returning the moment it recovers
        # also guarantees the next test starts from a healthy container.
        deadline = time.monotonic() + 60.0
        canary = ""
        while time.monotonic() < deadline:
            canary = await sandbox.sh("$(command -v true) && echo FORK_OK || echo FORK_FAILED")
            if "FORK_OK" in canary:
                return
            await asyncio.sleep(2)
        pytest.fail(f"exec uid could not fork within 60s of the bomb: {canary}")

    async def test_output_flood_is_truncated(self, sandbox: Sandbox) -> None:
        out = await sandbox.sh("yes PADDING | head -c 5000000")
        assert "bytes omitted" in out
        assert len(out) < 20000


class TestPolicyEnforcement:
    async def test_disallowed_language_is_refused(self, sandbox: Sandbox) -> None:
        # Refused by policy before anything is executed, which is why the
        # language need not even exist in the image (perl is purged from it).
        out = await sandbox.call("run_script", language="perl", source="print 1")
        assert "not allowed" in out

    async def test_allowed_language_runs(self, sandbox: Sandbox) -> None:
        out = await sandbox.call("run_script", language="python", source="print(6 * 7)")
        assert "42" in out

    async def test_script_file_is_hidden_from_listings(self, sandbox: Sandbox) -> None:
        await sandbox.call("run_script", language="python", source="pass")
        assert "script" not in await sandbox.call("workspace", action="list")

    async def test_path_traversal_is_refused(self, sandbox: Sandbox) -> None:
        out = await sandbox.call("workspace", action="write", path="../../etc/passwd", content="x")
        assert "escapes the workspace" in out

    async def test_workspace_round_trip(self, sandbox: Sandbox) -> None:
        await sandbox.call("workspace", action="write", path="note.txt", content="persisted")
        assert "persisted" in await sandbox.call("workspace", action="read", path="note.txt")

    async def test_executed_code_can_write_to_the_workspace(self, sandbox: Sandbox) -> None:
        await sandbox.sh("echo from_script > out.txt")
        assert "from_script" in await sandbox.call("workspace", action="read", path="out.txt")


class TestSkills:
    async def test_skills_are_listed_and_readable(self, sandbox: Sandbox) -> None:
        assert "greet.py" in await sandbox.call("skill", action="list")
        assert "from a skill" in await sandbox.call("skill", action="read", path="greet.py")

    async def test_saving_is_refused_when_the_mount_is_read_only(self, sandbox: Sandbox) -> None:
        # The action is rejected by policy, and the description does not offer
        # it -- a caller cannot discover a write path that does not exist.
        out = await sandbox.call("skill", action="save", path="evil.py", content="x")
        assert "read-only by policy" in out

    async def test_the_skill_tool_is_a_single_tool(self, sandbox_url: str) -> None:
        async with (
            streamable_http_client(sandbox_url) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            tools = {t.name for t in (await session.list_tools()).tools}
        # Four workspace tools and three skill tools collapsed into two. The
        # names are nouns: `list_files` was matched against the word "List" in
        # an ordinary question and derailed the answer.
        assert tools == {"workspace", "skill", "run_script", "run_command"}

    async def test_executed_code_cannot_write_to_a_read_only_skills_mount(
        self, sandbox: Sandbox
    ) -> None:
        out = await sandbox.sh("echo backdoor > /skills/evil.py 2>&1 && echo WROTE || echo DENIED")
        assert "DENIED" in out

    async def test_a_skill_can_be_run_but_only_on_request(self, sandbox: Sandbox) -> None:
        # Skills are inert files; they run only because the caller asked.
        assert "from a skill" in await sandbox.sh("python3 /skills/greet.py")

    async def test_skill_traversal_is_refused(self, sandbox: Sandbox) -> None:
        out = await sandbox.call("skill", action="read", path="../etc/passwd")
        assert "escapes the workspace" in out


class TestStartupFailsClosed:
    def test_missing_policy_refuses_to_start(self) -> None:
        if ENGINE is None:
            pytest.skip("no container engine available")
        result = _run(
            "run", "--rm", "--network", "none",
            "-e", "POLICY_PATH=/policy/absent.yaml", IMAGE,
            check=False,
        )  # fmt: skip
        assert result.returncode != 0
        assert "cannot read policy" in (result.stderr + result.stdout)


class TestTransportAuth:
    """The only thing between the network and run_command once the port leaves
    loopback. Tested against a real container, not just the wrapper."""

    TOKEN = "s3cret-test-token"  # noqa: S105 - a test fixture, not a credential

    @staticmethod
    def _probe(port: int, header: list[str]) -> str:
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2026-06-18", "capabilities": {},
                        "clientInfo": {"name": "t", "version": "1"}}}
        )  # fmt: skip
        result = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "5", "-X", "POST",
             f"http://127.0.0.1:{port}/mcp",
             "-H", "Content-Type: application/json",
             "-H", "Accept: application/json, text/event-stream",
             *header, "-d", body],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        return result.stdout.strip()

    @pytest.fixture(scope="class")
    @classmethod
    def authed_port(cls, tmp_path_factory: pytest.TempPathFactory) -> Iterator[int]:
        if ENGINE is None:
            pytest.skip("no container engine available")
        workdir = tmp_path_factory.mktemp("authed")
        (workdir / "exec.yaml").write_text(POLICY, encoding="utf-8")
        port = _free_port()
        name = "sandbox-mcp-auth-test"
        _run("build", "-q", "-f", "Dockerfile.exec", "-t", IMAGE, str(REPO))
        _run("rm", "-f", name, check=False)
        _run(
            "run", "-d", "--name", name,
            "--read-only", "--cap-drop=ALL",
            "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=CHOWN", "--cap-add=KILL",
            "--security-opt", "no-new-privileges",
            "--mount", "type=tmpfs,destination=/workspace,tmpfs-size=16m",
            "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=16m",
            "-e", f"AUTH_TOKEN={cls.TOKEN}",
            "-v", f"{workdir / 'exec.yaml'}:/policy/exec.yaml:ro",
            "-p", f"127.0.0.1:{port}:8801",
            IMAGE,
        )  # fmt: skip
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if cls._probe(port, ["-H", f"Authorization: Bearer {cls.TOKEN}"]) == "200":
                break
            time.sleep(0.5)
        try:
            yield port
        finally:
            _run("rm", "-f", name, check=False)

    def test_correct_token_is_accepted(self, authed_port: int) -> None:
        assert self._probe(authed_port, ["-H", f"Authorization: Bearer {self.TOKEN}"]) == "200"

    def test_no_token_is_rejected(self, authed_port: int) -> None:
        assert self._probe(authed_port, []) == "401"

    def test_wrong_token_is_rejected(self, authed_port: int) -> None:
        assert self._probe(authed_port, ["-H", "Authorization: Bearer wrong"]) == "401"

    def test_token_as_bare_value_is_rejected(self, authed_port: int) -> None:
        # The scheme is part of the comparison; a bare token must not pass.
        assert self._probe(authed_port, ["-H", f"Authorization: {self.TOKEN}"]) == "401"
