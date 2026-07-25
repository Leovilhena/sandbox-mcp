"""Executor MCP server.

Runs with no network by design. The container is the security boundary; the
controls here (privilege drop, resource limits, workspace confinement,
approval gate) narrow what happens inside it.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from sandbox_mcp.approval import ApprovalGate, ApprovalRequest
from sandbox_mcp.audit import AuditLog, Event
from sandbox_mcp.config import ExecPolicy, PolicyError, load_exec_policy, policy_path_from_env
from sandbox_mcp.limits import ExecResult, run_sandboxed
from sandbox_mcp.servers._runtime import audit_from_env, build_app, serve
from sandbox_mcp.workspace import Workspace, WorkspaceError

# Dot-prefixed so it stays out of list_files and cannot collide with a file
# the caller wrote.
_SCRIPT_NAME = ".sandbox/script"


@dataclass(frozen=True, slots=True)
class _Deps:
    policy: ExecPolicy
    workspace: Workspace
    skills: Workspace | None
    gate: ApprovalGate
    audit: AuditLog


def _format(result: ExecResult) -> str:
    if result.timed_out:
        header = f"[timed out after {result.duration_seconds}s — process group killed]"
    else:
        header = f"[exit code {result.exit_code}] ({result.duration_seconds}s)"
    parts = [header]
    if result.stdout:
        parts.append(f"stdout:\n{result.stdout}")
    if result.stderr:
        parts.append(f"stderr:\n{result.stderr}")
    if not result.stdout and not result.stderr:
        parts.append("(no output)")
    return "\n\n".join(parts)


async def _gated_run(deps: _Deps, tool: str, summary: str, detail: str, argv: list[str]) -> str:
    decision = await deps.gate.check(ApprovalRequest(tool=tool, summary=summary, detail=detail))
    if not decision.approved:
        deps.audit.write(Event.EXEC_DENIED, tool=tool, detail=detail, reason=decision.reason)
        return f"Denied: {decision.reason}"

    if deps.gate.requires_approval(tool):
        deps.audit.write(Event.APPROVAL_GRANTED, tool=tool, detail=detail)

    deps.workspace.ensure()
    result = run_sandboxed(
        argv,
        cwd=deps.workspace.root,
        limits=deps.policy.limits,
        uid=deps.policy.run_as_uid,
        gid=deps.policy.run_as_gid,
    )
    deps.audit.write(
        Event.EXEC_TIMEOUT if result.timed_out else Event.EXECUTED,
        tool=tool,
        detail=detail,
        exit_code=result.exit_code,
        duration=result.duration_seconds,
    )
    return _format(result)


def _add_skill_tools(
    app: FastMCP, deps: _Deps, skills: Workspace, mount: Path, *, writable: bool
) -> None:
    """Durable, reusable scripts. Readable always, writable only on request.

    Nothing here executes: skills are files the caller may choose to run
    through the normal gated tools, so a stored skill never gains a way to
    run itself.
    """

    @app.tool(description=f"List the reusable scripts available under {mount}.")
    def list_skills() -> str:
        try:
            entries = skills.listing()
        except OSError as exc:
            return f"Error: {exc}"
        return "\n".join(entries) if entries else "(no skills available)"

    @app.tool(
        description=(
            f"Read a reusable script from {mount}. Run it with run_command or "
            "run_script; reading it does not execute anything."
        )
    )
    def read_skill(path: str) -> str:
        try:
            return skills.read(path, deps.policy.limits.max_output_bytes)
        except (WorkspaceError, OSError) as exc:
            return f"Error: {exc}"

    if not writable:
        return

    @app.tool(
        description=(
            f"Save a reusable script to {mount} so it survives this session. "
            "Only do this for code that has been verified to work."
        )
    )
    def save_skill(path: str, content: str) -> str:
        try:
            target = skills.write(path, content)
        except (WorkspaceError, OSError) as exc:
            return f"Error: {exc}"
        deps.audit.write(Event.SKILL_SAVED, path=str(target), bytes=len(content))
        return f"Saved {len(content)} chars to {target}"


def build_server(policy: ExecPolicy, audit: AuditLog) -> FastMCP:
    skills = policy.skills
    deps = _Deps(
        policy=policy,
        workspace=Workspace(
            policy.workspace.path,
            policy.workspace.max_mb * 1024 * 1024,
            owner=(policy.run_as_uid, policy.run_as_gid),
        ),
        # No owner: the skills mount may be read-only, and chowning it is not
        # this server's business either way.
        skills=Workspace(skills.path, skills.max_mb * 1024 * 1024) if skills.enabled else None,
        gate=ApprovalGate(policy.approval),
        audit=audit,
    )
    app = build_app("sandbox-exec")
    languages = ", ".join(sorted(policy.languages)) or "none"

    @app.tool(
        description=(
            "Write a UTF-8 text file into the sandbox workspace. Paths are relative to the "
            "workspace root and cannot escape it. The workspace has no network access."
        )
    )
    def write_file(path: str, content: str) -> str:
        deps.workspace.ensure()
        try:
            target = deps.workspace.write(path, content)
        except (WorkspaceError, OSError) as exc:
            return f"Error: {exc}"
        return f"Wrote {len(content)} chars to {target.relative_to(deps.workspace.root)}"

    @app.tool(description="Read a UTF-8 text file back from the sandbox workspace.")
    def read_file(path: str) -> str:
        try:
            return deps.workspace.read(path, policy.limits.max_output_bytes)
        except (WorkspaceError, OSError) as exc:
            return f"Error: {exc}"

    @app.tool(description="List files currently in the sandbox workspace.")
    def list_files() -> str:
        deps.workspace.ensure()
        entries = deps.workspace.listing()
        return "\n".join(entries) if entries else "(workspace is empty)"

    @app.tool(description="Delete everything in the sandbox workspace.")
    def reset_workspace() -> str:
        try:
            deps.workspace.reset()
        except OSError as exc:
            return f"Error: {exc}"
        deps.audit.write(Event.WORKSPACE_RESET)
        return "Workspace cleared."

    @app.tool(
        description=(
            f"Run a script in the sandbox. Allowed languages: {languages}. "
            "Executes with no network, under CPU/memory/process/output limits, "
            "as an unprivileged user."
        )
    )
    async def run_script(language: str, source: str) -> str:
        lang = policy.languages.get(language)
        if lang is None:
            deps.audit.write(Event.EXEC_DENIED, tool="run_script", detail=language)
            return f"Error: language '{language}' is not allowed. Allowed: {languages}"
        deps.workspace.ensure()
        try:
            script = deps.workspace.write(_SCRIPT_NAME, source)
        except WorkspaceError as exc:
            return f"Error: {exc}"
        return await _gated_run(
            deps, "run_script", f"run a {language} script", source, lang.build_argv(script)
        )

    if deps.skills is not None:
        _add_skill_tools(app, deps, deps.skills, skills.path, writable=skills.writable)

    if policy.shell.enabled:

        @app.tool(
            description=(
                "Run a shell command in the sandbox. No network access; runs under "
                "CPU/memory/process/output limits as an unprivileged user."
            )
        )
        async def run_command(command: str) -> str:
            return await _gated_run(
                deps,
                "run_command",
                "run a shell command",
                command,
                [str(policy.shell.bin), "-c", command],
            )

    return app


def main() -> None:
    try:
        policy = load_exec_policy(policy_path_from_env())
    except PolicyError as exc:
        print(f"sandbox-exec: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    serve(build_server(policy, audit_from_env()))


if __name__ == "__main__":
    main()
