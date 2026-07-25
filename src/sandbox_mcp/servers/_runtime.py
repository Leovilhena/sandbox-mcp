"""Shared server bootstrap: env parsing, audit wiring, transport startup."""

from __future__ import annotations

import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from sandbox_mcp.audit import AuditLog


def audit_from_env(var: str = "AUDIT_PATH") -> AuditLog:
    value = os.environ.get(var)
    log = AuditLog(Path(value) if value else None)
    log.preflight()
    return log


def int_from_env(var: str, default: int) -> int:
    raw = os.environ.get(var)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def build_app(name: str) -> FastMCP:
    return FastMCP(
        name,
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int_from_env("PORT", 8800),
        stateless_http=True,
    )


def serve(app: FastMCP) -> None:
    app.run(transport="streamable-http")
