"""Keep the egress tests hermetic.

Without this, every allowlist assertion would silently depend on live DNS for
wikipedia.org -- so the suite would fail offline and, worse, could pass for the
wrong reason if a resolver returned something unexpected. Tests that care about
resolution patch this themselves; literal IP targets never reach it.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _stub_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sandbox_mcp.netguard._resolve", lambda _host: ["93.184.216.34"])
