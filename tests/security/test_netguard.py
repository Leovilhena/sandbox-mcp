"""Adversarial tests for the egress guard.

These encode the attacks the allowlist is supposed to stop. Hostname matching
is where allowlists usually fail, so the near-miss cases matter most.
"""

from __future__ import annotations

import pytest

from sandbox_mcp.config import FetchPolicy
from sandbox_mcp.netguard import (
    KIND_DOMAIN_NOT_APPROVED,
    KIND_PRIVATE_ADDRESS,
    BlockedError,
    NetGuard,
    host_matches,
    normalize_host,
)


def policy(**overrides: object) -> FetchPolicy:
    base: dict[str, object] = {"allow": ["*.wikipedia.org", "docs.python.org"]}
    base.update(overrides)
    return FetchPolicy.model_validate(base)


@pytest.fixture
def guard() -> NetGuard:
    return NetGuard(policy())


@pytest.mark.parametrize(
    ("host", "pattern"),
    [
        ("en.wikipedia.org", "*.wikipedia.org"),
        ("wikipedia.org", "*.wikipedia.org"),
        ("EN.WIKIPEDIA.ORG", "*.wikipedia.org"),
        ("en.wikipedia.org.", "*.wikipedia.org"),
        ("docs.python.org", "docs.python.org"),
    ],
)
def test_matches(host: str, pattern: str) -> None:
    assert host_matches(host, pattern)


@pytest.mark.parametrize(
    ("host", "pattern", "expected"),
    [
        # A bare pattern is exactly one host. Subdomains are often a different
        # trust boundary -- user-content platforms hand them out to anyone --
        # so an operator writing a bare hostname must not silently get the
        # whole subtree. This was a real bug: `*.` was stripped and both forms
        # suffix-matched identically.
        ("docs.python.org", "docs.python.org", True),
        ("evil.docs.python.org", "docs.python.org", False),
        ("user-content.github.io", "github.io", False),
        # The wildcard form is what opts into the subtree.
        ("evil.docs.python.org", "*.docs.python.org", True),
        ("docs.python.org", "*.docs.python.org", True),
    ],
)
def test_bare_pattern_is_exact_wildcard_is_subtree(host: str, pattern: str, expected: bool) -> None:
    assert host_matches(host, pattern) is expected


@pytest.mark.parametrize(
    ("host", "pattern"),
    [
        # The classic allowlist bug: substring matching instead of label
        # boundaries would let every one of these through.
        ("notwikipedia.org", "*.wikipedia.org"),
        ("wikipedia.org.evil.example", "*.wikipedia.org"),
        ("evil.example", "*.wikipedia.org"),
        ("xdocs.python.org", "docs.python.org"),
        ("docs.python.org.evil.example", "docs.python.org"),
    ],
)
def test_does_not_match(host: str, pattern: str) -> None:
    assert not host_matches(host, pattern)


def test_unicode_host_normalizes_to_punycode() -> None:
    assert normalize_host("EN.WIKIPÉDIA.org") == "en.xn--wikipdia-f1a.org"


def test_denylist_beats_allowlist() -> None:
    guard = NetGuard(policy(deny=["bad.wikipedia.org"]))
    with pytest.raises(BlockedError, match="explicitly denied"):
        guard.check("https://bad.wikipedia.org/x")


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/x",
        "http://en.wikipedia.org/x",  # scheme not allowed
        "ftp://en.wikipedia.org/x",
        "file:///etc/passwd",
        # Credentials make a hostile host read as allowlisted to a human.
        "https://en.wikipedia.org@evil.example/x",
    ],
)
def test_refused(guard: NetGuard, url: str) -> None:
    with pytest.raises(BlockedError):
        guard.check(url)


def test_allowlisted_host_is_accepted(guard: NetGuard) -> None:
    assert guard.check("https://en.wikipedia.org/wiki/Alan_Turing").host == "en.wikipedia.org"


def test_not_allowlisted_raises_domain_not_approved_kind(guard: NetGuard) -> None:
    # Distinct from the hard-block kinds (scheme, credentials, denylist) --
    # this is the one case that may be approval-gated.
    with pytest.raises(BlockedError) as exc_info:
        guard.check("https://example.com/x")
    assert exc_info.value.kind == KIND_DOMAIN_NOT_APPROVED


def test_extra_allowed_host_accepts_exact_match(guard: NetGuard) -> None:
    target = guard.check("https://example.com/x", extra_allowed_host="example.com")
    assert target.host == "example.com"


def test_extra_allowed_host_does_not_widen_to_other_hosts(guard: NetGuard) -> None:
    # An approval for one domain must never cover a different one -- this is
    # what stops an approved fetch's redirect chain from silently escaping
    # to somewhere the operator never saw.
    with pytest.raises(BlockedError) as exc_info:
        guard.check("https://not-approved.example/x", extra_allowed_host="example.com")
    assert exc_info.value.kind == KIND_DOMAIN_NOT_APPROVED


def test_extra_allowed_host_still_enforces_denylist() -> None:
    guard = NetGuard(policy(deny=["evil.example"]))
    with pytest.raises(BlockedError, match="explicitly denied"):
        guard.check("https://evil.example/x", extra_allowed_host="evil.example")


def test_extra_allowed_host_still_enforces_private_address_check() -> None:
    guard = NetGuard(policy())
    with pytest.raises(BlockedError) as exc_info:
        guard.check("https://127.0.0.1/x", extra_allowed_host="127.0.0.1")
    assert exc_info.value.kind == KIND_PRIVATE_ADDRESS


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata service
        "0.0.0.0",  # noqa: S104 - a fetch target here, not a bind address
        "[::1]",
        "[fd00::1]",
        "[::ffff:127.0.0.1]",  # IPv4-mapped loopback
    ],
)
def test_private_addresses_refused_even_if_allowlisted(address: str) -> None:
    host = address.strip("[]")
    guard = NetGuard(policy(allow=[host], schemes=["http", "https"]))
    with pytest.raises(BlockedError, match="private or internal"):
        guard.check(f"https://{address}/")


def test_dns_resolving_to_private_address_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    # A compromised or hostile resolver pointing an allowlisted name at an
    # internal address is exactly what the resolve step exists to catch.
    monkeypatch.setattr("sandbox_mcp.netguard._resolve", lambda _host: ["169.254.169.254"])
    with pytest.raises(BlockedError, match="private or internal"):
        NetGuard(policy()).check("https://en.wikipedia.org/x")


def test_allow_private_addresses_opt_in() -> None:
    guard = NetGuard(policy(allow=["127.0.0.1"], allow_private_addresses=True))
    assert guard.check("https://127.0.0.1/x").host == "127.0.0.1"


def test_empty_allowlist_refuses_to_load() -> None:
    with pytest.raises(ValueError, match="non-empty 'allow' list"):
        FetchPolicy.model_validate({"allow": []})
