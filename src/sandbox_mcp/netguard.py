"""Egress guard: scheme, host allowlist, and private-address (SSRF) checks.

Every check here is re-run on each redirect hop rather than on the final URL
only, because each hop is a real request the process makes -- a redirect to an
internal address is a live SSRF even if the chain later returns somewhere
public.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from sandbox_mcp.config import FetchPolicy


class BlockedError(Exception):
    """A URL was refused by policy. Carries the audit event's reason kind."""

    def __init__(self, message: str, *, kind: str) -> None:
        super().__init__(message)
        self.kind = kind


KIND_NOT_ALLOWLISTED = "not_allowlisted"
KIND_PRIVATE_ADDRESS = "private_address"
# Distinct from KIND_NOT_ALLOWLISTED on purpose: this is the one case that
# may be approval-gated (a host simply isn't on the curated allowlist yet).
# Scheme mismatches, embedded credentials, and explicit denylist entries stay
# KIND_NOT_ALLOWLISTED -- those are deliberate-evasion or hard-policy
# violations, never something a human approving "yes, fetch this domain"
# should be able to talk past.
KIND_DOMAIN_NOT_APPROVED = "domain_not_approved"


@dataclass(frozen=True, slots=True)
class Target:
    url: str
    host: str


def normalize_host(host: str) -> str:
    """Lowercase, strip the root-zone dot, and punycode-encode unicode labels.

    Comparing a unicode host against ASCII allowlist patterns would otherwise
    always fail open into a "not allowlisted" refusal for legitimate IDNs, and
    -- worse -- could let two spellings of one name disagree with each other.
    """
    cleaned = host.strip().rstrip(".").lower()
    try:
        return cleaned.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        return cleaned


def host_matches(host: str, pattern: str) -> bool:
    """Match a host against one allowlist/denylist pattern.

    ``example.com`` matches that host and nothing else. ``*.example.com``
    additionally matches any subdomain of it. Matching is on label boundaries,
    so ``*.example.com`` never matches ``notexample.com``.

    The distinction is load-bearing. Subdomains are frequently a different
    trust boundary from their apex -- user-content platforms hand them out to
    anyone -- so an operator who writes a bare hostname must get exactly that
    host. An earlier version stripped the ``*.`` and suffix-matched
    unconditionally, making the two forms identical and silently widening
    every bare entry to its whole subtree.
    """
    host = normalize_host(host)
    if pattern.startswith("*."):
        parent = normalize_host(pattern[2:])
        return host == parent or host.endswith("." + parent)
    return host == normalize_host(pattern)


def _is_private(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # IPv4-mapped IPv6 (::ffff:127.0.0.1) must be judged on the embedded v4
    # address; the v6 flags alone do not classify it as loopback.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        msg = f"could not resolve host {host!r}"
        raise BlockedError(msg, kind=KIND_PRIVATE_ADDRESS) from exc
    return [str(info[4][0]) for info in infos]


class NetGuard:
    def __init__(self, policy: FetchPolicy) -> None:
        self._policy = policy

    def check(self, url: str, extra_allowed_host: str | None = None) -> Target:
        """Validate one URL. Returns the target, or raises BlockedError.

        `extra_allowed_host` is a single, exact hostname granted a one-time
        exception (set after an operator approves an unlisted domain) -- it
        never widens to a pattern, and it is re-checked on every call site
        including each redirect hop, so an approval for one host can never
        silently cover a redirect to a *different* one.
        """
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in self._policy.schemes:
            allowed = ", ".join(sorted(self._policy.schemes))
            msg = f"scheme {scheme or '(none)'!r} is not allowed; allowed: {allowed}"
            raise BlockedError(msg, kind=KIND_NOT_ALLOWLISTED)

        # Credentials in a URL are a classic way to make a hostile host look
        # allowlisted to a human reader (https://allowed.example@evil.example).
        if parts.username or parts.password:
            msg = "URLs carrying credentials are refused"
            raise BlockedError(msg, kind=KIND_NOT_ALLOWLISTED)

        raw_host = parts.hostname
        if not raw_host:
            msg = "URL has no host"
            raise BlockedError(msg, kind=KIND_NOT_ALLOWLISTED)
        host = normalize_host(raw_host)

        if any(host_matches(host, p) for p in self._policy.deny):
            msg = f"host {host!r} is explicitly denied by policy"
            raise BlockedError(msg, kind=KIND_NOT_ALLOWLISTED)
        allowlisted = any(host_matches(host, p) for p in self._policy.allow)
        approved = extra_allowed_host is not None and host == normalize_host(extra_allowed_host)
        if not allowlisted and not approved:
            msg = f"host {host!r} is not in the fetch allowlist"
            raise BlockedError(msg, kind=KIND_DOMAIN_NOT_APPROVED)

        self._check_addresses(host)
        return Target(url=url, host=host)

    def _check_addresses(self, host: str) -> None:
        if self._policy.allow_private_addresses:
            return
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            addresses = _resolve(host)
        else:
            addresses = [str(literal)]

        for address in addresses:
            if _is_private(ipaddress.ip_address(address)):
                msg = f"host {host!r} resolves to a private or internal address"
                raise BlockedError(msg, kind=KIND_PRIVATE_ADDRESS)
