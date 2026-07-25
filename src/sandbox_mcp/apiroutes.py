"""Prefer a site's real API over scraping its HTML.

Scraped pages carry navigation, boilerplate, and markup remnants that burn the
caller's character budget and read like injected instructions to a reviewer.
Where a site publishes a JSON API for the same content, asking for that instead
gives cleaner text for free.

Which API, for which URLs, is policy -- there is no per-site code here.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote, urlsplit

from sandbox_mcp.config import PLACEHOLDER_RE, ApiRoute, FetchPolicy
from sandbox_mcp.netguard import host_matches, normalize_host

# Bounds the input a policy-supplied regex sees. Policy is trusted input, but a
# pathological pattern plus an unbounded path is a hang, and the caller chooses
# the path.
_MAX_PATH_CHARS = 2048


class RouteError(Exception):
    """The route matched but its response could not be used."""


def render(template: str, values: dict[str, str]) -> str:
    """Substitute {name} placeholders, percent-encoding every value.

    Deliberately not ``str.format``: format strings reach attributes and
    indexes ({host.__class__}), and the values here derive from a caller
    supplied URL. Encoding with an empty safe set keeps a title containing
    ``/``, ``?``, ``#``, or ``..`` inside the path segment it belongs to.
    """

    def substitute(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            msg = f"unknown placeholder {{{name}}} in api route url"
            raise RouteError(msg)
        return quote(values[name], safe="")

    return PLACEHOLDER_RE.sub(substitute, template)


def match_route(policy: FetchPolicy, url: str) -> tuple[ApiRoute, str] | None:
    """Find the first route matching this URL and build its API URL.

    The result still has to pass the full allowlist and SSRF checks; a route is
    a rewrite, never a bypass.
    """
    parts = urlsplit(url)
    host = normalize_host(parts.hostname or "")
    path = parts.path[:_MAX_PATH_CHARS]

    for route in policy.api_routes:
        if not host_matches(host, route.match):
            continue
        found = route.path_pattern.search(path)
        if found is None:
            continue
        values = {k: v for k, v in found.groupdict().items() if v is not None}
        values["host"] = host
        return route, render(route.url, values)
    return None


def _dig(data: Any, dotted: str) -> str | None:
    current = data
    for key in dotted.split("."):
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    if isinstance(current, str):
        return current.strip() or None
    if isinstance(current, (int, float, bool)):
        return str(current)
    return None


def extract_fields(body: str, fields: list[str]) -> str:
    """Pull the configured fields out of a JSON body, in policy order."""
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError) as exc:
        msg = "api route response was not JSON"
        raise RouteError(msg) from exc

    parts = [value for field in fields if (value := _dig(data, field))]
    if not parts:
        msg = f"api route response had none of the configured fields: {', '.join(fields)}"
        raise RouteError(msg)
    return "\n\n".join(dict.fromkeys(parts))
