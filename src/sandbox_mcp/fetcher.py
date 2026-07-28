"""Bounded HTTP fetching: redirects, size caps, text extraction, caching."""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin

import httpx

from sandbox_mcp.apiroutes import RouteError, extract_fields, match_route
from sandbox_mcp.config import ApiRoute, FetchPolicy
from sandbox_mcp.netguard import KIND_NOT_ALLOWLISTED, BlockedError, NetGuard

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_ERROR_STATUS = 400
_WINDOW_SECONDS = 60.0
_ACCEPT_PAGE = "text/html,text/plain,*/*"
# Script and style carry no readable text and plenty of hostile-looking noise;
# the navigational elements are dropped because site chrome otherwise drowns
# the actual content and burns the caller's character budget.
_NON_TEXT = frozenset(
    {
        "script",
        "style",
        "noscript",
        "template",
        "svg",
        "nav",
        "header",
        "footer",
        "aside",
        "form",
        "menu",
        "dialog",
    }
)
_BLOCK_LEVEL = frozenset({"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"})


class FetchError(Exception):
    """The fetch failed for a non-policy reason (network, HTTP status, size)."""


@dataclass(frozen=True, slots=True)
class Document:
    url: str
    text: str
    content_type: str


class RateLimiter:
    """Fixed-window per-minute counter. Process-local by design: this is a
    politeness and blast-radius control, not a distributed quota."""

    def __init__(self, per_minute: int) -> None:
        self._limit = per_minute
        self._window_start = 0.0
        self._count = 0

    def allow(self, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        if current - self._window_start >= _WINDOW_SECONDS:
            self._window_start = current
            self._count = 0
        self._count += 1
        return self._count <= self._limit


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        del attrs
        if tag in _NON_TEXT:
            self._skip_depth += 1
        elif tag in _BLOCK_LEVEL:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _NON_TEXT and self._skip_depth:
            self._skip_depth -= 1
        elif tag in _BLOCK_LEVEL:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip_depth:
            self._chunks.append(data)

    def text(self) -> str:
        lines = ("".join(self._chunks)).splitlines()
        return "\n".join(stripped for line in lines if (stripped := " ".join(line.split())))


def _builtin_extract(body: str) -> str:
    parser = _TextExtractor()
    parser.feed(body)
    parser.close()
    return parser.text()


def _trafilatura_extract(body: str) -> str:
    import trafilatura  # noqa: PLC0415 - optional dependency, imported only when policy asks

    # favour_recall: this feeds a security reviewer and then a model. Silently
    # dropping a paragraph is worse here than keeping one boilerplate line.
    extracted = trafilatura.extract(body, favor_recall=True, include_comments=False)
    # Falling back rather than returning nothing: trafilatura returns None on
    # pages it cannot parse, and an empty result would look like an empty page.
    return (extracted or "").strip() or _builtin_extract(body)


def extract_text(body: str, content_type: str, extractor: str = "builtin") -> str:
    if "html" not in content_type.lower():
        return body.strip()
    if extractor == "trafilatura":
        return _trafilatura_extract(body)
    return _builtin_extract(body)


class Fetcher:
    def __init__(
        self,
        policy: FetchPolicy,
        guard: NetGuard | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._policy = policy
        self._guard = guard or NetGuard(policy)
        self._transport = transport
        self._cache: OrderedDict[str, Document] = OrderedDict()
        self._cache_max = 128

    def cached(self, url: str) -> Document | None:
        hit = self._cache.get(url)
        if hit is not None:
            self._cache.move_to_end(url)
        return hit

    def store(self, url: str, doc: Document) -> None:
        self._cache[url] = doc
        self._cache.move_to_end(url)
        while len(self._cache) > self._cache_max:
            self._cache.popitem(last=False)

    async def fetch(self, url: str, extra_allowed_host: str | None = None) -> Document:
        """Fetch a URL, preferring a policy-declared API route when one matches.

        `extra_allowed_host` is a single approved-domain exception (see
        NetGuard.check) -- it is passed through to every check on this call,
        including redirects, so it never covers a hop to a different host.
        """
        self._guard.check(url, extra_allowed_host)
        matched = match_route(self._policy, url)
        if matched is None:
            return await self._fetch_page(url, extra_allowed_host=extra_allowed_host)

        route, api_url = matched
        # The rewritten URL gets the same checks as any other: a route may
        # narrow what is fetched, never widen it.
        self._guard.check(api_url, extra_allowed_host)
        try:
            return await self._fetch_api(api_url, route, extra_allowed_host=extra_allowed_host)
        except (FetchError, RouteError):
            if route.on_miss == "error":
                raise
            return await self._fetch_page(url, extra_allowed_host=extra_allowed_host)

    async def _fetch_api(
        self, url: str, route: ApiRoute, extra_allowed_host: str | None = None
    ) -> Document:
        doc = await self._fetch_page(url, accept="application/json", extra_allowed_host=extra_allowed_host)
        text = extract_fields(doc.text, route.extract)
        return Document(
            url=url,
            text=text[: self._policy.limits.max_text_chars],
            content_type=doc.content_type,
        )

    async def _fetch_page(
        self, url: str, accept: str = _ACCEPT_PAGE, extra_allowed_host: str | None = None
    ) -> Document:
        limits = self._policy.limits
        # Redirects are followed by hand so that every hop passes the same
        # allowlist and SSRF checks as the original URL.
        async with httpx.AsyncClient(
            timeout=limits.timeout_seconds,
            follow_redirects=False,
            transport=self._transport,
        ) as client:
            current = url
            for _ in range(limits.max_redirects + 1):
                response = await self._get(client, current, accept)
                location = response.headers.get("location")
                if response.status_code in _REDIRECT_CODES and location:
                    current = urljoin(current, location)
                    self._guard.check(current, extra_allowed_host)
                    await response.aclose()
                    continue
                return await self._read(response, current)
        msg = f"too many redirects (limit {limits.max_redirects})"
        raise BlockedError(msg, kind=KIND_NOT_ALLOWLISTED)

    async def _get(self, client: httpx.AsyncClient, url: str, accept: str) -> httpx.Response:
        request = client.build_request(
            "GET",
            url,
            headers={"Accept": accept, "User-Agent": self._policy.user_agent},
        )
        try:
            return await client.send(request, stream=True)
        except httpx.HTTPError as exc:
            msg = f"request failed: {exc}"
            raise FetchError(msg) from exc

    async def _read(self, response: httpx.Response, url: str) -> Document:
        try:
            if response.status_code >= _ERROR_STATUS:
                msg = f"HTTP {response.status_code}"
                raise FetchError(msg)
            body = await self._read_capped(response)
        finally:
            await response.aclose()
        content_type = response.headers.get("content-type", "")
        text = extract_text(body, content_type, self._policy.extractor)
        if not text:
            msg = "response contained no readable text"
            raise FetchError(msg)
        return Document(
            url=url,
            text=text[: self._policy.limits.max_text_chars],
            content_type=content_type,
        )

    async def _read_capped(self, response: httpx.Response) -> str:
        # Streamed and counted rather than trusting Content-Length, which a
        # hostile or misconfigured server can understate.
        limit = self._policy.limits.max_bytes
        chunks: list[bytes] = []
        total = 0
        try:
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > limit:
                    msg = f"response exceeded {limit} bytes"
                    raise FetchError(msg)
                chunks.append(chunk)
        except httpx.HTTPError as exc:
            msg = f"read failed: {exc}"
            raise FetchError(msg) from exc
        return b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")
