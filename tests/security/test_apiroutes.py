"""API routes rewrite a URL before it is fetched, so they are security-
relevant: a route must never become a way to reach something the allowlist
would refuse."""

from __future__ import annotations

import httpx
import pytest

from sandbox_mcp.apiroutes import RouteError, extract_fields, match_route, render
from sandbox_mcp.config import FetchPolicy
from sandbox_mcp.fetcher import Fetcher
from sandbox_mcp.netguard import BlockedError

WIKI_ROUTE = {
    "match": "*.wikipedia.org",
    "when_path": "^/wiki/(?P<title>.+)$",
    "url": "https://{host}/api/rest_v1/page/summary/{title}",
    "extract": ["description", "extract"],
}


def policy(**overrides: object) -> FetchPolicy:
    base: dict[str, object] = {"allow": ["*.wikipedia.org"], "api_routes": [WIKI_ROUTE]}
    base.update(overrides)
    return FetchPolicy.model_validate(base)


def transport(handler: object) -> httpx.MockTransport:
    return httpx.MockTransport(handler)  # type: ignore[arg-type]


class TestMatching:
    def test_matching_url_is_rewritten(self) -> None:
        matched = match_route(policy(), "https://en.wikipedia.org/wiki/Alan_Turing")
        assert matched is not None
        assert matched[1] == "https://en.wikipedia.org/api/rest_v1/page/summary/Alan_Turing"

    def test_non_matching_path_is_left_alone(self) -> None:
        assert match_route(policy(), "https://en.wikipedia.org/w/index.php?x=1") is None

    def test_non_matching_host_is_left_alone(self) -> None:
        assert match_route(policy(), "https://docs.python.org/wiki/x") is None

    def test_host_is_taken_from_the_url(self) -> None:
        matched = match_route(policy(), "https://fr.wikipedia.org/wiki/Paris")
        assert matched is not None
        assert matched[1].startswith("https://fr.wikipedia.org/")


class TestSubstitutionSafety:
    def test_values_cannot_climb_out_of_their_path_segment(self) -> None:
        # Traversal only works if the separators survive. The dots may remain
        # literal; what matters is that every "/" and "?" is encoded, so the
        # whole title stays one segment and cannot address another endpoint.
        matched = match_route(policy(), "https://en.wikipedia.org/wiki/../../admin?x=1")
        assert matched is not None
        title = matched[1].split("/summary/", 1)[1]
        assert "/" not in title
        assert "?" not in title
        assert "%2F" in title

    def test_format_string_attribute_access_is_not_evaluated(self) -> None:
        # str.format would evaluate {host.__class__} and leak a repr into the
        # URL. The placeholder pattern does not match dotted names at all, so
        # the text is left alone and the result simply fails the allowlist.
        rendered = render("https://{host.__class__}/", {"host": "en.wikipedia.org"})
        assert rendered == "https://{host.__class__}/"
        assert "class" in rendered
        assert "str" not in rendered

    def test_unknown_placeholder_is_rejected_at_load(self) -> None:
        bad = {**WIKI_ROUTE, "url": "https://{host}/{nonexistent}"}
        with pytest.raises(ValueError, match="unknown placeholder"):
            FetchPolicy.model_validate({"allow": ["*.wikipedia.org"], "api_routes": [bad]})

    def test_invalid_regex_is_rejected_at_load(self) -> None:
        bad = {**WIKI_ROUTE, "when_path": "^/wiki/(?P<title>.+"}
        with pytest.raises(ValueError, match="valid regex"):
            FetchPolicy.model_validate({"allow": ["*.wikipedia.org"], "api_routes": [bad]})


class TestRouteIsNotABypass:
    async def test_rewritten_url_must_still_pass_the_allowlist(self) -> None:
        # The decisive test: a route pointing off the allowlist is refused,
        # so a route can narrow what is reachable but never widen it.
        escaping = {
            "match": "*.wikipedia.org",
            "when_path": "^/wiki/(?P<title>.+)$",
            "url": "https://evil.example/{title}",
            "extract": ["x"],
        }
        fetcher = Fetcher(
            policy(api_routes=[escaping]),
            transport=transport(lambda _r: httpx.Response(200, json={"x": "y"})),
        )
        with pytest.raises(BlockedError, match="not in the fetch allowlist"):
            await fetcher.fetch("https://en.wikipedia.org/wiki/Alan_Turing")

    async def test_rewritten_url_must_still_pass_the_ssrf_guard(self) -> None:
        escaping = {
            "match": "*.wikipedia.org",
            "when_path": "^/wiki/(?P<title>.+)$",
            "url": "https://127.0.0.1/{title}",
            "extract": ["x"],
        }
        fetcher = Fetcher(
            policy(allow=["*.wikipedia.org", "127.0.0.1"], api_routes=[escaping]),
            transport=transport(lambda _r: httpx.Response(200, json={"x": "y"})),
        )
        with pytest.raises(BlockedError, match="private or internal"):
            await fetcher.fetch("https://en.wikipedia.org/wiki/Alan_Turing")


class TestExtraction:
    def test_fields_are_joined_in_policy_order(self) -> None:
        body = '{"description": "English computer scientist", "extract": "Alan Turing was..."}'
        assert extract_fields(body, ["description", "extract"]) == (
            "English computer scientist\n\nAlan Turing was..."
        )

    def test_missing_fields_are_skipped(self) -> None:
        assert extract_fields('{"extract": "only this"}', ["description", "extract"]) == "only this"

    def test_dotted_paths_reach_nested_fields(self) -> None:
        body = '{"content_urls": {"desktop": {"page": "https://example.test/x"}}}'
        assert extract_fields(body, ["content_urls.desktop.page"]) == "https://example.test/x"

    def test_duplicate_values_are_collapsed(self) -> None:
        assert extract_fields('{"a": "same", "b": "same"}', ["a", "b"]) == "same"

    def test_non_json_body_is_a_miss(self) -> None:
        with pytest.raises(RouteError, match="not JSON"):
            extract_fields("<html>nope</html>", ["extract"])

    def test_no_configured_field_present_is_a_miss(self) -> None:
        with pytest.raises(RouteError, match="none of the configured fields"):
            extract_fields('{"other": "value"}', ["description", "extract"])


class TestFetchIntegration:
    async def test_api_route_returns_extracted_text(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            assert "/api/rest_v1/" in str(request.url)
            assert request.headers["accept"] == "application/json"
            return httpx.Response(200, json={"extract": "Clean prose."})

        doc = await Fetcher(policy(), transport=transport(handler)).fetch(
            "https://en.wikipedia.org/wiki/Alan_Turing"
        )
        assert doc.text == "Clean prose."
        assert "/api/rest_v1/" in doc.url

    async def test_api_miss_falls_back_to_the_page(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if "/api/rest_v1/" in str(request.url):
                return httpx.Response(404)
            return httpx.Response(
                200, text="<p>Scraped instead.</p>", headers={"content-type": "text/html"}
            )

        doc = await Fetcher(policy(), transport=transport(handler)).fetch(
            "https://en.wikipedia.org/wiki/Alan_Turing"
        )
        assert doc.text == "Scraped instead."

    async def test_on_miss_error_does_not_fall_back(self) -> None:
        # With on_miss: error the API is the only way this host may be read,
        # so a miss must not quietly reach for the HTML page instead.
        route = {**WIKI_ROUTE, "on_miss": "error"}
        fetcher = Fetcher(
            policy(api_routes=[route]),
            transport=transport(lambda _r: httpx.Response(404)),
        )
        with pytest.raises(Exception, match="HTTP 404"):
            await fetcher.fetch("https://en.wikipedia.org/wiki/Alan_Turing")

    async def test_non_matching_url_uses_the_normal_path(self) -> None:
        doc = await Fetcher(
            policy(),
            transport=transport(
                lambda _r: httpx.Response(
                    200, text="plain page", headers={"content-type": "text/plain"}
                )
            ),
        ).fetch("https://en.wikipedia.org/w/index.php")
        assert doc.text == "plain page"
