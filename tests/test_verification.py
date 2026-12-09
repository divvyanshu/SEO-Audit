"""The three verification methods, and the capability they mint."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Optional

import pytest

from app import verification as v


@dataclass
class _Site:
    origin: str
    verified_at: Optional[dt.datetime]
    verify_method: Optional[str] = "dns_txt"


def _site(*, days_ago: Optional[float] = 0.0, origin: str = "https://altstock.in") -> _Site:
    if days_ago is None:
        return _Site(origin=origin, verified_at=None)
    when = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days_ago)
    return _Site(origin=origin, verified_at=when)


class TestTokens:
    def test_tokens_are_unguessable_and_unique(self):
        tokens = {v.new_token() for _ in range(200)}
        assert len(tokens) == 200
        assert all(len(t) >= 32 for t in tokens)

    def test_token_is_url_safe(self):
        """It goes in a filename and a DNS record, so no awkward characters."""
        import string

        allowed = set(string.ascii_letters + string.digits + "-_")
        for _ in range(50):
            assert set(v.new_token()) <= allowed


class TestInstructions:
    def test_dns_instructions_offer_host_and_apex(self):
        out = v.instructions("https://www.altstock.in", "TOK", "dns_txt")
        assert out["names"] == ["www.altstock.in", "altstock.in"]
        assert out["value"] == "seo-verify=TOK"

    def test_apex_origin_lists_only_itself(self):
        out = v.instructions("https://altstock.in", "TOK", "dns_txt")
        assert out["names"] == ["altstock.in"]

    def test_file_instructions_name_a_well_known_path(self):
        out = v.instructions("https://altstock.in", "TOK", "file")
        assert out["url"] == "https://altstock.in/.well-known/seo-verify-TOK"

    def test_meta_instructions_give_the_exact_tag(self):
        out = v.instructions("https://altstock.in", "TOK", "meta")
        assert out["tag"] == '<meta name="seo-verify" content="TOK">'

    def test_gsc_instructions_tell_the_owner_to_connect_google(self):
        """Milestone 5 replaced the refusal here with a real instruction."""
        out = v.instructions("https://altstock.in", "TOK", "gsc")
        assert out["action"] == "connect_google"
        # The trap is worth naming in the UI, not just in the code.
        assert "without verifying" in out["note"]

    def test_an_unknown_method_is_a_programming_error(self):
        with pytest.raises(ValueError):
            v.instructions("https://altstock.in", "TOK", "carrier-pigeon")


class TestDnsTxt:
    def test_matches_on_the_host(self):
        def lookup(name):
            return ["v=spf1 -all", "seo-verify=TOK"] if name == "altstock.in" else []

        assert v.check_dns_txt("https://altstock.in", "TOK", lookup=lookup).ok

    def test_matches_on_the_apex_when_the_origin_is_www(self):
        """Owners told to add a TXT record usually add it at the apex."""

        def lookup(name):
            return ["seo-verify=TOK"] if name == "altstock.in" else []

        assert v.check_dns_txt("https://www.altstock.in", "TOK", lookup=lookup).ok

    def test_a_different_token_does_not_verify(self):
        result = v.check_dns_txt(
            "https://altstock.in", "TOK", lookup=lambda n: ["seo-verify=SOMEONE-ELSE"]
        )
        assert not result.ok
        assert "no matching TXT record" in result.detail

    def test_no_records_does_not_verify(self):
        assert not v.check_dns_txt("https://altstock.in", "TOK", lookup=lambda n: []).ok

    def test_a_resolver_error_is_reported_not_raised(self):
        def lookup(name):
            raise RuntimeError("SERVFAIL")

        result = v.check_dns_txt("https://altstock.in", "TOK", lookup=lookup)
        assert not result.ok
        assert "RuntimeError" in result.detail

    def test_one_name_failing_does_not_stop_the_other(self):
        def lookup(name):
            if name == "www.altstock.in":
                raise RuntimeError("NXDOMAIN")
            return ["seo-verify=TOK"]

        assert v.check_dns_txt("https://www.altstock.in", "TOK", lookup=lookup).ok

    def test_surrounding_whitespace_is_tolerated(self):
        assert v.check_dns_txt(
            "https://altstock.in", "TOK", lookup=lambda n: ["  seo-verify=TOK  "]
        ).ok


class TestFile:
    def _resp(self, status: int, body: bytes):
        return lambda url: {"status": status, "headers": {}, "body": body, "url": url}

    def test_an_exact_match_verifies(self):
        assert v.check_file(
            "https://altstock.in", "TOK", fetcher=self._resp(200, b"TOK")
        ).ok

    def test_trailing_newline_is_tolerated(self):
        """Every text editor adds one."""
        assert v.check_file(
            "https://altstock.in", "TOK", fetcher=self._resp(200, b"TOK\n")
        ).ok

    def test_a_token_wrapped_in_a_template_verifies_but_says_so(self):
        result = v.check_file(
            "https://altstock.in",
            "TOK",
            fetcher=self._resp(200, b"<html><body>TOK</body></html>"),
        )
        assert result.ok
        assert "inside a larger response" in result.detail

    def test_a_404_does_not_verify(self):
        result = v.check_file(
            "https://altstock.in", "TOK", fetcher=self._resp(404, b"nope")
        )
        assert not result.ok
        assert "HTTP 404" in result.detail

    def test_a_catch_all_200_without_the_token_does_not_verify(self):
        result = v.check_file(
            "https://altstock.in", "TOK", fetcher=self._resp(200, b"<html>Not found</html>")
        )
        assert not result.ok

    def test_the_request_url_is_the_well_known_path(self):
        seen = []

        def fetcher(url):
            seen.append(url)
            return {"status": 200, "headers": {}, "body": b"TOK", "url": url}

        v.check_file("https://altstock.in", "TOK", fetcher=fetcher)
        assert seen == ["https://altstock.in/.well-known/seo-verify-TOK"]

    def test_a_fetch_error_is_reported_not_raised(self):
        def fetcher(url):
            raise OSError("connection reset")

        result = v.check_file("https://altstock.in", "TOK", fetcher=fetcher)
        assert not result.ok
        assert "OSError" in result.detail

    def test_an_enormous_body_cannot_smuggle_a_match(self):
        """Bounded read: the token must be near the start, not megabytes in."""
        body = b"x" * (v.MAX_VERIFY_FILE_BYTES + 100) + b"TOK"
        assert not v.check_file(
            "https://altstock.in", "TOK", fetcher=self._resp(200, body)
        ).ok


class TestMeta:
    def test_a_matching_tag_verifies(self):
        html = '<html><head><meta name="seo-verify" content="TOK"></head></html>'
        assert v.check_meta("https://altstock.in", "TOK", html=html).ok

    def test_case_and_spacing_in_the_attribute_do_not_matter(self):
        html = "<html><head><META NAME='seo-verify'  CONTENT='TOK' ></head></html>"
        assert v.check_meta("https://altstock.in", "TOK", html=html).ok

    def test_a_wrong_token_is_distinguished_from_a_missing_tag(self):
        present = v.check_meta(
            "https://altstock.in",
            "TOK",
            html='<meta name="seo-verify" content="OTHER">',
        )
        missing = v.check_meta("https://altstock.in", "TOK", html="<html></html>")
        assert not present.ok and "did not match" in present.detail
        assert not missing.ok and "no verification meta tag" in missing.detail

    def test_other_meta_tags_are_ignored(self):
        html = (
            '<meta name="description" content="TOK">'
            '<meta name="google-site-verification" content="TOK">'
        )
        assert not v.check_meta("https://altstock.in", "TOK", html=html).ok

    def test_several_tags_verify_if_any_matches(self):
        html = (
            '<meta name="seo-verify" content="OLD">'
            '<meta name="seo-verify" content="TOK">'
        )
        assert v.check_meta("https://altstock.in", "TOK", html=html).ok


class TestFetchShapeNormalisation:
    """Regression: the two vendored fetchers disagree about key names.

    `fetch_page` returns `status_code` and `content` (str); the crawler's
    injectable fetcher returns `status` and `body` (bytes). The first version of
    this module read only the second shape, so the file and meta checks
    reported `HTTP None` against a site that answers 200 - and the tests agreed
    with the bug, because they injected the same shape the code expected. Both
    shapes are pinned here, so neither can drift away unnoticed.
    """

    TOKEN = "TOK"

    def _fetch_page_shape(self, status, body: str):
        return lambda url: {
            "url": url,
            "status_code": status,
            "content": body,
            "headers": {},
            "error": None,
        }

    def _crawler_shape(self, status, body: bytes):
        return lambda url: {
            "url": url,
            "status": status,
            "body": body,
            "headers": {},
        }

    def test_file_check_reads_the_fetch_page_shape(self):
        result = v.check_file(
            "https://altstock.in", self.TOKEN,
            fetcher=self._fetch_page_shape(200, self.TOKEN),
        )
        assert result.ok, result.detail

    def test_file_check_reads_the_crawler_shape(self):
        assert v.check_file(
            "https://altstock.in", self.TOKEN,
            fetcher=self._crawler_shape(200, self.TOKEN.encode()),
        ).ok

    def test_a_404_is_seen_as_404_in_both_shapes(self):
        for fetcher in (
            self._fetch_page_shape(404, "nope"),
            self._crawler_shape(404, b"nope"),
        ):
            result = v.check_file("https://altstock.in", self.TOKEN, fetcher=fetcher)
            assert not result.ok
            assert "HTTP 404" in result.detail, result.detail

    def test_the_status_is_never_silently_none_for_a_real_response(self):
        """The exact symptom the live run surfaced."""
        for fetcher in (
            self._fetch_page_shape(200, "unrelated"),
            self._crawler_shape(200, b"unrelated"),
        ):
            result = v.check_file("https://altstock.in", self.TOKEN, fetcher=fetcher)
            assert "HTTP None" not in result.detail

    def test_meta_check_reads_both_shapes(self):
        html = f'<html><head><meta name="seo-verify" content="{self.TOKEN}"></head></html>'
        assert v.check_meta(
            "https://altstock.in", self.TOKEN, fetcher=self._fetch_page_shape(200, html)
        ).ok
        assert v.check_meta(
            "https://altstock.in", self.TOKEN,
            fetcher=self._crawler_shape(200, html.encode()),
        ).ok

    def test_a_missing_body_does_not_crash_the_check(self):
        result = v.check_file(
            "https://altstock.in", self.TOKEN,
            fetcher=lambda url: {"status_code": 200, "headers": {}},
        )
        assert not result.ok


class TestAuthorisation:
    def test_a_fresh_site_authorises(self):
        auth = v.authorise(_site(days_ago=1))
        assert auth.origin == "https://altstock.in"
        assert auth.method == "dns_txt"

    def test_a_never_verified_site_is_refused(self):
        with pytest.raises(v.SiteNotVerified) as caught:
            v.authorise(_site(days_ago=None))
        assert "never been verified" in str(caught.value)

    def test_an_expired_site_is_refused_with_a_different_reason(self):
        """"Set it up" and "it lapsed" need different things from the owner."""
        with pytest.raises(v.SiteNotVerified) as caught:
            v.authorise(_site(days_ago=v.VERIFICATION_TTL.days + 1))
        assert "re-verify" in str(caught.value)
        assert "never" not in str(caught.value)

    def test_the_boundary_is_inclusive_of_still_valid(self):
        assert v.authorise(_site(days_ago=v.VERIFICATION_TTL.days - 0.5))

    def test_a_naive_timestamp_is_treated_as_utc(self):
        """Postgres can hand back a naive datetime; it must not crash the gate."""
        naive = dt.datetime.now() - dt.timedelta(days=1)
        site = _Site(origin="https://altstock.in", verified_at=naive)
        assert v.authorise(site)

    def test_reverification_is_due_before_expiry(self):
        """A transient DNS failure must have room to retry."""
        assert v.REVERIFY_AFTER < v.VERIFICATION_TTL
        assert v.is_due_for_reverification(_site(days_ago=v.REVERIFY_AFTER.days + 1))
        assert not v.is_due_for_reverification(_site(days_ago=1))
        assert v.is_due_for_reverification(_site(days_ago=None))


class TestAuthorisationScope:
    def _auth(self, origin="https://altstock.in"):
        return v.authorise(_site(origin=origin))

    def test_covers_its_own_origin(self):
        assert self._auth().covers("https://altstock.in/company/oyo")

    def test_covers_www_and_apex_interchangeably(self):
        """The sitemap uses www while the home page is the apex, in real life."""
        assert self._auth().covers("https://www.altstock.in/about")
        assert self._auth("https://www.altstock.in").covers("https://altstock.in/about")

    def test_scheme_does_not_matter(self):
        assert self._auth().covers("http://altstock.in/about")

    def test_does_not_cover_another_domain(self):
        assert not self._auth().covers("https://not-altstock.in/")
        assert not self._auth().covers("https://altstock.in.evil.test/")

    def test_does_not_cover_an_arbitrary_subdomain(self):
        """Proving the apex does not prove whatever is on a subdomain."""
        assert not self._auth().covers("https://staging.altstock.in/")

    def test_a_malformed_url_is_not_covered(self):
        assert not self._auth().covers("not-a-url")


class TestGsc:
    """What a connected account's Search Console properties do and do not prove.

    These are pure decisions over a list of properties: the HTTP call and the
    token store live in `app.gsc` and `app.repository`, which is what makes it
    affordable to enumerate the cases that matter here.
    """

    def _prop(self, site_url, level="siteOwner"):
        from app.gsc import Property

        return Property(site_url=site_url, permission_level=level)

    def test_a_domain_property_proves_the_apex(self):
        result = v.check_gsc(
            "https://altstock.in", properties=[self._prop("sc-domain:altstock.in")]
        )
        assert result.ok
        assert "sc-domain:altstock.in" in result.detail

    def test_a_domain_property_covers_subdomains(self):
        assert v.check_gsc(
            "https://www.altstock.in", properties=[self._prop("sc-domain:altstock.in")]
        ).ok

    def test_a_url_prefix_property_proves_its_own_host(self):
        assert v.check_gsc(
            "https://altstock.in", properties=[self._prop("https://altstock.in/")]
        ).ok

    def test_an_unverified_property_proves_nothing(self):
        """The whole point of the method. Anyone can add any domain in GSC."""
        result = v.check_gsc(
            "https://altstock.in",
            properties=[self._prop("https://altstock.in/", "siteUnverifiedUser")],
        )
        assert not result.ok
        assert "does not prove ownership" in result.detail

    def test_a_restricted_user_proves_nothing(self):
        assert not v.check_gsc(
            "https://altstock.in",
            properties=[self._prop("https://altstock.in/", "siteRestrictedUser")],
        ).ok

    def test_a_delegated_full_user_is_accepted(self):
        result = v.check_gsc(
            "https://altstock.in",
            properties=[self._prop("https://altstock.in/", "siteFullUser")],
        )
        assert result.ok
        assert "siteFullUser" in result.detail

    def test_another_domain_does_not_carry_over(self):
        """Owning one site is not a licence to have another audited."""
        result = v.check_gsc(
            "https://altstock.in",
            properties=[
                self._prop("sc-domain:someone-else.in"),
                self._prop("https://third-party.in/"),
            ],
        )
        assert not result.ok
        assert "2 properties visible" in result.detail

    def test_a_lookalike_domain_is_not_a_subdomain(self):
        """`notaltstock.in` ends with `altstock.in` as a string, not as a domain."""
        assert not v.check_gsc(
            "https://notaltstock.in", properties=[self._prop("sc-domain:altstock.in")]
        ).ok

    def test_no_connection_says_so_and_names_the_alternatives(self):
        result = v.check_gsc("https://altstock.in", connected=False)
        assert not result.ok
        assert "no Google account is connected" in result.detail
        for method in v.SELF_SERVE_METHODS:
            assert method in result.detail

    def test_verify_dispatches_to_gsc_without_a_token(self):
        """The token is irrelevant here: Google already did the proving."""
        result = v.verify(
            "https://altstock.in",
            "irrelevant-token",
            "gsc",
            properties=[self._prop("sc-domain:altstock.in")],
        )
        assert result.ok and result.method == "gsc"

    def test_verify_with_no_properties_at_all_is_a_missing_connection(self):
        assert "no Google account" in v.verify(
            "https://altstock.in", "TOK", "gsc"
        ).detail

    def test_gsc_is_now_an_implemented_method(self):
        assert "gsc" in v.IMPLEMENTED_METHODS
        assert "gsc" not in v.SELF_SERVE_METHODS
