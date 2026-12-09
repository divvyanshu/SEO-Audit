"""The Search Console client: parsing, matching, and the request it builds.

The matching tests are the security-relevant ones - `covers_origin` decides
whether a property is evidence about a domain, and a wrong answer there is
either a refused legitimate customer or an audit of someone else's site.
"""

from __future__ import annotations

from datetime import date

import pytest

from app import gsc

SITES_PAYLOAD = {
    "siteEntry": [
        {"siteUrl": "sc-domain:altstock.in", "permissionLevel": "siteOwner"},
        {"siteUrl": "https://www.client.in/", "permissionLevel": "siteFullUser"},
        {"siteUrl": "https://added.in/", "permissionLevel": "siteUnverifiedUser"},
    ]
}


def _transport(status=200, payload=None, record=None):
    def transport(method, url, body, token):
        if record is not None:
            record.append({"method": method, "url": url, "body": body, "token": token})
        return status, payload if payload is not None else {}

    return transport


class TestListProperties:
    def test_entries_are_parsed(self):
        props = gsc.list_properties("tok", transport=_transport(payload=SITES_PAYLOAD))
        assert len(props) == 3
        assert props[0].site_url == "sc-domain:altstock.in"
        assert props[0].permission_level == "siteOwner"

    def test_the_access_token_is_passed_to_the_transport(self):
        record = []
        gsc.list_properties("ya29.tok", transport=_transport(payload=SITES_PAYLOAD, record=record))
        assert record[0]["token"] == "ya29.tok"
        assert record[0]["method"] == "GET"
        assert record[0]["url"] == f"{gsc.API_ROOT}/sites"

    def test_an_empty_account_is_not_an_error(self):
        assert gsc.list_properties("tok", transport=_transport(payload={})) == []

    def test_an_entry_without_a_site_url_is_skipped(self):
        payload = {"siteEntry": [{"permissionLevel": "siteOwner"}]}
        assert gsc.list_properties("tok", transport=_transport(payload=payload)) == []

    def test_a_missing_permission_level_is_not_treated_as_ownership(self):
        payload = {"siteEntry": [{"siteUrl": "https://x.in/"}]}
        props = gsc.list_properties("tok", transport=_transport(payload=payload))
        assert props[0].permission_level == "unknown"
        assert not props[0].proves_ownership

    @pytest.mark.parametrize("status", [401, 403, 429, 500])
    def test_an_error_status_is_raised_with_the_code(self, status):
        payload = {"error": {"message": "nope", "status": "PERMISSION_DENIED"}}
        with pytest.raises(gsc.GscError) as caught:
            gsc.list_properties("tok", transport=_transport(status, payload))
        assert str(status) in str(caught.value)

    def test_a_non_dict_error_body_does_not_crash_the_client(self):
        with pytest.raises(gsc.GscError):
            gsc.list_properties("tok", transport=_transport(500, {"error": "plain"}))


class TestApiAllowlist:
    def test_a_url_outside_the_api_is_refused(self):
        with pytest.raises(gsc.GscError) as caught:
            gsc._call("GET", "https://evil.example/sites", None, "tok", _transport())
        assert "outside the Search Console API" in str(caught.value)

    def test_a_prefix_lookalike_host_is_refused(self):
        with pytest.raises(gsc.GscError):
            gsc._call(
                "GET",
                "https://searchconsole.googleapis.com.evil.in/webmasters/v3/sites",
                None,
                "tok",
                _transport(),
            )


class TestCoversOrigin:
    def _prop(self, site_url, level="siteOwner"):
        return gsc.Property(site_url=site_url, permission_level=level)

    @pytest.mark.parametrize(
        "origin,expected",
        [
            ("https://altstock.in", True),
            ("http://altstock.in", True),
            ("https://www.altstock.in", True),
            ("https://beta.altstock.in", True),
            ("https://notaltstock.in", False),
            ("https://altstock.in.evil.co", False),
            ("https://altstock.co.in", False),
        ],
    )
    def test_a_domain_property(self, origin, expected):
        assert gsc.covers_origin(self._prop("sc-domain:altstock.in"), origin) is expected

    @pytest.mark.parametrize(
        "origin,expected",
        [
            ("https://www.altstock.in", True),
            ("http://www.altstock.in", True),
            ("https://altstock.in", False),
            ("https://other.altstock.in", False),
        ],
    )
    def test_a_url_prefix_property_is_host_exact(self, origin, expected):
        """A URL-prefix property for www does not speak for the apex.

        Google treats them as separate properties and so do we. The dns_txt
        method deliberately accepts either name, because publishing a record
        at the apex proves control of the zone; a Search Console property does
        not carry that implication.
        """
        prop = self._prop("https://www.altstock.in/")
        assert gsc.covers_origin(prop, origin) is expected

    def test_a_path_scoped_property_still_proves_the_host(self):
        prop = self._prop("https://altstock.in/blog/")
        assert gsc.covers_origin(prop, "https://altstock.in")

    def test_a_bare_host_origin_is_handled(self):
        assert gsc.covers_origin(self._prop("sc-domain:altstock.in"), "altstock.in")

    def test_nonsense_does_not_match(self):
        assert not gsc.covers_origin(self._prop("sc-domain:altstock.in"), "")


class TestOwningProperty:
    def _props(self):
        return gsc.list_properties("tok", transport=_transport(payload=SITES_PAYLOAD))

    def test_the_owner_is_found(self):
        owner = gsc.owning_property(self._props(), "https://altstock.in")
        assert owner is not None and owner.site_url == "sc-domain:altstock.in"

    def test_a_delegated_full_user_counts(self):
        owner = gsc.owning_property(self._props(), "https://www.client.in")
        assert owner is not None and owner.permission_level == "siteFullUser"

    def test_an_unverified_property_is_not_an_owner(self):
        assert gsc.owning_property(self._props(), "https://added.in") is None

    def test_an_unverified_property_is_still_reported_as_a_near_miss(self):
        weak = gsc.unverified_match(self._props(), "https://added.in")
        assert weak is not None and weak.permission_level == "siteUnverifiedUser"

    def test_site_owner_is_preferred_over_full_user(self):
        props = [
            gsc.Property("https://altstock.in/", "siteFullUser"),
            gsc.Property("sc-domain:altstock.in", "siteOwner"),
        ]
        owner = gsc.owning_property(props, "https://altstock.in")
        assert owner.permission_level == "siteOwner"

    def test_no_match_returns_none_rather_than_the_first_property(self):
        assert gsc.owning_property(self._props(), "https://unrelated.in") is None

    def test_the_allowed_levels_are_exactly_two(self):
        assert gsc.OWNER_LEVELS == {"siteOwner", "siteFullUser"}


class TestTopPages:
    def _payload(self):
        return {
            "rows": [
                {"keys": ["https://altstock.in/company/tcs"], "impressions": 4200},
                {"keys": ["https://altstock.in/company/itc"], "impressions": 15},
                {"keys": [], "impressions": 99},
                {"keys": ["https://altstock.in/no-data"]},
            ]
        }

    def test_impressions_come_back_keyed_by_url(self):
        priority = gsc.top_pages(
            "tok", "sc-domain:altstock.in", transport=_transport(payload=self._payload())
        )
        assert priority == {
            "https://altstock.in/company/tcs": 4200.0,
            "https://altstock.in/company/itc": 15.0,
        }

    def test_the_request_asks_for_pages_over_the_lagged_window(self):
        record = []
        gsc.top_pages(
            "tok",
            "sc-domain:altstock.in",
            days=28,
            today=date(2026, 12, 9),
            transport=_transport(payload={}, record=record),
        )
        body = record[0]["body"]
        assert body["dimensions"] == ["page"]
        # Search Console data lags, so the window ends three days back.
        assert body["endDate"] == "2026-12-06"
        assert body["startDate"] == "2026-11-08"
        assert record[0]["method"] == "POST"

    def test_the_site_url_is_escaped_into_the_path(self):
        """`sc-domain:` and `https://` both contain characters a path cannot."""
        record = []
        gsc.top_pages(
            "tok", "https://altstock.in/", transport=_transport(payload={}, record=record)
        )
        assert "https%3A%2F%2Faltstock.in%2F" in record[0]["url"]
        assert record[0]["url"].startswith(gsc.API_ROOT + "/sites/")

    def test_no_rows_is_an_empty_priority_map(self):
        assert gsc.top_pages("tok", "x", transport=_transport(payload={})) == {}

    def test_an_api_error_propagates(self):
        """The caller decides whether missing priority is fatal; this is not the place."""
        with pytest.raises(gsc.GscError):
            gsc.top_pages("tok", "x", transport=_transport(403, {"error": {}}))
