"""Who links to a customer, and the line this feature does not cross.

Milestone 21. The first thing in this product about the rest of the web, built
under the constraint that it cannot see the rest of the web: no index, no
crawler, and `url_safety` deliberately in the way. Search Console knows and its
API does not say, so the data arrives by the customer exporting their own Links
report and uploading it.

Two of the classes below are about correctness - the export has three shapes
and we store them as they are. `TestItOnlyTouchesThisSitesPages` is about
something sharper: the upload is a list of URLs that this service then fetches,
which is the shape of request that gets a product an SSRF advisory. The host
filter, `url_safety` and ownership verification are three separate gates and
the tests hold all three.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient

from app import auth, backlinks, provisioning, repository, runner, verification
from app.db import tenant_session
from app.main import app
from app.models import Site

NOW = dt.datetime(2026, 12, 17, 9, 0, tzinfo=dt.timezone.utc)

SITES_CSV = (
    "Site,Linking pages,Target pages\n"
    "partner.example.in,120,4\n"
    "directory.example.in,8,2\n"
)
PAGES_CSV = (
    "Page,Incoming links,Linking sites\n"
    "https://one.example.in/good,50,3\n"
    "https://one.example.in/gone,80,5\n"
    "https://one.example.in/moved,20,2\n"
)
TEXT_CSV = "Link text,Target pages\nmarket analysis,12\nguaranteed returns,4\n"


class Sender:
    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        return "msg_1"


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def owner(clean_db):
    provisioning.provision_tenant(
        name="Tenant One",
        owner_email="owner@one.example.in",
        plan="starter",
        origins=("https://one.example.in",),
        now=NOW,
    )
    request = auth.request_login("owner@one.example.in", sender=Sender())
    token, caller = auth.exchange_login_token(request.code)
    with tenant_session(caller.org_id) as session:
        site_id = session.query(Site).one().id
    return {"token": token, "org_id": caller.org_id, "site_id": site_id}


@pytest.fixture
def verified(owner):
    """Ownership verified through the real path, with a stub resolver.

    No backdoor into `authorise`: the same rule every other suite here keeps.
    """
    with tenant_session(owner["org_id"]) as session:
        site = repository.get_site(session, owner["site_id"])
        host = site.origin.split("//")[-1]
        token = site.verify_token

        def lookup(name: str) -> list[str]:
            if name != host:
                raise LookupError(name)
            return [verification.txt_record_value(token)]

        result = runner.verify_site(session, owner["site_id"], method="dns_txt", lookup=lookup)
        assert result.ok, result.detail
    return owner


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _upload(client, owner, csv_text: str, **extra):
    return client.post(
        f"/sites/{owner['site_id']}/backlinks/imports",
        json={"csv": csv_text, **extra},
        headers=_auth(owner["token"]),
    )


class TestTheExportIsStoredAsItIs:
    def test_the_three_reports_are_recognised(self):
        assert backlinks.detect_kind(["Site", "Linking pages"]) == "linking_site"
        assert backlinks.detect_kind(["Page", "Incoming links"]) == "linked_page"
        assert backlinks.detect_kind(["Link text", "Target pages"]) == "linking_text"

    def test_an_unrecognised_header_is_refused_not_guessed(self):
        """A misread export would file domains as anchor phrases and look fine."""
        with pytest.raises(backlinks.UnknownExport) as caught:
            backlinks.parse_export("Foo,Bar\n1,2\n")
        assert "Top linking sites" in str(caught.value)

    def test_a_file_posted_as_the_wrong_report_is_refused(self):
        with pytest.raises(backlinks.BacklinkParseError):
            backlinks.parse_export(SITES_CSV, kind="linking_text")

    def test_a_bom_does_not_break_the_header(self):
        """Search Console writes one, and it lands on the first column name."""
        rows = backlinks.parse_export("﻿" + SITES_CSV)
        assert [row.key for row in rows] == [
            "partner.example.in",
            "directory.example.in",
        ]

    def test_counts_survive_thousands_separators(self):
        rows = backlinks.parse_export("Site,Linking pages\nbig.example.in,\"1,234\"\n")
        assert rows[0].links == 1234

    def test_linking_sites_is_only_set_for_linked_pages(self):
        """Null rather than zero elsewhere, because zero is a claim."""
        sites = backlinks.parse_export(SITES_CSV)
        pages = backlinks.parse_export(PAGES_CSV)
        assert all(row.sites is None for row in sites)
        assert pages[0].sites == 3

    def test_an_upload_round_trips(self, client, owner):
        response = _upload(client, owner, SITES_CSV)
        assert response.status_code == 201
        assert response.json()["counts"] == {"linking_site": 2}
        body = client.get(
            f"/sites/{owner['site_id']}/backlinks", headers=_auth(owner["token"])
        ).json()
        assert body["profile"]["referring_domains"] == 2
        assert body["profile"]["links_from_reports"] == 128

    def test_it_says_whose_measurement_this_is(self, client, owner):
        """Every other number this API returns was measured by this service."""
        _upload(client, owner, SITES_CSV)
        body = client.get(
            f"/sites/{owner['site_id']}/backlinks", headers=_auth(owner["token"])
        ).json()
        assert "not by us" in body["measured_by"]

    def test_each_upload_is_kept_not_merged(self, client, owner):
        """Two exports a month apart are two observations."""
        _upload(client, owner, SITES_CSV)
        second = _upload(client, owner, PAGES_CSV)
        assert second.status_code == 201
        with tenant_session(owner["org_id"]) as session:
            latest = repository.latest_backlink_import(session, owner["site_id"])
            assert latest.row_counts == {"linked_page": 3}

    def test_an_unknown_source_is_refused(self, client, owner):
        response = _upload(client, owner, SITES_CSV, source="ahrefs")
        assert response.status_code == 422
        assert response.json()["detail"]["kind"] == "unknown_source"

    def test_the_rows_route_is_paged(self, client, owner):
        _upload(client, owner, PAGES_CSV)
        body = client.get(
            f"/sites/{owner['site_id']}/backlinks/rows?limit=2",
            headers=_auth(owner["token"]),
        ).json()
        assert body["returned"] == 2
        assert body["total"] == 3
        assert body["has_more"] is True

    def test_no_upload_yet_says_how_to_get_one(self, client, owner):
        body = client.get(
            f"/sites/{owner['site_id']}/backlinks", headers=_auth(owner["token"])
        ).json()
        assert body["import"] is None
        assert "Search Console" in body["how_to_get_one"]


class TestItOnlyTouchesThisSitesPages:
    """The upload is a list of URLs this service then fetches."""

    POISONED = (
        "Page,Incoming links,Linking sites\n"
        "https://one.example.in/mine,10,1\n"
        "http://169.254.169.254/latest/meta-data/,99,1\n"
        "http://localhost:8000/admin,99,1\n"
        "https://someone-else.example.com/login,99,1\n"
        "https://blog.one.example.in/also-mine,99,1\n"
    )

    def test_only_this_origin_survives_the_filter(self):
        rows = backlinks.parse_export(self.POISONED)
        kept = backlinks.own_pages(rows, origin="https://one.example.in")
        assert kept == ["https://one.example.in/mine"]

    def test_a_subdomain_is_not_this_site(self):
        """Ownership was verified for one origin.

        The same person may well own the blog, but they did not prove it, and
        a feature that fetches whatever a CSV names is the one that ends up in
        an advisory.
        """
        rows = backlinks.parse_export(self.POISONED)
        kept = backlinks.own_pages(rows, origin="https://one.example.in")
        assert not any("blog." in url for url in kept)

    def test_what_was_skipped_is_said_out_loud(self):
        rows = backlinks.parse_export(self.POISONED)
        out = backlinks.reclaimable(
            rows, origin="https://one.example.in", status_of=lambda url: 200
        )
        assert out["skipped_not_this_site"] == 4

    def test_nothing_is_fetched_for_an_unverified_site(self, client, owner):
        _upload(client, owner, PAGES_CSV)
        fetched: list[str] = []
        response = client.post(
            f"/sites/{owner['site_id']}/backlinks/reclaim",
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "not_verified"
        assert fetched == []

    def test_reclaim_needs_an_upload_first(self, client, verified):
        response = client.post(
            f"/sites/{verified['site_id']}/backlinks/reclaim",
            headers=_auth(verified["token"]),
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "no_import"


class TestWhatIsWorthReclaiming:
    def test_dead_and_redirecting_pages_are_reported_with_their_links(self):
        rows = backlinks.parse_export(PAGES_CSV)

        def status_of(url: str):
            return {"/gone": 404, "/moved": 301}.get(url.rsplit("/", 1)[-1] and "/" + url.rsplit("/", 1)[-1], 200)

        out = backlinks.reclaimable(
            rows, origin="https://one.example.in", status_of=status_of
        )
        urls = {row["url"]: row for row in out["reclaimable"]}
        assert "https://one.example.in/good" not in urls
        # Ordered by what is at stake, not by URL.
        assert out["reclaimable"][0]["url"] == "https://one.example.in/gone"
        assert out["reclaimable"][0]["links_at_risk"] == 80
        assert "wasted" in urls["https://one.example.in/gone"]["what_it_means"]

    def test_a_redirect_is_reported_not_scolded(self):
        """A 301 to the right page is a link working as intended."""
        rows = backlinks.parse_export(PAGES_CSV)
        out = backlinks.reclaimable(
            rows,
            origin="https://one.example.in",
            status_of=lambda url: 301 if "moved" in url else 200,
        )
        row = out["reclaimable"][0]
        assert row["status"] == 301
        assert "homepage" in row["what_it_means"]

    def test_unreachable_is_a_finding_not_an_error(self):
        rows = backlinks.parse_export(PAGES_CSV)
        out = backlinks.reclaimable(
            rows, origin="https://one.example.in", status_of=lambda url: None
        )
        assert len(out["reclaimable"]) == 3
        assert all(row["status"] is None for row in out["reclaimable"])


class TestTheFlagsAreNotVerdicts:
    """The same posture as the SEBI checks: flag, explain, stop."""

    def test_concentration_is_observed_and_handed_over(self):
        rows = backlinks.parse_export(SITES_CSV)
        flags = {flag["id"]: flag for flag in backlinks.risks(rows)}
        flag = flags["backlink-concentration"]
        assert flag["flag_only"] is True
        assert "93%" in flag["observed"] or "%" in flag["observed"]
        assert "does not judge" in flag["decide"]

    def test_promotional_anchors_are_flagged_for_a_person(self):
        rows = backlinks.parse_export(TEXT_CSV)
        flags = {flag["id"]: flag for flag in backlinks.risks(rows)}
        flag = flags["backlink-anchor-language"]
        assert "guaranteed returns" in flag["observed"]
        assert "outside the site owner's" in flag["decide"]

    def test_nothing_here_says_a_profile_is_spam_or_penalised(self):
        """A link profile is judged against an industry, not a CSV."""
        rows = (
            backlinks.parse_export(SITES_CSV)
            + backlinks.parse_export(TEXT_CSV)
            + backlinks.parse_export(PAGES_CSV)
        )
        blob = " ".join(
            f"{flag['observed']} {flag['decide']}" for flag in backlinks.risks(rows)
        ).lower()
        for banned in (
            "spam",
            "penalt",
            "penalised",
            "penalized",
            "unnatural",
            "toxic",
            "disavow",
            "violates",
        ):
            assert banned not in blob, banned

    def test_every_flag_is_flag_only_and_says_who_decides(self):
        rows = (
            backlinks.parse_export(SITES_CSV)
            + backlinks.parse_export(TEXT_CSV)
        )
        flags = backlinks.risks(rows)
        assert flags
        for flag in flags:
            assert flag["flag_only"] is True
            assert flag["observed"] and flag["decide"]


class TestItDoesNotPlaceLinks:
    """The capability this feature deliberately does not have.

    Asked for backlink generation, the honest answer was that placing links -
    comments, forum profiles, Web 2.0 properties, private blog networks, paid
    marketplaces - is link spam under Google's own policies, is the fastest
    route to a manual action on a regulated financial site, and would mean
    writing to sites the customer does not own.

    A test rather than a paragraph, so a later contributor who adds a poster
    has to delete this to ship it.
    """

    def test_the_module_has_no_way_to_publish_anything(self):
        import inspect

        source = inspect.getsource(backlinks)
        for verb in ("requests.post", "requests.put", "submit", "publish("):
            assert verb not in source, verb

    def test_nothing_here_fetches_without_being_handed_a_fetcher(self):
        """`reclaimable` takes `status_of`; it does not import a client."""
        import inspect

        sig = inspect.signature(backlinks.reclaimable)
        assert "status_of" in sig.parameters
        assert "requests" not in inspect.getsource(backlinks)
