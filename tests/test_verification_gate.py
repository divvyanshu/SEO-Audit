"""The milestone gate: an unverified site provably cannot be crawled.

"Provably" means two things here, and both are tested:

1. The refusal happens **before any network request**. A fetcher that records
   every call is passed in, and the assertion is that it recorded nothing - not
   merely that no run was saved.
2. There is **no path around it**. The crawl functions take a
   `CrawlAuthorisation`, which only `verification.authorise` mints, so the
   check cannot be skipped by calling a different function.
"""

from __future__ import annotations

import datetime as dt
import uuid

import fake_site
import pytest
from sqlalchemy import select

from app import crawl, repository, runner, verification
from app.db import tenant_session
from app.models import Run, Site
from app.verification import SiteNotVerified


def _recording_fetcher():
    fetcher = fake_site.make_fetcher()
    return fetcher


def _verified(result_ok: bool = True, method: str = "dns_txt"):
    return verification.VerificationResult(
        ok=result_ok,
        method=method,
        detail="test",
        checked_at=dt.datetime.now(dt.timezone.utc),
    )


@pytest.fixture
def unverified_site(two_orgs):
    """A freshly registered site, which is unverified by construction."""
    org_id = two_orgs["a"]["org_id"]
    with tenant_session(org_id) as session:
        site = repository.add_site(
            session, org_id=org_id, origin="https://fresh.example.in"
        )
        site_id = site.id
        assert site.verified_at is None
        assert site.verify_token
    return {"org_id": org_id, "site_id": site_id, "origin": "https://fresh.example.in"}


class TestTheGate:
    def test_a_new_site_starts_unverified(self, unverified_site):
        """There is no argument to add_site that could set verified_at."""
        with tenant_session(unverified_site["org_id"]) as session:
            site = repository.get_site(session, unverified_site["site_id"])
            assert site.verified_at is None
            assert site.is_verified is False

    def test_an_unverified_site_cannot_be_crawled(self, unverified_site):
        fetcher = _recording_fetcher()
        with tenant_session(unverified_site["org_id"]) as session:
            with pytest.raises(SiteNotVerified) as caught:
                runner.run_site_audit(
                    session,
                    unverified_site["site_id"],
                    budget=10,
                    fetcher=fetcher,
                    auditor=fake_site.auditor_for(unverified_site["origin"]),
                )
        assert "never been verified" in str(caught.value)
        # The actual claim: not one request left the building.
        assert fetcher.requested == []

    def test_a_refused_crawl_writes_no_run(self, unverified_site):
        with tenant_session(unverified_site["org_id"]) as session:
            with pytest.raises(SiteNotVerified):
                runner.run_site_audit(
                    session, unverified_site["site_id"], budget=10,
                    fetcher=_recording_fetcher(),
                )
        with tenant_session(unverified_site["org_id"]) as session:
            runs = session.scalars(
                select(Run).where(Run.site_id == unverified_site["site_id"])
            ).all()
        assert runs == []

    def test_start_run_refuses_too_so_the_database_is_not_the_only_guard(
        self, unverified_site
    ):
        """Belt and braces: the repository rejects it independently."""
        with tenant_session(unverified_site["org_id"]) as session:
            with pytest.raises(SiteNotVerified):
                repository.start_run(session, site_id=unverified_site["site_id"])

    def test_verifying_then_crawling_works(self, unverified_site):
        with tenant_session(unverified_site["org_id"]) as session:
            site = repository.get_site(session, unverified_site["site_id"])
            repository.record_verification(session, site, _verified(True))

        with tenant_session(unverified_site["org_id"]) as session:
            delta = runner.run_site_audit(
                session,
                unverified_site["site_id"],
                budget=6,
                fetcher=fake_site.make_fetcher(),
                auditor=fake_site.auditor_for(unverified_site["origin"]),
            )
            run = session.scalars(select(Run).where(Run.kind == "site")).one()

        assert run.status == "done"
        assert delta.new, "a first run should produce findings"

    def test_expired_verification_stops_crawling(self, unverified_site):
        """Domains change hands, so proof has a shelf life."""
        stale = dt.datetime.now(dt.timezone.utc) - (
            verification.VERIFICATION_TTL + dt.timedelta(days=1)
        )
        with tenant_session(unverified_site["org_id"]) as session:
            site = repository.get_site(session, unverified_site["site_id"])
            site.verified_at = stale
            site.verify_method = "dns_txt"

        fetcher = _recording_fetcher()
        with tenant_session(unverified_site["org_id"]) as session:
            with pytest.raises(SiteNotVerified) as caught:
                runner.run_site_audit(
                    session, unverified_site["site_id"], budget=6, fetcher=fetcher
                )
        assert "re-verify" in str(caught.value)
        assert fetcher.requested == []

    def test_a_failed_reverification_stops_a_site_that_was_working(
        self, unverified_site
    ):
        """The sequence that matters operationally: verified, then lapsed."""
        with tenant_session(unverified_site["org_id"]) as session:
            site = repository.get_site(session, unverified_site["site_id"])
            repository.record_verification(session, site, _verified(True))

        with tenant_session(unverified_site["org_id"]) as session:
            result = runner.verify_site(
                session,
                unverified_site["site_id"],
                method="dns_txt",
                lookup=lambda name: [],  # the owner removed the record
            )
            assert not result.ok

        fetcher = _recording_fetcher()
        with tenant_session(unverified_site["org_id"]) as session:
            with pytest.raises(SiteNotVerified):
                runner.run_site_audit(
                    session, unverified_site["site_id"], budget=6, fetcher=fetcher
                )
            site = repository.get_site(session, unverified_site["site_id"])
            assert site.verified_at is None
            assert "dns_txt" in site.verification_error
            assert site.verification_checked_at is not None
        assert fetcher.requested == []


class TestVerificationFlow:
    def test_verify_site_records_success(self, unverified_site):
        with tenant_session(unverified_site["org_id"]) as session:
            site = repository.get_site(session, unverified_site["site_id"])
            token = site.verify_token
            result = runner.verify_site(
                session,
                unverified_site["site_id"],
                method="dns_txt",
                lookup=lambda name: [f"seo-verify={token}"],
            )
            site = repository.get_site(session, unverified_site["site_id"])

        assert result.ok
        assert site.verified_at is not None
        assert site.verify_method == "dns_txt"
        assert site.verification_error is None

    def test_a_wrong_token_does_not_verify_the_site(self, unverified_site):
        """Publishing someone else's record must not claim the domain."""
        with tenant_session(unverified_site["org_id"]) as session:
            result = runner.verify_site(
                session,
                unverified_site["site_id"],
                method="dns_txt",
                lookup=lambda name: ["seo-verify=a-token-from-another-site"],
            )
            site = repository.get_site(session, unverified_site["site_id"])
        assert not result.ok
        assert site.verified_at is None

    def test_reverification_needs_no_method_argument(self, unverified_site):
        with tenant_session(unverified_site["org_id"]) as session:
            site = repository.get_site(session, unverified_site["site_id"])
            token = site.verify_token
            runner.verify_site(
                session, unverified_site["site_id"], method="file",
                fetcher=lambda url: {
                    "status": 200, "headers": {}, "body": token.encode(), "url": url
                },
            )
            site = repository.get_site(session, unverified_site["site_id"])
            assert site.verify_method == "file"

            # No method passed: it reuses the one that last worked.
            again = runner.verify_site(
                session, unverified_site["site_id"],
                fetcher=lambda url: {
                    "status": 200, "headers": {}, "body": token.encode(), "url": url
                },
            )
        assert again.ok and again.method == "file"

    def test_rotating_the_token_does_not_unverify_immediately(self, unverified_site):
        """Rotating a leaked token should not punish the owner with downtime."""
        with tenant_session(unverified_site["org_id"]) as session:
            site = repository.get_site(session, unverified_site["site_id"])
            repository.record_verification(session, site, _verified(True))
            before = site.verify_token
            repository.rotate_verify_token(session, site)
            assert site.verify_token != before
            assert site.verified_at is not None

    def test_due_for_reverification_lists_only_verified_sites(self, unverified_site):
        """A site already failing is waiting on its owner, not on a schedule."""
        org_id = unverified_site["org_id"]
        with tenant_session(org_id) as session:
            stale = repository.add_site(
                session, org_id=org_id, origin="https://stale.example.in"
            )
            stale.verified_at = dt.datetime.now(dt.timezone.utc) - (
                verification.REVERIFY_AFTER + dt.timedelta(days=1)
            )
            session.flush()
            due = repository.sites_due_for_reverification(session)
            origins = {s.origin for s in due}

        assert "https://stale.example.in" in origins
        assert unverified_site["origin"] not in origins


class TestNoWayAround:
    def test_an_authorisation_cannot_be_paired_with_another_sites_inventory(self):
        """Re-planning must not become a way to launder a licence."""
        auth = fake_site.auth_for("https://altstock.example.in")
        other = fake_site.inventory_for("https://someone-else.example.in")
        with pytest.raises(SiteNotVerified) as caught:
            crawl.plan_site(auth, budget=5, inventory=other)
        assert "does not cover" in str(caught.value)

    def test_an_off_site_url_in_a_plan_is_refused_at_fetch_time(self):
        """Redirects and sitemaps can name hosts the authorisation never had."""
        auth = fake_site.auth_for(fake_site.ORIGIN)
        inventory = crawl.Inventory(
            origin=fake_site.ORIGIN,
            urls=(f"{fake_site.ORIGIN}/about", "https://evil.example.test/about"),
            complete=True,
            pages_fetched=0,
            sitemap_urls_count=2,
        )
        plan = crawl.plan_site(auth, budget=10, inventory=inventory)
        audited = []

        def auditor(url):
            audited.append(url)
            return fake_site.auditor_for(fake_site.ORIGIN)(url)

        result = crawl.audit_site(plan, auditor=auditor)

        assert "https://evil.example.test/about" not in audited
        refused = [o for o in result.failures if "unauthorised" in (o.error or "")]
        assert len(refused) == 1
        assert refused[0].url == "https://evil.example.test/about"

    def test_crawling_needs_an_authorisation_argument(self):
        """Not a boolean someone can forget to check: a required parameter."""
        with pytest.raises(TypeError):
            crawl.discover()  # type: ignore[call-arg]
