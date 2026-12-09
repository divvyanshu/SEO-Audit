"""One scheduler pass, against a real Postgres.

The claims worth a database are the ones that are about concurrency and
at-most-once delivery, and neither can be tested with a mock:

* `FOR UPDATE SKIP LOCKED` really skips a row a second worker holds.
* A unique constraint really stops a second digest in the same window.
* RLS really keeps one tenant's notifications out of another's reads.
* A failure really reschedules instead of leaving the site due forever,
  because a site left due is retried on the next tick - a crawl loop against
  somebody else's server.
"""

from __future__ import annotations

import datetime as dt
import uuid

import fake_site
import pytest
from sqlalchemy import select

from app import digest as digest_module
from app import db as db_module
from app import repository, scheduler, verification, worker
from app.db import admin_session, tenant_session
from app.models import Notification, Org, Run, Site, User

ORIGIN = "https://sched.example.in"
NOW = dt.datetime(2026, 12, 9, 3, 30, tzinfo=dt.timezone.utc)


def _io():
    """Crawl IO for the fake site. No sitemap, so discovery follows links and
    every URL is resolved against this site's own origin."""
    return {
        "fetcher": fake_site.make_fetcher(with_sitemap=False),
        "auditor": fake_site.auditor_for(ORIGIN),
    }


class Sender:
    """A stand-in for `email.send` that records what it was asked to send."""

    def __init__(self, fail: bool = False, not_configured: bool = False):
        self.sent: list[dict] = []
        self.fail = fail
        self.not_configured = not_configured

    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        self.sent.append(
            {
                "to": list(to),
                "subject": subject,
                "text": text,
                "html": html,
                "idempotency_key": idempotency_key,
            }
        )
        if self.not_configured:
            from app.email import EmailNotConfigured

            raise EmailNotConfigured("email is not configured; missing RESEND_API_KEY")
        if self.fail:
            from app.email import EmailError

            raise EmailError("provider returned HTTP 500")
        return f"msg_{len(self.sent)}"


def _make_org(label: str, *, origin: str, due_at, verified_days_ago: int = 1,
              cadence: str = "weekly") -> dict:
    with admin_session() as session:
        org = Org(name=f"Org {label}", plan="starter")
        session.add(org)
        session.flush()
        session.add(User(org_id=org.id, email=f"owner@{label}.example.in"))
        site = Site(
            org_id=org.id,
            origin=origin,
            verify_token=f"token-{label}",
            verified_at=NOW - dt.timedelta(days=verified_days_ago),
            verify_method="dns_txt",
            cadence=cadence,
            run_weekday=0,
            run_hour=3,
            pages_budget=8,
            next_run_at=due_at,
        )
        session.add(site)
        session.flush()
        return {"org_id": org.id, "site_id": site.id, "origin": origin}


@pytest.fixture
def due_site(clean_db):
    """One verified site, due an hour ago."""
    return _make_org("s", origin=ORIGIN, due_at=NOW - dt.timedelta(hours=1))


@pytest.fixture
def two_due_orgs(clean_db):
    return {
        "a": _make_org("a", origin=ORIGIN, due_at=NOW - dt.timedelta(hours=1)),
        "b": _make_org("b", origin=ORIGIN, due_at=NOW - dt.timedelta(hours=1)),
    }


# ---------------------------------------------------------------------------
# Claiming
# ---------------------------------------------------------------------------


class TestClaiming:
    def test_a_due_site_is_claimed(self, due_site):
        with tenant_session(due_site["org_id"]) as session:
            claimed = repository.claim_due_sites(session, now=NOW)
        assert [s.id for s in claimed] == [due_site["site_id"]]

    def test_a_site_due_later_is_not_claimed(self, clean_db):
        later = _make_org("later", origin=ORIGIN, due_at=NOW + dt.timedelta(hours=1))
        with tenant_session(later["org_id"]) as session:
            assert repository.claim_due_sites(session, now=NOW) == []

    def test_a_site_with_cadence_off_is_never_claimed(self, clean_db):
        """Even with a past next_run_at left over from before it was paused."""
        off = _make_org(
            "off", origin=ORIGIN, due_at=NOW - dt.timedelta(days=5), cadence="off"
        )
        with tenant_session(off["org_id"]) as session:
            assert repository.claim_due_sites(session, now=NOW) == []

    def test_a_site_with_no_next_run_at_is_not_claimed(self, clean_db):
        never = _make_org("never", origin=ORIGIN, due_at=None)
        with tenant_session(never["org_id"]) as session:
            assert repository.claim_due_sites(session, now=NOW) == []

    def test_the_limit_is_respected(self, clean_db):
        org = _make_org("many", origin=ORIGIN, due_at=NOW - dt.timedelta(hours=2))
        with admin_session() as session:
            for i in range(3):
                session.add(
                    Site(
                        org_id=org["org_id"],
                        origin=f"https://extra{i}.example.in",
                        verify_token=f"t{i}",
                        verified_at=NOW,
                        cadence="weekly",
                        next_run_at=NOW - dt.timedelta(hours=1),
                    )
                )
        with tenant_session(org["org_id"]) as session:
            assert len(repository.claim_due_sites(session, now=NOW, limit=2)) == 2

    def test_the_most_overdue_comes_first(self, clean_db):
        org = _make_org("order", origin=ORIGIN, due_at=NOW - dt.timedelta(hours=1))
        with admin_session() as session:
            session.add(
                Site(
                    org_id=org["org_id"],
                    origin="https://older.example.in",
                    verify_token="t-old",
                    verified_at=NOW,
                    cadence="weekly",
                    next_run_at=NOW - dt.timedelta(days=2),
                )
            )
        with tenant_session(org["org_id"]) as session:
            claimed = repository.claim_due_sites(session, now=NOW)
        assert [s.origin for s in claimed][0] == "https://older.example.in"

    def test_a_row_another_worker_holds_is_skipped_not_waited_for(self, due_site):
        """The concurrency design, exercised: two live transactions, one row.

        Without SKIP LOCKED the second worker either blocks or double-audits -
        and a double audit means a double crawl of a customer's server.
        """
        first = db_module.tenant_session(due_site["org_id"])
        second = db_module.tenant_session(due_site["org_id"])
        with first as session_a:
            held = repository.claim_due_sites(session_a, now=NOW)
            assert [s.id for s in held] == [due_site["site_id"]]
            with second as session_b:
                assert repository.claim_due_sites(session_b, now=NOW) == []


# ---------------------------------------------------------------------------
# A successful pass
# ---------------------------------------------------------------------------


class TestTickSuccess:
    def test_a_due_site_is_audited(self, due_site):
        sender = Sender()
        with tenant_session(due_site["org_id"]) as session:
            report = scheduler.tick(session, now=NOW, sender=sender, **_io())
        assert len(report.audited) == 1
        assert report.failures == []
        with tenant_session(due_site["org_id"]) as session:
            assert session.scalars(select(Run)).all()

    def test_the_site_is_rescheduled_into_the_future(self, due_site):
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=Sender(), **_io())
        with tenant_session(due_site["org_id"]) as session:
            site = repository.get_site(session, due_site["site_id"])
            assert site.next_run_at is not None
            assert site.next_run_at.replace(tzinfo=dt.timezone.utc) > NOW
            assert site.last_run_at is not None
            assert site.consecutive_failures == 0

    def test_a_second_tick_in_the_same_minute_does_nothing(self, due_site):
        """Because the first one moved next_run_at. Running the worker twice
        must not mean crawling twice."""
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=Sender(), **_io())
        with tenant_session(due_site["org_id"]) as session:
            again = scheduler.tick(session, now=NOW, sender=Sender(), **_io())
        assert again.outcomes == []

    def test_the_run_is_attributed_to_the_schedule_not_a_user(self, due_site):
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=Sender(), **_io())
        with tenant_session(due_site["org_id"]) as session:
            run = session.scalars(select(Run)).first()
        assert run.trigger == "schedule"

    def test_the_sites_own_page_budget_is_used(self, due_site):
        """A tenant on a small plan must not be audited at another's budget."""
        io = _io()
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=Sender(), **io)
        # 8 pages of budget plus robots and the pages discovery had to read.
        assert 0 < len(io["fetcher"].requested) < 30

    def test_the_summary_counts_what_happened(self, due_site):
        with tenant_session(due_site["org_id"]) as session:
            report = scheduler.tick(session, now=NOW, sender=Sender(), **_io())
        summary = report.summary()
        assert summary["sites"] == 1 and summary["audited"] == 1
        assert summary["failed"] == 0


# ---------------------------------------------------------------------------
# Failure and backoff
# ---------------------------------------------------------------------------


class TestTickFailure:
    def _exploding_io(self):
        def auditor(url):
            raise RuntimeError("audit blew up")

        return {"fetcher": fake_site.make_fetcher(with_sitemap=False), "auditor": auditor}

    def test_a_failing_site_is_reported_not_raised(self, due_site):
        with tenant_session(due_site["org_id"]) as session:
            report = scheduler.tick(session, now=NOW, sender=Sender(), **self._exploding_io())
        assert len(report.failures) == 1
        assert report.failures[0].action == "error"
        assert "audit blew up" in report.failures[0].detail

    def test_a_failure_backs_off_rather_than_staying_due(self, due_site):
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=Sender(), **self._exploding_io())
        with tenant_session(due_site["org_id"]) as session:
            site = repository.get_site(session, due_site["site_id"])
            assert site.consecutive_failures == 1
            assert site.next_run_at.replace(tzinfo=dt.timezone.utc) == NOW + scheduler.BACKOFF[0]

    def test_repeated_failures_grow_the_delay(self, due_site):
        moment = NOW
        for expected in (scheduler.BACKOFF[0], scheduler.BACKOFF[1], scheduler.BACKOFF[2]):
            with tenant_session(due_site["org_id"]) as session:
                scheduler.tick(session, now=moment, sender=Sender(), **self._exploding_io())
            with tenant_session(due_site["org_id"]) as session:
                site = repository.get_site(session, due_site["site_id"])
                assert site.next_run_at.replace(tzinfo=dt.timezone.utc) == moment + expected
            moment = moment + expected

    def test_one_sites_failure_does_not_stop_the_others(self, due_site):
        """The reason tick is a loop with a try, not a comprehension."""
        with admin_session() as session:
            session.add(
                Site(
                    org_id=due_site["org_id"],
                    origin="https://second.example.in",
                    verify_token="t2",
                    verified_at=NOW - dt.timedelta(days=1),
                    verify_method="dns_txt",
                    cadence="weekly",
                    run_hour=3,
                    pages_budget=8,
                    next_run_at=NOW - dt.timedelta(hours=2),
                )
            )

        calls = {"n": 0}
        good = fake_site.auditor_for(ORIGIN)

        def flaky(url):
            if "second.example.in" in url:
                calls["n"] += 1
                raise RuntimeError("this one is broken")
            return good(url)

        with tenant_session(due_site["org_id"]) as session:
            report = scheduler.tick(
                session,
                now=NOW,
                sender=Sender(),
                fetcher=fake_site.make_fetcher(with_sitemap=False),
                auditor=flaky,
            )
        assert calls["n"] > 0
        assert len(report.failures) == 1
        assert len(report.audited) == 1

    def test_a_failed_email_does_not_fail_the_audit(self, due_site):
        """The findings are the valuable part and they are already written."""
        with tenant_session(due_site["org_id"]) as session:
            report = scheduler.tick(session, now=NOW, sender=Sender(fail=True), **_io())
        assert len(report.audited) == 1
        with tenant_session(due_site["org_id"]) as session:
            rows = repository.notifications_for(session)
            assert [r.status for r in rows] == ["failed"]
            assert session.scalars(select(Run)).all()

    def test_no_provider_is_recorded_as_suppressed_not_failed(self, due_site):
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=Sender(not_configured=True), **_io())
        with tenant_session(due_site["org_id"]) as session:
            rows = repository.notifications_for(session)
        assert [r.status for r in rows] == ["suppressed"]


# ---------------------------------------------------------------------------
# Re-verification
# ---------------------------------------------------------------------------


class TestReverification:
    @pytest.fixture
    def stale_site(self, clean_db):
        """Verified long enough ago to be re-checked, not yet expired."""
        return _make_org(
            "stale",
            origin=ORIGIN,
            due_at=NOW - dt.timedelta(hours=1),
            verified_days_ago=verification.REVERIFY_AFTER.days + 1,
        )

    def _no_txt(self):
        return {"verify_io": {"lookup": lambda host: []}}

    def test_a_failed_reverification_stops_the_audit(self, stale_site):
        io = _io()
        with tenant_session(stale_site["org_id"]) as session:
            report = scheduler.tick(
                session, now=NOW, sender=Sender(), **{**io, **self._no_txt()}
            )
        assert [o.action for o in report.outcomes] == ["verification_failed"]
        # Nothing was crawled: the gate is before the network, not after it.
        assert io["fetcher"].requested == []
        with tenant_session(stale_site["org_id"]) as session:
            assert session.scalars(select(Run)).all() == []

    def test_a_failed_reverification_clears_the_proof(self, stale_site):
        with tenant_session(stale_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=Sender(), **{**_io(), **self._no_txt()})
        with tenant_session(stale_site["org_id"]) as session:
            site = repository.get_site(session, stale_site["site_id"])
            assert site.verified_at is None
            assert site.is_verified is False

    def test_the_owner_is_emailed(self, stale_site):
        sender = Sender()
        with tenant_session(stale_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=sender, **{**_io(), **self._no_txt()})
        assert len(sender.sent) == 1
        message = sender.sent[0]
        assert "sched.example.in" in message["subject"]
        assert "paused" in message["text"]
        assert message["to"] == ["owner@stale.example.in"]

    def test_the_email_is_sent_once_a_day_not_once_a_backoff(self, stale_site):
        """Backoff retries hourly; twenty-four emails about one TXT record is
        how a product gets filtered to spam."""
        sender = Sender()
        for offset in (0, 1, 5):
            when = NOW + dt.timedelta(hours=offset)
            with tenant_session(stale_site["org_id"]) as session:
                site = repository.get_site(session, stale_site["site_id"])
                site.next_run_at = when - dt.timedelta(minutes=1)
                site.verified_at = when - dt.timedelta(
                    days=verification.REVERIFY_AFTER.days + 1
                )
                session.flush()
                scheduler.tick(session, now=when, sender=sender, **{**_io(), **self._no_txt()})
        assert len(sender.sent) == 1
        with tenant_session(stale_site["org_id"]) as session:
            rows = repository.notifications_for(session, kind="verification_failed")
        assert len(rows) == 1

    def test_a_failed_reverification_backs_off(self, stale_site):
        with tenant_session(stale_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=Sender(), **{**_io(), **self._no_txt()})
        with tenant_session(stale_site["org_id"]) as session:
            site = repository.get_site(session, stale_site["site_id"])
            assert site.consecutive_failures == 1
            assert site.next_run_at.replace(tzinfo=dt.timezone.utc) > NOW

    def test_a_passing_reverification_lets_the_audit_proceed(self, stale_site):
        with tenant_session(stale_site["org_id"]) as session:
            token = repository.get_site(session, stale_site["site_id"]).verify_token
        record = verification.txt_record_value(token)
        io = {**_io(), "verify_io": {"lookup": lambda host: [record]}}
        with tenant_session(stale_site["org_id"]) as session:
            report = scheduler.tick(session, now=NOW, sender=Sender(), **io)
        assert [o.action for o in report.outcomes] == ["audited"]


# ---------------------------------------------------------------------------
# Digest delivery
# ---------------------------------------------------------------------------


class TestDigestDelivery:
    def test_the_first_audit_emails_a_digest(self, due_site):
        sender = Sender()
        with tenant_session(due_site["org_id"]) as session:
            report = scheduler.tick(session, now=NOW, sender=sender, **_io())
        assert len(sender.sent) == 1
        assert report.emails
        with tenant_session(due_site["org_id"]) as session:
            rows = repository.notifications_for(session, kind="weekly_digest")
        assert [r.status for r in rows] == ["sent"]
        assert rows[0].provider_message_id == "msg_1"

    def test_the_digest_goes_to_the_orgs_own_users(self, due_site):
        sender = Sender()
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=sender, **_io())
        assert sender.sent[0]["to"] == ["owner@s.example.in"]

    def test_the_idempotency_key_is_the_dedupe_key(self, due_site):
        sender = Sender()
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=sender, **_io())
            site = repository.get_site(session, due_site["site_id"])
            expected = digest_module.digest_dedupe_key(site, NOW)
        assert sender.sent[0]["idempotency_key"] == expected

    def test_only_one_digest_per_window_however_many_runs(self, due_site):
        """Two audits in one week must not be two emails."""
        sender = Sender()
        for offset in (0, 1):
            when = NOW + dt.timedelta(days=offset)
            with tenant_session(due_site["org_id"]) as session:
                site = repository.get_site(session, due_site["site_id"])
                site.next_run_at = when - dt.timedelta(minutes=1)
                session.flush()
                scheduler.tick(session, now=when, sender=sender, **_io())
        assert len(sender.sent) == 1
        with tenant_session(due_site["org_id"]) as session:
            assert len(repository.notifications_for(session, kind="weekly_digest")) == 1

    def test_an_unchanged_week_sends_nothing_and_claims_nothing(self, due_site):
        """No row either, so a real change later in the window can still be
        reported."""
        sender = Sender()
        with tenant_session(due_site["org_id"]) as session:
            scheduler.tick(session, now=NOW, sender=sender, **_io())
        # The second audit finds the same site, so nothing has changed; move the
        # clock into a new ISO week so the dedupe key is not what stops it.
        later = NOW + dt.timedelta(days=8)
        with tenant_session(due_site["org_id"]) as session:
            site = repository.get_site(session, due_site["site_id"])
            site.next_run_at = later - dt.timedelta(minutes=1)
            session.flush()
            scheduler.tick(session, now=later, sender=sender, **_io())
        assert len(sender.sent) == 1
        with tenant_session(due_site["org_id"]) as session:
            assert len(repository.notifications_for(session, kind="weekly_digest")) == 1

    def test_digests_can_be_turned_off_for_a_pass(self, due_site):
        sender = Sender()
        with tenant_session(due_site["org_id"]) as session:
            report = scheduler.tick(
                session, now=NOW, sender=sender, send_digests=False, **_io()
            )
        assert len(report.audited) == 1
        assert sender.sent == []

    def test_a_tenant_cannot_see_another_tenants_notifications(self, two_due_orgs):
        for label in ("a", "b"):
            with tenant_session(two_due_orgs[label]["org_id"]) as session:
                scheduler.tick(session, now=NOW, sender=Sender(), **_io())
        with admin_session() as session:
            assert len(session.scalars(select(Notification)).all()) == 2
        for label in ("a", "b"):
            with tenant_session(two_due_orgs[label]["org_id"]) as session:
                rows = repository.notifications_for(session)
            assert len(rows) == 1
            assert rows[0].org_id == two_due_orgs[label]["org_id"]


# ---------------------------------------------------------------------------
# The worker
# ---------------------------------------------------------------------------


class TestWorkerPass:
    def test_every_tenant_gets_a_turn(self, two_due_orgs):
        report = worker.run_pass(now=NOW, sender=Sender(), **_io())
        assert report.orgs == 2
        assert report.summary()["audited"] == 2
        assert report.errors == []

    def test_each_org_is_emailed_separately(self, two_due_orgs):
        sender = Sender()
        worker.run_pass(now=NOW, sender=sender, **_io())
        assert sorted(m["to"][0] for m in sender.sent) == [
            "owner@a.example.in",
            "owner@b.example.in",
        ]

    def test_an_org_with_nothing_due_is_not_a_failure(self, clean_db):
        _make_org("idle", origin=ORIGIN, due_at=NOW + dt.timedelta(days=3))
        report = worker.run_pass(now=NOW, sender=Sender(), **_io())
        assert report.orgs == 1
        assert report.summary() == {
            "orgs": 1,
            "audited": 0,
            "site_failures": 0,
            "emailed": 0,
            "org_errors": 0,
        }

    def test_a_site_failure_is_not_an_org_failure(self, due_site):
        """The distinction that keeps the cron alert worth reading."""

        def auditor(url):
            raise RuntimeError("broken")

        report = worker.run_pass(
            now=NOW,
            sender=Sender(),
            fetcher=fake_site.make_fetcher(with_sitemap=False),
            auditor=auditor,
        )
        assert report.errors == []
        assert report.summary()["site_failures"] == 1
