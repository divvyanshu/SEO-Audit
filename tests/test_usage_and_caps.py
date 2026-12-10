"""Metering and caps against a real Postgres.

The claims that need a database are the ones about *scope* and *ordering*:

* a usage event belongs to one org and RLS keeps it there,
* a period is a window over stored rows, not a counter somebody increments,
* a cap refuses before anything is fetched - tested by handing the run a
  fetcher that fails the test if it is ever called,
* a capped site keeps its cadence instead of climbing a backoff ladder,
* a statement is a sum over rows anybody can repeat.
"""

from __future__ import annotations

import datetime as dt
import uuid
from decimal import Decimal

import fake_site
import pytest
from sqlalchemy import select

from app import digest as digest_module
from app import metering, repository, scheduler
from app.db import admin_session, tenant_session
from app.models import Notification, Org, Run, Site, UsageEvent, User

NOW = dt.datetime(2026, 12, 9, 3, 30, tzinfo=dt.timezone.utc)
LAST_MONTH = dt.datetime(2026, 11, 20, 3, 30, tzinfo=dt.timezone.utc)
ORIGIN = "https://meter.example.in"


def _make_org(
    label: str,
    *,
    plan: str = "starter",
    origin: str = ORIGIN,
    due_at: dt.datetime | None = None,
    sites: int = 1,
) -> dict:
    with admin_session() as session:
        org = Org(name=f"Org {label}", plan=plan)
        session.add(org)
        session.flush()
        session.add(User(org_id=org.id, email=f"owner@{label}.example.in"))
        made = []
        for n in range(sites):
            site = Site(
                org_id=org.id,
                origin=origin if n == 0 else f"{origin.rstrip('/')}.{n}",
                verify_token=f"token-{label}-{n}",
                verified_at=NOW - dt.timedelta(days=1),
                verify_method="dns_txt",
                cadence="weekly",
                run_weekday=0,
                run_hour=3,
                pages_budget=8,
                next_run_at=due_at,
            )
            session.add(site)
            session.flush()
            made.append(site.id)
        return {"org_id": org.id, "site_id": made[0], "site_ids": made, "origin": origin}


def _seed_usage(org_id, site_id, *, kind: str, quantity: int, at: dt.datetime = NOW):
    """Put usage on the clock directly, as earlier runs in the period would have."""
    with admin_session() as session:
        session.add(
            UsageEvent(
                org_id=org_id,
                site_id=site_id,
                kind=kind,
                quantity=Decimal(quantity),
                occurred_at=at,
            )
        )


def _exploding_fetcher(url: str) -> dict:
    raise AssertionError(f"a refused run must not fetch anything, but asked for {url}")


class Sender:
    def __init__(self):
        self.sent: list[dict] = []

    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        self.sent.append({"to": list(to), "subject": subject, "key": idempotency_key})
        return f"msg_{len(self.sent)}"


# ---------------------------------------------------------------------------
# Recording
# ---------------------------------------------------------------------------


class TestRecording:
    def test_a_run_supplies_the_org_and_the_site(self, clean_db):
        org = _make_org("a")
        with tenant_session(org["org_id"]) as session:
            run = repository.start_run(session, site_id=org["site_id"], now=NOW)
            event = repository.record_usage(
                session, kind="page_audited", quantity=3, run=run, now=NOW
            )
            assert event.org_id == org["org_id"]
            assert event.site_id == org["site_id"]
            assert event.run_id == run.id
            assert event.quantity == Decimal(3)

    def test_a_site_id_alone_is_enough(self, clean_db):
        org = _make_org("a")
        with tenant_session(org["org_id"]) as session:
            event = repository.record_usage(
                session, kind="gsc_query", quantity=1, site_id=org["site_id"], now=NOW
            )
            assert event.org_id == org["org_id"]

    def test_an_org_level_event_needs_no_site(self, clean_db):
        org = _make_org("a")
        with tenant_session(org["org_id"]) as session:
            event = repository.record_usage(
                session, kind="email_sent", quantity=1, org_id=org["org_id"], now=NOW
            )
            assert event.site_id is None

    def test_with_nothing_to_attribute_it_to_it_refuses(self, clean_db):
        org = _make_org("a")
        with tenant_session(org["org_id"]) as session:
            with pytest.raises(ValueError):
                repository.record_usage(session, kind="email_sent", quantity=1)

    def test_an_unknown_kind_never_reaches_the_table(self, clean_db):
        org = _make_org("a")
        with tenant_session(org["org_id"]) as session:
            with pytest.raises(metering.UnknownKind):
                repository.record_usage(
                    session, kind="page_vibes", quantity=1, org_id=org["org_id"]
                )
        with admin_session() as session:
            assert session.scalars(select(UsageEvent)).all() == []

    def test_a_negative_quantity_is_refused(self, clean_db):
        org = _make_org("a")
        with tenant_session(org["org_id"]) as session:
            with pytest.raises(ValueError):
                repository.record_usage(
                    session, kind="page_audited", quantity=-1, org_id=org["org_id"]
                )

    def test_nothing_is_priced_at_write_time(self, clean_db):
        # Pricing happens when a statement is built, from the rate card then in
        # force. A row that carried today's price would have to be rewritten by
        # tomorrow's rate change to stay consistent with its own statement.
        org = _make_org("a")
        with tenant_session(org["org_id"]) as session:
            event = repository.record_usage(
                session, kind="page_audited", quantity=50, org_id=org["org_id"], now=NOW
            )
            assert event.cost_micros == 0


class TestPeriods:
    def test_usage_is_summed_by_kind_for_the_current_period(self, clean_db):
        org = _make_org("a")
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=40)
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=2)
        _seed_usage(org["org_id"], org["site_id"], kind="email_sent", quantity=1)
        with tenant_session(org["org_id"]) as session:
            usage = repository.usage_in_period(session, now=NOW)
        assert usage == {"page_audited": Decimal(42), "email_sent": Decimal(1)}

    def test_last_months_usage_does_not_count_against_this_month(self, clean_db):
        org = _make_org("a")
        _seed_usage(
            org["org_id"], org["site_id"], kind="page_audited", quantity=900, at=LAST_MONTH
        )
        with tenant_session(org["org_id"]) as session:
            assert repository.pages_used_in_period(session, now=NOW) == 0
            assert repository.pages_used_in_period(session, now=LAST_MONTH) == 900

    def test_failed_pages_are_counted_but_do_not_consume_the_allowance(self, clean_db):
        org = _make_org("a")
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=5)
        _seed_usage(org["org_id"], org["site_id"], kind="page_failed", quantity=9)
        with tenant_session(org["org_id"]) as session:
            usage = repository.usage_in_period(session, now=NOW)
            assert usage["page_failed"] == Decimal(9)
            assert repository.pages_used_in_period(session, now=NOW) == 5


class TestTenancy:
    def test_one_orgs_usage_is_invisible_to_another(self, clean_db):
        a = _make_org("a", origin="https://a.example.in")
        b = _make_org("b", origin="https://b.example.in")
        _seed_usage(a["org_id"], a["site_id"], kind="page_audited", quantity=500)

        with tenant_session(b["org_id"]) as session:
            assert repository.usage_in_period(session, now=NOW) == {}
            assert repository.pages_used_in_period(session, now=NOW) == 0
        with tenant_session(a["org_id"]) as session:
            assert repository.pages_used_in_period(session, now=NOW) == 500

    def test_one_orgs_pages_cannot_exhaust_anothers_plan(self, clean_db):
        a = _make_org("a", plan="trial", origin="https://a.example.in")
        b = _make_org("b", plan="trial", origin="https://b.example.in")
        _seed_usage(a["org_id"], a["site_id"], kind="page_audited", quantity=100)

        with tenant_session(a["org_id"]) as session:
            site = repository.get_site(session, a["site_id"])
            assert repository.cap_for_site_run(session, site, 8, now=NOW).refused
        with tenant_session(b["org_id"]) as session:
            site = repository.get_site(session, b["site_id"])
            assert not repository.cap_for_site_run(session, site, 8, now=NOW).refused

    def test_site_counts_are_per_org(self, clean_db):
        a = _make_org("a", origin="https://a.example.in", sites=2)
        b = _make_org("b", origin="https://b.example.in", sites=1)
        with tenant_session(a["org_id"]) as session:
            assert repository.site_count(session) == 2
        with tenant_session(b["org_id"]) as session:
            assert repository.site_count(session) == 1


# ---------------------------------------------------------------------------
# Metering a run
# ---------------------------------------------------------------------------


class TestMeteringARun:
    def test_a_site_run_meters_what_it_audited(self, clean_db):
        org = _make_org("a")
        audit = fake_site.audit_for(ORIGIN, budget=6)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit, now=NOW
            )
            usage = repository.usage_in_period(session, now=NOW)

        assert usage["page_audited"] == Decimal(len(audit.results))
        assert usage["site_run"] == Decimal(1)
        # Counted off the outcomes, not off the budget: the two differ as soon
        # as a cluster has fewer pages than its share.
        assert usage["page_audited"] <= Decimal(audit.plan.budget)

    def test_a_single_page_audit_meters_one_page(self, clean_db):
        org = _make_org("a")
        url = f"{ORIGIN}/about"
        result = fake_site.auditor_for(ORIGIN)(url)
        with tenant_session(org["org_id"]) as session:
            repository.persist_audit(
                session, site_id=org["site_id"], result=result, now=NOW
            )
            assert repository.pages_used_in_period(session, now=NOW) == 1

    def test_every_event_is_tied_to_the_run_that_produced_it(self, clean_db):
        org = _make_org("a")
        audit = fake_site.audit_for(ORIGIN, budget=4)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit, now=NOW
            )
            run_id = repository.last_run(session, org["site_id"]).id
            events = repository.usage_events_in_period(session, now=NOW)
        assert events
        assert {e.run_id for e in events} == {run_id}


# ---------------------------------------------------------------------------
# Caps on runs
# ---------------------------------------------------------------------------


class TestCapsOnRuns:
    def _io(self):
        return {
            "fetcher": fake_site.make_fetcher(with_sitemap=False),
            "auditor": fake_site.auditor_for(ORIGIN),
        }

    def test_an_exhausted_allowance_refuses_before_anything_is_fetched(self, clean_db):
        org = _make_org("a", plan="trial")
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=100)

        from app import runner

        with tenant_session(org["org_id"]) as session:
            with pytest.raises(metering.CapExceeded) as exc:
                runner.run_site_audit(
                    session,
                    org["site_id"],
                    budget=8,
                    # If the cap were checked after the crawl, this would fail
                    # the test rather than quietly cost somebody's server 8
                    # requests.
                    fetcher=_exploding_fetcher,
                    auditor=fake_site.auditor_for(ORIGIN),
                    use_search_console=False,
                    now=NOW,
                )
        assert exc.value.decision.refused
        assert exc.value.decision.used == 100

        with admin_session() as session:
            assert session.scalars(select(Run)).all() == []

    def test_a_partial_allowance_trims_the_run_and_says_so(self, clean_db):
        org = _make_org("a", plan="trial")
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=97)

        from app import runner

        with tenant_session(org["org_id"]) as session:
            runner.run_site_audit(
                session,
                org["site_id"],
                budget=8,
                use_search_console=False,
                now=NOW,
                **self._io(),
            )
            run = repository.last_run(session, org["site_id"])
            assert run.pages_budget == 3
            assert run.status == "done"
            assert "capped by plan" in (run.error or "")
            assert "3" in run.error

    def test_a_run_inside_the_allowance_carries_no_cap_note(self, clean_db):
        org = _make_org("a", plan="starter")
        from app import runner

        with tenant_session(org["org_id"]) as session:
            runner.run_site_audit(
                session,
                org["site_id"],
                budget=6,
                use_search_console=False,
                now=NOW,
                **self._io(),
            )
            run = repository.last_run(session, org["site_id"])
            assert "capped" not in (run.error or "")

    def test_a_real_crawl_meters_its_discovery_fetches(self, clean_db):
        org = _make_org("a", plan="starter")
        from app import runner

        with tenant_session(org["org_id"]) as session:
            runner.run_site_audit(
                session,
                org["site_id"],
                budget=6,
                use_search_console=False,
                now=NOW,
                **self._io(),
            )
            usage = repository.usage_in_period(session, now=NOW)
        # Discovery is real traffic against the customer's server, so it is
        # metered and it counts against the allowance.
        assert usage["page_discovered"] > 0
        assert repository.pages_used_in_period
        assert metering.pages_used(usage) > usage["page_audited"]


# ---------------------------------------------------------------------------
# Caps on sites
# ---------------------------------------------------------------------------


class TestSiteCaps:
    def test_a_site_can_be_added_below_the_limit(self, clean_db):
        org = _make_org("a", plan="starter")
        with tenant_session(org["org_id"]) as session:
            site = repository.add_site(
                session, org_id=org["org_id"], origin="https://second.example.in"
            )
            assert site.id is not None

    def test_the_plans_site_limit_is_enforced_where_sites_are_created(self, clean_db):
        org = _make_org("a", plan="trial")  # one site allowed, one already there
        with tenant_session(org["org_id"]) as session:
            with pytest.raises(metering.CapExceeded) as exc:
                repository.add_site(
                    session, org_id=org["org_id"], origin="https://second.example.in"
                )
            assert exc.value.decision.limit == 1

        with admin_session() as session:
            assert len(session.scalars(select(Site)).all()) == 1

    def test_a_larger_plan_allows_more(self, clean_db):
        org = _make_org("a", plan="growth")
        with tenant_session(org["org_id"]) as session:
            for n in range(2, 6):
                repository.add_site(
                    session, org_id=org["org_id"], origin=f"https://s{n}.example.in"
                )
            assert repository.site_count(session) == 5


# ---------------------------------------------------------------------------
# Plans
# ---------------------------------------------------------------------------


class TestPlans:
    def test_an_orgs_plan_is_read_from_the_rate_card(self, clean_db):
        org = _make_org("a", plan="growth")
        with tenant_session(org["org_id"]) as session:
            assert repository.plan_for_org(session, org["org_id"]).name == "growth"

    def test_a_plan_name_outside_the_rate_card_breaks_loudly(self, clean_db):
        org = _make_org("a", plan="bespoke")
        with tenant_session(org["org_id"]) as session:
            with pytest.raises(metering.UnknownPlan):
                repository.plan_for_org(session, org["org_id"])

    def test_a_misconfigured_plan_stops_runs_rather_than_making_them_free(self, clean_db):
        org = _make_org("a", plan="bespoke")
        from app import runner

        with tenant_session(org["org_id"]) as session:
            with pytest.raises(metering.UnknownPlan):
                runner.run_site_audit(
                    session,
                    org["site_id"],
                    budget=8,
                    fetcher=_exploding_fetcher,
                    auditor=fake_site.auditor_for(ORIGIN),
                    use_search_console=False,
                    now=NOW,
                )

    def test_moving_a_plan_validates_the_name(self, clean_db):
        org = _make_org("a", plan="trial")
        with tenant_session(org["org_id"]) as session:
            repository.set_org_plan(session, org["org_id"], "growth")
            assert repository.plan_for_org(session, org["org_id"]).name == "growth"
            with pytest.raises(metering.UnknownPlan):
                repository.set_org_plan(session, org["org_id"], "unlimited")

    def test_an_upgrade_unblocks_a_capped_org_immediately(self, clean_db):
        org = _make_org("a", plan="trial")
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=120)
        with tenant_session(org["org_id"]) as session:
            site = repository.get_site(session, org["site_id"])
            assert repository.cap_for_site_run(session, site, 8, now=NOW).refused
            repository.set_org_plan(session, org["org_id"], "starter")
            assert not repository.cap_for_site_run(session, site, 8, now=NOW).refused


# ---------------------------------------------------------------------------
# The scheduler under a cap
# ---------------------------------------------------------------------------


class TestTheSchedulerUnderACap:
    def _tick(self, org, sender, *, now=NOW):
        with tenant_session(org["org_id"]) as session:
            return scheduler.tick(
                session,
                now=now,
                sender=sender,
                fetcher=_exploding_fetcher,
                auditor=fake_site.auditor_for(ORIGIN),
                use_search_console=False,
            )

    def _capped_org(self):
        org = _make_org("a", plan="trial", due_at=NOW - dt.timedelta(hours=1))
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=100)
        return org

    def test_a_capped_site_is_reported_as_capped_not_failed(self, clean_db):
        org = self._capped_org()
        report = self._tick(org, Sender())
        assert [o.action for o in report.outcomes] == ["capped"]
        assert report.failures == []
        assert report.audited == []
        assert len(report.capped) == 1
        assert report.summary()["capped"] == 1

    def test_a_capped_site_keeps_its_cadence_instead_of_backing_off(self, clean_db):
        org = self._capped_org()
        self._tick(org, Sender())
        with admin_session() as session:
            site = session.get(Site, org["site_id"])
            # Not on the backoff ladder: an org out of allowance has not done
            # anything wrong, and an upgrade should not leave them waiting.
            assert site.consecutive_failures == 0
            assert site.next_run_at == scheduler.next_run_after(site, now=NOW)
            assert site.next_run_at > NOW + dt.timedelta(hours=12)

    def test_the_owner_is_told_once_per_period_not_once_per_tick(self, clean_db):
        org = self._capped_org()
        sender = Sender()
        first = self._tick(org, sender)
        assert len(sender.sent) == 1
        assert "allowance" in sender.sent[0]["subject"]
        assert "December 2026" in sender.sent[0]["subject"]
        assert first.capped[0].notification_id is not None

        # Make it due again inside the same period.
        with admin_session() as session:
            session.get(Site, org["site_id"]).next_run_at = NOW - dt.timedelta(minutes=5)
        second = self._tick(org, sender, now=NOW + dt.timedelta(hours=1))
        assert len(sender.sent) == 1
        assert second.capped[0].notification_id is None

    def test_the_cap_notice_is_an_org_fact_not_a_site_fact(self, clean_db):
        org = self._capped_org()
        self._tick(org, Sender())
        with admin_session() as session:
            row = session.scalars(
                select(Notification).where(Notification.kind == "cap_reached")
            ).one()
            # Deduped per org and period: ten capped sites are one piece of news.
            assert row.site_id is None
            assert str(org["org_id"]) in row.dedupe_key
            assert "2026-12" in row.dedupe_key

    def test_a_capped_pass_sends_no_digest(self, clean_db):
        org = self._capped_org()
        sender = Sender()
        self._tick(org, sender)
        subjects = [s["subject"] for s in sender.sent]
        assert not any("found" in s.lower() for s in subjects)


# ---------------------------------------------------------------------------
# Statements
# ---------------------------------------------------------------------------


class TestStatements:
    def test_a_statement_is_a_sum_over_this_orgs_events(self, clean_db):
        org = _make_org("a", plan="starter")
        audit = fake_site.audit_for(ORIGIN, budget=6)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit, now=NOW
            )
            statement = repository.statement_for_org(session, org["org_id"], now=NOW)

        assert statement.org_name == "Org a"
        assert statement.plan.name == "starter"
        assert statement.label == "December 2026"
        assert statement.total_micros == metering.plan_for("starter").price_micros
        included = next(l for l in statement.lines if "included" in l.label)
        assert included.quantity == Decimal(len(audit.results))

    def test_overage_on_a_statement_comes_from_recorded_pages(self, clean_db):
        org = _make_org("a", plan="growth")
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=5_050)
        with tenant_session(org["org_id"]) as session:
            statement = repository.statement_for_org(session, org["org_id"], now=NOW)
        plan = metering.plan_for("growth")
        assert statement.total_micros == plan.price_micros + 50 * (
            plan.overage_micros_per_page or 0
        )

    def test_a_statement_can_be_recomputed_from_the_events_themselves(self, clean_db):
        org = _make_org("a", plan="growth")
        _seed_usage(org["org_id"], org["site_id"], kind="page_audited", quantity=5_050)
        _seed_usage(org["org_id"], org["site_id"], kind="email_sent", quantity=2)
        with tenant_session(org["org_id"]) as session:
            statement = repository.statement_for_org(session, org["org_id"], now=NOW)
            events = repository.usage_events_in_period(session, now=NOW)

        # The check a customer's finance team would actually do.
        rebuilt: dict[str, Decimal] = {}
        for event in events:
            rebuilt[event.kind] = rebuilt.get(event.kind, Decimal(0)) + Decimal(
                str(event.quantity)
            )
        again = metering.build_statement(
            org_name="Org a",
            plan=metering.plan_for("growth"),
            usage=rebuilt,
            period_start=metering.period_bounds(NOW)[0],
            period_end=metering.period_bounds(NOW)[1],
        )
        assert again.render() == statement.render()

    def test_another_orgs_usage_is_not_on_this_statement(self, clean_db):
        a = _make_org("a", plan="growth", origin="https://a.example.in")
        b = _make_org("b", plan="growth", origin="https://b.example.in")
        _seed_usage(b["org_id"], b["site_id"], kind="page_audited", quantity=9_000)
        with tenant_session(a["org_id"]) as session:
            statement = repository.statement_for_org(session, a["org_id"], now=NOW)
        assert statement.total_micros == metering.plan_for("growth").price_micros

    def test_an_email_that_went_out_is_metered(self, clean_db):
        org = _make_org("a", plan="starter", due_at=NOW - dt.timedelta(hours=1))
        sender = Sender()
        with tenant_session(org["org_id"]) as session:
            scheduler.tick(
                session,
                now=NOW,
                sender=sender,
                fetcher=fake_site.make_fetcher(with_sitemap=False),
                auditor=fake_site.auditor_for(ORIGIN),
                use_search_console=False,
            )
            usage = repository.usage_in_period(session, now=NOW)
        assert sender.sent
        assert usage["email_sent"] == Decimal(len(sender.sent))
