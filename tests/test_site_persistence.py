"""Persisting a whole-site run, and what survives between runs."""

from __future__ import annotations

import datetime as dt

import fake_site
import pytest
from sqlalchemy import select

from app import crawl, repository
from app.db import tenant_session
from app.models import Finding as FindingRow, FindingState, Run, UrlPattern


def _audit(origin: str, *, budget: int = 8, tickers=None, complete: bool = True):
    """A finished SiteAudit, optionally for a site with extra listings."""
    if tickers is None:
        return fake_site.audit_for(origin, budget=budget, complete=complete)

    base = origin.rstrip("/")
    urls = [f"{base}{p}" for p in fake_site.STATIC_PAGES]
    urls += [f"{base}/stocks/{t}" for t in tickers]
    urls += [f"{base}/stocks/{t}/financials" for t in tickers]
    inventory = crawl.Inventory(
        origin=origin,
        urls=tuple(sorted(urls)),
        complete=complete,
        pages_fetched=0,
        sitemap_urls_count=len(urls) if complete else 0,
    )
    plan = crawl.plan_site(
        fake_site.auth_for(origin), budget=budget, inventory=inventory
    )
    return crawl.audit_site(plan, auditor=fake_site.auditor_for(origin))


@pytest.fixture
def org(two_orgs):
    return two_orgs["a"]


class TestPersistSiteAudit:
    def test_patterns_are_stored_with_both_counts(self, org):
        audit = _audit("https://a.example.in", budget=8)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit
            )
            rows = {r.pattern: r for r in session.scalars(select(UrlPattern)).all()}

        ticker = rows["/stocks/{slug}"]
        assert ticker.urls_seen == len(fake_site.TICKERS)
        assert 0 < ticker.urls_audited < ticker.urls_seen
        assert ticker.is_extrapolated is True
        assert ticker.count_is_lower_bound is False
        assert ticker.representative_url.startswith("https://a.example.in/stocks/")

    def test_lower_bound_is_recorded_when_the_inventory_was_incomplete(self, org):
        audit = _audit("https://a.example.in", budget=8, complete=False)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit
            )
            rows = session.scalars(select(UrlPattern)).all()
        assert rows
        assert all(r.count_is_lower_bound for r in rows)

    def test_findings_carry_the_pattern_they_spoke_for(self, org):
        audit = _audit("https://a.example.in", budget=8)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit
            )
            findings = session.scalars(select(FindingRow)).all()
            pairs = {(f.url, f.url_pattern) for f in findings}

        assert findings
        assert all(pattern is not None for _, pattern in pairs)
        for url, pattern in pairs:
            if "/stocks/" in url and not url.endswith("/financials"):
                assert pattern == "/stocks/{slug}"

    def test_only_sampled_patterns_are_stored(self, org):
        """A pattern the budget never reached must not look examined."""
        audit = _audit("https://a.example.in", budget=3)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit
            )
            stored = {r.pattern for r in session.scalars(select(UrlPattern)).all()}

        sampled = {c.pattern for c in audit.plan.clusters if c.sampled}
        unsampled = {c.pattern for c in audit.plan.clusters if not c.sampled}
        assert stored == sampled
        assert not (stored & unsampled)

    def test_the_run_records_kind_and_budget(self, org):
        audit = _audit("https://a.example.in", budget=8)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit
            )
            run = session.scalars(select(Run).where(Run.kind == "site")).one()
            assert run.status == "done"
            assert run.pages_budget == 8
            assert run.pages_crawled == len(audit.results)
            assert run.finished_at is not None


class TestPartialRuns:
    def test_a_partial_run_completes_with_a_note(self, org):
        audit = _audit("https://a.example.in", budget=8)
        doomed = audit.outcomes[0]
        broken = crawl.SiteAudit(
            plan=audit.plan,
            outcomes=(
                crawl.PageOutcome(
                    url=doomed.url, pattern=doomed.pattern, result=None,
                    error="fetch_failed: 503",
                ),
            )
            + audit.outcomes[1:],
        )
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=broken
            )
            run = session.scalars(select(Run).where(Run.kind == "site")).one()
            assert run.status == "done", "one bad page must not void the run"
            assert "1 of" in (run.error or "")
            assert doomed.url in run.error

    def test_a_run_where_everything_failed_is_a_failure(self, org):
        """Silence must not read as a clean bill of health."""
        audit = _audit("https://a.example.in", budget=4)
        all_failed = crawl.SiteAudit(
            plan=audit.plan,
            outcomes=tuple(
                crawl.PageOutcome(
                    url=o.url, pattern=o.pattern, result=None, error="fetch_failed: 503"
                )
                for o in audit.outcomes
            ),
        )
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=all_failed
            )
            run = session.scalars(select(Run).where(Run.kind == "site")).one()
        assert run.status == "failed"
        assert "every audited page failed" in run.error


class TestHistoryAcrossRuns:
    def test_a_second_identical_run_finds_nothing_new(self, org):
        audit = _audit("https://a.example.in", budget=100)
        with tenant_session(org["org_id"]) as session:
            first = repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit
            )
        with tenant_session(org["org_id"]) as session:
            second = repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=_audit(
                    "https://a.example.in", budget=100
                )
            )

        assert first.new, "the first run establishes the baseline"
        assert not second.new
        assert not second.fixed
        assert len(second.still_open) == len(first.new)

    def test_growing_the_site_does_not_reset_finding_history(self, org):
        """The invariant behind keeping clusters out of the fingerprint.

        `/stocks/{slug}` covers 18 URLs on the first run and 24 on the second.
        If cluster identity leaked into a finding's fingerprint, every existing
        ticker finding would look fixed-and-new again. It must not.
        """
        with tenant_session(org["org_id"]) as session:
            first = repository.persist_site_audit(
                session,
                site_id=org["site_id"],
                site_audit=_audit("https://a.example.in", budget=100),
            )

        grown = list(fake_site.TICKERS) + [
            "adanienterprises", "bajajfinserv", "tatamotors",
            "kotakbank", "hindunilvr", "asianpaint",
        ]
        with tenant_session(org["org_id"]) as session:
            second = repository.persist_site_audit(
                session,
                site_id=org["site_id"],
                site_audit=_audit("https://a.example.in", budget=200, tickers=grown),
            )
            # Of THIS run. `record_patterns` writes a row per run, so after
            # two runs there are two rows for `/stocks/{slug}` - 18 from the
            # first and 24 from the second - and an unordered select over both
            # keeps whichever Postgres happened to return last. That is what
            # this read used to do: it passed while the heap order followed
            # insertion and failed as soon as anything perturbed the layout.
            patterns = {
                r.pattern: r.urls_seen
                for r in repository.patterns_for_run(session, second.run_id)
            }

        assert not second.fixed, "existing findings must not be reported as fixed"
        assert second.new, "the new listings should produce new findings"
        assert len(second.still_open) == len(first.new)
        # The cluster did grow - so the test is really exercising the case.
        assert patterns["/stocks/{slug}"] == len(grown)

    def test_a_page_run_does_not_close_findings_on_other_pages(self, org):
        """A one-page run speaks for one page.

        `reconcile_state` closes anything the run did not see, which for a
        whole-site run is what lets a template fix close a URL shape (the test
        below). For a single page it would mean declaring every finding on
        every other URL fixed because this page did not mention them -
        inferring from what was not observed. `persist_audit` therefore passes
        the page it fetched as `covered`.

        Latent rather than live when it was found: nothing in the product
        persists a single-page audit yet, since `POST /audit` is stateless.
        It is guarded here so that whoever adds one does not have to rediscover
        this.
        """
        from app.findings import AuditResult, Finding as EngineFinding, fingerprint

        with tenant_session(org["org_id"]) as session:
            first = repository.persist_site_audit(
                session,
                site_id=org["site_id"],
                site_audit=_audit("https://a.example.in", budget=100),
            )
        assert first.new, "the site run should have found things"

        # One page, clean, and not one the site run had findings on.
        url = "https://a.example.in/about"
        with tenant_session(org["org_id"]) as session:
            delta = repository.persist_audit(
                session,
                site_id=org["site_id"],
                result=AuditResult(
                    url=url,
                    final_url=url,
                    status_code=200,
                    findings=[],
                    facts={},
                    checks_run=1,
                ),
            )
            url_of = {
                f.fingerprint: f.url
                for f in session.scalars(select(FindingState)).all()
            }

        # Not "nothing closed" - `/about` is a page of the fixture site and the
        # site run did find things on it, so a clean re-audit of that page
        # closing them is exactly right. The invariant is narrower and the one
        # that matters: everything this run closed is on the page it fetched.
        assert delta.fixed, "the clean re-audit should have closed this page"
        assert {url_of[fp] for fp in delta.fixed} == {url}
        elsewhere = {fp for fp in first.new if url_of.get(fp) != url}
        assert elsewhere, "the site run should have found things on other pages too"
        assert not (elsewhere & set(delta.fixed))

    def test_a_page_run_still_closes_what_it_did_look_at(self, org):
        """The other half: scoped is not the same as inert."""
        from app.findings import AuditResult, Finding as EngineFinding, fingerprint

        url = "https://a.example.in/about"
        fp = fingerprint("missing-meta-description", url, None)
        dirty = AuditResult(
            url=url,
            final_url=url,
            status_code=200,
            findings=[
                EngineFinding(
                    check_id="missing-meta-description",
                    severity="medium",
                    message="No meta description.",
                    url=url,
                    evidence=None,
                    count=None,
                    is_heuristic=False,
                    source="engine",
                    fingerprint=fp,
                )
            ],
            facts={},
            checks_run=1,
        )
        clean = AuditResult(
            url=url, final_url=url, status_code=200, findings=[],
            facts={}, checks_run=1,
        )

        with tenant_session(org["org_id"]) as session:
            repository.persist_audit(session, site_id=org["site_id"], result=dirty)
        with tenant_session(org["org_id"]) as session:
            delta = repository.persist_audit(
                session, site_id=org["site_id"], result=clean
            )
        assert fp in delta.fixed

    def test_fixing_the_template_clears_findings_for_the_whole_shape(self, org):
        """Fix the template once, and the shape's findings close."""
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session,
                site_id=org["site_id"],
                site_audit=_audit("https://a.example.in", budget=100),
            )
            before = {
                f.fingerprint
                for f in session.scalars(
                    select(FindingRow).where(
                        FindingRow.check_id == "missing-meta-description"
                    )
                ).all()
            }
        assert before, "the fixture's ticker template lacks a meta description"

        audit = _audit("https://a.example.in", budget=100)
        patched = crawl.SiteAudit(
            plan=audit.plan,
            outcomes=tuple(
                crawl.PageOutcome(
                    url=o.url,
                    pattern=o.pattern,
                    result=_without_check(o.result, "missing-meta-description"),
                )
                for o in audit.outcomes
            ),
        )
        with tenant_session(org["org_id"]) as session:
            delta = repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=patched
            )

        assert before <= set(delta.fixed), "every page of the shape should close"


def _without_check(result, check_id: str):
    """The same audit result with one check's findings removed."""
    from dataclasses import replace

    return replace(
        result, findings=[f for f in result.findings if f.check_id != check_id]
    )


class TestTheClockIsAnArgument:
    """A run's timestamps come from the caller's clock, not the wall clock.

    The digest derives its window from the scheduler's clock and then asks
    which findings were first seen inside it. If persistence stamped
    `datetime.now()` instead, a run could write findings that fall outside the
    window of the very run that found them: one week reports nothing and the
    next reports everything as new. That failure is invisible until the two
    clocks drift apart, so it is pinned here.
    """

    MOMENT = dt.datetime(2026, 6, 1, 3, 0, tzinfo=dt.timezone.utc)

    def test_the_run_is_stamped_with_the_given_clock(self, org):
        audit = _audit("https://a.example.in", budget=6)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit, now=self.MOMENT
            )
            run = session.scalars(select(Run)).one()
            assert run.started_at.replace(tzinfo=dt.timezone.utc) == self.MOMENT
            assert run.finished_at.replace(tzinfo=dt.timezone.utc) == self.MOMENT

    def test_finding_state_is_stamped_with_the_given_clock(self, org):
        audit = _audit("https://a.example.in", budget=6)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit, now=self.MOMENT
            )
            states = session.scalars(select(FindingState)).all()
            assert states
            for state in states:
                assert state.first_seen_at.replace(tzinfo=dt.timezone.utc) == self.MOMENT
                assert state.last_seen_at.replace(tzinfo=dt.timezone.utc) == self.MOMENT

    def test_a_later_run_moves_last_seen_but_not_first_seen(self, org):
        audit = _audit("https://a.example.in", budget=6)
        later = self.MOMENT + dt.timedelta(days=7)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit, now=self.MOMENT
            )
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit, now=later
            )
            state = session.scalars(select(FindingState)).first()
        assert state.first_seen_at.replace(tzinfo=dt.timezone.utc) == self.MOMENT
        assert state.last_seen_at.replace(tzinfo=dt.timezone.utc) == later

    def test_the_wall_clock_is_still_the_default(self, org):
        """Nothing is forced to pass a clock; the API handler does not have one."""
        before = dt.datetime.now(dt.timezone.utc)
        audit = _audit("https://a.example.in", budget=6)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit
            )
            run = session.scalars(select(Run)).one()
        assert run.started_at.replace(tzinfo=dt.timezone.utc) >= before
