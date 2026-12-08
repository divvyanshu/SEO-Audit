"""Whole-site planning: inventory, clustering, budget, and honest counts."""

from __future__ import annotations

from urllib.parse import urlsplit

import pytest

import fake_site
from app import crawl
from app.audit import audit_html
from app.engine_loader import URLSafetyError


def _auditor(url: str):
    """Audit a fake-site page offline, through the real check pipeline."""
    html = fake_site.html_for(urlsplit(url).path)
    assert html is not None, f"fake site has no page at {url}"
    return audit_html(html, url)


class TestDiscovery:
    def test_sitemap_yields_a_complete_inventory_from_few_fetches(self):
        """The cost claim, made testable: plan a 40-page site in ~6 requests."""
        fetcher = fake_site.make_fetcher()
        inventory = crawl.discover(
            fake_site.auth_for(fake_site.ORIGIN), discovery_budget=3, fetcher=fetcher
        )

        assert inventory.complete is True
        assert set(inventory.urls) == set(fake_site.all_urls())
        assert inventory.size == len(fake_site.all_urls())
        # Far fewer requests than the site has pages: robots, sitemap, and the
        # handful of pages the discovery budget allowed.
        assert len(fetcher.requested) < 10
        assert inventory.pages_fetched <= 3

    def test_without_a_sitemap_counts_are_flagged_as_lower_bounds(self):
        fetcher = fake_site.make_fetcher(with_sitemap=False)
        inventory = crawl.discover(
            fake_site.auth_for(fake_site.ORIGIN), discovery_budget=5, fetcher=fetcher
        )
        assert inventory.complete is False
        assert inventory.size <= 5
        assert any("lower bound" in note for note in inventory.notes)

    def test_robots_disallow_blocks_the_crawl(self):
        fetcher = fake_site.make_fetcher(robots_body="User-agent: *\nDisallow: /\n")
        inventory = crawl.discover(
            fake_site.auth_for(fake_site.ORIGIN), discovery_budget=5, fetcher=fetcher
        )
        # Nothing was crawled, and the reason is recorded rather than silently
        # looking like an empty site.
        assert inventory.size == 0
        assert any("disallow" in n.lower() for n in inventory.notes)

    def test_unreadable_robots_is_a_blocked_crawl_not_an_empty_site(self):
        """RFC 9309: an unreadable robots.txt means assume complete disallow."""

        def broken(url: str) -> dict:
            if urlsplit(url).path == "/robots.txt":
                return {"status": 500, "headers": {}, "body": b"", "url": url}
            return {
                "status": 200,
                "headers": {"Content-Type": "text/html"},
                "body": b"<html></html>",
                "url": url,
            }

        with pytest.raises(crawl.CrawlBlocked) as caught:
            crawl.discover(fake_site.auth_for(fake_site.ORIGIN), fetcher=broken)
        assert "blocked crawl, not an empty site" in str(caught.value)

    def test_refuses_a_non_public_origin(self):
        """SSRF guard applies to crawling, not just single-page audits."""
        for origin in ("http://127.0.0.1/", "http://169.254.169.254/", "http://10.0.0.1/"):
            with pytest.raises(URLSafetyError):
                crawl.discover(fake_site.auth_for(origin), fetcher=fake_site.make_fetcher())


class TestPlanning:
    def _plan(self, budget: int, **kw):
        return crawl.plan_site(
            fake_site.auth_for(fake_site.ORIGIN),
            budget=budget,
            discovery_budget=3,
            fetcher=fake_site.make_fetcher(),
            **kw,
        )

    def test_templates_are_found(self):
        plan = self._plan(budget=10)
        patterns = {c.pattern for c in plan.clusters}
        assert "/stocks/{slug}" in patterns
        assert "/stocks/{slug}/financials" in patterns

    def test_audits_far_fewer_pages_than_the_site_has(self):
        plan = self._plan(budget=10)
        assert len(plan.pages_to_audit()) <= 10
        assert plan.inventory.size > 30

    def test_budget_is_hard_capped(self):
        plan = self._plan(budget=10_000)
        assert plan.budget == crawl.MAX_AUDIT_PAGES
        assert len(plan.pages_to_audit()) <= crawl.MAX_AUDIT_PAGES

    def test_replanning_does_not_crawl_again(self):
        fetcher = fake_site.make_fetcher()
        first = crawl.plan_site(
            fake_site.auth_for(fake_site.ORIGIN),
            budget=5,
            discovery_budget=3,
            fetcher=fetcher,
        )
        before = len(fetcher.requested)
        second = crawl.plan_site(
            fake_site.auth_for(fake_site.ORIGIN), budget=20, inventory=first.inventory
        )
        assert len(fetcher.requested) == before
        assert len(second.pages_to_audit()) > len(first.pages_to_audit())

    def test_pattern_of_maps_every_planned_page(self):
        plan = self._plan(budget=12)
        for url in plan.pages_to_audit():
            assert plan.pattern_of(url) is not None

    def test_pattern_of_is_none_for_an_unknown_url(self):
        plan = self._plan(budget=5)
        assert plan.pattern_of("https://altstock.example.in/not-a-page") is None


class TestSiteAudit:
    def _audit(self, budget: int = 12):
        plan = crawl.plan_site(
            fake_site.auth_for(fake_site.ORIGIN),
            budget=budget,
            discovery_budget=3,
            fetcher=fake_site.make_fetcher(),
        )
        return crawl.audit_site(plan, auditor=_auditor)

    def test_findings_are_grouped_by_pattern(self):
        """The milestone's deliverable: one row per shape, not per page."""
        grouped = self._audit().findings_by_pattern()
        assert "/stocks/{slug}" in grouped
        assert grouped["/stocks/{slug}"], "ticker template should have findings"

    def test_the_template_defect_is_reported_once_per_shape(self):
        """Every ticker page lacks a meta description; that is ONE row."""
        audit = self._audit()
        rows = {r["pattern"]: r for r in audit.pattern_rollup()}
        ticker = rows["/stocks/{slug}"]
        assert "missing-meta-description" in ticker["check_ids"]
        assert ticker["urls_seen"] == len(fake_site.TICKERS)
        assert ticker["urls_audited"] < ticker["urls_seen"]
        assert ticker["extrapolated"] is True

    def test_fully_audited_patterns_are_not_marked_extrapolated(self):
        audit = self._audit(budget=100)
        rows = {r["pattern"]: r for r in audit.pattern_rollup()}
        assert rows["/about"]["extrapolated"] is False

    def test_counts_are_not_lower_bounds_when_the_sitemap_was_complete(self):
        for row in self._audit().pattern_rollup():
            assert row["count_is_lower_bound"] is False

    def test_rollup_carries_a_representative_to_look_at(self):
        for row in self._audit().pattern_rollup():
            assert row["representative"].startswith(fake_site.ORIGIN)

    def test_one_bad_page_does_not_lose_the_rest(self):
        plan = crawl.plan_site(
            fake_site.auth_for(fake_site.ORIGIN),
            budget=12,
            discovery_budget=3,
            fetcher=fake_site.make_fetcher(),
        )
        doomed = plan.pages_to_audit()[0]

        def flaky(url: str):
            if url == doomed:
                from app.audit import AuditError

                raise AuditError("fetch_failed", kind="fetch_failed")
            return _auditor(url)

        audit = crawl.audit_site(plan, auditor=flaky)
        assert len(audit.failures) == 1
        assert audit.failures[0].url == doomed
        assert audit.failures[0].error.startswith("fetch_failed")
        assert len(audit.results) == len(plan.pages_to_audit()) - 1

    def test_crawl_and_audit_runs_end_to_end(self):
        audit = crawl.crawl_and_audit(
            fake_site.auth_for(fake_site.ORIGIN),
            budget=8,
            discovery_budget=3,
            fetcher=fake_site.make_fetcher(),
            auditor=_auditor,
        )
        assert audit.results
        assert audit.pattern_rollup()
