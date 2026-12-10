"""Two tenants, two site shapes, one pass, no code that knows either of them.

This is milestone 10's claim under test. The two tenants differ in everything
the product could have been quietly tuned to: plan, cadence, page budget,
vertical label, URL shapes, markup idioms, whether a sitemap exists, and which
checks their pages trip. They go through the same provisioning command, the
same verification gate and the same worker pass, and nothing in `app/` or
`engine_ext/` contains either of their names.

The milestone found one real defect, pinned in `test_vertical_checks.py`: the
page-kind classifier matched body hints as substrings, so the fund site's
analysis pages - whose prose discusses *market capitalisation* - were read as
quote pages and exempted from the byline and date checks. That is exactly the
class of bug a second site shape exists to find, and it was invisible while
every test page came from one site.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import fake_fund_site
import fake_site
import pytest

from app import metering, provisioning, repository, runner, verification, worker
from app.db import admin_session, tenant_session
from app.models import Finding, Proposal, Site, UsageEvent

NOW = dt.datetime(2026, 12, 9, 3, 30, tzinfo=dt.timezone.utc)

STOCK_ORIGIN = fake_site.ORIGIN
FUND_ORIGIN = fake_fund_site.ORIGIN

APP_DIRS = (
    Path(__file__).resolve().parent.parent / "app",
    Path(__file__).resolve().parent.parent / "engine_ext",
)


# ---------------------------------------------------------------------------
# One IO seam for both sites, routed by origin - which is all production does.
# ---------------------------------------------------------------------------


def _dispatching_fetcher():
    stock = fake_site.make_fetcher(with_sitemap=True)
    fund = fake_fund_site.make_fetcher()

    def fetcher(url: str) -> dict:
        if url.startswith(FUND_ORIGIN):
            return fund(url)
        return stock(url)

    fetcher.stock = stock  # type: ignore[attr-defined]
    fetcher.fund = fund  # type: ignore[attr-defined]
    return fetcher


def _dispatching_auditor():
    stock = fake_site.auditor_for(STOCK_ORIGIN)
    fund = fake_fund_site.auditor_for(FUND_ORIGIN)

    def auditor(url: str):
        return fund(url) if url.startswith(FUND_ORIGIN) else stock(url)

    return auditor


def _lookup_for(tokens: dict[str, str]):
    """A TXT resolver over {host: token}, for the real dns_txt check."""

    def lookup(name: str) -> list[str]:
        token = tokens.get(name)
        if token is None:
            raise LookupError(f"no TXT records for {name}")
        return [verification.txt_record_value(token)]

    return lookup


class Sender:
    def __init__(self):
        self.sent: list[dict] = []

    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        self.sent.append({"to": list(to), "subject": subject, "text": text})
        return f"msg_{len(self.sent)}"


@pytest.fixture
def two_tenants(clean_db):
    """Both customers, provisioned through the command an operator would run."""
    stock = provisioning.provision_tenant(
        name="Tenant One",
        owner_email="owner@one.example.in",
        plan="starter",
        origins=(STOCK_ORIGIN,),
        vertical="finance_in",
        cadence="weekly",
        run_hour=3,
        now=NOW,
    )
    fund = provisioning.provision_tenant(
        name="Tenant Two",
        owner_email="owner@two.example.in",
        plan="growth",
        origins=(FUND_ORIGIN,),
        # A different label, to show the column selects nothing today.
        vertical="fund_distribution_in",
        cadence="daily",
        run_hour=5,
        pages_budget=12,
        now=NOW,
    )

    # Verify both through the real gate, with a TXT resolver standing in for DNS.
    for tenant in (stock, fund):
        credential = tenant.sites[0]
        host = credential.origin.split("//")[-1]
        lookup = _lookup_for({host: credential.verify_token})
        with tenant_session(tenant.org_id) as session:
            result = runner.verify_site(
                session, credential.site_id, method="dns_txt", lookup=lookup
            )
            assert result.ok, result.detail

    # Make both due. Provisioning schedules the next real slot, which is in the
    # future by design; a test that wants a pass has to bring it forward.
    with admin_session() as session:
        for tenant in (stock, fund):
            session.get(Site, tenant.sites[0].site_id).next_run_at = NOW - dt.timedelta(
                hours=1
            )

    return {"stock": stock, "fund": fund}


@pytest.fixture
def after_one_pass(two_tenants):
    sender = Sender()
    report = worker.run_pass(
        now=NOW,
        sender=sender,
        fetcher=_dispatching_fetcher(),
        auditor=_dispatching_auditor(),
        use_search_console=False,
    )
    return {"tenants": two_tenants, "report": report, "sender": sender}


# ---------------------------------------------------------------------------
# The pass
# ---------------------------------------------------------------------------


class TestOnePassTwoTenants:
    def test_both_tenants_were_audited_in_one_pass(self, after_one_pass):
        report = after_one_pass["report"]
        assert report.orgs == 2
        assert report.errors == []
        assert report.summary()["audited"] == 2
        assert report.summary()["site_failures"] == 0

    def test_each_tenant_has_its_own_run_with_its_own_budget(self, after_one_pass):
        tenants = after_one_pass["tenants"]
        with tenant_session(tenants["stock"].org_id) as session:
            stock_run = repository.last_run(session, tenants["stock"].sites[0].site_id)
            assert stock_run.status == "done"
            assert stock_run.kind == "site"
        with tenant_session(tenants["fund"].org_id) as session:
            fund_run = repository.last_run(session, tenants["fund"].sites[0].site_id)
            assert fund_run.status == "done"
            # The budget the operator asked for, not a shared default.
            assert fund_run.pages_budget == 12
        assert stock_run.pages_budget != fund_run.pages_budget

    def test_each_tenant_got_findings_from_its_own_pages(self, after_one_pass):
        tenants = after_one_pass["tenants"]
        for key, origin, other in (
            ("stock", STOCK_ORIGIN, FUND_ORIGIN),
            ("fund", FUND_ORIGIN, STOCK_ORIGIN),
        ):
            with tenant_session(tenants[key].org_id) as session:
                urls = {f.url for f in session.query(Finding).all()}
            assert urls
            assert all(u.startswith(origin) for u in urls)
            assert not any(u.startswith(other) for u in urls)

    def test_each_tenant_got_proposals_for_its_own_pages(self, after_one_pass):
        tenants = after_one_pass["tenants"]
        for key, origin in (("stock", STOCK_ORIGIN), ("fund", FUND_ORIGIN)):
            with tenant_session(tenants[key].org_id) as session:
                rows = session.query(Proposal).all()
            assert rows
            assert all(row.url.startswith(origin) for row in rows)
            assert all(row.status == "draft" for row in rows)

    def test_each_owner_was_emailed_about_their_own_site_only(self, after_one_pass):
        sent = after_one_pass["sender"].sent
        by_recipient = {tuple(m["to"]): m for m in sent}
        assert ("owner@one.example.in",) in by_recipient
        assert ("owner@two.example.in",) in by_recipient

        one = by_recipient[("owner@one.example.in",)]
        two = by_recipient[("owner@two.example.in",)]
        assert "fundlens" not in (one["subject"] + one["text"]).lower()
        assert "altstock" not in (two["subject"] + two["text"]).lower()


# ---------------------------------------------------------------------------
# The second site's shape
# ---------------------------------------------------------------------------


class TestTheSecondSitesShape:
    def _patterns(self, tenant):
        with tenant_session(tenant.org_id) as session:
            run = repository.last_run(session, tenant.sites[0].site_id)
            return repository.patterns_for_run(session, run.id)

    def test_the_clusters_are_the_second_sites_own_shapes(self, after_one_pass):
        patterns = {p.pattern for p in self._patterns(after_one_pass["tenants"]["fund"])}
        assert patterns
        # Its own three templates, discovered rather than configured.
        assert any("mutual-funds" in p for p in patterns)
        assert any("insights" in p for p in patterns)
        assert not any("stocks" in p for p in patterns)

    def test_the_first_sites_clusters_are_unchanged(self, after_one_pass):
        patterns = {p.pattern for p in self._patterns(after_one_pass["tenants"]["stock"])}
        assert any("stocks" in p for p in patterns)
        assert not any("mutual-funds" in p for p in patterns)

    def test_a_site_with_no_sitemap_reports_its_counts_as_a_lower_bound(
        self, after_one_pass
    ):
        fund = self._patterns(after_one_pass["tenants"]["fund"])
        stock = self._patterns(after_one_pass["tenants"]["stock"])
        # The fund site advertises no sitemap, so its inventory is incomplete
        # and every count it reports is a floor. The stock site has one.
        assert all(p.count_is_lower_bound for p in fund)
        assert not any(p.count_is_lower_bound for p in stock)

    def test_the_second_site_surfaces_checks_the_first_one_never_reaches(
        self, after_one_pass
    ):
        tenants = after_one_pass["tenants"]
        found = {}
        for key in ("stock", "fund"):
            with tenant_session(tenants[key].org_id) as session:
                found[key] = {f.check_id for f in session.query(Finding).all()}

        # Trust signals and compliance-adjacent flags need editorial and
        # advice-shaped pages, which the stock site does not have.
        only_fund = found["fund"] - found["stock"]
        assert "fin-no-author-attribution" in only_fund
        assert "fin-advice-without-disclaimer" in only_fund
        assert "fin-mutual-fund-risk-statement-missing" in only_fund
        # And the generic checks fire on both, from the same registry.
        assert "missing-canonical" in found["stock"] & found["fund"]

    def test_an_analysis_page_is_not_mistaken_for_a_quote_page(self, after_one_pass):
        """The defect this milestone found, asserted end to end.

        While body hints were matched as substrings, "market capitalisation"
        read as "market cap" and these pages were classified as quotes - so
        they were never asked for a byline, and were asked for instrument
        structured data instead.
        """
        tenants = after_one_pass["tenants"]
        with tenant_session(tenants["fund"].org_id) as session:
            rows = [
                f
                for f in session.query(Finding).all()
                if "/insights/" in f.url
            ]
        assert rows
        checks = {f.check_id for f in rows}
        assert "fin-instrument-without-structured-data" not in checks
        assert "fin-quote-without-as-of-timestamp" not in checks


# ---------------------------------------------------------------------------
# Metering, separately
# ---------------------------------------------------------------------------


class TestMeteringStaysSeparate:
    def test_each_tenant_is_metered_for_its_own_pages(self, after_one_pass):
        tenants = after_one_pass["tenants"]
        for key in ("stock", "fund"):
            with tenant_session(tenants[key].org_id) as session:
                usage = repository.usage_in_period(session, now=NOW)
                assert usage["site_run"] == 1
                assert usage["page_audited"] > 0
                assert usage["page_discovered"] > 0
                assert usage["email_sent"] == 1
                events = session.query(UsageEvent).all()
            assert {str(e.site_id) for e in events} == {
                str(tenants[key].sites[0].site_id)
            }

    def test_each_tenant_gets_its_own_plans_statement(self, after_one_pass):
        tenants = after_one_pass["tenants"]
        statements = {}
        for key in ("stock", "fund"):
            with tenant_session(tenants[key].org_id) as session:
                statements[key] = repository.statement_for_org(
                    session, tenants[key].org_id, now=NOW
                )
        assert statements["stock"].plan.name == "starter"
        assert statements["fund"].plan.name == "growth"
        assert (
            statements["stock"].total_micros
            == metering.plan_for("starter").price_micros
        )
        assert (
            statements["fund"].total_micros == metering.plan_for("growth").price_micros
        )
        assert "Tenant One" in statements["stock"].render()
        assert "Tenant Two" not in statements["stock"].render()


# ---------------------------------------------------------------------------
# No code knows either of them
# ---------------------------------------------------------------------------


class TestNoSpecialCasing:
    def _sources(self):
        for directory in APP_DIRS:
            for path in sorted(directory.rglob("*.py")):
                yield path, path.read_text(encoding="utf-8")

    @pytest.mark.parametrize(
        "needle",
        [
            # The two test tenants.
            "fundlens",
            "altstock.example.in",
            "one.example.in",
            "two.example.in",
            # The real first customer. The product must not know its name
            # either: tenant one is a row in a table, and the day it is not,
            # tenant two costs code.
            "altstock.in",
            "altstock",
        ],
    )
    def test_no_module_names_a_tenant(self, needle):
        offenders = [
            path.name for path, text in self._sources() if needle in text.lower()
        ]
        assert offenders == []

    def test_no_module_branches_on_an_org_or_a_site_id(self):
        """A tenant-specific branch is the thing this milestone rules out."""
        import re

        pattern = re.compile(
            r"(org_id|site_id|origin)\s*==\s*[\"']|"  # comparing to a literal
            r"uuid\.UUID\([\"']",  # a hardcoded id
        )
        offenders = [
            path.name for path, text in self._sources() if pattern.search(text)
        ]
        assert offenders == []

    def test_the_vertical_column_selects_nothing_today(self):
        """Stored and descriptive, not a switch - and said out loud.

        Both tenants carry different `vertical` labels and get the same checks.
        Gating the registry on it would be a seam with one real value, so it
        is not built; this test exists so nobody reads the column as behaviour
        it does not have.
        """
        from app.audit import audit_html

        html = fake_fund_site.html_for("/insights/unsigned-outlook")
        url = FUND_ORIGIN + "/insights/unsigned-outlook"
        first = audit_html(html, url)
        second = audit_html(html, url)
        assert {f.check_id for f in first.findings} == {
            f.check_id for f in second.findings
        }
        # The audit signature takes no vertical at all, which is the real
        # evidence: there is nothing to pass.
        import inspect

        assert "vertical" not in inspect.signature(audit_html).parameters

    def test_adding_the_second_tenant_needed_no_registry_change(self):
        """The vertical check registry is the same one tenant one uses."""
        import engine_ext

        assert engine_ext.registered_check_count() == 9
