"""Creating a tenant: what is validated, what is written, what is not.

The claims worth testing here are the ones that would otherwise be true only
by habit:

* a bad argument leaves no rows at all,
* provisioning cannot verify a site, however privileged it is,
* a site goes in through the ordinary repository function, so the plan's site
  cap applies to the first tenant exactly as to the hundredth,
* a default per-run budget cannot spend the whole month in one run.
"""

from __future__ import annotations

import datetime as dt

import pytest

from app import metering, provisioning, repository, scheduler
from app.db import admin_session, tenant_session
from app.models import Org, Site, User

NOW = dt.datetime(2026, 12, 9, 3, 30, tzinfo=dt.timezone.utc)


def _provision(**kwargs):
    args = {
        "name": "FundLens",
        "owner_email": "owner@fundlens.example.in",
        "plan": "starter",
        "origins": ("https://fundlens.example.in",),
        "now": NOW,
    }
    args.update(kwargs)
    return provisioning.provision_tenant(**args)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


class TestOriginNormalisation:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("https://fundlens.example.in", "https://fundlens.example.in"),
            ("https://FundLens.Example.IN/", "https://fundlens.example.in"),
            ("  http://staging.example.in:8080  ", "http://staging.example.in:8080"),
        ],
    )
    def test_it_normalises(self, raw, expected):
        assert provisioning.normalise_origin(raw) == expected

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "   ",
            "fundlens.example.in",
            "ftp://fundlens.example.in",
            "https://",
            "https://fundlens.example.in/blog",
            "https://fundlens.example.in?utm=x",
            "https://user:pass@fundlens.example.in",
        ],
    )
    def test_it_refuses_rather_than_guesses(self, raw):
        with pytest.raises(provisioning.ProvisioningError):
            provisioning.normalise_origin(raw)

    def test_a_missing_scheme_is_told_what_to_write(self, clean_db):
        with pytest.raises(provisioning.ProvisioningError) as exc:
            provisioning.normalise_origin("fundlens.example.in")
        assert "https://fundlens.example.in" in str(exc.value)


class TestBudgetDefaults:
    @pytest.mark.parametrize("plan_name", sorted(metering.PLANS))
    @pytest.mark.parametrize("cadence", ("daily", "weekly"))
    def test_a_default_budget_cannot_spend_the_month_in_one_run(self, plan_name, cadence):
        plan = metering.plan_for(plan_name)
        budget = provisioning.default_pages_budget(plan, cadence=cadence, sites=1)
        runs = provisioning.RUNS_PER_MONTH[cadence]
        assert budget >= 1
        assert budget * runs <= plan.pages_per_month

    def test_more_sites_means_a_smaller_share_each(self):
        plan = metering.plan_for("growth")
        one = provisioning.default_pages_budget(plan, cadence="weekly", sites=1)
        four = provisioning.default_pages_budget(plan, cadence="weekly", sites=4)
        assert four < one
        assert four * 4 * provisioning.RUNS_PER_MONTH["weekly"] <= plan.pages_per_month

    def test_it_never_exceeds_the_hard_crawl_ceiling(self):
        from app import crawl

        plan = metering.Plan(
            name="huge",
            price_micros=0,
            pages_per_month=10_000_000,
            sites=1,
            overage_micros_per_page=None,
        )
        assert (
            provisioning.default_pages_budget(plan, cadence="weekly", sites=1)
            == crawl.MAX_AUDIT_PAGES
        )


class TestNothingIsWrittenOnABadArgument:
    @pytest.mark.parametrize(
        "kwargs,error",
        [
            ({"name": "  "}, provisioning.ProvisioningError),
            ({"owner_email": "nope"}, provisioning.ProvisioningError),
            ({"plan": "unlimited"}, metering.UnknownPlan),
            ({"cadence": "hourly"}, provisioning.ProvisioningError),
            ({"run_weekday": 9}, provisioning.ProvisioningError),
            ({"run_hour": 24}, provisioning.ProvisioningError),
            ({"pages_budget": 0}, provisioning.ProvisioningError),
            ({"vertical": " "}, provisioning.ProvisioningError),
            ({"origins": ("not-a-url",)}, provisioning.ProvisioningError),
            (
                {"origins": ("https://a.example.in", "https://a.example.in")},
                provisioning.ProvisioningError,
            ),
        ],
    )
    def test_it_refuses_before_the_first_row(self, clean_db, kwargs, error):
        with pytest.raises(error):
            _provision(**kwargs)
        assert provisioning.tenant_count() == 0

    def test_too_many_sites_for_the_plan_is_refused_up_front(self, clean_db):
        with pytest.raises(metering.CapExceeded) as exc:
            _provision(
                plan="trial",
                origins=("https://one.example.in", "https://two.example.in"),
            )
        # Told before one site is created rather than after the first: an
        # operator asking for two should not have to undo one.
        assert exc.value.decision.limit == 1
        assert provisioning.tenant_count() == 0


# ---------------------------------------------------------------------------
# What gets written
# ---------------------------------------------------------------------------


class TestProvisioning:
    def test_it_creates_an_org_an_owner_and_a_site(self, clean_db):
        tenant = _provision()
        assert tenant.name == "FundLens"
        assert tenant.plan == "starter"
        assert len(tenant.sites) == 1

        with admin_session() as session:
            org = session.get(Org, tenant.org_id)
            user = session.get(User, tenant.owner_id)
            assert org.plan == "starter"
            assert user.email == "owner@fundlens.example.in"
            assert user.role == "owner"
            assert user.org_id == tenant.org_id

    def test_nothing_is_verified_and_there_is_no_way_to_ask_for_it(self, clean_db):
        tenant = _provision()
        with admin_session() as session:
            site = session.get(Site, tenant.sites[0].site_id)
            assert site.verified_at is None
            assert not site.is_verified
        # The absence of the argument is the invariant: a flag here would make
        # the ownership gate optional for whoever runs provisioning.
        import inspect

        params = inspect.signature(provisioning.provision_tenant).parameters
        assert not any("verif" in name for name in params)

    def test_a_new_tenant_is_scheduled_and_not_immediately_due(self, clean_db):
        tenant = _provision(cadence="weekly", run_weekday=0, run_hour=3)
        with admin_session() as session:
            site = session.get(Site, tenant.sites[0].site_id)
            assert site.cadence == "weekly"
            assert site.next_run_at == scheduler.next_run_after(site, now=NOW)
            assert site.next_run_at > NOW

    def test_cadence_off_leaves_nothing_due(self, clean_db):
        tenant = _provision(cadence="off")
        with admin_session() as session:
            assert session.get(Site, tenant.sites[0].site_id).next_run_at is None

    def test_each_site_gets_its_own_token(self, clean_db):
        tenant = _provision(
            plan="growth",
            origins=("https://one.example.in", "https://two.example.in"),
        )
        tokens = {site.verify_token for site in tenant.sites}
        assert len(tokens) == 2
        assert all(tokens)

    def test_the_budget_is_defaulted_from_the_plan(self, clean_db):
        tenant = _provision(plan="starter", cadence="weekly")
        expected = provisioning.default_pages_budget(
            metering.plan_for("starter"), cadence="weekly", sites=1
        )
        assert tenant.sites[0].pages_budget == expected

    def test_an_explicit_budget_wins(self, clean_db):
        tenant = _provision(pages_budget=7)
        assert tenant.sites[0].pages_budget == 7

    def test_an_org_with_no_sites_is_allowed(self, clean_db):
        """A customer who has signed up and not added a site yet."""
        tenant = _provision(origins=())
        assert tenant.sites == ()
        assert provisioning.tenant_count() == 1

    def test_a_second_tenant_is_just_another_row(self, clean_db):
        first = _provision()
        second = _provision(
            name="AltStock",
            owner_email="owner@altstock.example.in",
            plan="growth",
            origins=("https://altstock.example.in",),
        )
        assert first.org_id != second.org_id
        assert provisioning.tenant_count() == 2
        with tenant_session(second.org_id) as session:
            assert repository.site_count(session) == 1

    def test_one_email_cannot_own_two_orgs(self, clean_db):
        _provision()
        with pytest.raises(provisioning.ProvisioningError) as exc:
            _provision(name="Someone else", origins=("https://other.example.in",))
        assert "already has an account" in str(exc.value)
        assert provisioning.tenant_count() == 1

    def test_the_email_is_normalised_before_it_is_stored(self, clean_db):
        tenant = _provision(owner_email="  Owner@FundLens.Example.IN ")
        assert tenant.owner_email == "owner@fundlens.example.in"

    def test_a_failure_part_way_through_leaves_no_half_tenant(self, clean_db, monkeypatch):
        def boom(*args, **kwargs):
            raise RuntimeError("the site step failed")

        monkeypatch.setattr(repository, "add_site", boom)
        with pytest.raises(RuntimeError):
            _provision()
        # An org with an owner and no sites would look like a product bug to
        # whoever found it next, and a retried command would make another.
        assert provisioning.tenant_count() == 0
        with admin_session() as session:
            assert session.query(User).count() == 0


class TestTheWelcomeText:
    def test_it_says_what_to_publish_and_that_nothing_runs_yet(self, clean_db):
        tenant = _provision()
        text = tenant.render_welcome()
        assert "fundlens.example.in" in text
        assert tenant.sites[0].verify_token in text
        assert "TXT" in text
        assert "No site is verified" in text
        assert "starter" in text

    def test_it_quotes_the_plans_allowance(self, clean_db):
        tenant = _provision(plan="growth")
        text = tenant.render_welcome()
        assert "5,000" in text
        assert "10 site(s)" in text


# ---------------------------------------------------------------------------
# Looking at tenants
# ---------------------------------------------------------------------------


class TestSummaries:
    def test_a_summary_reports_the_site_state_and_the_allowance(self, clean_db):
        tenant = _provision()
        summary = provisioning.tenant_summary(tenant.org_id, now=NOW)
        assert summary["name"] == "FundLens"
        assert summary["allowance"]["pages_per_month"] == 1_000
        assert summary["allowance"]["pages_used"] == 0
        assert summary["sites"][0]["verified"] is False
        assert summary["sites"][0]["origin"] == "https://fundlens.example.in"

    def test_usage_shows_up_in_the_summary(self, clean_db):
        tenant = _provision()
        with tenant_session(tenant.org_id) as session:
            repository.record_usage(
                session,
                kind="page_audited",
                quantity=12,
                site_id=tenant.sites[0].site_id,
                now=NOW,
            )
        summary = provisioning.tenant_summary(tenant.org_id, now=NOW)
        assert summary["allowance"]["pages_used"] == 12

    def test_a_misconfigured_plan_is_reported_not_raised(self, clean_db):
        tenant = _provision()
        with admin_session() as session:
            session.get(Org, tenant.org_id).plan = "bespoke"
        summary = provisioning.tenant_summary(tenant.org_id, now=NOW)
        # An operator listing tenants to find the broken one must not be
        # stopped by the broken one.
        assert "error" in summary["allowance"]

    def test_listing_is_ordered_and_covers_every_tenant(self, clean_db):
        first = _provision()
        second = _provision(
            name="AltStock",
            owner_email="owner@altstock.example.in",
            origins=("https://altstock.example.in",),
        )
        names = [t["name"] for t in provisioning.list_tenants(now=NOW)]
        assert names == ["FundLens", "AltStock"]
        assert {t["org_id"] for t in provisioning.list_tenants(now=NOW)} == {
            str(first.org_id),
            str(second.org_id),
        }

    def test_an_unknown_org_is_a_lookup_error(self, clean_db):
        import uuid

        with pytest.raises(LookupError):
            provisioning.tenant_summary(uuid.uuid4(), now=NOW)


# ---------------------------------------------------------------------------
# The CLI
# ---------------------------------------------------------------------------


class TestTheCli:
    def test_it_creates_a_tenant_and_prints_the_instructions(self, clean_db, capsys):
        code = provisioning.main(
            [
                "--name",
                "FundLens",
                "--owner",
                "owner@fundlens.example.in",
                "--plan",
                "starter",
                "--site",
                "https://fundlens.example.in",
            ]
        )
        assert code == 0
        out = capsys.readouterr().out
        assert "fundlens.example.in" in out
        assert "No site is verified" in out
        assert provisioning.tenant_count() == 1

    def test_json_output_is_machine_readable(self, clean_db, capsys):
        import json

        code = provisioning.main(
            [
                "--name",
                "FundLens",
                "--owner",
                "owner@fundlens.example.in",
                "--site",
                "https://fundlens.example.in",
                "--json",
            ]
        )
        assert code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["plan"] == metering.DEFAULT_PLAN
        assert payload["sites"][0]["verified"] is False

    def test_a_bad_address_is_one_line_not_a_traceback(self, clean_db, capsys):
        code = provisioning.main(
            ["--name", "X", "--owner", "x@example.in", "--site", "fundlens.example.in"]
        )
        assert code == 2
        captured = capsys.readouterr()
        assert captured.err.startswith("error: ")
        assert "Traceback" not in captured.err
        assert provisioning.tenant_count() == 0

    def test_too_many_sites_is_also_one_line(self, clean_db, capsys):
        code = provisioning.main(
            [
                "--name",
                "X",
                "--owner",
                "x@example.in",
                "--plan",
                "trial",
                "--site",
                "https://one.example.in",
                "--site",
                "https://two.example.in",
            ]
        )
        assert code == 2
        assert "error: " in capsys.readouterr().err

    def test_listing_an_empty_install_says_so(self, clean_db, capsys):
        assert provisioning.main(["--list"]) == 0
        assert "no tenants" in capsys.readouterr().out

    def test_listing_shows_unverified_sites_prominently(self, clean_db, capsys):
        _provision()
        assert provisioning.main(["--list"]) == 0
        out = capsys.readouterr().out
        assert "UNVERIFIED" in out
        assert "FundLens" in out

    def test_name_and_owner_are_required(self, clean_db):
        with pytest.raises(SystemExit):
            provisioning.main(["--site", "https://fundlens.example.in"])
