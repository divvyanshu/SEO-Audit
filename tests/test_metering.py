"""The rate card, the cap arithmetic and the statement, with no database.

The invariants under test here are the ones a customer would notice:

* nothing in this codebase can charge anybody,
* money is integers all the way through, so a statement adds up exactly,
* a cap refuses before the work and says why, in numbers,
* `page_failed` is metered and never billed, because it produced nothing.
"""

from __future__ import annotations

import datetime as dt
import re
from decimal import Decimal
from pathlib import Path

import pytest

from app import metering
from app.models import Org

APP_DIR = Path(__file__).resolve().parent.parent / "app"


def _utc(*args: int) -> dt.datetime:
    return dt.datetime(*args, tzinfo=dt.timezone.utc)


# ---------------------------------------------------------------------------


class TestNothingCharges:
    """The milestone's central claim: a statement is produced, not a charge."""

    def test_no_payment_provider_is_imported_anywhere_in_the_app(self):
        providers = ("stripe", "razorpay", "payu", "paypal", "braintree", "adyen", "cashfree")
        offenders = []
        for path in APP_DIR.glob("*.py"):
            text = path.read_text(encoding="utf-8").lower()
            for provider in providers:
                if re.search(rf"\bimport\s+{provider}\b|\bfrom\s+{provider}\b", text):
                    offenders.append((path.name, provider))
        assert offenders == []

    def test_the_metering_module_has_no_charging_verb_in_its_api(self):
        forbidden = ("charge", "capture", "refund", "collect_payment", "debit")
        exported = [name.lower() for name in metering.__all__]
        assert [n for n in exported if any(verb in n for verb in forbidden)] == []

    def test_a_statement_says_nothing_has_been_charged(self):
        statement = metering.build_statement(
            org_name="Org A",
            plan=metering.plan_for("growth"),
            usage={"page_audited": 10},
            period_start=_utc(2026, 12, 1),
            period_end=_utc(2027, 1, 1),
        )
        rendered = statement.render()
        assert "no payment credential" in rendered
        assert "can be recomputed" in rendered


class TestTheRateCard:
    def test_every_plan_is_keyed_by_its_own_name(self):
        assert all(name == plan.name for name, plan in metering.PLANS.items())

    def test_the_default_plan_matches_the_org_model_default(self):
        # The model carries a literal default; drift between the two would
        # mean a new org landing on a plan that is not in the rate card.
        column_default = Org.__table__.c.plan.default.arg
        assert column_default == metering.DEFAULT_PLAN
        assert metering.DEFAULT_PLAN in metering.PLANS

    def test_an_unknown_plan_raises_rather_than_defaulting(self):
        with pytest.raises(metering.UnknownPlan) as exc:
            metering.plan_for("enterprise-handshake")
        # The message has to name the known plans: this surfaces in an
        # operator's log when one org is broken, and "unknown plan" alone
        # tells them nothing about what to set it to.
        assert "trial" in str(exc.value)

    def test_more_money_never_buys_less(self):
        ordered = sorted(metering.PLANS.values(), key=lambda p: p.price_micros)
        pages = [p.pages_per_month for p in ordered]
        sites = [p.sites for p in ordered]
        assert pages == sorted(pages)
        assert sites == sorted(sites)

    def test_prices_are_integers_in_micros(self):
        for plan in metering.PLANS.values():
            assert isinstance(plan.price_micros, int)
            assert isinstance(plan.pages_per_month, int)
            assert plan.overage_micros_per_page is None or isinstance(
                plan.overage_micros_per_page, int
            )

    def test_the_free_plan_is_a_cap_of_a_hundred_not_a_special_case(self):
        trial = metering.plan_for("trial")
        assert trial.price_micros == 0
        assert trial.pages_per_month > 0
        assert not trial.has_overage


class TestMoney:
    @pytest.mark.parametrize(
        "micros,expected",
        [
            (0, "\u20b90.00"),
            (1_000_000, "\u20b91.00"),
            (1_500_000, "\u20b91.50"),
            (2_900 * 1_000_000, "\u20b92,900.00"),
            (4_000, "\u20b90.004"),
            (10, "\u20b90.00001"),
            (-1_500_000, "-\u20b91.50"),
        ],
    )
    def test_format_is_exact(self, micros, expected):
        assert metering.format_micros(micros) == expected

    def test_a_statement_total_is_the_sum_of_its_lines_exactly(self):
        statement = metering.build_statement(
            org_name="Org A",
            plan=metering.plan_for("scale"),
            usage={"page_audited": 25_003, "page_discovered": 7},
            period_start=_utc(2026, 12, 1),
            period_end=_utc(2027, 1, 1),
        )
        assert statement.total_micros == sum(l.amount_micros for l in statement.lines)
        assert all(isinstance(l.amount_micros, int) for l in statement.lines)

    def test_a_tenth_of_a_paisa_does_not_disappear(self):
        # The arithmetic every float-based billing system gets wrong.
        assert metering.format_micros(3 * 100) == f"{metering.CURRENCY_SYMBOL}0.0003"


class TestPeriods:
    def test_a_period_is_the_calendar_month_in_utc(self):
        start, end = metering.period_bounds(_utc(2026, 12, 10, 5, 30))
        assert start == _utc(2026, 12, 1)
        assert end == _utc(2027, 1, 1)

    def test_december_rolls_the_year(self):
        _, end = metering.period_bounds(_utc(2026, 12, 31, 23, 59))
        assert end == _utc(2027, 1, 1)

    def test_the_end_is_exclusive_so_a_run_lands_in_one_period_only(self):
        boundary = _utc(2027, 1, 1)
        previous = metering.period_bounds(_utc(2026, 12, 15))
        current = metering.period_bounds(boundary)
        assert previous[1] == boundary == current[0]
        assert not (previous[0] <= boundary < previous[1])
        assert current[0] <= boundary < current[1]

    def test_a_naive_datetime_is_read_as_utc_rather_than_rejected(self):
        start, _ = metering.period_bounds(dt.datetime(2026, 12, 10, 5))
        assert start == _utc(2026, 12, 1)

    def test_the_label_is_the_month(self):
        assert metering.period_label(_utc(2026, 12, 1)) == "December 2026"


class TestPageCaps:
    def test_a_run_inside_the_allowance_is_untouched(self):
        d = metering.decide_pages(50, used=10, plan=metering.plan_for("starter"))
        assert d.allowed == 50
        assert not d.capped and not d.refused

    def test_a_run_is_trimmed_to_what_is_left(self):
        d = metering.decide_pages(50, used=80, plan=metering.plan_for("trial"))
        assert d.allowed == 20
        assert d.capped and not d.refused
        # The numbers that produced the answer are in the reason, because the
        # first question on seeing a short run is "out of how many".
        assert "20" in d.reason and "100" in d.reason

    def test_an_exhausted_allowance_refuses(self):
        d = metering.decide_pages(10, used=100, plan=metering.plan_for("trial"))
        assert d.allowed == 0
        assert d.refused and d.capped
        assert d.remaining == 0

    def test_overshooting_in_an_earlier_run_does_not_produce_a_negative_allowance(self):
        d = metering.decide_pages(10, used=125, plan=metering.plan_for("trial"))
        assert d.allowed == 0
        assert d.remaining == 0

    def test_an_exact_fit_is_not_reported_as_capped(self):
        d = metering.decide_pages(20, used=80, plan=metering.plan_for("trial"))
        assert d.allowed == 20
        assert not d.capped

    def test_an_overage_plan_never_trims_and_reports_the_excess(self):
        d = metering.decide_pages(300, used=4_900, plan=metering.plan_for("growth"))
        assert d.allowed == 300
        assert not d.capped and not d.refused
        assert d.overage == 200

    def test_a_negative_request_is_a_programming_error(self):
        with pytest.raises(ValueError):
            metering.decide_pages(-1, used=0, plan=metering.plan_for("trial"))

    def test_the_decision_summarises_itself_for_a_log(self):
        d = metering.decide_pages(50, used=80, plan=metering.plan_for("trial"))
        assert d.summary() == {
            "plan": "trial",
            "allowed": 20,
            "requested": 50,
            "used": 80,
            "limit": 100,
            "overage": 0,
            "capped": True,
            "refused": False,
        }


class TestSiteCaps:
    def test_room_for_another_site(self):
        d = metering.decide_sites(1, plan=metering.plan_for("starter"))
        assert d.allowed == 1 and not d.refused

    def test_at_the_limit_it_refuses_and_says_the_numbers(self):
        d = metering.decide_sites(3, plan=metering.plan_for("starter"))
        assert d.refused
        assert "3" in d.reason and "starter" in d.reason


class TestTheMeteredVocabulary:
    def test_the_page_kinds_and_the_informational_kinds_partition_the_whole(self):
        assert set(metering.BILLABLE_PAGE_KINDS) | set(metering.INFORMATIONAL_KINDS) == set(
            metering.METERED_KINDS
        )
        assert not set(metering.BILLABLE_PAGE_KINDS) & set(metering.INFORMATIONAL_KINDS)

    def test_every_kind_has_a_human_label(self):
        assert set(metering.HUMAN_KINDS) == set(metering.METERED_KINDS)

    def test_an_unknown_kind_is_refused(self):
        with pytest.raises(metering.UnknownKind):
            metering.check_kind("page_vibes")

    def test_a_failed_page_is_metered_but_not_billable(self):
        assert "page_failed" in metering.METERED_KINDS
        assert "page_failed" not in metering.BILLABLE_PAGE_KINDS
        assert metering.pages_used({"page_audited": 5, "page_failed": 9}) == 5


class TestStatements:
    def _statement(self, plan: str, usage: dict) -> metering.Statement:
        return metering.build_statement(
            org_name="Org A",
            plan=metering.plan_for(plan),
            usage=usage,
            period_start=_utc(2026, 12, 1),
            period_end=_utc(2027, 1, 1),
        )

    def test_a_free_plan_with_no_usage_owes_nothing_and_has_no_subscription_line(self):
        statement = self._statement("trial", {})
        assert statement.total_micros == 0
        assert not any("subscription" in line.label for line in statement.lines)

    def test_a_paid_plan_charges_the_subscription(self):
        statement = self._statement("starter", {"page_audited": 10})
        assert statement.total_micros == metering.plan_for("starter").price_micros

    def test_overage_is_priced_per_page_beyond_the_allowance(self):
        plan = metering.plan_for("growth")
        statement = self._statement("growth", {"page_audited": 5_200, "page_discovered": 100})
        over = 5_300 - plan.pages_per_month
        expected = plan.price_micros + over * (plan.overage_micros_per_page or 0)
        assert statement.total_micros == expected

    def test_a_hard_capped_plan_does_not_bill_the_services_own_overshoot(self):
        # `decide_pages` enforces at run granularity, so a period can end a
        # few pages over. Charging for that would be charging the customer for
        # our own slack.
        statement = self._statement("trial", {"page_audited": 112})
        assert statement.total_micros == 0
        line = next(l for l in statement.lines if "beyond" in l.label)
        assert line.quantity == Decimal(12)
        assert line.amount_micros == 0
        assert "hard-capped" in line.note

    def test_informational_kinds_appear_only_when_they_happened(self):
        quiet = self._statement("starter", {"page_audited": 1})
        assert not any("Emails" in line.label for line in quiet.lines)
        busy = self._statement("starter", {"page_audited": 1, "email_sent": 3})
        line = next(l for l in busy.lines if "Emails" in l.label)
        assert line.quantity == Decimal(3)
        assert line.amount_micros == 0

    def test_an_unknown_kind_in_the_usage_mapping_is_refused(self):
        with pytest.raises(metering.UnknownKind):
            self._statement("starter", {"pages": 10})

    def test_the_same_usage_always_renders_the_same_statement(self):
        usage = {"page_audited": 5_200, "email_sent": 4, "site_run": 4}
        assert self._statement("growth", usage).render() == self._statement(
            "growth", usage
        ).render()

    def test_the_rendered_statement_names_the_period_and_the_plan(self):
        rendered = self._statement("growth", {"page_audited": 10}).render()
        assert "December 2026" in rendered
        assert "growth" in rendered
        assert "2026-12-01" in rendered and "2026-12-31" in rendered


class TestTheUsageSummary:
    def test_it_says_what_is_left(self):
        text = metering.render_usage_summary(
            {"page_audited": 40, "page_discovered": 10}, plan=metering.plan_for("trial")
        )
        assert "50 of 100" in text
        assert "50 left" in text

    def test_an_exhausted_hard_cap_says_runs_are_paused(self):
        text = metering.render_usage_summary(
            {"page_audited": 100}, plan=metering.plan_for("trial")
        )
        assert "paused" in text

    def test_an_overage_plan_quotes_the_rate_rather_than_pausing(self):
        text = metering.render_usage_summary(
            {"page_audited": 5_100}, plan=metering.plan_for("growth")
        )
        assert "paused" not in text
        assert "100 page(s) beyond" in text
        assert metering.format_micros(2 * metering.MICROS_PER_UNIT) in text
