"""Billing: what is owed, and the seam where a charge would go (milestone 27).

The claim these tests exist to hold is the one every earlier milestone could
make for free and this one has to earn: nothing in this codebase charges
anybody. Billing computes a bill; collecting it is a provider, and the only
provider here refuses.
"""

from __future__ import annotations

import datetime as dt
import pathlib
import re
import uuid

import pytest
from sqlalchemy import select

from app import billing, crypto, metering, provisioning, repository
from app.db import admin_session, tenant_session
from app.models import Invoice, InvoiceLine, Org, Site

NOW = dt.datetime(2026, 12, 19, 9, 0, tzinfo=dt.timezone.utc)
LAST_MONTH_START = dt.datetime(2026, 11, 1, tzinfo=dt.timezone.utc)
LAST_MONTH_END = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def keyring(monkeypatch):
    monkeypatch.setenv("SEO_AGENT_SECRET_KEYS", "k1:" + crypto.generate_key().split(":")[-1])


@pytest.fixture
def org(clean_db):
    provisioning.provision_tenant(
        name="Growth Co", owner_email="owner@growth.example.in", plan="growth",
        origins=("https://growth.example.in",), now=NOW,
    )
    with admin_session() as session:
        return session.scalars(select(Org)).one().id


def _draft(org_id, *, plan="growth", pages=0, now=NOW):
    with tenant_session(org_id) as session:
        invoice = billing.draft_invoice(
            session,
            org_id=org_id,
            period_start=LAST_MONTH_START,
            period_end=LAST_MONTH_END,
            plan=metering.PLANS[plan],
            pages_used=pages,
            now=now,
        )
        return invoice.id


class TestNothingHereCanTakeMoney:
    def test_the_default_provider_refuses(self):
        charge = billing.Charge(invoice_id=uuid.uuid4(), amount_micros=100)
        with pytest.raises(billing.ProviderNotConfigured):
            billing.NoProvider().collect(charge)

    def test_it_refuses_loudly_rather_than_silently_succeeding(self):
        """A stub that returns a receipt is worse than one that raises."""
        charge = billing.Charge(invoice_id=uuid.uuid4(), amount_micros=100)
        try:
            billing.NoProvider().collect(charge)
        except billing.ProviderNotConfigured as exc:
            assert "no payment provider" in str(exc)
        else:  # pragma: no cover
            pytest.fail("it returned something")

    def test_there_is_no_payment_sdk_anywhere(self):
        """The claim, checked against what the code imports."""
        banned = re.compile(
            r"^\s*(?:import|from)\s+"
            r"(stripe|razorpay|paypalrestsdk|braintree|square|payu|cashfree)\b",
            re.MULTILINE,
        )
        app_dir = pathlib.Path(__file__).resolve().parents[1] / "app"
        offenders = [
            path.name
            for path in app_dir.rglob("*.py")
            if banned.search(path.read_text(encoding="utf-8"))
        ]
        assert offenders == []

    def test_billing_makes_no_network_call(self):
        """No HTTP in this module, by any of the names it could wear."""
        source = (
            pathlib.Path(__file__).resolve().parents[1] / "app" / "billing.py"
        ).read_text(encoding="utf-8")
        code = "\n".join(
            line for line in source.splitlines()
            if not line.strip().startswith("#")
        )
        for forbidden in ("requests.", "httpx.", "urlopen", "http://", "https://"):
            assert forbidden not in code, forbidden

    def test_it_reads_no_payment_credential_from_the_environment(self):
        source = (
            pathlib.Path(__file__).resolve().parents[1] / "app" / "billing.py"
        ).read_text(encoding="utf-8")
        assert "environ" not in source
        assert "getenv" not in source


class TestWhatIsOwed:
    def test_a_plan_with_no_overage_bills_only_the_subscription(self):
        lines = billing.compute_lines(
            plan=metering.PLANS["starter"], pages_used=999_999
        )
        assert [line.kind for line in lines] == [billing.LINE_SUBSCRIPTION]

    def test_a_hard_cap_is_not_billed_for_pages_it_refused(self):
        """The allowance ran out and runs stopped, so there is nothing to bill."""
        plan = metering.PLANS["starter"]
        assert plan.has_overage is False
        lines = billing.compute_lines(plan=plan, pages_used=plan.pages_per_month * 10)
        assert billing.total_of(lines) == plan.price_micros

    def test_overage_is_priced_only_above_the_allowance(self):
        plan = metering.PLANS["growth"]
        at_limit = billing.compute_lines(plan=plan, pages_used=plan.pages_per_month)
        assert [line.kind for line in at_limit] == [billing.LINE_SUBSCRIPTION]

        over = billing.compute_lines(plan=plan, pages_used=plan.pages_per_month + 300)
        assert over[1].kind == billing.LINE_OVERAGE
        assert over[1].quantity == 300
        assert over[1].amount_micros == 300 * plan.overage_micros_per_page

    def test_the_total_is_the_sum_of_the_lines(self):
        plan = metering.PLANS["growth"]
        lines = billing.compute_lines(plan=plan, pages_used=7_777)
        assert billing.total_of(lines) == sum(line.amount_micros for line in lines)

    def test_every_amount_is_an_integer(self):
        """Money is integer micros here as everywhere else."""
        for name, plan in metering.PLANS.items():
            lines = billing.compute_lines(plan=plan, pages_used=9_999_999)
            for line in lines:
                assert isinstance(line.amount_micros, int), name
                assert isinstance(line.unit_micros, int), name
            assert isinstance(billing.total_of(lines), int), name

    def test_computing_twice_gives_the_same_answer(self):
        plan = metering.PLANS["scale"]
        first = billing.compute_lines(plan=plan, pages_used=30_000)
        second = billing.compute_lines(plan=plan, pages_used=30_000)
        assert first == second


class TestAnIssuedInvoiceIsImmutable:
    def test_issuing_freezes_it(self, org):
        invoice_id = _draft(org, pages=5_300)
        with tenant_session(org) as session:
            invoice = session.get(Invoice, invoice_id)
            billing.issue(invoice, now=NOW)
            assert invoice.status == billing.STATUS_ISSUED
            assert invoice.issued_at == NOW

    def test_an_issued_invoice_cannot_be_issued_again(self, org):
        invoice_id = _draft(org)
        with tenant_session(org) as session:
            invoice = session.get(Invoice, invoice_id)
            billing.issue(invoice, now=NOW)
            with pytest.raises(billing.InvoiceImmutable):
                billing.issue(invoice, now=NOW)

    def test_a_paid_invoice_cannot_be_voided(self, org):
        """Money moved. Erasing the record of it is not ours to do."""
        invoice_id = _draft(org)
        with tenant_session(org) as session:
            invoice = session.get(Invoice, invoice_id)
            billing.issue(invoice, now=NOW)
            billing.mark_paid(invoice, reference="manual", now=NOW)
            with pytest.raises(billing.InvoiceImmutable):
                billing.void(invoice, reason="changed my mind", now=NOW)

    def test_a_void_invoice_is_terminal(self, org):
        invoice_id = _draft(org)
        with tenant_session(org) as session:
            invoice = session.get(Invoice, invoice_id)
            billing.void(invoice, reason="issued in error", now=NOW)
            for move in (billing.STATUS_ISSUED, billing.STATUS_PAID):
                assert not billing.can_move(billing.STATUS_VOID, move)

    def test_voiding_needs_a_reason(self, org):
        invoice_id = _draft(org)
        with tenant_session(org) as session:
            invoice = session.get(Invoice, invoice_id)
            with pytest.raises(billing.BillingError):
                billing.void(invoice, reason="   ", now=NOW)

    def test_every_status_has_declared_moves(self):
        assert set(billing.TRANSITIONS) == set(billing.STATUSES)
        for status, targets in billing.TRANSITIONS.items():
            for target in targets:
                assert target in billing.STATUSES, (status, target)

    def test_the_price_is_stored_not_looked_up(self, org):
        """A bill must not reprice itself when the rate card changes."""
        invoice_id = _draft(org, pages=5_300)
        with tenant_session(org) as session:
            invoice = session.get(Invoice, invoice_id)
            billing.issue(invoice, now=NOW)
            stored = invoice.total_micros
            plan_price = invoice.plan_price_micros
        assert plan_price == metering.PLANS["growth"].price_micros
        assert stored > 0


class TestIssuingIsIdempotent:
    def test_drafting_twice_makes_one_invoice(self, org):
        first = _draft(org, pages=100)
        second = _draft(org, pages=999_999)
        assert first == second
        with tenant_session(org) as session:
            assert len(session.scalars(select(Invoice)).all()) == 1

    def test_the_second_draft_does_not_change_the_figures(self, org):
        """A scheduler that runs twice must not rewrite a bill."""
        _draft(org, pages=5_300)
        with tenant_session(org) as session:
            before = session.scalars(select(Invoice)).one().total_micros
        _draft(org, pages=50_000)
        with tenant_session(org) as session:
            assert session.scalars(select(Invoice)).one().total_micros == before

    def test_the_lines_are_written_once(self, org):
        _draft(org, pages=5_300)
        _draft(org, pages=5_300)
        with tenant_session(org) as session:
            assert len(session.scalars(select(InvoiceLine)).all()) == 2


class TestNonPaymentReducesButNeverDeletes:
    def _overdue(self, org_id):
        with tenant_session(org_id) as session:
            invoice = billing.draft_invoice(
                session, org_id=org_id,
                period_start=LAST_MONTH_START, period_end=LAST_MONTH_END,
                plan=metering.PLANS["growth"], pages_used=0, now=LAST_MONTH_END,
            )
            billing.issue(invoice, now=LAST_MONTH_END)

    def test_an_unpaid_invoice_reduces_allowances(self, org):
        self._overdue(org)
        later = LAST_MONTH_END + billing.GRACE_PERIOD + dt.timedelta(days=1)
        with tenant_session(org) as session:
            plan = repository.allowances_for_org(session, org, now=later)
        assert plan.name == billing.DELINQUENT_PLAN

    def test_within_the_grace_period_nothing_changes(self, org):
        self._overdue(org)
        soon = LAST_MONTH_END + dt.timedelta(days=1)
        with tenant_session(org) as session:
            plan = repository.allowances_for_org(session, org, now=soon)
        assert plan.name == "growth"

    def test_their_subscribed_plan_still_reads_as_what_they_bought(self, org):
        """A late customer is on growth and behind on a bill, not 'on trial'."""
        self._overdue(org)
        later = LAST_MONTH_END + billing.GRACE_PERIOD + dt.timedelta(days=1)
        with tenant_session(org) as session:
            assert repository.plan_for_org(session, org).name == "growth"
            assert repository.allowances_for_org(session, org, now=later).name == "trial"

    def test_paying_restores_allowances_with_no_second_step(self, org):
        """The answer is derived, so there is no flag left set after payment."""
        self._overdue(org)
        later = LAST_MONTH_END + billing.GRACE_PERIOD + dt.timedelta(days=1)
        with tenant_session(org) as session:
            invoice = session.scalars(select(Invoice)).one()
            billing.mark_paid(invoice, reference="manual", now=later)
        with tenant_session(org) as session:
            assert repository.allowances_for_org(session, org, now=later).name == "growth"

    def test_nothing_is_deleted_when_an_invoice_goes_unpaid(self, org):
        self._overdue(org)
        later = LAST_MONTH_END + billing.GRACE_PERIOD + dt.timedelta(days=60)
        with tenant_session(org) as session:
            repository.allowances_for_org(session, org, now=later)
        with tenant_session(org) as session:
            assert len(session.scalars(select(Site)).all()) == 1

    def test_a_draft_invoice_is_not_overdue(self, org):
        _draft(org)
        with tenant_session(org) as session:
            invoice = session.scalars(select(Invoice)).one()
            far = NOW + dt.timedelta(days=365)
            assert billing.is_overdue(invoice, now=far) is False


class TestItBelongsToTheCustomer:
    def test_billing_history_leaves_with_them(self, org):
        from app import export

        invoice_id = _draft(org, pages=5_300)
        with tenant_session(org) as session:
            billing.issue(session.get(Invoice, invoice_id), now=NOW)
        with tenant_session(org) as session:
            document = export.export_org(session, now=NOW)
        assert document["invoices"], "an export without the bills is incomplete"
        assert document["invoice_lines"]

    def test_another_tenant_cannot_see_the_invoice(self, org, clean_db_unused=None):
        provisioning.provision_tenant(
            name="Other", owner_email="o@other.example.in", plan="starter",
            origins=(), now=NOW,
        )
        _draft(org, pages=5_300)
        with admin_session() as session:
            other = [
                row.id for row in session.scalars(select(Org)).all() if row.id != org
            ][0]
        with tenant_session(other) as session:
            assert session.scalars(select(Invoice)).all() == []


class TestACharge:
    def test_it_cannot_be_for_nothing(self):
        with pytest.raises(billing.BillingError):
            billing.Charge(invoice_id=uuid.uuid4(), amount_micros=0)

    def test_it_cannot_be_negative(self):
        with pytest.raises(billing.BillingError):
            billing.Charge(invoice_id=uuid.uuid4(), amount_micros=-1)

    def test_it_is_in_one_currency(self):
        with pytest.raises(billing.BillingError):
            billing.Charge(
                invoice_id=uuid.uuid4(), amount_micros=100, currency="USD"
            )
