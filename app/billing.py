"""What a customer owes, and the seam where a charge would go (milestone 27).

Every other milestone in this codebase has been able to say that **nothing
here charges anybody - there is no payment credential and no code path that
could use one**. That claim survives this module, deliberately and in a
stronger form than "we have not got round to it yet".

A bill and a charge are two different pieces of work. This one does the bill:
what is owed, for which period, derived from what was recorded, written down
so it cannot drift. The charge is a `Provider`, and the only provider in this
codebase refuses - `NoProvider` raises, and it is the default. A deployment
that has configured nothing therefore cannot take money, and the way to find
that out is an exception at the call site rather than a silent no-op.

Three rules hold everything else up.

**An issued invoice is immutable.** `status` moves forward only. A mistake is
corrected by voiding and issuing again, never by editing a row somebody has
already paid, because a bill that can be rewritten is not evidence of
anything.

**An invoice is derived from recorded usage, never from an estimate.** Same
rule as the rest of the product: observed is not inferred. If the meter has no
row for it, it is not on the bill.

**Non-payment reduces what an account may do. It never deletes anything.**
`effective_plan` drops an overdue org to trial *allowances* while leaving
every row where it is. Deleting a late payer's data would be both a
commercial decision nobody asked for and an irreversible one; closing an
account is a separate, deliberate act with its own route.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import metering
from app.models import Invoice, InvoiceLine, Org

logger = logging.getLogger(__name__)

# Statuses, and the only moves allowed between them. Expressed as data so the
# check is one lookup rather than a chain of ifs that can disagree with the
# docstring above it.
STATUS_DRAFT = "draft"
STATUS_ISSUED = "issued"
STATUS_PAID = "paid"
STATUS_VOID = "void"
STATUSES = (STATUS_DRAFT, STATUS_ISSUED, STATUS_PAID, STATUS_VOID)

TRANSITIONS: dict[str, tuple[str, ...]] = {
    STATUS_DRAFT: (STATUS_ISSUED, STATUS_VOID),
    STATUS_ISSUED: (STATUS_PAID, STATUS_VOID),
    # Terminal. A paid invoice is not voidable: money moved, and the record of
    # it moving is not ours to erase. A refund is its own credit.
    STATUS_PAID: (),
    STATUS_VOID: (),
}

# How long after issue an unpaid invoice is merely late rather than overdue.
# Generous on purpose: the cost of being wrong in this direction is a few more
# audited pages, and in the other direction it is a working customer locked
# out over a bank holiday.
GRACE_PERIOD = timedelta(days=14)

# Line kinds. The subscription line and the overage line are the only two
# things this product can bill for today, which is why there is no general
# "arbitrary line" path: an invoice nobody can derive is an invoice nobody can
# check.
LINE_SUBSCRIPTION = "subscription"
LINE_OVERAGE = "page_overage"
LINE_KINDS = (LINE_SUBSCRIPTION, LINE_OVERAGE)


class BillingError(Exception):
    """A billing operation that does not make sense."""


class InvoiceImmutable(BillingError):
    """Somebody tried to change an invoice that has been issued."""


class ProviderNotConfigured(BillingError):
    """There is no way to take money, which is the default state."""


@dataclass(frozen=True)
class Charge:
    """What a provider would be asked to collect. Never money itself."""

    invoice_id: uuid.UUID
    amount_micros: int
    currency: str = metering.CURRENCY

    def __post_init__(self) -> None:
        if self.amount_micros <= 0:
            raise BillingError("a charge must be for a positive amount")
        if self.currency != metering.CURRENCY:
            raise BillingError(f"this product bills in {metering.CURRENCY} only")


@dataclass(frozen=True)
class Receipt:
    """A provider's answer. `reference` is theirs, not ours."""

    invoice_id: uuid.UUID
    amount_micros: int
    reference: str


class Provider(Protocol):
    """The seam. One method, because one thing happens here."""

    def collect(self, charge: Charge) -> Receipt:  # pragma: no cover - protocol
        ...


class NoProvider:
    """The default, and the reason the no-payment-credential claim still holds.

    Not a stub that silently succeeds and not one that silently fails. A
    deployment that has configured no provider raises here, loudly, at the
    point where money would have moved - which is the only behaviour that
    cannot be mistaken for having worked.
    """

    def collect(self, charge: Charge) -> Receipt:
        raise ProviderNotConfigured(
            "this deployment has no payment provider, so nothing can be "
            "collected. Billing computes what is owed; taking it is a "
            "separate integration that has not been built."
        )


# The provider this deployment would use. There is one, it refuses, and it is
# named here so `/health` can report whether payments are configured by asking
# rather than by asserting a constant that would quietly become false the day
# somebody wires a real one in.
DEFAULT_PROVIDER: Provider = NoProvider()


def payments_configured(provider: Optional[Provider] = None) -> bool:
    return not isinstance(provider or DEFAULT_PROVIDER, NoProvider)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def can_move(current: str, target: str) -> bool:
    if current not in TRANSITIONS:  # pragma: no cover - programming error
        raise BillingError(f"unknown status {current!r}")
    return target in TRANSITIONS[current]


@dataclass(frozen=True)
class DraftLine:
    """One line before it is written down, with its arithmetic already done."""

    kind: str
    description: str
    quantity: int
    unit_micros: int

    @property
    def amount_micros(self) -> int:
        # Integer arithmetic end to end. No float touches a price here or
        # anywhere else in this codebase.
        return self.quantity * self.unit_micros


def compute_lines(
    *, plan: metering.Plan, pages_used: int
) -> tuple[DraftLine, ...]:
    """What this plan and this usage come to, as lines.

    Pure: given a plan and a count it returns the same lines every time, which
    is what makes an invoice checkable by hand against a statement.

    Overage appears only for a plan that prices it. On a hard-capped plan the
    allowance simply ran out and runs were refused, so there is nothing to
    charge for - billing for pages that were never audited would be charging
    for a refusal.
    """
    lines = [
        DraftLine(
            kind=LINE_SUBSCRIPTION,
            description=f"{plan.name} plan",
            quantity=1,
            unit_micros=plan.price_micros,
        )
    ]
    if plan.has_overage:
        assert plan.overage_micros_per_page is not None
        excess = max(0, pages_used - plan.pages_per_month)
        if excess:
            lines.append(
                DraftLine(
                    kind=LINE_OVERAGE,
                    description=(
                        f"{excess} pages over the {plan.pages_per_month} "
                        f"included"
                    ),
                    quantity=excess,
                    unit_micros=plan.overage_micros_per_page,
                )
            )
    return tuple(lines)


def total_of(lines: Iterable[DraftLine]) -> int:
    return sum(line.amount_micros for line in lines)


def draft_invoice(
    session: Session,
    *,
    org_id: uuid.UUID,
    period_start: datetime,
    period_end: datetime,
    plan: metering.Plan,
    pages_used: int,
    now: Optional[datetime] = None,
) -> Invoice:
    """Write a draft for one period. Idempotent per (org, period).

    A draft, not an issued invoice: computing what is owed and telling a
    customer they owe it are different acts, and the second one should be
    deliberate.
    """
    moment = now or _now()
    existing = session.scalars(
        select(Invoice)
        .where(Invoice.org_id == org_id)
        .where(Invoice.period_start == period_start)
    ).first()
    if existing is not None:
        # The unique constraint would catch this anyway. Returning the row
        # rather than raising means a scheduler that runs twice is harmless,
        # which is the behaviour a scheduler should have.
        return existing

    lines = compute_lines(plan=plan, pages_used=pages_used)
    total = total_of(lines)
    invoice = Invoice(
        id=uuid.uuid4(),
        org_id=org_id,
        period_start=period_start,
        period_end=period_end,
        plan=plan.name,
        plan_price_micros=plan.price_micros,
        total_micros=total,
        status=STATUS_DRAFT,
        created_at=moment,
    )
    session.add(invoice)
    session.flush()
    for position, line in enumerate(lines):
        session.add(
            InvoiceLine(
                id=uuid.uuid4(),
                org_id=org_id,
                invoice_id=invoice.id,
                kind=line.kind,
                description=line.description,
                quantity=line.quantity,
                unit_micros=line.unit_micros,
                amount_micros=line.amount_micros,
                position=position,
            )
        )
    session.flush()
    return invoice


def _require(invoice: Invoice, target: str) -> None:
    if not can_move(invoice.status, target):
        raise InvoiceImmutable(
            f"an invoice that is {invoice.status} cannot become {target}"
        )


def issue(invoice: Invoice, *, now: Optional[datetime] = None) -> Invoice:
    """Freeze a draft. After this the figures are evidence, not a calculation."""
    _require(invoice, STATUS_ISSUED)
    invoice.status = STATUS_ISSUED
    invoice.issued_at = now or _now()
    return invoice


def mark_paid(
    invoice: Invoice, *, reference: str, now: Optional[datetime] = None
) -> Invoice:
    """Record that it was paid. Does not take money - nothing here does."""
    _require(invoice, STATUS_PAID)
    invoice.status = STATUS_PAID
    invoice.paid_at = now or _now()
    logger.info("an invoice was marked paid (reference %r)", reference)
    return invoice


def void(
    invoice: Invoice, *, reason: str, now: Optional[datetime] = None
) -> Invoice:
    """Cancel an invoice, with the reason on the record.

    A paid invoice cannot be voided: refunding is a different act with a
    different trail, and erasing the record of money that moved is not
    something this module will do.
    """
    if not reason.strip():
        raise BillingError("voiding an invoice needs a reason")
    _require(invoice, STATUS_VOID)
    invoice.status = STATUS_VOID
    invoice.voided_at = now or _now()
    invoice.void_reason = reason.strip()
    return invoice


def is_overdue(invoice: Invoice, *, now: Optional[datetime] = None) -> bool:
    moment = now or _now()
    if invoice.status != STATUS_ISSUED or invoice.issued_at is None:
        return False
    return _aware(invoice.issued_at) + GRACE_PERIOD <= moment


def overdue_invoices(
    session: Session, *, now: Optional[datetime] = None
) -> list[Invoice]:
    """Issued, unpaid, and past the grace period, for this tenant."""
    moment = now or _now()
    rows = session.scalars(
        select(Invoice).where(Invoice.status == STATUS_ISSUED)
    ).all()
    return [row for row in rows if is_overdue(row, now=moment)]


def effective_plan(
    session: Session, *, org: Org, now: Optional[datetime] = None
) -> metering.Plan:
    """The allowances this org actually gets right now.

    Their plan, unless something they were billed for has gone unpaid past the
    grace period - in which case trial allowances, which is a reduction in what
    the service will do next and not a change to anything already stored.

    Deliberately computed rather than written onto the org row. A stored
    "suspended" flag is a thing that can be left set after payment arrives;
    this answer is always derived from the invoices themselves, so paying is
    the only thing needed to undo it.
    """
    if overdue_invoices(session, now=now):
        logger.info("an org is on reduced allowances for an unpaid invoice")
        return metering.plan_for(DELINQUENT_PLAN)
    return metering.plan_for(org.plan)


# Where an unpaid account lands. Trial, not zero: a customer who is late
# should still be able to see their findings and prove ownership of a site,
# because the point is to get them to pay rather than to punish them.
DELINQUENT_PLAN = "trial"


__all__ = [
    "DEFAULT_PROVIDER",
    "DELINQUENT_PLAN",
    "GRACE_PERIOD",
    "LINE_KINDS",
    "LINE_OVERAGE",
    "LINE_SUBSCRIPTION",
    "STATUSES",
    "STATUS_DRAFT",
    "STATUS_ISSUED",
    "STATUS_PAID",
    "STATUS_VOID",
    "TRANSITIONS",
    "BillingError",
    "Charge",
    "DraftLine",
    "InvoiceImmutable",
    "NoProvider",
    "Provider",
    "ProviderNotConfigured",
    "Receipt",
    "can_move",
    "compute_lines",
    "draft_invoice",
    "effective_plan",
    "is_overdue",
    "issue",
    "mark_paid",
    "overdue_invoices",
    "payments_configured",
    "total_of",
    "void",
]
