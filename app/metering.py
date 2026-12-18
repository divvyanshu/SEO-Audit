"""Metering, caps and statements (spec SS11).

Three rules, each of which has a test rather than only a comment.

**A usage event records what happened, not what was permitted.** Quantities
come from observed counts - pages actually fetched, emails actually accepted -
never from a budget, a plan limit or an intention. This is the same rule as
`urls_seen` vs `urls_audited` one layer down: the number a customer is billed
on has to be the number that happened.

**A cap is a refusal before the work, not a surprise on the bill.** Caps are
consulted before anything leaves the building, next to the verification gate,
and a refusal is a typed exception carrying the numbers that produced it. A cap
that allowed the crawl and then declined to show the results would have cost
the customer's server the requests anyway.

**Nothing here charges anyone.** There is no payment credential in this
codebase and no code path that could use one, exactly as `app/proposals.py` has
no write access to a customer's site. What this module produces is a
*statement*: a deterministic, line-itemed derivation from metered events that a
human reads before any money moves. Taking money is a decision with a person
behind it, and a service that could quietly make it would be a service whose
numbers nobody ever checks.

Money is integer micros throughout - a millionth of a rupee - and never a
float. `0.1 + 0.2` is the wrong answer to charge somebody.

One deliberate asymmetry with milestone 8 is worth naming, because it looks
inconsistent. A proposal freezes its diff at creation; a usage event does
*not* freeze its price. The difference is what moves underneath. A page changes,
so a diff computed later would answer a different question - freezing is the
only way to keep the record true. A rate card is policy: it changes by
decision, corrections happen, and a statement derived from stored quantities
can be recomputed and checked against the events. Freezing a price into every
row would mean a rate change had to rewrite history to stay consistent.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Iterable, Mapping, Optional

# A millionth of the currency unit. Chosen over paise (1/100) because per-page
# rates land below a paisa at volume, and a unit that cannot express a price is
# a unit that forces rounding into the rate card.
MICROS_PER_UNIT = 1_000_000

# The vertical is Indian financial-content sites, so the rate card is in
# rupees. One currency on purpose: a second one is a conversion policy, a
# rounding policy and an as-of date, none of which should be invented quietly.
CURRENCY = "INR"
CURRENCY_SYMBOL = "₹"


class MeteringError(Exception):
    """Base class for this module's refusals."""


class UnknownPlan(MeteringError):
    """An org carries a plan name that is not in the rate card.

    Raised rather than defaulted. An org whose plan is misconfigured must break
    loudly, not silently become free or silently become unlimited - the same
    fail-closed-and-loud stance the tenant context takes.
    """


class UnknownKind(MeteringError):
    """A usage event kind outside the closed vocabulary."""


class CapExceeded(MeteringError):
    """This org has no allowance left for the work that was about to start."""

    def __init__(self, decision: "CapDecision") -> None:
        super().__init__(decision.reason)
        self.decision = decision


# ---------------------------------------------------------------------------
# What is metered.
# ---------------------------------------------------------------------------

# A closed vocabulary, for the same reason check ids are permanent: these
# strings end up in stored rows, and a typo that invents a new kind is a
# quantity that no statement will ever count.
METERED_KINDS = (
    "page_audited",
    "page_discovered",
    "page_failed",
    "site_run",
    "email_sent",
    "gsc_query",
    "backlink_gap_query",
)

# The kinds that count against a plan's page allowance. Discovery is in here,
# and that is the deliberate part: a plan that metered only audited pages would
# leave discovery unbounded, and a discovery fetch is a real request against
# somebody else's server. What the customer is sold is pages of their site that
# this service touched.
BILLABLE_PAGE_KINDS = ("page_audited", "page_discovered")

# Kinds that appear on a statement for information but are not priced. They are
# metered because the cost of serving them is real and we will want the numbers
# before pricing them, not after.
#
# `page_failed` is in here rather than in the page kinds on purpose. A page
# that returned a 500 produced no findings, no proposals and no report line, so
# charging an allowance for it would be charging for nothing. It is still
# counted, because a run that is mostly failures is a signal about the site,
# and a cost nobody counts is a cost nobody notices.
INFORMATIONAL_KINDS = (
    "page_failed",
    "site_run",
    "email_sent",
    "gsc_query",
    # A paid lookup against a third-party backlink index (milestone 22). The
    # quantity is rows returned, which is an observed count like every other
    # quantity here.
    #
    # Its `cost_micros` stays zero, and that is deliberate rather than an
    # omission. `cost_micros` is what this service charges, priced at statement
    # time from the rate card; what DataForSEO charged *us* is a supplier cost,
    # and writing a supplier's figure into a customer-facing charge field would
    # misstate every statement it appeared on. The money actually spent is
    # recorded in the activity trail instead, where "what was spent on this
    # org's behalf, and who asked for it" is the question being answered.
    "backlink_gap_query",
)

HUMAN_KINDS = {
    "page_audited": "Pages audited",
    "page_discovered": "Pages fetched during discovery",
    "page_failed": "Pages that failed to audit",
    "site_run": "Site runs",
    "email_sent": "Emails sent",
    "gsc_query": "Search Console queries",
    "backlink_gap_query": "Competitor backlink lookups",
}


def check_kind(kind: str) -> str:
    if kind not in METERED_KINDS:
        raise UnknownKind(f"{kind!r} is not a metered kind; expected one of {METERED_KINDS}")
    return kind


# ---------------------------------------------------------------------------
# The rate card.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Plan:
    """One row of the rate card.

    `overage_micros_per_page` of None means a hard cap: when the allowance is
    gone, runs are refused. A number means runs continue and the excess is
    priced. Both are legitimate products and the difference is one field, so
    neither needs a branch anywhere else in the codebase.
    """

    name: str
    price_micros: int
    pages_per_month: int
    sites: int
    overage_micros_per_page: Optional[int]
    # Paid competitor lookups a month (milestone 23). A hard ceiling on every
    # plan, with no overage field and deliberately so: the other allowances
    # meter work this service does on its own machines, where an overage is a
    # business decision. This one meters money leaving for a supplier, and an
    # allowance that silently becomes a bill is the wrong default for spend
    # somebody else triggers.
    gap_lookups_per_month: int = 0

    @property
    def has_overage(self) -> bool:
        return self.overage_micros_per_page is not None


# Figures, not mechanism. Every number a customer could be charged lives in
# this one table; nothing elsewhere in the codebase contains a price. Changing
# the business model should be an edit here and a statement that recomputes,
# which is why pricing happens at statement time and not at write time.
PLANS: dict[str, Plan] = {
    "trial": Plan(
        name="trial",
        price_micros=0,
        pages_per_month=100,
        gap_lookups_per_month=0,
        sites=1,
        overage_micros_per_page=None,
    ),
    "starter": Plan(
        name="starter",
        price_micros=2_900 * MICROS_PER_UNIT,
        pages_per_month=1_000,
        gap_lookups_per_month=10,
        sites=3,
        overage_micros_per_page=None,
    ),
    "growth": Plan(
        name="growth",
        price_micros=9_900 * MICROS_PER_UNIT,
        pages_per_month=5_000,
        gap_lookups_per_month=50,
        sites=10,
        overage_micros_per_page=2 * MICROS_PER_UNIT,
    ),
    "scale": Plan(
        name="scale",
        price_micros=29_900 * MICROS_PER_UNIT,
        pages_per_month=25_000,
        gap_lookups_per_month=200,
        sites=50,
        overage_micros_per_page=1_500_000,
    ),
}

# The plan a new org gets, and the one `Org.plan` defaults to in the model.
# Named here so the two cannot drift apart silently.
DEFAULT_PLAN = "trial"

assert all(name == plan.name for name, plan in PLANS.items())
assert DEFAULT_PLAN in PLANS
assert set(INFORMATIONAL_KINDS) | set(BILLABLE_PAGE_KINDS) == set(METERED_KINDS)


def plan_for(name: str) -> Plan:
    """The rate card row for a plan name. Raises `UnknownPlan` if there is none."""
    try:
        return PLANS[name]
    except KeyError:
        raise UnknownPlan(
            f"plan {name!r} is not in the rate card; known plans: {sorted(PLANS)}"
        ) from None


# ---------------------------------------------------------------------------
# Money.
# ---------------------------------------------------------------------------


def format_micros(micros: int) -> str:
    """Render micros as currency. Exact: no float ever touches this."""
    sign = "-" if micros < 0 else ""
    whole, frac = divmod(abs(int(micros)), MICROS_PER_UNIT)
    paise = frac // 10_000
    remainder = frac % 10_000
    text = f"{sign}{CURRENCY_SYMBOL}{whole:,}.{paise:02d}"
    if remainder:
        # Sub-paisa precision only shows up when it exists, so an ordinary
        # invoice line does not read like a rounding error.
        text += f"{remainder:04d}".rstrip("0")
    return text


# ---------------------------------------------------------------------------
# Billing periods.
# ---------------------------------------------------------------------------


def period_bounds(now: datetime) -> tuple[datetime, datetime]:
    """The calendar month (UTC) containing `now`, as [start, end).

    A calendar month rather than a rolling 30 days or an anniversary of
    signup: a customer should be able to look at a date and know which
    statement a run landed on without knowing when they signed up. The
    end is exclusive so a run at the stroke of the month belongs to exactly
    one period.
    """
    moment = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    start = moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if start.month == 12:
        end = start.replace(year=start.year + 1, month=1)
    else:
        end = start.replace(month=start.month + 1)
    return start, end


def period_label(start: datetime) -> str:
    return start.strftime("%B %Y")


# ---------------------------------------------------------------------------
# Caps.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CapDecision:
    """What a run is allowed to do, and the arithmetic that says so.

    Every number that produced the answer is carried, because the two things a
    customer asks on seeing a short run are "how much did I have" and "how much
    had I used" - and an answer the service cannot reproduce is an answer
    nobody believes.
    """

    allowed: int
    requested: int
    used: int
    limit: int
    plan: str
    reason: str
    overage: int = 0

    @property
    def capped(self) -> bool:
        return self.allowed < self.requested

    @property
    def refused(self) -> bool:
        return self.allowed <= 0

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.used)

    def summary(self) -> dict[str, object]:
        return {
            "plan": self.plan,
            "allowed": self.allowed,
            "requested": self.requested,
            "used": self.used,
            "limit": self.limit,
            "overage": self.overage,
            "capped": self.capped,
            "refused": self.refused,
        }


def decide_pages(requested: int, *, used: int, plan: Plan) -> CapDecision:
    """How many pages this run may fetch, given what the period has already used.

    On a hard-capped plan the run is trimmed to the remaining allowance and
    refused outright when there is none. On an overage plan nothing is trimmed
    and the excess is reported, so a statement can price it.

    The cap is enforced at run granularity, which means a period can overshoot
    its limit by at most one run's discovery budget: discovery happens before
    the audited-page count is known. That is bounded, small, and stated here
    rather than hidden - pre-reserving discovery would mean refusing a run that
    would have fitted.
    """
    if requested < 0:
        raise ValueError("requested pages cannot be negative")
    remaining = max(0, plan.pages_per_month - max(0, used))

    if plan.has_overage:
        over = max(0, requested - remaining)
        reason = (
            f"{requested} page(s) allowed on plan {plan.name}; "
            f"{over} beyond the {plan.pages_per_month} included this period"
            if over
            else f"{requested} page(s) allowed within the plan allowance"
        )
        return CapDecision(
            allowed=requested,
            requested=requested,
            used=used,
            limit=plan.pages_per_month,
            plan=plan.name,
            reason=reason,
            overage=over,
        )

    allowed = min(requested, remaining)
    if allowed <= 0:
        reason = (
            f"plan {plan.name} allows {plan.pages_per_month} page(s) a month "
            f"and {used} have been used this period"
        )
    elif allowed < requested:
        reason = (
            f"trimmed from {requested} to {allowed} page(s): "
            f"{remaining} of {plan.pages_per_month} left this period on plan {plan.name}"
        )
    else:
        reason = f"{allowed} page(s) allowed within the plan allowance"
    return CapDecision(
        allowed=allowed,
        requested=requested,
        used=used,
        limit=plan.pages_per_month,
        plan=plan.name,
        reason=reason,
    )


def decide_gap_lookups(used: int, *, plan: Plan) -> CapDecision:
    """Whether one more paid competitor lookup is allowed this period.

    **Why this counts lookups rather than dollars.** A dollar cap cannot be
    enforced: the supplier reports what a call cost in its reply, so the figure
    only exists once the money is gone. A count can be checked first, and it
    bounds the spend anyway, because the per-call cost has a ceiling - the row
    limit is capped at `dataforseo.MAX_ROWS`, so one lookup cannot cost more
    than the request fee plus that many rows. Capping calls is therefore a
    spend cap with the arithmetic done in the one direction that can refuse
    before anything is spent.

    `trial` allows none at all. That is the obvious abuse: a free signup should
    not be able to spend the product's supplier balance, and a trial that could
    is a trial somebody will automate.
    """
    if used < 0:
        raise ValueError("used lookups cannot be negative")
    remaining = max(0, plan.gap_lookups_per_month - used)
    allowed = 1 if remaining > 0 else 0
    if allowed:
        reason = (
            f"{used} of {plan.gap_lookups_per_month} paid lookup(s) used this "
            f"period on plan {plan.name}"
        )
    elif plan.gap_lookups_per_month == 0:
        reason = f"plan {plan.name} includes no paid competitor lookups"
    else:
        reason = (
            f"plan {plan.name} includes {plan.gap_lookups_per_month} paid "
            f"lookup(s) a month and {used} have been used this period"
        )
    return CapDecision(
        allowed=allowed,
        requested=1,
        used=used,
        limit=plan.gap_lookups_per_month,
        plan=plan.name,
        reason=reason,
    )


def decide_sites(existing: int, *, plan: Plan) -> CapDecision:
    """Whether another site may be added. `existing` is what the org has now."""
    allowed = 1 if existing < plan.sites else 0
    reason = (
        f"plan {plan.name} allows {plan.sites} site(s) and {existing} exist"
        if allowed == 0
        else f"{existing} of {plan.sites} site(s) used on plan {plan.name}"
    )
    return CapDecision(
        allowed=allowed,
        requested=1,
        used=existing,
        limit=plan.sites,
        plan=plan.name,
        reason=reason,
    )


# ---------------------------------------------------------------------------
# Statements.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StatementLine:
    label: str
    quantity: Decimal
    unit_micros: Optional[int]
    amount_micros: int
    note: str = ""


@dataclass(frozen=True)
class Statement:
    """A period's usage, priced. Derived, never stored: it can be recomputed."""

    org_name: str
    plan: Plan
    period_start: datetime
    period_end: datetime
    lines: tuple[StatementLine, ...]

    @property
    def total_micros(self) -> int:
        return sum(line.amount_micros for line in self.lines)

    @property
    def label(self) -> str:
        return period_label(self.period_start)

    def render(self) -> str:
        return render_statement(self)


def _as_decimal(value: object) -> Decimal:
    if isinstance(value, Decimal):
        return value
    return Decimal(str(value))


def pages_used(usage: Mapping[str, object]) -> int:
    """Total billable pages in a usage mapping, across the page kinds."""
    total = Decimal(0)
    for kind in BILLABLE_PAGE_KINDS:
        total += _as_decimal(usage.get(kind, 0))
    return int(total)


def build_statement(
    *,
    org_name: str,
    plan: Plan,
    usage: Mapping[str, object],
    period_start: datetime,
    period_end: datetime,
) -> Statement:
    """Price one period's metered quantities. Pure: no database, no clock.

    Every quantity comes from the caller, which is what makes a statement
    checkable - the same mapping produces the same statement, and the mapping
    is a sum over stored events anybody can repeat.
    """
    for kind in usage:
        check_kind(kind)

    lines: list[StatementLine] = []
    if plan.price_micros:
        lines.append(
            StatementLine(
                label=f"Plan {plan.name} - monthly subscription",
                quantity=Decimal(1),
                unit_micros=plan.price_micros,
                amount_micros=plan.price_micros,
            )
        )

    used = pages_used(usage)
    included = min(used, plan.pages_per_month)
    lines.append(
        StatementLine(
            label="Pages included in plan",
            quantity=Decimal(included),
            unit_micros=0,
            amount_micros=0,
            note=f"{plan.pages_per_month:,} included this period",
        )
    )

    over = max(0, used - plan.pages_per_month)
    if over:
        if plan.has_overage:
            rate = int(plan.overage_micros_per_page or 0)
            lines.append(
                StatementLine(
                    label="Pages beyond plan allowance",
                    quantity=Decimal(over),
                    unit_micros=rate,
                    amount_micros=rate * over,
                )
            )
        else:
            # Recorded, priced at nothing, and labelled. A hard-capped plan
            # should not produce overage at all; when it does, the run-level
            # overshoot described in `decide_pages` is the explanation, and
            # billing a customer for the service's own slack would be wrong.
            lines.append(
                StatementLine(
                    label="Pages beyond plan allowance",
                    quantity=Decimal(over),
                    unit_micros=None,
                    amount_micros=0,
                    note="not charged: plan " + plan.name + " is hard-capped",
                )
            )

    for kind in INFORMATIONAL_KINDS:
        quantity = _as_decimal(usage.get(kind, 0))
        if quantity:
            lines.append(
                StatementLine(
                    label=HUMAN_KINDS[kind],
                    quantity=quantity,
                    unit_micros=None,
                    amount_micros=0,
                    note="included",
                )
            )

    return Statement(
        org_name=org_name,
        plan=plan,
        period_start=period_start,
        period_end=period_end,
        lines=tuple(lines),
    )


def _quantity_text(quantity: Decimal) -> str:
    normalised = quantity.normalize()
    if normalised == normalised.to_integral_value():
        return f"{int(normalised):,}"
    return str(normalised)


def render_statement(statement: Statement) -> str:
    """A plain-text statement. The deliverable a human reads before paying."""
    out: list[str] = []
    out.append(f"Statement for {statement.org_name} - {statement.label}")
    out.append(
        f"Period: {statement.period_start.date().isoformat()} to "
        f"{(statement.period_end - timedelta(days=1)).date().isoformat()} (UTC)"
    )
    out.append(f"Plan: {statement.plan.name}")
    out.append("")

    width = max((len(line.label) for line in statement.lines), default=0)
    for line in statement.lines:
        amount = format_micros(line.amount_micros)
        unit = ""
        if line.unit_micros:
            unit = f" @ {format_micros(line.unit_micros)}"
        row = (
            f"  {line.label.ljust(width)}  "
            f"{_quantity_text(line.quantity)}{unit}  {amount}"
        )
        if line.note:
            row += f"  ({line.note})"
        out.append(row)

    out.append("")
    out.append(f"  Total due: {format_micros(statement.total_micros)} {CURRENCY}")
    out.append("")
    out.append(
        "Nothing here has been charged: this service holds no payment "
        "credential, by design. Every figure above is a sum over recorded "
        "usage events and can be recomputed from them."
    )
    return "\n".join(out)


def render_usage_summary(usage: Mapping[str, object], *, plan: Plan) -> str:
    """A short in-product summary: what has been used, what is left."""
    used = pages_used(usage)
    remaining = max(0, plan.pages_per_month - used)
    out = [
        f"Plan {plan.name}: {used:,} of {plan.pages_per_month:,} page(s) used "
        f"this period, {remaining:,} left."
    ]
    if plan.has_overage and used > plan.pages_per_month:
        rate = format_micros(int(plan.overage_micros_per_page or 0))
        out.append(
            f"{used - plan.pages_per_month:,} page(s) beyond the allowance, at {rate} each."
        )
    elif not plan.has_overage and remaining == 0:
        out.append("Runs are paused until the next period or a plan change.")
    for kind in INFORMATIONAL_KINDS:
        quantity = _as_decimal(usage.get(kind, 0))
        if quantity:
            out.append(f"{HUMAN_KINDS[kind]}: {_quantity_text(quantity)}")
    return "\n".join(out)


__all__ = [
    "BILLABLE_PAGE_KINDS",
    "CURRENCY",
    "CapDecision",
    "CapExceeded",
    "DEFAULT_PLAN",
    "HUMAN_KINDS",
    "INFORMATIONAL_KINDS",
    "METERED_KINDS",
    "MICROS_PER_UNIT",
    "MeteringError",
    "PLANS",
    "Plan",
    "Statement",
    "StatementLine",
    "UnknownKind",
    "UnknownPlan",
    "build_statement",
    "check_kind",
    "decide_pages",
    "decide_gap_lookups",
    "decide_sites",
    "format_micros",
    "pages_used",
    "period_bounds",
    "period_label",
    "plan_for",
    "render_statement",
    "render_usage_summary",
]
