"""Creating a tenant (spec SS12).

Milestone 10's claim is that a second customer costs no code. Testing that
claim turned up the gap it was meant to find: until now there was no sanctioned
way to create a tenant at all. Orgs existed because test fixtures hand-built
them, which means tenant one was provisioned by hand and tenant two would have
been too - and "zero code changes" is not a property you can demonstrate with a
procedure that lives in somebody's shell history.

Three rules.

**The org and its first user are admin work; everything after is tenant work.**
Creating an org is by definition not done on behalf of one, so it goes through
`admin_session`. The moment the org exists, provisioning switches to
`tenant_session` and adds sites through `repository.add_site` - which means the
plan's site cap applies to tenant one exactly as it applies to tenant two.
There is no provisioning path around a cap, for the same reason there is no
test backdoor into `verification.authorise`.

**Nothing is verified.** This mints verification tokens and hands them back;
there is no argument that marks a site verified. A tenant provisioned by the
most privileged code in the system is still uncrawlable until its owner proves
ownership, which is the only arrangement under which the gate means anything.

**Validation happens before the first write.** Every name, address, plan and
cadence is checked before the org row is created, so a bad argument leaves no
trace. The one thing that cannot be checked in advance is a failure partway
through; that case cleans up after itself rather than leaving a tenant with an
owner and no sites, which an operator would have to diagnose.

What this module does NOT do is decide anything about a customer. It has no
knowledge of any particular tenant: no name, no origin, no plan is special
here, and a test asserts that `app/` and `engine_ext/` contain no tenant's
address at all. Tenant one is a row.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlsplit

from sqlalchemy import delete
from sqlalchemy import func as sa_func
from sqlalchemy import select

from app import crawl, metering, repository, scheduler, verification
from app.db import admin_session, tenant_session
from app.models import Org, Site, User

logger = logging.getLogger("seo-agent.provisioning")

# The method a new tenant is told about first. `dns_txt` rather than `file` or
# `meta` because it is the one that does not need a deploy, and a customer who
# has to ship code before the product does anything is a customer who stalls.
DEFAULT_VERIFY_METHOD = "dns_txt"

# A default per-run page budget is a share of the month, never the whole of
# it: see `default_pages_budget`.
MIN_PAGES_BUDGET = 1

# Runs a month, by cadence, for working out that share. Weekly is rounded up
# from 4.35 so the arithmetic errs towards a smaller budget.
RUNS_PER_MONTH = {"daily": 30, "weekly": 5, "off": 1}


class ProvisioningError(Exception):
    """A tenant could not be created, with a reason an operator can act on."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def normalise_origin(raw: str) -> str:
    """An origin, or `ProvisioningError` saying what is wrong with it.

    Normalised here rather than at the point of use because an origin is an
    identity in this system: `Site` is unique on (org, origin), crawl
    authorisation is granted per origin, and two spellings of the same site
    would be two tenants' worth of rows for one customer.
    """
    text = (raw or "").strip()
    if not text:
        raise ProvisioningError("a site address cannot be empty")
    if "://" not in text:
        # Guessing https for them would mean the stored identity differs from
        # what the operator typed, and the first confusing support ticket
        # would be about why the token has to go somewhere else.
        raise ProvisioningError(
            f"{text!r} needs a scheme: write https://{text} if that is what you mean"
        )

    parts = urlsplit(text)
    if parts.scheme not in ("http", "https"):
        raise ProvisioningError(f"{text!r} must be http or https, not {parts.scheme!r}")
    if not parts.hostname:
        raise ProvisioningError(f"{text!r} has no host")
    if parts.username or parts.password:
        raise ProvisioningError("a site address must not carry credentials")
    if parts.path.strip("/") or parts.query or parts.fragment:
        raise ProvisioningError(
            f"{text!r} must be a bare origin: no path, query or fragment"
        )

    host = parts.hostname.lower()
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}"


def normalise_email(raw: str) -> str:
    text = (raw or "").strip().lower()
    if not text or "@" not in text or text.startswith("@") or text.endswith("@"):
        raise ProvisioningError(f"{raw!r} is not a usable email address")
    return text


def default_pages_budget(plan: metering.Plan, *, cadence: str, sites: int) -> int:
    """A site's share of the month's allowance, as its per-run budget.

    The rule is that a default configuration cannot spend the whole month in
    one run. An operator who wants a bigger budget can say so; what should not
    happen is a tenant whose first weekly run eats the allowance and whose
    second is refused, because that reads as the product being broken rather
    than as a setting being wrong.
    """
    runs = RUNS_PER_MONTH.get(cadence, RUNS_PER_MONTH["weekly"])
    share = plan.pages_per_month // max(1, runs * max(1, sites))
    return max(MIN_PAGES_BUDGET, min(share, crawl.MAX_AUDIT_PAGES))


# ---------------------------------------------------------------------------
# What provisioning returns
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SiteCredential:
    """One site, and what its owner has to publish to prove they own it."""

    site_id: uuid.UUID
    origin: str
    verify_token: str
    pages_budget: int
    cadence: str

    def instructions(self, method: str = DEFAULT_VERIFY_METHOD) -> dict[str, Any]:
        return verification.instructions(self.origin, self.verify_token, method)


@dataclass(frozen=True)
class Tenant:
    org_id: uuid.UUID
    name: str
    plan: str
    owner_email: str
    owner_id: uuid.UUID
    sites: tuple[SiteCredential, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "org_id": str(self.org_id),
            "name": self.name,
            "plan": self.plan,
            "owner_email": self.owner_email,
            "sites": [
                {
                    "site_id": str(site.site_id),
                    "origin": site.origin,
                    "cadence": site.cadence,
                    "pages_budget": site.pages_budget,
                    "verified": False,
                }
                for site in self.sites
            ],
        }

    def render_welcome(self, method: str = DEFAULT_VERIFY_METHOD) -> str:
        """What to send the customer. Says plainly that nothing runs yet."""
        plan = metering.plan_for(self.plan)
        out = [
            f"{self.name} is set up on plan {plan.name}.",
            f"Allowance: {plan.pages_per_month:,} page(s) a month, "
            f"{plan.sites} site(s).",
            f"Owner: {self.owner_email}",
            "",
        ]
        for site in self.sites:
            steps = site.instructions(method)
            out.append(f"{site.origin}")
            out.append(f"  Audits: {site.cadence}, up to {site.pages_budget} page(s) a run")
            # Every key the method offers, rather than a list of the ones
            # dns_txt happens to use: a method whose instructions gain a field
            # should not quietly stop telling the customer about it.
            for key, value in steps.items():
                if key == "method":
                    continue
                shown = ", ".join(value) if isinstance(value, list) else value
                out.append(f"  {key.replace('_', ' ')}: {shown}")
            out.append("")
        out.append(
            "No site is verified and nothing will be crawled until ownership is "
            "proven. Verification is re-checked automatically, so the first run "
            "happens on the next scheduled slot after it succeeds."
        )
        return "\n".join(out)


# ---------------------------------------------------------------------------
# Provisioning
# ---------------------------------------------------------------------------


def provision_tenant(
    *,
    name: str,
    owner_email: str,
    plan: str = metering.DEFAULT_PLAN,
    origins: tuple[str, ...] | list[str] = (),
    vertical: str = "finance_in",
    cadence: str = "weekly",
    run_weekday: int = 0,
    run_hour: int = 3,
    pages_budget: Optional[int] = None,
    now: Optional[datetime] = None,
) -> Tenant:
    """Create an org, its first user, and its sites. Nothing is verified.

    Raises `ProvisioningError` for a bad argument, `metering.UnknownPlan` for a
    plan that is not in the rate card, and `metering.CapExceeded` when the
    requested sites would exceed what the plan allows - all of them before the
    first row is written.
    """
    moment = now or _now()

    label = (name or "").strip()
    if not label:
        raise ProvisioningError("a tenant needs a name")
    email = normalise_email(owner_email)
    rate = metering.plan_for(plan)
    if cadence not in scheduler.CADENCES:
        raise ProvisioningError(
            f"cadence must be one of {scheduler.CADENCES}, not {cadence!r}"
        )
    if not 0 <= run_weekday <= 6:
        raise ProvisioningError("run_weekday is 0 (Monday) to 6 (Sunday)")
    if not 0 <= run_hour <= 23:
        raise ProvisioningError("run_hour is 0 to 23")
    if pages_budget is not None and pages_budget < MIN_PAGES_BUDGET:
        raise ProvisioningError("pages_budget must be at least 1")
    if not (vertical or "").strip():
        raise ProvisioningError("a site needs a vertical")

    wanted: list[str] = []
    for raw in origins:
        origin = normalise_origin(raw)
        if origin in wanted:
            raise ProvisioningError(f"{origin} was given twice")
        wanted.append(origin)

    # Checked here as well as inside `add_site`, so an operator asking for four
    # sites on a three-site plan is told before any of them is created rather
    # than after three.
    if len(wanted) > rate.sites:
        raise metering.CapExceeded(metering.decide_sites(rate.sites, plan=rate))

    budget = pages_budget or default_pages_budget(
        rate, cadence=cadence, sites=max(1, len(wanted))
    )

    org_id, owner_id = _create_org(label, email=email, plan=rate.name)
    try:
        credentials = _create_sites(
            org_id,
            origins=tuple(wanted),
            vertical=vertical.strip(),
            cadence=cadence,
            run_weekday=run_weekday,
            run_hour=run_hour,
            pages_budget=budget,
            now=moment,
        )
    except Exception:
        # An org with an owner and no sites is a state an operator would have
        # to diagnose, and re-running the same command would pile up more of
        # them. Cleaned up here, with the original failure re-raised.
        _delete_org(org_id)
        raise

    return Tenant(
        org_id=org_id,
        name=label,
        plan=rate.name,
        owner_email=email,
        owner_id=owner_id,
        sites=credentials,
    )


def _create_org(name: str, *, email: str, plan: str) -> tuple[uuid.UUID, uuid.UUID]:
    """The one admin-session step: an org and the user who owns it."""
    with admin_session() as session:
        clash = session.scalar(select(User.id).where(User.email == email))
        if clash is not None:
            # Checked rather than left to the unique constraint so the message
            # names the problem. Emails are unique across orgs: login happens
            # before a tenant is known, so one address cannot mean two people.
            raise ProvisioningError(f"{email} already has an account")
        org = Org(name=name, plan=plan)
        session.add(org)
        session.flush()
        owner = User(org_id=org.id, email=email, role="owner")
        session.add(owner)
        session.flush()
        return org.id, owner.id


def _create_sites(
    org_id: uuid.UUID,
    *,
    origins: tuple[str, ...],
    vertical: str,
    cadence: str,
    run_weekday: int,
    run_hour: int,
    pages_budget: int,
    now: datetime,
) -> tuple[SiteCredential, ...]:
    """Sites, through the tenant session and the ordinary repository function.

    `repository.add_site` enforces the plan's site cap and leaves the site
    unverified; `scheduler.apply_cadence` is the one place `next_run_at` is
    computed. Provisioning deliberately uses both rather than writing rows of
    its own, so a new tenant starts in exactly the state the product maintains.
    """
    out: list[SiteCredential] = []
    with tenant_session(org_id) as session:
        for origin in origins:
            site = repository.add_site(
                session, org_id=org_id, origin=origin, vertical=vertical
            )
            scheduler.apply_cadence(
                session,
                site,
                cadence=cadence,
                run_weekday=run_weekday,
                run_hour=run_hour,
                pages_budget=pages_budget,
                now=now,
            )
            out.append(
                SiteCredential(
                    site_id=site.id,
                    origin=site.origin,
                    verify_token=site.verify_token,
                    pages_budget=site.pages_budget,
                    cadence=site.cadence,
                )
            )
    return tuple(out)


def _delete_org(org_id: uuid.UUID) -> None:
    """One DELETE, and the database cascades.

    Deliberately a Core statement rather than `session.delete(org)`. The ORM
    delete loads the relationship and nulls each child's `org_id` instead of
    letting the `ON DELETE CASCADE` fire - which fails outright against a
    NOT NULL column, as it did the first time this was asked to remove an org
    that actually had a site under it. The rollback path that used to be its
    only caller never had one.

    Issuing the DELETE directly means the schema's own cascades do the work,
    which is the point of having declared them: this function cannot fall
    behind a table added later.
    """
    with admin_session() as session:
        session.execute(delete(Org).where(Org.id == org_id))


# ---------------------------------------------------------------------------
# Looking at what exists
# ---------------------------------------------------------------------------


class NotPurgeable(Exception):
    """This org cannot be destroyed yet, and the message says what is missing."""


def purge_org(org_id: uuid.UUID, *, confirm: str) -> dict[str, Any]:
    """Destroy one organisation's data for good. The only thing here that does.

    An operator act, not a route, and the only irreversible one in the whole
    product. The customer-facing act is `POST /org/close`, which stops
    everything and keeps the rows - so the export still works and a closure
    made by mistake can be undone.

    Two gates, both annoying on purpose:

    * the account must already be closed, so purging is always the second step
      and never a slip while looking at a live customer;
    * `confirm` must be the organisation's exact name, as typed in the
      closure.

    What it deletes is the org row. Everything else goes with it through the
    `ON DELETE CASCADE` on every child table - which is the point of having
    declared them that way, rather than this function knowing the schema and
    falling behind it. `activity.site_id` is `SET NULL`, but the activity rows
    are themselves children of the org, so they go too.
    """
    with admin_session() as session:
        org = session.get(Org, org_id)
        if org is None:
            raise LookupError(f"org {org_id} not found")
        name = org.name
        if not org.is_closed:
            raise NotPurgeable(
                f"{name!r} is not closed. Closing is the customer's act and "
                "comes first; purge destroys what closing kept."
            )
        if (confirm or "").strip() != name:
            raise NotPurgeable(
                "type the organisation's exact name to confirm destroying it"
            )
        closed_at = org.closed_at

    # Counted before the delete, so the operator is told what went rather than
    # being told "done" about an unknown quantity.
    counts = {}
    with tenant_session(org_id) as session:
        from app import export as export_module

        for label, (model, _columns) in export_module.TABLES.items():
            if label == "organisation":
                continue
            counts[label] = len(session.scalars(select(model)).all())

    _delete_org(org_id)
    return {
        "org_id": str(org_id),
        "name": name,
        "closed_at": closed_at.isoformat() if closed_at else None,
        "deleted": counts,
    }


def tenant_summary(org_id: uuid.UUID, *, now: Optional[datetime] = None) -> dict[str, Any]:
    """One tenant as an operator wants to see it: plan, sites, usage, schedule.

    Read through `tenant_session`, so this cannot accidentally report another
    org's rows even though the caller supplied an id.
    """
    moment = now or _now()
    with admin_session() as session:
        org = session.get(Org, org_id)
        if org is None:
            raise LookupError(f"org {org_id} not found")
        name, plan_name = org.name, org.plan

    with tenant_session(org_id) as session:
        sites = list(session.scalars(select(Site).order_by(Site.created_at)).all())
        usage = repository.usage_in_period(session, now=moment)
        rows = [
            {
                "site_id": str(site.id),
                "origin": site.origin,
                "vertical": site.vertical,
                "verified": site.is_verified,
                "cadence": site.cadence,
                "pages_budget": site.pages_budget,
                "next_run_at": site.next_run_at.isoformat() if site.next_run_at else None,
                "last_run_at": site.last_run_at.isoformat() if site.last_run_at else None,
                "consecutive_failures": site.consecutive_failures,
            }
            for site in sites
        ]

    try:
        plan = metering.plan_for(plan_name)
        allowance = {
            "pages_per_month": plan.pages_per_month,
            "pages_used": metering.pages_used(usage),
            "sites": plan.sites,
        }
    except metering.UnknownPlan as exc:
        # Reported rather than raised: an operator listing tenants to find the
        # misconfigured one should not be stopped by it.
        allowance = {"error": str(exc)}

    return {
        "org_id": str(org_id),
        "name": name,
        "plan": plan_name,
        "allowance": allowance,
        "sites": rows,
    }


def list_tenants(*, now: Optional[datetime] = None) -> list[dict[str, Any]]:
    """Every tenant. Unscoped by necessity, like `worker.org_ids`."""
    with admin_session() as session:
        ids = list(session.scalars(select(Org.id).order_by(Org.created_at)).all())
    return [tenant_summary(org_id, now=now) for org_id in ids]


def tenant_count() -> int:
    with admin_session() as session:
        return int(session.scalar(select(sa_func.count()).select_from(Org)) or 0)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.provisioning",
        description="Create a tenant, or list the tenants that exist.",
    )
    parser.add_argument("--list", action="store_true", help="list tenants and exit")
    parser.add_argument("--name", help="the customer's name")
    parser.add_argument("--owner", help="the owner's email address")
    parser.add_argument(
        "--plan",
        default=metering.DEFAULT_PLAN,
        choices=sorted(metering.PLANS),
        help=f"rate-card plan (default {metering.DEFAULT_PLAN})",
    )
    parser.add_argument(
        "--site",
        action="append",
        default=[],
        metavar="ORIGIN",
        help="a site origin, e.g. https://example.in; repeatable",
    )
    parser.add_argument("--vertical", default="finance_in")
    parser.add_argument("--cadence", default="weekly", choices=list(scheduler.CADENCES))
    parser.add_argument("--weekday", type=int, default=0, help="0 is Monday")
    parser.add_argument("--hour", type=int, default=3, help="UTC hour to run at")
    parser.add_argument("--pages-budget", type=int, default=None)
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--purge",
        metavar="ORG_ID",
        help=(
            "destroy a closed organisation's data for good. Irreversible; "
            "requires --confirm with the organisation's exact name"
        ),
    )
    parser.add_argument(
        "--confirm", help="the organisation's exact name, for --purge"
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = _parser().parse_args(argv)

    if args.list:
        tenants = list_tenants()
        print(json.dumps(tenants, indent=2) if args.json else _render_list(tenants))
        return 0

    if args.purge:
        try:
            result = purge_org(uuid.UUID(args.purge), confirm=args.confirm or "")
        except (LookupError, NotPurgeable, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(
            json.dumps(result, indent=2)
            if args.json
            else f"destroyed {result['name']!r} and {sum(result['deleted'].values())} rows"
        )
        return 0

    if not args.name or not args.owner:
        _parser().error("--name and --owner are required unless --list is given")

    try:
        tenant = provision_tenant(
            name=args.name,
            owner_email=args.owner,
            plan=args.plan,
            origins=tuple(args.site),
            vertical=args.vertical,
            cadence=args.cadence,
            run_weekday=args.weekday,
            run_hour=args.hour,
            pages_budget=args.pages_budget,
        )
    except (ProvisioningError, metering.MeteringError) as exc:
        # A refusal, not a crash: an operator mistyping an address should get
        # one line, not a traceback.
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(tenant.summary(), indent=2) if args.json else tenant.render_welcome())
    return 0


def _render_list(tenants: list[dict[str, Any]]) -> str:
    if not tenants:
        return "no tenants"
    out: list[str] = []
    for tenant in tenants:
        allowance = tenant["allowance"]
        used = allowance.get("pages_used")
        cap = allowance.get("pages_per_month")
        usage = f"{used:,}/{cap:,} page(s) this period" if cap is not None else allowance.get("error", "")
        out.append(f"{tenant['name']}  [{tenant['plan']}]  {usage}")
        for site in tenant["sites"]:
            state = "verified" if site["verified"] else "UNVERIFIED"
            out.append(
                f"    {site['origin']}  {state}  {site['cadence']}  "
                f"budget {site['pages_budget']}  next {site['next_run_at'] or '-'}"
            )
    return "\n".join(out)


__all__ = [
    "DEFAULT_VERIFY_METHOD",
    "ProvisioningError",
    "SiteCredential",
    "Tenant",
    "default_pages_budget",
    "list_tenants",
    "main",
    "normalise_email",
    "normalise_origin",
    "NotPurgeable",
    "provision_tenant",
    "purge_org",
    "tenant_count",
    "tenant_summary",
]


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
