"""The weekly email: what changed, and how much of it we actually looked at.

This is where every honesty rule in the codebase has to survive contact with
prose, because an email is read quickly and believed completely.

**Changes come first, totals second.** "You have 412 open findings" is not
news and cannot be acted on. "Three things broke this week, one of them on a
template covering 1,240 pages" is both. The digest is a diff with context, not
a status dump.

**A count we inferred is never written as a count we measured.** A pattern
covering 1,240 URLs of which 4 were audited produces "likely affects ~1,240
pages (4 checked)", never "affects 1,240 pages". When the crawl could not
enumerate the site at all, the number is a floor and says "at least". This
reads as pedantic until the first customer checks, finds the real number is
900, and stops believing the rest of the email.

**Heuristics are labelled in the email too.** A finding the engine itself
disclaims as a display heuristic rather than a ranking rule carries that
label. Flattening it into "problem" in the summary would launder a hedge that
exists for a reason.

**Nothing is sent when nothing changed.** An email every week regardless is an
email nobody opens by week five, which also means the one that matters is
missed.

Rendering is plain text with an HTML sibling, both built here from one payload
so they cannot disagree. No template engine: this is a handful of sections, and
a dependency whose job is string substitution is not worth the audit surface
for something that goes into customers' inboxes.
"""

from __future__ import annotations

import html as html_escape
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from sqlalchemy.orm import Session

from app import email as email_module
from app import metering, repository
from app.models import FindingState, Notification, Site, UrlPattern

logger = logging.getLogger("seo-agent.digest")

DIGEST_WINDOW = timedelta(days=7)

# How many findings to list per section. Beyond this the email becomes a
# database export; the count is still stated so nothing is hidden, and the
# rest live in the app.
MAX_LISTED = 10
MAX_PATTERNS = 5

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# The payload
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PatternLine:
    """One URL shape, with the measured and the inferred kept apart."""

    pattern: str
    urls_seen: int
    urls_audited: int
    count_is_lower_bound: bool
    findings: int
    representative_url: Optional[str] = None

    @property
    def is_extrapolated(self) -> bool:
        return self.urls_audited < self.urls_seen

    def scope_phrase(self) -> str:
        """How to describe this pattern's reach without overstating it."""
        if not self.is_extrapolated:
            noun = "page" if self.urls_seen == 1 else "pages"
            return f"all {self.urls_seen} {noun} checked"
        at_least = "at least " if self.count_is_lower_bound else ""
        return (
            f"likely affects {at_least}~{self.urls_seen} pages "
            f"({self.urls_audited} checked)"
        )


@dataclass(frozen=True)
class FindingLine:
    check_id: str
    severity: str
    url: str
    is_heuristic: bool = False

    def label(self) -> str:
        suffix = " [heuristic]" if self.is_heuristic else ""
        return f"{self.severity}: {self.check_id}{suffix}"


@dataclass
class SiteDigest:
    origin: str
    site_id: uuid.UUID
    window_start: datetime
    window_end: datetime
    new: list[FindingLine] = field(default_factory=list)
    regressed: list[FindingLine] = field(default_factory=list)
    fixed: list[FindingLine] = field(default_factory=list)
    open_counts: dict[str, int] = field(default_factory=dict)
    still_open_total: int = 0
    patterns: list[PatternLine] = field(default_factory=list)
    runs: int = 0
    pages_audited: int = 0
    urls_known: int = 0
    inventory_complete: bool = True
    partial_note: Optional[str] = None

    @property
    def has_changes(self) -> bool:
        return bool(self.new or self.regressed or self.fixed)

    @property
    def open_total(self) -> int:
        return sum(self.open_counts.values())

    def subject(self) -> str:
        """The subject line carries the news, because many people read only it."""
        host = self.origin.split("//")[-1].rstrip("/")
        if self.regressed:
            return f"{host}: {len(self.regressed)} regressed, {len(self.new)} new"
        if self.new and self.fixed:
            return f"{host}: {len(self.new)} new, {len(self.fixed)} fixed"
        if self.new:
            noun = "issue" if len(self.new) == 1 else "issues"
            return f"{host}: {len(self.new)} new SEO {noun}"
        if self.fixed:
            noun = "issue" if len(self.fixed) == 1 else "issues"
            return f"{host}: {len(self.fixed)} {noun} fixed"
        return f"{host}: no change this week"

    def as_payload(self) -> dict[str, Any]:
        """Stored on the notification row, so support can see what we said."""
        return {
            "origin": self.origin,
            "window_start": self.window_start.isoformat(),
            "window_end": self.window_end.isoformat(),
            "counts": {
                "new": len(self.new),
                "regressed": len(self.regressed),
                "fixed": len(self.fixed),
                "still_open": self.still_open_total,
            },
            "open_by_severity": dict(self.open_counts),
            "runs": self.runs,
            "pages_audited": self.pages_audited,
            "urls_known": self.urls_known,
            "inventory_complete": self.inventory_complete,
        }


def _line(state: FindingState) -> FindingLine:
    return FindingLine(
        check_id=state.check_id,
        severity=state.severity,
        url=state.url,
        is_heuristic=bool(state.is_heuristic),
    )


def _sort_key(line: FindingLine) -> tuple[int, str, str]:
    try:
        rank = SEVERITY_ORDER.index(line.severity)
    except ValueError:
        rank = len(SEVERITY_ORDER)
    return (rank, line.check_id, line.url)


def build_site_digest(
    session: Session,
    site: Site,
    *,
    now: Optional[datetime] = None,
    window: timedelta = DIGEST_WINDOW,
) -> SiteDigest:
    """Assemble the week for one site from what the database already knows.

    Derived from `finding_state` timestamps rather than a change journal, so
    the email cannot disagree with what the app shows. See
    `repository.findings_changed_since`.
    """
    moment = now or _now()
    since = moment - window
    buckets = repository.findings_changed_since(session, site.id, since)

    digest = SiteDigest(
        origin=site.origin,
        site_id=site.id,
        window_start=since,
        window_end=moment,
    )
    digest.new = sorted((_line(s) for s in buckets["new"]), key=_sort_key)
    digest.regressed = sorted((_line(s) for s in buckets["regressed"]), key=_sort_key)
    digest.fixed = sorted((_line(s) for s in buckets["fixed"]), key=_sort_key)
    digest.still_open_total = len(buckets["still_open"]) + len(buckets["new"]) + len(
        buckets["regressed"]
    )

    counts: dict[str, int] = {}
    for state in buckets["new"] + buckets["regressed"] + buckets["still_open"]:
        counts[state.severity] = counts.get(state.severity, 0) + 1
    digest.open_counts = {
        severity: counts[severity] for severity in SEVERITY_ORDER if severity in counts
    }

    runs = repository.runs_since(session, site.id, since)
    digest.runs = len(runs)
    digest.pages_audited = sum(run.pages_crawled or 0 for run in runs)
    # A note on the most recent run, if it completed partially. Worth carrying
    # into the email: "we checked 38 of 42 pages" changes how much weight the
    # reader should put on an absence of findings.
    for run in reversed(runs):
        if run.error:
            digest.partial_note = run.error
            break

    latest = runs[-1] if runs else None
    if latest is not None:
        patterns = repository.patterns_for_run(session, latest.id)
        digest.patterns = _pattern_lines(session, site, latest.id, patterns)
        digest.urls_known = sum(p.urls_seen for p in patterns)
        digest.inventory_complete = not any(p.count_is_lower_bound for p in patterns)
    return digest


def _pattern_lines(
    session: Session, site: Site, run_id: uuid.UUID, patterns: list[UrlPattern]
) -> list[PatternLine]:
    """Patterns that produced findings on the latest run, biggest reach first.

    Sorted by reach rather than by finding count: a template problem on 1,240
    pages is the lead story even if it is one fingerprint, and a long tail of
    one-off pages is not.
    """
    from sqlalchemy import func, select

    from app.models import Finding

    counted = dict(
        session.execute(
            select(Finding.url_pattern, func.count())
            .where(Finding.run_id == run_id)
            .group_by(Finding.url_pattern)
        ).all()
    )
    lines = [
        PatternLine(
            pattern=row.pattern,
            urls_seen=row.urls_seen,
            urls_audited=row.urls_audited,
            count_is_lower_bound=row.count_is_lower_bound,
            findings=int(counted.get(row.pattern, 0)),
            representative_url=row.representative_url,
        )
        for row in patterns
    ]
    lines = [line for line in lines if line.findings]
    lines.sort(key=lambda line: (-line.urls_seen, line.pattern))
    return lines[:MAX_PATTERNS]


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _section(title: str, lines: list[FindingLine]) -> list[str]:
    if not lines:
        return []
    out = [f"{title} ({len(lines)})"]
    for line in lines[:MAX_LISTED]:
        out.append(f"  - {line.label()}")
        out.append(f"    {line.url}")
    if len(lines) > MAX_LISTED:
        out.append(f"  ... and {len(lines) - MAX_LISTED} more")
    return out + [""]


def render_text(digest: SiteDigest) -> str:
    start = digest.window_start.date().isoformat()
    end = digest.window_end.date().isoformat()
    out = [
        f"{digest.origin}",
        f"SEO changes, {start} to {end}",
        "",
    ]
    out += _section("Regressed (came back)", digest.regressed)
    out += _section("New", digest.new)
    out += _section("Fixed", digest.fixed)

    if digest.open_counts:
        breakdown = ", ".join(
            f"{count} {severity}" for severity, count in digest.open_counts.items()
        )
        out += [f"Still open: {digest.open_total} ({breakdown})", ""]

    if digest.patterns:
        out.append("Where it is concentrated")
        for line in digest.patterns:
            noun = "finding" if line.findings == 1 else "findings"
            out.append(f"  - {line.pattern}: {line.findings} {noun}, {line.scope_phrase()}")
            if line.representative_url:
                out.append(f"    e.g. {line.representative_url}")
        out.append("")

    coverage = [f"{digest.runs} run(s), {digest.pages_audited} page(s) audited"]
    if digest.urls_known:
        known = (
            f"at least {digest.urls_known}"
            if not digest.inventory_complete
            else str(digest.urls_known)
        )
        coverage.append(f"{known} URL(s) known")
    out.append("Coverage: " + "; ".join(coverage))
    if digest.partial_note:
        out.append(f"Note: {digest.partial_note}")
    if not digest.inventory_complete:
        out.append(
            "The site could not be fully enumerated, so page counts are "
            "lower bounds rather than totals."
        )
    out.append("")
    out.append(UNSUBSCRIBE_NOTE)
    return "\n".join(out).rstrip() + "\n"


def _html_section(title: str, lines: list[FindingLine]) -> str:
    if not lines:
        return ""
    items = "".join(
        "<li><strong>{label}</strong><br><code>{url}</code></li>".format(
            label=html_escape.escape(line.label()),
            url=html_escape.escape(line.url),
        )
        for line in lines[:MAX_LISTED]
    )
    more = (
        f"<p>... and {len(lines) - MAX_LISTED} more</p>"
        if len(lines) > MAX_LISTED
        else ""
    )
    return (
        f"<h3>{html_escape.escape(title)} ({len(lines)})</h3><ul>{items}</ul>{more}"
    )


def render_html(digest: SiteDigest) -> str:
    """The same payload as the text version.

    Everything from the database is escaped. A URL or a check message is
    customer-controlled content going into other people's mail clients, and a
    digest that can be made to carry markup is a stored-XSS vector with a
    distribution list attached.
    """
    start = digest.window_start.date().isoformat()
    end = digest.window_end.date().isoformat()
    parts = [
        f"<h2>{html_escape.escape(digest.origin)}</h2>",
        f"<p>SEO changes, {start} to {end}</p>",
        _html_section("Regressed (came back)", digest.regressed),
        _html_section("New", digest.new),
        _html_section("Fixed", digest.fixed),
    ]
    if digest.open_counts:
        breakdown = ", ".join(
            f"{count} {html_escape.escape(severity)}"
            for severity, count in digest.open_counts.items()
        )
        parts.append(f"<p><strong>Still open:</strong> {digest.open_total} ({breakdown})</p>")
    if digest.patterns:
        rows = "".join(
            "<li><code>{pattern}</code>: {findings} finding(s), {scope}</li>".format(
                pattern=html_escape.escape(line.pattern),
                findings=line.findings,
                scope=html_escape.escape(line.scope_phrase()),
            )
            for line in digest.patterns
        )
        parts.append(f"<h3>Where it is concentrated</h3><ul>{rows}</ul>")
    coverage = f"{digest.runs} run(s), {digest.pages_audited} page(s) audited"
    parts.append(f"<p style=\"color:#666\">Coverage: {coverage}</p>")
    if digest.partial_note:
        parts.append(
            f"<p style=\"color:#666\">Note: {html_escape.escape(digest.partial_note)}</p>"
        )
    if not digest.inventory_complete:
        parts.append(
            "<p style=\"color:#666\">The site could not be fully enumerated, so page "
            "counts are lower bounds rather than totals.</p>"
        )
    return "".join(part for part in parts if part)


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------


# Said in the mail itself, because somebody who was added by a colleague needs
# to know how to stop it without asking that colleague. There is no one-click
# link on purpose: an unauthenticated unsubscribe URL is a credential in a
# query string, mailed in clear, and every recipient of this already has an
# account they can sign in to with a code sent to this same address.
UNSUBSCRIBE_NOTE = (
    "You get this because you are on this account's team. To stop these "
    "weekly reports, sign in and turn them off under notifications; mail "
    "about the account itself still reaches the owners."
)


def digest_dedupe_key(site: Site, moment: datetime) -> str:
    """One digest per site per cadence period.

    Keyed on the ISO week for a weekly site and the date for a daily one, so
    the key is derived from the customer's own schedule rather than from
    whenever a worker happened to tick.
    """
    if (site.cadence or "weekly") == "daily":
        return f"digest:{site.id}:{moment.date().isoformat()}"
    year, week, _ = moment.isocalendar()
    return f"digest:{site.id}:{year}-W{week:02d}"


def send_site_digest(
    session: Session,
    site: Site,
    *,
    sender: Optional[Callable[..., str]] = None,
    now: Optional[datetime] = None,
    config: Optional[email_module.MailConfig] = None,
) -> Optional[uuid.UUID]:
    """Build and send one site's digest. Returns the notification id, or None.

    None means nothing was sent, for one of three reasons that are all normal:
    nothing changed, nobody to send to, or this period's digest has already
    gone. Only the third leaves a row, because it already had one.
    """
    moment = now or _now()
    digest = build_site_digest(session, site, now=moment)
    if not digest.has_changes:
        # No row, and deliberately so: claiming the key would mean a real
        # change later in the same window could not be reported.
        logger.info("no digest for %s: nothing changed", site.origin)
        return None

    recipients = repository.org_notification_recipients(session, kind="digest")
    if not recipients:
        logger.warning("no recipients for org of %s", site.origin)
        return None

    row = repository.claim_notification(
        session,
        org_id=site.org_id,
        site_id=site.id,
        kind="weekly_digest",
        dedupe_key=digest_dedupe_key(site, moment),
        recipient=", ".join(recipients),
        subject=digest.subject(),
        payload=digest.as_payload(),
    )
    if row is None:
        logger.info("digest for %s already claimed for this period", site.origin)
        return None

    _deliver(
        session,
        row,
        recipients=recipients,
        subject=digest.subject(),
        text=render_text(digest),
        html=render_html(digest),
        sender=sender,
        config=config,
        now=moment,
    )
    return row.id


VERIFICATION_FAILED_SUBJECT = "Action needed: we can no longer verify {host}"


def render_verification_failed(site: Site, result: Any) -> tuple[str, str]:
    """Text and HTML for "your verification stopped working".

    Says plainly that crawling has stopped. The failure mode this exists to
    prevent is the product going quiet and the customer assuming their site is
    clean, which is the worst possible misreading of silence.
    """
    host = site.origin.split("//")[-1].rstrip("/")
    detail = getattr(result, "detail", "") or ""
    method = getattr(result, "method", site.verify_method or "dns_txt")
    text = (
        f"We could not re-verify ownership of {host}.\n\n"
        f"Method: {method}\n"
        f"What we found: {detail}\n\n"
        "Scheduled audits for this site are paused until verification "
        "succeeds again. Nothing has been deleted, and past findings are "
        "still in the app.\n\n"
        "Verification is re-checked automatically, so if you republish the "
        "record or file, the next run will pick it up.\n"
    )
    html = (
        f"<h2>We could not re-verify {html_escape.escape(host)}</h2>"
        f"<p><strong>Method:</strong> {html_escape.escape(str(method))}<br>"
        f"<strong>What we found:</strong> {html_escape.escape(detail)}</p>"
        "<p>Scheduled audits for this site are <strong>paused</strong> until "
        "verification succeeds again. Nothing has been deleted, and past "
        "findings are still in the app.</p>"
        "<p>Verification is re-checked automatically, so if you republish the "
        "record or file, the next run will pick it up.</p>"
    )
    return text, html


def send_verification_failed(
    session: Session,
    site: Site,
    result: Any,
    *,
    sender: Optional[Callable[..., str]] = None,
    now: Optional[datetime] = None,
    config: Optional[email_module.MailConfig] = None,
) -> Optional[uuid.UUID]:
    """Tell the owner their verification broke. At most one a day per site."""
    moment = now or _now()
    recipients = repository.org_notification_recipients(session, kind="account")
    if not recipients:
        return None

    host = site.origin.split("//")[-1].rstrip("/")
    subject = VERIFICATION_FAILED_SUBJECT.format(host=host)
    row = repository.claim_notification(
        session,
        org_id=site.org_id,
        site_id=site.id,
        kind="verification_failed",
        # Daily, not per-attempt: a scheduler backing off every hour must not
        # turn one broken TXT record into twenty-four emails.
        dedupe_key=f"verify-failed:{site.id}:{moment.date().isoformat()}",
        recipient=", ".join(recipients),
        subject=subject,
        payload={"detail": getattr(result, "detail", ""), "origin": site.origin},
    )
    if row is None:
        return None

    text, html = render_verification_failed(site, result)
    _deliver(
        session,
        row,
        recipients=recipients,
        subject=subject,
        text=text,
        html=html,
        sender=sender,
        config=config,
        now=moment,
    )
    return row.id


CAP_REACHED_SUBJECT = "Your audit allowance for {period} is used up"


def render_cap_reached(decision: Any, *, period: str) -> tuple[str, str]:
    """Text and HTML for "we have stopped auditing because the plan ran out".

    Same reasoning as the verification notice: the product going quiet is the
    thing to prevent, because a customer who stops hearing from it concludes
    their site is clean. It says what the numbers were, so the message can be
    checked rather than believed.
    """
    used = getattr(decision, "used", 0)
    limit = getattr(decision, "limit", 0)
    plan = getattr(decision, "plan", "")
    text = (
        f"Scheduled audits are paused for the rest of {period}.\n\n"
        f"Plan: {plan}\n"
        f"Pages used this period: {used:,} of {limit:,}\n\n"
        "Nothing has been deleted and past findings are still in the app. "
        "Audits resume automatically at the start of the next period, or "
        "immediately on a larger plan.\n"
    )
    html = (
        f"<h2>Audit allowance used up for {html_escape.escape(period)}</h2>"
        f"<p><strong>Plan:</strong> {html_escape.escape(str(plan))}<br>"
        f"<strong>Pages used this period:</strong> {used:,} of {limit:,}</p>"
        "<p>Scheduled audits are <strong>paused</strong> for the rest of the "
        "period. Nothing has been deleted, and past findings are still in the "
        "app.</p>"
        "<p>Audits resume automatically at the start of the next period, or "
        "immediately on a larger plan.</p>"
    )
    return text, html


def send_cap_reached(
    session: Session,
    site: Site,
    decision: Any,
    *,
    sender: Optional[Callable[..., str]] = None,
    now: Optional[datetime] = None,
    config: Optional[email_module.MailConfig] = None,
) -> Optional[uuid.UUID]:
    """Tell the org its allowance is gone. At most one per billing period.

    Deduplicated by org and period rather than by site and day, because the
    allowance is an org-level fact: ten capped sites are one piece of news, and
    sending it ten times would be the service shouting about its own billing.
    """
    moment = now or _now()
    recipients = repository.org_notification_recipients(session, kind="account")
    if not recipients:
        return None

    period = metering.period_label(metering.period_bounds(moment)[0])
    subject = CAP_REACHED_SUBJECT.format(period=period)
    row = repository.claim_notification(
        session,
        org_id=site.org_id,
        site_id=None,
        kind="cap_reached",
        dedupe_key=f"cap-reached:{site.org_id}:{moment.strftime('%Y-%m')}",
        recipient=", ".join(recipients),
        subject=subject,
        payload={"decision": decision.summary() if hasattr(decision, "summary") else {}},
    )
    if row is None:
        return None

    text, html = render_cap_reached(decision, period=period)
    _deliver(
        session,
        row,
        recipients=recipients,
        subject=subject,
        text=text,
        html=html,
        sender=sender,
        config=config,
        now=moment,
    )
    return row.id


def _deliver(
    session: Session,
    row: Notification,
    *,
    recipients: list[str],
    subject: str,
    text: str,
    html: str,
    sender: Optional[Callable[..., str]],
    config: Optional[email_module.MailConfig],
    now: datetime,
) -> None:
    """Hand the message to the provider and record what happened.

    Never raises. A failed email must not roll back the audit it describes:
    the findings are the valuable part and they are already written. The
    failure goes on the row, where an operator can see it.
    """
    send = sender or email_module.send
    try:
        message_id = send(
            to=recipients,
            subject=subject,
            text=text,
            html=html,
            idempotency_key=row.dedupe_key,
            config=config,
        )
    except email_module.EmailNotConfigured as exc:
        # We had something to say and no way to say it. Recorded as suppressed
        # rather than failed: nothing is wrong with the message.
        repository.mark_notification_suppressed(session, row, str(exc))
        logger.warning("digest not sent: %s", exc)
        return
    except Exception as exc:
        repository.mark_notification_failed(session, row, f"{type(exc).__name__}: {exc}")
        logger.warning("email send failed: %s", exc)
        return
    repository.mark_notification_sent(
        session, row, provider_message_id=message_id, now=now
    )
    # Metered only on a message the provider accepted. A suppressed or failed
    # email cost nothing and told the customer nothing, and billing either way
    # would make the meter disagree with the notification row beside it.
    repository.record_usage(
        session,
        kind="email_sent",
        quantity=1,
        org_id=row.org_id,
        site_id=row.site_id,
        now=now,
    )


__all__ = [
    "CAP_REACHED_SUBJECT",
    "DIGEST_WINDOW",
    "FindingLine",
    "PatternLine",
    "SiteDigest",
    "build_site_digest",
    "digest_dedupe_key",
    "render_html",
    "render_text",
    "render_cap_reached",
    "render_verification_failed",
    "send_cap_reached",
    "send_site_digest",
    "send_verification_failed",
]
