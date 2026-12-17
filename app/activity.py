"""What happened in an organisation, and who did it.

Three columns elsewhere already answer "who" for one act each -
`finding_state.ignored_by`, `proposals.decided_by`, `api_keys.created_by` -
and all three go null when the person leaves. That is correct for them: they
describe the current state of one row. It is wrong for a record of what
happened, which is what `models.Activity` is and what this module writes.

Two rules hold the whole thing together.

**A line is written in the same transaction as the act.** `record` takes the
session the act is being performed in and adds a row to it. There is no
after-the-fact logging step that can be skipped, retried or lost, and a
rolled-back act leaves no line claiming it happened.

**An action id is permanent.** Like a check id, it is stored, filtered on and
will appear in exports, so renaming one rewrites history. `ACTIONS` is the
vocabulary, and `record` refuses anything outside it - a typo in an action
string is a silent hole in the trail, and a hole is worse than an error.

Nothing here updates or deletes. An append-only table is the only kind worth
having: a trail somebody can edit answers "what happened" with "whatever was
convenient afterwards".
"""

from __future__ import annotations

import uuid
from typing import Any, Mapping, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Activity, ApiKey, Site

__all__ = [
    "ACTIONS",
    "UnknownAction",
    "record",
    "recent",
]


class UnknownAction(Exception):
    """An action id outside the vocabulary. See `ACTIONS`."""


# The vocabulary. Grouped by what the act is about, and worded as something
# that happened rather than as a route name, because this is read by a person
# wondering what changed - not by whoever wrote the route.
ACTIONS = {
    # People
    "member.invited": "invited somebody to the organisation",
    "member.role_changed": "changed somebody's role",
    "member.removed": "removed somebody from the organisation",
    # Credentials. The key itself is never recorded - only that one now exists,
    # and its label.
    "api_key.created": "created an API key",
    "api_key.revoked": "revoked an API key",
    # Sites
    "site.added": "added a site",
    "site.schedule_changed": "changed a site's schedule",
    "site.archived": "retired a site",
    "site.restored": "brought a retired site back",
    "site.verification_rotated": "rotated a site's verification token",
    "site.google_connected": "connected Search Console",
    "run.requested": "asked for a run",
    # Leaving
    "org.exported": "took a copy of everything",
    "org.closed": "closed the account",
    "backlinks.imported": "uploaded a backlink export",
    "backlinks.gap_queried": "paid for a competitor backlink lookup",
    # Findings and proposals
    "finding.ignored": "dismissed a finding",
    "finding.unignored": "put a dismissed finding back",
    "proposal.approved": "approved a proposal",
    "proposal.rejected": "rejected a proposal",
}


def record(
    session: Session,
    *,
    caller: Any,
    action: str,
    subject: Optional[str] = None,
    detail: Optional[Mapping[str, Any]] = None,
    site_id: Optional[uuid.UUID] = None,
    site: Optional[Site] = None,
) -> Activity:
    """Add one line to the trail, in the session the act is happening in.

    `caller` is an `auth.Caller`, or None for the scheduler and other work with
    no credential behind it. It is typed loosely to keep `auth` out of this
    module's imports: `auth` already reads a great deal, and a cycle between
    "who is calling" and "what they did" would be a poor trade for one type.

    `site` is accepted as well as `site_id` so the origin can be copied in
    without a second read. Pass whichever is to hand.
    """
    if action not in ACTIONS:
        raise UnknownAction(
            f"{action!r} is not in the vocabulary. Add it to ACTIONS with a "
            "line saying what it means - an action id is permanent, so it is "
            "worth naming once, carefully."
        )

    kind, user_id, label = _actor(session, caller)
    origin = site.origin if site is not None else None
    if site_id is None and site is not None:
        site_id = site.id
    if origin is None and site_id is not None:
        found = session.get(Site, site_id)
        origin = found.origin if found is not None else None

    line = Activity(
        org_id=_org_id(session, caller),
        actor_kind=kind,
        actor_user_id=user_id,
        actor_label=label,
        action=action,
        subject=subject,
        detail=dict(detail or {}),
        site_id=site_id,
        site_origin=origin,
    )
    session.add(line)
    return line


def _actor(session: Session, caller: Any) -> tuple[str, Optional[uuid.UUID], str]:
    """Who to write down, as (kind, user id, label).

    The label is resolved here rather than read back later, because the point
    of storing it is that the thing it names may be gone by then.
    """
    if caller is None:
        return ("system", None, "the scheduler")

    if getattr(caller, "user_id", None) is not None:
        # The address is the label people recognise. It is already theirs and
        # already in the org, so writing it here leaks nothing new.
        return ("user", caller.user_id, caller.email or str(caller.user_id))

    # Looked up by primary key the same way `auth.revoke_api_key` does. A key
    # id is its own short credential id, not a uuid - parsing it as one is how
    # the first draft of this silently fell back to "an API key" for every
    # key in the system.
    label = "an API key"
    key_id = getattr(caller, "credential_id", None)
    key = session.get(ApiKey, key_id) if key_id else None
    if key is not None:
        label = f"API key {key.label!r}" if key.label else f"API key {key.id}"
    return ("api_key", None, label)


def _org_id(session: Session, caller: Any) -> uuid.UUID:
    """The org the act happened in.

    Taken from the caller where there is one. With none - the scheduler - it
    comes from the session's own tenant setting, which is the same value RLS
    would enforce anyway: there is no way to write a line into another tenant
    from here, which is the property worth having.
    """
    if caller is not None:
        return caller.org_id
    from app.db import current_org

    return current_org(session)


def count(
    session: Session,
    *,
    site_id: Optional[uuid.UUID] = None,
    action: Optional[str] = None,
) -> int:
    """How many lines match, for the whole trail rather than one page.

    Same filters as `recent`, because a total that counted a different set
    than the page it accompanies would be worse than no total.
    """
    query = select(func.count()).select_from(Activity)
    if site_id is not None:
        query = query.where(Activity.site_id == site_id)
    if action is not None:
        query = query.where(Activity.action == action)
    return int(session.scalar(query) or 0)


def recent(
    session: Session,
    *,
    site_id: Optional[uuid.UUID] = None,
    action: Optional[str] = None,
    limit: int = 50,
) -> list[Activity]:
    """The newest lines first, under RLS so only this org's are visible.

    Ties break on `id` so pages are stable: two acts inside one transaction
    share a `created_at`, and ordering on time alone would shuffle them
    between reads.
    """
    query = select(Activity).order_by(
        Activity.created_at.desc(), Activity.id.desc()
    )
    if site_id is not None:
        query = query.where(Activity.site_id == site_id)
    if action is not None:
        query = query.where(Activity.action == action)
    return list(session.scalars(query.limit(limit)).all())
