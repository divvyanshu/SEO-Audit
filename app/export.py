"""Everything one organisation's data, as a document they can take away.

A customer who cannot get their data out is a customer who stayed because
leaving was hard. This exports all of it - sites, runs, findings, the state
of every finding, patterns, proposals, usage, the mail we sent, and the
activity trail - read through `tenant_session`, so row-level security is what
guarantees the document holds one tenant's rows and not another's. The
guarantee is the database's, not this module's care.

**A credential is not data you take with you.** It is a key to a door you are
leaving. The verification token, the API key hashes and the sealed Google
tokens are withheld, and what is exported in their place is the fact that they
existed: that this site was verified, that a key called "ci" was made on this
date, that Search Console was connected to this account.

`TABLES` and `WITHHELD` together name every column of every exported table. A
test walks the models against them, so a column added later is either exported
or withheld with a reason - it cannot default into the document, which is how
a secret would get in, nor default out of it, which is how somebody's data
would quietly stop being theirs.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    BacklinkImport,
    BacklinkRow,
    Activity,
    ApiKey,
    Finding,
    FindingState,
    Notification,
    OAuthToken,
    Invoice,
    InvoiceLine,
    Org,
    Proposal,
    Run,
    Site,
    UrlPattern,
    UsageEvent,
    User,
)

__all__ = [
    "FORMAT_VERSION",
    "TABLES",
    "WITHHELD",
    "UNEXPORTED_TABLES",
    "export_org",
]

# Bumped when the shape changes in a way that would break a reader. Written
# into the document, because an export with no version is a document nobody
# can safely parse in two years.
FORMAT_VERSION = 1


# What comes out, keyed by the name the document uses. Ordered as somebody
# reading the file would want it: who we are, then what we watched, then what
# we found, then what it cost.
TABLES: dict[str, tuple[Any, tuple[str, ...]]] = {
    "organisation": (Org, ("id", "name", "plan", "created_at", "closed_at")),
    "people": (
        User,
        ("id", "email", "role", "digest_unsubscribed_at", "created_at"),
    ),
    "sites": (
        Site,
        (
            "id", "origin", "vertical", "verified_at", "verify_method",
            "verification_checked_at", "verification_error", "cadence",
            "run_weekday", "run_hour", "run_requested_at", "pages_budget",
            "next_run_at", "last_run_at", "archived_at",
            "consecutive_failures", "created_at",
        ),
    ),
    "runs": (
        Run,
        (
            "id", "site_id", "kind", "status", "trigger", "pages_crawled",
            "pages_budget", "started_at", "finished_at", "error",
        ),
    ),
    "findings": (
        Finding,
        (
            "id", "site_id", "run_id", "check_id", "source", "severity", "url",
            "message", "evidence", "count", "is_heuristic", "fingerprint",
            "url_pattern", "created_at",
        ),
    ),
    "finding_state": (
        FindingState,
        (
            "site_id", "fingerprint", "check_id", "url", "severity", "status",
            "is_heuristic", "first_seen_at", "last_seen_at", "fixed_at",
            "regressed_at", "ignored_by", "ignore_reason",
        ),
    ),
    "url_patterns": (
        UrlPattern,
        (
            "site_id", "run_id", "pattern", "urls_seen", "urls_audited",
            "count_is_lower_bound", "representative_url",
        ),
    ),
    "proposals": (
        Proposal,
        (
            "id", "site_id", "run_id", "fingerprint", "check_id", "url", "kind",
            "locator", "before_text", "after_text", "before_hash", "diff",
            "rationale", "placeholders", "status", "decided_by", "decided_at",
            "decided_note", "superseded_reason", "verified_fixed_at",
            "created_at",
        ),
    ),
    "usage": (
        UsageEvent,
        (
            "id", "site_id", "run_id", "kind", "quantity", "cost_micros",
            "occurred_at",
        ),
    ),
    "mail": (
        Notification,
        (
            "id", "site_id", "kind", "dedupe_key", "recipient", "subject",
            "status", "provider_message_id", "error", "payload", "created_at",
            "sent_at",
        ),
    ),
    "api_keys": (
        ApiKey,
        (
            "id", "label", "created_by", "created_at", "expires_at",
            "last_used_at", "revoked_at",
        ),
    ),
    "google_connections": (
        OAuthToken,
        (
            "id", "provider", "account_email", "scopes", "status",
            "status_detail", "access_token_expires_at", "created_at",
            "updated_at", "last_used_at",
        ),
    ),
    "activity": (
        Activity,
        (
            "id", "created_at", "actor_kind", "actor_user_id", "actor_label",
            "action", "subject", "detail", "site_id", "site_origin",
        ),
    ),
    # Off-page data (milestone 21). Exported rather than withheld, and the
    # reasoning is the whole point of an export: the customer uploaded this
    # themselves, out of their own Search Console. Keeping back a copy of
    # somebody's own file when they leave would be indefensible.
    "backlink_imports": (
        BacklinkImport,
        (
            "id", "site_id", "source", "imported_at", "exported_at",
            "row_counts", "note",
        ),
    ),
    "backlink_rows": (
        BacklinkRow,
        ("id", "site_id", "import_id", "kind", "key", "links", "sites"),
    ),
    # Their billing history. Not optional: a customer who leaves takes the
    # record of what they were charged, which is the part of this document
    # they are most likely to need later and the part we have least right to
    # keep from them.
    "invoices": (
        Invoice,
        (
            "id", "period_start", "period_end", "plan", "plan_price_micros",
            "total_micros", "status", "issued_at", "paid_at", "voided_at",
            "void_reason", "created_at",
        ),
    ),
    "invoice_lines": (
        InvoiceLine,
        (
            "id", "invoice_id", "kind", "description", "quantity",
            "unit_micros", "amount_micros", "position",
        ),
    ),
}


# Every column of an exported table that is deliberately left out, and why. A
# test asserts this plus `TABLES` accounts for all of them.
WITHHELD: dict[str, str] = {
    # The org id is on every child row already; repeating it in every record
    # would double the size of the document to say one thing.
    "org_id": "the document is one organisation's, so it is said once at the top",
    # Credentials. A key to a door you are leaving.
    "sites.verify_token": "a credential; that the site was verified is exported instead",
    "api_keys.secret_hash": "a credential, and not reversible anyway",
    "oauth_tokens.refresh_token_sealed": "a credential, sealed; the connection is exported instead",
    "oauth_tokens.access_token_sealed": "a credential, sealed and short-lived",
    "oauth_tokens.key_id": "names our encryption key, which is ours and not theirs",
}


# Tables left out whole. Each holds credentials in flight and nothing else:
# exporting a sign-in code or a live session would hand over the means to act
# as somebody, which is the opposite of what an export is for.
UNEXPORTED_TABLES = {
    "login_tokens": "sign-in codes in flight",
    "auth_sessions": "live sessions; exporting one hands over the account",
    "oauth_states": "in-flight OAuth handshakes",
}


def export_org(session: Session, *, now: Optional[datetime] = None) -> dict[str, Any]:
    """One organisation's data as a plain dictionary, ready to be JSON.

    `session` must be a `tenant_session`. Every query here is unfiltered by
    org on purpose: the scoping is row-level security's job, and writing
    `where org_id = ...` as well would quietly turn a tenancy guarantee into
    a thing this module remembers to do.
    """
    document: dict[str, Any] = {
        "format_version": FORMAT_VERSION,
        "exported_at": (now or datetime.now().astimezone()).isoformat(),
        "withheld": dict(WITHHELD),
        "not_exported": dict(UNEXPORTED_TABLES),
    }

    for name, (model, columns) in TABLES.items():
        rows = [
            {column: _plain(getattr(row, column)) for column in columns}
            for row in session.scalars(select(model)).all()
        ]
        # The org is one row, and a reader should not have to index into a
        # list of one to find the account's own name.
        document[name] = rows[0] if (name == "organisation" and rows) else rows

    document["counts"] = {
        name: (1 if name == "organisation" else len(document[name]))
        for name in TABLES
        if document.get(name) is not None
    }
    return document


def _plain(value: Any) -> Any:
    """JSON-ready, without guessing. Unknown types raise rather than stringify.

    A silent `str(value)` here is how a future column of some rich type ends
    up in the document as `<Thing object at 0x...>` and nobody notices until
    a customer asks what it means.
    """
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    raise TypeError(
        f"no export representation for {type(value).__name__}. Add one here "
        "rather than letting it become a string nobody can read."
    )
