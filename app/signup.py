"""Self-serve signup: a stranger asking for an account (milestone 26).

This is the only route in the product an unauthenticated stranger can use to
cause rows to be written, so the shape of it matters more than its size.

**The org is created when the code is verified, not when the form is sent.**
Writing the org first and verifying the address later would let anybody create
unlimited tenants under other people's addresses - a tenant table full of junk
and somebody else's inbox full of our mail. What exists before verification is
a `PendingSignup`: cheap, expiring, and not a tenant. `app/models.py` explains
why that table belongs to nobody and how RLS keeps it unreadable to every
session that serves a request.

**An address that already has an account gets a sign-in code instead.** Not a
refusal, and not a different page: `User.email` is unique across the whole
system, so "that address is taken" is exactly the sentence an enumerator
wants. The web answer is identical either way, and the difference is in the
mailbox of whoever owns the address - the one place it is safe to say.

Nothing here mints a session by hand. Completion calls `auth.request_login`
and `auth.exchange_login_token`, the same two audited functions the sign-in
page uses, so there is no second way to create a credential in this codebase.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import func as sa_func
from sqlalchemy import select

from app import auth, metering, provisioning
from app import email as email_module
from app.db import admin_session
from app.models import PendingSignup, User

logger = logging.getLogger(__name__)

# Shorter than a login code's fifteen minutes would be unkind - somebody is
# reading a welcome email, not already in the product - and much longer is a
# credential sitting in an inbox for no reason.
SIGNUP_TOKEN_TTL = timedelta(hours=1)

# One address may ask a few times (mail is slow, people re-click), but not
# without limit: each attempt sends mail to an address we cannot yet
# attribute to anybody, so this limit is the one thing standing between us
# and being used as a mailer.
SIGNUP_BURST = 3
SIGNUP_BURST_WINDOW = timedelta(hours=1)

# Every account starts here. Trial allows no paid lookups at all, so a signup
# can never cost money before a person has spoken to us.
SIGNUP_PLAN = "trial"

MAX_ORG_NAME = 120


class SignupError(Exception):
    """Something about the request itself is wrong, and may be shown."""


class SignupRateLimited(SignupError):
    """This address has asked several times already."""


@dataclass(frozen=True)
class SignupRequest:
    """What happened, for the caller that has to answer the browser.

    `issued` says a code was sent and `existing_account` says which kind.
    Neither is ever rendered: the page says the same thing either way. They
    exist for tests and for logs, which are allowed to know.
    """

    email: str
    issued: bool
    existing_account: bool
    code: Optional[str] = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def normalise_org_name(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        raise SignupError("tell us what to call your account")
    if len(text) > MAX_ORG_NAME:
        raise SignupError(f"that name is longer than {MAX_ORG_NAME} characters")
    return text


def _discard_the_mail(**_kwargs: object) -> str:
    """A sender that sends nothing, for a code spent in the same call.

    `complete` needs a session for a user that has just been created, and the
    only thing in this codebase that mints one is `exchange_login_token`. So
    it asks for a login code and spends it immediately: the code never leaves
    this process and there is nothing to deliver. Passing a real sender here
    would email somebody a code they already used.
    """
    return "not-sent"


def start(
    raw_email: str,
    raw_org_name: str,
    *,
    now: Optional[datetime] = None,
    sender: Optional[auth.Sender] = None,
    env: Optional[dict[str, str]] = None,
) -> SignupRequest:
    """Begin a signup. Same answer whether or not the address has an account."""
    moment = now or _now()
    email = auth.normalise_email(raw_email)
    if not email or "@" not in email:
        raise SignupError("that does not look like an email address")
    org_name = normalise_org_name(raw_org_name)

    with admin_session() as session:
        existing = session.scalars(select(User).where(User.email == email)).first()
        already = existing is not None

    if already:
        # Their account exists, so what they need is a way into it. Sending a
        # sign-in code is both the useful thing and the quiet one.
        logger.info("signup attempted for an address that already has an account")
        request = auth.request_login(email, now=moment, sender=sender, env=env)
        return SignupRequest(
            email=email, issued=request.issued, existing_account=True
        )

    with admin_session() as session:
        recent = session.scalar(
            select(sa_func.count())
            .select_from(PendingSignup)
            .where(PendingSignup.email == email)
            .where(PendingSignup.consumed_at.is_(None))
            .where(PendingSignup.created_at >= moment - SIGNUP_BURST_WINDOW)
        )
        if (recent or 0) >= SIGNUP_BURST:
            # Unlike the login limit, tripping this leaks nothing: it is
            # counted on rows that only this address's own attempts create,
            # and an address with no account can have them just as easily as
            # one with an account.
            raise SignupRateLimited(
                "a code was already sent to that address. Check your email, "
                "including spam, before asking again."
            )

        token, credential_id, secret_hash = auth.new_credential(auth.PREFIX_SIGNUP)
        session.add(
            PendingSignup(
                id=credential_id,
                email=email,
                org_name=org_name,
                secret_hash=secret_hash,
                created_at=moment,
                expires_at=moment + SIGNUP_TOKEN_TTL,
            )
        )

    _send_code(email, org_name, token, sender=sender, env=env)
    return SignupRequest(
        email=email, issued=True, existing_account=False, code=token
    )


def _send_code(
    email: str,
    org_name: str,
    token: str,
    *,
    sender: Optional[auth.Sender],
    env: Optional[dict[str, str]],
) -> None:
    body = (
        f"Someone asked to create an SEO Agent account for {org_name} using "
        f"this address.\n\n"
        f"Your code is:\n\n    {token}\n\n"
        f"It is good for one hour and can be used once. If this was not you, "
        f"ignore this email - no account has been created, and nothing will "
        f"be created unless this code is used.\n"
    )
    send = sender or email_module.send
    send(
        to=[email],
        subject=f"Your code to finish setting up {org_name}",
        text=body,
        idempotency_key=f"signup:{token.split('.')[0]}",
    )


def complete(
    token: str, *, now: Optional[datetime] = None
) -> tuple[str, auth.Caller]:
    """Spend a signup code: create the org, and sign the new owner in.

    Returns the same pair `exchange_login_token` returns, because the caller's
    next move is the same - set a cookie and show them their sites.
    """
    moment = now or _now()
    prefix, credential_id, secret = auth.split_token(token)
    if prefix != auth.PREFIX_SIGNUP:
        raise auth.InvalidCredential("not a signup code")

    with admin_session() as session:
        row = session.get(PendingSignup, credential_id)
        if row is None or not auth._matches(secret, row.secret_hash):
            raise auth.InvalidCredential("no such code, or wrong secret")
        if row.consumed_at is not None:
            raise auth.InvalidCredential("code already used")
        if _aware(row.expires_at) <= moment:
            raise auth.InvalidCredential("code expired")
        email = row.email
        org_name = row.org_name
        # Checked again here, not only in `start`: an address can acquire an
        # account between the two, by a second signup or by being invited,
        # and `User.email` is unique, so provisioning would fail on the
        # constraint and the person would see a crash instead of a sentence.
        if session.scalars(select(User).where(User.email == email)).first():
            raise auth.InvalidCredential("that address already has an account")

    # Provisioned before the code is spent, deliberately. If this process dies
    # between the two, the org exists and the code is still live - and a
    # replay then fails on the check above, because the address now has an
    # account. The other order loses the code and leaves no account, which
    # strands somebody who did everything right.
    tenant = provisioning.provision_tenant(
        name=org_name,
        owner_email=email,
        plan=SIGNUP_PLAN,
        origins=(),
        now=moment,
    )
    logger.info("a new account was created by self-serve signup")

    with admin_session() as session:
        row = session.get(PendingSignup, credential_id)
        if row is not None:
            row.consumed_at = moment

    # No session is minted here. These are the two functions the sign-in page
    # uses, and the code they pass between them never leaves this process.
    request = auth.request_login(email, now=moment, sender=_discard_the_mail)
    if not request.issued or request.code is None:  # pragma: no cover - defensive
        raise auth.InvalidCredential("the new account could not be signed in")
    return auth.exchange_login_token(request.code, now=moment)


__all__ = [
    "SIGNUP_BURST",
    "SIGNUP_BURST_WINDOW",
    "SIGNUP_PLAN",
    "SIGNUP_TOKEN_TTL",
    "SignupError",
    "SignupRateLimited",
    "SignupRequest",
    "complete",
    "normalise_org_name",
    "start",
]
