"""Who is calling.

Three rules.

**One: a session names a person, an API key names an org, and nothing here
invents the difference.** A caller resolved from a session token carries a
`user_id`; one resolved from an API key carries `None`, because an API key was
minted by a person and is then used by a machine, and the machine is not that
person. Work whose whole value is that a named human said so - approving a diff
that somebody will apply to their own pages - calls `Caller.require_user()` and
refuses the key. Milestone 8 put that gap in writing: an approval recorded
against a user who did not act would be worse than no approval record at all,
because the first is a lie and the second is a gap.

**Two: resolving a credential is admin work; everything after it is tenant
work.** A bearer token arrives with no org attached - finding the org IS the
operation - so `authenticate` reads under `admin_session`, exactly as
`models.TENANT_TABLES` already records for looking a user up by email at login.
The moment the org is known, the module hands back a `Caller` and gets out of
the way: minting keys, listing them and revoking them all run under
`tenant_session`, so row-level security has the final say on them like
everything else. That boundary is why this is its own module rather than more
functions in `app/repository.py`, which is the tenant-session module.

**Three: a failed authentication tells the caller nothing it did not already
know.** Unknown id, wrong secret, expired, revoked, consumed, wrong prefix -
one exception, one message, one status code. Distinguishing them is free
reconnaissance. The same reasoning runs through `request_login`, which answers
the same way whether or not the address belongs to anybody: an endpoint that
says "no such account" is an account enumerator with extra steps.

**What this module does not do.** It stores no password and has no password
code path, so there is nothing here to brute-force, no reset flow to abuse, and
no hashing parameters to get wrong. It does not issue cookies either, and that
is still true now that a browser application exists (milestone 24): the cookie
and the CSRF story live in `app/browser.py`, a layer on top, so this module's
claims and its tests are unchanged by their arrival. Callers of *this* module
send `Authorization: Bearer <token>`; how a browser carries one is not decided
here.

**Why the emailed link is a code and not a URL to click.** A single-use token
in a GET URL is consumed by whatever fetches it first, and in a modern mailbox
that is routinely a scanner or a link-preview fetcher rather than the person -
so the customer clicks and is told their link is already used. Exchange is
therefore POST-only and the email carries a code to paste. When a front end
exists it becomes a page that posts the code on the customer's behalf, and the
token still never travels in a URL.
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import activity
from app import email as email_module
from app.db import admin_session, tenant_session
from app.models import ApiKey, AuthSession, LoginToken, Org, User

logger = logging.getLogger("seo-agent.auth")


# ---------------------------------------------------------------------------
# Policy. Every lifetime and limit in one place.
# ---------------------------------------------------------------------------

# Long enough to walk to another device and read an email; short enough that a
# token sitting in an inbox forever is not a standing key to the account.
LOGIN_TOKEN_TTL = timedelta(minutes=15)

# Absolute, never extended. See `models.AuthSession`.
SESSION_TTL = timedelta(days=14)

# A person asking for a link several times because the first did not arrive is
# normal. A hundred requests for one address is somebody using us as a mailer.
LOGIN_BURST = 5
LOGIN_BURST_WINDOW = timedelta(minutes=15)

PREFIX_LOGIN = "lgn"
PREFIX_SESSION = "ses"
PREFIX_KEY = "key"
# A signup code. Minted here with the others so `new_credential` is the only
# thing in this codebase that invents a secret, but spent in `app.signup`:
# this module answers "who is this", and a signup code names nobody yet.
PREFIX_SIGNUP = "sig"
PREFIXES = (PREFIX_LOGIN, PREFIX_SESSION, PREFIX_KEY, PREFIX_SIGNUP)

# Bytes of entropy in the secret half. 32 bytes is 256 bits; see the storage
# note in `app/models.py` for why that makes a plain SHA-256 the right hash.
SECRET_BYTES = 32
# Length of the public half, in hex characters.
ID_BYTES = 6

ROLES = ("owner", "member")
# Minting and revoking credentials is the one thing a member cannot do: a
# member who can mint an API key can mint themselves a credential that outlives
# their own removal from the org.
KEY_MANAGING_ROLES = ("owner",)

APP_URL_ENV = "SEO_AGENT_APP_URL"

LOGIN_SUBJECT = "Your sign-in code"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class AuthError(Exception):
    """Base for everything in this module."""


class InvalidCredential(AuthError):
    """The credential is not usable. Deliberately one error for every cause.

    `reason` exists for our own logs. It must not reach the caller: the whole
    point of a single exception is that a prober cannot tell "no such session"
    from "wrong secret" from "expired".
    """

    def __init__(self, reason: str = "unusable credential") -> None:
        super().__init__("invalid or expired credential")
        self.reason = reason


class NotPermitted(AuthError):
    """Authenticated, and not allowed to do this."""


class AlreadyAMember(AuthError):
    """That address is already in this organisation."""


class AddressTaken(AuthError):
    """That address belongs to an organisation the caller cannot see."""


class NoSuchMember(AuthError):
    """No user with that id in the caller's organisation."""


class WouldStrandOrg(AuthError):
    """The change would leave an organisation with nobody who can administer it.

    Not a permission problem - the caller is allowed to remove people and to
    change roles. It is an invariant: an org with no owner cannot mint a key,
    add a site or invite anybody back, and nothing in the product can repair
    it, because creating a user is an owner's act. The only road back would be
    a hand-written SQL statement against the customer's data.
    """


class RateLimited(AuthError):
    """Too many sign-in requests for one address, too fast."""


# ---------------------------------------------------------------------------
# Token mechanics
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(moment: Optional[datetime]) -> Optional[datetime]:
    """Postgres hands back aware datetimes; SQLite and some fixtures do not."""
    if moment is None:
        return None
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def new_credential(prefix: str) -> tuple[str, str, str]:
    """Mint one credential. Returns (token to hand out, id, hash to store).

    The caller gets the only copy of the secret that will ever exist. Nothing
    in this module can reconstruct it, which is the intended consequence of
    storing a hash and the reason a lost key is replaced rather than recovered.
    """
    if prefix not in PREFIXES:  # pragma: no cover - programming error
        raise AuthError(f"unknown credential prefix {prefix!r}")
    credential_id = secrets.token_hex(ID_BYTES)
    secret = secrets.token_urlsafe(SECRET_BYTES)
    return f"{prefix}_{credential_id}.{secret}", credential_id, hash_secret(secret)


def split_token(token: str) -> tuple[str, str, str]:
    """(prefix, id, secret). Raises `InvalidCredential` on anything malformed.

    The prefix says which table to look in. That is not decoration: without it
    an unknown token would have to be tried against all three, which is three
    chances to leak a difference in timing or logging.
    """
    candidate = (token or "").strip()
    if candidate.lower().startswith("bearer "):
        candidate = candidate[7:].strip()
    prefix, _, rest = candidate.partition("_")
    credential_id, sep, secret = rest.partition(".")
    if prefix not in PREFIXES or not sep or not credential_id or not secret:
        raise InvalidCredential("malformed token")
    return prefix, credential_id, secret


def _matches(presented: str, stored_hash: str) -> bool:
    return secrets.compare_digest(hash_secret(presented), stored_hash)


# ---------------------------------------------------------------------------
# The caller
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Caller:
    """Who is calling, and on whose behalf.

    Frozen because a route that could edit its own caller's org is one typo
    away from a cross-tenant write.
    """

    org_id: uuid.UUID
    kind: str  # "session" | "api_key"
    credential_id: str
    user_id: Optional[uuid.UUID] = None
    email: Optional[str] = None
    role: Optional[str] = None
    expires_at: Optional[datetime] = None
    # Whether the organisation has been closed. Resolved during
    # authentication, inside the read it was already doing, so every route
    # gets the answer without a second query and none of them has to remember
    # to ask. A closed account that could still be acted on would make closing
    # a suggestion rather than a decision.
    org_closed: bool = False

    @property
    def names_a_user(self) -> bool:
        return self.user_id is not None

    def require_user(self, action: str = "this action") -> uuid.UUID:
        """The user id, or `NotPermitted` for a credential that has none."""
        if self.user_id is None:
            raise NotPermitted(
                f"{action} has to be attributable to a person, and an API key "
                "names an organisation rather than one. Sign in and do it as "
                "yourself."
            )
        return self.user_id

    def require_role(self, *roles: str) -> None:
        if self.role not in roles:
            raise NotPermitted(
                f"this action needs one of: {', '.join(roles)}; "
                f"you are {self.role or 'an API key'}"
            )

    def describe(self) -> dict[str, object]:
        """What `/auth/whoami` answers. No secret, no hash, no credential."""
        return {
            "org_id": str(self.org_id),
            "kind": self.kind,
            "user_id": str(self.user_id) if self.user_id else None,
            "email": self.email,
            "role": self.role,
            "names_a_user": self.names_a_user,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


# ---------------------------------------------------------------------------
# Resolving a credential (admin session, by necessity)
# ---------------------------------------------------------------------------


def authenticate(token: str, *, now: Optional[datetime] = None) -> Caller:
    """Turn a bearer token into a `Caller`, or raise `InvalidCredential`.

    Reads under `admin_session` because there is no tenant to scope to until
    this returns - the same necessity that makes login an admin read. Nothing
    in here writes tenant data beyond stamping the credential's own
    `last_seen_at` / `last_used_at`, which is the audit trail for exactly this
    lookup.
    """
    moment = now or _now()
    prefix, credential_id, secret = split_token(token)
    if prefix == PREFIX_LOGIN:
        # A login token is not a credential for the API. Exchange it first.
        raise InvalidCredential("login token presented as a session token")
    with admin_session() as session:
        if prefix == PREFIX_SESSION:
            return _caller_from_session(session, credential_id, secret, moment)
        return _caller_from_api_key(session, credential_id, secret, moment)


def _org_is_closed(session: Session, org_id: uuid.UUID) -> bool:
    """Read inside the admin session authentication already holds.

    An admin read, like the rest of authentication: there is no tenant to
    scope to until the caller is resolved, which is the same necessity that
    makes looking a user up by email at login an admin read.
    """
    org = session.get(Org, org_id)
    return org is not None and org.is_closed


def _caller_from_session(
    session: Session, credential_id: str, secret: str, moment: datetime
) -> Caller:
    row = session.get(AuthSession, credential_id)
    if row is None or not _matches(secret, row.secret_hash):
        raise InvalidCredential("no such session, or wrong secret")
    if row.revoked_at is not None:
        raise InvalidCredential("session revoked")
    if _aware(row.expires_at) <= moment:
        raise InvalidCredential("session expired")
    user = session.get(User, row.user_id)
    if user is None:
        # The person was deleted while signed in. Their session is not a
        # credential any more, whatever its expiry says.
        raise InvalidCredential("session belongs to a deleted user")
    row.last_seen_at = moment
    return Caller(
        org_id=row.org_id,
        org_closed=_org_is_closed(session, row.org_id),
        kind="session",
        credential_id=row.id,
        user_id=user.id,
        email=user.email,
        role=user.role,
        expires_at=_aware(row.expires_at),
    )


def _caller_from_api_key(
    session: Session, credential_id: str, secret: str, moment: datetime
) -> Caller:
    row = session.get(ApiKey, credential_id)
    if row is None or not _matches(secret, row.secret_hash):
        raise InvalidCredential("no such key, or wrong secret")
    if row.revoked_at is not None:
        raise InvalidCredential("key revoked")
    expires_at = _aware(row.expires_at)
    if expires_at is not None and expires_at <= moment:
        raise InvalidCredential("key expired")
    row.last_used_at = moment
    return Caller(
        org_id=row.org_id,
        org_closed=_org_is_closed(session, row.org_id),
        kind="api_key",
        credential_id=row.id,
        user_id=None,
        email=None,
        role=None,
        expires_at=expires_at,
    )


# ---------------------------------------------------------------------------
# Signing in
# ---------------------------------------------------------------------------


def normalise_email(raw: str) -> str:
    return (raw or "").strip().lower()


def app_url(env: Optional[dict[str, str]] = None) -> Optional[str]:
    source = env if env is not None else os.environ
    value = (source.get(APP_URL_ENV) or "").strip().rstrip("/")
    return value or None


def render_login_email(
    code: str, *, expires_at: datetime, url: Optional[str] = None
) -> str:
    minutes = max(1, int(LOGIN_TOKEN_TTL.total_seconds() // 60))
    lines = [
        "Here is your sign-in code:",
        "",
        f"    {code}",
        "",
        f"It works once and expires in {minutes} minutes "
        f"({expires_at.strftime('%Y-%m-%d %H:%M')} UTC).",
    ]
    if url:
        lines += ["", f"Sign in here and paste it: {url}/sign-in"]
    lines += [
        "",
        "If you did not ask for this, nothing has happened to your account "
        "and you can ignore this message. The code does not work for anyone "
        "who cannot read this mailbox.",
    ]
    return "\n".join(lines)


@dataclass(frozen=True)
class LoginRequest:
    """What happened, for our logs and tests - never for the response.

    `issued` is False when the address belongs to nobody. The route answers
    identically either way; this field exists so a test can prove that the
    answer is identical, which is not something the response body can show.
    """

    email: str
    issued: bool
    code: Optional[str] = None
    expires_at: Optional[datetime] = None
    message_id: Optional[str] = None


Sender = Callable[..., str]


def request_login(
    raw_email: str,
    *,
    now: Optional[datetime] = None,
    sender: Optional[Sender] = None,
    config: Optional[email_module.MailConfig] = None,
    env: Optional[dict[str, str]] = None,
) -> LoginRequest:
    """Issue a sign-in code and email it, if the address belongs to anybody.

    Raises `RateLimited` when one address asks too often. Note what that does
    and does not leak: the limit is counted on live tokens, which only exist
    for an address that has an account, so a prober who trips it has learned
    the address is real. That is why the limit is generous enough that no
    person reaches it by hand - it is there to stop us being used as a mailer,
    and the enumeration defence is the identical response, not this.
    """
    moment = now or _now()
    email = normalise_email(raw_email)
    if not email or "@" not in email:
        # Not an address at all. Same shape of answer as an unknown one.
        return LoginRequest(email=email, issued=False)

    with admin_session() as session:
        user = session.scalars(select(User).where(User.email == email)).first()
        if user is None:
            logger.info("sign-in requested for an address with no account")
            return LoginRequest(email=email, issued=False)
        org_id = user.org_id
        user_id = user.id

    token, credential_id, secret_hash = new_credential(PREFIX_LOGIN)
    expires_at = moment + LOGIN_TOKEN_TTL

    with tenant_session(org_id) as session:
        live = session.scalars(
            select(LoginToken)
            .where(LoginToken.requested_for == email)
            .where(LoginToken.consumed_at.is_(None))
            .where(LoginToken.created_at >= moment - LOGIN_BURST_WINDOW)
        ).all()
        if len(live) >= LOGIN_BURST:
            raise RateLimited(
                "too many sign-in requests for this address; try again shortly"
            )
        session.add(
            LoginToken(
                id=credential_id,
                org_id=org_id,
                user_id=user_id,
                secret_hash=secret_hash,
                requested_for=email,
                created_at=moment,
                expires_at=expires_at,
            )
        )

    message_id = None
    if sender is not None or email_module.is_configured():
        send = sender or email_module.send
        message_id = send(
            to=[email],
            subject=LOGIN_SUBJECT,
            text=render_login_email(token, expires_at=expires_at, url=app_url(env)),
            # One code per token, so the token's own id is the natural key.
            idempotency_key=f"login:{credential_id}",
            config=config,
        )
    else:
        # No mail provider. The token exists and is unreachable, which is
        # better than pretending it was delivered.
        logger.warning("sign-in code issued but email is not configured")

    return LoginRequest(
        email=email,
        issued=True,
        code=token,
        expires_at=expires_at,
        message_id=message_id,
    )


def exchange_login_token(
    token: str, *, now: Optional[datetime] = None
) -> tuple[str, Caller]:
    """Spend a sign-in code and return (session token, caller).

    The code is consumed inside the same transaction that creates the session,
    so a code replayed concurrently cannot produce two sessions.
    """
    moment = now or _now()
    prefix, credential_id, secret = split_token(token)
    if prefix != PREFIX_LOGIN:
        raise InvalidCredential("not a sign-in code")

    with admin_session() as session:
        row = session.get(LoginToken, credential_id)
        if row is None or not _matches(secret, row.secret_hash):
            raise InvalidCredential("no such code, or wrong secret")
        if row.consumed_at is not None:
            raise InvalidCredential("code already used")
        if _aware(row.expires_at) <= moment:
            raise InvalidCredential("code expired")
        user = session.get(User, row.user_id)
        if user is None:
            raise InvalidCredential("code belongs to a deleted user")

        row.consumed_at = moment
        session_token, session_id, secret_hash = new_credential(PREFIX_SESSION)
        expires_at = moment + SESSION_TTL
        session.add(
            AuthSession(
                id=session_id,
                org_id=row.org_id,
                user_id=user.id,
                secret_hash=secret_hash,
                created_at=moment,
                expires_at=expires_at,
                last_seen_at=moment,
            )
        )
        caller = Caller(
            org_id=row.org_id,
            kind="session",
            credential_id=session_id,
            user_id=user.id,
            email=user.email,
            role=user.role,
            expires_at=expires_at,
        )
    return session_token, caller


def revoke_session(caller: Caller, *, now: Optional[datetime] = None) -> bool:
    """Sign out. Returns False for a caller that is not a session."""
    if caller.kind != "session":
        return False
    moment = now or _now()
    with tenant_session(caller.org_id) as session:
        row = session.get(AuthSession, caller.credential_id)
        if row is None or row.revoked_at is not None:
            return False
        row.revoked_at = moment
    return True


def revoke_all_sessions(
    org_id: uuid.UUID, user_id: uuid.UUID, *, now: Optional[datetime] = None
) -> int:
    """Sign a person out everywhere. The answer to a lost laptop."""
    moment = now or _now()
    with tenant_session(org_id) as session:
        rows = session.scalars(
            select(AuthSession)
            .where(AuthSession.user_id == user_id)
            .where(AuthSession.revoked_at.is_(None))
        ).all()
        for row in rows:
            row.revoked_at = moment
        return len(rows)


# ---------------------------------------------------------------------------
# API keys (tenant session: the org is known by now)
# ---------------------------------------------------------------------------


def _key_summary(row: ApiKey) -> dict[str, object]:
    return {
        "id": row.id,
        "label": row.label,
        "created_at": _aware(row.created_at).isoformat() if row.created_at else None,
        "created_by": str(row.created_by) if row.created_by else None,
        "expires_at": (
            _aware(row.expires_at).isoformat() if row.expires_at else None
        ),
        "last_used_at": (
            _aware(row.last_used_at).isoformat() if row.last_used_at else None
        ),
        "revoked_at": (
            _aware(row.revoked_at).isoformat() if row.revoked_at else None
        ),
    }


def create_api_key(
    caller: Caller,
    *,
    label: str = "",
    expires_at: Optional[datetime] = None,
    now: Optional[datetime] = None,
) -> tuple[str, dict[str, object]]:
    """Mint a key for the caller's org. Returns (token, summary).

    The token is returned exactly once and is not recoverable afterwards,
    because what is stored is a hash. Minting requires a signed-in owner: a
    key that could mint keys would be a credential that renews itself past the
    removal of the person who created it.
    """
    moment = now or _now()
    caller.require_user("minting an API key")
    caller.require_role(*KEY_MANAGING_ROLES)
    token, credential_id, secret_hash = new_credential(PREFIX_KEY)
    with tenant_session(caller.org_id) as session:
        row = ApiKey(
            id=credential_id,
            org_id=caller.org_id,
            label=(label or "").strip()[:200],
            secret_hash=secret_hash,
            created_by=caller.user_id,
            created_at=moment,
            expires_at=expires_at,
        )
        session.add(row)
        session.flush()
        summary = _key_summary(row)
        # The label, never the secret. What the trail needs to answer is "who
        # gave something access", and the answer is the label and the person.
        activity.record(
            session,
            caller=caller,
            action="api_key.created",
            subject=row.label or str(row.id),
            detail={"id": str(row.id)},
        )
    return token, summary


def list_api_keys(caller: Caller) -> list[dict[str, object]]:
    with tenant_session(caller.org_id) as session:
        rows = session.scalars(
            select(ApiKey).order_by(ApiKey.created_at, ApiKey.id)
        ).all()
        return [_key_summary(row) for row in rows]


def revoke_api_key(
    caller: Caller, key_id: str, *, now: Optional[datetime] = None
) -> bool:
    """Revoke one key. False if there is no such live key in this org.

    A key id from another tenant lands here as "no such key", because the
    session is scoped and row-level security answers before this code does.
    """
    moment = now or _now()
    caller.require_user("revoking an API key")
    caller.require_role(*KEY_MANAGING_ROLES)
    with tenant_session(caller.org_id) as session:
        row = session.get(ApiKey, key_id)
        if row is None or row.revoked_at is not None:
            return False
        row.revoked_at = moment
        activity.record(
            session,
            caller=caller,
            action="api_key.revoked",
            subject=row.label or str(row.id),
            detail={"id": str(row.id)},
        )
    return True


# ---------------------------------------------------------------------------
# Housekeeping
# ---------------------------------------------------------------------------


def sweep(*, now: Optional[datetime] = None) -> dict[str, int]:
    """Delete spent and expired credentials. Admin work, like the schema.

    Expired rows are deleted rather than kept: a consumed sign-in code proves
    nothing after the session it produced exists, and an expired session row
    is not evidence of anything either. What survives is the thing worth
    keeping - the session and key rows that are still live, with their
    `last_seen_at`.
    """
    moment = now or _now()
    with admin_session() as session:
        logins = session.execute(
            delete(LoginToken).where(LoginToken.expires_at <= moment)
        ).rowcount
        sessions = session.execute(
            delete(AuthSession).where(AuthSession.expires_at <= moment)
        ).rowcount
    return {"login_tokens": int(logins or 0), "sessions": int(sessions or 0)}


def users_of_org(org_id: uuid.UUID) -> list[dict[str, object]]:
    with tenant_session(org_id) as session:
        rows = session.scalars(select(User).order_by(User.created_at)).all()
        return [
            {"id": str(row.id), "email": row.email, "role": row.role} for row in rows
        ]


# ---------------------------------------------------------------------------
# Who is in the organisation.
#
# `ROLES` and `require_role` have been here since milestone 11, but until now
# nothing could create a user other than the owner that `provisioning` makes,
# so `member` was unreachable in production and every test that needed one
# inserted the row through `admin_session` - a state the product could not
# produce, and therefore a test proving nothing.
#
# An invite needs no credential of its own. `request_login` issues a code to
# any address that has a user row, so the row IS the invite: the person still
# proves they can read that mailbox before anything happens, which is the same
# property an acceptance token would have given, with one fewer secret in the
# database and one fewer thing to expire.
# ---------------------------------------------------------------------------

INVITE_SUBJECT = "You have been added to an account"


def render_invite_email(
    *, invited_by: Optional[str], org_name: Optional[str], url: Optional[str] = None
) -> str:
    who = invited_by or "Someone"
    where = f" to {org_name}" if org_name else ""
    lines = [
        f"{who} added you{where}.",
        "",
        "There is no password and no invite link to lose: ask for a sign-in "
        "code with this address whenever you want in, and it arrives here.",
    ]
    if url:
        lines += ["", f"Sign in here: {url}/sign-in"]
    lines += [
        "",
        "If you were not expecting this, you can ignore it. Nobody can sign in "
        "as you without reading this mailbox.",
    ]
    return "\n".join(lines)


def _member_summary(row: User) -> dict[str, object]:
    return {"id": str(row.id), "email": row.email, "role": row.role}


def _owner_ids(session: Session) -> list[uuid.UUID]:
    return list(
        session.scalars(select(User.id).where(User.role == "owner")).all()
    )


def invite_member(
    caller: "Caller",
    raw_email: str,
    *,
    role: str = "member",
    sender: Optional[Sender] = None,
    config: Optional[email_module.MailConfig] = None,
    env: Optional[dict[str, str]] = None,
    now: Optional[datetime] = None,
) -> dict[str, object]:
    """Add somebody to the caller's org and tell them they can sign in.

    Raises `AlreadyAMember` when the address is already in this org, and
    `AddressTaken` when it belongs to an organisation the caller cannot see.

    That second answer says out loud that the address has an account
    somewhere, which `request_login` deliberately refuses to reveal. The
    difference is who is asking: there, an anonymous prober, and the defence
    is the identical response. Here, an authenticated owner of a paying
    account, whose alternative is an invite that silently never arrives. A
    broken invite with a cheerful answer is worse than a plain no, and the
    message names no organisation.
    """
    caller.require_role("owner")
    if role not in ROLES:
        raise NotPermitted(f"role must be one of: {', '.join(ROLES)}")
    email = normalise_email(raw_email)
    if not email or "@" not in email:
        raise NotPermitted("that is not an email address")

    with tenant_session(caller.org_id) as session:
        existing = session.scalars(select(User).where(User.email == email)).first()
        if existing is not None:
            raise AlreadyAMember(email)
        org = session.get(Org, caller.org_id)
        org_name = org.name if org is not None else None

    try:
        with tenant_session(caller.org_id) as session:
            row = User(org_id=caller.org_id, email=email, role=role)
            session.add(row)
            session.flush()
            activity.record(
                session,
                caller=caller,
                action="member.invited",
                subject=email,
                detail={"role": role, "user_id": str(row.id)},
            )
            summary = _member_summary(row)
    except IntegrityError as exc:
        # `users.email` is unique across the whole table, not per org, so an
        # address that belongs to another tenant fails here. We never read
        # that row - RLS hides it - and the constraint is what tells us.
        raise AddressTaken(email) from exc

    if sender is not None or email_module.is_configured():
        send = sender or email_module.send
        send(
            to=[email],
            subject=INVITE_SUBJECT,
            text=render_invite_email(
                invited_by=caller.email, org_name=org_name, url=app_url(env)
            ),
            idempotency_key=f"invite:{summary['id']}",
            config=config,
        )
    else:
        logger.warning("member added but email is not configured; they were not told")
    return summary


def list_members(caller: "Caller") -> list[dict[str, object]]:
    caller.require_role(*ROLES)
    return users_of_org(caller.org_id)


def change_member_role(
    caller: "Caller", user_id: str, *, role: str
) -> dict[str, object]:
    """Promote or demote somebody. Refuses to remove the last owner."""
    caller.require_role("owner")
    if role not in ROLES:
        raise NotPermitted(f"role must be one of: {', '.join(ROLES)}")
    with tenant_session(caller.org_id) as session:
        row = session.get(User, uuid.UUID(str(user_id)))
        if row is None:
            raise NoSuchMember(user_id)
        if row.role == "owner" and role != "owner" and _owner_ids(session) == [row.id]:
            raise WouldStrandOrg("this is the only owner; promote somebody first")
        was = row.role
        row.role = role
        session.flush()
        activity.record(
            session,
            caller=caller,
            action="member.role_changed",
            subject=row.email,
            detail={"from": was, "to": role, "user_id": str(row.id)},
        )
        return _member_summary(row)


def remove_member(caller: "Caller", user_id: str) -> dict[str, object]:
    """Take somebody out of the org. Refuses to remove the last owner.

    Their sessions and sign-in codes go with the row (both cascade), so access
    stops at once rather than at the end of a session's fortnight. Judgements
    they recorded stay: `finding_state.ignored_by` is set null, which keeps
    the dismissal and its reason while losing only the name. A dismissal is a
    fact about the site, and it should not come back as an open finding
    because the person who made it has left.

    API keys they minted keep working, deliberately: `api_keys.created_by` is
    set null too. A key belongs to the organisation rather than to whoever
    typed the command, and a deploy should not start failing on somebody's
    last day. Revoking it is a separate, visible act - `DELETE
    /auth/api-keys/{key_id}` - and `GET /auth/api-keys` lists what there is to
    revoke. Worth knowing when you remove somebody for cause.
    """
    caller.require_role("owner")
    target = uuid.UUID(str(user_id))
    with tenant_session(caller.org_id) as session:
        row = session.get(User, target)
        if row is None:
            raise NoSuchMember(user_id)
        if row.role == "owner" and _owner_ids(session) == [row.id]:
            raise WouldStrandOrg("this is the only owner; promote somebody first")
        summary = _member_summary(row)
        # Before the delete, while the address is still there to copy. This is
        # the line the trail exists for: everything else about this person is
        # about to go, and "who removed them, and when" has to outlive it.
        activity.record(
            session,
            caller=caller,
            action="member.removed",
            subject=row.email,
            detail={"role": row.role, "user_id": str(row.id)},
        )
        session.delete(row)
    return summary


__all__ = [
    "LOGIN_TOKEN_TTL",
    "SESSION_TTL",
    "LOGIN_BURST",
    "LOGIN_BURST_WINDOW",
    "ROLES",
    "KEY_MANAGING_ROLES",
    "PREFIXES",
    "PREFIX_LOGIN",
    "PREFIX_SESSION",
    "PREFIX_KEY",
    "AuthError",
    "InvalidCredential",
    "NotPermitted",
    "RateLimited",
    "Caller",
    "LoginRequest",
    "hash_secret",
    "new_credential",
    "split_token",
    "normalise_email",
    "render_login_email",
    "app_url",
    "authenticate",
    "request_login",
    "exchange_login_token",
    "revoke_session",
    "revoke_all_sessions",
    "create_api_key",
    "list_api_keys",
    "revoke_api_key",
    "sweep",
    "users_of_org",
    "AlreadyAMember",
    "AddressTaken",
    "NoSuchMember",
    "WouldStrandOrg",
    "INVITE_SUBJECT",
    "render_invite_email",
    "invite_member",
    "list_members",
    "change_member_role",
    "remove_member",
]
