"""Browser sessions: the cookie, and the CSRF story `app.auth` declined to invent.

Milestone 24. `app/auth.py` says why it issues no cookies:

    It does not issue cookies either: there is no browser application yet, and
    a `Set-Cookie` with no front end to receive it would mean inventing a CSRF
    story for a surface that does not exist.

The surface now exists, so this module is that story. It is deliberately a
*separate* module rather than an edit to `app/auth.py`: the credential core is
audited and heavily tested, its claims about what it does and does not do are
still true, and nothing here changes how a token is minted, hashed or
resolved. This is a layer on top that decides how a browser carries one.

**Why a cookie at all, rather than a token in JavaScript.** A session lasts
`auth.SESSION_TTL` - fourteen days. A fourteen-day credential in
`localStorage` is readable by any script that gets into the page, so one XSS
anywhere becomes two weeks of account access. `httponly` puts it out of
JavaScript's reach entirely, which costs a CSRF defence and is worth it.

**The CSRF defence, and why it is this one.** Two independent mechanisms,
because each covers a case the other does not:

  1. `samesite="lax"` stops a cross-site form POST from carrying the cookie at
     all. This is the broad defence and it is enforced by the browser.
  2. A signed token in every form, bound to the session that will submit it.
     This covers what SameSite does not: a same-site injection, a subdomain
     the customer also runs, and the older browsers that ignore the attribute.

The token is `HMAC(subkey, session_token)` where the subkey is derived from
the existing keyring with a domain-separation label. Three consequences worth
stating:

  - It is bound to one session. A token minted for one customer is worthless
    in another's form, which a bare random double-submit cookie cannot
    promise.
  - It needs no storage and no new table. Verification is a recomputation,
    so there is no expiry to sweep and nothing to go stale.
  - It needs no new secret to deploy. `SEO_AGENT_SECRET_KEYS` is already
    required for sealing OAuth tokens; this derives a separate subkey from it
    rather than reusing the encryption key directly, so the HMAC key and the
    AES key are different bytes even though one secret produces both.

**No keyring, no browser UI.** `csrf_token` raises rather than falling back to
an unsigned form, because a CSRF defence that silently degrades to nothing is
worse than none: it looks present in a review and is absent in production.
"""

from __future__ import annotations

import hmac
import logging
import os
from hashlib import sha256
from typing import Mapping, Optional

from app import auth, crypto

logger = logging.getLogger(__name__)

__all__ = [
    "COOKIE_NAME",
    "CSRF_FIELD",
    "CSRF_LABEL",
    "INSECURE_COOKIE_ENV",
    "CsrfInvalid",
    "csrf_token",
    "check_csrf",
    "cookie_settings",
    "session_from_cookie",
]

COOKIE_NAME = "seo_session"
CSRF_FIELD = "csrf_token"

# Domain separation. The same secret produces the AES key and this HMAC key,
# and this label is what keeps them from being the same bytes. Changing it
# invalidates every form in flight, which is a sign-in-again at worst.
CSRF_LABEL = b"seo-agent/csrf/v1"

# Opt out of `Secure` for local development over plain http. Named for what it
# does rather than for the environment it is used in, so nobody sets it in
# production thinking it means "I am testing".
INSECURE_COOKIE_ENV = "SEO_AGENT_ALLOW_INSECURE_COOKIE"


class CsrfInvalid(Exception):
    """The form did not carry a token matching its session."""


def _subkey(env: Optional[Mapping[str, str]] = None) -> bytes:
    keyring = crypto.keyring_from_env(env)
    # The active key only. An old key is kept so sealed values can still be
    # read; it has no business signing new forms.
    active = keyring.key(keyring.active_id)
    return hmac.new(active, CSRF_LABEL, sha256).digest()


def csrf_token(session_token: str, *, env: Optional[Mapping[str, str]] = None) -> str:
    """A token for the forms this session may submit.

    Raises `crypto.KeyUnavailable` when there is no keyring, rather than
    returning something unsigned.
    """
    if not session_token:
        raise CsrfInvalid("no session to bind a form token to")
    return hmac.new(
        _subkey(env), session_token.encode("utf-8"), sha256
    ).hexdigest()


def check_csrf(
    session_token: str,
    presented: Optional[str],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> None:
    """Raise `CsrfInvalid` unless `presented` belongs to this session.

    Constant-time, like every other secret comparison in this codebase, and
    one exception for every failure cause: a missing token, a malformed one
    and another session's valid one are indistinguishable to the caller.
    """
    if not presented:
        raise CsrfInvalid("this form did not carry a token")
    expected = csrf_token(session_token, env=env)
    if not hmac.compare_digest(expected, presented):
        raise CsrfInvalid("this form's token does not match its session")


def cookie_settings(*, env: Optional[Mapping[str, str]] = None) -> dict[str, object]:
    """How the session cookie is set. One place, so no route can differ.

    `secure` defaults to True and is only turned off by an explicit opt-out,
    which is logged every time it is read: a cookie sent over plain http on a
    deployment that thought it was protected is exactly the failure this
    default exists to prevent.
    """
    source = env if env is not None else os.environ
    insecure = (source.get(INSECURE_COOKIE_ENV) or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if insecure:
        logger.warning(
            "%s is set: the session cookie will be sent over plain http. "
            "This must never be set on a deployment reachable from the "
            "internet.",
            INSECURE_COOKIE_ENV,
        )
    return {
        "key": COOKIE_NAME,
        "httponly": True,
        "secure": not insecure,
        # `lax` rather than `strict`: strict would mean a customer following
        # the link in their own digest email arrives signed out, which trains
        # people to distrust the email. Lax still refuses to send the cookie
        # with a cross-site POST, which is the case that matters.
        "samesite": "lax",
        "path": "/",
        "max_age": int(auth.SESSION_TTL.total_seconds()),
    }


def session_from_cookie(request) -> Optional[str]:
    """The session token a browser presented, or None."""
    return request.cookies.get(COOKIE_NAME) or None
