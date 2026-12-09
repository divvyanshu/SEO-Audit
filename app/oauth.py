"""Google OAuth: getting, and keeping, permission to read a customer's data.

Three decisions worth stating, because each is a place this could have been
done more conveniently and less safely.

**Read-only scope, and only one.** `webmasters.readonly` lets us read Search
Console; it cannot submit a sitemap, request indexing, or change anything. We
also ask for `openid email`, solely to learn which Google account the customer
connected so the UI can show it. Asking for less is not only better hygiene,
it is what makes the consent screen something a cautious customer will accept.

**PKCE, even though this is a confidential client.** We have a client secret,
so strictly speaking PKCE is not required. It is cheap, and it closes the
authorisation-code interception case that a leaked secret or a mis-forwarded
redirect would otherwise open. The verifier never leaves the server.

**A deliberate exception to the url_safety invariant.** Everywhere else in this
codebase, network access goes through `engine/url_safety.py`, because the URL
came from a stranger and could point at `169.254.169.254`. Here the URLs are
module constants naming Google's endpoints, and the requests are POSTs, which
the vendored fetcher does not do. So this module talks HTTP directly - and to
keep that from quietly becoming a general-purpose request path, every outbound
call asserts its URL is one of `ALLOWED_ENDPOINTS`. The invariant it protects
is "no attacker-chosen URL is ever fetched", and a frozen constant cannot be
attacker-chosen. See README for the same reasoning in short form.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional
from urllib.parse import urlencode

AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
REVOKE_ENDPOINT = "https://oauth2.googleapis.com/revoke"

# The complete set of URLs this module may contact. Enforced, not documentary.
ALLOWED_ENDPOINTS = frozenset({TOKEN_ENDPOINT, REVOKE_ENDPOINT})

# Read Search Console, and nothing else. `openid email` is for identifying the
# connected account in the UI.
GSC_SCOPE = "https://www.googleapis.com/auth/webmasters.readonly"
SCOPES = (GSC_SCOPE, "openid", "email")

CLIENT_ID_ENV = "GOOGLE_OAUTH_CLIENT_ID"
CLIENT_SECRET_ENV = "GOOGLE_OAUTH_CLIENT_SECRET"
REDIRECT_URI_ENV = "GOOGLE_OAUTH_REDIRECT_URI"

HTTP_TIMEOUT_SECONDS = 15

# Google access tokens last an hour. Refresh early so a long run does not die
# holding a token that expired mid-crawl.
ACCESS_TOKEN_SKEW_SECONDS = 300


class OAuthError(Exception):
    """A token endpoint said no, or said something unusable."""


class OAuthConfigError(OAuthError):
    """The Google client is not configured in this environment."""


class TokenRefreshFailed(OAuthError):
    """A refresh token no longer works.

    `permanent` separates "Google says this grant is gone" (the customer
    revoked it, or changed their password, or it went unused for six months)
    from a network blip. The first needs the customer to reconnect and should
    mark the row invalid; the second should be retried and must not throw away
    a working credential.
    """

    def __init__(self, message: str, *, permanent: bool) -> None:
        super().__init__(message)
        self.permanent = permanent


@dataclass(frozen=True)
class ClientConfig:
    client_id: str
    client_secret: str
    redirect_uri: str


def client_config(env: Optional[Mapping[str, str]] = None) -> ClientConfig:
    """Read the Google client from the environment, or refuse clearly."""
    source = env if env is not None else os.environ
    missing = [
        name
        for name in (CLIENT_ID_ENV, CLIENT_SECRET_ENV, REDIRECT_URI_ENV)
        if not (source.get(name) or "").strip()
    ]
    if missing:
        raise OAuthConfigError(
            "Google OAuth is not configured; missing " + ", ".join(missing)
        )
    return ClientConfig(
        client_id=source[CLIENT_ID_ENV].strip(),
        client_secret=source[CLIENT_SECRET_ENV].strip(),
        redirect_uri=source[REDIRECT_URI_ENV].strip(),
    )


def is_configured(env: Optional[Mapping[str, str]] = None) -> bool:
    try:
        client_config(env)
    except OAuthConfigError:
        return False
    return True


# ---------------------------------------------------------------------------
# PKCE and state
# ---------------------------------------------------------------------------


def new_state(org_id: object) -> str:
    """An unguessable CSRF token that also names the org that started the flow.

    The org has to be recoverable from the state, and this is why. Google
    redirects the customer's browser to our callback with nothing but `code`
    and `state`; there is no tenant context on that request. But reading the
    stored flow requires a tenant-scoped session, because every table in this
    schema is behind RLS. Carrying the org in the state breaks the circle: the
    callback parses it, opens a session for that org, and looks the row up.

    Forging the prefix gains nothing. The row is keyed on the whole string, so
    a made-up org with a wrong random half simply finds no row - and if the
    halves disagree with each other, RLS hides the row anyway. The random part
    is what authenticates; the prefix is only a routing hint.
    """
    return f"{org_id}.{secrets.token_urlsafe(32)}"


def org_of_state(state: str) -> str:
    """The org id a state string claims. Claims, not proves - see `new_state`."""
    org, sep, rest = state.partition(".")
    if not sep or not org or not rest:
        raise OAuthError("malformed state")
    return org


def new_code_verifier() -> str:
    """A PKCE verifier: 43-128 unreserved characters (RFC 7636 section 4.1)."""
    return secrets.token_urlsafe(64)


def code_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def authorisation_url(
    *,
    state: str,
    verifier: str,
    config: Optional[ClientConfig] = None,
    login_hint: Optional[str] = None,
) -> str:
    """Where to send the customer's browser to grant access.

    `access_type=offline` with `prompt=consent` is what actually returns a
    refresh token. Google omits the refresh token on a repeat authorisation
    unless consent is re-requested, which produces the memorable bug of a
    connection that works until the first access token expires.
    """
    cfg = config or client_config()
    params = {
        "client_id": cfg.client_id,
        "redirect_uri": cfg.redirect_uri,
        "response_type": "code",
        "scope": " ".join(SCOPES),
        "state": state,
        "code_challenge": code_challenge(verifier),
        "code_challenge_method": "S256",
        "access_type": "offline",
        "prompt": "consent",
        # Do not silently inherit scopes from some other grant: what we asked
        # for should be what we get, so a scope audit means something.
        "include_granted_scopes": "false",
    }
    if login_hint:
        params["login_hint"] = login_hint
    return f"{AUTH_ENDPOINT}?{urlencode(params)}"


# ---------------------------------------------------------------------------
# Talking to the token endpoint
# ---------------------------------------------------------------------------

# A transport takes (url, form fields) and returns (status, parsed JSON).
Transport = Callable[[str, dict[str, str]], tuple[int, dict[str, Any]]]


def _default_transport(url: str, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
    import requests

    response = requests.post(url, data=form, timeout=HTTP_TIMEOUT_SECONDS)
    try:
        payload = response.json()
    except ValueError:
        payload = {"error": "non_json_response", "body": response.text[:500]}
    return response.status_code, payload


def _post(
    url: str, form: dict[str, str], transport: Optional[Transport]
) -> tuple[int, dict[str, Any]]:
    # The allowlist check sits here, on the single path out, rather than at each
    # call site - a check every caller must remember is one some caller will not.
    if url not in ALLOWED_ENDPOINTS:
        raise OAuthError(f"refusing to post to {url!r}: not a known Google endpoint")
    return (transport or _default_transport)(url, form)


def _error_detail(status: int, payload: Mapping[str, Any]) -> str:
    error = payload.get("error") or "unknown_error"
    description = payload.get("error_description")
    return f"HTTP {status}: {error}" + (f" ({description})" if description else "")


@dataclass(frozen=True)
class TokenResponse:
    """What the token endpoint returned, normalised."""

    access_token: str
    expires_in: int
    scope: str
    refresh_token: Optional[str] = None
    account_email: Optional[str] = None

    @property
    def grants_gsc(self) -> bool:
        return GSC_SCOPE in self.scope.split()


def _email_from_id_token(id_token: str) -> Optional[str]:
    """Read the email claim without verifying the signature.

    Safe *only* because of where this value came from: our own HTTPS POST to
    Google's token endpoint, in response to a code we initiated. Google's own
    guidance is that verification is unnecessary for tokens received directly
    from the token endpoint over a trusted channel. An id_token arriving from
    anywhere else - a browser, a request body, a redirect fragment - must never
    be read this way, and this function is deliberately private so it cannot
    drift into that use.

    The email is a display convenience, not an authorisation input: nothing in
    this codebase grants access based on it.
    """
    try:
        payload = id_token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return None
    email = claims.get("email")
    return str(email) if email else None


def _token_response(payload: Mapping[str, Any]) -> TokenResponse:
    access_token = payload.get("access_token")
    if not access_token:
        raise OAuthError("token endpoint returned no access_token")
    id_token = payload.get("id_token")
    return TokenResponse(
        access_token=str(access_token),
        expires_in=int(payload.get("expires_in") or 3600),
        scope=str(payload.get("scope") or ""),
        refresh_token=(str(payload["refresh_token"]) if payload.get("refresh_token") else None),
        account_email=_email_from_id_token(str(id_token)) if id_token else None,
    )


def exchange_code(
    code: str,
    *,
    verifier: str,
    config: Optional[ClientConfig] = None,
    redirect_uri: Optional[str] = None,
    transport: Optional[Transport] = None,
) -> TokenResponse:
    """Trade an authorisation code for tokens.

    `redirect_uri` can be overridden because it must match the one used in the
    authorisation request exactly, and that is the value stored with the flow -
    not necessarily what the environment says today.
    """
    cfg = config or client_config()
    status, payload = _post(
        TOKEN_ENDPOINT,
        {
            "code": code,
            "client_id": cfg.client_id,
            "client_secret": cfg.client_secret,
            "redirect_uri": redirect_uri or cfg.redirect_uri,
            "grant_type": "authorization_code",
            "code_verifier": verifier,
        },
        transport,
    )
    if status != 200:
        raise OAuthError("code exchange failed: " + _error_detail(status, payload))
    result = _token_response(payload)
    if not result.refresh_token:
        # Without one we hold an hour of access and then silently stop working.
        # Better to fail the connection now, while the customer is watching.
        raise OAuthError(
            "Google returned no refresh token; the grant may already exist for "
            "this account - reconnect with prompt=consent"
        )
    if not result.grants_gsc:
        raise OAuthError(
            f"the granted scopes do not include Search Console: {result.scope!r}"
        )
    return result


def refresh_access_token(
    refresh_token: str,
    *,
    config: Optional[ClientConfig] = None,
    transport: Optional[Transport] = None,
) -> TokenResponse:
    """Mint a new access token. Raises `TokenRefreshFailed` when the grant is gone."""
    cfg = config or client_config()
    try:
        status, payload = _post(
            TOKEN_ENDPOINT,
            {
                "refresh_token": refresh_token,
                "client_id": cfg.client_id,
                "client_secret": cfg.client_secret,
                "grant_type": "refresh_token",
            },
            transport,
        )
    except OAuthError:
        raise
    except Exception as exc:
        # A transport failure is not evidence about the credential.
        raise TokenRefreshFailed(f"refresh request failed: {exc}", permanent=False) from exc

    if status == 200:
        return _token_response(payload)

    error = str(payload.get("error") or "")
    # `invalid_grant` is Google's "this refresh token is dead": revoked,
    # expired through disuse, or invalidated by a password change. Anything
    # else (429, 5xx) is worth retrying with the token we have.
    permanent = error in {"invalid_grant", "invalid_client", "unauthorized_client"}
    raise TokenRefreshFailed(
        "refresh failed: " + _error_detail(status, payload), permanent=permanent
    )


def revoke(
    token: str,
    *,
    transport: Optional[Transport] = None,
) -> bool:
    """Ask Google to invalidate a token. Best effort.

    Called when a customer disconnects. A failure here must not stop us
    deleting our own copy: leaving a token we can no longer manage would be
    worse than one Google still considers live but nobody holds.
    """
    try:
        status, _ = _post(REVOKE_ENDPOINT, {"token": token}, transport)
    except Exception:
        return False
    return status == 200


__all__ = [
    "ACCESS_TOKEN_SKEW_SECONDS",
    "ALLOWED_ENDPOINTS",
    "AUTH_ENDPOINT",
    "ClientConfig",
    "GSC_SCOPE",
    "OAuthConfigError",
    "OAuthError",
    "SCOPES",
    "TOKEN_ENDPOINT",
    "TokenRefreshFailed",
    "TokenResponse",
    "authorisation_url",
    "client_config",
    "code_challenge",
    "exchange_code",
    "is_configured",
    "new_code_verifier",
    "new_state",
    "org_of_state",
    "refresh_access_token",
    "revoke",
]
