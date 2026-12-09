"""Sending email, through Resend.

Same shape as `app.oauth`: one frozen endpoint, an allowlist assertion on the
single path out, and an injectable transport so every decision in this file is
tested without a network. The reasoning for stepping outside the `url_safety`
invariant is identical - the URL is a module constant and cannot be chosen by
anything a request carries.

Two things here are about not embarrassing ourselves in a customer's inbox.

**An idempotency key goes with every send.** The unique constraint on
`notifications` already makes a duplicate unlikely; this makes it unlikely on
the provider's side too, for the window where we have committed the row and
the HTTP call is retried. Getting a weekly digest twice costs more trust than
getting none.

**Not-configured is a distinct outcome, not an error.** A deployment with no
`RESEND_API_KEY` is a normal state - local development, a self-hosted trial -
and it must not turn every scheduled run into a failure. `EmailNotConfigured`
is separate so the caller can record "we had something to say and no way to
say it" rather than logging a stack trace.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

RESEND_ENDPOINT = "https://api.resend.com/emails"
ALLOWED_ENDPOINTS = frozenset({RESEND_ENDPOINT})

API_KEY_ENV = "RESEND_API_KEY"
FROM_ENV = "EMAIL_FROM"
REPLY_TO_ENV = "EMAIL_REPLY_TO"

HTTP_TIMEOUT_SECONDS = 20

logger = logging.getLogger("seo-agent.email")


class EmailError(Exception):
    """The provider refused, or answered with something unusable."""


class EmailNotConfigured(EmailError):
    """No provider credentials in this environment. A normal state, not a bug."""


@dataclass(frozen=True)
class MailConfig:
    api_key: str
    sender: str
    reply_to: Optional[str] = None


def mail_config(env: Optional[Mapping[str, str]] = None) -> MailConfig:
    source = env if env is not None else os.environ
    api_key = (source.get(API_KEY_ENV) or "").strip()
    sender = (source.get(FROM_ENV) or "").strip()
    missing = [
        name
        for name, value in ((API_KEY_ENV, api_key), (FROM_ENV, sender))
        if not value
    ]
    if missing:
        raise EmailNotConfigured("email is not configured; missing " + ", ".join(missing))
    reply_to = (source.get(REPLY_TO_ENV) or "").strip() or None
    return MailConfig(api_key=api_key, sender=sender, reply_to=reply_to)


def is_configured(env: Optional[Mapping[str, str]] = None) -> bool:
    try:
        mail_config(env)
    except EmailNotConfigured:
        return False
    return True


# (url, json body, headers) -> (status, parsed JSON)
Transport = Callable[[str, dict[str, Any], dict[str, str]], tuple[int, dict[str, Any]]]


def _default_transport(
    url: str, body: dict[str, Any], headers: dict[str, str]
) -> tuple[int, dict[str, Any]]:
    import requests

    response = requests.post(
        url, json=body, headers=headers, timeout=HTTP_TIMEOUT_SECONDS
    )
    try:
        payload = response.json()
    except ValueError:
        payload = {"message": response.text[:500]}
    return response.status_code, payload


def send(
    *,
    to: list[str],
    subject: str,
    text: str,
    html: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    config: Optional[MailConfig] = None,
    transport: Optional[Transport] = None,
) -> str:
    """Send one message and return the provider's id.

    Raises `EmailNotConfigured` when there is no provider, `EmailError` for a
    refusal. Returns only on a 2xx with an id, because "probably sent" is not
    a state worth recording as sent.
    """
    if not to:
        raise EmailError("no recipients")
    cfg = config or mail_config()

    if RESEND_ENDPOINT not in ALLOWED_ENDPOINTS:  # pragma: no cover - constant
        raise EmailError("endpoint allowlist is misconfigured")

    headers = {"Authorization": f"Bearer {cfg.api_key}"}
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key[:256]

    body: dict[str, Any] = {
        "from": cfg.sender,
        "to": list(to),
        "subject": subject,
        "text": text,
    }
    if html:
        body["html"] = html
    if cfg.reply_to:
        body["reply_to"] = cfg.reply_to

    status, payload = (transport or _default_transport)(RESEND_ENDPOINT, body, headers)
    if status not in (200, 201, 202):
        # The message, deliberately without the body: a failure line in a log
        # should not carry a customer's findings, and never the key.
        message = payload.get("message") or payload.get("error") or ""
        raise EmailError(f"provider returned HTTP {status}: {message}".strip())
    message_id = payload.get("id")
    if not message_id:
        raise EmailError("provider accepted the message but returned no id")
    return str(message_id)


__all__ = [
    "ALLOWED_ENDPOINTS",
    "API_KEY_ENV",
    "FROM_ENV",
    "EmailError",
    "EmailNotConfigured",
    "MailConfig",
    "RESEND_ENDPOINT",
    "is_configured",
    "mail_config",
    "send",
]
