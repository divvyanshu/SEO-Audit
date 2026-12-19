"""What must be true before this process serves anything (milestone 28).

A deployment fails in a different way from a bug. A bug is wrong behaviour you
can see; a misconfigured deployment is *correct* behaviour applied to the
wrong settings - a cookie sent over plain http, a site crawled without anybody
proving they own it, a database that is really the staging one. Those do not
look like failures at runtime. They look fine.

So the dangerous settings in this codebase are escape hatches with names, each
one added deliberately for development, and this module's whole job is to
refuse to start a production process while any of them is on. The check is a
list of names rather than a clever heuristic, because the thing being checked
is itself a list of names.

`SEO_AGENT_ENV` decides whether to enforce. It is explicit, and absent means
development: a check that guessed "this looks like production" would either
block a laptop or wave through a server, and both of those are worse than
asking the deployment to say which it is.
"""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass
from typing import Mapping, Optional

logger = logging.getLogger(__name__)

ENV_VAR = "SEO_AGENT_ENV"
PRODUCTION = "production"
DEVELOPMENT = "development"

# Without these a production process cannot do its job at all. DATABASE_URL
# already fails closed in `app.db`, and the keyring already fails closed in
# `app.crypto`; naming them here means an operator learns both at once, at
# boot, instead of one at a time from whichever request happens to need them.
REQUIRED_IN_PRODUCTION = {
    "DATABASE_URL": "nothing can be read or written without a database",
    "SEO_AGENT_SECRET_KEYS": (
        "customer credentials are sealed with this keyring, and a process "
        "without it cannot decrypt a Google connection it already stored"
    ),
    "SEO_AGENT_APP_URL": (
        "sign-in emails contain a link, and a link needs to know where this "
        "service lives"
    ),
}

# Development escape hatches. Each weakens a guarantee this product is sold
# on, which is why none of them may be set in production - and why the answer
# is a refusal to boot rather than a warning somebody scrolls past.
FORBIDDEN_IN_PRODUCTION = {
    "SEO_AGENT_ALLOW_INSECURE_COOKIE": (
        "drops Secure from the session cookie, so a fourteen-day credential "
        "would travel over plain http"
    ),
    "SEO_AGENT_ALLOW_UNVERIFIED_AUDIT": (
        "crawls a site nobody has proved they own, which is the one thing "
        "this product promises never to do"
    ),
}

# Things a production deployment works without, but worse, and the operator
# should be told rather than left to discover it from a customer. These are
# warnings on purpose: the service genuinely runs without mail or Google or a
# backlink index, and refusing to boot over them would be a worse trade.
RECOMMENDED_IN_PRODUCTION = {
    "RESEND_API_KEY": "nobody can sign in, because sign-in is an emailed code",
    "EMAIL_FROM": "nobody can sign in, because sign-in is an emailed code",
    "GOOGLE_OAUTH_CLIENT_ID": "Search Console verification and queries are unavailable",
    "GOOGLE_OAUTH_CLIENT_SECRET": "Search Console verification and queries are unavailable",
    "DATAFORSEO_LOGIN": "competitor backlink lookups will be refused",
    "DATAFORSEO_PASSWORD": "competitor backlink lookups will be refused",
}

TRUTHY = {"1", "true", "yes", "on"}


class MisconfiguredDeployment(Exception):
    """This process must not serve traffic with these settings."""


@dataclass(frozen=True)
class Finding:
    """One thing wrong or worth saying, and why it matters."""

    variable: str
    problem: str
    reason: str
    fatal: bool


def _env(env: Optional[Mapping[str, str]] = None) -> Mapping[str, str]:
    return os.environ if env is None else env


def mode(env: Optional[Mapping[str, str]] = None) -> str:
    """Production only when it says so. Anything else is development."""
    value = (_env(env).get(ENV_VAR) or "").strip().lower()
    return PRODUCTION if value == PRODUCTION else DEVELOPMENT


def is_production(env: Optional[Mapping[str, str]] = None) -> bool:
    return mode(env) == PRODUCTION


def _is_set(value: Optional[str]) -> bool:
    return bool((value or "").strip())


def _is_on(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in TRUTHY


def check(env: Optional[Mapping[str, str]] = None) -> list[Finding]:
    """Everything wrong with this configuration, worst first.

    Returns rather than raises so a caller can log the lot. A process that
    dies on the first problem makes an operator fix one thing, redeploy, and
    find the next one.
    """
    source = _env(env)
    if not is_production(source):
        return []

    findings: list[Finding] = []
    for name, reason in FORBIDDEN_IN_PRODUCTION.items():
        if _is_on(source.get(name)):
            findings.append(
                Finding(
                    variable=name,
                    problem="a development escape hatch is on in production",
                    reason=reason,
                    fatal=True,
                )
            )
    for name, reason in REQUIRED_IN_PRODUCTION.items():
        if not _is_set(source.get(name)):
            findings.append(
                Finding(
                    variable=name,
                    problem="required in production and not set",
                    reason=reason,
                    fatal=True,
                )
            )
    for name, reason in RECOMMENDED_IN_PRODUCTION.items():
        if not _is_set(source.get(name)):
            findings.append(
                Finding(
                    variable=name,
                    problem="not set, so a feature is unavailable",
                    reason=reason,
                    fatal=False,
                )
            )
    findings.sort(key=lambda finding: not finding.fatal)
    return findings


def verify(env: Optional[Mapping[str, str]] = None) -> None:
    """Raise if this process must not serve traffic. Logs the rest.

    Called from the web app's startup and from `python -m app.boot`, which is
    what the container runs before it starts anything - a process that exits
    non-zero at that point never receives a request, which is the only way a
    refusal actually protects anybody.
    """
    findings = check(env)
    fatal = [finding for finding in findings if finding.fatal]
    for finding in findings:
        log = logger.error if finding.fatal else logger.warning
        log(
            "%s: %s - %s",
            finding.variable,
            finding.problem,
            finding.reason,
        )
    if fatal:
        names = ", ".join(finding.variable for finding in fatal)
        raise MisconfiguredDeployment(
            f"refusing to start in production with: {names}. "
            "Each of these either disables a guarantee this service is sold on "
            "or leaves it unable to work at all."
        )


def summary(env: Optional[Mapping[str, str]] = None) -> dict[str, object]:
    """What `/health` can say about the deployment without naming a secret.

    Names and booleans only. Whether a key is set is operational; what it is
    belongs to nothing that answers an HTTP request.
    """
    source = _env(env)
    return {
        "mode": mode(source),
        "escape_hatches_on": sorted(
            name for name in FORBIDDEN_IN_PRODUCTION if _is_on(source.get(name))
        ),
        "missing_required": sorted(
            name for name in REQUIRED_IN_PRODUCTION if not _is_set(source.get(name))
        ),
        "missing_recommended": sorted(
            name for name in RECOMMENDED_IN_PRODUCTION if not _is_set(source.get(name))
        ),
    }


def main(argv: Optional[list[str]] = None) -> int:
    """`python -m app.boot`. Exits non-zero when this must not run."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        verify()
    except MisconfiguredDeployment as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return 1
    print(f"configuration ok ({mode()})")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = [
    "DEVELOPMENT",
    "ENV_VAR",
    "FORBIDDEN_IN_PRODUCTION",
    "PRODUCTION",
    "RECOMMENDED_IN_PRODUCTION",
    "REQUIRED_IN_PRODUCTION",
    "Finding",
    "MisconfiguredDeployment",
    "check",
    "is_production",
    "main",
    "mode",
    "summary",
    "verify",
]
