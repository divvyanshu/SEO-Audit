"""Our own checks — the vertical moat (build spec §8).

Empty of checks at milestone 1 on purpose. The seam exists now so that the
Indian-finance checks are a registration in this file rather than a special
case threaded through the audit pipeline later.

Conventions, inherited deliberately from the vendored engine:

* A check id is a lowercase hyphenated slug, stable forever once shipped —
  fingerprints are built from it, so renaming one orphans history.
* ``message`` explains the problem and, where the basis is a heuristic rather
  than published search-engine guidance, says so in the prose. The audit layer
  derives ``is_heuristic`` from that text, so the disclaimer is not optional.
* A compliance-adjacent check (SEBI disclosure and friends) is a FLAG FOR
  HUMAN REVIEW, never a legal conclusion. Its message must not assert that
  anything is compliant or non-compliant. See spec §8's framing requirement.
"""

from __future__ import annotations

from typing import Any, Callable, Protocol

from app.findings import Finding, fingerprint, is_heuristic

SOURCE = "engine_ext"


class RawFinding(Protocol):
    """What a check returns before normalisation."""

    id: str
    severity: str
    message: str
    evidence: str | None


# A check takes the page and returns zero or more raw findings as dicts with
# keys: id, severity (our lowercase vocabulary), message, evidence, count?.
Check = Callable[..., list[dict[str, Any]]]

_REGISTRY: list[Check] = []


def register(check: Check) -> Check:
    """Decorator to add a check to the registry."""
    _REGISTRY.append(check)
    return check


def run_extra_checks(*, html: str, url: str, facts: dict[str, Any]) -> list[Finding]:
    """Run every registered check and return normalised findings.

    One check raising must not lose the findings of the others, nor fail the
    whole audit — a bug in a vertical check is not a reason to return nothing
    for a page. Failures are collected as findings so they are visible rather
    than silent.
    """
    out: list[Finding] = []
    for check in _REGISTRY:
        try:
            raw_findings = check(html=html, url=url, facts=facts)
        except Exception as exc:  # noqa: BLE001 - deliberately broad, see docstring
            out.append(
                Finding(
                    check_id="engine-ext-check-failed",
                    severity="info",
                    message=(
                        f"An extension check ({getattr(check, '__name__', 'unknown')}) "
                        f"failed and was skipped: {type(exc).__name__}."
                    ),
                    url=url,
                    evidence=None,
                    count=None,
                    is_heuristic=False,
                    source=SOURCE,
                    fingerprint=fingerprint("engine-ext-check-failed", url, repr(check)),
                )
            )
            continue
        for raw in raw_findings or []:
            message = raw.get("message", "")
            out.append(
                Finding(
                    check_id=raw["id"],
                    severity=raw.get("severity", "info"),
                    message=message,
                    url=url,
                    evidence=raw.get("evidence"),
                    count=raw.get("count"),
                    is_heuristic=is_heuristic(message),
                    source=SOURCE,
                    fingerprint=fingerprint(raw["id"], url, raw.get("evidence")),
                )
            )
    return out


def registered_check_count() -> int:
    return len(_REGISTRY)
