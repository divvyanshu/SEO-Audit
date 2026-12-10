"""Our own checks — the vertical moat (build spec §8).

The registry and the normalisation live here; the checks themselves live in
`india_finance.py` and are registered at the bottom of this file, so adding a
vertical check never means touching the audit pipeline.

Conventions, inherited deliberately from the vendored engine:

* A check id is a lowercase hyphenated slug, stable forever once shipped —
  fingerprints are built from it, so renaming one orphans history.
* ``message`` explains the problem and, where the basis is a heuristic rather
  than published search-engine guidance, says so in the prose. For vendored
  findings the flag is *derived* from that text, because upstream exposes no
  flag; our own checks state it outright with ``is_heuristic``, since a check
  knows its own epistemic status and a compliance-adjacent flag hedges in
  different words ("not a legal determination") than a ranking heuristic does.
* A compliance-adjacent check (SEBI disclosure and friends) is a FLAG FOR
  HUMAN REVIEW, never a legal conclusion. Its message must not assert that
  anything is compliant or non-compliant. See spec §8's framing requirement.
"""

from __future__ import annotations

from typing import Any, Callable, Protocol

from app.findings import Finding, fingerprint, is_heuristic

SOURCE = "engine_ext"

# Our vocabulary, lowercase. `findings.normalise` maps the engine's onto it.
SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})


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
    for check in tuple(_REGISTRY):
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
            declared = raw.get("is_heuristic")
            # An unknown severity becomes "info" rather than being guessed at,
            # for the same reason `findings.normalise` does it: a typo must not
            # silently promote a finding to critical.
            severity = raw.get("severity", "info")
            if severity not in SEVERITIES:
                severity = "info"
            out.append(
                Finding(
                    check_id=raw["id"],
                    severity=severity,
                    message=message,
                    url=url,
                    evidence=raw.get("evidence"),
                    count=raw.get("count"),
                    is_heuristic=(
                        bool(declared) if declared is not None else is_heuristic(message)
                    ),
                    source=SOURCE,
                    fingerprint=fingerprint(raw["id"], url, raw.get("evidence")),
                )
            )
    return out


def extra_facts(*, html: str, url: str, facts: dict[str, Any]) -> dict[str, Any]:
    """What our page model observed that the vendored engine's facts do not.

    Separate from `run_extra_checks`, and every key prefixed `ext_`, because
    `facts` is otherwise the vendored engine's record of what it saw and
    quietly mixing our observations into it would make a later vendor upgrade
    impossible to diff. Free to call: the page model is memoised, so this
    reuses the parse the checks are about to do anyway.

    Two keys, both for the fix proposals in `app/proposals.py`. A proposal may
    only reuse words the page already wrote, so it needs the lead paragraph in
    its original case; and it is gated on page kind for the same reason the
    checks are.
    """
    from engine_ext import pagemodel

    view = pagemodel.page_view(html, url, facts)
    return {
        "ext_lead_paragraph": view.lead,
        "ext_page_kind": pagemodel.page_kind(view),
    }


def registered_check_count() -> int:
    return len(_REGISTRY)


def registered_check_names() -> tuple[str, ...]:
    return tuple(getattr(check, "__name__", "unknown") for check in _REGISTRY)


# The registration. Imported last so `register` exists, and done here rather
# than with a decorator inside `india_finance` so that one file lists
# everything this product checks beyond the vendored engine.
from engine_ext import india_finance as _india_finance  # noqa: E402

for _check in _india_finance.CHECKS:
    register(_check)
