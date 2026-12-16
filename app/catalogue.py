"""What this product checks, and what it will not claim.

Until now a customer reading their findings got `check_id` strings and the
message attached to each finding. There was no way to ask what is checked
before a run, which checks are heuristics, or - the one that matters most
here - which are flags for a person to read rather than statements about the
law.

Nothing in this module writes a description. The vendored engine already
carries one for each of its own checks, as `{check_id: (class, description)}`,
and `engine_ext.india_finance.CATALOGUE` carries ours in the same shape beside
the functions. This merges them and adds the two things only the product knows:
where a check came from, and whether it is flag-only.

**`flag_only` is the load-bearing field.** The compliance-adjacent checks look
at pages in a regulated industry, and whether a page is acceptable depends on
who published it, what they are selling and which rules bind them - none of
which can be read off a page. So those checks report what is absent or present
and stop there. A test asserts that no text in this catalogue, and no message
any of those checks emits, says a page complies with anything or breaks
anything.
"""

from __future__ import annotations

from typing import Any, Optional

from app.engine_loader import CHECKS, SECURITY_CHECKS
from engine_ext import india_finance

__all__ = [
    "CLASSES",
    "FORBIDDEN_CLAIMS",
    "OUR_FAULT",
    "describe",
    "entries",
    "known",
    "summary",
]

# The engine's own vocabulary, reused rather than renamed: a check is either
# something to look at ("review") or something to deal with ("attention").
CLASSES = ("review", "attention")


# Phrases this product does not use about a customer's page, in the catalogue
# or in any check message. The first group would be a legal conclusion drawn
# from reading HTML; the second would be a promise about what a fix achieves.
#
# Kept as a test fixture rather than a filter: a check that wants to say one
# of these should fail the suite and be rewritten, not be quietly edited at
# the point of display.
FORBIDDEN_CLAIMS = (
    "sebi-compliant",
    "sebi compliant",
    "violates sebi",
    "breaches sebi",
    "non-compliant",
    "illegal",
    "unlawful",
    "guaranteed ranking",
    "will rank",
)


# Not a check, but an id a finding can carry: `engine_ext` turns a crashing
# check into a finding rather than losing the whole page, so this reaches a
# customer's report. It is catalogued because the alternative is somebody
# seeing an id with no explanation and assuming it is about their page.
OUR_FAULT = {
    "engine-ext-check-failed": (
        "review",
        "One of our own checks failed on this page and was skipped, so this "
        "page was audited by one fewer check than the rest. That is a bug on "
        "our side, not a problem with the page - nothing needs doing to it.",
    ),
}


def _rows() -> dict[str, dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for check_id, (klass, description) in CHECKS.items():
        merged[check_id] = {
            "check_id": check_id,
            "class": klass,
            "description": description,
            "source": "engine",
            "flag_only": False,
        }
    for check_id, (klass, description) in SECURITY_CHECKS.items():
        merged[check_id] = {
            "check_id": check_id,
            "class": klass,
            "description": description,
            # Named separately from the rest because it is about what the page
            # tells an automated reader to do, which the engine keeps apart.
            "source": "engine_security",
            "flag_only": False,
        }
    for check_id, (klass, description) in india_finance.CATALOGUE.items():
        merged[check_id] = {
            "check_id": check_id,
            "class": klass,
            "description": description,
            "source": "engine_ext",
            "flag_only": check_id in india_finance.FLAG_ONLY,
        }
    for check_id, (klass, description) in OUR_FAULT.items():
        merged[check_id] = {
            "check_id": check_id,
            "class": klass,
            "description": description,
            "source": "ours_to_fix",
            "flag_only": False,
        }
    return merged


def entries() -> list[dict[str, Any]]:
    """Every check, sorted by id so the list is stable between releases."""
    rows = _rows()
    out = []
    for check_id in sorted(rows):
        row = dict(rows[check_id])
        if row["flag_only"]:
            # Said in the payload, not only in the docs, because this is the
            # sentence that stops somebody reading a flag as a verdict.
            row["note"] = (
                "A flag for a person to read. This product does not decide "
                "whether a page complies with any rule, and does not say that "
                "it does or does not."
            )
        out.append(row)
    return out


def known(check_id: str) -> bool:
    return check_id in _rows()


def describe(check_id: str) -> Optional[dict[str, Any]]:
    """One check, or None for an id the catalogue does not have.

    None rather than a placeholder: a finding whose check is unknown here is a
    gap worth seeing in the response, not something to paper over with "no
    description available".
    """
    rows = _rows()
    if check_id not in rows:
        return None
    for row in entries():
        if row["check_id"] == check_id:
            return row
    return None  # pragma: no cover - entries() covers every key in _rows()


def summary() -> dict[str, int]:
    rows = _rows().values()
    return {
        "total": len(list(rows)),
        "engine": sum(1 for r in rows if r["source"] == "engine"),
        "engine_security": sum(1 for r in rows if r["source"] == "engine_security"),
        "engine_ext": sum(1 for r in rows if r["source"] == "engine_ext"),
        "ours_to_fix": sum(1 for r in rows if r["source"] == "ours_to_fix"),
        "flag_only": sum(1 for r in rows if r["flag_only"]),
    }
