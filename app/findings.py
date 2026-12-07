"""Turn raw engine output into our findings model.

Two things happen here that the spec (§3, §8) depends on:

1. **Fingerprinting.** ``sha256(check_id | canonical_url | salient_evidence)``
   is what makes drift, "what changed this week", and fix-verification fall out
   of one mechanism instead of three. A fingerprint must be stable across runs
   when nothing changed, so it deliberately excludes counts and timings.

2. **The heuristic flag.** Upstream is scrupulous about separating published
   search-engine rules from display heuristics, but it encodes that distinction
   in the *message prose* rather than exposing a flag. We derive it, because
   shipping "this breaks a Google rule" when it does not is how a tool loses a
   finance audience that reads carefully.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

# Engine severities are capitalised; ours are lowercase and include "info".
_SEVERITY_MAP = {
    "Critical": "critical",
    "High": "high",
    "Medium": "medium",
    "Low": "low",
}

# Phrases upstream uses when it is explicitly disclaiming a ranking rule.
# Derived from the message text because upstream exposes no flag; see module
# docstring. Kept as data so a vendor upgrade can be diffed against it.
_HEURISTIC_MARKERS = (
    "this is a display heuristic",
    "not a published search engine limit",
    "is a heuristic, not a search engine rule",
    "this is a heuristic, not a search engine limit",
    "has no minimum word count",
    "there is no ideal number",
    "does not affect search on its own",
    "google search does not mind",
    "lighthouse guidance",
)


def canonical_for_fingerprint(url: str) -> str:
    """Normalise a URL just enough that cosmetic differences don't fork a finding.

    Scheme and host are lowercased, a default port is dropped, the fragment is
    discarded. The query is KEPT: ``?page=2`` is a different page, not a
    different spelling of one. The path case is kept too, because URLs are
    case-sensitive and ``/A`` really can be a different resource from ``/a``.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.port and not (
        (parts.scheme == "https" and parts.port == 443)
        or (parts.scheme == "http" and parts.port == 80)
    ):
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme.lower(), host, parts.path, parts.query, ""))


def is_heuristic(message: str) -> bool:
    lowered = message.lower()
    return any(marker in lowered for marker in _HEURISTIC_MARKERS)


def fingerprint(check_id: str, url: str, evidence: object) -> str:
    """Stable identity for one finding on one page.

    ``evidence`` is included because two distinct problems can share a check id
    on one page (two different images missing alt text, say). It is truncated so
    that an unbounded evidence blob cannot make the fingerprint unstable, and
    normalised to a string so that None and "" agree.
    """
    salient = ("" if evidence is None else str(evidence))[:512]
    payload = "\x00".join((check_id, canonical_for_fingerprint(url), salient))
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


@dataclass(frozen=True)
class Finding:
    check_id: str
    severity: str
    message: str
    url: str
    evidence: Optional[str]
    count: Optional[int]
    is_heuristic: bool
    source: str
    fingerprint: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "severity": self.severity,
            "message": self.message,
            "url": self.url,
            "evidence": self.evidence,
            "count": self.count,
            "is_heuristic": self.is_heuristic,
            "source": self.source,
            "fingerprint": self.fingerprint,
        }


@dataclass
class AuditResult:
    url: str
    final_url: str
    status_code: Optional[int]
    findings: list[Finding] = field(default_factory=list)
    not_checked: list[dict[str, Any]] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    checks_run: int = 0
    headers_available: bool = False

    def counts_by_severity(self) -> dict[str, int]:
        counts = {name: 0 for name in ("critical", "high", "medium", "low", "info")}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


def normalise(engine_result: dict[str, Any], *, source: str = "engine") -> list[Finding]:
    """Map one ``run_checks`` result's findings into our model."""
    url = engine_result.get("url", "")
    out: list[Finding] = []
    for raw in engine_result.get("findings", []):
        check_id = raw.get("id", "")
        message = raw.get("message", "")
        evidence = raw.get("evidence")
        # An unmapped severity is surfaced as "info" rather than guessed at or
        # dropped: a vendor upgrade that adds a severity should be visible, not
        # silently reclassified as something more alarming.
        severity = _SEVERITY_MAP.get(raw.get("severity", ""), "info")
        out.append(
            Finding(
                check_id=check_id,
                severity=severity,
                message=message,
                url=url,
                evidence=None if evidence is None else str(evidence),
                count=raw.get("count"),
                is_heuristic=is_heuristic(message),
                source=source,
                fingerprint=fingerprint(check_id, url, evidence),
            )
        )
    return out
