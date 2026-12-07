"""Cluster a site's URLs by path shape, and spend a page budget across them.

Why this exists (spec SS7, stage 2). A stock site may have 5,000 ticker pages
that are structurally identical. Crawling all of them costs 5,000 fetches and
tells you one thing you did not already know after the third. So: cluster URLs
by the shape of their path, audit a few representatives of each shape, and
report findings per shape rather than per page. That single decision is both
the cost control and a better product than 5,000 identical rows.

Two ways a path segment becomes a placeholder:

1. **Intrinsically.** A segment that is plainly an identifier - all digits, a
   UUID, a long hex string, an ISO date - is a placeholder on sight, with no
   need to look at any other URL.

2. **By corpus.** `/stocks/reliance` tells you nothing on its own. But if
   `/stocks/` has many distinct children and they all branch the same way, it
   is a template. This needs the whole URL set, which is exactly what a crawl
   produces.

The corpus rule has a deliberate floor: `min_siblings`. Below it, nothing is
collapsed. With three children you genuinely cannot tell a template from three
hand-written pages, and guessing wrong in that direction is worse than not
guessing - it would report "affects 3 pages" about an `/about`, `/pricing`,
`/contact` trio that have nothing in common.

**Clusters are a selection and reporting layer, never an identity.** Finding
fingerprints stay per-URL (see app/findings.py). A cluster's membership changes
as a site grows, so hanging identity off it would make every finding's history
reset the first time someone publishes a new ticker page.

**Observed is not inferred.** A cluster records both how many URLs were *seen*
and how many were actually *audited*. "Affects 1,240 pages matching
/stocks/{slug}" is an extrapolation from however many were checked, and the
report has to be able to say so. Keeping both numbers is what makes that
possible; collapsing them into one would make the honest sentence unwriteable.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional
from urllib.parse import parse_qsl, urlsplit

# A segment matching one of these is an identifier on sight. Order matters:
# the first match wins, so the more specific patterns come first.
_INTRINSIC: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("{uuid}", re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)),
    ("{date}", re.compile(r"^\d{4}-\d{2}-\d{2}$")),
    ("{int}", re.compile(r"^\d+$")),
    ("{hex}", re.compile(r"^[0-9a-f]{8,}$", re.I)),
)

# Marks the query-string part of a pattern. Chosen because a path segment can
# never contain an unescaped "?", so it cannot collide with a real segment.
_QUERY_PREFIX = "?"

DEFAULT_MIN_SIBLINGS = 5

# The FIRST path segment is held to a far higher bar. A real site's root
# namespace is where its hand-written pages live - /about, /pricing, /terms,
# /screener - and there are often more than a dozen of them. Judged by sibling
# count alone they look exactly like a template, and a first run against a real
# site collapsed thirteen distinct pages into `/{slug}`, which is both wrong and
# useless. Root-level templates do exist (`/{ticker}` with no prefix), but when
# they do there are hundreds, not a dozen.
DEFAULT_MIN_ROOT_SIBLINGS = 40
# Samples per pattern PER ROUND, not a ceiling. See allocate_budget: once
# every pattern has had this many, a budget with pages left over goes round
# again rather than leaving them unspent.
DEFAULT_ROUND_SAMPLES_PER_PATTERN = 3


def segment_pattern(segment: str) -> Optional[str]:
    """Return the intrinsic placeholder for a segment, or None if it is literal."""
    for placeholder, matcher in _INTRINSIC:
        if matcher.match(segment):
            return placeholder
    return None


def _query_token(query: str) -> Optional[str]:
    """Summarise a query string by its sorted parameter NAMES, not values.

    `?symbol=RELIANCE` and `?symbol=TCS` are the same template; `?page=2` and
    `?sort=name` are not. Names capture that and values do not, and names are
    also the part that cannot contain user data worth keeping out of a pattern.
    """
    if not query:
        return None
    names = sorted({name for name, _ in parse_qsl(query, keep_blank_values=True)})
    if not names:
        return None
    return _QUERY_PREFIX + ",".join(names)


def url_segments(url: str) -> list[str]:
    """Split a URL into typed pattern segments. The query, if any, comes last."""
    parts = urlsplit(url)
    segments = [
        segment_pattern(raw) or raw
        for raw in parts.path.split("/")
        if raw
    ]
    token = _query_token(parts.query)
    if token is not None:
        segments.append(token)
    return segments


def _is_collapsible(segment: str) -> bool:
    """Literal path segments can be collapsed; placeholders and queries cannot.

    A placeholder is already collapsed. A query token must not be, because two
    different parameter sets are two different templates however many of them
    there are.
    """
    return not segment.startswith(("{", _QUERY_PREFIX))


class _Node:
    __slots__ = ("children", "urls")

    def __init__(self) -> None:
        self.children: dict[str, _Node] = {}
        self.urls: list[str] = []

    def merge(self, other: "_Node") -> None:
        self.urls.extend(other.urls)
        for key, child in other.children.items():
            existing = self.children.get(key)
            if existing is None:
                self.children[key] = child
            else:
                existing.merge(child)


def _shape(node: "_Node") -> tuple[bool, tuple[str, ...]]:
    """A shallow signature of what hangs below a node.

    Siblings only collapse when their shapes agree, which is what stops a hub
    page merging with a leaf. On a real site `/insights` (ten articles beneath
    it) and `/about` (nothing) are both single literal segments at the same
    depth; by sibling count they are interchangeable, by shape they are not.
    Immediate children are enough to tell them apart and cost nothing.
    """
    return (bool(node.urls), tuple(sorted(node.children)))


def _collapse(
    node: _Node,
    min_siblings: int,
    *,
    depth: int = 0,
    min_root_siblings: int = DEFAULT_MIN_ROOT_SIBLINGS,
) -> None:
    """Fold a node's literal children into `{slug}` when the evidence supports it.

    Two conditions, both needed:

    - enough siblings (`min_root_siblings` at depth 0, `min_siblings` below it)
    - and the same subtree shape, so leaves group with leaves

    Top-down, so once `/company/*` collapses the subtrees underneath the folded
    siblings are merged and any deeper shared shape falls out of the same pass.
    """
    threshold = min_root_siblings if depth == 0 else min_siblings
    groups: dict[tuple[bool, tuple[str, ...]], list[str]] = {}
    for key, child in node.children.items():
        if _is_collapsible(key):
            groups.setdefault(_shape(child), []).append(key)

    for keys in groups.values():
        if len(keys) < threshold:
            continue
        folded = _Node()
        for key in keys:
            folded.merge(node.children.pop(key))
        existing = node.children.get("{slug}")
        if existing is not None:
            folded.merge(existing)
        node.children["{slug}"] = folded

    for child in node.children.values():
        _collapse(
            child,
            min_siblings,
            depth=depth + 1,
            min_root_siblings=min_root_siblings,
        )


def render_pattern(segments: Iterable[str]) -> str:
    """Render pattern segments back into a readable pattern string."""
    path_parts = []
    query = ""
    for segment in segments:
        if segment.startswith(_QUERY_PREFIX):
            query = segment
        else:
            path_parts.append(segment)
    return "/" + "/".join(path_parts) + query


@dataclass(frozen=True)
class Cluster:
    """One URL shape, the URLs observed in it, and which were audited."""

    pattern: str
    urls: tuple[str, ...]
    sampled: tuple[str, ...] = ()

    @property
    def urls_seen(self) -> int:
        return len(self.urls)

    @property
    def urls_audited(self) -> int:
        return len(self.sampled)

    @property
    def is_template(self) -> bool:
        """True when the pattern stands for more than one page."""
        return "{" in self.pattern

    @property
    def is_extrapolated(self) -> bool:
        """True when a finding on a sample speaks for pages nobody fetched.

        The report must hedge its page counts whenever this is true.
        """
        return self.urls_audited < self.urls_seen

    def representative(self) -> str:
        """The URL to audit first: shortest, then lexicographic.

        Shortest-first because the plainest member of a template is the least
        likely to be an oddity, and lexicographic after it only so that two
        runs over the same site pick the same page and their findings line up.
        """
        return min(self.urls, key=lambda u: (len(u), u))

    def with_samples(self, sampled: Iterable[str]) -> "Cluster":
        chosen = tuple(sorted(set(sampled), key=lambda u: (len(u), u)))
        return Cluster(pattern=self.pattern, urls=self.urls, sampled=chosen)


def cluster_urls(
    urls: Iterable[str],
    *,
    min_siblings: int = DEFAULT_MIN_SIBLINGS,
    min_root_siblings: int = DEFAULT_MIN_ROOT_SIBLINGS,
) -> list[Cluster]:
    """Group URLs by path shape. Deterministic: same input, same output.

    Returns clusters ordered largest first, then by pattern, so a report leads
    with the shapes that cover the most pages.
    """
    unique = sorted({u for u in urls if u})
    root = _Node()
    for url in unique:
        node = root
        for segment in url_segments(url):
            node = node.children.setdefault(segment, _Node())
        node.urls.append(url)

    _collapse(root, min_siblings, min_root_siblings=min_root_siblings)

    clusters: list[Cluster] = []

    def walk(node: _Node, segments: list[str]) -> None:
        if node.urls:
            clusters.append(
                Cluster(
                    pattern=render_pattern(segments),
                    urls=tuple(sorted(set(node.urls))),
                )
            )
        for key in sorted(node.children):
            walk(node.children[key], segments + [key])

    walk(root, [])
    clusters.sort(key=lambda c: (-c.urls_seen, c.pattern))
    return clusters


def allocate_budget(
    clusters: list[Cluster],
    *,
    budget: int,
    round_samples_per_pattern: int = DEFAULT_ROUND_SAMPLES_PER_PATTERN,
    priority: Optional[Mapping[str, float]] = None,
) -> list[Cluster]:
    """Spend `budget` page fetches across clusters, returning them with samples.

    Coverage first, then depth, then the whole site if the budget reaches:

    1. One representative of every cluster, largest first. A budget too small
       to reach every shape should still describe the site's shapes rather than
       three ticker pages in detail.
    2. The remainder by sqrt(cluster size) / (samples already taken). Linear
       weighting would hand nearly everything to the one huge cluster; sqrt
       gives it more than a small cluster without swallowing the budget, and
       dividing by what it already has keeps the picks spread out.
    3. If every cluster has hit `round_samples_per_pattern` and budget is still
       unspent, go round again with a higher allowance.

    Step 3 matters. With a hard per-pattern cap, a plan granting 500 pages
    audited 3 per shape and left the rest of the budget - and the rest of the
    site - untouched. Cost control is the *budget*; the per-pattern figure only
    decides distribution, so it cannot be a ceiling. A budget large enough
    audits every URL.

    `priority` optionally boosts URLs that matter more - Search Console
    impression data, once milestone 5 makes it available. It reorders sampling
    within a cluster and never changes which clusters exist.
    """
    if budget <= 0 or not clusters:
        return [c.with_samples(()) for c in clusters]

    def rank(url: str) -> tuple[float, int, str]:
        weight = -(priority or {}).get(url, 0.0)
        return (weight, len(url), url)

    ordered = {c.pattern: sorted(c.urls, key=rank) for c in clusters}
    chosen: dict[str, list[str]] = {c.pattern: [] for c in clusters}
    by_pattern = {c.pattern: c for c in clusters}
    remaining = budget

    # Pass 1: coverage.
    for cluster in clusters:
        if remaining == 0:
            break
        chosen[cluster.pattern].append(ordered[cluster.pattern][0])
        remaining -= 1

    # Pass 2: depth, in widening rounds.
    allowance = max(1, round_samples_per_pattern)
    while remaining > 0:
        eligible = {
            pattern: cluster
            for pattern, cluster in by_pattern.items()
            if len(chosen[pattern]) < min(allowance, cluster.urls_seen)
        }
        if not eligible:
            if all(
                len(chosen[pattern]) >= cluster.urls_seen
                for pattern, cluster in by_pattern.items()
            ):
                break  # Nothing left to audit anywhere.
            allowance += max(1, round_samples_per_pattern)
            continue
        weights = {
            pattern: math.sqrt(cluster.urls_seen) / (len(chosen[pattern]) + 1)
            for pattern, cluster in eligible.items()
        }
        # Pattern name breaks ties, so two runs over one site sample alike.
        pattern = max(weights, key=lambda p: (weights[p], p))
        chosen[pattern].append(ordered[pattern][len(chosen[pattern])])
        remaining -= 1

    return [c.with_samples(chosen[c.pattern]) for c in clusters]
