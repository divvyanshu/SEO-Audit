"""Whole-site planning and auditing: discover, cluster, spend a budget, check.

This is pipeline stages 1-3 and 5 from spec SS7, with stage 2 - "one
representative per URL pattern" - doing the real work via app/urlpattern.py.

Discovery is deliberately **sitemap-leaning**. The vendored `crawl_site` reads
robots.txt and every sitemap it declares, then BFS-crawls up to `max_pages`.
Its result carries `uncrawled_sitemap_urls`, so the union of the pages it
fetched and the sitemap URLs it did not is a complete inventory of the URLs the
site advertises - for the price of a few sitemap fetches plus a small, bounded
number of page fetches. A 5,000-page site therefore costs tens of requests to
*plan*, and only the sampled representatives to *audit*.

Where that breaks down, it says so. A site with no usable sitemap is known only
as far as BFS reached inside the discovery budget, so its page counts are lower
bounds, and `Inventory.complete` is False. Every count derived from an
incomplete inventory has to be reported as "at least N".

One honest inefficiency: pages fetched during discovery are fetched again when
audited, because `crawl_site` returns metadata and not bodies. Keeping the
discovery budget small bounds the waste, and both fetches are metered, so the
cost is visible rather than hidden.

**Nothing here fetches without a `CrawlAuthorisation`** (spec SS6). The origin
is taken FROM the authorisation rather than passed alongside it, so there is no
call that can mix a licence for one domain with a request for another. See
app/verification.py on why this is a capability instead of a boolean.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional

from app import audit as audit_module
from app.engine_loader import URLSafetyError, crawl_site, validate_public_url_strict
from app.findings import AuditResult
from app.verification import CrawlAuthorisation, SiteNotVerified
from app.urlpattern import (
    DEFAULT_ROUND_SAMPLES_PER_PATTERN,
    DEFAULT_MIN_SIBLINGS,
    Cluster,
    allocate_budget,
    cluster_urls,
)

# Pages fetched purely to learn the site's shape. Small on purpose: with a
# sitemap it is nearly irrelevant to inventory completeness, and without one it
# is the only thing standing between planning and crawling the whole site.
DEFAULT_DISCOVERY_BUDGET = 25

# Hard ceiling on auditing, independent of plan budgets. The vendored crawler
# caps itself at 500 pages; this caps us, so a bad budget value cannot turn
# into thousands of fetches.
MAX_AUDIT_PAGES = 500


class CrawlBlocked(Exception):
    """robots.txt forbids crawling, or could not be read.

    Per RFC 9309 an unreadable robots.txt means assume complete disallow. That
    is a blocked crawl, not an empty site, and the two must never be reported
    the same way.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Inventory:
    """Every URL the site is known to advertise, and how sure we are of that."""

    origin: str
    urls: tuple[str, ...]
    complete: bool
    pages_fetched: int
    sitemap_urls_count: int
    meta: Mapping[str, Any] = field(default_factory=dict)
    notes: tuple[str, ...] = ()

    @property
    def size(self) -> int:
        return len(self.urls)


@dataclass(frozen=True)
class SitePlan:
    """What to audit, and what each audited page stands for."""

    inventory: Inventory
    clusters: tuple[Cluster, ...]
    budget: int
    auth: CrawlAuthorisation

    @property
    def origin(self) -> str:
        return self.inventory.origin

    def pages_to_audit(self) -> tuple[str, ...]:
        """Sampled URLs, in the order they should be fetched."""
        out: list[str] = []
        for cluster in self.clusters:
            out.extend(cluster.sampled)
        return tuple(out)

    def pattern_of(self, url: str) -> Optional[str]:
        """The pattern a URL belongs to, or None if it was never in the plan."""
        for cluster in self.clusters:
            if url in cluster.urls:
                return cluster.pattern
        return None

    def cluster_of(self, pattern: str) -> Optional[Cluster]:
        for cluster in self.clusters:
            if cluster.pattern == pattern:
                return cluster
        return None

    @property
    def templates(self) -> tuple[Cluster, ...]:
        """Clusters standing for more than one page, largest first."""
        return tuple(c for c in self.clusters if c.is_template)


def discover(
    auth: CrawlAuthorisation,
    *,
    discovery_budget: int = DEFAULT_DISCOVERY_BUDGET,
    max_depth: int = 4,
    fetcher: Optional[Callable[..., dict[str, Any]]] = None,
) -> Inventory:
    """Enumerate the site's URLs. Raises CrawlBlocked if robots.txt says no.

    Takes an authorisation, not an origin: the only site this can crawl is the
    one whose ownership was proved.

    `fetcher` is the vendored crawler's own injection point for offline tests;
    production never passes it.
    """
    origin = auth.origin
    # The strict check resolves DNS and pins the result, which is the defence
    # against a name that answers one way for the validator and another for the
    # fetch. It only applies when we are actually going to the network: an
    # injected `fetcher` never leaves the process, and a fake hostname has no
    # DNS to resolve.
    #
    # This is not a hole. `fetcher` is a Python argument, not request input, so
    # no caller of the API can supply one; and the vendored crawler runs its own
    # `validate_url` on the start URL regardless, which rejects private and
    # link-local literals and non-HTTP schemes without needing DNS. The tests
    # below assert that, so the guarantee is checked rather than assumed.
    if fetcher is None and not validate_public_url_strict(origin):
        raise URLSafetyError(f"refusing to crawl unsafe or non-public origin: {origin!r}")

    result = crawl_site(
        origin,
        max_pages=max(1, discovery_budget),
        max_depth=max_depth,
        include_sitemap=True,
        fetcher=fetcher,
    )
    meta = result.get("meta", {})
    blocked = meta.get("crawl_blocked_reason")
    if blocked:
        raise CrawlBlocked(blocked)

    summary = result.get("summary", {})
    crawled = [page["url"] for page in result.get("pages", []) if page.get("url")]
    unvisited = list(summary.get("uncrawled_sitemap_urls", []))

    notes: list[str] = []
    sitemap_count = int(meta.get("sitemap_urls_count") or 0)
    # Completeness is about the INVENTORY, not about the crawl finishing. With a
    # sitemap, a truncated crawl still yields every advertised URL: the ones it
    # did not fetch arrive as uncrawled_sitemap_urls. Without one, URLs exist
    # only once something links to them, so a truncated crawl means an
    # incomplete inventory and every count becomes a lower bound.
    complete = bool(sitemap_count) or not meta.get("truncated")
    if not sitemap_count:
        notes.append(
            "no sitemap URLs found; the inventory is limited to what link "
            "discovery reached, so page counts are lower bounds"
        )
    if meta.get("truncated") and not sitemap_count:
        notes.append("discovery crawl was truncated before exhausting the link graph")
    if meta.get("rate_limited"):
        notes.append("origin rate-limited the discovery crawl (repeated 429/503)")
    if meta.get("robots_skipped"):
        notes.append(f"robots.txt disallowed {meta['robots_skipped']} URL(s) during discovery")

    return Inventory(
        origin=origin,
        urls=tuple(sorted(set(crawled) | set(unvisited))),
        complete=complete,
        pages_fetched=int(meta.get("pages_crawled") or 0),
        sitemap_urls_count=sitemap_count,
        meta=dict(meta),
        notes=tuple(notes),
    )


def plan_site(
    auth: CrawlAuthorisation,
    *,
    budget: int,
    discovery_budget: int = DEFAULT_DISCOVERY_BUDGET,
    min_siblings: int = DEFAULT_MIN_SIBLINGS,
    round_samples_per_pattern: int = DEFAULT_ROUND_SAMPLES_PER_PATTERN,
    priority: Optional[Mapping[str, float]] = None,
    fetcher: Optional[Callable[..., dict[str, Any]]] = None,
    inventory: Optional[Inventory] = None,
) -> SitePlan:
    """Discover, cluster, and spend `budget` page fetches across the clusters.

    Pass `inventory` to re-plan without crawling again - changing the budget on
    an already-discovered site should not cost another round of requests.
    """
    if inventory is None:
        inventory = discover(
            auth, discovery_budget=discovery_budget, fetcher=fetcher
        )
    elif not auth.covers(inventory.origin):
        # A re-plan must not be a way to pair one site's authorisation with
        # another site's inventory.
        raise SiteNotVerified(
            f"authorisation for {auth.origin} does not cover {inventory.origin}"
        )

    effective = max(0, min(budget, MAX_AUDIT_PAGES))
    clusters = cluster_urls(inventory.urls, min_siblings=min_siblings)
    sampled = allocate_budget(
        clusters,
        budget=effective,
        round_samples_per_pattern=round_samples_per_pattern,
        priority=priority,
    )
    return SitePlan(
        inventory=inventory, clusters=tuple(sampled), budget=effective, auth=auth
    )


@dataclass(frozen=True)
class PageOutcome:
    """One audited page: which pattern it spoke for, and what came back."""

    url: str
    pattern: str
    result: Optional[AuditResult]
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.result is not None


@dataclass(frozen=True)
class SiteAudit:
    """A whole-site run: the plan, every page outcome, and the cluster rollup."""

    plan: SitePlan
    outcomes: tuple[PageOutcome, ...]

    @property
    def origin(self) -> str:
        return self.plan.origin

    @property
    def results(self) -> tuple[AuditResult, ...]:
        return tuple(o.result for o in self.outcomes if o.result is not None)

    @property
    def failures(self) -> tuple[PageOutcome, ...]:
        return tuple(o for o in self.outcomes if o.result is None)

    def findings_by_pattern(self) -> dict[str, list[Any]]:
        """Findings grouped by the URL pattern of the page they came from.

        The milestone's deliverable: one row per shape, not per page.
        """
        grouped: dict[str, list[Any]] = {}
        for outcome in self.outcomes:
            if outcome.result is None:
                continue
            grouped.setdefault(outcome.pattern, []).extend(outcome.result.findings)
        return grouped

    def pattern_rollup(self) -> list[dict[str, Any]]:
        """Per-pattern summary, carrying what is observed and what is inferred.

        `urls_seen` is how many URLs the pattern covers; `urls_audited` is how
        many were actually fetched. When those differ, `extrapolated` is True
        and any sentence about the larger number is an inference - the report
        must say "likely affects" rather than "affects". When the inventory
        itself is incomplete, `urls_seen` is a floor, flagged by
        `count_is_lower_bound`.
        """
        grouped = self.findings_by_pattern()
        rows: list[dict[str, Any]] = []
        for cluster in self.plan.clusters:
            if not cluster.sampled:
                continue
            findings = grouped.get(cluster.pattern, [])
            rows.append(
                {
                    "pattern": cluster.pattern,
                    "urls_seen": cluster.urls_seen,
                    "urls_audited": cluster.urls_audited,
                    "extrapolated": cluster.is_extrapolated,
                    "count_is_lower_bound": not self.plan.inventory.complete,
                    "findings": len(findings),
                    "check_ids": sorted({f.check_id for f in findings}),
                    "representative": cluster.representative(),
                }
            )
        rows.sort(key=lambda r: (-r["urls_seen"], r["pattern"]))
        return rows


def audit_site(
    plan: SitePlan,
    *,
    auditor: Optional[Callable[[str], AuditResult]] = None,
) -> SiteAudit:
    """Audit every sampled page in a plan.

    One page's failure is recorded and the run continues: a 500 on one ticker
    page should not cost you the findings for the rest of the site.

    `auditor` exists so tests can run the real check pipeline over fixed HTML
    without network access. Production leaves it unset, which routes through
    `app.audit.audit_url` and therefore through the SSRF-guarded fetch path.
    """
    run_one = auditor or audit_module.audit_url
    outcomes: list[PageOutcome] = []
    for cluster in plan.clusters:
        for url in cluster.sampled:
            # Re-checked per URL rather than once per run. Discovery follows
            # redirects and sitemaps, both of which can name a host the
            # authorisation never covered.
            if not plan.auth.covers(url):
                outcomes.append(
                    PageOutcome(
                        url=url,
                        pattern=cluster.pattern,
                        result=None,
                        error=f"unauthorised: {url} is outside {plan.auth.origin}",
                    )
                )
                continue
            try:
                result = run_one(url)
            except audit_module.AuditError as exc:
                outcomes.append(
                    PageOutcome(url=url, pattern=cluster.pattern, result=None,
                                error=f"{exc.kind}: {exc}")
                )
            except URLSafetyError as exc:
                outcomes.append(
                    PageOutcome(url=url, pattern=cluster.pattern, result=None,
                                error=f"unsafe_url: {exc}")
                )
            else:
                outcomes.append(
                    PageOutcome(url=url, pattern=cluster.pattern, result=result)
                )
    return SiteAudit(plan=plan, outcomes=tuple(outcomes))


def crawl_and_audit(
    auth: CrawlAuthorisation,
    *,
    budget: int,
    discovery_budget: int = DEFAULT_DISCOVERY_BUDGET,
    fetcher: Optional[Callable[..., dict[str, Any]]] = None,
    auditor: Optional[Callable[[str], AuditResult]] = None,
    priority: Optional[Mapping[str, float]] = None,
) -> SiteAudit:
    """Convenience: plan then audit. The entry point a worker job calls.

    `priority` is Search Console impression data when the site has a Google
    connection. It reorders which URLs inside a cluster get sampled and changes
    nothing about which clusters exist or what the run claims to have covered.
    """
    plan = plan_site(
        auth,
        budget=budget,
        discovery_budget=discovery_budget,
        fetcher=fetcher,
        priority=priority,
    )
    return audit_site(plan, auditor=auditor)
