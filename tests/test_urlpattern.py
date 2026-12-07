"""Clustering is the milestone's load-bearing idea, so it is tested hardest."""

from __future__ import annotations

from app.urlpattern import (
    Cluster,
    allocate_budget,
    cluster_urls,
    render_pattern,
    segment_pattern,
    url_segments,
)

TICKERS = [
    "reliance", "tcs", "infosys", "hdfcbank", "icicibank", "sbin",
    "itc", "lt", "axisbank", "bhartiartl", "wipro", "maruti",
]


def _site(base: str = "https://altstock.example.in") -> list[str]:
    urls = [f"{base}/", f"{base}/about", f"{base}/contact", f"{base}/pricing"]
    urls += [f"{base}/stocks/{t}" for t in TICKERS]
    urls += [f"{base}/stocks/{t}/financials" for t in TICKERS]
    urls += [f"{base}/news/2026-12-0{d}/market-wrap" for d in range(1, 6)]
    return urls


class TestSegmentTyping:
    def test_numeric_and_identifier_segments_are_intrinsic(self):
        assert segment_pattern("12345") == "{int}"
        assert segment_pattern("2026-12-07") == "{date}"
        assert segment_pattern("deadbeefcafe") == "{hex}"
        assert segment_pattern("3f2504e0-4f89-11d3-9a0c-0305e82c3301") == "{uuid}"

    def test_words_are_literal(self):
        for word in ("about", "stocks", "market-wrap", "reliance"):
            assert segment_pattern(word) is None

    def test_a_short_word_is_not_mistaken_for_hex(self):
        """'cafe' is valid hex but far too short to be an identifier."""
        assert segment_pattern("cafe") is None

    def test_query_is_summarised_by_parameter_names_not_values(self):
        a = url_segments("https://x.in/screener?symbol=RELIANCE")
        b = url_segments("https://x.in/screener?symbol=TCS")
        c = url_segments("https://x.in/screener?sort=pe")
        assert a == b, "same parameter, different value: one template"
        assert a != c, "different parameter: different template"


class TestClustering:
    def test_identical_templates_collapse(self):
        patterns = {c.pattern for c in cluster_urls(_site())}
        assert "/stocks/{slug}" in patterns
        assert "/stocks/{slug}/financials" in patterns

    def test_handwritten_pages_stay_separate(self):
        """The whole point: /about must not be folded in with /pricing."""
        patterns = {c.pattern for c in cluster_urls(_site())}
        assert {"/about", "/contact", "/pricing"} <= patterns

    def test_dates_cluster_without_needing_siblings(self):
        """An intrinsic placeholder needs no corpus evidence."""
        clusters = cluster_urls(
            ["https://x.in/news/2026-12-01/a", "https://x.in/news/2026-12-02/b"]
        )
        assert [c.pattern for c in clusters] == ["/news/{date}/{slug}"] or any(
            c.pattern.startswith("/news/{date}/") for c in clusters
        )

    def test_below_the_sibling_floor_nothing_collapses(self):
        """Three children are not evidence of a template."""
        urls = [f"https://x.in/s/{t}" for t in ("a", "b", "c")]
        patterns = {c.pattern for c in cluster_urls(urls, min_siblings=8)}
        assert patterns == {"/s/a", "/s/b", "/s/c"}

    def test_the_floor_is_a_knob(self):
        urls = [f"https://x.in/s/{t}" for t in ("a", "b", "c")]
        patterns = {c.pattern for c in cluster_urls(urls, min_siblings=3)}
        assert patterns == {"/s/{slug}"}

    def test_deterministic_regardless_of_input_order(self):
        urls = _site()
        forward = cluster_urls(urls)
        backward = cluster_urls(list(reversed(urls)))
        assert [(c.pattern, c.urls) for c in forward] == [
            (c.pattern, c.urls) for c in backward
        ]

    def test_largest_cluster_comes_first(self):
        clusters = cluster_urls(_site())
        sizes = [c.urls_seen for c in clusters]
        assert sizes == sorted(sizes, reverse=True)

    def test_every_url_lands_in_exactly_one_cluster(self):
        urls = _site()
        placed = [u for c in cluster_urls(urls) for u in c.urls]
        assert sorted(placed) == sorted(urls)
        assert len(placed) == len(set(placed))

    def test_a_page_that_is_also_a_prefix_keeps_its_own_cluster(self):
        """/stocks is a page; /stocks/<x> are its children."""
        urls = ["https://x.in/stocks"] + [f"https://x.in/stocks/{t}" for t in TICKERS]
        by_pattern = {c.pattern: c for c in cluster_urls(urls)}
        assert by_pattern["/stocks"].urls == ("https://x.in/stocks",)
        assert by_pattern["/stocks/{slug}"].urls_seen == len(TICKERS)

    def test_representative_is_stable_and_shortest(self):
        cluster = next(
            c for c in cluster_urls(_site()) if c.pattern == "/stocks/{slug}"
        )
        # The shortest ticker in the fixture, not the alphabetically first.
        assert cluster.representative() == "https://altstock.example.in/stocks/lt"
        assert cluster.representative() == cluster.representative()

    def test_render_pattern_puts_the_query_last(self):
        assert render_pattern(["screener", "?sort,symbol"]) == "/screener?sort,symbol"


class TestRealSiteShape:
    """Regression tests from the first run against a real site.

    The original rule - collapse any segment position with enough distinct
    siblings - read altstock.in as `/{slug}` (13 hand-written pages) and
    `/{slug}/{slug}` (three unrelated templates merged). Both were wrong, so the
    site's real path inventory is pinned here.
    """

    ROOT_PAGES = (
        "/about", "/calendar", "/companies", "/contact", "/grievance",
        "/insights", "/ipo", "/methodology", "/privacy", "/screener",
        "/terms", "/trust", "/unlisted-shares",
    )
    COMPANIES = (
        "apollo-green-energy", "ask-investment-managers", "bira-91", "boat",
        "care-health-insurance", "cashfree-payments", "cheelizza-pizza",
        "cochin-international-airport", "cred", "csk", "goodluck-defence",
        "hella-inframarket", "hero-fincorp", "incred-capital", "incred-holdings",
        "indmoney", "indofil-industries", "motilal-oswal-home-finance", "ncdex",
        "ofbusiness", "onix-renewables", "orbis-financial", "oyo", "pharmeasy",
        "phonepe", "reliance-retail", "sbi-mutual-fund", "square-yards",
        "sunday-proptech", "udaan", "vivriti-capital", "zepto",
    )
    INSIGHTS = (
        "ccps-explained-simply", "evaluating-a-private-company",
        "how-to-check-unlisted-share-prices-in-india",
        "how-unlisted-shares-are-held-and-taxed", "is-altstock-a-broker",
        "reading-company-filings-and-disclosures",
        "understanding-the-pre-ipo-journey", "what-to-know-about-unlisted-shares",
        "where-to-check-unlisted-share-prices-in-india",
        "why-unlisted-share-prices-are-indicative",
    )
    SECTORS = (
        "asset-management", "cleantech", "consumer", "fintech",
        "infrastructure", "nbfc", "proptech",
    )

    def _urls(self) -> list[str]:
        base = "https://www.altstock.in"
        urls = [f"{base}/"] + [f"{base}{p}" for p in self.ROOT_PAGES]
        urls += [f"{base}/company/{s}" for s in self.COMPANIES]
        urls += [f"{base}/insights/{s}" for s in self.INSIGHTS]
        urls += [f"{base}/sector/{s}" for s in self.SECTORS]
        return urls

    def test_the_three_real_templates_are_found(self):
        sizes = {c.pattern: c.urls_seen for c in cluster_urls(self._urls())}
        assert sizes["/company/{slug}"] == len(self.COMPANIES)
        assert sizes["/insights/{slug}"] == len(self.INSIGHTS)
        assert sizes["/sector/{slug}"] == len(self.SECTORS)

    def test_root_pages_are_not_collapsed_however_many_there_are(self):
        patterns = {c.pattern for c in cluster_urls(self._urls())}
        assert "/{slug}" not in patterns
        for page in self.ROOT_PAGES:
            assert page in patterns

    def test_unrelated_templates_do_not_merge(self):
        patterns = {c.pattern for c in cluster_urls(self._urls())}
        assert "/{slug}/{slug}" not in patterns

    def test_a_hub_page_does_not_merge_with_its_leaf_siblings(self):
        """/insights is a page AND a prefix; /about is only a page."""
        patterns = {c.pattern for c in cluster_urls(self._urls())}
        assert "/insights" in patterns
        assert "/insights/{slug}" in patterns

    def test_a_genuinely_large_root_namespace_still_collapses(self):
        """Root-level templates exist - but with hundreds of pages, not twelve."""
        urls = [f"https://x.in/{i:04d}-co" for i in range(60)]
        patterns = {c.pattern for c in cluster_urls(urls)}
        assert patterns == {"/{slug}"}


class TestBudget:
    def test_coverage_before_depth(self):
        """A tight budget describes every shape rather than one shape deeply."""
        clusters = cluster_urls(_site())
        spent = allocate_budget(clusters, budget=len(clusters))
        assert all(c.urls_audited == 1 for c in spent)

    def test_leftover_budget_deepens_the_big_clusters(self):
        clusters = cluster_urls(_site())
        spent = allocate_budget(clusters, budget=len(clusters) + 4)
        by_pattern = {c.pattern: c for c in spent}
        assert by_pattern["/stocks/{slug}"].urls_audited > 1
        assert by_pattern["/about"].urls_audited == 1

    def test_never_exceeds_the_budget(self):
        clusters = cluster_urls(_site())
        for budget in (0, 1, 3, 7, 50, 500):
            spent = allocate_budget(clusters, budget=budget)
            assert sum(c.urls_audited for c in spent) <= budget

    def test_never_samples_a_url_twice(self):
        spent = allocate_budget(cluster_urls(_site()), budget=100)
        for cluster in spent:
            assert len(set(cluster.sampled)) == len(cluster.sampled)
            assert set(cluster.sampled) <= set(cluster.urls)

    def test_the_per_pattern_figure_bounds_a_round_not_the_whole_run(self):
        """A tight budget respects it; a generous one audits the site.

        It used to be a hard ceiling, which meant a plan granting 500 pages
        audited three per shape and left the budget - and most of the site -
        unspent. Cost control is the budget; this figure only spreads the picks.
        """
        clusters = cluster_urls(_site())
        multi = [c for c in clusters if c.urls_seen > 1]
        # Exactly one full round: one per cluster, then one more for each
        # cluster that has a second URL to give.
        one_round = len(clusters) + len(multi)

        tight = allocate_budget(clusters, budget=one_round, round_samples_per_pattern=2)
        assert all(c.urls_audited <= 2 for c in tight)
        assert sum(c.urls_audited for c in tight) == one_round

        # A budget beyond a full round widens rather than going unspent.
        wider = allocate_budget(clusters, budget=one_round + 4, round_samples_per_pattern=2)
        assert sum(c.urls_audited for c in wider) == one_round + 4
        assert max(c.urls_audited for c in wider) > 2

        generous = allocate_budget(clusters, budget=500, round_samples_per_pattern=2)
        assert all(c.urls_audited == c.urls_seen for c in generous)

    def test_a_budget_covering_the_site_audits_every_page(self):
        clusters = cluster_urls(_site())
        total = sum(c.urls_seen for c in clusters)
        spent = allocate_budget(clusters, budget=total)
        assert sum(c.urls_audited for c in spent) == total

    def test_a_small_cluster_is_never_oversampled(self):
        spent = allocate_budget(cluster_urls(_site()), budget=500)
        for cluster in spent:
            assert cluster.urls_audited <= cluster.urls_seen

    def test_zero_budget_samples_nothing(self):
        spent = allocate_budget(cluster_urls(_site()), budget=0)
        assert all(c.urls_audited == 0 for c in spent)

    def test_priority_decides_which_member_is_sampled(self):
        """Groundwork for milestone 5: GSC impressions steer sampling."""
        clusters = cluster_urls(_site())
        favoured = "https://altstock.example.in/stocks/bhartiartl"
        spent = allocate_budget(clusters, budget=len(clusters), priority={favoured: 99.0})
        chosen = next(c for c in spent if c.pattern == "/stocks/{slug}")
        assert chosen.sampled == (favoured,)

    def test_priority_cannot_change_which_clusters_exist(self):
        clusters = cluster_urls(_site())
        spent = allocate_budget(
            clusters, budget=5, priority={"https://altstock.example.in/about": 99.0}
        )
        assert [c.pattern for c in spent] == [c.pattern for c in clusters]


class TestHonestCounts:
    def test_extrapolated_when_not_every_url_was_audited(self):
        cluster = Cluster(pattern="/s/{slug}", urls=("a", "b", "c")).with_samples(["a"])
        assert cluster.is_extrapolated is True
        assert cluster.urls_seen == 3
        assert cluster.urls_audited == 1

    def test_not_extrapolated_when_all_were_audited(self):
        cluster = Cluster(pattern="/about", urls=("a",)).with_samples(["a"])
        assert cluster.is_extrapolated is False

    def test_is_template_distinguishes_shapes_from_single_pages(self):
        assert Cluster(pattern="/stocks/{slug}", urls=("a",)).is_template is True
        assert Cluster(pattern="/about", urls=("a",)).is_template is False
