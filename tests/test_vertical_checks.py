"""The vertical checks, and the framing rule they are not allowed to break.

The load-bearing test in this file is not any individual check: it is
`TestFramingRule`, which reads every message every compliance-adjacent check
can emit and asserts that none of them says a page is compliant, violates
anything, or is illegal. That rule is the reason this product can ship
compliance-adjacent checks at all, and it is the kind of rule that erodes one
helpful-sounding sentence at a time, so it is tested rather than documented.

Everything else here is gating and stability: a check that fires on every page
is noise, and a finding whose evidence moves when a copywriter changes a word
is a finding that reads as fixed-and-regressed in the weekly digest.
"""

from __future__ import annotations

import datetime as dt

import pytest

import engine_ext
from app.audit import audit_html
from engine_ext import india_finance as vertical
from engine_ext.pagemodel import page_view

RUPEE = chr(0x20B9)

PARAGRAPH = "Indian equity markets moved today and investors weighed the data. " * 40


def _page(body: str, *, head: str = "", title: str = "Page") -> str:
    return (
        "<!doctype html><html lang=en><head><title>"
        + title
        + "</title>"
        + head
        + "</head><body>"
        + body
        + "</body></html>"
    )


def _article(extra: str = "", *, head: str = "", title: str = "Market wrap") -> str:
    return _page(
        "<article><h1>Wrap</h1><p>" + PARAGRAPH + "</p>" + extra + "</article>",
        head=head,
        title=title,
    )


def _quote(body: str = "", *, head: str = "", title: str = "TCS share price") -> str:
    return _page("<h1>TCS</h1>" + body, head=head, title=title)


def _run(check, html: str, url: str, **facts):
    return check(html=html, url=url, facts=facts)


def _ids(html: str, url: str) -> list[str]:
    return [f.check_id for f in audit_html(html, url).findings if f.source == "engine_ext"]


# ---------------------------------------------------------------------------
# The registry
# ---------------------------------------------------------------------------


def _every_raw_finding() -> list[dict]:
    """Every finding every check can produce, across pages that trigger them all."""
    pages = [
        (
            _quote(
                "<p>Market cap Rs. 90 crore. Our recommendation: guaranteed "
                "returns from this multibagger. Mutual fund SIP ideas too.</p>"
            ),
            "https://a.in/stocks/tcs",
        ),
        (_article(), "https://a.in/insights/wrap"),
        (
            _article(head='<meta name=author content=R><time datetime="2019-01-01">old</time>'),
            "https://a.in/insights/old",
        ),
    ]
    out: list[dict] = []
    for check in vertical.CHECKS:
        for html, url in pages:
            out.extend(_run(check, html, url) or [])
    return out


class TestRegistry:
    def test_every_check_is_registered(self):
        assert engine_ext.registered_check_count() == len(vertical.CHECKS)

    def test_the_health_endpoint_count_is_the_real_one(self):
        from fastapi.testclient import TestClient

        from app.main import app

        with TestClient(app) as client:
            payload = client.get("/health").json()
        assert payload["ext_checks"] == len(vertical.CHECKS)

    def test_check_ids_are_unique(self):
        """Two checks sharing an id would merge two problems into one history."""
        ids = [raw["id"] for raw in _every_raw_finding()]
        assert len(set(ids)) == len(vertical.CHECKS)

    def test_every_id_is_namespaced(self):
        """So a vendored check and one of ours can never collide."""
        for raw in _every_raw_finding():
            assert raw["id"].startswith("fin-"), raw["id"]

    def test_every_id_is_a_lowercase_slug(self):
        for raw in _every_raw_finding():
            check_id = raw["id"]
            assert check_id == check_id.lower()
            assert " " not in check_id and "_" not in check_id

    def test_every_severity_is_in_our_vocabulary(self):
        for raw in _every_raw_finding():
            assert raw["severity"] in engine_ext.SEVERITIES

    def test_every_finding_declares_its_epistemic_status(self):
        """Our checks state is_heuristic rather than leaving it to prose."""
        for raw in _every_raw_finding():
            assert raw["is_heuristic"] is True

    def test_every_message_explains_itself(self):
        for raw in _every_raw_finding():
            assert len(raw["message"]) > 80, raw["id"]


# ---------------------------------------------------------------------------
# The framing rule
# ---------------------------------------------------------------------------


class TestFramingRule:
    """A compliance-adjacent finding is a flag, never a verdict.

    A customer who reads "SEBI-compliant" off a dashboard and stops asking
    their lawyer has been actively harmed by this product. These assertions are
    the mechanism that stops a well-meaning edit introducing that sentence.
    """

    FORBIDDEN = (
        "compliant",
        "noncompliant",
        "violates",
        "violation",
        "illegal",
        "unlawful",
        "breaches",
        "is required by law",
        "you must disclose",
        "penalty",
        "prosecut",
    )

    COMPLIANCE_CHECKS = (
        vertical.check_promissory_language,
        vertical.check_advice_without_disclaimer,
        vertical.check_registration_not_stated,
        vertical.check_mutual_fund_risk_statement,
    )

    def _messages(self, checks):
        html = _quote(
            "<p>Market cap Rs. 90 crore. Our recommendation: guaranteed returns "
            "from this multibagger mutual fund.</p>"
        )
        return [
            raw["message"]
            for check in checks
            for raw in _run(check, html, "https://a.in/stocks/tcs") or []
        ]

    def test_no_compliance_message_asserts_a_legal_conclusion(self):
        messages = self._messages(self.COMPLIANCE_CHECKS)
        assert len(messages) == 4, "expected every compliance check to fire"
        for message in messages:
            lowered = message.lower()
            for phrase in self.FORBIDDEN:
                assert phrase not in lowered, f"{phrase!r} in: {message}"

    def test_no_message_from_any_check_asserts_a_legal_conclusion(self):
        """Including the trust and data checks, which have no reason to."""
        for raw in _every_raw_finding():
            lowered = raw["message"].lower()
            for phrase in self.FORBIDDEN:
                assert phrase not in lowered, f"{phrase!r} in: {raw['id']}"

    def test_every_compliance_message_says_who_decides(self):
        for message in self._messages(self.COMPLIANCE_CHECKS):
            assert "human review" in message.lower()
            assert "not a legal determination" in message.lower()

    def test_the_review_note_names_what_it_depends_on(self):
        """Vague hedging gets dismissed; a hedge with a reason gets acted on."""
        note = vertical.REVIEW_NOTE.lower()
        assert "who published the page" in note
        assert "registered" in note

    def test_sebi_is_never_claimed_as_an_endorsement(self):
        for raw in _every_raw_finding():
            lowered = raw["message"].lower()
            if "sebi" in lowered:
                assert "approved" not in lowered
                assert "certified" not in lowered


# ---------------------------------------------------------------------------
# Promissory language
# ---------------------------------------------------------------------------


class TestPromissoryLanguage:
    def _fire(self, text: str, url: str = "https://a.in/insights/x"):
        return _run(vertical.check_promissory_language, _page("<p>" + text + "</p>"), url)

    def test_a_guaranteed_return_claim_is_flagged(self):
        found = self._fire("We offer guaranteed returns on this plan.")
        assert [f["id"] for f in found] == ["fin-promissory-return-language"]
        assert found[0]["severity"] == "high"

    def test_the_matched_phrase_is_the_evidence(self):
        assert self._fire("assured returns await")[0]["evidence"] == "assured return"

    def test_the_singular_and_plural_share_one_identity(self):
        """Or a copy edit reads as a fix plus a new finding in the digest."""
        singular = self._fire("a guaranteed return, they said")[0]["evidence"]
        plural = self._fire("guaranteed returns, they said")[0]["evidence"]
        assert singular == plural

    def test_repeats_are_counted_not_duplicated(self):
        found = self._fire("guaranteed returns and more guaranteed returns")
        assert len(found) == 1
        assert found[0]["count"] == 2

    def test_two_different_phrases_are_two_findings(self):
        found = self._fire("guaranteed returns and a risk-free return too")
        assert len(found) == 2

    def test_a_clean_page_says_nothing(self):
        assert self._fire("Returns depend on market conditions and may be negative.") == []

    def test_it_is_not_gated_on_page_kind(self):
        """This is the one pattern worth catching in a banner on any page."""
        assert len(self._fire("guaranteed returns", url="https://a.in/contact")) == 1

    def test_the_message_admits_it_catches_warnings_too(self):
        """A page warning readers about such claims matches, and says so."""
        found = self._fire("Beware of schemes offering guaranteed returns.")
        assert len(found) == 1
        assert "warn readers" in found[0]["message"]

    def test_a_word_boundary_is_respected(self):
        """So a vocabulary term cannot match inside a longer word."""
        assert self._fire("unguaranteed returnsome") == []


# ---------------------------------------------------------------------------
# Disclaimer and registration
# ---------------------------------------------------------------------------


class TestAdviceDisclosure:
    def _advice(self, extra: str = "") -> str:
        return _page("<p>Should you buy this stock? Target price 500.</p>" + extra)

    def _run_both(self, html: str):
        return [
            raw["id"]
            for check in (
                vertical.check_advice_without_disclaimer,
                vertical.check_registration_not_stated,
            )
            for raw in _run(check, html, "https://a.in/insights/x") or []
        ]

    def test_advice_with_nothing_fires_both(self):
        assert self._run_both(self._advice()) == [
            "fin-advice-without-disclaimer",
            "fin-advisory-registration-not-stated",
        ]

    def test_a_footer_disclaimer_counts(self):
        """Disclaimers live in footers; a check that ignored them would be useless."""
        html = self._advice("<footer>Disclaimer: not investment advice.</footer>")
        assert "fin-advice-without-disclaimer" not in self._run_both(html)

    @pytest.mark.parametrize(
        "text",
        [
            "Disclaimer applies.",
            "This is not investment advice.",
            "For informational purposes only.",
            "Consult your financial advisor before investing.",
            "Investments are subject to market risks.",
            "Do your own research.",
        ],
    )
    def test_any_recognised_disclosure_satisfies_it(self, text):
        html = self._advice("<footer>" + text + "</footer>")
        assert "fin-advice-without-disclaimer" not in self._run_both(html)

    @pytest.mark.parametrize("number", ["INH000001234", "INA000005678", "INZ000011223"])
    def test_each_registration_prefix_is_recognised(self, number):
        html = self._advice("<footer>Registered: " + number + "</footer>")
        assert "fin-advisory-registration-not-stated" not in self._run_both(html)

    def test_the_plain_language_form_also_satisfies_it(self):
        html = self._advice("<footer>We are SEBI registered.</footer>")
        assert "fin-advisory-registration-not-stated" not in self._run_both(html)

    def test_a_disclaimer_does_not_satisfy_the_registration_check(self):
        """They are different questions, and conflating them hides one."""
        html = self._advice("<footer>Disclaimer: not investment advice.</footer>")
        assert self._run_both(html) == ["fin-advisory-registration-not-stated"]

    def test_a_descriptive_page_is_not_treated_as_advice(self):
        html = _page("<p>The company reported revenue growth of 12 per cent.</p>")
        assert self._run_both(html) == []

    def test_the_matched_advice_cue_is_the_evidence(self):
        found = _run(
            vertical.check_advice_without_disclaimer,
            self._advice(),
            "https://a.in/insights/x",
        )
        assert found[0]["evidence"] in vertical.ADVICE_TERMS


class TestMutualFundRiskStatement:
    def _fire(self, text: str, extra: str = ""):
        return _run(
            vertical.check_mutual_fund_risk_statement,
            _page("<p>" + text + "</p>" + extra),
            "https://a.in/learn/x",
        )

    def test_fund_content_with_no_risk_statement_is_flagged(self):
        found = self._fire("A mutual fund pools money from investors.")
        assert [f["id"] for f in found] == ["fin-mutual-fund-risk-statement-missing"]

    def test_the_standard_statement_satisfies_it(self):
        assert (
            self._fire(
                "A mutual fund pools money.",
                "<footer>Mutual fund investments are subject to market risks, read "
                "all scheme related documents carefully.</footer>",
            )
            == []
        )

    def test_a_scheme_document_reference_satisfies_it(self):
        assert (
            self._fire(
                "A mutual fund pools money.",
                "<footer>See the scheme information document.</footer>",
            )
            == []
        )

    def test_a_page_with_no_fund_content_is_silent(self):
        assert self._fire("The index closed higher today.") == []

    def test_sip_content_counts_as_fund_content(self):
        assert len(self._fire("A systematic investment plan invests monthly.")) == 1


# ---------------------------------------------------------------------------
# Trust signals
# ---------------------------------------------------------------------------


class TestAuthorAttribution:
    def _fire(self, html: str, url: str = "https://a.in/insights/x", **facts):
        return _run(vertical.check_author_attribution, html, url, **facts)

    def test_an_unsigned_article_is_flagged(self):
        found = self._fire(_article())
        assert [f["id"] for f in found] == ["fin-no-author-attribution"]

    def test_it_is_labelled_a_heuristic(self):
        """Google publishes no byline rule, and the message must not imply one."""
        found = self._fire(_article())
        assert found[0]["is_heuristic"] is True
        assert "heuristic, not a search engine rule" in found[0]["message"]

    @pytest.mark.parametrize(
        "head",
        [
            '<meta name=author content="R Rao">',
            '<link rel=author href="/team/r">',
        ],
    )
    def test_head_attribution_satisfies_it(self, head):
        assert self._fire(_article(head=head)) == []

    @pytest.mark.parametrize(
        "markup",
        [
            '<span class="byline">R Rao</span>',
            '<div itemprop="author">R Rao</div>',
            '<p id="article-author">R Rao</p>',
        ],
    )
    def test_body_attribution_satisfies_it(self, markup):
        assert self._fire(_article(markup)) == []

    def test_structured_data_attribution_satisfies_it(self):
        head = (
            '<script type="application/ld+json">'
            '{"@type":"NewsArticle","author":{"@type":"Person","name":"R Rao"}}'
            "</script>"
        )
        assert self._fire(_article(head=head)) == []

    def test_a_quote_page_is_not_asked_for_a_byline(self):
        """Nobody signs a price table, and asking is how a report gets ignored."""
        assert (
            self._fire(_quote("<p>Market cap Rs. 90 crore</p>"), url="https://a.in/stocks/tcs")
            == []
        )

    def test_a_short_page_is_not_asked_for_a_byline(self):
        assert self._fire(_page("<p>Email us.</p>", title="Contact")) == []

    def test_the_engine_word_count_decides_what_is_editorial(self):
        """Its count is main content, not navigation, so it wins over ours."""
        short = _page("<p>Two words.</p>", title="Note")
        assert self._fire(short) == []
        assert len(self._fire(short, word_count=900)) == 1


class TestContentDate:
    def _fire(self, html: str, url: str = "https://a.in/insights/x"):
        return _run(vertical.check_content_date, html, url)

    def test_an_undated_article_is_flagged(self):
        assert [f["id"] for f in self._fire(_article())] == ["fin-no-content-date"]

    @pytest.mark.parametrize(
        "head",
        [
            '<meta property="article:published_time" content="2026-11-01T09:00:00Z">',
            '<meta name="date" content="2026-11-01">',
            '<script type="application/ld+json">{"@type":"NewsArticle","datePublished":"2026-11-01"}</script>',
        ],
    )
    def test_any_machine_readable_date_satisfies_it(self, head):
        assert self._fire(_article(head=head)) == []

    def test_a_time_element_satisfies_it(self):
        assert self._fire(_article('<time datetime="2026-11-01">1 Nov</time>')) == []

    def test_a_date_only_in_prose_does_not(self):
        """Because nothing can read it, which is what the message says."""
        found = self._fire(_article("<p>Published on 1 November 2026</p>"))
        assert len(found) == 1
        assert "machine-readable" in found[0]["message"]

    def test_a_quote_page_is_not_asked_for_a_publication_date(self):
        assert self._fire(_quote(), url="https://a.in/stocks/tcs") == []


class TestStaleDate:
    def _fire(self, html: str, now: dt.datetime, monkeypatch):
        monkeypatch.setattr(vertical, "_now", lambda: now)
        return _run(vertical.check_stale_content_date, html, "https://a.in/insights/x")

    def test_an_old_page_is_flagged(self, monkeypatch):
        html = _article(head='<meta name="date" content="2024-01-01">')
        found = self._fire(html, dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc), monkeypatch)
        assert [f["id"] for f in found] == ["fin-content-date-stale"]
        assert found[0]["severity"] == "low"

    def test_the_date_itself_is_the_evidence(self, monkeypatch):
        """Stable across runs; an age in days would change every night."""
        html = _article(head='<meta name="date" content="2024-01-01">')
        found = self._fire(html, dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc), monkeypatch)
        assert found[0]["evidence"] == "2024-01-01"

    def test_a_recent_page_is_silent(self, monkeypatch):
        html = _article(head='<meta name="date" content="2026-11-01">')
        assert (
            self._fire(html, dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc), monkeypatch) == []
        )

    def test_the_newest_date_wins(self, monkeypatch):
        """An old publication date with a recent update is not stale."""
        html = _article(
            '<time datetime="2026-10-01">Oct</time>',
            head='<meta name="date" content="2019-01-01">',
        )
        assert (
            self._fire(html, dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc), monkeypatch) == []
        )

    def test_an_undated_page_is_the_other_checks_problem(self, monkeypatch):
        """Two findings for one missing date would be one finding too many."""
        now = dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc)
        assert self._fire(_article(), now, monkeypatch) == []

    def test_the_threshold_is_tested_on_both_sides(self, monkeypatch):
        html = _article(head='<meta name="date" content="2025-06-09">')
        exactly = dt.datetime(2025, 6, 9, tzinfo=dt.timezone.utc) + vertical.STALE_AFTER
        assert self._fire(html, exactly, monkeypatch) == []
        assert len(self._fire(html, exactly + dt.timedelta(days=1), monkeypatch)) == 1


# ---------------------------------------------------------------------------
# Data honesty
# ---------------------------------------------------------------------------


class TestQuoteTimestamp:
    def _fire(self, body: str, url: str = "https://a.in/stocks/tcs", **kw):
        return _run(vertical.check_quote_as_of_timestamp, _quote(body, **kw), url)

    def test_a_price_with_no_timestamp_is_flagged(self):
        found = self._fire("<p>Market cap Rs. 90 crore</p>")
        assert [f["id"] for f in found] == ["fin-quote-without-as-of-timestamp"]

    def test_the_rupee_sign_counts_as_a_price(self):
        assert len(self._fire("<p>Price " + RUPEE + "1,234 today</p>")) == 1

    @pytest.mark.parametrize(
        "phrase",
        ["as on 9 December", "as of today", "last updated now", "data as at 15:30"],
    )
    def test_an_as_of_phrase_satisfies_it(self, phrase):
        assert self._fire("<p>Market cap Rs. 90 crore (" + phrase + ")</p>") == []

    def test_a_time_element_satisfies_it(self):
        assert (
            self._fire(
                "<p>Market cap Rs. 90 crore</p>"
                '<time datetime="2026-12-09T15:30:00+05:30">15:30</time>'
            )
            == []
        )

    def test_a_page_with_no_figures_is_silent(self):
        assert self._fire("<p>About this company.</p>") == []

    def test_an_article_is_not_treated_as_a_quote_page(self):
        assert (
            _run(
                vertical.check_quote_as_of_timestamp,
                _article("<p>Shares rose to Rs. 90.</p>"),
                "https://a.in/insights/wrap",
            )
            == []
        )


class TestInstrumentStructuredData:
    def _fire(self, html: str, url: str = "https://a.in/stocks/tcs"):
        return _run(vertical.check_instrument_structured_data, html, url)

    def test_an_instrument_page_with_no_jsonld_is_flagged(self):
        found = self._fire(_quote("<p>Market cap Rs. 90 crore</p>"))
        assert [f["id"] for f in found] == ["fin-instrument-without-structured-data"]

    def test_any_jsonld_satisfies_it(self):
        head = '<script type="application/ld+json">{"@type":"Corporation","name":"TCS"}</script>'
        assert self._fire(_quote(head=head)) == []

    def test_the_message_does_not_promise_a_rich_result(self):
        """Google publishes no share-price rich result; claiming one is a lie."""
        message = self._fire(_quote())[0]["message"].lower()
        assert "no rich result for" in message

    def test_a_non_instrument_page_is_silent(self):
        assert self._fire(_page("<p>Email us.</p>", title="Contact"), "https://a.in/contact") == []


# ---------------------------------------------------------------------------
# Page-kind detection, which every gate above rests on
# ---------------------------------------------------------------------------


class TestPageKind:
    @pytest.mark.parametrize(
        "url",
        [
            "https://a.in/stocks/tcs",
            "https://a.in/company/tcs",
            "https://a.in/scrip/tcs",
            "https://a.in/mutual-funds/axis-bluechip",
        ],
    )
    def test_a_path_can_say_it_is_an_instrument_page(self, url):
        assert page_view(_page("<p>x</p>"), url).is_quote_page

    def test_a_title_can_say_it(self):
        view = page_view(_page("<p>x</p>", title="TCS Share Price Today"), "https://a.in/t")
        assert view.is_quote_page

    def test_the_body_can_say_it(self):
        view = page_view(_page("<p>52 week high 4,200</p>"), "https://a.in/t")
        assert view.is_quote_page

    def test_an_article_element_makes_a_page_editorial(self):
        view = page_view(_page("<article><p>short</p></article>"), "https://a.in/t")
        assert view.is_editorial

    def test_a_long_page_is_editorial_without_the_element(self):
        view = page_view(_page("<p>" + PARAGRAPH + "</p>"), "https://a.in/t")
        assert view.is_editorial

    @pytest.mark.parametrize(
        "sentence",
        [
            "Dispersion across market capitalisations stayed wide.",
            "The market capitalisation of the index rose.",
        ],
    )
    def test_a_longer_word_is_not_a_body_hint(self, sentence):
        """"market capitalisation" is not "market cap".

        Found by auditing a second site whose prose discussed market
        capitalisation: the substring test classified an analysis piece as a
        quote page, which exempted it from the byline and date checks and asked
        it for structured data about an instrument it does not have. An
        unsigned, undated page about where to put money is precisely the case
        the trust-signal checks exist for, so this misreading was worse than
        missing a quote page would be.
        """
        view = page_view(_page(f"<article><p>{sentence} {PARAGRAPH}</p></article>"), "https://a.in/insights/note")
        assert not view.is_quote_page
        assert view.is_editorial

    def test_a_body_hint_still_matches_its_plural(self):
        view = page_view(_page("<p>Both market caps moved.</p>"), "https://a.in/t")
        assert view.is_quote_page

    def test_a_title_hint_is_a_whole_word(self):
        """"quote" in the title hints must not match "quoted"."""
        view = page_view(
            _page("<article><p>" + PARAGRAPH + "</p></article>", title="Quoted in the press"),
            "https://a.in/press",
        )
        assert not view.is_quote_page

    def test_a_page_is_never_both(self):
        """Gates would overlap and a quote page would be asked for a byline."""
        view = page_view(
            _page("<article><p>" + PARAGRAPH + "</p></article>", title="TCS share price"),
            "https://a.in/stocks/tcs",
        )
        assert view.is_quote_page and not view.is_editorial


class TestPageText:
    def test_script_contents_are_not_page_text(self):
        """Or a disclaimer in a tracking payload would satisfy a check."""
        view = page_view(
            _page('<p>hello</p><script>var s = "guaranteed returns";</script>'),
            "https://a.in/t",
        )
        assert "guaranteed" not in view.text

    def test_footer_text_is_page_text(self):
        view = page_view(_page("<p>hi</p><footer>Disclaimer applies</footer>"), "https://a.in/t")
        assert "disclaimer" in view.text

    def test_text_is_lowercased_so_vocabularies_can_be(self):
        view = page_view(_page("<p>GUARANTEED RETURNS</p>"), "https://a.in/t")
        assert "guaranteed return" in view.text

    def test_markup_between_words_does_not_join_them(self):
        view = page_view(_page("<p><b>market</b><span>cap</span></p>"), "https://a.in/t")
        assert "market cap" in view.text

    def test_invalid_jsonld_is_ignored_rather_than_fatal(self):
        """The vendored engine already reports it; we must not crash on it."""
        view = page_view(
            _page("<p>x</p>", head='<script type="application/ld+json">{not json</script>'),
            "https://a.in/t",
        )
        assert view.jsonld == ()

    def test_a_graph_wrapper_is_flattened(self):
        head = (
            '<script type="application/ld+json">'
            '{"@graph":[{"@type":"Organization","author":"R"}]}'
            "</script>"
        )
        view = page_view(_page("<p>x</p>", head=head), "https://a.in/t")
        assert view.author_signals == ("jsonld.author",)

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("2026-11-01", dt.date(2026, 11, 1)),
            ("2026-11-01T09:00:00Z", dt.date(2026, 11, 1)),
            ("2026-11-01T09:00:00+05:30", dt.date(2026, 11, 1)),
            ("2026-11-01 09:30 IST", dt.date(2026, 11, 1)),
        ],
    )
    def test_date_shapes_that_are_read(self, value, expected):
        view = page_view(
            _page("<p>x</p>", head='<meta name="date" content="' + value + '">'),
            "https://a.in/t",
        )
        assert view.newest_date().date() == expected

    def test_a_naive_date_is_read_as_utc(self):
        view = page_view(
            _page("<p>x</p>", head='<meta name="date" content="2026-11-01T09:00:00">'),
            "https://a.in/t",
        )
        assert view.newest_date().tzinfo is not None

    def test_an_unparseable_date_is_no_date(self):
        """Guessing at 03-04-2026 would mean guessing the day/month order."""
        view = page_view(
            _page("<p>x</p>", head='<meta name="date" content="last Tuesday">'),
            "https://a.in/t",
        )
        assert view.dates == ()


# ---------------------------------------------------------------------------
# The seam itself
# ---------------------------------------------------------------------------


class TestTheSeam:
    def test_vertical_findings_reach_an_audit_result(self):
        ids = _ids(
            _quote("<p>Guaranteed returns. Market cap Rs. 90 crore.</p>"),
            "https://a.in/stocks/t",
        )
        assert "fin-promissory-return-language" in ids

    def test_they_are_attributed_to_the_extension(self):
        findings = audit_html(_quote("<p>Guaranteed returns.</p>"), "https://a.in/stocks/t").findings
        ours = [f for f in findings if f.check_id.startswith("fin-")]
        assert ours and all(f.source == "engine_ext" for f in ours)

    def test_fingerprints_are_stable_across_runs(self):
        html = _quote("<p>Guaranteed returns. Market cap Rs. 90 crore.</p>")
        first = {f.fingerprint for f in audit_html(html, "https://a.in/stocks/t").findings}
        second = {f.fingerprint for f in audit_html(html, "https://a.in/stocks/t").findings}
        assert first == second

    def test_an_edit_elsewhere_does_not_move_a_finding(self):
        """Evidence is the matched term, not the sentence around it."""

        def fp(text):
            html = _quote("<p>" + text + " Market cap Rs. 90 crore.</p>")
            return {
                f.fingerprint
                for f in audit_html(html, "https://a.in/stocks/t").findings
                if f.check_id == "fin-promissory-return-language"
            }

        assert fp("We offer guaranteed returns.") == fp(
            "Our plans come with guaranteed returns, as our customers know."
        )

    def test_one_failing_check_does_not_lose_the_others(self):
        def boom(*, html, url, facts, **_):
            raise RuntimeError("bad check")

        engine_ext.register(boom)
        try:
            findings = engine_ext.run_extra_checks(
                html=_quote("<p>Guaranteed returns.</p>"),
                url="https://a.in/stocks/t",
                facts={},
            )
        finally:
            engine_ext._REGISTRY.remove(boom)
        ids = [f.check_id for f in findings]
        assert "engine-ext-check-failed" in ids
        assert "fin-promissory-return-language" in ids

    def test_a_failure_finding_names_the_check_without_leaking_a_trace(self):
        def boom(*, html, url, facts, **_):
            raise RuntimeError("secret internal detail")

        engine_ext.register(boom)
        try:
            findings = engine_ext.run_extra_checks(html="<p>x</p>", url="https://a.in/x", facts={})
        finally:
            engine_ext._REGISTRY.remove(boom)
        failure = next(f for f in findings if f.check_id == "engine-ext-check-failed")
        assert "boom" in failure.message
        assert "secret internal detail" not in failure.message

    def test_an_unknown_severity_becomes_info_rather_than_critical(self):
        def odd(*, html, url, facts, **_):
            return [{"id": "fin-test-only", "severity": "Sev1", "message": "x" * 90}]

        engine_ext.register(odd)
        try:
            findings = engine_ext.run_extra_checks(html="<p>x</p>", url="https://a.in/x", facts={})
        finally:
            engine_ext._REGISTRY.remove(odd)
        assert next(f for f in findings if f.check_id == "fin-test-only").severity == "info"

    def test_a_check_that_states_nothing_falls_back_to_the_prose(self):
        """The derivation still works for a check that omits the flag."""

        def quiet(*, html, url, facts, **_):
            return [
                {
                    "id": "fin-test-prose",
                    "severity": "low",
                    "message": "A thing. This is a heuristic, not a search engine rule.",
                }
            ]

        engine_ext.register(quiet)
        try:
            findings = engine_ext.run_extra_checks(html="<p>x</p>", url="https://a.in/x", facts={})
        finally:
            engine_ext._REGISTRY.remove(quiet)
        assert next(f for f in findings if f.check_id == "fin-test-prose").is_heuristic is True

    def test_a_clean_finance_page_produces_no_vertical_findings(self):
        """The whole set, held against a page that does everything right."""
        head = (
            '<meta name=author content="R Rao">'
            '<meta property="article:published_time" content="2026-12-01T09:00:00Z">'
            '<script type="application/ld+json">{"@type":"NewsArticle","author":"R Rao"}</script>'
        )
        html = _article(
            "<footer>Disclaimer: this is not investment advice. SEBI RA INH000001234. "
            "Mutual fund investments are subject to market risks.</footer>",
            head=head,
        )
        assert _ids(html, "https://a.in/insights/wrap") == []
