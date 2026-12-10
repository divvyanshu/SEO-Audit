"""Fix proposals: what they may say, and what they refuse to say.

The three rules from `app/proposals.py` are enforced here rather than
documented, because each of them is a thing that would be easy to break by
adding one helpful-looking generator:

1. nothing applies anything,
2. a generator may not invent a fact,
3. no proposal drafts compliance language.

`TestInventsNoFacts` is the one that matters most. It reads every word of
every `after` this module can produce against a set of real-shaped pages and
fails on any word the page did not write, that is not syntax, a placeholder,
or in a short reviewable boilerplate list.
"""

from __future__ import annotations

import json
import re

import pytest

from app import proposals
from app.audit import audit_html
from app.findings import Finding, fingerprint


def _finding(check_id: str, url: str = "https://x.example.in/p") -> Finding:
    return Finding(
        check_id=check_id,
        severity="medium",
        message="whatever the check said",
        url=url,
        evidence=None,
        count=None,
        is_heuristic=False,
        source="engine",
        fingerprint=fingerprint(check_id, url, None),
    )


def _ctx(url: str = "https://x.example.in/p", **facts) -> proposals.PageContext:
    return proposals.PageContext(url=url, facts=facts)


# ---------------------------------------------------------------------------
# Pages used by the whole-module invariant tests. Shaped like the real thing:
# one quote page, one article, one page that is fine.
# ---------------------------------------------------------------------------

QUOTE_PAGE = """<!doctype html><html lang="en"><head>
<title>Reliance Industries Ltd Share Price Live NSE BSE Today Latest Quote And Analysis</title>
</head><body><h1>Reliance Industries share price</h1>
<main>
<p>Reliance Industries Limited trades on the NSE and the BSE, and its last
traded price of 1,402.55 updates as orders match through the session.</p>
<p>The company reports across retail, telecom and energy, and this page carries
the 52 week high alongside the market cap so the numbers can be compared.</p>
</main></body></html>"""

ARTICLE_PAGE = """<!doctype html><html lang="en"><head>
<title>What the repo rate decision means</title>
</head><body><article><h1>What the repo rate decision means</h1>
<p>The monetary policy committee held rates again this month, which leaves
borrowing costs where they were and shifts the question to the next meeting.</p>
<p>%s</p>
</article></body></html>""" % (
    " ".join(["Bond yields, deposit rates and loan pricing all follow from it."] * 30)
)

BARE_PAGE = """<!doctype html><html><head></head><body>
<h2>Contact us</h2><p>Write to the desk at the address printed below, and we
will come back to you within two working days of receiving it.</p>
</body></html>"""

ALL_PAGES = (
    ("https://x.example.in/company/reliance", QUOTE_PAGE),
    ("https://x.example.in/insights/repo-rate", ARTICLE_PAGE),
    ("https://x.example.in/contact", BARE_PAGE),
)


def _every_candidate():
    """Every proposal these pages produce, paired with the page it came from."""
    out = []
    for url, html in ALL_PAGES:
        result = audit_html(html, url)
        ctx = proposals.PageContext.from_result(result)
        for candidate in proposals.propose_all(result):
            out.append((ctx, candidate))
    assert out, "the sample pages should produce proposals"
    return out


class TestNothingApplies:
    """Rule 1, asserted on the shape of the module rather than on prose."""

    def test_the_module_has_no_apply_function(self):
        names = [name for name in dir(proposals) if "apply" in name.lower()]
        assert names == []

    def test_statuses_do_not_include_applied(self):
        assert "applied" not in proposals.STATUSES
        assert set(proposals.STATUSES) == {
            "draft",
            "approved",
            "rejected",
            "superseded",
        }

    def test_the_export_says_nothing_has_been_applied(self):
        _, candidate = _every_candidate()[0]
        text = proposals.render_changeset([candidate])
        assert "has been applied" in text
        assert "no write access" in text

    def test_the_module_makes_no_network_call(self):
        """No HTTP client is imported here, so there is nothing to call with."""
        source = open(proposals.__file__, encoding="utf-8").read()
        for forbidden in ("requests", "urllib.request", "httpx", "socket"):
            assert f"import {forbidden}" not in source


class TestDeclinedOnPrinciple:
    """Rule 3, plus the other refusals that are not about compliance."""

    COMPLIANCE_CHECKS = (
        "fin-promissory-return-language",
        "fin-advice-without-disclaimer",
        "fin-advisory-registration-not-stated",
        "fin-mutual-fund-risk-statement-missing",
    )

    @pytest.mark.parametrize("check_id", COMPLIANCE_CHECKS)
    def test_no_generator_exists_for_a_compliance_check(self, check_id):
        assert check_id not in proposals.GENERATORS

    @pytest.mark.parametrize("check_id", COMPLIANCE_CHECKS)
    def test_a_compliance_check_is_declined_with_a_stated_reason(self, check_id):
        reason = proposals.declined_reason(check_id)
        assert reason and len(reason) > 40

    @pytest.mark.parametrize("check_id", COMPLIANCE_CHECKS)
    def test_a_compliance_check_yields_no_candidate(self, check_id):
        ctx = _ctx(title="A title", **{"ext_page_kind": "editorial"})
        assert proposals.propose(ctx, _finding(check_id)) is None

    def test_declined_and_generated_sets_never_overlap(self):
        assert not (set(proposals.GENERATORS) & set(proposals.DECLINED))

    def test_alt_text_is_declined_because_we_have_not_seen_the_image(self):
        reason = proposals.declined_reason("images-missing-alt")
        assert "not seen" in reason

    def test_a_stale_date_is_not_fixed_by_changing_the_date(self):
        reason = proposals.declined_reason("fin-content-date-stale")
        assert "worse" in reason

    def test_no_declined_reason_asserts_a_legal_conclusion(self):
        """The milestone 7 framing rule, carried into the refusals."""
        forbidden = (
            "compliant",
            "noncompliant",
            "violates",
            "violation",
            "illegal",
            "unlawful",
            "penalty",
            "prosecut",
            "you must disclose",
        )
        for check_id, reason in proposals.DECLINED.items():
            lowered = reason.lower()
            for word in forbidden:
                assert word not in lowered, f"{check_id} says {word!r}"


class TestInventsNoFacts:
    """Rule 2. The expensive test, and the reason this module is trustworthy."""

    @staticmethod
    def _asserted_words(candidate) -> list[str]:
        """Every word the proposal puts in front of a reader.

        Syntax is excluded by construction, not by a word list: tag names,
        attribute names and JSON-LD keys are stripped, placeholders are
        removed, and URLs are dropped. What is left is prose and values.
        """
        after = proposals.PLACEHOLDER_RE.sub(" ", candidate.after)

        if candidate.kind == "structured_data":
            payload = after[after.index("{") : after.rindex("}") + 1]
            data = json.loads(payload)
            values = [v for k, v in data.items() if not k.startswith("@")]
            text = " ".join(v for v in values if isinstance(v, str))
        elif candidate.kind in {"page_title", "heading"}:
            text = re.sub(r"</?\w+[^>]*>", " ", after)
        elif candidate.kind in {"meta_description", "open_graph"}:
            text = " ".join(re.findall(r'content="([^"]*)"', after))
        else:
            # Everything else is a template whose prose is boilerplate; its
            # visible text is checked, its attributes are not values we wrote.
            text = re.sub(r"<[^>]*>", " ", after)

        # URLs are facts about the page itself, taken from the page itself.
        text = re.sub(r"https?://\S+", " ", text)
        return [w for w in re.findall(r"[^\W\d_][\w'-]*", text, re.UNICODE)]

    def test_every_word_of_every_after_comes_from_the_page(self):
        offenders: list[tuple[str, str]] = []
        for ctx, candidate in _every_candidate():
            page_words = ctx.words()
            for word in self._asserted_words(candidate):
                lowered = word.lower()
                if lowered in page_words or lowered in proposals.BOILERPLATE:
                    continue
                offenders.append((candidate.check_id, word))
        assert offenders == [], f"invented words: {offenders}"

    def test_the_boilerplate_vocabulary_stays_small(self):
        """A list that grows is a rule being eroded one word at a time."""
        assert len(proposals.BOILERPLATE) <= 12

    def test_a_proposal_that_needs_input_says_so(self):
        for _, candidate in _every_candidate():
            assert candidate.needs_input == bool(candidate.placeholders)
            for placeholder in candidate.placeholders:
                assert placeholder in candidate.after

    def test_placeholders_are_never_left_in_a_value_that_looks_real(self):
        """A placeholder must be recognisable as one, not a plausible value."""
        for _, candidate in _every_candidate():
            for placeholder in candidate.placeholders:
                assert placeholder.startswith("{{")
                assert placeholder.endswith("}}")
                assert len(placeholder) > 8


class TestTitles:
    def test_a_long_title_is_truncated_at_a_word_boundary(self):
        title = "Reliance Industries Ltd Share Price Live NSE BSE Today Latest Quote"
        ctx = _ctx(title=title)
        candidate = proposals.propose(ctx, _finding("title-too-long"))
        assert candidate is not None
        shortened = candidate.after[len("<title>") : -len("</title>")]
        assert len(shortened) <= proposals.TITLE_MAX_CHARS
        assert title.startswith(shortened)
        assert not shortened.endswith(" ")

    def test_truncation_never_splits_a_word(self):
        ctx = _ctx(title="A" * 40 + " " + "B" * 40)
        candidate = proposals.propose(ctx, _finding("title-too-long"))
        assert candidate is not None
        assert "B" not in candidate.after

    def test_a_title_with_no_word_boundary_yields_no_proposal(self):
        ctx = _ctx(title="x" * 120)
        assert proposals.propose(ctx, _finding("title-too-long")) is None

    def test_a_missing_title_is_built_from_the_h1(self):
        ctx = _ctx(h1=["Reliance Industries share price"])
        candidate = proposals.propose(ctx, _finding("missing-title"))
        assert candidate is not None
        assert candidate.before == ""
        assert "Reliance Industries share price" in candidate.after

    def test_a_missing_title_with_no_h1_yields_no_proposal(self):
        assert proposals.propose(_ctx(), _finding("missing-title")) is None

    def test_a_short_title_is_only_lengthened_from_the_page(self):
        """No proposal when the page offers nothing longer: padding is inventing."""
        ctx = _ctx(title="Reliance", h1=["Reliance"])
        assert proposals.propose(ctx, _finding("title-too-short")) is None

        ctx = _ctx(title="Reliance", h1=["Reliance Industries share price today"])
        candidate = proposals.propose(ctx, _finding("title-too-short"))
        assert candidate is not None
        assert "Reliance Industries share price today" in candidate.after

    def test_the_rationale_does_not_claim_a_character_rule(self):
        ctx = _ctx(title="word " * 20)
        candidate = proposals.propose(ctx, _finding("title-too-long"))
        assert "pixel width" in candidate.rationale
        assert "not a rule" in candidate.rationale

    def test_html_in_a_title_is_escaped(self):
        ctx = _ctx(h1=['A <script>alert("x")</script> heading about the market'])
        candidate = proposals.propose(ctx, _finding("missing-title"))
        assert "<script>" not in candidate.after
        assert "&lt;script&gt;" in candidate.after


class TestDescriptions:
    def test_a_missing_description_comes_from_the_lead_paragraph(self):
        lead = (
            "Reliance Industries Limited trades on the NSE and the BSE, and its "
            "last traded price updates through the session as orders match."
        )
        ctx = _ctx(ext_lead_paragraph=lead)
        candidate = proposals.propose(ctx, _finding("missing-meta-description"))
        assert candidate is not None
        content = re.search(r'content="([^"]*)"', candidate.after).group(1)
        assert len(content) <= proposals.DESCRIPTION_MAX_CHARS
        assert lead.startswith(content)

    def test_no_lead_paragraph_means_no_description_proposal(self):
        assert proposals.propose(_ctx(), _finding("missing-meta-description")) is None

    def test_a_page_whose_opening_paragraph_is_too_short_gets_no_proposal(self):
        """A 34-character paragraph is not a summary of anything.

        `pagemodel.LEAD_MIN_CHARS` is what decides this, and the refusal is
        deliberate: picking which of several short paragraphs is the summary
        is the kind of guess this module does not make.
        """
        html = """<!doctype html><html><head><title>LT share price</title>
        </head><body><h1>LT</h1>
        <p>Live price and fundamentals for LT.</p></body></html>"""
        result = audit_html(html, "https://x.example.in/stocks/lt")
        assert result.facts["ext_lead_paragraph"] == ""
        assert "missing-meta-description" in {f.check_id for f in result.findings}
        kinds = {c.kind for c in proposals.propose_all(result)}
        assert "meta_description" not in kinds

    def test_a_long_description_is_truncated_not_reworded(self):
        description = "word " * 60
        ctx = _ctx(meta_description=description)
        candidate = proposals.propose(ctx, _finding("meta-description-too-long"))
        content = re.search(r'content="([^"]*)"', candidate.after).group(1)
        assert len(content) <= proposals.DESCRIPTION_MAX_CHARS
        assert set(content.split()) == {"word"}


class TestHeadAndSocial:
    def test_a_canonical_points_at_the_page_itself_and_says_to_check(self):
        ctx = _ctx(url="https://x.example.in/company/reliance")
        candidate = proposals.propose(ctx, _finding("missing-canonical"))
        assert 'href="https://x.example.in/company/reliance"' in candidate.after
        assert "Confirm" in candidate.rationale

    def test_the_viewport_proposal_admits_it_is_boilerplate(self):
        candidate = proposals.propose(_ctx(), _finding("missing-viewport"))
        assert "width=device-width" in candidate.after
        assert "boilerplate" in candidate.rationale

    def test_a_charset_is_only_proposed_when_the_server_declared_one(self):
        assert proposals.propose(_ctx(), _finding("missing-charset")) is None

        ctx = _ctx(header_charset="utf-8")
        candidate = proposals.propose(ctx, _finding("missing-charset"))
        assert '<meta charset="utf-8">' == candidate.after
        assert "first element" in candidate.rationale

    def test_open_graph_reuses_the_page_and_leaves_the_image_open(self):
        ctx = _ctx(
            url="https://x.example.in/p",
            title="A market note",
            meta_description="What the committee did and what follows from it.",
        )
        candidate = proposals.propose(ctx, _finding("missing-open-graph"))
        assert "og:title" in candidate.after
        assert "og:url" in candidate.after
        assert "og:description" in candidate.after
        assert candidate.needs_input is True
        assert candidate.placeholders == ("{{absolute URL of a 1200x630 image}}",)

    def test_open_graph_needs_something_to_name_the_page_with(self):
        assert proposals.propose(_ctx(), _finding("missing-open-graph")) is None

    def test_a_missing_h1_uses_the_title_and_warns_about_the_wording(self):
        ctx = _ctx(title="Reliance Industries share price | AltStock")
        candidate = proposals.propose(ctx, _finding("missing-h1"))
        assert candidate.after.startswith("<h1>")
        assert "brand suffix" in candidate.rationale


class TestVerticalProposals:
    def test_an_as_of_line_is_only_proposed_on_a_quote_page(self):
        check = "fin-quote-without-as-of-timestamp"
        assert proposals.propose(_ctx(ext_page_kind="editorial"), _finding(check)) is None

        candidate = proposals.propose(_ctx(ext_page_kind="quote"), _finding(check))
        assert candidate is not None
        assert candidate.needs_input is True
        assert "ISO 8601" in candidate.after

    def test_the_as_of_rationale_refuses_to_hardcode_a_time(self):
        candidate = proposals.propose(
            _ctx(ext_page_kind="quote"), _finding("fin-quote-without-as-of-timestamp")
        )
        assert "looks current" in candidate.rationale

    def test_a_date_and_byline_are_only_proposed_on_an_editorial_page(self):
        for check in ("fin-no-content-date", "fin-no-author-attribution"):
            assert proposals.propose(_ctx(ext_page_kind="quote"), _finding(check)) is None
            candidate = proposals.propose(
                _ctx(ext_page_kind="editorial"), _finding(check)
            )
            assert candidate is not None
            assert candidate.needs_input is True

    def test_a_date_proposal_does_not_date_the_article_from_our_crawl(self):
        candidate = proposals.propose(
            _ctx(ext_page_kind="editorial"), _finding("fin-no-content-date")
        )
        assert "{{YYYY-MM-DD}}" in candidate.after
        assert "crawl" in candidate.rationale

    def test_structured_data_leaves_the_name_and_ticker_to_the_customer(self):
        candidate = proposals.propose(
            _ctx(
                url="https://x.example.in/company/reliance",
                ext_page_kind="quote",
                h1=["Reliance Industries share price"],
            ),
            _finding("fin-instrument-without-structured-data"),
        )
        assert candidate is not None
        payload = json.loads(
            candidate.after[candidate.after.index("{") : candidate.after.rindex("}") + 1]
        )
        assert payload["url"] == "https://x.example.in/company/reliance"
        assert payload["name"].startswith("{{")
        assert payload["tickerSymbol"].startswith("{{")
        assert "wrong listed company" in candidate.rationale

    def test_structured_data_claims_no_rich_result(self):
        candidate = proposals.propose(
            _ctx(ext_page_kind="quote"),
            _finding("fin-instrument-without-structured-data"),
        )
        assert "no rich result" in candidate.rationale


class TestIdentityAndDiff:
    def test_a_diff_is_a_unified_diff_labelled_with_the_locator(self):
        ctx = _ctx(title="word " * 20)
        candidate = proposals.propose(ctx, _finding("title-too-long"))
        diff = candidate.diff()
        assert diff.startswith("--- a/head > title")
        assert "+++ b/head > title" in diff
        assert any(line.startswith("-<title>") for line in diff.splitlines())
        assert any(line.startswith("+<title>") for line in diff.splitlines())

    def test_an_addition_shows_as_a_pure_addition(self):
        candidate = proposals.propose(_ctx(), _finding("missing-viewport"))
        diff = candidate.diff()
        assert "@@ -0,0 +1 @@" in diff
        assert not any(line.startswith("-<") for line in diff.splitlines())

    def test_the_before_hash_changes_when_the_page_changes(self):
        first = proposals.propose(_ctx(title="word " * 20), _finding("title-too-long"))
        same = proposals.propose(_ctx(title="word " * 20), _finding("title-too-long"))
        other = proposals.propose(
            _ctx(title="other " * 20), _finding("title-too-long")
        )
        assert first.before_hash == same.before_hash
        assert first.before_hash != other.before_hash

    def test_the_before_hash_includes_the_locator(self):
        """Two empty befores on one page are two different page states."""
        assert proposals.observed_hash("head > title", "") != proposals.observed_hash(
            "body h1", ""
        )

    def test_a_proposal_carries_the_fingerprint_of_the_finding_it_answers(self):
        finding = _finding("missing-viewport")
        candidate = proposals.propose(_ctx(), finding)
        assert candidate.fingerprint == finding.fingerprint


class TestProposeAll:
    def test_one_proposal_per_fingerprint(self):
        result = audit_html(QUOTE_PAGE, "https://x.example.in/company/reliance")
        candidates = proposals.propose_all(result)
        assert len(candidates) == len({c.fingerprint for c in candidates})

    def test_a_check_with_no_generator_is_simply_absent(self):
        ctx = _ctx(title="t")
        assert proposals.propose(ctx, _finding("deep-dom")) is None

    def test_every_kind_is_in_the_closed_vocabulary(self):
        for _, candidate in _every_candidate():
            assert candidate.kind in proposals.PROPOSAL_KINDS

    def test_a_clean_page_produces_proposals_only_for_what_is_wrong(self):
        result = audit_html(QUOTE_PAGE, "https://x.example.in/company/reliance")
        found = {f.check_id for f in result.findings}
        for candidate in proposals.propose_all(result):
            assert candidate.check_id in found


class TestChangeset:
    def test_an_empty_changeset_says_nothing_is_approved(self):
        assert "Nothing is approved." in proposals.render_changeset([])

    def test_the_changeset_groups_by_page_and_flags_what_needs_input(self):
        rows = [c for _, c in _every_candidate()]
        text = proposals.render_changeset(rows)
        for url, _ in ALL_PAGES:
            if any(r.url == url for r in rows):
                assert f"## {url}" in text
        assert "NEEDS INPUT" in text
        assert "```diff" in text

    def test_the_changeset_shows_a_stored_diff_rather_than_rendering_a_new_one(self):
        """What an export shows must be what somebody said yes to."""

        class Stored:
            url = "https://x.example.in/p"
            kind = "page_title"
            check_id = "title-too-long"
            locator = "head > title"
            rationale = "because"
            after = "<title>new</title>"
            diff = "--- a/frozen\n+++ b/frozen\n+this exact text"
            needs_input = False

        text = proposals.render_changeset([Stored()])
        assert "this exact text" in text
