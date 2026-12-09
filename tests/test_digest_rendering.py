"""What the email says, which is where the honesty rules get tested as prose.

The load-bearing tests: an extrapolated count is never written as a measured
one, a lower bound says "at least", a heuristic keeps its label, and
customer-controlled strings cannot carry markup into someone else's mail
client.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest

from app import digest as digest_module
from app.digest import FindingLine, PatternLine, SiteDigest
from app.models import Site

START = dt.datetime(2026, 12, 2, tzinfo=dt.timezone.utc)
END = dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc)


def _digest(**kwargs) -> SiteDigest:
    base = dict(
        origin="https://altstock.in",
        site_id=uuid.uuid4(),
        window_start=START,
        window_end=END,
    )
    base.update(kwargs)
    return SiteDigest(**base)


class TestScopePhrase:
    def test_a_fully_audited_pattern_states_the_count(self):
        line = PatternLine("/about", 1, 1, False, 1)
        assert line.scope_phrase() == "all 1 page checked"
        assert not line.is_extrapolated

    def test_a_sampled_pattern_is_explicitly_an_inference(self):
        """'affects 1240 pages' from 4 fetches is the claim this prevents."""
        line = PatternLine("/company/{slug}", 1240, 4, False, 3)
        phrase = line.scope_phrase()
        assert "likely affects" in phrase
        assert "~1240" in phrase
        assert "4 checked" in phrase
        assert "affects 1240 pages" not in phrase

    def test_an_incomplete_inventory_says_at_least(self):
        line = PatternLine("/company/{slug}", 1240, 4, True, 3)
        assert "at least" in line.scope_phrase()

    def test_a_complete_inventory_does_not_say_at_least(self):
        line = PatternLine("/company/{slug}", 1240, 4, False, 3)
        assert "at least" not in line.scope_phrase()

    def test_plurals_are_right_for_one_page(self):
        assert PatternLine("/x", 1, 1, False, 1).scope_phrase().endswith("page checked")
        assert PatternLine("/x", 2, 2, False, 1).scope_phrase().endswith("pages checked")


class TestSubject:
    def test_a_regression_leads(self):
        d = _digest(
            regressed=[FindingLine("a", "high", "u")],
            new=[FindingLine("b", "low", "u")],
        )
        assert d.subject() == "altstock.in: 1 regressed, 1 new"

    def test_new_and_fixed_are_both_reported(self):
        d = _digest(new=[FindingLine("a", "high", "u")], fixed=[FindingLine("b", "low", "u")])
        assert "1 new, 1 fixed" in d.subject()

    def test_only_new(self):
        assert "1 new SEO issue" in _digest(new=[FindingLine("a", "high", "u")]).subject()

    def test_plural_new(self):
        d = _digest(new=[FindingLine("a", "high", "u"), FindingLine("b", "high", "v")])
        assert "2 new SEO issues" in d.subject()

    def test_only_fixed_is_good_news_and_says_so(self):
        assert "1 issue fixed" in _digest(fixed=[FindingLine("a", "low", "u")]).subject()

    def test_no_change(self):
        assert _digest().subject() == "altstock.in: no change this week"

    def test_the_host_is_used_not_the_scheme(self):
        d = _digest(origin="https://www.altstock.in/")
        assert d.subject().startswith("www.altstock.in:")


class TestHasChanges:
    def test_an_empty_week_has_nothing_to_say(self):
        assert not _digest().has_changes

    def test_open_findings_alone_are_not_news(self):
        """'You still have 412 problems' is not worth an email."""
        assert not _digest(open_counts={"high": 412}, still_open_total=412).has_changes

    @pytest.mark.parametrize("field", ["new", "regressed", "fixed"])
    def test_any_transition_is_news(self, field):
        assert _digest(**{field: [FindingLine("a", "high", "u")]}).has_changes


class TestRenderText:
    def test_changes_come_before_totals(self):
        body = digest_module.render_text(
            _digest(
                new=[FindingLine("missing-title", "high", "https://altstock.in/a")],
                open_counts={"high": 5},
                still_open_total=5,
            )
        )
        assert body.index("New (1)") < body.index("Still open")

    def test_a_regression_is_listed_first_of_all(self):
        body = digest_module.render_text(
            _digest(
                new=[FindingLine("a", "high", "u1")],
                regressed=[FindingLine("b", "low", "u2")],
                fixed=[FindingLine("c", "low", "u3")],
            )
        )
        assert body.index("Regressed") < body.index("New (") < body.index("Fixed")

    def test_a_heuristic_keeps_its_label(self):
        body = digest_module.render_text(
            _digest(new=[FindingLine("thin-content", "medium", "u", True)])
        )
        assert "[heuristic]" in body

    def test_a_real_rule_is_not_labelled(self):
        body = digest_module.render_text(
            _digest(new=[FindingLine("missing-title", "high", "u", False)])
        )
        assert "[heuristic]" not in body

    def test_findings_are_ordered_by_severity(self):
        d = _digest()
        d.new = sorted(
            [
                FindingLine("low-one", "low", "u1"),
                FindingLine("crit-one", "critical", "u2"),
                FindingLine("med-one", "medium", "u3"),
            ],
            key=digest_module._sort_key,
        )
        body = digest_module.render_text(d)
        assert body.index("crit-one") < body.index("med-one") < body.index("low-one")

    def test_long_lists_are_capped_but_the_count_is_honest(self):
        lines = [FindingLine(f"check-{i}", "high", f"https://a.in/{i}") for i in range(25)]
        body = digest_module.render_text(_digest(new=lines))
        assert "New (25)" in body
        assert f"and {25 - digest_module.MAX_LISTED} more" in body
        assert body.count("https://a.in/") == digest_module.MAX_LISTED

    def test_coverage_is_always_stated(self):
        body = digest_module.render_text(
            _digest(new=[FindingLine("a", "high", "u")], runs=2, pages_audited=38)
        )
        assert "2 run(s), 38 page(s) audited" in body

    def test_a_partial_run_is_disclosed(self):
        """An absence of findings means less when four pages 500ed."""
        body = digest_module.render_text(
            _digest(
                new=[FindingLine("a", "high", "u")],
                partial_note="4 of 42 audited page(s) failed",
            )
        )
        assert "Note: 4 of 42" in body

    def test_an_incomplete_inventory_is_disclosed(self):
        body = digest_module.render_text(
            _digest(
                new=[FindingLine("a", "high", "u")],
                urls_known=500,
                inventory_complete=False,
            )
        )
        assert "at least 500 URL(s) known" in body
        assert "lower bounds rather than totals" in body

    def test_a_complete_inventory_states_the_number_plainly(self):
        body = digest_module.render_text(
            _digest(new=[FindingLine("a", "high", "u")], urls_known=63, inventory_complete=True)
        )
        assert "63 URL(s) known" in body
        assert "at least" not in body

    def test_empty_sections_are_omitted_entirely(self):
        body = digest_module.render_text(_digest(new=[FindingLine("a", "high", "u")]))
        assert "Fixed" not in body
        assert "Regressed" not in body

    def test_patterns_are_ordered_by_reach(self):
        d = _digest(
            new=[FindingLine("a", "high", "u")],
            patterns=[
                PatternLine("/small", 3, 3, False, 9),
                PatternLine("/company/{slug}", 1240, 4, False, 1),
            ],
        )
        d.patterns.sort(key=lambda line: (-line.urls_seen, line.pattern))
        body = digest_module.render_text(d)
        assert body.index("/company/{slug}") < body.index("/small")


class TestRenderHtml:
    def test_urls_cannot_carry_markup(self):
        """A stored-XSS vector with a distribution list attached, if unescaped."""
        nasty = 'https://a.in/?x=<script>alert("x")</script>'
        body = digest_module.render_html(_digest(new=[FindingLine("a", "high", nasty)]))
        assert "<script>" not in body
        assert "&lt;script&gt;" in body

    def test_check_ids_are_escaped(self):
        body = digest_module.render_html(
            _digest(new=[FindingLine('<img src=x onerror=1>', "high", "u")])
        )
        assert "<img" not in body

    def test_patterns_are_escaped(self):
        body = digest_module.render_html(
            _digest(
                new=[FindingLine("a", "high", "u")],
                patterns=[PatternLine("/<b>/{slug}", 10, 2, False, 1)],
            )
        )
        assert "/<b>/" not in body

    def test_a_partial_note_is_escaped(self):
        body = digest_module.render_html(
            _digest(new=[FindingLine("a", "high", "u")], partial_note="<i>oops</i>")
        )
        assert "<i>oops</i>" not in body

    def test_both_renderings_report_the_same_counts(self):
        d = _digest(
            new=[FindingLine("a", "high", "u1")],
            fixed=[FindingLine("b", "low", "u2")],
            runs=1,
            pages_audited=12,
        )
        text, html = digest_module.render_text(d), digest_module.render_html(d)
        for fragment in ("New (1)", "Fixed (1)"):
            assert fragment in text and fragment in html

    def test_the_html_mentions_the_same_scope_phrase(self):
        line = PatternLine("/company/{slug}", 1240, 4, False, 2)
        body = digest_module.render_html(
            _digest(new=[FindingLine("a", "high", "u")], patterns=[line])
        )
        assert "likely affects" in body


class TestPayload:
    def test_the_payload_records_what_was_said(self):
        d = _digest(
            new=[FindingLine("a", "high", "u")],
            fixed=[FindingLine("b", "low", "v")],
            open_counts={"high": 2},
            still_open_total=3,
            runs=1,
            pages_audited=12,
            urls_known=63,
        )
        payload = d.as_payload()
        assert payload["counts"] == {
            "new": 1,
            "regressed": 0,
            "fixed": 1,
            "still_open": 3,
        }
        assert payload["open_by_severity"] == {"high": 2}
        assert payload["origin"] == "https://altstock.in"


class TestDedupeKey:
    def _site(self, cadence):
        return Site(origin="https://altstock.in", verify_token="t", cadence=cadence,
                    id=uuid.UUID("11111111-1111-1111-1111-111111111111"))

    def test_a_weekly_site_gets_one_key_per_iso_week(self):
        site = self._site("weekly")
        monday = dt.datetime(2026, 12, 7, 3, tzinfo=dt.timezone.utc)
        friday = dt.datetime(2026, 12, 11, 3, tzinfo=dt.timezone.utc)
        assert digest_module.digest_dedupe_key(
            site, monday
        ) == digest_module.digest_dedupe_key(site, friday)

    def test_the_next_week_is_a_different_key(self):
        site = self._site("weekly")
        a = dt.datetime(2026, 12, 7, 3, tzinfo=dt.timezone.utc)
        b = a + dt.timedelta(days=7)
        assert digest_module.digest_dedupe_key(site, a) != digest_module.digest_dedupe_key(site, b)

    def test_a_daily_site_gets_one_key_per_day(self):
        site = self._site("daily")
        a = dt.datetime(2026, 12, 7, 3, tzinfo=dt.timezone.utc)
        assert digest_module.digest_dedupe_key(site, a).endswith("2026-12-07")
        assert digest_module.digest_dedupe_key(
            site, a + dt.timedelta(days=1)
        ) != digest_module.digest_dedupe_key(site, a)


class TestVerificationFailedEmail:
    def _result(self, detail="no matching TXT record on altstock.in"):
        from app.verification import VerificationResult

        return VerificationResult(False, "dns_txt", detail, dt.datetime.now(dt.timezone.utc))

    def test_it_says_audits_are_paused(self):
        """Silence read as a clean bill of health is the failure to avoid."""
        site = Site(origin="https://altstock.in", verify_token="t", verify_method="dns_txt")
        text, html = digest_module.render_verification_failed(site, self._result())
        assert "paused" in text and "paused" in html

    def test_it_names_the_method_and_what_was_found(self):
        site = Site(origin="https://altstock.in", verify_token="t", verify_method="dns_txt")
        text, _ = digest_module.render_verification_failed(site, self._result())
        assert "dns_txt" in text
        assert "no matching TXT record" in text

    def test_it_promises_nothing_was_deleted(self):
        site = Site(origin="https://altstock.in", verify_token="t")
        text, _ = digest_module.render_verification_failed(site, self._result())
        assert "Nothing has been deleted" in text

    def test_the_detail_is_escaped_in_html(self):
        site = Site(origin="https://altstock.in", verify_token="t")
        _, html = digest_module.render_verification_failed(
            site, self._result("<script>x</script>")
        )
        assert "<script>" not in html
