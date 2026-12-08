"""Tests for the audit layer and the /audit endpoint.

No network access: the fetch is stubbed, and the offline path (`audit_html`)
exercises the real vendored engine against real HTML.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import audit as audit_module
from app import main
from app.audit import AuditError, audit_html, audit_url
from app.findings import canonical_for_fingerprint, fingerprint, is_heuristic
from app.main import app

client = TestClient(app)

BAD_PAGE = """<!doctype html>
<html>
<head><meta charset="utf-8"></head>
<body>
  <p>A page with no title, no h1, no canonical and very little text.</p>
  <img src="/a.png">
  <a href="/x">click here</a>
</body>
</html>"""

GOOD_PAGE = """<!doctype html>
<html lang="en-IN">
<head>
  <meta charset="utf-8">
  <title>Infosys share price, financials and peer comparison</title>
  <meta name="description" content="Infosys share price with financials, valuation
    multiples and a peer comparison against TCS, Wipro and HCL Technologies.">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="canonical" href="https://example.in/stocks/infy">
  <meta property="og:title" content="Infosys share price">
  <meta property="og:image" content="https://example.in/og/infy.png">
</head>
<body>
  <h1>Infosys share price</h1>
  <p>Infosys share price, financials, valuation multiples and a peer comparison
     against TCS, Wipro and HCL Technologies. This paragraph exists to carry
     enough visible body text that the thin-content check does not fire, and it
     repeats the salient words of the title and description so the relevance
     checks are satisfied: Infosys, share, price, financials, valuation, peer,
     comparison. Infosys is listed on the NSE and the BSE, and this page covers
     its quarterly results, its dividend history and how its valuation compares
     with other Indian IT services companies over the last several years.</p>
  <img src="/chart.png" alt="Infosys share price over five years" width="800" height="400">
  <a href="/stocks/tcs">Compare with TCS share price</a>
</body>
</html>"""


class TestFingerprint:
    def test_identical_input_gives_identical_fingerprint(self):
        a = fingerprint("missing-title", "https://example.in/x", "no <title>")
        b = fingerprint("missing-title", "https://example.in/x", "no <title>")
        assert a == b

    def test_different_check_gives_different_fingerprint(self):
        a = fingerprint("missing-title", "https://example.in/x", None)
        b = fingerprint("missing-h1", "https://example.in/x", None)
        assert a != b

    def test_cosmetic_url_differences_do_not_fork_a_finding(self):
        a = fingerprint("missing-h1", "https://Example.IN/x#frag", None)
        b = fingerprint("missing-h1", "https://example.in/x", None)
        assert a == b

    def test_query_string_is_a_different_page(self):
        a = fingerprint("missing-h1", "https://example.in/x", None)
        b = fingerprint("missing-h1", "https://example.in/x?page=2", None)
        assert a != b

    def test_default_port_is_dropped_but_odd_port_is_kept(self):
        assert canonical_for_fingerprint("https://a.in:443/p") == "https://a.in/p"
        assert canonical_for_fingerprint("https://a.in:8443/p") == "https://a.in:8443/p"

    def test_unbounded_evidence_does_not_destabilise_the_fingerprint(self):
        a = fingerprint("thin-content", "https://example.in/x", "y" * 512)
        b = fingerprint("thin-content", "https://example.in/x", "y" * 9000)
        assert a == b


class TestHeuristicFlag:
    def test_word_count_disclaimer_is_detected(self):
        assert is_heuristic("Google has no minimum word count, so this is not a ranking rule.")

    def test_plain_factual_message_is_not_heuristic(self):
        assert not is_heuristic("The page has no title tag.")

    def test_real_engine_findings_carry_the_flag(self):
        """thin-content is heuristic; missing-title is not. Guards the derivation
        against a vendor upgrade that rewords either message."""
        result = audit_html(BAD_PAGE, "https://example.in/thin")
        by_id = {f.check_id: f for f in result.findings}
        assert "thin-content" in by_id, "expected thin-content on a near-empty page"
        assert by_id["thin-content"].is_heuristic is True
        assert by_id["missing-title"].is_heuristic is False


class TestAuditHtml:
    def test_bad_page_produces_the_expected_findings(self):
        result = audit_html(BAD_PAGE, "https://example.in/bad")
        ids = {f.check_id for f in result.findings}
        assert {"missing-title", "missing-h1", "missing-canonical"} <= ids

    def test_good_page_is_substantially_cleaner_than_bad(self):
        bad = audit_html(BAD_PAGE, "https://example.in/bad")
        good = audit_html(GOOD_PAGE, "https://example.in/stocks/infy")
        assert len(good.findings) < len(bad.findings)
        good_ids = {f.check_id for f in good.findings}
        assert "missing-title" not in good_ids
        assert "missing-h1" not in good_ids
        assert "missing-canonical" not in good_ids

    def test_every_finding_is_fully_populated(self):
        result = audit_html(BAD_PAGE, "https://example.in/bad")
        assert result.findings
        for finding in result.findings:
            assert finding.check_id
            assert finding.message
            assert finding.severity in {"critical", "high", "medium", "low", "info"}
            assert len(finding.fingerprint) == 64
            assert finding.source == "engine"

    def test_fingerprints_are_unique_within_one_page(self):
        result = audit_html(BAD_PAGE, "https://example.in/bad")
        prints = [f.fingerprint for f in result.findings]
        assert len(prints) == len(set(prints))

    def test_checks_run_is_reported(self):
        result = audit_html(BAD_PAGE, "https://example.in/bad")
        assert result.checks_run > 0

    def test_header_checks_are_listed_as_not_checked_without_headers(self):
        result = audit_html(BAD_PAGE, "https://example.in/bad")
        assert result.headers_available is False
        assert result.not_checked


class TestSSRFRefusal:
    """The engine's url_safety must reject private targets before any fetch.

    These assert our wiring, not url_safety itself — that has its own 1,714-line
    vendored suite.
    """

    @pytest.mark.parametrize(
        "url",
        [
            "http://localhost/admin",
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://10.0.0.1/",
        ],
    )
    def test_private_and_metadata_targets_are_refused(self, url):
        with pytest.raises(AuditError) as caught:
            audit_url(url)
        assert caught.value.kind in {"unsafe_url", "invalid_url"}

    @pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://a.in/", "not-a-url"])
    def test_non_http_schemes_are_refused(self, url):
        with pytest.raises(AuditError):
            audit_url(url)


class TestAuditUrlWithStubbedFetch:
    def test_findings_come_back_for_a_fetched_page(self, monkeypatch):
        monkeypatch.setattr(
            audit_module,
            "fetch_page",
            lambda url, **kwargs: {
                "url": url,
                "status_code": 200,
                "content": BAD_PAGE,
                "headers": {"Content-Type": "text/html; charset=utf-8"},
                "content_bytes": len(BAD_PAGE),
                "error": None,
            },
        )
        monkeypatch.setattr(audit_module, "validate_public_url_strict", lambda url: (url, "1.2.3.4"))
        result = audit_url("https://example.in/bad")
        assert result.status_code == 200
        assert result.headers_available is True
        assert {f.check_id for f in result.findings} >= {"missing-title", "missing-h1"}

    def test_a_partial_body_is_still_checked(self, monkeypatch):
        """A deadline or size cap leaves content plus an error. Auditing what we
        got is more useful than discarding it."""
        monkeypatch.setattr(
            audit_module,
            "fetch_page",
            lambda url, **kwargs: {
                "url": url,
                "status_code": 200,
                "content": BAD_PAGE,
                "headers": {},
                "content_bytes": len(BAD_PAGE),
                "error": "Fetch exceeded the 45 second wall-clock deadline",
            },
        )
        monkeypatch.setattr(audit_module, "validate_public_url_strict", lambda url: (url, "1.2.3.4"))
        result = audit_url("https://example.in/slow")
        assert result.findings

    def test_an_empty_body_is_an_error(self, monkeypatch):
        monkeypatch.setattr(
            audit_module,
            "fetch_page",
            lambda url, **kwargs: {
                "url": url,
                "status_code": 200,
                "content": "",
                "headers": {},
                "error": None,
            },
        )
        monkeypatch.setattr(audit_module, "validate_public_url_strict", lambda url: (url, "1.2.3.4"))
        with pytest.raises(AuditError) as caught:
            audit_url("https://example.in/empty")
        assert caught.value.kind == "empty_response"


class TestEndpoint:
    @pytest.fixture(autouse=True)
    def _allow_unverified(self, monkeypatch):
        """These tests exercise the endpoint, so they switch it on explicitly.

        Autouse and scoped to this class, so the default-off behaviour is what
        the rest of the suite (and anyone deploying) sees.
        """
        monkeypatch.setenv(main.UNVERIFIED_AUDIT_FLAG, "1")

    def test_health_reports_the_vendored_commit(self):
        response = client.get("/health")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert body["engine_checks"] >= 47
        assert len(body["engine_vendor_commit"]) >= 7

    def test_audit_returns_findings(self, monkeypatch):
        monkeypatch.setattr(
            audit_module,
            "fetch_page",
            lambda url, **kwargs: {
                "url": url,
                "status_code": 200,
                "content": BAD_PAGE,
                "headers": {"Content-Type": "text/html"},
                "content_bytes": len(BAD_PAGE),
                "error": None,
            },
        )
        monkeypatch.setattr(audit_module, "validate_public_url_strict", lambda url: (url, "1.2.3.4"))
        response = client.post("/audit", json={"url": "https://example.in/bad"})
        assert response.status_code == 200
        body = response.json()
        assert body["counts"]["medium"] >= 1
        assert any(f["check_id"] == "missing-title" for f in body["findings"])
        assert all(len(f["fingerprint"]) == 64 for f in body["findings"])

    def test_private_target_is_rejected_with_400(self):
        response = client.post("/audit", json={"url": "http://169.254.169.254/"})
        assert response.status_code == 400
        assert response.json()["detail"]["kind"] in {"unsafe_url", "invalid_url"}

    def test_non_http_scheme_is_rejected_by_validation(self):
        response = client.post("/audit", json={"url": "file:///etc/passwd"})
        assert response.status_code == 422

    def test_missing_url_is_a_validation_error(self):
        assert client.post("/audit", json={}).status_code == 422


class TestArbitraryUrlAuditIsOffByDefault:
    """Milestone 4: the drive-by case is closed by default, not by a warning.

    `POST /audit` fetches whatever URL it is handed, unauthenticated. The
    ownership verification that makes whole-site runs safe cannot apply to it
    until there is auth to attach an org to, so until then it refuses unless an
    operator turns it on deliberately.
    """

    def test_it_refuses_with_403_when_the_flag_is_unset(self, monkeypatch):
        monkeypatch.delenv(main.UNVERIFIED_AUDIT_FLAG, raising=False)
        response = client.post("/audit", json={"url": "https://example.in/"})
        assert response.status_code == 403
        assert response.json()["detail"]["kind"] == "unverified_audit_disabled"

    def test_a_falsy_value_does_not_enable_it(self, monkeypatch):
        for value in ("", "0", "false", "no", "off", "maybe"):
            monkeypatch.setenv(main.UNVERIFIED_AUDIT_FLAG, value)
            assert client.post("/audit", json={"url": "https://example.in/"}).status_code == 403

    def test_the_usual_truthy_values_enable_it(self, monkeypatch):
        for value in ("1", "true", "TRUE", "yes", "on"):
            monkeypatch.setenv(main.UNVERIFIED_AUDIT_FLAG, value)
            assert main.unverified_audit_allowed() is True

    def test_health_says_whether_it_is_enabled(self, monkeypatch):
        """An operator should be able to see the posture without probing it."""
        monkeypatch.delenv(main.UNVERIFIED_AUDIT_FLAG, raising=False)
        assert client.get("/health").json()["unverified_audit_enabled"] is False
        monkeypatch.setenv(main.UNVERIFIED_AUDIT_FLAG, "1")
        assert client.get("/health").json()["unverified_audit_enabled"] is True

    def test_refusal_happens_before_any_fetch(self, monkeypatch):
        monkeypatch.delenv(main.UNVERIFIED_AUDIT_FLAG, raising=False)
        calls = []

        def spy(url, **kwargs):
            calls.append(url)
            raise AssertionError("must not fetch")

        monkeypatch.setattr(audit_module, "fetch_page", spy)
        client.post("/audit", json={"url": "https://example.in/"})
        assert calls == []
