"""Storing proposals, approving them, and what the next audit is allowed to say.

The invariants under test here are about *records* rather than text:

* an approval is an approval of one diff against one observed page state,
* a rejection stays rejected until the page changes,
* nothing marks a proposal as applied - only an audit that no longer finds the
  problem can say a change landed, and it writes `verified_fixed_at`.
"""

from __future__ import annotations

import datetime as dt

import fake_site
import pytest
from sqlalchemy import select

from app import proposals, repository
from app.db import tenant_session
from app.findings import AuditResult, Finding, fingerprint
from app.models import Proposal

URL = "https://a.example.in/company/reliance"
CHECK = "title-too-long"


def _result(title: str, *, url: str = URL) -> AuditResult:
    """One page with one over-long title, as an audit would report it.

    The fingerprint deliberately does not depend on the title: the problem is
    "this page's title is too long", which survives the title being edited.
    That is what makes the page-changed case testable at all.
    """
    return AuditResult(
        url=url,
        final_url=url,
        status_code=200,
        findings=[
            Finding(
                check_id=CHECK,
                severity="medium",
                message="The title is longer than most result lists will show.",
                url=url,
                evidence=None,
                count=None,
                is_heuristic=True,
                source="engine",
                fingerprint=fingerprint(CHECK, url, None),
            )
        ],
        facts={"title": title},
        checks_run=1,
    )


def _clean_result(url: str = URL) -> AuditResult:
    """The same page with nothing wrong, so the finding reconciles as fixed."""
    return AuditResult(url=url, final_url=url, status_code=200, findings=[], checks_run=1)


LONG = "Reliance Industries Ltd Share Price Live NSE BSE Today Latest Quote And Analysis"
LONGER = "Reliance Industries Ltd Share Price Live NSE BSE Today Latest Quote And More"


@pytest.fixture
def org(two_orgs):
    return two_orgs["a"]


def _persist(org, result, *, now=None):
    with tenant_session(org["org_id"]) as session:
        repository.persist_audit(
            session, site_id=org["site_id"], result=result, now=now
        )


def _rows(org) -> list[Proposal]:
    with tenant_session(org["org_id"]) as session:
        return repository.proposals_for_site(session, org["site_id"])


class TestRecording:
    def test_a_run_stores_a_draft_proposal_with_a_frozen_diff(self, org):
        _persist(org, _result(LONG))
        rows = _rows(org)
        assert len(rows) == 1
        row = rows[0]
        assert row.status == "draft"
        assert row.check_id == CHECK
        assert row.url == URL
        assert row.kind == "page_title"
        assert row.before_text == f"<title>{LONG}</title>"
        assert row.diff.startswith("--- a/head > title")
        assert row.rationale
        assert row.placeholders == []
        assert row.decided_at is None
        assert row.verified_fixed_at is None

    def test_the_run_that_suggested_it_is_recorded(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            run_ids = set(session.scalars(select(repository.Run.id)).all())
        assert row.run_id in run_ids

    def test_an_unchanged_page_does_not_accumulate_proposals(self, org):
        _persist(org, _result(LONG))
        _persist(org, _result(LONG))
        _persist(org, _result(LONG))
        rows = _rows(org)
        assert len(rows) == 1
        assert rows[0].status == "draft"

    def test_a_proposal_is_written_with_the_run_clock(self, org):
        moment = dt.datetime(2026, 7, 1, 3, 0, tzinfo=dt.timezone.utc)
        _persist(org, _result(LONG), now=moment)
        assert _rows(org)[0].created_at == moment

    def test_a_finding_with_no_generator_stores_nothing(self, org):
        result = _result(LONG)
        object.__setattr__(result.findings[0], "check_id", "deep-dom")
        _persist(org, result)
        assert _rows(org) == []

    def test_a_site_run_proposes_for_the_template_pages(self, org):
        """The real path: a clustered site run, through the real engine."""
        audit = fake_site.audit_for("https://a.example.in", budget=8)
        with tenant_session(org["org_id"]) as session:
            repository.persist_site_audit(
                session, site_id=org["site_id"], site_audit=audit
            )
            rows = repository.proposals_for_site(session, org["site_id"])
        assert rows, "the ticker template has defects; propose for them"
        assert {r.status for r in rows} == {"draft"}
        assert len(rows) == len({r.fingerprint for r in rows})
        # The clustered run proposes per audited page, so the same defect on a
        # template is proposed once per sampled representative rather than
        # once per page the template covers.
        assert {r.check_id for r in rows} == {
            "missing-canonical",
            "missing-viewport",
            "missing-open-graph",
            "fin-instrument-without-structured-data",
        }
        assert len({r.url for r in rows}) == len(audit.results)


class TestDeciding:
    def test_approval_records_who_and_when_and_changes_nothing_else(self, org):
        _persist(org, _result(LONG))
        moment = dt.datetime(2026, 7, 2, 9, 30, tzinfo=dt.timezone.utc)
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            before = row.diff
            repository.approve_proposal(
                session, row, user_id=org["user_id"], note="looks right", now=moment
            )
        row = _rows(org)[0]
        assert row.status == "approved"
        assert row.decided_by == org["user_id"]
        assert row.decided_at == moment
        assert row.decided_note == "looks right"
        assert row.diff == before
        assert row.verified_fixed_at is None

    def test_approving_twice_is_refused_rather_than_ignored(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            repository.approve_proposal(session, row, user_id=org["user_id"])
            with pytest.raises(repository.ProposalAlreadyDecided):
                repository.approve_proposal(session, row, user_id=org["user_id"])

    def test_a_rejected_proposal_cannot_be_approved_afterwards(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            repository.reject_proposal(session, row, user_id=org["user_id"])
            with pytest.raises(repository.ProposalAlreadyDecided):
                repository.approve_proposal(session, row, user_id=org["user_id"])

    def test_a_rejection_is_not_re_asked_while_the_page_is_unchanged(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            repository.reject_proposal(
                session, row, user_id=org["user_id"], note="the long title is deliberate"
            )
        _persist(org, _result(LONG))
        _persist(org, _result(LONG))
        rows = _rows(org)
        assert len(rows) == 1
        assert rows[0].status == "rejected"
        assert rows[0].decided_note == "the long title is deliberate"


class TestThePageMovingOn:
    def test_a_changed_page_supersedes_the_draft_and_proposes_again(self, org):
        _persist(org, _result(LONG))
        _persist(org, _result(LONGER))
        rows = _rows(org)
        assert len(rows) == 2
        by_status = {r.status: r for r in rows}
        assert set(by_status) == {"superseded", "draft"}
        assert "the page changed" in by_status["superseded"].superseded_reason
        assert LONGER in by_status["draft"].before_text
        assert by_status["draft"].before_hash != by_status["superseded"].before_hash

    def test_a_decided_proposal_is_left_as_the_record_of_what_was_decided(self, org):
        """A changed page does not rewrite history: the approval stays approved."""
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            repository.approve_proposal(session, row, user_id=org["user_id"])
        _persist(org, _result(LONGER))
        statuses = sorted(r.status for r in _rows(org))
        assert statuses == ["approved", "draft"]

    def test_the_old_diff_is_never_rewritten_to_match_the_new_page(self, org):
        _persist(org, _result(LONG))
        first = _rows(org)[0].diff
        _persist(org, _result(LONGER))
        superseded = [r for r in _rows(org) if r.status == "superseded"][0]
        assert superseded.diff == first
        assert LONG in superseded.diff


class TestObservedFixes:
    def test_an_approved_proposal_is_marked_fixed_by_the_audit_not_by_anyone(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            repository.approve_proposal(session, row, user_id=org["user_id"])

        moment = dt.datetime(2026, 7, 9, 3, 0, tzinfo=dt.timezone.utc)
        _persist(org, _clean_result(), now=moment)

        row = _rows(org)[0]
        assert row.status == "approved"
        assert row.verified_fixed_at == moment

    def test_an_undecided_proposal_for_a_vanished_finding_is_superseded(self, org):
        _persist(org, _result(LONG))
        _persist(org, _clean_result())
        row = _rows(org)[0]
        assert row.status == "superseded"
        assert "no longer present" in row.superseded_reason

    def test_a_regression_does_not_rewrite_the_earlier_verification(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            repository.approve_proposal(session, row, user_id=org["user_id"])
        first_fix = dt.datetime(2026, 7, 9, 3, 0, tzinfo=dt.timezone.utc)
        _persist(org, _clean_result(), now=first_fix)
        # The title comes back, exactly as it was. The approved proposal is
        # still the record of a change that was once observed to have landed.
        _persist(org, _result(LONG), now=dt.datetime(2026, 7, 16, 3, 0, tzinfo=dt.timezone.utc))
        approved = [r for r in _rows(org) if r.status == "approved"][0]
        assert approved.verified_fixed_at == first_fix

    def test_the_changeset_holds_only_what_is_approved_and_not_yet_fixed(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            repository.approve_proposal(session, row, user_id=org["user_id"])
            assert len(repository.approved_changeset(session, org["site_id"])) == 1

        _persist(org, _clean_result())
        with tenant_session(org["org_id"]) as session:
            assert repository.approved_changeset(session, org["site_id"]) == []

    def test_a_draft_is_never_in_the_changeset(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            assert repository.approved_changeset(session, org["site_id"]) == []


class TestTheExport:
    def test_the_changeset_renders_the_stored_diff(self, org):
        _persist(org, _result(LONG))
        with tenant_session(org["org_id"]) as session:
            row = repository.proposals_for_site(session, org["site_id"])[0]
            repository.approve_proposal(session, row, user_id=org["user_id"])
            rows = repository.approved_changeset(session, org["site_id"])
            text = proposals.render_changeset(rows)
        assert f"## {URL}" in text
        assert "page_title" in text
        assert LONG in text
        assert "no write access" in text


class TestTenancy:
    def test_another_org_cannot_see_or_fetch_a_proposal(self, two_orgs):
        _persist(two_orgs["a"], _result(LONG))
        with tenant_session(two_orgs["a"]["org_id"]) as session:
            mine = repository.proposals_for_site(session, two_orgs["a"]["site_id"])[0]

        with tenant_session(two_orgs["b"]["org_id"]) as session:
            assert repository.get_proposal(session, mine.id) is None
            assert repository.proposals_for_site(session, two_orgs["a"]["site_id"]) == []
            assert session.scalars(select(Proposal)).all() == []

    def test_each_org_proposes_only_against_its_own_pages(self, two_orgs):
        for label in ("a", "b"):
            _persist(
                two_orgs[label],
                _result(LONG, url=f"https://{label}.example.in/company/reliance"),
            )
        for label in ("a", "b"):
            with tenant_session(two_orgs[label]["org_id"]) as session:
                urls = {r.url for r in session.scalars(select(Proposal)).all()}
            assert urls == {f"https://{label}.example.in/company/reliance"}
