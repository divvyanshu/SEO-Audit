"""Dismissing a finding, and what a dismissal is allowed to mean.

The lifecycle already protected a dismissal before there was any way to make
one: `reconcile_state` leaves an ignored finding alone in both directions and
`findings_changed_since` keeps it out of the digest, both with their reasoning
written down. Milestone 14 is the door, so the claims under test are:

* a dismissal names a person and carries a reason, or it is not a review,
* nothing is deleted - the check keeps running and the evidence stays,
* the weekly email stops raising it, which is the entire point,
* a later run neither reopens it nor declares it fixed,
* and putting it back is one call.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient

from app import auth, digest, provisioning, repository, runner, verification
from app.db import admin_session, tenant_session
from app.main import app
from app.models import Finding, FindingState, User

NOW = dt.datetime(2026, 12, 11, 9, 0, tzinfo=dt.timezone.utc)


class Sender:
    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        return "msg_1"


@pytest.fixture
def tenant(clean_db):
    return provisioning.provision_tenant(
        name="Tenant One",
        owner_email="owner@one.example.in",
        plan="starter",
        origins=("https://one.example.in",),
        now=NOW,
    )


@pytest.fixture
def other_tenant(tenant):
    return provisioning.provision_tenant(
        name="Tenant Two",
        owner_email="owner@two.example.in",
        plan="growth",
        origins=("https://two.example.in",),
        now=NOW,
    )


@pytest.fixture
def client():
    return TestClient(app)


def _sign_in(email: str):
    request = auth.request_login(email, sender=Sender())
    return auth.exchange_login_token(request.code)


@pytest.fixture
def owner(tenant):
    token, caller = _sign_in("owner@one.example.in")
    return {
        "tenant": tenant,
        "token": token,
        "caller": caller,
        "org_id": caller.org_id,
        "site_id": tenant.sites[0].site_id,
    }


@pytest.fixture
def member(owner):
    """A member of the same org.

    Inserted directly, because nothing in the product can create a non-owner
    user yet: `provisioning` makes the owner and there is no invite route. The
    `member` role is therefore unreachable in production even though
    `require_role` distinguishes it - worth its own milestone, and flagged
    here rather than papered over.
    """
    with admin_session() as session:
        session.add(
            User(org_id=owner["org_id"], email="member@one.example.in", role="member")
        )
    token, caller = _sign_in("member@one.example.in")
    assert caller.role == "member"
    return {"token": token, "caller": caller}


@pytest.fixture
def key(owner):
    token, _ = auth.create_api_key(owner["caller"], label="ci")
    return token


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _verify(org_id, site_id):
    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        host = site.origin.split("//")[-1]
        token = site.verify_token

        def lookup(name: str) -> list[str]:
            if name != host:
                raise LookupError(name)
            return [verification.txt_record_value(token)]

        assert runner.verify_site(
            session, site_id, method="dns_txt", lookup=lookup
        ).ok


CHECK = "title-too-long"


def _an_audit(org_id, site_id, *, slug="a-note", check=CHECK, now=NOW) -> str:
    """One finding through the ordinary audit path. Returns its fingerprint."""
    from app.findings import AuditResult, Finding as EngineFinding, fingerprint

    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        url = f"{site.origin}/insights/{slug}"
        fp = fingerprint(check, url, None)
        result = AuditResult(
            url=url,
            final_url=url,
            status_code=200,
            findings=[
                EngineFinding(
                    check_id=check,
                    severity="medium",
                    message="The title is longer than most result lists will show.",
                    url=url,
                    evidence=None,
                    count=None,
                    is_heuristic=True,
                    source="engine",
                    fingerprint=fp,
                )
            ],
            facts={"title": "A very long title " * 6},
            checks_run=1,
        )
        repository.persist_audit(session, site_id=site_id, result=result, now=now)
        return fp


@pytest.fixture
def finding(owner):
    _verify(owner["org_id"], owner["site_id"])
    fp = _an_audit(owner["org_id"], owner["site_id"])
    return {**owner, "fingerprint": fp}


def _state(org_id, site_id, fingerprint):
    with tenant_session(org_id) as session:
        row = session.scalars(
            __import__("sqlalchemy").select(FindingState)
            .where(FindingState.site_id == site_id)
            .where(FindingState.fingerprint == fingerprint)
        ).first()
        session.expunge(row)
        return row


def _ignore(client, finding, reason="reviewed: the title is the fund's legal name"):
    return client.post(
        f"/sites/{finding['site_id']}/findings/{finding['fingerprint']}/ignore",
        json={"reason": reason},
        headers=_auth(finding["token"]),
    )


# ---------------------------------------------------------------------------
# Making the decision
# ---------------------------------------------------------------------------


class TestDismissing:
    def test_it_records_who_decided_and_why(self, client, finding):
        response = _ignore(client, finding)
        assert response.status_code == 200
        assert response.json()["ignored"] is True
        row = _state(finding["org_id"], finding["site_id"], finding["fingerprint"])
        assert row.status == "ignored"
        assert row.ignored_by == finding["caller"].user_id
        assert "legal name" in row.ignore_reason

    @pytest.mark.parametrize("reason", ["", "ok", "   "])
    def test_a_reason_is_not_optional(self, client, finding, reason):
        response = client.post(
            f"/sites/{finding['site_id']}/findings/{finding['fingerprint']}/ignore",
            json={"reason": reason},
            headers=_auth(finding["token"]),
        )
        assert response.status_code == 422

    def test_an_api_key_may_not_decide(self, client, finding, key):
        response = client.post(
            f"/sites/{finding['site_id']}/findings/{finding['fingerprint']}/ignore",
            json={"reason": "a script said so"},
            headers=_auth(key),
        )
        assert response.status_code == 403
        assert response.json()["detail"]["kind"] == "not_permitted"
        row = _state(finding["org_id"], finding["site_id"], finding["fingerprint"])
        assert row.status == "open"

    def test_a_member_may_decide(self, client, finding, member):
        """Reviewing content is the job the member role exists for."""
        response = client.post(
            f"/sites/{finding['site_id']}/findings/{finding['fingerprint']}/ignore",
            json={"reason": "checked with the compliance team"},
            headers=_auth(member["token"]),
        )
        assert response.status_code == 200
        row = _state(finding["org_id"], finding["site_id"], finding["fingerprint"])
        assert row.ignored_by == member["caller"].user_id

    def test_an_unknown_fingerprint_is_not_there(self, client, finding):
        response = client.post(
            f"/sites/{finding['site_id']}/findings/{'f' * 64}/ignore",
            json={"reason": "a reason that will not be used"},
            headers=_auth(finding["token"]),
        )
        assert response.status_code == 404
        assert response.json()["detail"]["kind"] == "no_such_finding"

    def test_another_tenants_site_is_not_there(self, client, finding, other_tenant):
        response = client.post(
            f"/sites/{other_tenant.sites[0].site_id}/findings/"
            f"{finding['fingerprint']}/ignore",
            json={"reason": "not my site"},
            headers=_auth(finding["token"]),
        )
        assert response.status_code == 404
        assert response.json()["detail"]["kind"] == "no_such_site"


# ---------------------------------------------------------------------------
# What a dismissal does, and what it must not do
# ---------------------------------------------------------------------------


class TestWhatItMeans:
    def test_the_weekly_email_stops_raising_it(self, client, finding):
        """The whole point of the feature."""
        with tenant_session(finding["org_id"]) as session:
            site = repository.get_site(session, finding["site_id"])
            before = digest.build_site_digest(
                session, site, now=NOW + dt.timedelta(hours=1)
            )
        assert before.new, "the finding should be in the email to begin with"

        _ignore(client, finding)

        with tenant_session(finding["org_id"]) as session:
            site = repository.get_site(session, finding["site_id"])
            after = digest.build_site_digest(
                session, site, now=NOW + dt.timedelta(hours=1)
            )
        assert after.new == []
        assert after.still_open_total == 0

    def test_nothing_is_deleted_and_the_check_keeps_running(self, client, finding):
        """Dismissing is not suppressing the evidence.

        A later run still records the finding row. What changed is the report,
        not what the service observed - which is the difference between
        "we looked and this is fine" and "we stopped looking".
        """
        _ignore(client, finding)
        _an_audit(
            finding["org_id"],
            finding["site_id"],
            now=NOW + dt.timedelta(days=1),
        )
        with tenant_session(finding["org_id"]) as session:
            rows = session.scalars(
                __import__("sqlalchemy").select(Finding)
                .where(Finding.site_id == finding["site_id"])
                .where(Finding.fingerprint == finding["fingerprint"])
            ).all()
        assert len(rows) == 2, "the second run should still have recorded it"

    def test_a_later_run_does_not_reopen_it(self, client, finding):
        _ignore(client, finding)
        _an_audit(
            finding["org_id"], finding["site_id"], now=NOW + dt.timedelta(days=1)
        )
        row = _state(finding["org_id"], finding["site_id"], finding["fingerprint"])
        assert row.status == "ignored"

    def test_a_run_that_misses_it_does_not_call_it_fixed(self, client, finding):
        """Otherwise a dismissal would quietly become a claim that it was fixed."""
        _ignore(client, finding)
        _an_audit(
            finding["org_id"],
            finding["site_id"],
            slug="something-else",
            now=NOW + dt.timedelta(days=1),
        )
        row = _state(finding["org_id"], finding["site_id"], finding["fingerprint"])
        assert row.status == "ignored"
        assert row.fixed_at is None

    def test_the_listing_reports_it_from_the_status(self, client, finding):
        _ignore(client, finding)
        body = client.get(
            f"/sites/{finding['site_id']}/findings",
            headers=_auth(finding["token"]),
        ).json()
        row = body["findings"][0]
        assert row["ignored"] is True
        assert row["ignore_reason"]
        assert body["counts"] == {"ignored": 1}


class TestPuttingItBack:
    def test_it_returns_to_the_report(self, client, finding):
        _ignore(client, finding)
        response = client.post(
            f"/sites/{finding['site_id']}/findings/{finding['fingerprint']}/unignore",
            headers=_auth(finding["token"]),
        )
        assert response.status_code == 200
        assert response.json()["ignored"] is False
        row = _state(finding["org_id"], finding["site_id"], finding["fingerprint"])
        assert row.status == "open"
        assert row.ignored_by is None
        assert row.ignore_reason is None

    def test_restoring_something_open_changes_nothing(self, client, finding):
        response = client.post(
            f"/sites/{finding['site_id']}/findings/{finding['fingerprint']}/unignore",
            headers=_auth(finding["token"]),
        )
        assert response.status_code == 200
        row = _state(finding["org_id"], finding["site_id"], finding["fingerprint"])
        assert row.status == "open"

    def test_an_api_key_may_not_restore_either(self, client, finding, key):
        _ignore(client, finding)
        response = client.post(
            f"/sites/{finding['site_id']}/findings/{finding['fingerprint']}/unignore",
            headers=_auth(key),
        )
        assert response.status_code == 403
