"""Getting a second person into an organisation.

`ROLES` and `require_role` have been in the code since milestone 11, but
nothing in the product could create a user other than the owner that
`provisioning` makes. So `member` was unreachable in production, every test
that needed one inserted the row through `admin_session`, and `require_role`
was guarding a distinction that only tests could produce.

The claim under test is therefore not "the route returns 201". It is that a
person invited through the product can sign in and arrives as a member, and
that an organisation can never be left with nobody able to administer it.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import auth, provisioning, repository, runner, verification
from app.db import tenant_session
from app.main import app
from app.models import FindingState, Site, User

NOW = dt.datetime(2026, 12, 14, 9, 0, tzinfo=dt.timezone.utc)


class Sender:
    """Records what was sent, so a test can assert the invite went out."""

    def __init__(self) -> None:
        self.sent: list[dict] = []

    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        self.sent.append(
            {"to": to, "subject": subject, "text": text, "key": idempotency_key}
        )
        return f"msg_{len(self.sent)}"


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
    return {"token": token, "caller": caller, "org_id": caller.org_id}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _invite(client, owner, email="colleague@one.example.in", role="member"):
    return client.post(
        "/org/members",
        json={"email": email, "role": role},
        headers=_auth(owner["token"]),
    )


# ---------------------------------------------------------------------------
# The point of the milestone
# ---------------------------------------------------------------------------


class TestAnInviteMakesARealMember:
    def test_the_invited_person_can_sign_in_as_a_member(self, client, owner):
        """The whole milestone in one test.

        Not that the route returns 201, but that the person it created can get
        a sign-in code at their own address, exchange it, and arrive with the
        member role - which until now no code path could produce.
        """
        assert _invite(client, owner).status_code == 201

        token, caller = _sign_in("colleague@one.example.in")
        assert caller.role == "member"
        assert caller.org_id == owner["org_id"]
        assert caller.names_a_user

        whoami = client.get("/auth/whoami", headers=_auth(token)).json()
        assert whoami["role"] == "member"

    def test_no_invite_credential_is_minted(self, client, owner):
        """The user row is the invite; there is no second secret to leak.

        If this ever starts failing it means somebody added an acceptance
        token, and the reasoning for not having one should be revisited rather
        than the assertion relaxed.
        """
        assert _invite(client, owner).status_code == 201
        assert "inv" not in auth.PREFIXES

    def test_they_are_told_and_the_mail_carries_no_code(self, owner):
        sender = Sender()
        auth.invite_member(
            owner["caller"], "colleague@one.example.in", sender=sender
        )
        assert len(sender.sent) == 1
        message = sender.sent[0]
        assert message["to"] == ["colleague@one.example.in"]
        assert "owner@one.example.in" in message["text"]
        assert "Tenant One" in message["text"]
        # A sign-in code is minted when they ask for one, not here.
        assert auth.PREFIX_LOGIN + "_" not in message["text"]

    def test_an_invite_can_make_a_second_owner(self, client, owner):
        response = _invite(client, owner, email="boss@one.example.in", role="owner")
        assert response.status_code == 201
        assert response.json()["member"]["role"] == "owner"
        _, caller = _sign_in("boss@one.example.in")
        caller.require_role("owner")

    def test_they_appear_in_the_listing(self, client, owner):
        _invite(client, owner)
        body = client.get("/org/members", headers=_auth(owner["token"])).json()
        assert sorted(m["email"] for m in body["members"]) == [
            "colleague@one.example.in",
            "owner@one.example.in",
        ]


class TestWhoMayInvite:
    def test_a_member_may_not_invite(self, client, owner):
        _invite(client, owner)
        token, _ = _sign_in("colleague@one.example.in")
        response = client.post(
            "/org/members",
            json={"email": "third@one.example.in", "role": "member"},
            headers=_auth(token),
        )
        assert response.status_code == 403

    def test_a_member_may_still_read_the_listing(self, client, owner):
        _invite(client, owner)
        token, _ = _sign_in("colleague@one.example.in")
        assert client.get("/org/members", headers=_auth(token)).status_code == 200

    def test_an_api_key_may_not_invite(self, client, owner):
        key, _ = auth.create_api_key(owner["caller"], label="ci")
        response = client.post(
            "/org/members",
            json={"email": "third@one.example.in", "role": "member"},
            headers=_auth(key),
        )
        assert response.status_code == 403

    @pytest.mark.parametrize("role", ["admin", "superuser", ""])
    def test_an_unknown_role_is_a_bad_field_not_a_refusal(self, client, owner, role):
        """422 rather than 403: the caller may do this, they mistyped."""
        response = client.post(
            "/org/members",
            json={"email": "third@one.example.in", "role": role},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 422


class TestAnAddressBelongsToOneOrg:
    def test_inviting_somebody_already_here(self, client, owner):
        _invite(client, owner)
        again = _invite(client, owner)
        assert again.status_code == 409
        assert again.json()["detail"]["kind"] == "already_a_member"

    def test_inviting_an_address_another_org_holds(self, client, owner, other_tenant):
        """`users.email` is unique across the table, so one address, one org.

        We never read the other tenant's row - RLS hides it - and the
        constraint is what answers. The message names no organisation.
        """
        response = _invite(client, owner, email="owner@two.example.in")
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "address_taken"
        assert "Tenant Two" not in response.text

    def test_the_other_org_is_untouched(self, client, owner, other_tenant):
        _invite(client, owner, email="owner@two.example.in")
        _, caller = _sign_in("owner@two.example.in")
        assert caller.org_id == other_tenant.org_id
        assert caller.role == "owner"


# ---------------------------------------------------------------------------
# An org always keeps somebody who can administer it
# ---------------------------------------------------------------------------


class TestTheLastOwner:
    def test_cannot_be_removed(self, client, owner):
        response = client.delete(
            f"/org/members/{owner['caller'].user_id}", headers=_auth(owner["token"])
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "would_strand_org"

    def test_cannot_be_demoted(self, client, owner):
        response = client.patch(
            f"/org/members/{owner['caller'].user_id}",
            json={"role": "member"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "would_strand_org"

    def test_may_leave_once_somebody_else_can_administer(self, client, owner):
        _invite(client, owner, email="boss@one.example.in", role="owner")
        response = client.delete(
            f"/org/members/{owner['caller'].user_id}", headers=_auth(owner["token"])
        )
        assert response.status_code == 200
        _, caller = _sign_in("boss@one.example.in")
        caller.require_role("owner")

    def test_a_promoted_member_counts(self, client, owner):
        invited = _invite(client, owner).json()["member"]
        promoted = client.patch(
            f"/org/members/{invited['id']}",
            json={"role": "owner"},
            headers=_auth(owner["token"]),
        )
        assert promoted.json()["member"]["role"] == "owner"
        assert client.patch(
            f"/org/members/{owner['caller'].user_id}",
            json={"role": "member"},
            headers=_auth(owner["token"]),
        ).status_code == 200


class TestRemoving:
    def test_their_session_stops_working_at_once(self, client, owner):
        invited = _invite(client, owner).json()["member"]
        token, _ = _sign_in("colleague@one.example.in")
        assert client.get("/auth/whoami", headers=_auth(token)).status_code == 200

        client.delete(f"/org/members/{invited['id']}", headers=_auth(owner["token"]))
        # Not at the end of the session's fortnight: auth_sessions cascades.
        assert client.get("/auth/whoami", headers=_auth(token)).status_code == 401

    def test_a_key_they_minted_keeps_working(self, client, owner):
        """Deliberate: a key belongs to the org, not to whoever typed it.

        A deploy should not start failing on somebody's last day. Revoking it
        is a separate, visible act. Recorded as a test so the choice is a
        choice rather than something nobody noticed.
        """
        invited = _invite(client, owner, role="owner").json()["member"]
        token, _ = _sign_in("colleague@one.example.in")
        _, caller = _sign_in("colleague@one.example.in")
        key, summary = auth.create_api_key(caller, label="their-ci")

        client.delete(f"/org/members/{invited['id']}", headers=_auth(owner["token"]))
        assert client.get("/auth/whoami", headers=_auth(key)).status_code == 200

    def test_what_they_dismissed_stays_dismissed(self, client, owner):
        """Ties milestone 14 to this one.

        `finding_state.ignored_by` is set null, so the judgement and its reason
        survive and only the name is lost. A finding must not come back as
        open because the person who reviewed it has left.
        """
        from app.findings import AuditResult, Finding as EngineFinding, fingerprint

        invited = _invite(client, owner).json()["member"]
        member_token, _ = _sign_in("colleague@one.example.in")

        with tenant_session(owner["org_id"]) as session:
            site = session.scalars(select(Site)).first()
            site_id = site.id
            host = site.origin.split("//")[-1]
            token = site.verify_token

            def lookup(name: str) -> list[str]:
                if name != host:
                    raise LookupError(name)
                return [verification.txt_record_value(token)]

            # Nothing is audited for a site whose ownership is unproven, so
            # the real verification path runs here rather than a backdoor.
            assert runner.verify_site(
                session, site_id, method="dns_txt", lookup=lookup
            ).ok
            url = f"{site.origin}/insights/a-note"
            fp = fingerprint("title-too-long", url, None)
            repository.persist_audit(
                session,
                site_id=site_id,
                result=AuditResult(
                    url=url,
                    final_url=url,
                    status_code=200,
                    findings=[
                        EngineFinding(
                            check_id="title-too-long",
                            severity="medium",
                            message="Long title.",
                            url=url,
                            evidence=None,
                            count=None,
                            is_heuristic=True,
                            source="engine",
                            fingerprint=fp,
                        )
                    ],
                    facts={},
                    checks_run=1,
                ),
                now=NOW,
            )

        assert client.post(
            f"/sites/{site_id}/findings/{fp}/ignore",
            json={"reason": "checked with compliance"},
            headers=_auth(member_token),
        ).status_code == 200

        client.delete(f"/org/members/{invited['id']}", headers=_auth(owner["token"]))

        with tenant_session(owner["org_id"]) as session:
            state = session.scalars(
                select(FindingState).where(FindingState.fingerprint == fp)
            ).first()
            assert state.status == "ignored"
            assert state.ignore_reason == "checked with compliance"
            assert state.ignored_by is None

    def test_somebody_who_is_not_here(self, client, owner):
        response = client.delete(
            f"/org/members/{uuid.uuid4()}", headers=_auth(owner["token"])
        )
        assert response.status_code == 404
        assert response.json()["detail"]["kind"] == "no_such_member"

    def test_a_malformed_id_is_not_a_crash(self, client, owner):
        response = client.delete("/org/members/not-a-uuid", headers=_auth(owner["token"]))
        assert response.status_code == 404


class TestTenancy:
    def test_another_orgs_member_cannot_be_removed(self, client, owner, other_tenant):
        with tenant_session(other_tenant.org_id) as session:
            stranger = session.scalars(select(User)).first()
            stranger_id = stranger.id

        response = client.delete(
            f"/org/members/{stranger_id}", headers=_auth(owner["token"])
        )
        assert response.status_code == 404

        _, caller = _sign_in("owner@two.example.in")
        assert caller.role == "owner"

    def test_another_orgs_member_cannot_be_demoted(self, client, owner, other_tenant):
        with tenant_session(other_tenant.org_id) as session:
            stranger_id = session.scalars(select(User)).first().id
        response = client.patch(
            f"/org/members/{stranger_id}",
            json={"role": "member"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 404

    def test_the_listing_is_this_org_only(self, client, owner, other_tenant):
        body = client.get("/org/members", headers=_auth(owner["token"])).json()
        assert [m["email"] for m in body["members"]] == ["owner@one.example.in"]
