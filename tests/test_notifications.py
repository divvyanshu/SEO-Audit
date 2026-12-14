"""Who gets which mail, and how somebody stops it.

Until invites existed, an org had exactly one user - the owner who signed up -
and `org_notification_recipients` returning every user was the same thing as
returning the owner. Milestone 15 made that false: adding a colleague enrolled
them in a weekly email they had not asked for and could not stop.

The split under test is between a report and a fact about the account:

* the weekly digest is reading material, so it is subscribable,
* ownership that no longer verifies and an allowance that has run out are the
  account not working. Those go to owners and cannot be turned off, because a
  member cannot fix DNS or change the plan, and an owner who muted them would
  be muting the one class of mail they cannot afford to miss.
"""

from __future__ import annotations

import datetime as dt

import pytest
from fastapi.testclient import TestClient

from app import auth, digest, provisioning, repository
from app.db import tenant_session
from app.main import app
from app.models import Site

NOW = dt.datetime(2026, 12, 14, 9, 0, tzinfo=dt.timezone.utc)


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
def client():
    return TestClient(app)


def _sign_in(email: str):
    request = auth.request_login(email, sender=Sender())
    return auth.exchange_login_token(request.code)


@pytest.fixture
def owner(tenant):
    token, caller = _sign_in("owner@one.example.in")
    return {"token": token, "caller": caller, "org_id": caller.org_id}


@pytest.fixture
def member(owner):
    auth.invite_member(owner["caller"], "member@one.example.in", role="member")
    token, caller = _sign_in("member@one.example.in")
    return {"token": token, "caller": caller}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _recipients(org_id, kind: str) -> list[str]:
    with tenant_session(org_id) as session:
        return repository.org_notification_recipients(session, kind=kind)


class TestTheDigestIsSubscribable:
    def test_a_new_member_starts_subscribed(self, client, owner, member):
        assert _recipients(owner["org_id"], "digest") == [
            "member@one.example.in",
            "owner@one.example.in",
        ]
        body = client.get("/me/notifications", headers=_auth(member["token"])).json()
        assert body["digest"] is True

    def test_they_can_turn_it_off(self, client, owner, member):
        response = client.patch(
            "/me/notifications", json={"digest": False}, headers=_auth(member["token"])
        )
        assert response.status_code == 200
        assert response.json()["digest"] is False
        assert _recipients(owner["org_id"], "digest") == ["owner@one.example.in"]

    def test_and_back_on(self, client, owner, member):
        client.patch(
            "/me/notifications", json={"digest": False}, headers=_auth(member["token"])
        )
        client.patch(
            "/me/notifications", json={"digest": True}, headers=_auth(member["token"])
        )
        assert "member@one.example.in" in _recipients(owner["org_id"], "digest")

    def test_an_owner_can_unsubscribe_too(self, client, owner, member):
        client.patch(
            "/me/notifications", json={"digest": False}, headers=_auth(owner["token"])
        )
        assert _recipients(owner["org_id"], "digest") == ["member@one.example.in"]

    def test_the_mail_says_how_to_stop_it(self, owner):
        with tenant_session(owner["org_id"]) as session:
            site = session.scalars(__import__("sqlalchemy").select(Site)).first()
            text = digest.render_text(
                digest.build_site_digest(session, site, now=NOW)
            )
        assert "turn them off under notifications" in text

    def test_a_key_has_no_inbox(self, client, owner):
        key, _ = auth.create_api_key(owner["caller"], label="ci")
        assert client.get(
            "/me/notifications", headers=_auth(key)
        ).status_code == 403
        assert client.patch(
            "/me/notifications", json={"digest": False}, headers=_auth(key)
        ).status_code == 403


class TestAccountMailIsNot:
    def test_it_goes_to_owners_only(self, client, owner, member):
        """A member cannot fix DNS or change the plan."""
        assert _recipients(owner["org_id"], "account") == ["owner@one.example.in"]

    def test_unsubscribing_does_not_mute_it(self, client, owner, member):
        client.patch(
            "/me/notifications", json={"digest": False}, headers=_auth(owner["token"])
        )
        assert _recipients(owner["org_id"], "account") == ["owner@one.example.in"]
        assert _recipients(owner["org_id"], "digest") == ["member@one.example.in"]

    def test_a_promoted_member_starts_getting_it(self, client, owner, member):
        members = client.get("/org/members", headers=_auth(owner["token"])).json()
        them = next(
            m for m in members["members"] if m["email"] == "member@one.example.in"
        )
        client.patch(
            f"/org/members/{them['id']}",
            json={"role": "owner"},
            headers=_auth(owner["token"]),
        )
        assert _recipients(owner["org_id"], "account") == [
            "member@one.example.in",
            "owner@one.example.in",
        ]

    def test_the_settings_say_so(self, client, member):
        body = client.get("/me/notifications", headers=_auth(member["token"])).json()
        assert body["account"] is True
        assert "cannot be turned off" in body["note"]


class TestTheKindIsNotOptional:
    def test_a_caller_must_say_which_mail(self, owner):
        """No default: the old signature returned everybody for everything."""
        with tenant_session(owner["org_id"]) as session:
            with pytest.raises(TypeError):
                repository.org_notification_recipients(session)

    def test_an_unknown_kind_is_refused(self, owner):
        with tenant_session(owner["org_id"]) as session:
            with pytest.raises(ValueError):
                repository.org_notification_recipients(session, kind="marketing")


class TestTenancy:
    def test_preferences_do_not_cross_orgs(self, client, owner, member):
        other = provisioning.provision_tenant(
            name="Tenant Two",
            owner_email="owner@two.example.in",
            plan="growth",
            origins=("https://two.example.in",),
            now=NOW,
        )
        client.patch(
            "/me/notifications", json={"digest": False}, headers=_auth(owner["token"])
        )
        assert _recipients(other.org_id, "digest") == ["owner@two.example.in"]
