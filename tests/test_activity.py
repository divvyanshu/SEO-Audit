"""What happened in an organisation, and who did it.

Three columns already answered "who" for one act each - `ignored_by`,
`decided_by`, `created_by` - and all three go null when the person leaves.
That is right for them and wrong as a record: the trail you need is precisely
the one covering somebody who has since been removed.

Two claims carry the milestone:

* a line is written in the same transaction as the act, so a rolled-back act
  leaves no line and a successful one cannot be missing its line;
* the actor survives the actor's row, because the address is copied in at the
  time rather than joined at read time.

The third is structural: `test_every_write_route_is_accounted_for` walks the
app's own route table, so a future mutating route cannot ship without somebody
deciding whether it belongs in the trail.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import activity, auth, provisioning, repository
from app.db import admin_session, tenant_session
from app.main import (
    RECORDED_READS,
    RECORDED_WRITES,
    UNRECORDED_WRITES,
    app,
)
from app.models import Activity, Site

NOW = dt.datetime(2026, 12, 15, 9, 0, tzinfo=dt.timezone.utc)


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
    with tenant_session(caller.org_id) as session:
        site = session.scalars(select(Site)).first()
        site_id = site.id
    return {
        "token": token,
        "caller": caller,
        "org_id": caller.org_id,
        "site_id": site_id,
    }


@pytest.fixture
def verified(owner):
    """The owner's site, ownership proven through the real path, with a finding.

    No backdoor into `authorise`: `persist_audit` refuses an unverified site,
    and a run cannot be requested for one either.
    """
    from app import runner, verification
    from app.findings import AuditResult, Finding as EngineFinding, fingerprint

    with tenant_session(owner["org_id"]) as session:
        site = session.get(Site, owner["site_id"])
        host = site.origin.split("//")[-1]
        token = site.verify_token

        def lookup(name: str) -> list[str]:
            if name != host:
                raise LookupError(name)
            return [verification.txt_record_value(token)]

        assert runner.verify_site(
            session, site.id, method="dns_txt", lookup=lookup
        ).ok
        url = f"{site.origin}/insights/a-note"
        fp = fingerprint("title-too-long", url, None)
        repository.persist_audit(
            session,
            site_id=site.id,
            result=AuditResult(
                url=url,
                final_url=url,
                status_code=200,
                findings=[
                    EngineFinding(
                        check_id="title-too-long",
                        severity="low",
                        message="Title is long.",
                        url=url,
                        evidence=None,
                        count=None,
                        is_heuristic=False,
                        source="engine",
                        fingerprint=fp,
                    )
                ],
                facts={},
                checks_run=1,
            ),
        )
    return {**owner, "fingerprint": fp}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _lines(org_id, **kw) -> list[Activity]:
    with tenant_session(org_id) as session:
        return activity.recent(session, **kw)


def _actions(org_id, **kw) -> list[str]:
    return [row.action for row in _lines(org_id, **kw)]


class TestTheTrailRecordsWhatHappened:
    def test_inviting_somebody_leaves_a_line(self, client, owner):
        client.post(
            "/org/members",
            json={"email": "member@one.example.in", "role": "member"},
            headers=_auth(owner["token"]),
        )
        line = _lines(owner["org_id"])[0]
        assert line.action == "member.invited"
        assert line.subject == "member@one.example.in"
        assert line.actor_label == "owner@one.example.in"
        assert line.actor_kind == "user"
        assert line.detail["role"] == "member"

    def test_retiring_a_site_leaves_a_line_naming_the_site(self, client, owner):
        client.post(
            f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"])
        )
        line = _lines(owner["org_id"])[0]
        assert line.action == "site.archived"
        assert line.site_id == owner["site_id"]
        assert line.site_origin == "https://one.example.in"

    def test_a_dismissal_records_its_reason(self, client, owner, verified):
        """The reason is the whole point of the line.

        Milestone 14 made a dismissal require one. Without a trail that reason
        lives on the finding's own row and is overwritten the next time
        somebody dismisses it again.
        """
        assert client.post(
            f"/sites/{verified['site_id']}/findings/{verified['fingerprint']}/ignore",
            json={"reason": "deliberate, the title carries the exchange code"},
            headers=_auth(owner["token"]),
        ).status_code == 200
        line = _lines(owner["org_id"], action="finding.ignored")[0]
        assert "exchange code" in line.detail["reason"]

    def test_the_newest_line_is_first(self, client, owner):
        client.post(
            f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"])
        )
        client.post(
            f"/sites/{owner['site_id']}/restore", headers=_auth(owner["token"])
        )
        assert _actions(owner["org_id"])[:2] == ["site.restored", "site.archived"]


class TestALineAndTheActAreOneTransaction:
    """The first claim: no line without the act, no act without the line."""

    def test_a_refused_act_leaves_no_line(self, client, owner):
        """A refusal is not something that happened.

        `record` takes the session the act is being performed in, so a route
        that raises after recording rolls the line back with everything else.
        Here the refusal comes from the duplicate-origin check, which fires
        before the insert - either way, nothing is written.
        """
        assert client.post(
            "/sites",
            json={"origin": "https://one.example.in"},
            headers=_auth(owner["token"]),
        ).status_code == 409
        assert _actions(owner["org_id"]) == []

    def test_a_line_rolled_back_with_its_act_is_gone(self, owner):
        """The same thing from the inside, with nothing else involved."""
        try:
            with tenant_session(owner["org_id"]) as session:
                activity.record(
                    session,
                    caller=owner["caller"],
                    action="site.archived",
                    subject="https://one.example.in",
                )
                raise RuntimeError("the act failed after the line was written")
        except RuntimeError:
            pass
        assert _actions(owner["org_id"]) == []

    def test_a_successful_act_cannot_be_missing_its_line(self, client, owner):
        """And the other way round, for every act a plain owner can perform."""
        token = _auth(owner["token"])
        client.post("/auth/api-keys", json={"label": "ci"}, headers=token)
        client.post(f"/sites/{owner['site_id']}/verification/rotate", headers=token)
        client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": "daily"},
            headers=token,
        )
        client.post(f"/sites/{owner['site_id']}/archive", headers=token)
        client.post(f"/sites/{owner['site_id']}/restore", headers=token)
        assert set(_actions(owner["org_id"])) == {
            "api_key.created",
            "site.verification_rotated",
            "site.schedule_changed",
            "site.archived",
            "site.restored",
        }


class TestTheActorOutlivesTheActor:
    def test_a_removed_member_is_still_named(self, client, owner, verified):
        """The line this table exists for.

        `actor_user_id` goes null with the user row, as every other `*_by`
        column does. `actor_label` does not, because it was copied in when the
        act happened - so "who dismissed this" survives the person leaving,
        which is exactly when somebody asks.
        """
        client.post(
            "/org/members",
            json={"email": "member@one.example.in", "role": "member"},
            headers=_auth(owner["token"]),
        )
        members = client.get("/org/members", headers=_auth(owner["token"])).json()
        them = next(
            m for m in members["members"] if m["email"] == "member@one.example.in"
        )
        member_token, _ = _sign_in("member@one.example.in")

        # Something only a person can do, and which any role may: reviewing
        # content is the job a member is for.
        assert client.post(
            f"/sites/{verified['site_id']}/findings/{verified['fingerprint']}/ignore",
            json={"reason": "deliberate, the title carries the exchange code"},
            headers=_auth(member_token),
        ).status_code == 200
        client.delete(
            f"/org/members/{them['id']}", headers=_auth(owner["token"])
        )

        dismissal = _lines(owner["org_id"], action="finding.ignored")[0]
        assert dismissal.actor_label == "member@one.example.in"
        assert dismissal.actor_user_id is None, "the row is gone, as it should be"
        assert "exchange code" in dismissal.detail["reason"]

        removal = _lines(owner["org_id"], action="member.removed")[0]
        assert removal.subject == "member@one.example.in"
        assert removal.actor_label == "owner@one.example.in"

    def test_an_api_key_is_named_by_its_label(self, client, owner, verified):
        """A key names an org and no person, and the line says so."""
        made = client.post(
            "/auth/api-keys", json={"label": "ci"}, headers=_auth(owner["token"])
        ).json()
        key_line = _lines(owner["org_id"], action="api_key.created")[0]
        assert key_line.subject == "ci"
        assert made["token"] not in str(key_line.detail), "never the secret"

        # Something a key may do. Dismissals and approvals are refused to one
        # on purpose - those name a person - so the act here is asking for a
        # run, which is exactly what a key is minted for.
        assert client.post(
            f"/sites/{verified['site_id']}/runs", headers=_auth(made["token"])
        ).status_code == 202
        acted = _lines(owner["org_id"], action="run.requested")[0]
        assert acted.actor_kind == "api_key"
        assert acted.actor_user_id is None
        assert "ci" in acted.actor_label


class TestNoCredentialIsEverWritten:
    def test_rotating_records_the_act_and_not_the_token(self, client, owner):
        before = client.get(
            f"/sites/{owner['site_id']}/verification", headers=_auth(owner["token"])
        ).json()
        client.post(
            f"/sites/{owner['site_id']}/verification/rotate",
            headers=_auth(owner["token"]),
        )
        after = client.get(
            f"/sites/{owner['site_id']}/verification", headers=_auth(owner["token"])
        ).json()

        line = _lines(owner["org_id"], action="site.verification_rotated")[0]
        written = f"{line.subject} {line.detail} {line.actor_label}"
        for token in (before.get("verify_token"), after.get("verify_token")):
            if token:
                assert token not in written

    def test_no_line_anywhere_holds_a_prefixed_credential(self, client, owner):
        """A blunt sweep: no stored text starts with a credential prefix."""
        client.post(
            "/auth/api-keys", json={"label": "ci"}, headers=_auth(owner["token"])
        )
        client.post(
            f"/sites/{owner['site_id']}/verification/rotate",
            headers=_auth(owner["token"]),
        )
        for row in _lines(owner["org_id"], limit=200):
            blob = f"{row.subject or ''} {row.detail} {row.actor_label}"
            for prefix in auth.PREFIXES:
                assert prefix not in blob


class TestTheVocabularyIsClosed:
    def test_an_unknown_action_is_refused(self, owner):
        with tenant_session(owner["org_id"]) as session:
            with pytest.raises(activity.UnknownAction):
                activity.record(
                    session, caller=owner["caller"], action="site.yeeted"
                )

    def test_every_action_says_what_it_means(self):
        for action, means in activity.ACTIONS.items():
            assert means and not means.startswith(action)

    def test_filtering_by_an_unknown_action_is_422_not_empty(self, client, owner):
        response = client.get(
            "/org/activity?action=site.yeeted", headers=_auth(owner["token"])
        )
        assert response.status_code == 422
        assert "site.archived" in response.json()["detail"]["actions"]


class TestEveryWriteIsAccountedFor:
    def _writes(self) -> set[str]:
        return {
            f"{sorted(r.methods - {'HEAD', 'OPTIONS'})[0]} {r.path}"
            for r in app.routes
            if hasattr(r, "methods") and (r.methods & {"POST", "PATCH", "PUT", "DELETE"})
        }

    def test_every_write_route_is_accounted_for(self):
        """The structural claim.

        A new mutating route either records something or is listed with a
        reason why not. Neither is onerous; discovering six months later that
        a whole surface left no trail is.
        """
        undeclared = self._writes() - set(RECORDED_WRITES) - set(UNRECORDED_WRITES)
        assert not undeclared, f"these routes declare nothing: {sorted(undeclared)}"

    def test_the_maps_name_real_routes(self):
        """The other direction: a deleted route must not linger in the map.

        Compared against every route rather than only the writes, because
        `GET /oauth/google/callback` is a write wearing a GET - it stores
        tokens - and is listed deliberately.
        """
        paths = {
            f"{m} {r.path}"
            for r in app.routes
            if hasattr(r, "methods")
            for m in r.methods - {"HEAD", "OPTIONS"}
        }
        stale = (
            set(RECORDED_WRITES) | set(RECORDED_READS) | set(UNRECORDED_WRITES)
        ) - paths
        assert not stale, f"these map entries name no route: {sorted(stale)}"

    def test_the_declared_actions_are_the_whole_vocabulary(self):
        """Every action belongs to a route, and every route's action exists.

        `RECORDED_READS` is the second half: milestone 18 added a read worth
        recording - who took a copy of everything - and a read that records is
        a thing the maps have to be able to say, or the next one goes
        undeclared.
        """
        declared = set(RECORDED_WRITES.values()) | set(RECORDED_READS.values())
        assert declared == set(activity.ACTIONS)

    def test_the_reasons_for_not_recording_are_written_down(self):
        for route, why in UNRECORDED_WRITES.items():
            assert why.strip(), route


class TestTenancy:
    def test_the_trail_does_not_cross_orgs(self, client, owner):
        other = provisioning.provision_tenant(
            name="Tenant Two",
            owner_email="owner@two.example.in",
            plan="growth",
            origins=("https://two.example.in",),
            now=NOW,
        )
        client.post(
            f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"])
        )
        assert _actions(owner["org_id"]) == ["site.archived"]
        assert _actions(other.org_id) == []

    def test_a_member_may_read_it(self, client, owner):
        """A record nobody can read is decoration."""
        client.post(
            "/org/members",
            json={"email": "member@one.example.in", "role": "member"},
            headers=_auth(owner["token"]),
        )
        member_token, _ = _sign_in("member@one.example.in")
        body = client.get("/org/activity", headers=_auth(member_token)).json()
        assert body["activity"][0]["action"] == "member.invited"
        assert body["activity"][0]["means"] == "invited somebody to the organisation"

    def test_an_unscoped_session_cannot_write_a_line(self):
        """Fail closed and loud, as everywhere else in the tenancy rules."""
        from app.db import TenancyError

        with admin_session() as session:
            with pytest.raises(TenancyError):
                activity.record(session, caller=None, action="run.requested")
