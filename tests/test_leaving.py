"""Taking your data out, and closing the account.

A customer who cannot get their data out is a customer who stayed because
leaving was hard. Two acts, deliberately separate:

* `GET /org/export` - everything, read through `tenant_session` so RLS is what
  guarantees it holds one tenant's rows, and with every credential withheld. A
  credential is a key to a door you are leaving.
* `POST /org/close` - stops everything and keeps the rows. Closing is not
  deleting: the export still works afterwards and an operator can undo it.
  `provisioning.purge_org` is the separate, irreversible act, and it refuses to
  run on an account that has not been closed first.

The structural claim is `test_every_column_is_exported_or_withheld`: a column
added later cannot default into the document, which is how a secret would get
in, nor default out of it, which is how somebody's data would quietly stop
being theirs.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import activity, auth, export, provisioning, repository
from app.db import admin_session, tenant_session
from app.main import CLOSED_ACCOUNT_MAY, app
from app.models import ApiKey, Org, Site

NOW = dt.datetime(2026, 12, 16, 9, 0, tzinfo=dt.timezone.utc)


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
        site_id = session.scalars(select(Site)).first().id
    return {
        "token": token,
        "caller": caller,
        "org_id": caller.org_id,
        "site_id": site_id,
        "name": "Tenant One",
    }


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class TestTheExportIsComplete:
    def test_it_holds_every_table(self, client, owner):
        body = client.get("/org/export", headers=_auth(owner["token"])).json()
        assert body["format_version"] == export.FORMAT_VERSION
        for name in export.TABLES:
            assert name in body, name
        assert body["organisation"]["name"] == "Tenant One"
        assert [s["origin"] for s in body["sites"]] == ["https://one.example.in"]

    def test_it_is_json(self, client, owner):
        """Not "mostly json": a document somebody has to repair is not an export."""
        body = client.get("/org/export", headers=_auth(owner["token"])).json()
        assert json.loads(json.dumps(body)) == body

    def test_it_says_what_it_left_out(self, client, owner):
        body = client.get("/org/export", headers=_auth(owner["token"])).json()
        assert "sites.verify_token" in body["withheld"]
        assert "auth_sessions" in body["not_exported"]
        for reason in list(body["withheld"].values()) + list(
            body["not_exported"].values()
        ):
            assert reason.strip()

    def test_every_column_is_exported_or_withheld(self):
        """The structural claim.

        A column added later is either in the document or listed with a reason.
        Defaulting in is how a secret gets exported; defaulting out is how
        somebody's data quietly stops being theirs.
        """
        missing = []
        for label, (model, columns) in export.TABLES.items():
            table = model.__tablename__
            for column in (c.name for c in model.__table__.columns):
                if column in columns:
                    continue
                if column in export.WITHHELD:
                    continue
                if f"{table}.{column}" in export.WITHHELD:
                    continue
                missing.append(f"{table}.{column}")
        assert not missing, f"neither exported nor withheld: {sorted(missing)}"

    def test_every_tenant_table_is_accounted_for(self):
        from app.models import TENANT_TABLES

        exported = {model.__tablename__ for model, _ in export.TABLES.values()}
        unaccounted = set(TENANT_TABLES) - exported - set(export.UNEXPORTED_TABLES)
        assert not unaccounted, f"not in the export and not excluded: {unaccounted}"

    def test_an_unknown_type_raises_rather_than_stringifying(self):
        class Opaque:
            pass

        with pytest.raises(TypeError):
            export._plain(Opaque())


class TestNoCredentialLeavesWithThem:
    def test_the_verification_token_is_not_in_it(self, client, owner):
        with tenant_session(owner["org_id"]) as session:
            token = session.get(Site, owner["site_id"]).verify_token
        body = client.get("/org/export", headers=_auth(owner["token"])).json()
        assert token not in json.dumps(body)

    def test_a_key_appears_by_label_and_not_by_hash(self, client, owner):
        made = client.post(
            "/auth/api-keys", json={"label": "ci"}, headers=_auth(owner["token"])
        ).json()
        with tenant_session(owner["org_id"]) as session:
            digest = session.scalars(select(ApiKey)).first().secret_hash

        body = client.get("/org/export", headers=_auth(owner["token"])).json()
        blob = json.dumps(body)
        assert "ci" in blob, "that the key existed is theirs to keep"
        assert digest not in blob
        assert made["token"] not in blob

    def test_no_prefixed_credential_appears_anywhere(self, client, owner):
        """A blunt sweep over the whole document, like the activity one."""
        client.post(
            "/auth/api-keys", json={"label": "ci"}, headers=_auth(owner["token"])
        )
        body = client.get("/org/export", headers=_auth(owner["token"])).json()
        # Over the data, not over the document's own explanation of what it
        # withheld - that section names a withheld column called `key_id`,
        # which is the export being honest rather than a leak.
        data = {
            k: v
            for k, v in body.items()
            if k not in ("withheld", "not_exported")
        }
        blob = json.dumps(data)
        # With the separator: the prefixes are three letters each ("ses",
        # "key") and occur inside ordinary English. A real credential always
        # carries its "prefix_id.secret" shape, so that is what to look for -
        # the first draft swept for the bare prefix and tripped on the word
        # "accesses" in a scope string.
        for prefix in auth.PREFIXES:
            assert f"{prefix}_" not in blob


class TestWhoMayExport:
    def test_a_member_may_not(self, client, owner):
        """Every colleague's address, and every reason anybody wrote."""
        auth.invite_member(owner["caller"], "member@one.example.in", role="member")
        member_token, _ = _sign_in("member@one.example.in")
        assert client.get(
            "/org/export", headers=_auth(member_token)
        ).status_code == 403

    def test_an_api_key_may_not(self, client, owner):
        made = client.post(
            "/auth/api-keys", json={"label": "ci"}, headers=_auth(owner["token"])
        ).json()
        assert client.get(
            "/org/export", headers=_auth(made["token"])
        ).status_code == 403

    def test_the_export_is_recorded(self, client, owner):
        client.get("/org/export", headers=_auth(owner["token"]))
        with tenant_session(owner["org_id"]) as session:
            lines = activity.recent(session, action="org.exported")
        assert len(lines) == 1
        assert lines[0].actor_label == "owner@one.example.in"


class TestTenancy:
    def test_an_export_holds_one_tenant(self, client, owner):
        """RLS is the guarantee, not this module's care.

        `export_org` runs no `where org_id = ...` on purpose: writing one would
        turn a tenancy guarantee into something a function remembers to do.
        """
        provisioning.provision_tenant(
            name="Tenant Two",
            owner_email="owner@two.example.in",
            plan="growth",
            origins=("https://two.example.in",),
            now=NOW,
        )
        blob = json.dumps(
            client.get("/org/export", headers=_auth(owner["token"])).json()
        )
        assert "two.example.in" not in blob
        assert "Tenant Two" not in blob


class TestClosing:
    def test_it_needs_the_name_typed(self, client, owner):
        response = client.post(
            "/org/close", json={"confirm": "tenant one"}, headers=_auth(owner["token"])
        )
        assert response.status_code == 409
        with tenant_session(owner["org_id"]) as session:
            assert not session.scalars(select(Org)).first().is_closed

    def test_closing_stops_everything(self, client, owner):
        client.post(
            "/auth/api-keys", json={"label": "ci"}, headers=_auth(owner["token"])
        )
        response = client.post(
            "/org/close",
            json={"confirm": "Tenant One", "reason": "moving in-house"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 200
        assert response.json()["sites_archived"] == 1
        assert response.json()["keys_revoked"] == 1

        with tenant_session(owner["org_id"]) as session:
            assert session.scalars(select(Org)).first().is_closed
            assert all(s.is_archived for s in session.scalars(select(Site)).all())
            assert all(
                k.revoked_at is not None
                for k in session.scalars(select(ApiKey)).all()
            )

    def test_a_closed_account_cannot_be_acted_on(self, client, owner):
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        response = client.post(
            "/sites",
            json={"origin": "https://three.example.in"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 403
        assert response.json()["detail"]["kind"] == "account_closed"

    def test_but_the_export_still_works(self, client, owner):
        """The point of closing rather than deleting.

        A closure that locked somebody out of their own export would make
        "export first" advice you had to follow perfectly, on the first try,
        with no second chance.
        """
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        body = client.get("/org/export", headers=_auth(owner["token"]))
        assert body.status_code == 200
        assert body.json()["organisation"]["closed_at"]

    def test_everything_the_allowlist_names_still_answers(self, client, owner):
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        for route in CLOSED_ACCOUNT_MAY:
            method, path = route.split(" ", 1)
            assert method == "GET", "only reads belong on this list"
            assert client.get(
                path, headers=_auth(owner["token"])
            ).status_code == 200, route

    def test_closing_twice_is_refused(self, client, owner):
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        # The second attempt cannot even reach the route: the account is shut.
        assert client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        ).status_code == 403

    def test_a_member_may_not_close_the_account(self, client, owner):
        auth.invite_member(owner["caller"], "member@one.example.in", role="member")
        member_token, _ = _sign_in("member@one.example.in")
        assert client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(member_token)
        ).status_code == 403

    def test_closing_is_recorded_with_its_reason(self, client, owner):
        client.post(
            "/org/close",
            json={"confirm": "Tenant One", "reason": "moving in-house"},
            headers=_auth(owner["token"]),
        )
        with tenant_session(owner["org_id"]) as session:
            line = activity.recent(session, action="org.closed")[0]
        assert line.detail["reason"] == "moving in-house"
        assert line.actor_label == "owner@one.example.in"


class TestPurgingIsSomethingElse:
    def test_an_open_account_cannot_be_purged(self, owner):
        """Closing is the customer's act and comes first."""
        with pytest.raises(provisioning.NotPurgeable):
            provisioning.purge_org(owner["org_id"], confirm="Tenant One")
        with admin_session() as session:
            assert session.get(Org, owner["org_id"]) is not None

    def test_a_closed_account_needs_its_name_too(self, client, owner):
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        with pytest.raises(provisioning.NotPurgeable):
            provisioning.purge_org(owner["org_id"], confirm="whatever")
        with admin_session() as session:
            assert session.get(Org, owner["org_id"]) is not None

    def test_purging_destroys_it(self, client, owner):
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        result = provisioning.purge_org(owner["org_id"], confirm="Tenant One")
        assert result["name"] == "Tenant One"
        assert result["deleted"]["sites"] == 1
        with admin_session() as session:
            assert session.get(Org, owner["org_id"]) is None

    def test_the_children_go_with_it(self, client, owner):
        """Through the CASCADEs, which is why they were declared that way."""
        client.post(
            "/auth/api-keys", json={"label": "ci"}, headers=_auth(owner["token"])
        )
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        provisioning.purge_org(owner["org_id"], confirm="Tenant One")
        with admin_session() as session:
            for model in (Site, ApiKey):
                left = session.scalars(
                    select(model).where(model.org_id == owner["org_id"])
                ).all()
                assert not left, model.__tablename__

    def test_another_tenant_is_untouched(self, client, owner):
        other = provisioning.provision_tenant(
            name="Tenant Two",
            owner_email="owner@two.example.in",
            plan="growth",
            origins=("https://two.example.in",),
            now=NOW,
        )
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        provisioning.purge_org(owner["org_id"], confirm="Tenant One")
        with admin_session() as session:
            assert session.get(Org, other.org_id) is not None
        with tenant_session(other.org_id) as session:
            assert len(session.scalars(select(Site)).all()) == 1

    def test_the_cli_refuses_without_a_confirmation(self, client, owner, capsys):
        client.post(
            "/org/close", json={"confirm": "Tenant One"}, headers=_auth(owner["token"])
        )
        assert provisioning.main(["--purge", str(owner["org_id"])]) == 2
        assert "error:" in capsys.readouterr().err
        with admin_session() as session:
            assert session.get(Org, owner["org_id"]) is not None
