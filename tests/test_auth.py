"""Who is calling, and what each kind of caller may do.

The claims under test are the ones that would otherwise be true only by
habit:

* a failed authentication says one thing, whatever went wrong,
* what is stored is a hash, so the code in the mailbox exists nowhere else,
* a code is spent once,
* an API key names an org and can therefore never be recorded as approving a
  diff,
* a credential reaches exactly one tenant's rows, and a cross-tenant id gets
  the same answer as an id that does not exist.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sqlalchemy import select

from app import auth, email as email_module, provisioning, repository
from app.db import admin_session, tenant_session
from app.main import app
from app.models import ApiKey, AuthSession, LoginToken, User

# A fixed moment, for everything that asserts on a lifetime.
#
# Credentials minted at this moment must NOT be presented through a route: a
# route reads the real clock, there is no seam to inject one, and the sign-in
# TTL is fifteen minutes - so such a test passes for fifteen minutes and then
# fails forever. One did. Anything that goes through `client` therefore mints
# at the real clock (`_sign_in` with no `now`), and the handful of tests that
# assert on an expiry mint their own pinned credential instead.
NOW = dt.datetime(2026, 12, 11, 9, 0, tzinfo=dt.timezone.utc)
APP_DIR = Path(__file__).resolve().parent.parent / "app"


class Sender:
    def __init__(self):
        self.sent: list[dict] = []

    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        self.sent.append(
            {"to": list(to), "subject": subject, "text": text, "key": idempotency_key}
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


def _sign_in(
    email: str, *, now: dt.datetime | None = None
) -> tuple[str, auth.Caller]:
    """Request a code and spend it, the way a customer would.

    Real clock by default, so the session it returns is still valid when a
    route checks it. Pass `now` only when the test asserts on a lifetime.
    """
    sender = Sender()
    request = auth.request_login(email, now=now, sender=sender)
    assert request.issued and request.code
    return auth.exchange_login_token(request.code, now=now)


@pytest.fixture
def signed_in(tenant):
    token, caller = _sign_in("owner@one.example.in")
    return {"tenant": tenant, "token": token, "caller": caller}


@pytest.fixture
def client():
    return TestClient(app)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Token mechanics
# ---------------------------------------------------------------------------


class TestTokens:
    @pytest.mark.parametrize("prefix", auth.PREFIXES)
    def test_a_token_carries_its_kind_and_its_id(self, prefix):
        token, credential_id, secret_hash = auth.new_credential(prefix)
        assert token.startswith(f"{prefix}_")
        assert auth.split_token(token)[:2] == (prefix, credential_id)
        assert len(secret_hash) == 64

    def test_the_secret_is_never_the_hash(self):
        token, _, secret_hash = auth.new_credential("ses")
        _, _, secret = auth.split_token(token)
        assert secret not in secret_hash
        assert auth.hash_secret(secret) == secret_hash

    def test_two_credentials_are_never_the_same(self):
        tokens = {auth.new_credential("ses")[0] for _ in range(50)}
        assert len(tokens) == 50

    def test_a_bearer_prefix_is_accepted(self):
        token, credential_id, _ = auth.new_credential("key")
        assert auth.split_token(f"Bearer {token}")[1] == credential_id
        assert auth.split_token(f"bearer  {token} ")[1] == credential_id

    @pytest.mark.parametrize(
        "bad",
        ["", "   ", "nope", "ses_abc", "ses_.secret", "ses_abc.", "xyz_a.b", "._."],
    )
    def test_anything_malformed_is_one_error(self, bad):
        with pytest.raises(auth.InvalidCredential):
            auth.split_token(bad)

    def test_the_prefix_says_which_table_to_look_in(self):
        """So an unknown token is one lookup, not several chances to leak.

        This counted the prefixes before, which was a proxy for the real
        claim and broke the moment a fourth was added for signup. What
        matters is not how many there are but that each one names exactly
        one place to look - so adding a prefix without a home fails here,
        which is the mistake worth catching.
        """
        homes = {
            auth.PREFIX_LOGIN: "login_tokens",
            auth.PREFIX_SESSION: "auth_sessions",
            auth.PREFIX_KEY: "api_keys",
            auth.PREFIX_SIGNUP: "pending_signups",
        }
        assert set(homes) == set(auth.PREFIXES), "a prefix has nowhere to look"
        assert len(set(auth.PREFIXES)) == len(auth.PREFIXES), "a prefix is reused"
        assert len(set(homes.values())) == len(homes), "two prefixes share a table"

        from app.models import Base

        for table in homes.values():
            assert table in Base.metadata.tables, table

    def test_a_sign_in_code_lives_shorter_than_a_session(self):
        assert auth.LOGIN_TOKEN_TTL < auth.SESSION_TTL

    def test_there_is_no_password_anywhere(self):
        """No password means no reset flow, no KDF to misconfigure, nothing to
        brute-force.

        Checked by what the code imports and what the schema stores, not by
        looking for the words: `app/models.py` discusses argon2 in a comment
        explaining why it is the wrong tool for a 256-bit random token, and a
        test that failed on the explanation would be a test of prose.
        """
        import re

        from app.models import Base

        banned = re.compile(
            r"^\s*(?:import|from)\s+(argon2|bcrypt|passlib|hashlib\.scrypt)",
            re.MULTILINE,
        )
        offenders = [
            path.name
            for path in APP_DIR.rglob("*.py")
            if banned.search(path.read_text(encoding="utf-8"))
        ]
        assert offenders == []

        columns = [
            f"{table.name}.{column.name}"
            for table in Base.metadata.tables.values()
            for column in table.c
            if "password" in column.name or "passwd" in column.name
        ]
        assert columns == []


class TestOneErrorForEveryCause:
    def test_the_message_does_not_say_what_went_wrong(self):
        causes = [
            auth.InvalidCredential("no such session, or wrong secret"),
            auth.InvalidCredential("session expired"),
            auth.InvalidCredential("code already used"),
            auth.InvalidCredential("key revoked"),
        ]
        assert len({str(exc) for exc in causes}) == 1

    def test_the_reason_survives_for_our_own_logs(self):
        exc = auth.InvalidCredential("session expired")
        assert exc.reason == "session expired"
        assert "expired" not in str(exc).replace("invalid or expired credential", "")


# ---------------------------------------------------------------------------
# Signing in
# ---------------------------------------------------------------------------


class TestRequestingACode:
    def test_an_unknown_address_gets_no_token_and_no_email(self, tenant):
        sender = Sender()
        request = auth.request_login("nobody@elsewhere.example.in", sender=sender, now=NOW)
        assert request.issued is False
        assert request.code is None
        assert sender.sent == []
        with admin_session() as session:
            assert session.query(LoginToken).count() == 0

    @pytest.mark.parametrize("bad", ["", "   ", "not-an-address"])
    def test_something_that_is_not_an_address_is_refused_quietly(self, tenant, bad):
        assert auth.request_login(bad, now=NOW).issued is False

    def test_a_known_address_gets_a_code_by_email(self, tenant):
        sender = Sender()
        request = auth.request_login("owner@one.example.in", sender=sender, now=NOW)
        assert request.issued
        assert len(sender.sent) == 1
        message = sender.sent[0]
        assert message["to"] == ["owner@one.example.in"]
        assert request.code in message["text"]
        assert "15 minutes" in message["text"]
        # Says plainly that an unexpected code means nothing has happened.
        assert "did not ask for this" in message["text"]

    def test_the_address_is_normalised_before_it_is_looked_up(self, tenant):
        assert auth.request_login("  Owner@One.Example.IN ", now=NOW).issued

    def test_what_is_stored_is_a_hash_and_not_the_code(self, tenant):
        request = auth.request_login("owner@one.example.in", now=NOW)
        _, credential_id, secret = auth.split_token(request.code)
        with admin_session() as session:
            row = session.get(LoginToken, credential_id)
            assert row.secret_hash == auth.hash_secret(secret)
            assert secret not in row.secret_hash
            # The code exists in the mailbox and nowhere else.
            assert session.query(LoginToken).filter_by(secret_hash=secret).count() == 0

    def test_the_token_is_tied_to_the_users_own_org(self, tenant):
        auth.request_login("owner@one.example.in", now=NOW)
        with tenant_session(tenant.org_id) as session:
            row = session.query(LoginToken).one()
            assert row.org_id == tenant.org_id
            assert row.requested_for == "owner@one.example.in"

    def test_a_burst_for_one_address_is_refused(self, tenant):
        for _ in range(auth.LOGIN_BURST):
            auth.request_login("owner@one.example.in", now=NOW)
        with pytest.raises(auth.RateLimited):
            auth.request_login("owner@one.example.in", now=NOW)

    def test_a_code_minted_now_is_accepted_now(self, tenant):
        """The real-clock path, which is the one the routes take."""
        request = auth.request_login("owner@one.example.in")
        token, caller = auth.exchange_login_token(request.code)
        assert auth.authenticate(token).user_id == caller.user_id

    def test_a_spent_code_does_not_count_against_the_burst(self, tenant):
        for _ in range(auth.LOGIN_BURST):
            request = auth.request_login("owner@one.example.in", now=NOW)
            auth.exchange_login_token(request.code, now=NOW)
        assert auth.request_login("owner@one.example.in", now=NOW).issued

    def test_the_window_lets_an_address_try_again_later(self, tenant):
        for _ in range(auth.LOGIN_BURST):
            auth.request_login("owner@one.example.in", now=NOW)
        later = NOW + auth.LOGIN_BURST_WINDOW + dt.timedelta(minutes=1)
        assert auth.request_login("owner@one.example.in", now=later).issued

    def test_one_code_gets_one_idempotency_key(self, tenant):
        sender = Sender()
        request = auth.request_login("owner@one.example.in", sender=sender, now=NOW)
        _, credential_id, _ = auth.split_token(request.code)
        assert sender.sent[0]["key"] == f"login:{credential_id}"


class TestSpendingACode:
    def test_it_returns_a_session_that_names_the_person(self, tenant):
        token, caller = _sign_in("owner@one.example.in", now=NOW)
        assert token.startswith("ses_")
        assert caller.org_id == tenant.org_id
        assert caller.user_id == tenant.owner_id
        assert caller.email == "owner@one.example.in"
        assert caller.role == "owner"
        assert caller.names_a_user
        assert caller.expires_at == NOW + auth.SESSION_TTL

    def test_a_code_works_once(self, tenant):
        request = auth.request_login("owner@one.example.in", now=NOW)
        auth.exchange_login_token(request.code, now=NOW)
        with pytest.raises(auth.InvalidCredential) as exc:
            auth.exchange_login_token(request.code, now=NOW)
        assert exc.value.reason == "code already used"

    def test_an_expired_code_is_refused(self, tenant):
        request = auth.request_login("owner@one.example.in", now=NOW)
        too_late = NOW + auth.LOGIN_TOKEN_TTL + dt.timedelta(seconds=1)
        with pytest.raises(auth.InvalidCredential):
            auth.exchange_login_token(request.code, now=too_late)

    def test_the_right_id_with_the_wrong_secret_is_refused(self, tenant):
        request = auth.request_login("owner@one.example.in", now=NOW)
        _, credential_id, _ = auth.split_token(request.code)
        with pytest.raises(auth.InvalidCredential):
            auth.exchange_login_token(f"lgn_{credential_id}.guessed", now=NOW)

    def test_a_session_token_is_not_a_code(self, signed_in):
        with pytest.raises(auth.InvalidCredential):
            auth.exchange_login_token(signed_in["token"], now=NOW)

    def test_an_unknown_code_is_refused(self, tenant):
        with pytest.raises(auth.InvalidCredential):
            auth.exchange_login_token("lgn_abcdef012345.nope", now=NOW)


# ---------------------------------------------------------------------------
# Presenting a credential
# ---------------------------------------------------------------------------


class TestAuthenticating:
    def test_a_session_token_resolves_to_its_person(self, signed_in):
        caller = auth.authenticate(signed_in["token"], now=NOW)
        assert caller.user_id == signed_in["caller"].user_id
        assert caller.kind == "session"

    def test_it_stamps_when_the_credential_was_last_used(self, signed_in):
        later = NOW + dt.timedelta(hours=3)
        auth.authenticate(signed_in["token"], now=later)
        with admin_session() as session:
            row = session.get(AuthSession, signed_in["caller"].credential_id)
            assert row.last_seen_at is not None

    def test_a_sign_in_code_is_not_an_api_credential(self, tenant):
        request = auth.request_login("owner@one.example.in", now=NOW)
        with pytest.raises(auth.InvalidCredential):
            auth.authenticate(request.code, now=NOW)

    def test_a_revoked_session_is_refused(self, signed_in):
        assert auth.revoke_session(signed_in["caller"], now=NOW)
        with pytest.raises(auth.InvalidCredential) as exc:
            auth.authenticate(signed_in["token"], now=NOW)
        assert exc.value.reason == "session revoked"

    def test_revoking_twice_is_not_an_error_and_not_a_lie(self, signed_in):
        assert auth.revoke_session(signed_in["caller"], now=NOW) is True
        assert auth.revoke_session(signed_in["caller"], now=NOW) is False

    def test_an_expired_session_is_refused(self, tenant):
        token, _ = _sign_in("owner@one.example.in", now=NOW)
        too_late = NOW + auth.SESSION_TTL + dt.timedelta(seconds=1)
        with pytest.raises(auth.InvalidCredential):
            auth.authenticate(token, now=too_late)

    def test_a_session_is_never_silently_extended(self, tenant):
        """Using it does not buy more time; that is what an expiry is for."""
        token, caller = _sign_in("owner@one.example.in", now=NOW)
        auth.authenticate(token, now=NOW + dt.timedelta(days=13))
        with admin_session() as session:
            row = session.get(AuthSession, caller.credential_id)
            assert row.expires_at.replace(tzinfo=dt.timezone.utc) == NOW + auth.SESSION_TTL

    def test_a_deleted_person_has_no_session(self, signed_in):
        with admin_session() as session:
            session.delete(session.get(User, signed_in["caller"].user_id))
        with pytest.raises(auth.InvalidCredential):
            auth.authenticate(signed_in["token"], now=NOW)

    def test_signing_out_everywhere(self, tenant):
        tokens = [_sign_in("owner@one.example.in")[0] for _ in range(3)]
        assert auth.revoke_all_sessions(tenant.org_id, tenant.owner_id, now=NOW) == 3
        for token in tokens:
            with pytest.raises(auth.InvalidCredential):
                auth.authenticate(token, now=NOW)


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------


class TestApiKeys:
    def test_an_owner_can_mint_one_and_sees_the_secret_once(self, signed_in):
        token, summary = auth.create_api_key(
            signed_in["caller"], label="nightly export", now=NOW
        )
        assert token.startswith("key_")
        assert summary["label"] == "nightly export"
        assert "secret" not in summary and "secret_hash" not in summary
        listed = auth.list_api_keys(signed_in["caller"])
        assert [row["id"] for row in listed] == [summary["id"]]
        assert all("secret" not in key for row in listed for key in row)

    def test_what_is_stored_is_a_hash(self, signed_in):
        token, summary = auth.create_api_key(signed_in["caller"], now=NOW)
        _, credential_id, secret = auth.split_token(token)
        with admin_session() as session:
            row = session.get(ApiKey, credential_id)
            assert row.secret_hash == auth.hash_secret(secret)
            assert secret not in row.secret_hash

    def test_it_records_who_minted_it(self, signed_in):
        _, summary = auth.create_api_key(signed_in["caller"], now=NOW)
        assert summary["created_by"] == str(signed_in["caller"].user_id)

    def test_a_key_names_an_org_and_no_person(self, signed_in):
        token, _ = auth.create_api_key(signed_in["caller"], now=NOW)
        caller = auth.authenticate(token, now=NOW)
        assert caller.kind == "api_key"
        assert caller.org_id == signed_in["caller"].org_id
        assert caller.user_id is None
        assert caller.names_a_user is False
        assert ApiKey.__table__.c.keys().count("user_id") == 0

    def test_a_key_cannot_mint_another_key(self, signed_in):
        """A self-renewing credential outlives the person who created it."""
        token, _ = auth.create_api_key(signed_in["caller"], now=NOW)
        key_caller = auth.authenticate(token, now=NOW)
        with pytest.raises(auth.NotPermitted):
            auth.create_api_key(key_caller, now=NOW)
        with pytest.raises(auth.NotPermitted):
            auth.revoke_api_key(key_caller, "whatever", now=NOW)

    def test_a_member_cannot_mint_one(self, signed_in):
        caller = signed_in["caller"]
        member = auth.Caller(
            org_id=caller.org_id,
            kind="session",
            credential_id="whatever",
            user_id=caller.user_id,
            email="member@one.example.in",
            role="member",
        )
        with pytest.raises(auth.NotPermitted) as exc:
            auth.create_api_key(member, now=NOW)
        assert "owner" in str(exc.value)

    def test_a_revoked_key_is_refused(self, signed_in):
        token, summary = auth.create_api_key(signed_in["caller"], now=NOW)
        assert auth.revoke_api_key(signed_in["caller"], summary["id"], now=NOW)
        with pytest.raises(auth.InvalidCredential):
            auth.authenticate(token, now=NOW)
        assert auth.revoke_api_key(signed_in["caller"], summary["id"], now=NOW) is False

    def test_an_expired_key_is_refused(self, signed_in):
        token, _ = auth.create_api_key(
            signed_in["caller"], expires_at=NOW + dt.timedelta(days=1), now=NOW
        )
        assert auth.authenticate(token, now=NOW).kind == "api_key"
        with pytest.raises(auth.InvalidCredential):
            auth.authenticate(token, now=NOW + dt.timedelta(days=2))

    def test_a_key_with_no_expiry_keeps_working(self, signed_in):
        token, _ = auth.create_api_key(signed_in["caller"], now=NOW)
        assert auth.authenticate(token, now=NOW + dt.timedelta(days=400))


class TestTenancy:
    def test_a_credential_reaches_exactly_one_org(self, other_tenant):
        _, one = _sign_in("owner@one.example.in")
        _, two = _sign_in("owner@two.example.in")
        assert one.org_id != two.org_id
        assert auth.list_api_keys(one) == []
        key_token, summary = auth.create_api_key(one, now=NOW)
        assert [row["id"] for row in auth.list_api_keys(one)] == [summary["id"]]
        # Tenant two cannot see it, and cannot revoke it by id either.
        assert auth.list_api_keys(two) == []
        assert auth.revoke_api_key(two, summary["id"], now=NOW) is False
        # Still live for its own org, so nothing was quietly revoked.
        assert auth.authenticate(key_token, now=NOW).org_id == one.org_id

    def test_each_orgs_sessions_are_its_own(self, other_tenant):
        _, one = _sign_in("owner@one.example.in")
        _, two = _sign_in("owner@two.example.in")
        assert auth.revoke_all_sessions(two.org_id, one.user_id, now=NOW) == 0
        assert auth.revoke_all_sessions(one.org_id, one.user_id, now=NOW) == 1


class TestSweeping:
    def test_it_removes_spent_and_expired_credentials(self, tenant):
        request = auth.request_login("owner@one.example.in", now=NOW)
        auth.exchange_login_token(request.code, now=NOW)
        later = NOW + auth.SESSION_TTL + dt.timedelta(days=1)
        counts = auth.sweep(now=later)
        assert counts == {"login_tokens": 1, "sessions": 1}
        with admin_session() as session:
            assert session.query(LoginToken).count() == 0
            assert session.query(AuthSession).count() == 0

    def test_it_leaves_live_credentials_alone(self, signed_in):
        """The spent code from signing in is still inside its own expiry."""
        assert auth.sweep(now=NOW) == {"login_tokens": 0, "sessions": 0}
        assert auth.authenticate(signed_in["token"], now=NOW)


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------


AUTHENTICATED_ROUTES = [
    ("get", "/auth/whoami"),
    ("post", "/auth/logout"),
    ("get", "/auth/api-keys"),
    ("post", "/auth/api-keys"),
    ("get", "/me/sites"),
    ("get", "/me/statement"),
    ("get", f"/sites/{uuid.uuid4()}/proposals"),
    ("get", f"/sites/{uuid.uuid4()}/changeset"),
    ("post", f"/sites/{uuid.uuid4()}/google/connect"),
    ("post", f"/proposals/{uuid.uuid4()}/approve"),
    ("post", f"/proposals/{uuid.uuid4()}/reject"),
]


class TestTheDoorIsShut:
    @pytest.mark.parametrize("method,path", AUTHENTICATED_ROUTES)
    def test_no_route_answers_without_a_credential(self, client, method, path):
        kwargs = {"json": {}} if method == "post" else {}
        response = getattr(client, method)(path, **kwargs)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"

    @pytest.mark.parametrize(
        "token",
        [
            "garbage",
            "ses_abcdef012345.wrong",
            "key_abcdef012345.wrong",
            "lgn_abcdef012345.wrong",
        ],
    )
    def test_every_bad_credential_gets_the_same_answer(self, client, clean_db, token):
        response = client.get("/me/sites", headers=_auth(token))
        assert response.status_code == 401
        assert response.json()["detail"] == {
            "kind": "unauthenticated",
            "message": "invalid or expired credential",
        }

    def test_health_stays_open_and_says_auth_is_on(self, client):
        payload = client.get("/health").json()
        assert payload["auth_required"] is True
        assert payload["session_ttl_days"] == 14


@pytest.fixture
def mail_configured(monkeypatch):
    """Run the sign-in route the way a real deployment runs it.

    Until milestone 19's audit the two route tests below ran with no mail
    provider at all, which is the one configuration in which nobody can sign
    in - so they were asserting the behaviour of a broken deployment without
    anybody noticing. This gives them a provider and a stub for the one
    function that would otherwise reach the network, and hands back the list
    of messages sent, so "a code is on its way" is a claim a test can check
    rather than one it takes on trust.
    """
    sent: list[dict] = []

    def fake_send(**kwargs):
        sent.append(kwargs)
        return "msg_route"

    monkeypatch.setenv(email_module.API_KEY_ENV, "re_test_key")
    monkeypatch.setenv(email_module.FROM_ENV, "no-reply@test.example.in")
    monkeypatch.setattr(email_module, "send", fake_send)
    return sent


class TestTheLoginRoutes:
    def test_a_known_and_an_unknown_address_get_identical_answers(
        self, client, tenant, mail_configured
    ):
        known = client.post("/auth/request-link", json={"email": "owner@one.example.in"})
        unknown = client.post("/auth/request-link", json={"email": "nobody@x.example.in"})
        assert known.status_code == unknown.status_code == 202
        assert known.json() == unknown.json()
        assert "account" in known.json()["message"]
        # The answers match, but only one of them sent anything. That is the
        # whole trick: the difference is in the mailbox, not in the response.
        assert len(mail_configured) == 1
        assert mail_configured[0]["to"] == ["owner@one.example.in"]

    def test_a_burst_is_refused_with_429(self, client, tenant, mail_configured):
        for _ in range(auth.LOGIN_BURST):
            client.post("/auth/request-link", json={"email": "owner@one.example.in"})
        response = client.post(
            "/auth/request-link", json={"email": "owner@one.example.in"}
        )
        assert response.status_code == 429



    def test_exchanging_a_code_returns_a_working_token(self, client, tenant):
        # No pinned `now`: the route below reads the real clock.
        request = auth.request_login("owner@one.example.in")
        response = client.post("/auth/exchange", json={"code": request.code})
        assert response.status_code == 200
        payload = response.json()
        assert payload["token_type"] == "Bearer"
        assert payload["caller"]["email"] == "owner@one.example.in"
        assert payload["caller"]["names_a_user"] is True

        whoami = client.get("/auth/whoami", headers=_auth(payload["token"]))
        assert whoami.status_code == 200
        assert whoami.json()["org_id"] == str(tenant.org_id)

    def test_a_bad_code_is_401_and_says_nothing(self, client, tenant):
        response = client.post("/auth/exchange", json={"code": "lgn_aaaaaaaaaaaa.no"})
        assert response.status_code == 401
        assert response.json()["detail"]["message"] == "invalid or expired code"

    def test_whoami_never_echoes_a_credential(self, client, signed_in):
        payload = client.get("/auth/whoami", headers=_auth(signed_in["token"])).json()
        body = str(payload)
        assert signed_in["token"] not in body
        assert "secret" not in body and "hash" not in body

    def test_logging_out_kills_the_token(self, client, signed_in):
        headers = _auth(signed_in["token"])
        assert client.post("/auth/logout", headers=headers).json()["status"] == "signed_out"
        assert client.get("/auth/whoami", headers=headers).status_code == 401


class TestSignInWithNoMailProvider:
    """Milestone 19's audit: what a deployment that lost its mail key says.

    Found by booting the service for real rather than by a test. The route
    used to answer 202 "a sign-in code is on its way" to a genuine account
    holder when no provider was configured. `auth.request_login` was honest -
    it issued the token, logged a warning and left the code unreachable - but
    the route's reply was exactly the pretence that comment refused. The
    deployment looked healthy, nobody could sign in, and the only trace was a
    warning per attempt.
    """

    def test_it_says_so_instead_of_promising_a_code(self, client, tenant):
        response = client.post(
            "/auth/request-link", json={"email": "owner@one.example.in"}
        )
        assert response.status_code == 503
        detail = response.json()["detail"]
        assert detail["kind"] == "email_not_configured"
        # Said plainly, because a customer who reads this has done nothing
        # wrong and retrying will not help them.
        assert "fault on our side" in detail["message"]
        assert "on its way" not in detail["message"]

    def test_it_still_tells_a_prober_nothing(self, client, tenant):
        """The refusal is about this deployment, not about the address.

        It is checked before the lookup, so a known and an unknown address get
        the identical answer here too - otherwise closing one hole would have
        opened an account enumerator.
        """
        known = client.post("/auth/request-link", json={"email": "owner@one.example.in"})
        unknown = client.post("/auth/request-link", json={"email": "nobody@x.example.in"})
        assert known.status_code == unknown.status_code == 503
        assert known.json() == unknown.json()

    def test_it_mints_no_token_nobody_can_reach(self, client, tenant):
        """An unreachable token is not harmless: it counted towards the burst
        limit, so enough refused attempts would lock the address out as well."""
        for _ in range(auth.LOGIN_BURST + 2):
            client.post("/auth/request-link", json={"email": "owner@one.example.in"})
        with admin_session() as session:
            live = session.scalars(select(LoginToken)).all()
        assert live == []

    def test_the_operator_is_told_at_boot(self, caplog):
        """Once at startup, not only once per customer who cannot get in.

        The attempts are made by people who are locked out; this line is read
        by the person who can fix it.
        """
        with caplog.at_level(logging.ERROR, logger="seo-agent"):
            with TestClient(app):
                pass
        said = " ".join(r.getMessage() for r in caplog.records)
        assert "no mail provider is configured" in said
        assert email_module.API_KEY_ENV in said

    def test_the_library_underneath_is_unchanged(self, tenant):
        """`auth.request_login` still issues a code without a provider.

        Deliberately not touched. It is how the audit CLI, provisioning and
        this suite obtain codes, and its own behaviour was never the dishonest
        part - it warns and leaves the code unreachable. Only the route
        claimed delivery, so only the route was changed.
        """
        request = auth.request_login("owner@one.example.in")
        assert request.issued is True
        assert request.code.startswith("lgn_")
        assert request.message_id is None


class TestTheKeyRoutes:
    def test_mint_list_and_revoke(self, client, signed_in):
        headers = _auth(signed_in["token"])
        created = client.post("/auth/api-keys", json={"label": "ci"}, headers=headers)
        assert created.status_code == 201
        token = created.json()["token"]
        key_id = created.json()["key"]["id"]
        assert "only time the secret is shown" in created.json()["note"]

        listed = client.get("/auth/api-keys", headers=headers).json()["keys"]
        assert [row["id"] for row in listed] == [key_id]
        assert token not in str(listed)

        # The key works, and can read.
        assert client.get("/me/sites", headers=_auth(token)).status_code == 200

        assert client.delete(f"/auth/api-keys/{key_id}", headers=headers).status_code == 200
        assert client.get("/me/sites", headers=_auth(token)).status_code == 401

    def test_a_key_cannot_mint_a_key(self, client, signed_in):
        created = client.post(
            "/auth/api-keys", json={}, headers=_auth(signed_in["token"])
        )
        key = created.json()["token"]
        response = client.post("/auth/api-keys", json={}, headers=_auth(key))
        assert response.status_code == 403
        assert response.json()["detail"]["kind"] == "not_permitted"

    def test_revoking_an_unknown_key_is_404(self, client, signed_in):
        response = client.delete(
            "/auth/api-keys/nosuchkey", headers=_auth(signed_in["token"])
        )
        assert response.status_code == 404

    def test_another_tenants_key_id_is_also_404(self, client, other_tenant):
        one_token, one = _sign_in("owner@one.example.in")
        two_token, _ = _sign_in("owner@two.example.in")
        _, summary = auth.create_api_key(one, now=NOW)
        response = client.delete(
            f"/auth/api-keys/{summary['id']}", headers=_auth(two_token)
        )
        assert response.status_code == 404


class TestTheOrgRoutes:
    def test_sites_are_the_callers_own(self, client, other_tenant):
        one_token, _ = _sign_in("owner@one.example.in")
        two_token, _ = _sign_in("owner@two.example.in")
        one = client.get("/me/sites", headers=_auth(one_token)).json()["sites"]
        two = client.get("/me/sites", headers=_auth(two_token)).json()["sites"]
        assert [site["origin"] for site in one] == ["https://one.example.in"]
        assert [site["origin"] for site in two] == ["https://two.example.in"]
        assert one[0]["verified"] is False

    def test_the_statement_is_the_callers_plan(self, client, other_tenant):
        one_token, _ = _sign_in("owner@one.example.in")
        two_token, _ = _sign_in("owner@two.example.in")
        one = client.get("/me/statement", headers=_auth(one_token)).json()
        two = client.get("/me/statement", headers=_auth(two_token)).json()
        assert one["plan"] == "starter"
        assert two["plan"] == "growth"
        assert one["payments_configured"] is False
        assert "no payment credential" in one["rendered"]
        assert "Tenant Two" not in one["rendered"]

    def test_another_tenants_site_id_is_404(self, client, other_tenant):
        one_token, _ = _sign_in("owner@one.example.in")
        two = provisioning.tenant_summary(other_tenant.org_id, now=NOW)
        site_id = two["sites"][0]["site_id"]
        response = client.get(
            f"/sites/{site_id}/proposals", headers=_auth(one_token)
        )
        assert response.status_code == 404

    def test_connecting_google_without_credentials_is_503_not_500(
        self, client, signed_in, monkeypatch
    ):
        monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
        monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)
        site_id = provisioning.tenant_summary(signed_in["tenant"].org_id, now=NOW)[
            "sites"
        ][0]["site_id"]
        response = client.post(
            f"/sites/{site_id}/google/connect", headers=_auth(signed_in["token"])
        )
        assert response.status_code == 503
        assert response.json()["detail"]["kind"] == "oauth_not_configured"


# ---------------------------------------------------------------------------
# Approvals: the one thing a key may not do
# ---------------------------------------------------------------------------


def _verify(org_id: uuid.UUID, site_id: uuid.UUID) -> None:
    """Verify ownership through the real gate, with a stub TXT resolver.

    No backdoor into `verification.authorise`: the site is verified the way a
    customer's is, because a proposal only exists for a site an audit was
    allowed to crawl.
    """
    from app import runner, verification

    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        host = site.origin.split("//")[-1]
        token = site.verify_token

        def lookup(name: str) -> list[str]:
            if name != host:
                raise LookupError(name)
            return [verification.txt_record_value(token)]

        result = runner.verify_site(session, site_id, method="dns_txt", lookup=lookup)
        assert result.ok, result.detail


def _one_proposal(org_id: uuid.UUID, site_id: uuid.UUID) -> uuid.UUID:
    """A draft proposal to decide on, produced by the ordinary audit path."""
    from app.findings import AuditResult, Finding, fingerprint

    _verify(org_id, site_id)
    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        url = f"{site.origin}/insights/a-note"
        check = "title-too-long"
        result = AuditResult(
            url=url,
            final_url=url,
            status_code=200,
            findings=[
                Finding(
                    check_id=check,
                    severity="medium",
                    message="The title is longer than most result lists will show.",
                    url=url,
                    evidence=None,
                    count=None,
                    is_heuristic=True,
                    source="engine",
                    fingerprint=fingerprint(check, url, None),
                )
            ],
            facts={
                "title": (
                    "Bluechip Equity Fund Latest Net Asset Value And Returns "
                    "Analysis For Long Term Investors Today"
                )
            },
            checks_run=1,
        )
        repository.persist_audit(session, site_id=site_id, result=result, now=NOW)
        rows = repository.proposals_for_site(session, site_id, status="draft")
        assert rows, "the audit path produced no proposal to decide on"
        return rows[0].id


class TestApprovals:
    @pytest.fixture
    def proposal_id(self, signed_in):
        site_id = uuid.UUID(
            provisioning.tenant_summary(signed_in["tenant"].org_id, now=NOW)["sites"][0][
                "site_id"
            ]
        )
        return _one_proposal(signed_in["tenant"].org_id, site_id)

    def test_a_signed_in_person_can_approve_and_is_recorded(
        self, client, signed_in, proposal_id
    ):
        response = client.post(
            f"/proposals/{proposal_id}/approve",
            json={"note": "checked the wording"},
            headers=_auth(signed_in["token"]),
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "approved"
        assert payload["decided_by"] == str(signed_in["caller"].user_id)
        assert payload["decided_note"] == "checked the wording"

    def test_an_api_key_is_refused_and_told_why(self, client, signed_in, proposal_id):
        key = client.post(
            "/auth/api-keys", json={}, headers=_auth(signed_in["token"])
        ).json()["token"]
        response = client.post(
            f"/proposals/{proposal_id}/approve", json={}, headers=_auth(key)
        )
        assert response.status_code == 403
        message = response.json()["detail"]["message"]
        assert "attributable to a person" in message
        # And nothing was recorded.
        with tenant_session(signed_in["tenant"].org_id) as session:
            row = repository.get_proposal(session, proposal_id)
            assert row.status == "draft"
            assert row.decided_by is None

    def test_deciding_twice_is_a_conflict(self, client, signed_in, proposal_id):
        headers = _auth(signed_in["token"])
        assert client.post(
            f"/proposals/{proposal_id}/approve", json={}, headers=headers
        ).status_code == 200
        second = client.post(
            f"/proposals/{proposal_id}/reject", json={}, headers=headers
        )
        assert second.status_code == 409
        assert second.json()["detail"]["kind"] == "already_decided"

    def test_an_approved_proposal_shows_up_in_the_changeset(
        self, client, signed_in, proposal_id
    ):
        headers = _auth(signed_in["token"])
        site_id = provisioning.tenant_summary(signed_in["tenant"].org_id, now=NOW)[
            "sites"
        ][0]["site_id"]
        before = client.get(f"/sites/{site_id}/changeset", headers=headers).json()
        assert before["changeset"] == []
        client.post(f"/proposals/{proposal_id}/approve", json={}, headers=headers)
        after = client.get(f"/sites/{site_id}/changeset", headers=headers).json()
        assert [row["id"] for row in after["changeset"]] == [str(proposal_id)]

    def test_another_tenant_cannot_decide_it(self, client, signed_in, proposal_id):
        provisioning.provision_tenant(
            name="Tenant Two",
            owner_email="owner@two.example.in",
            origins=(),
            now=NOW,
        )
        two_token, _ = _sign_in("owner@two.example.in")
        response = client.post(
            f"/proposals/{proposal_id}/approve", json={}, headers=_auth(two_token)
        )
        assert response.status_code == 404
        with tenant_session(signed_in["tenant"].org_id) as session:
            assert repository.get_proposal(session, proposal_id).status == "draft"
