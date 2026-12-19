"""Self-serve signup (milestone 26).

The one route a stranger can use to cause rows to be written, so these tests
are mostly about what it refuses and what it declines to reveal.
"""

from __future__ import annotations

import datetime as dt

import pytest
import sqlalchemy
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app import auth, crypto, provisioning, signup
from app.db import admin_session, tenant_session
from app.main import app
from app.models import GLOBAL_TABLES, Org, PendingSignup, TENANT_TABLES, User
from app.models import Base

NOW = dt.datetime(2026, 12, 19, 9, 0, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def keyring(monkeypatch):
    monkeypatch.setenv("SEO_AGENT_SECRET_KEYS", "k1:" + crypto.generate_key().split(":")[-1])


@pytest.fixture
def sent():
    """Captures the mail instead of sending it."""
    box: list[dict] = []

    def sender(**kwargs):
        box.append(kwargs)
        return "msg_1"

    return box, sender


@pytest.fixture(autouse=True)
def mail(monkeypatch):
    monkeypatch.setenv("RESEND_API_KEY", "re_test")
    monkeypatch.setenv("EMAIL_FROM", "SEO Agent <seo@example.in>")
    monkeypatch.setattr("app.email.send", lambda **kwargs: "msg_1")


@pytest.fixture
def client():
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


class TestNothingExistsUntilTheCodeIsUsed:
    def test_asking_creates_no_org_and_no_user(self, clean_db, sent):
        box, sender = sent
        signup.start("new@example.in", "Example Research", sender=sender)
        with admin_session() as session:
            assert session.scalars(select(Org)).all() == []
            assert session.scalars(select(User)).all() == []
            assert len(session.scalars(select(PendingSignup)).all()) == 1
        assert len(box) == 1

    def test_the_code_creates_the_account(self, clean_db, sent):
        box, sender = sent
        request = signup.start("new@example.in", "Example Research", sender=sender)
        token, caller = signup.complete(request.code)
        assert token.startswith("ses_")
        assert caller.email == "new@example.in"
        assert caller.role == "owner"
        with admin_session() as session:
            org = session.scalars(select(Org)).one()
            assert org.name == "Example Research"
            assert org.plan == signup.SIGNUP_PLAN

    def test_a_new_account_starts_on_a_plan_that_cannot_spend(self, clean_db, sent):
        """Trial allows no paid lookups, so a signup cannot cost money."""
        from app import metering

        assert metering.PLANS[signup.SIGNUP_PLAN].gap_lookups_per_month == 0

    def test_the_code_is_single_use(self, clean_db, sent):
        box, sender = sent
        request = signup.start("new@example.in", "Example", sender=sender)
        signup.complete(request.code)
        with pytest.raises(auth.InvalidCredential):
            signup.complete(request.code)

    def test_an_expired_code_creates_nothing(self, clean_db, sent):
        box, sender = sent
        request = signup.start("new@example.in", "Example", now=NOW, sender=sender)
        later = NOW + signup.SIGNUP_TOKEN_TTL + dt.timedelta(seconds=1)
        with pytest.raises(auth.InvalidCredential):
            signup.complete(request.code, now=later)
        with admin_session() as session:
            assert session.scalars(select(Org)).all() == []

    def test_a_forged_code_creates_nothing(self, clean_db):
        with pytest.raises(auth.InvalidCredential):
            signup.complete("sig_deadbeef.notthesecret")
        with admin_session() as session:
            assert session.scalars(select(Org)).all() == []

    def test_a_login_code_is_not_a_signup_code(self, clean_db, sent):
        """Different credential kinds, and one cannot stand in for the other."""
        provisioning.provision_tenant(
            name="Existing", owner_email="e@example.in", plan="starter",
            origins=(), now=NOW,
        )
        code = auth.request_login("e@example.in").code
        with pytest.raises(auth.InvalidCredential):
            signup.complete(code)


class TestItWillNotConfirmAnAddressExists:
    def test_an_address_with_an_account_gets_a_sign_in_code_instead(
        self, clean_db, sent
    ):
        box, sender = sent
        provisioning.provision_tenant(
            name="Existing", owner_email="taken@example.in", plan="starter",
            origins=(), now=NOW,
        )
        result = signup.start("taken@example.in", "Second Attempt", sender=sender)
        assert result.existing_account is True
        # No second org, and no pending row for them either.
        with admin_session() as session:
            assert len(session.scalars(select(Org)).all()) == 1
            assert session.scalars(select(PendingSignup)).all() == []

    def test_the_web_answer_is_identical_either_way(self, client, clean_db):
        provisioning.provision_tenant(
            name="Existing", owner_email="taken@example.in", plan="starter",
            origins=(), now=NOW,
        )
        taken = client.post(
            "/app/signup", data={"email": "taken@example.in", "org_name": "A"}
        )
        fresh = client.post(
            "/app/signup", data={"email": "nobody@example.in", "org_name": "A"}
        )
        assert taken.status_code == fresh.status_code == 200
        assert taken.text == fresh.text

    def test_a_second_org_cannot_be_made_for_one_address(self, clean_db, sent):
        """`User.email` is unique system-wide, and signup respects that."""
        box, sender = sent
        first = signup.start("one@example.in", "First", sender=sender)
        second = signup.start("one@example.in", "Second", sender=sender)
        signup.complete(first.code)
        # The address now has an account, so the other code is refused rather
        # than crashing on the unique constraint.
        with pytest.raises(auth.InvalidCredential):
            signup.complete(second.code)
        with admin_session() as session:
            assert len(session.scalars(select(Org)).all()) == 1


class TestTheMailerLimit:
    def test_an_address_cannot_be_used_to_send_unlimited_mail(self, clean_db, sent):
        box, sender = sent
        for _ in range(signup.SIGNUP_BURST):
            signup.start("spam@example.in", "Spam", now=NOW, sender=sender)
        with pytest.raises(signup.SignupRateLimited):
            signup.start("spam@example.in", "Spam", now=NOW, sender=sender)
        assert len(box) == signup.SIGNUP_BURST

    def test_the_limit_lifts_after_its_window(self, clean_db, sent):
        box, sender = sent
        for _ in range(signup.SIGNUP_BURST):
            signup.start("slow@example.in", "Slow", now=NOW, sender=sender)
        later = NOW + signup.SIGNUP_BURST_WINDOW + dt.timedelta(seconds=1)
        signup.start("slow@example.in", "Slow", now=later, sender=sender)
        assert len(box) == signup.SIGNUP_BURST + 1

    def test_the_route_answers_rather_than_crashing(self, client, clean_db):
        for _ in range(signup.SIGNUP_BURST):
            client.post(
                "/app/signup", data={"email": "s@example.in", "org_name": "S"}
            )
        response = client.post(
            "/app/signup", data={"email": "s@example.in", "org_name": "S"}
        )
        assert response.status_code == 429
        assert "already sent" in response.text


class TestTheTableThatBelongsToNobody:
    def test_every_table_is_in_exactly_one_category(self):
        """The check whose absence let this table nearly ship unprotected.

        `pending_signups` is the first table here that belongs to no tenant.
        Nothing compared the schema against `TENANT_TABLES`, so a new table
        would simply have had no RLS and been readable by every request.
        """
        declared = set(TENANT_TABLES) | set(GLOBAL_TABLES)
        actual = set(Base.metadata.tables)
        assert actual - declared == set(), "a table belongs to no category"
        assert declared - actual == set(), "a category names a table that is gone"
        assert set(TENANT_TABLES) & set(GLOBAL_TABLES) == set()

    def test_every_global_table_says_why_it_is_global(self):
        for table, reason in GLOBAL_TABLES.items():
            assert len(reason) > 20, table

    def test_a_tenant_session_cannot_read_pending_signups(self, clean_db, sent):
        """The protection, exercised rather than asserted in a comment.

        RLS is on, there is no permissive policy, and `tenant_session` does
        SET LOCAL ROLE - so a request-serving session reads nothing here.
        Without this, one customer could enumerate the addresses of everybody
        mid-signup.
        """
        box, sender = sent
        signup.start("private@example.in", "Private", sender=sender)
        provisioning.provision_tenant(
            name="Nosy", owner_email="nosy@example.in", plan="starter",
            origins=(), now=NOW,
        )
        with admin_session() as session:
            org_id = session.scalars(select(Org)).one().id

        with tenant_session(org_id) as session:
            try:
                rows = session.execute(
                    text("select email from pending_signups")
                ).fetchall()
            except sqlalchemy.exc.DatabaseError:
                return  # denied outright, which is also fine
        assert rows == [], "a customer could read other people's signups"

    def test_admin_session_can_still_read_them(self, clean_db, sent):
        """Deny-by-default must not also lock out the one path that needs it."""
        box, sender = sent
        signup.start("private@example.in", "Private", sender=sender)
        with admin_session() as session:
            assert len(session.scalars(select(PendingSignup)).all()) == 1


class TestTheCodeIsACredential:
    def test_it_is_stored_hashed(self, clean_db, sent):
        box, sender = sent
        request = signup.start("new@example.in", "Example", sender=sender)
        _, credential_id, secret = auth.split_token(request.code)
        with admin_session() as session:
            row = session.get(PendingSignup, credential_id)
            assert secret not in row.secret_hash
            assert row.secret_hash != secret

    def test_the_email_carries_the_code_and_the_name_they_chose(self, clean_db, sent):
        box, sender = sent
        request = signup.start("new@example.in", "Example Research", sender=sender)
        body = box[0]["text"]
        assert request.code in body
        assert "Example Research" in body
        assert "no account has been created" in body


class TestTheBrowserFlow:
    def test_the_form_renders_for_a_stranger(self, client, clean_db):
        page = client.get("/app/signup")
        assert page.status_code == 200
        assert "Create an account" in page.text

    def test_a_nameless_account_is_refused(self, client, clean_db):
        response = client.post(
            "/app/signup", data={"email": "a@example.in", "org_name": "  "}
        )
        assert response.status_code == 400
        assert "call your account" in response.text

    def test_a_bad_address_is_refused(self, client, clean_db):
        response = client.post(
            "/app/signup", data={"email": "not-an-address", "org_name": "A"}
        )
        assert response.status_code == 400

    def test_the_whole_flow_ends_signed_in(self, client, clean_db, monkeypatch):
        captured: list[dict] = []
        monkeypatch.setattr(
            "app.email.send", lambda **kwargs: captured.append(kwargs) or "msg_1"
        )
        client.post(
            "/app/signup",
            data={"email": "founder@example.in", "org_name": "Founder Co"},
        )
        code = [
            line.strip()
            for line in captured[0]["text"].splitlines()
            if line.strip().startswith("sig_")
        ][0]
        response = client.post("/app/code", data={"code": code})
        assert response.status_code == 303
        assert response.headers["location"] == "/app"
        page = client.get("/app")
        assert page.status_code == 200
        assert "founder@example.in" in page.text

    def test_a_signed_in_visitor_is_sent_to_their_sites(self, client, clean_db, monkeypatch):
        captured: list[dict] = []
        monkeypatch.setattr(
            "app.email.send", lambda **kwargs: captured.append(kwargs) or "msg_1"
        )
        client.post("/app/signup", data={"email": "f@example.in", "org_name": "F"})
        code = [
            line.strip() for line in captured[0]["text"].splitlines()
            if line.strip().startswith("sig_")
        ][0]
        client.post("/app/code", data={"code": code})
        assert client.get("/app/signup").status_code == 303
