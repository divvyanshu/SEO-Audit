"""Getting a site in, and proving you own it, without anyone at a CLI.

Everything these routes need already existed: `repository.add_site` refuses to
create a verified site and enforces the plan's cap, `scheduler.apply_cadence`
owns `next_run_at`, and `verification` holds the methods and the capability.
So the claims worth testing are not "does it store a row" but the ones a thin
route could get wrong:

* a site arrives uncrawlable and there is no way to ask for it verified,
* nothing in a request body reaches `verification.verify`'s `**io`, which is
  the one seam that could let a caller hand us the answer,
* growing the bill needs a named person in the owner role, not a key,
* the plan's site cap is an answer, not a crash,
* another tenant's site id is indistinguishable from one that never existed.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient

from app import auth, provisioning, repository, verification
from app.db import tenant_session
from app.main import app

NOW = dt.datetime(2026, 12, 11, 9, 0, tzinfo=dt.timezone.utc)
SELF_SERVE = verification.SELF_SERVE_METHODS


class Sender:
    def __init__(self):
        self.sent: list[dict] = []

    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        self.sent.append({"to": list(to), "subject": subject})
        return f"msg_{len(self.sent)}"


@pytest.fixture
def tenant(clean_db):
    return provisioning.provision_tenant(
        name="Tenant One",
        owner_email="owner@one.example.in",
        plan="starter",          # three sites, so the cap is reachable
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


def _sign_in(email: str) -> tuple[str, auth.Caller]:
    """Real clock: these tokens are presented through routes."""
    request = auth.request_login(email, sender=Sender())
    assert request.issued and request.code
    return auth.exchange_login_token(request.code)


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def owner(tenant):
    token, caller = _sign_in("owner@one.example.in")
    return {"tenant": tenant, "token": token, "caller": caller}


@pytest.fixture
def member(tenant):
    """A second person in the same org, in the non-owner role.

    Invited through the product, as a customer would. Until milestone 15 this
    fixture inserted the row with `admin_session`, because nothing could
    create a non-owner user - which meant it was asserting about a state the
    product could not reach, and so proving less than it looked.
    """
    owner_token, owner_caller = _sign_in("owner@one.example.in")
    auth.invite_member(owner_caller, "member@one.example.in", role="member")
    token, caller = _sign_in("member@one.example.in")
    assert caller.role == "member"
    return {"token": token, "caller": caller}


@pytest.fixture
def key(owner):
    token, _ = auth.create_api_key(owner["caller"], label="ci")
    return token


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _site_of(org_id, site_id):
    with tenant_session(org_id) as session:
        site = repository.get_site(session, uuid.UUID(str(site_id)))
        session.expunge(site)
        return site


# ---------------------------------------------------------------------------
# Registering a site
# ---------------------------------------------------------------------------


class TestAddingASite:
    def test_it_arrives_unverified_with_instructions(self, client, owner):
        response = client.post(
            "/sites",
            json={"origin": "https://new.example.in"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 201
        body = response.json()
        assert body["verified"] is False
        assert set(body["methods"]) == set(SELF_SERVE)
        assert body["pages_budget"] > 0
        assert body["cadence"] == "weekly"
        assert body["next_run_at"]

    def test_the_site_it_made_cannot_be_crawled_yet(self, client, owner):
        body = client.post(
            "/sites",
            json={"origin": "https://new.example.in"},
            headers=_auth(owner["token"]),
        ).json()
        site = _site_of(owner["caller"].org_id, body["site_id"])
        assert site.verified_at is None
        with pytest.raises(verification.SiteNotVerified):
            verification.authorise(site)

    def test_there_is_no_field_that_asks_for_a_verified_site(self, client, owner):
        """An unknown field is ignored rather than honoured."""
        body = client.post(
            "/sites",
            json={
                "origin": "https://new.example.in",
                "verified": True,
                "verified_at": "2020-01-01T00:00:00+00:00",
                "verify_method": "dns_txt",
            },
            headers=_auth(owner["token"]),
        ).json()
        assert body["verified"] is False
        assert _site_of(owner["caller"].org_id, body["site_id"]).verified_at is None

    def test_a_trailing_slash_is_not_a_different_site(self, client, owner):
        body = client.post(
            "/sites",
            json={"origin": "https://new.example.in/"},
            headers=_auth(owner["token"]),
        ).json()
        assert body["origin"] == "https://new.example.in"

    def test_the_host_is_stored_in_one_case(self, client, owner):
        """So the same site added twice cannot become two rows."""
        body = client.post(
            "/sites",
            json={"origin": "https://NEW.Example.IN"},
            headers=_auth(owner["token"]),
        ).json()
        assert body["origin"] == "https://new.example.in"

    def test_it_then_appears_among_the_callers_sites(self, client, owner):
        created = client.post(
            "/sites",
            json={"origin": "https://new.example.in"},
            headers=_auth(owner["token"]),
        ).json()
        listed = client.get("/me/sites", headers=_auth(owner["token"])).json()
        assert created["site_id"] in {row["site_id"] for row in listed["sites"]}

    @pytest.mark.parametrize(
        "origin",
        [
            "",
            "not-a-url",                      # host_of would read this as a host
            "http://",
            "ftp://example.in",               # host_of would read this as a host
            "https://",
            "https://localhost",              # no dot, so not a site on the internet
            "https://new.example.in/guides",  # a page someone pasted, not a site
            "https://u:p@new.example.in",     # credentials have no business here
        ],
    )
    def test_an_unusable_origin_is_refused(self, client, owner, origin):
        response = client.post(
            "/sites", json={"origin": origin}, headers=_auth(owner["token"])
        )
        assert response.status_code == 422

    def test_an_unknown_cadence_is_refused(self, client, owner):
        response = client.post(
            "/sites",
            json={"origin": "https://new.example.in", "cadence": "hourly"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 422


class TestWhoMayAddASite:
    def test_an_api_key_may_not(self, client, key):
        response = client.post(
            "/sites", json={"origin": "https://new.example.in"}, headers=_auth(key)
        )
        assert response.status_code == 403
        assert response.json()["detail"]["kind"] == "not_permitted"

    def test_a_member_may_not(self, client, member):
        response = client.post(
            "/sites",
            json={"origin": "https://new.example.in"},
            headers=_auth(member["token"]),
        )
        assert response.status_code == 403

    def test_a_key_is_refused_for_being_a_key_not_for_its_role(self, owner):
        """Isolates `require_user` from `require_role`.

        Through a route the two are indistinguishable, because a key's role is
        None and so the role check refuses it first - which is why the route
        test above passes even with `require_user` deleted. This asserts the
        rule the route means to state: a credential that names no person is
        refused for that reason, whatever role it carried.
        """
        pretend = auth.Caller(
            org_id=owner["caller"].org_id,
            kind="api_key",
            credential_id=uuid.uuid4(),
            user_id=None,
            email=None,
            role="owner",
            expires_at=None,
        )
        assert pretend.names_a_user is False
        with pytest.raises(auth.NotPermitted):
            pretend.require_user("adding a site")
        pretend.require_role(*auth.KEY_MANAGING_ROLES)  # the role alone would pass

    def test_an_api_key_may_not_rotate_a_token_either(self, client, key, owner):
        site_id = owner["tenant"].sites[0].site_id
        response = client.post(
            f"/sites/{site_id}/verification/rotate", headers=_auth(key)
        )
        assert response.status_code == 403

    @pytest.mark.parametrize(
        ("method", "path"),
        [
            ("post", "/sites"),
            ("get", "/sites/{site}/verification"),
            ("post", "/sites/{site}/verification/check"),
            ("post", "/sites/{site}/verification/rotate"),
        ],
    )
    def test_no_credential_gets_nothing(self, client, owner, method, path):
        url = path.format(site=owner["tenant"].sites[0].site_id)
        kwargs = {"json": {}} if method == "post" else {}
        response = getattr(client, method)(url, **kwargs)
        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == "Bearer"


# ---------------------------------------------------------------------------
# The check, and the seam it must not expose
# ---------------------------------------------------------------------------


class TestChecking:
    def test_a_failing_check_is_an_answer_not_an_error(self, client, owner):
        site_id = owner["tenant"].sites[0].site_id
        response = client.post(
            f"/sites/{site_id}/verification/check",
            json={"method": "dns_txt"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 200
        body = response.json()
        assert body["verified"] is False
        assert body["detail"]
        assert _site_of(owner["caller"].org_id, site_id).verified_at is None

    def test_a_published_record_verifies_and_unlocks_the_crawl(
        self, client, owner, monkeypatch
    ):
        """The one success path, stubbed where the product reads DNS.

        The stub goes on `verification`'s own resolver, NOT through the route:
        the point of the next test is that the route has no such parameter.
        """
        site_id = owner["tenant"].sites[0].site_id
        token = owner["tenant"].sites[0].verify_token
        monkeypatch.setattr(
            verification,
            "_default_txt_lookup",
            lambda name: [verification.txt_record_value(token)],
        )
        body = client.post(
            f"/sites/{site_id}/verification/check",
            json={"method": "dns_txt"},
            headers=_auth(owner["token"]),
        ).json()
        assert body["verified"] is True
        assert body["verify_method"] == "dns_txt"
        granted = verification.authorise(_site_of(owner["caller"].org_id, site_id))
        assert granted.covers("https://one.example.in/guides/")

    def test_a_body_cannot_hand_us_the_answer(self, client, owner):
        """`verify(**io)` is reachable from a test, never from a request.

        The payload carries the site's REAL meta tag - the exact string that
        verifies it when the page serves it. If `VerifyCheckBody` grew an
        `html` field, or the route forwarded anything from the body into
        `**io`, this site would come back verified without ever publishing
        anything. An earlier version of this test sent `content='anything'`,
        which fails the check on its own merits and so proved nothing.
        """
        site = owner["tenant"].sites[0]
        response = client.post(
            f"/sites/{site.site_id}/verification/check",
            json={
                "method": "meta",
                "html": verification.meta_tag_for(site.verify_token),
            },
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 200
        assert response.json()["verified"] is False
        assert _site_of(owner["caller"].org_id, site.site_id).verified_at is None

    def test_the_real_txt_value_in_the_body_does_not_verify_either(
        self, client, owner
    ):
        """The same claim for the DNS method, with the real record value."""
        site = owner["tenant"].sites[0]
        response = client.post(
            f"/sites/{site.site_id}/verification/check",
            json={
                "method": "dns_txt",
                "lookup": [verification.txt_record_value(site.verify_token)],
            },
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 200
        assert response.json()["verified"] is False
        assert _site_of(owner["caller"].org_id, site.site_id).verified_at is None

    def test_gsc_is_not_a_self_serve_method(self, client, owner):
        site_id = owner["tenant"].sites[0].site_id
        response = client.post(
            f"/sites/{site_id}/verification/check",
            json={"method": "gsc"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 422

    def test_a_second_check_straight_away_is_refused(self, client, owner):
        site_id = owner["tenant"].sites[0].site_id
        first = client.post(
            f"/sites/{site_id}/verification/check",
            json={"method": "dns_txt"},
            headers=_auth(owner["token"]),
        )
        assert first.status_code == 200
        second = client.post(
            f"/sites/{site_id}/verification/check",
            json={"method": "dns_txt"},
            headers=_auth(owner["token"]),
        )
        assert second.status_code == 429
        assert second.json()["detail"]["retry_after_seconds"] >= 0

    def test_a_key_may_run_a_check(self, client, key, owner):
        site_id = owner["tenant"].sites[0].site_id
        response = client.post(
            f"/sites/{site_id}/verification/check",
            json={"method": "dns_txt"},
            headers=_auth(key),
        )
        assert response.status_code == 200


class TestRotating:
    def test_it_changes_what_must_be_published(self, client, owner):
        site_id = owner["tenant"].sites[0].site_id
        before = client.get(
            f"/sites/{site_id}/verification", headers=_auth(owner["token"])
        ).json()
        after = client.post(
            f"/sites/{site_id}/verification/rotate", headers=_auth(owner["token"])
        ).json()
        assert after["methods"]["dns_txt"] != before["methods"]["dns_txt"]

    def test_it_does_not_take_a_verified_site_away(
        self, client, owner, monkeypatch
    ):
        site_id = owner["tenant"].sites[0].site_id
        token = owner["tenant"].sites[0].verify_token
        monkeypatch.setattr(
            verification,
            "_default_txt_lookup",
            lambda name: [verification.txt_record_value(token)],
        )
        client.post(
            f"/sites/{site_id}/verification/check",
            json={"method": "dns_txt"},
            headers=_auth(owner["token"]),
        )
        rotated = client.post(
            f"/sites/{site_id}/verification/rotate", headers=_auth(owner["token"])
        ).json()
        assert rotated["verified"] is True


# ---------------------------------------------------------------------------
# The plan's cap, and the other tenant
# ---------------------------------------------------------------------------


class TestTheCap:
    def test_the_plans_site_limit_is_an_answer(self, client, owner):
        """starter allows three; one already exists."""
        for n in (2, 3):
            created = client.post(
                "/sites",
                json={"origin": f"https://site{n}.example.in"},
                headers=_auth(owner["token"]),
            )
            assert created.status_code == 201, created.json()
        refused = client.post(
            "/sites",
            json={"origin": "https://site4.example.in"},
            headers=_auth(owner["token"]),
        )
        assert refused.status_code == 409
        detail = refused.json()["detail"]
        assert detail["kind"] == "cap_exceeded"
        assert detail["limit"] == 3


class TestTenancy:
    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            ("get", "/sites/{site}/verification", None),
            ("post", "/sites/{site}/verification/check", {"method": "dns_txt"}),
            ("post", "/sites/{site}/verification/rotate", {}),
        ],
    )
    def test_another_tenants_site_is_simply_not_there(
        self, client, owner, other_tenant, method, path, payload
    ):
        theirs = other_tenant.sites[0].site_id
        url = path.format(site=theirs)
        kwargs = {"json": payload} if payload is not None else {}
        response = getattr(client, method)(url, headers=_auth(owner["token"]), **kwargs)
        assert response.status_code == 404
        assert response.json()["detail"]["kind"] == "no_such_site"

    def test_an_id_that_never_existed_looks_the_same(self, client, owner):
        response = client.get(
            f"/sites/{uuid.uuid4()}/verification", headers=_auth(owner["token"])
        )
        assert response.status_code == 404
        assert response.json()["detail"]["kind"] == "no_such_site"
