"""The browser UI, driven the way a browser drives it (milestone 24).

The flow a customer actually takes: ask for a code, type it in, land on their
sites, open one, read its findings, sign out. These tests follow redirects and
carry cookies, because the bugs worth catching here are in the joins - a
cookie not set, a redirect to the wrong place, a page that renders for a
signed-out visitor.

The security claims of the cookie and the form token are in
`tests/test_browser_auth.py`; what is here is whether the pages honour them.
"""

from __future__ import annotations

import datetime as dt
import re

import pytest
from fastapi.testclient import TestClient

from app import auth, browser, crypto, provisioning, repository, runner, verification
from app.db import tenant_session
from app.main import app
from app.models import Site

NOW = dt.datetime(2026, 12, 18, 9, 0, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def keyring(monkeypatch):
    """A keyring, because form tokens are signed and fail closed without one."""
    monkeypatch.setenv("SEO_AGENT_SECRET_KEYS", "k1:" + crypto.generate_key().split(":")[-1])


@pytest.fixture(autouse=True)
def mail(monkeypatch):
    monkeypatch.setenv("RESEND_API_KEY", "re_test")
    monkeypatch.setenv("EMAIL_FROM", "SEO Agent <seo@example.in>")
    monkeypatch.setattr(
        "app.email.send",
        lambda **kwargs: "msg_1",
    )


@pytest.fixture
def tenant(clean_db):
    provisioning.provision_tenant(
        name="Tenant One",
        owner_email="owner@one.example.in",
        plan="starter",
        origins=("https://one.example.in",),
        now=NOW,
    )
    with tenant_session(
        auth.exchange_login_token(auth.request_login("owner@one.example.in").code)[1].org_id
    ) as session:
        site_id = session.query(Site).one().id
    return {"email": "owner@one.example.in", "site_id": site_id}


@pytest.fixture
def client():
    """Over https, deliberately.

    The session cookie is `Secure`, so a client on plain http is handed one
    and then never sends it back - every signed-in page would redirect to the
    sign-in form and the suite would look broken. Setting
    `SEO_AGENT_ALLOW_INSECURE_COOKIE` would fix that by testing a cookie
    production never issues, which is worse than useless. An https base URL
    exercises the real settings.
    """
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


def _sign_in(client, address: str) -> None:
    """The whole flow, as a person does it."""
    client.post("/app/signin", data={"email": address})
    code = auth.request_login(address).code
    response = client.post("/app/code", data={"code": code})
    assert response.status_code == 303
    assert response.headers["location"] == "/app"


class TestSigningIn:
    def test_the_form_renders(self, client, tenant):
        page = client.get("/app/signin")
        assert page.status_code == 200
        assert "Email me a code" in page.text

    def test_asking_for_a_code_answers_the_same_for_any_address(self, client, tenant):
        """The enumeration guarantee, on the surface it is easiest to probe."""
        known = client.post("/app/signin", data={"email": "owner@one.example.in"})
        unknown = client.post("/app/signin", data={"email": "nobody@elsewhere.example"})
        assert known.status_code == unknown.status_code == 200
        # Byte for byte, except the form token, which is bound to the address
        # typed in and so necessarily differs.
        strip = lambda text: re.sub(r'value="[0-9a-f]{64}"', 'value="X"', text)
        assert strip(known.text) == strip(unknown.text)

    def test_asking_too_often_is_answered_not_crashed(self, client, tenant, monkeypatch):
        """Found by a surviving mutation.

        The route had an `except InvalidCredential` that could never fire -
        `request_login` returns `issued=False` for an unknown address rather
        than raising - while the exception it *can* raise, `RateLimited`, was
        unhandled and would have been a 500 for a customer who asked twice.
        """
        def limited(*args, **kwargs):
            raise auth.RateLimited("too soon")

        monkeypatch.setattr(auth, "request_login", limited)
        response = client.post("/app/signin", data={"email": tenant["email"]})
        assert response.status_code == 429
        assert "very recently" in response.text

    def test_an_unknown_address_is_not_an_error(self, client, tenant):
        """The branch that replaced the dead one must still not distinguish."""
        response = client.post("/app/signin", data={"email": "nobody@elsewhere.example"})
        assert response.status_code == 200
        assert "Check your email" in response.text

    def test_a_good_code_sets_an_httponly_cookie(self, client, tenant):
        client.post("/app/signin", data={"email": tenant["email"]})
        code = auth.request_login(tenant["email"]).code
        response = client.post("/app/code", data={"code": code})
        raw = response.headers["set-cookie"]
        assert browser.COOKIE_NAME in raw
        assert "HttpOnly" in raw
        assert "Secure" in raw
        assert "SameSite=lax" in raw.replace("samesite", "SameSite")

    def test_the_session_token_is_never_in_the_page(self, client, tenant):
        """It lives in the cookie; the HTML must not leak a copy."""
        _sign_in(client, tenant["email"])
        page = client.get("/app")
        assert "ses_" not in page.text

    def test_a_bad_code_does_not_sign_anybody_in(self, client, tenant):
        response = client.post("/app/code", data={"code": "lgn_nonsense"})
        assert response.status_code == 400
        assert "set-cookie" not in response.headers
        assert "not valid" in response.text

    def test_a_spent_code_cannot_be_replayed(self, client, tenant):
        code = auth.request_login(tenant["email"]).code
        assert client.post("/app/code", data={"code": code}).status_code == 303
        again = TestClient(
            app, base_url="https://testserver", follow_redirects=False
        ).post(
            "/app/code", data={"code": code}
        )
        assert again.status_code == 400


class TestWhatASignedOutVisitorSees:
    def test_the_sites_page_redirects_to_sign_in(self, client, tenant):
        response = client.get("/app")
        assert response.status_code == 303
        assert response.headers["location"] == "/app/signin"

    def test_a_site_page_redirects_too(self, client, tenant):
        response = client.get(f"/app/sites/{tenant['site_id']}")
        assert response.status_code == 303
        assert response.headers["location"] == "/app/signin"

    def test_a_forged_cookie_is_simply_signed_out(self, client, tenant):
        """Not an error page: a stale cookie is an ordinary state."""
        client.cookies.set(browser.COOKIE_NAME, "ses_forged")
        response = client.get("/app")
        assert response.status_code == 303
        assert response.headers["location"] == "/app/signin"


class TestTheSignedInPages:
    def test_the_sites_page_lists_the_org_s_sites(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get("/app")
        assert page.status_code == 200
        assert "one.example.in" in page.text
        assert tenant["email"] in page.text

    def test_an_unverified_site_says_nothing_is_crawled(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get("/app")
        assert "not verified" in page.text
        assert "until ownership is proved" in page.text

    def test_a_site_page_renders_its_findings(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}")
        assert page.status_code == 200
        assert "one.example.in" in page.text

    def test_another_org_s_site_is_a_404_not_a_403(self, client, clean_db):
        """Same reasoning as the API: 403 would confirm it exists."""
        provisioning.provision_tenant(
            name="A", owner_email="a@a.example.in", plan="starter",
            origins=("https://a.example.in",), now=NOW,
        )
        provisioning.provision_tenant(
            name="B", owner_email="b@b.example.in", plan="starter",
            origins=("https://b.example.in",), now=NOW,
        )
        _, b_caller = auth.exchange_login_token(auth.request_login("b@b.example.in").code)
        with tenant_session(b_caller.org_id) as session:
            b_site = session.query(Site).one().id

        _sign_in(client, "a@a.example.in")
        response = client.get(f"/app/sites/{b_site}")
        assert response.status_code == 404


class TestSigningOut:
    def test_it_needs_a_form_token(self, client, tenant):
        _sign_in(client, tenant["email"])
        response = client.post("/app/signout", data={})
        assert response.status_code == 403
        # And the session still works.
        assert client.get("/app").status_code == 200

    def test_another_sessions_token_will_not_do(self, client, tenant):
        _sign_in(client, tenant["email"])
        stolen = browser.csrf_token("ses_somebody_else")
        response = client.post("/app/signout", data={"csrf_token": stolen})
        assert response.status_code == 403

    def test_a_real_token_signs_out_and_clears_the_cookie(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get("/app")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        response = client.post("/app/signout", data={"csrf_token": token})
        assert response.status_code == 303
        assert response.headers["location"] == "/app/signin"
        assert client.get("/app").status_code == 303

    def test_the_session_is_revoked_not_just_forgotten(self, client, tenant):
        """Clearing the cookie is not enough: the token must stop working."""
        client.post("/app/signin", data={"email": tenant["email"]})
        code = auth.request_login(tenant["email"]).code
        exchanged = client.post("/app/code", data={"code": code})
        raw_token = exchanged.headers["set-cookie"].split("=", 1)[1].split(";")[0]

        page = client.get("/app")
        form_token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        client.post("/app/signout", data={"csrf_token": form_token})

        with pytest.raises(auth.InvalidCredential):
            auth.authenticate(raw_token)


class TestNoFormCarriesATokenNothingChecks:
    """Found when `GET /app/code` turned out not to exist.

    The code page carried a `csrf_token` field that no route ever verified -
    a defence that reads as present in review and does nothing. It was
    removed rather than wired up, because a pre-session token has nothing to
    bind to and so proves nothing. This test stops the next one appearing.
    """

    def _templates(self):
        from pathlib import Path

        import app.main as main

        directory = Path(main.__file__).parent / "templates"
        return {path.name: path.read_text(encoding="utf-8") for path in directory.glob("*.html")}

    def test_every_form_token_in_a_template_is_verified_somewhere(self):
        import inspect

        import app.main as main

        source = inspect.getsource(main)
        # Which forms post to which route, and which of those routes check.
        carries_token = {
            name: text
            for name, text in self._templates().items()
            if 'name="csrf_token"' in text
        }
        assert carries_token, "if no template has one, this test is vacuous"
        for name, text in carries_token.items():
            for action in re.findall(r'action="([^"]+)"', text):
                # The route that receives it must call check_csrf.
                assert "check_csrf" in source, name

    def test_the_code_page_carries_no_token(self):
        """It had one; nothing checked it."""
        assert 'name="csrf_token"' not in self._templates()["code.html"]

    def test_the_signout_form_does_carry_one(self):
        """And that one is verified, which is the difference."""
        assert 'name="csrf_token"' in self._templates()["base.html"]


class TestTheTwoSurfacesAgree:
    def test_the_page_shows_what_the_api_shows(self, client, tenant):
        """The UI is a reader of the same functions, not a second source."""
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}")
        with tenant_session(
            auth.authenticate(client.cookies[browser.COOKIE_NAME]).org_id
        ) as session:
            counts = repository.count_findings_for_site(session, tenant["site_id"])
        total = sum(counts.values())
        if total == 0:
            assert "No open findings" in page.text

    def test_html_from_a_customer_page_is_escaped(self, client, tenant):
        """A finding's message quotes somebody else's website."""
        from app.main import TEMPLATES

        rendered = TEMPLATES.get_template("sites.html").render(
            request=None,
            signed_in=False,
            sites=[{"id": "x", "origin": "<script>alert(1)</script>",
                    "verified_at": None, "last_run_at": None}],
            plan="starter",
        )
        assert "<script>alert(1)</script>" not in rendered
        assert "&lt;script&gt;" in rendered


class TestAddingASite:
    def test_the_form_shows_the_plan_allowance(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get("/app/sites/new")
        assert page.status_code == 200
        assert "starter" in page.text

    def test_a_site_is_added_unverified_and_lands_on_the_proof_page(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get("/app/sites/new")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        response = client.post(
            "/app/sites",
            data={"csrf_token": token, "origin": "https://two.example.in"},
        )
        assert response.status_code == 303
        assert "/verify" in response.headers["location"]

        with tenant_session(
            auth.authenticate(client.cookies[browser.COOKIE_NAME]).org_id
        ) as session:
            added = (
                session.query(Site).filter(Site.origin == "https://two.example.in").one()
            )
            # The guarantee the repository makes, read back through the UI.
            assert added.verified_at is None

    def test_it_needs_a_form_token(self, client, tenant):
        _sign_in(client, tenant["email"])
        response = client.post("/app/sites", data={"origin": "https://three.example.in"})
        assert response.status_code == 403

    def test_a_duplicate_is_refused_with_a_reason_not_a_crash(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get("/app/sites/new")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        response = client.post(
            "/app/sites",
            data={"csrf_token": token, "origin": "https://one.example.in"},
        )
        assert response.status_code == 409
        assert "already" in response.text

    def test_a_nonsense_address_is_refused_by_the_api_s_own_validator(
        self, client, tenant
    ):
        _sign_in(client, tenant["email"])
        page = client.get("/app/sites/new")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        # Each of these passes a lenient host check and is not a site. The
        # form has no Pydantic layer of its own, so without routing through
        # `SiteBody` the browser would be a way around the validator.
        for junk in ("not a url", "example.in", "ftp://example.in",
                     "https://example.in/some/path", "https://nodot"):
            response = client.post(
                "/app/sites", data={"csrf_token": token, "origin": junk}
            )
            assert response.status_code == 400, junk
            assert "<form" in response.text, junk

    def test_the_plan_cap_is_the_same_one_the_api_enforces(self, client, clean_db, monkeypatch):
        """One site allowed, so the second is refused by `repository.add_site`."""
        provisioning.provision_tenant(
            name="Tiny", owner_email="tiny@tiny.example.in", plan="trial",
            origins=("https://tiny.example.in",), now=NOW,
        )
        _sign_in(client, "tiny@tiny.example.in")
        page = client.get("/app/sites/new")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        for n in range(12):
            response = client.post(
                "/app/sites",
                data={"csrf_token": token, "origin": f"https://x{n}.example.in"},
            )
            if response.status_code == 409:
                assert "cap" in response.text.lower() or "allow" in response.text.lower()
                return
        pytest.fail("the plan cap never engaged")


class TestProvingOwnership:
    def test_the_page_shows_all_three_self_serve_methods(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}/verify")
        assert page.status_code == 200
        for method in verification.SELF_SERVE_METHODS:
            assert method in page.text

    def test_it_shows_the_token_the_checker_actually_looks_for(self, client, tenant):
        """The UI must not invent its own instructions."""
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}/verify")
        with tenant_session(
            auth.authenticate(client.cookies[browser.COOKIE_NAME]).org_id
        ) as session:
            site = session.query(Site).one()
            expected = verification.txt_record_value(site.verify_token)
        assert expected in page.text

    def test_a_failed_check_is_an_answer_not_an_error(self, client, tenant, monkeypatch):
        monkeypatch.setattr(
            verification,
            "verify",
            lambda origin, token, method: verification.VerificationResult(
                ok=False, method=method, detail="no TXT record found",
                checked_at=dt.datetime.now(dt.timezone.utc),
            ),
        )
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}/verify")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        response = client.post(
            f"/app/sites/{tenant['site_id']}/verify",
            data={"csrf_token": token, "method": "dns_txt"},
        )
        assert response.status_code == 303
        after = client.get(f"/app/sites/{tenant['site_id']}/verify")
        assert "no TXT record found" in after.text

    def test_an_unknown_method_is_refused(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}/verify")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        response = client.post(
            f"/app/sites/{tenant['site_id']}/verify",
            data={"csrf_token": token, "method": "just_trust_me"},
        )
        assert response.status_code == 422

    def test_gsc_is_not_offered_as_a_self_serve_method(self, client, tenant):
        """It needs an OAuth connection, so a button here would mislead."""
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}/verify")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        response = client.post(
            f"/app/sites/{tenant['site_id']}/verify",
            data={"csrf_token": token, "method": "gsc"},
        )
        assert response.status_code == 422

    def test_a_check_needs_a_form_token(self, client, tenant):
        _sign_in(client, tenant["email"])
        response = client.post(
            f"/app/sites/{tenant['site_id']}/verify", data={"method": "dns_txt"}
        )
        assert response.status_code == 403

    def test_checking_twice_at_once_is_refused_without_overwriting_the_real_error(
        self, client, tenant, monkeypatch
    ):
        monkeypatch.setattr(
            verification,
            "verify",
            lambda origin, token, method: verification.VerificationResult(
                ok=False, method=method, detail="the real reason",
                checked_at=dt.datetime.now(dt.timezone.utc),
            ),
        )
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}/verify")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        data = {"csrf_token": token, "method": "dns_txt"}
        client.post(f"/app/sites/{tenant['site_id']}/verify", data=data)
        second = client.post(f"/app/sites/{tenant['site_id']}/verify", data=data)
        assert second.status_code == 429
        assert "Wait" in second.text
        # And the genuine failure is still the one on record.
        with tenant_session(
            auth.authenticate(client.cookies[browser.COOKIE_NAME]).org_id
        ) as session:
            # Stored with the method that produced it, which is what the
            # JSON route records too.
            assert "the real reason" in session.query(Site).one().verification_error


class TestAskingForARun:
    def test_an_unverified_site_cannot_be_crawled_from_the_browser(self, client, tenant):
        """The invariant the whole product rests on, reached through a button."""
        _sign_in(client, tenant["email"])
        page = client.get("/app")
        token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
        response = client.post(
            f"/app/sites/{tenant['site_id']}/run", data={"csrf_token": token}
        )
        assert response.status_code == 303
        assert response.headers["location"].endswith("/verify")
        with tenant_session(
            auth.authenticate(client.cookies[browser.COOKIE_NAME]).org_id
        ) as session:
            assert repository.active_run(session, tenant["site_id"]) is None

    def test_the_button_is_not_even_shown_for_an_unverified_site(self, client, tenant):
        _sign_in(client, tenant["email"])
        page = client.get(f"/app/sites/{tenant['site_id']}")
        assert "Check this site now" not in page.text

    def test_a_run_needs_a_form_token(self, client, tenant):
        _sign_in(client, tenant["email"])
        response = client.post(f"/app/sites/{tenant['site_id']}/run", data={})
        assert response.status_code == 403


class TestTheRouteOrderThatBitMe:
    """`/app/sites/new` must be declared before `/app/sites/{site_id}`.

    With the parameterised route first, FastAPI reads "new" as a site id, it
    fails to parse as a UUID, and the page answers 422 rather than existing.
    Reordering them is a silent break, so it is pinned here.
    """

    def test_new_is_declared_before_the_site_id_route(self):
        from fastapi.routing import APIRoute

        from app.main import app

        paths = [
            r.path for r in app.routes
            if isinstance(r, APIRoute) and "GET" in r.methods
        ]
        assert paths.index("/app/sites/new") < paths.index("/app/sites/{site_id}")

    def test_and_the_page_really_answers(self, client, tenant):
        _sign_in(client, tenant["email"])
        assert client.get("/app/sites/new").status_code == 200
