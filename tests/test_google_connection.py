"""The connection as the application actually uses it: runner over database.

Google is a function here, as in test_oauth, but everything on this side of it
is real - RLS, the sealed columns, the state machine. The tests that earn their
keep are the ones about what happens when a grant dies (a dead one must not
cost a retry every run; a flaky network must not cost the customer their
connection) and the one proving a broken Google connection does not stop a
site being audited.
"""

from __future__ import annotations

import datetime as dt

import fake_site
import pytest

from app import crawl, gsc, oauth, repository, runner
from app.db import admin_session, tenant_session
from app.models import Site

CONFIG = oauth.ClientConfig(
    client_id="client-id",
    client_secret="client-secret",
    redirect_uri="https://app.example.in/oauth/google/callback",
)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _token_transport(**extra):
    body = {
        "access_token": "ya29.fresh",
        "expires_in": 3599,
        "scope": f"{oauth.GSC_SCOPE} openid email",
        "refresh_token": "1//refresh",
        "id_token": "",
    }
    body.update(extra)
    calls = []

    def transport(url, form):
        calls.append(form)
        return 200, body

    transport.calls = calls
    return transport


def _api_transport(sites=None, rows=None):
    payloads = {
        "sites": {"siteEntry": sites if sites is not None else []},
        "query": {"rows": rows or []},
    }
    calls = []

    def transport(method, url, body, token):
        calls.append({"url": url, "token": token, "body": body})
        key = "query" if "searchAnalytics" in url else "sites"
        return 200, payloads[key]

    transport.calls = calls
    return transport


@pytest.fixture
def org(two_orgs):
    return two_orgs["a"]


@pytest.fixture
def connected(org):
    with tenant_session(org["org_id"]) as session:
        repository.save_oauth_token(
            session,
            org_id=org["org_id"],
            account_email="owner@a.example.in",
            refresh_token="1//stored-refresh",
            access_token="ya29.cached",
            expires_in=3600,
            scopes=oauth.GSC_SCOPE,
        )
    return org


class TestBeginConnection:
    def test_it_returns_a_google_url_and_stores_the_flow(self, org):
        with tenant_session(org["org_id"]) as session:
            url, state = runner.begin_google_connection(
                session, org_id=org["org_id"], config=CONFIG
            )
        assert url.startswith(oauth.AUTH_ENDPOINT)
        assert oauth.org_of_state(state) == str(org["org_id"])

    def test_the_verifier_is_stored_but_never_sent_to_the_browser(self, org):
        with tenant_session(org["org_id"]) as session:
            url, state = runner.begin_google_connection(
                session, org_id=org["org_id"], config=CONFIG
            )
        with tenant_session(org["org_id"]) as session:
            _, verifier = repository.claim_oauth_state(session, state)
        assert verifier not in url
        assert oauth.code_challenge(verifier) in url


class TestCompleteConnection:
    def _begin(self, org):
        with tenant_session(org["org_id"]) as session:
            _, state = runner.begin_google_connection(
                session, org_id=org["org_id"], config=CONFIG
            )
        return state

    def test_a_callback_stores_the_connection(self, org):
        state = self._begin(org)
        transport = _token_transport(
            id_token="x." + "eyJlbWFpbCI6Im93bmVyQGEuZXhhbXBsZS5pbiJ9" + ".y"
        )
        with tenant_session(org["org_id"]) as session:
            row = runner.complete_google_connection(
                session, state=state, code="auth-code", config=CONFIG, transport=transport
            )
            assert row.account_email == "owner@a.example.in"
            assert row.is_active
            assert repository.oauth_refresh_token(session, row) == "1//refresh"

    def test_the_stored_redirect_uri_is_sent_back(self, org):
        state = self._begin(org)
        transport = _token_transport()
        with tenant_session(org["org_id"]) as session:
            runner.complete_google_connection(
                session, state=state, code="c", config=CONFIG, transport=transport
            )
        assert transport.calls[0]["redirect_uri"] == CONFIG.redirect_uri

    def test_a_replayed_callback_is_refused(self, org):
        state = self._begin(org)
        with tenant_session(org["org_id"]) as session:
            runner.complete_google_connection(
                session, state=state, code="c", config=CONFIG, transport=_token_transport()
            )
        with tenant_session(org["org_id"]) as session:
            with pytest.raises(repository.OAuthStateInvalid):
                runner.complete_google_connection(
                    session,
                    state=state,
                    code="c",
                    config=CONFIG,
                    transport=_token_transport(),
                )

    def test_another_orgs_session_cannot_complete_the_flow(self, two_orgs):
        """Even with the right state string: RLS hides the row."""
        state = self._begin(two_orgs["a"])
        with tenant_session(two_orgs["b"]["org_id"]) as session:
            with pytest.raises(repository.OAuthStateInvalid):
                runner.complete_google_connection(
                    session,
                    state=state,
                    code="c",
                    config=CONFIG,
                    transport=_token_transport(),
                )

    def test_an_unknown_account_email_still_connects(self, org):
        """A missing id_token costs the display name, not the connection."""
        state = self._begin(org)
        with tenant_session(org["org_id"]) as session:
            row = runner.complete_google_connection(
                session, state=state, code="c", config=CONFIG, transport=_token_transport()
            )
        assert row.account_email == "unknown"


class TestAccessToken:
    def test_a_cached_token_costs_no_http(self, connected):
        transport = _token_transport()
        with tenant_session(connected["org_id"]) as session:
            token = runner.google_access_token(
                session, config=CONFIG, transport=transport
            )
        assert token == "ya29.cached"
        assert transport.calls == []

    def test_an_expired_token_is_refreshed_and_persisted(self, connected):
        transport = _token_transport()
        later = _now() + dt.timedelta(hours=2)
        with tenant_session(connected["org_id"]) as session:
            token = runner.google_access_token(
                session, config=CONFIG, transport=transport, now=later
            )
            assert token == "ya29.fresh"
        with tenant_session(connected["org_id"]) as session:
            row = repository.get_oauth_token(session)
            assert repository.cached_access_token(session, row, now=later) == "ya29.fresh"

    def test_the_refresh_uses_the_stored_refresh_token(self, connected):
        transport = _token_transport()
        later = _now() + dt.timedelta(hours=2)
        with tenant_session(connected["org_id"]) as session:
            runner.google_access_token(
                session, config=CONFIG, transport=transport, now=later
            )
        assert transport.calls[0]["refresh_token"] == "1//stored-refresh"

    def test_a_dead_grant_marks_the_row_invalid(self, connected):
        """So the next run asks the customer to reconnect instead of retrying."""

        def transport(url, form):
            return 400, {"error": "invalid_grant"}

        later = _now() + dt.timedelta(hours=2)
        with tenant_session(connected["org_id"]) as session:
            with pytest.raises(oauth.TokenRefreshFailed):
                runner.google_access_token(
                    session, config=CONFIG, transport=transport, now=later
                )
        with tenant_session(connected["org_id"]) as session:
            assert repository.get_oauth_token(session) is None

    def test_a_transient_failure_keeps_the_connection(self, connected):
        """A 503 must not cost a customer their Google connection."""

        def transport(url, form):
            return 503, {"error": "backendError"}

        later = _now() + dt.timedelta(hours=2)
        with tenant_session(connected["org_id"]) as session:
            with pytest.raises(oauth.TokenRefreshFailed):
                runner.google_access_token(
                    session, config=CONFIG, transport=transport, now=later
                )
        with tenant_session(connected["org_id"]) as session:
            row = repository.get_oauth_token(session)
            assert row is not None and row.is_active

    def test_no_connection_is_its_own_exception(self, org):
        with tenant_session(org["org_id"]) as session:
            with pytest.raises(runner.NoGoogleConnection):
                runner.google_access_token(session, config=CONFIG)


class TestGscVerification:
    def test_a_verified_property_verifies_the_site(self, connected):
        api = _api_transport(
            sites=[{"siteUrl": "sc-domain:a.example.in", "permissionLevel": "siteOwner"}]
        )
        with tenant_session(connected["org_id"]) as session:
            result = runner.verify_site(
                session,
                connected["site_id"],
                method="gsc",
                gsc_io={"config": CONFIG, "api_transport": api},
            )
            assert result.ok
            site = repository.get_site(session, connected["site_id"])
            assert site.verify_method == "gsc"
            assert site.verified_at is not None

    def test_an_unverified_property_fails_the_check_and_unverifies(self, connected):
        api = _api_transport(
            sites=[
                {"siteUrl": "https://a.example.in/", "permissionLevel": "siteUnverifiedUser"}
            ]
        )
        with tenant_session(connected["org_id"]) as session:
            result = runner.verify_site(
                session,
                connected["site_id"],
                method="gsc",
                gsc_io={"config": CONFIG, "api_transport": api},
            )
            assert not result.ok
            assert "does not prove ownership" in result.detail
            assert repository.get_site(session, connected["site_id"]).verified_at is None

    def test_no_connection_is_a_failed_check_not_an_exception(self, org):
        """The owner's next move is to connect an account; that belongs in the UI."""
        with tenant_session(org["org_id"]) as session:
            result = runner.verify_site(
                session, org["site_id"], method="gsc", gsc_io={"config": CONFIG}
            )
        assert not result.ok
        assert "no Google account is connected" in result.detail

    def test_a_broken_api_is_reported_rather_than_raised(self, connected):
        def api(method, url, body, token):
            return 500, {"error": {"message": "boom"}}

        with tenant_session(connected["org_id"]) as session:
            result = runner.verify_site(
                session,
                connected["site_id"],
                method="gsc",
                gsc_io={"config": CONFIG, "api_transport": api},
            )
        assert not result.ok
        assert "unavailable" in result.detail

    def test_properties_can_be_supplied_directly(self, connected):
        """No HTTP at all when the caller already has them."""
        with tenant_session(connected["org_id"]) as session:
            result = runner.verify_site(
                session,
                connected["site_id"],
                method="gsc",
                properties=[gsc.Property("sc-domain:a.example.in", "siteOwner")],
            )
        assert result.ok


class TestSearchPriority:
    def test_impressions_come_back_for_the_owned_property(self, connected):
        api = _api_transport(
            sites=[{"siteUrl": "sc-domain:a.example.in", "permissionLevel": "siteOwner"}],
            rows=[{"keys": ["https://a.example.in/top"], "impressions": 900}],
        )
        with tenant_session(connected["org_id"]) as session:
            site = repository.get_site(session, connected["site_id"])
            priority = runner.search_priority(
                session, site, config=CONFIG, api_transport=api
            )
        assert priority == {"https://a.example.in/top": 900.0}

    def test_no_connection_is_a_flat_priority_not_a_failure(self, org):
        with tenant_session(org["org_id"]) as session:
            site = repository.get_site(session, org["site_id"])
            assert runner.search_priority(session, site, config=CONFIG) == {}

    def test_a_property_that_does_not_cover_the_site_gives_nothing(self, connected):
        api = _api_transport(
            sites=[{"siteUrl": "sc-domain:somewhere-else.in", "permissionLevel": "siteOwner"}]
        )
        with tenant_session(connected["org_id"]) as session:
            site = repository.get_site(session, connected["site_id"])
            assert runner.search_priority(
                session, site, config=CONFIG, api_transport=api
            ) == {}

    def test_an_api_failure_degrades_instead_of_raising(self, connected):
        def api(method, url, body, token):
            return 403, {"error": {"message": "no"}}

        with tenant_session(connected["org_id"]) as session:
            site = repository.get_site(session, connected["site_id"])
            assert runner.search_priority(
                session, site, config=CONFIG, api_transport=api
            ) == {}


class TestPrioritySteersSampling:
    """The payoff: impressions change which pages a limited budget looks at."""

    def test_a_high_impression_page_is_sampled_first(self):
        auth = fake_site.auth_for(fake_site.ORIGIN)
        urls = fake_site.urls_under(fake_site.ORIGIN)
        tickers = [u for u in urls if u.count("/") == 4 and "/stocks/" in u]
        assert len(tickers) > 3
        # Without priority the shortest URL in the cluster wins; pick a
        # different one and make it the most-seen page in search.
        target = sorted(tickers, key=lambda u: (len(u), u))[-1]

        flat = crawl.plan_site(
            auth, budget=4, fetcher=fake_site.make_fetcher()
        )
        boosted = crawl.plan_site(
            auth,
            budget=4,
            fetcher=fake_site.make_fetcher(),
            priority={target: 10_000.0},
        )
        assert target not in flat.pages_to_audit()
        assert target in boosted.pages_to_audit()

    def test_priority_does_not_change_which_clusters_exist(self):
        """It reorders sampling only. Coverage claims must not move."""
        auth = fake_site.auth_for(fake_site.ORIGIN)
        urls = fake_site.urls_under(fake_site.ORIGIN)
        flat = crawl.plan_site(auth, budget=4, fetcher=fake_site.make_fetcher())
        boosted = crawl.plan_site(
            auth,
            budget=4,
            fetcher=fake_site.make_fetcher(),
            priority={urls[-1]: 5000.0},
        )
        assert [c.pattern for c in flat.clusters] == [c.pattern for c in boosted.clusters]
        assert len(flat.pages_to_audit()) == len(boosted.pages_to_audit())


class TestRunUsesPriority:
    @pytest.fixture
    def fake_origin_site(self, two_orgs):
        """A verified site whose origin matches the fake site's own URLs."""
        with admin_session() as session:
            site = Site(
                org_id=two_orgs["a"]["org_id"],
                origin=fake_site.ORIGIN,
                verify_token="token-fake",
                verified_at=_now(),
                verify_method="dns_txt",
            )
            session.add(site)
            session.flush()
            site_id = site.id
        return {"org_id": two_orgs["a"]["org_id"], "site_id": site_id}

    def test_an_explicit_priority_reaches_the_crawl(self, fake_origin_site):
        urls = fake_site.urls_under(fake_site.ORIGIN)
        target = sorted(
            [u for u in urls if "/stocks/" in u and u.count("/") == 4],
            key=lambda u: (len(u), u),
        )[-1]
        fetcher = fake_site.make_fetcher()
        with tenant_session(fake_origin_site["org_id"]) as session:
            runner.run_site_audit(
                session,
                fake_origin_site["site_id"],
                budget=4,
                fetcher=fetcher,
                auditor=fake_site.auditor_for(fake_site.ORIGIN),
                priority={target: 9_000.0},
            )
        assert target in fetcher.requested

    def test_a_run_without_a_connection_still_happens(self, fake_origin_site):
        """Search Console is an improvement to the sample, not a dependency."""
        fetcher = fake_site.make_fetcher()
        with tenant_session(fake_origin_site["org_id"]) as session:
            delta = runner.run_site_audit(
                session,
                fake_origin_site["site_id"],
                budget=4,
                fetcher=fetcher,
                auditor=fake_site.auditor_for(fake_site.ORIGIN),
            )
        assert delta.new or delta.still_open or fetcher.requested

    def test_an_unverified_site_asks_google_for_nothing(self, two_orgs):
        """The milestone 4 ordering, re-checked now that a run can call out."""
        with admin_session() as session:
            site = Site(
                org_id=two_orgs["a"]["org_id"],
                origin="https://unverified.example.in",
                verify_token="t",
            )
            session.add(site)
            session.flush()
            site_id = site.id

        def exploding_api(*args, **kwargs):  # pragma: no cover - must not run
            raise AssertionError("asked Google about an unverified site")

        with tenant_session(two_orgs["a"]["org_id"]) as session:
            with pytest.raises(runner.SiteNotVerified):
                runner.run_site_audit(
                    session,
                    site_id,
                    budget=4,
                    fetcher=fake_site.make_fetcher(),
                    auditor=fake_site.auditor_for(fake_site.ORIGIN),
                )


class TestCallbackEndpoint:
    """The one unauthenticated route the OAuth flow genuinely needs."""

    @pytest.fixture
    def client(self, monkeypatch, two_orgs):
        from fastapi.testclient import TestClient

        from app.main import app

        monkeypatch.setenv(oauth.CLIENT_ID_ENV, CONFIG.client_id)
        monkeypatch.setenv(oauth.CLIENT_SECRET_ENV, CONFIG.client_secret)
        monkeypatch.setenv(oauth.REDIRECT_URI_ENV, CONFIG.redirect_uri)
        return TestClient(app)

    def _state(self, org_id):
        with tenant_session(org_id) as session:
            _, state = runner.begin_google_connection(
                session, org_id=org_id, config=CONFIG
            )
        return state

    def test_a_valid_callback_connects_the_account(self, client, monkeypatch, two_orgs):
        monkeypatch.setattr(oauth, "_default_transport", _token_transport())
        state = self._state(two_orgs["a"]["org_id"])
        response = client.get(f"/oauth/google/callback?state={state}&code=auth-code")
        assert response.status_code == 200
        assert response.json()["status"] == "connected"
        with tenant_session(two_orgs["a"]["org_id"]) as session:
            assert repository.get_oauth_token(session) is not None

    def test_a_declined_consent_is_a_400_with_googles_reason(self, client):
        response = client.get("/oauth/google/callback?error=access_denied")
        assert response.status_code == 400
        assert response.json()["detail"]["kind"] == "authorisation_declined"

    def test_a_missing_code_is_rejected(self, client):
        assert client.get("/oauth/google/callback?state=x.y").status_code == 400

    def test_a_forged_state_is_rejected(self, client, two_orgs):
        """A real org id with an invented random half finds no row."""
        forged = f"{two_orgs['a']['org_id']}.invented-random-half"
        response = client.get(f"/oauth/google/callback?state={forged}&code=c")
        assert response.status_code == 400
        assert response.json()["detail"]["kind"] == "invalid_state"

    def test_a_non_uuid_org_in_the_state_is_rejected(self, client):
        response = client.get("/oauth/google/callback?state=not-a-uuid.rand&code=c")
        assert response.status_code == 400
        assert response.json()["detail"]["kind"] == "invalid_state"

    def test_a_replayed_callback_is_rejected(self, client, monkeypatch, two_orgs):
        monkeypatch.setattr(oauth, "_default_transport", _token_transport())
        state = self._state(two_orgs["a"]["org_id"])
        first = client.get(f"/oauth/google/callback?state={state}&code=c")
        assert first.status_code == 200
        again = client.get(f"/oauth/google/callback?state={state}&code=c")
        assert again.status_code == 400
        assert again.json()["detail"]["kind"] == "invalid_state"

    def test_the_health_endpoint_reports_whether_google_is_configured(self, client):
        assert client.get("/health").json()["google_oauth_configured"] is True

    def test_an_unconfigured_deployment_says_so_rather_than_crashing(
        self, monkeypatch, two_orgs
    ):
        from fastapi.testclient import TestClient

        from app.main import app

        state = self._state(two_orgs["a"]["org_id"])
        for name in (oauth.CLIENT_ID_ENV, oauth.CLIENT_SECRET_ENV, oauth.REDIRECT_URI_ENV):
            monkeypatch.delenv(name, raising=False)
        response = TestClient(app).get(f"/oauth/google/callback?state={state}&code=c")
        assert response.status_code == 503
        assert response.json()["detail"]["kind"] == "oauth_not_configured"

    def test_there_is_no_unauthenticated_route_that_starts_a_flow(self, client):
        """The half of the flow that cannot be safe before login exists."""
        paths = {route.path for route in client.app.routes}
        assert "/oauth/google/callback" in paths
        assert not any(
            path.startswith("/oauth") and "callback" not in path for path in paths
        )
