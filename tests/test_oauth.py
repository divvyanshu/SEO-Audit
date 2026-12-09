"""The OAuth flow, with Google replaced by a function.

Every outbound call goes through an injected transport, so these tests cover
the decisions - what goes in the URL, what is refused, what counts as a dead
grant - without a network. The two that matter most are
`test_the_verifier_never_appears_in_the_url` (PKCE is pointless if the verifier
travels through the browser) and the allowlist test (the one thing standing in
for `url_safety` on this path).
"""

from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from app import oauth

CONFIG = oauth.ClientConfig(
    client_id="client-id.apps.googleusercontent.com",
    client_secret="client-secret",
    redirect_uri="https://app.example.in/oauth/google/callback",
)


def _id_token(email: str) -> str:
    """A minimally plausible id_token. Only the payload segment is read."""
    payload = base64.urlsafe_b64encode(
        json.dumps({"email": email, "sub": "1234"}).encode()
    ).decode().rstrip("=")
    return f"header.{payload}.signature"


def _ok(**extra):
    body = {
        "access_token": "ya29.access",
        "expires_in": 3599,
        "scope": f"{oauth.GSC_SCOPE} openid email",
        "refresh_token": "1//refresh",
        "id_token": _id_token("owner@example.in"),
    }
    body.update(extra)
    calls = []

    def transport(url, form):
        calls.append((url, form))
        return 200, body

    transport.calls = calls
    return transport


def _fail(status, payload):
    def transport(url, form):
        return status, payload

    return transport


class TestPkce:
    def test_the_challenge_is_unpadded_base64url_sha256(self):
        import hashlib

        verifier = oauth.new_code_verifier()
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        assert oauth.code_challenge(verifier) == expected
        assert "=" not in oauth.code_challenge(verifier)

    def test_the_verifier_is_within_the_rfc_length_range(self):
        for _ in range(20):
            assert 43 <= len(oauth.new_code_verifier()) <= 128

    def test_verifiers_are_not_reused(self):
        assert len({oauth.new_code_verifier() for _ in range(50)}) == 50


class TestAuthorisationUrl:
    def _params(self, **kwargs):
        url = oauth.authorisation_url(
            state="state-value", verifier="v" * 64, config=CONFIG, **kwargs
        )
        return url, parse_qs(urlsplit(url).query)

    def test_it_points_at_google(self):
        url, _ = self._params()
        assert url.startswith(oauth.AUTH_ENDPOINT + "?")

    def test_the_verifier_never_appears_in_the_url(self):
        """PKCE's whole value: the browser sees the challenge, never the verifier."""
        url, params = self._params()
        assert "v" * 64 not in url
        assert params["code_challenge"] == [oauth.code_challenge("v" * 64)]
        assert params["code_challenge_method"] == ["S256"]

    def test_the_client_secret_never_appears_in_the_url(self):
        url, _ = self._params()
        assert CONFIG.client_secret not in url

    def test_offline_access_with_consent_is_requested(self):
        """Without both, Google returns no refresh token on a repeat grant."""
        _, params = self._params()
        assert params["access_type"] == ["offline"]
        assert params["prompt"] == ["consent"]

    def test_the_scope_is_read_only_search_console_plus_identity(self):
        _, params = self._params()
        scopes = params["scope"][0].split()
        assert oauth.GSC_SCOPE in scopes
        assert set(scopes) == set(oauth.SCOPES)
        assert not any("webmasters" in s and "readonly" not in s for s in scopes)

    def test_granted_scopes_are_not_inherited(self):
        _, params = self._params()
        assert params["include_granted_scopes"] == ["false"]

    def test_state_and_redirect_are_passed_through(self):
        _, params = self._params()
        assert params["state"] == ["state-value"]
        assert params["redirect_uri"] == [CONFIG.redirect_uri]

    def test_a_login_hint_is_optional_and_forwarded(self):
        _, without = self._params()
        assert "login_hint" not in without
        _, with_hint = self._params(login_hint="owner@example.in")
        assert with_hint["login_hint"] == ["owner@example.in"]


class TestState:
    def test_the_state_carries_the_org_and_a_random_half(self):
        state = oauth.new_state("11111111-2222-3333-4444-555555555555")
        assert oauth.org_of_state(state) == "11111111-2222-3333-4444-555555555555"
        assert len(state.split(".", 1)[1]) >= 32

    def test_states_are_unguessable(self):
        assert len({oauth.new_state("org") for _ in range(50)}) == 50

    def test_a_malformed_state_is_rejected(self):
        for bad in ("", "no-dot", ".", "org."):
            with pytest.raises(oauth.OAuthError):
                oauth.org_of_state(bad)


class TestClientConfig:
    def test_missing_variables_are_named(self):
        with pytest.raises(oauth.OAuthConfigError) as caught:
            oauth.client_config({})
        message = str(caught.value)
        for name in (oauth.CLIENT_ID_ENV, oauth.CLIENT_SECRET_ENV, oauth.REDIRECT_URI_ENV):
            assert name in message

    def test_blank_counts_as_missing(self):
        env = {
            oauth.CLIENT_ID_ENV: "   ",
            oauth.CLIENT_SECRET_ENV: "s",
            oauth.REDIRECT_URI_ENV: "https://x/cb",
        }
        assert not oauth.is_configured(env)

    def test_a_complete_environment_is_configured(self):
        env = {
            oauth.CLIENT_ID_ENV: "id",
            oauth.CLIENT_SECRET_ENV: "secret",
            oauth.REDIRECT_URI_ENV: "https://x/cb",
        }
        assert oauth.is_configured(env)
        assert oauth.client_config(env).client_id == "id"


class TestEndpointAllowlist:
    """This module bypasses `url_safety`; the allowlist is what replaces it."""

    def test_an_arbitrary_url_is_refused(self):
        with pytest.raises(oauth.OAuthError) as caught:
            oauth._post("https://evil.example/token", {}, lambda u, f: (200, {}))
        assert "not a known Google endpoint" in str(caught.value)

    def test_the_metadata_service_is_refused(self):
        """The SSRF target the invariant exists for."""
        with pytest.raises(oauth.OAuthError):
            oauth._post("http://169.254.169.254/token", {}, lambda u, f: (200, {}))

    def test_only_two_endpoints_are_allowed(self):
        assert oauth.ALLOWED_ENDPOINTS == {oauth.TOKEN_ENDPOINT, oauth.REVOKE_ENDPOINT}
        assert oauth.AUTH_ENDPOINT not in oauth.ALLOWED_ENDPOINTS


class TestExchangeCode:
    def test_a_successful_exchange_returns_both_tokens(self):
        transport = _ok()
        result = oauth.exchange_code(
            "auth-code", verifier="v" * 64, config=CONFIG, transport=transport
        )
        assert result.refresh_token == "1//refresh"
        assert result.access_token == "ya29.access"
        assert result.account_email == "owner@example.in"
        assert result.grants_gsc

    def test_the_verifier_and_secret_go_in_the_post_body(self):
        transport = _ok()
        oauth.exchange_code(
            "auth-code", verifier="v" * 64, config=CONFIG, transport=transport
        )
        url, form = transport.calls[0]
        assert url == oauth.TOKEN_ENDPOINT
        assert form["code_verifier"] == "v" * 64
        assert form["client_secret"] == CONFIG.client_secret
        assert form["grant_type"] == "authorization_code"

    def test_the_stored_redirect_uri_wins(self):
        """It has to match the authorisation request, not today's config."""
        transport = _ok()
        oauth.exchange_code(
            "code",
            verifier="v" * 64,
            config=CONFIG,
            redirect_uri="https://old.example/cb",
            transport=transport,
        )
        assert transport.calls[0][1]["redirect_uri"] == "https://old.example/cb"

    def test_no_refresh_token_fails_the_connection_now(self):
        """Rather than working for an hour and then silently stopping."""
        transport = _ok(refresh_token=None)
        with pytest.raises(oauth.OAuthError) as caught:
            oauth.exchange_code(
                "code", verifier="v", config=CONFIG, transport=transport
            )
        assert "refresh token" in str(caught.value)

    def test_a_grant_without_search_console_is_refused(self):
        transport = _ok(scope="openid email")
        with pytest.raises(oauth.OAuthError) as caught:
            oauth.exchange_code(
                "code", verifier="v", config=CONFIG, transport=transport
            )
        assert "Search Console" in str(caught.value)

    def test_an_error_response_carries_googles_description(self):
        transport = _fail(
            400, {"error": "invalid_grant", "error_description": "Bad Request"}
        )
        with pytest.raises(oauth.OAuthError) as caught:
            oauth.exchange_code(
                "code", verifier="v", config=CONFIG, transport=transport
            )
        assert "invalid_grant" in str(caught.value)
        assert "Bad Request" in str(caught.value)

    def test_a_response_without_an_access_token_is_unusable(self):
        transport = _fail(200, {"refresh_token": "1//r"})
        with pytest.raises(oauth.OAuthError):
            oauth.exchange_code("code", verifier="v", config=CONFIG, transport=transport)

    def test_a_broken_id_token_costs_only_the_email(self):
        """The email is a display detail; it must not break a valid connection."""
        transport = _ok(id_token="not-a-jwt")
        result = oauth.exchange_code(
            "code", verifier="v", config=CONFIG, transport=transport
        )
        assert result.account_email is None
        assert result.refresh_token == "1//refresh"


class TestRefresh:
    def test_a_refresh_returns_a_new_access_token(self):
        transport = _ok(refresh_token=None)
        result = oauth.refresh_access_token(
            "1//refresh", config=CONFIG, transport=transport
        )
        assert result.access_token == "ya29.access"
        assert transport.calls[0][1]["grant_type"] == "refresh_token"

    @pytest.mark.parametrize(
        "error", ["invalid_grant", "invalid_client", "unauthorized_client"]
    )
    def test_a_dead_grant_is_permanent(self, error):
        transport = _fail(400, {"error": error})
        with pytest.raises(oauth.TokenRefreshFailed) as caught:
            oauth.refresh_access_token("1//r", config=CONFIG, transport=transport)
        assert caught.value.permanent

    @pytest.mark.parametrize("status", [429, 500, 503])
    def test_a_server_problem_is_not_permanent(self, status):
        """A 503 must not cost the customer their connection."""
        transport = _fail(status, {"error": "backendError"})
        with pytest.raises(oauth.TokenRefreshFailed) as caught:
            oauth.refresh_access_token("1//r", config=CONFIG, transport=transport)
        assert not caught.value.permanent

    def test_a_transport_crash_is_not_evidence_about_the_credential(self):
        def boom(url, form):
            raise ConnectionResetError("network went away")

        with pytest.raises(oauth.TokenRefreshFailed) as caught:
            oauth.refresh_access_token("1//r", config=CONFIG, transport=boom)
        assert not caught.value.permanent

    def test_a_refusal_to_post_is_not_swallowed(self):
        """An allowlist violation is a bug, not a retryable network event."""
        with pytest.raises(oauth.OAuthError) as caught:
            oauth._post("https://evil.example", {}, None)
        assert not isinstance(caught.value, oauth.TokenRefreshFailed)


class TestRevoke:
    def test_a_successful_revoke_reports_true(self):
        calls = []

        def transport(url, form):
            calls.append((url, form))
            return 200, {}

        assert oauth.revoke("1//r", transport=transport)
        assert calls[0][0] == oauth.REVOKE_ENDPOINT

    def test_a_failure_is_reported_but_not_raised(self):
        """Disconnecting locally must not depend on Google answering."""
        assert not oauth.revoke("1//r", transport=_fail(400, {"error": "x"}))

        def boom(url, form):
            raise TimeoutError

        assert not oauth.revoke("1//r", transport=boom)
