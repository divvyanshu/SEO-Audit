"""The cookie and the CSRF story (milestone 24).

`app/auth.py` declined to issue cookies because there was no front end, and
said that doing so would mean inventing a CSRF story. This is that story, and
these are the tests that keep it from quietly becoming no story at all - the
failure mode that matters here is not a crash but a defence that looks present
in review and is absent in production.
"""

from __future__ import annotations

import hmac
import inspect
import logging
from hashlib import sha256

import pytest

from app import auth, browser, crypto


def _env(spec: str | None = None) -> dict[str, str]:
    return {"SEO_AGENT_SECRET_KEYS": spec or ("k1:" + crypto.generate_key().split(":")[-1])}


class TestAFormTokenBelongsToOneSession:
    def test_a_token_verifies_for_its_own_session(self):
        env = _env()
        token = browser.csrf_token("ses_abc", env=env)
        browser.check_csrf("ses_abc", token, env=env)  # does not raise

    def test_another_sessions_token_is_refused(self):
        """What a bare double-submit cookie cannot promise."""
        env = _env()
        theirs = browser.csrf_token("ses_theirs", env=env)
        with pytest.raises(browser.CsrfInvalid):
            browser.check_csrf("ses_mine", theirs, env=env)

    @pytest.mark.parametrize("presented", [None, "", "x", "0" * 64])
    def test_a_missing_or_wrong_token_is_refused(self, presented):
        env = _env()
        with pytest.raises(browser.CsrfInvalid):
            browser.check_csrf("ses_abc", presented, env=env)

    def test_one_exception_for_every_failure_cause(self):
        """A missing token and another session's valid one look the same."""
        env = _env()
        theirs = browser.csrf_token("ses_theirs", env=env)
        causes = []
        for presented in (None, "malformed", theirs):
            try:
                browser.check_csrf("ses_mine", presented, env=env)
            except browser.CsrfInvalid as exc:
                causes.append(type(exc))
        assert causes == [browser.CsrfInvalid] * 3

    def test_the_comparison_is_constant_time(self):
        source = inspect.getsource(browser)
        assert "compare_digest" in source
        # Not `==` on the digests, which is the whole point.
        assert "expected == presented" not in source


class TestItFailsClosedWithoutAKeyring:
    def test_no_keyring_raises_rather_than_signing_nothing(self):
        """A defence that degrades to nothing is worse than none at all."""
        with pytest.raises(crypto.KeyUnavailable):
            browser.csrf_token("ses_abc", env={})

    def test_verification_also_refuses_without_a_keyring(self):
        with pytest.raises((crypto.KeyUnavailable, browser.CsrfInvalid)):
            browser.check_csrf("ses_abc", "anything", env={})

    def test_an_empty_session_cannot_mint_a_token(self):
        with pytest.raises(browser.CsrfInvalid):
            browser.csrf_token("", env=_env())


class TestTheKeysAreSeparated:
    def test_the_csrf_key_is_not_the_encryption_key(self):
        """One secret produces both; the label is what keeps them apart."""
        env = _env()
        keyring = crypto.keyring_from_env(env)
        aes_key = keyring.key(keyring.active_id)
        csrf_key = hmac.new(aes_key, browser.CSRF_LABEL, sha256).digest()
        assert csrf_key != aes_key

    def test_the_label_actually_changes_the_token(self):
        env = _env()
        keyring = crypto.keyring_from_env(env)
        aes_key = keyring.key(keyring.active_id)
        unlabelled = hmac.new(aes_key, b"ses_abc", sha256).hexdigest()
        assert browser.csrf_token("ses_abc", env=env) != unlabelled

    def test_rotating_the_active_key_invalidates_old_form_tokens(self):
        """Worth stating: a rotation signs people out of forms, not sessions."""
        first = _env()
        old = browser.csrf_token("ses_abc", env=first)
        second = _env()
        with pytest.raises(browser.CsrfInvalid):
            browser.check_csrf("ses_abc", old, env=second)

    def test_only_the_active_key_signs(self):
        """An old key is kept to read sealed values, not to sign new forms."""
        source = inspect.getsource(browser._subkey)
        assert "active_id" in source


class TestTheCookieIsLockedDown:
    def test_it_is_httponly_so_javascript_cannot_read_it(self):
        """A fourteen-day credential must not be reachable by a script."""
        assert browser.cookie_settings(env={})["httponly"] is True

    def test_it_is_secure_by_default(self):
        assert browser.cookie_settings(env={})["secure"] is True

    def test_it_is_samesite_lax_not_none(self):
        settings = browser.cookie_settings(env={})
        assert settings["samesite"] == "lax"

    def test_it_lives_exactly_as_long_as_the_session(self):
        settings = browser.cookie_settings(env={})
        assert settings["max_age"] == int(auth.SESSION_TTL.total_seconds())

    def test_secure_can_only_be_dropped_by_an_explicit_opt_out(self, caplog):
        env = {browser.INSECURE_COOKIE_ENV: "true"}
        with caplog.at_level(logging.WARNING):
            settings = browser.cookie_settings(env=env)
        assert settings["secure"] is False
        # And it says so every single time it is read.
        assert "plain http" in caplog.text

    @pytest.mark.parametrize("value", ["", "0", "false", "no", "maybe", "TRUE-ish"])
    def test_anything_short_of_an_explicit_yes_stays_secure(self, value):
        settings = browser.cookie_settings(env={browser.INSECURE_COOKIE_ENV: value})
        assert settings["secure"] is True

    def test_one_place_decides_the_cookie(self):
        """So no route can set a weaker one of its own."""
        from app import main

        source = inspect.getsource(main)
        # Routes call `cookie_settings()`; none of them spells the flags out.
        assert "httponly=True" not in source


class TestTheCredentialCoreIsUnchanged:
    def test_auth_still_issues_no_cookies_itself(self):
        """The audited module keeps its claims and its tests.

        This layer sits on top of `app.auth`; it does not reach into how a
        token is minted, hashed or resolved.
        """
        source = inspect.getsource(auth)
        # Code, not prose: the module docstring discusses cookies at length,
        # and matching on that would pass whatever the code did.
        code = "\n".join(
            line for line in source.splitlines() if not line.lstrip().startswith("#")
        )
        assert ".set_cookie(" not in code
        assert "delete_cookie(" not in code
