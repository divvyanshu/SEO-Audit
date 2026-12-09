"""The token store against real Postgres: what reaches the disk, and what cannot.

Three tests here are the milestone's actual gate, and they need a database
rather than a mock to mean anything:

* `test_the_refresh_token_is_not_in_the_database` reads the raw column as
  superuser and asserts the plaintext is absent. This is the leaked-dump case.
* `test_a_ciphertext_moved_between_orgs_will_not_open` transplants one org's
  sealed value into another org's row and shows it fails. RLS stops the read;
  AAD stops the forgery.
* `test_a_state_cannot_be_used_twice` is the OAuth CSRF replay case.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import text

from app import crypto, oauth, repository
from app.db import admin_session, tenant_session
from app.models import OAuthToken


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


REFRESH = "1//0gLkJ-a-real-looking-google-refresh-token"


@pytest.fixture
def connected(two_orgs):
    """A Google connection for each org."""
    for label in ("a", "b"):
        with tenant_session(two_orgs[label]["org_id"]) as session:
            repository.save_oauth_token(
                session,
                org_id=two_orgs[label]["org_id"],
                account_email=f"owner@{label}.example.in",
                refresh_token=f"{REFRESH}-{label}",
                access_token=f"ya29.access-{label}",
                expires_in=3600,
                scopes=oauth.GSC_SCOPE,
            )
    return two_orgs


class TestEncryptionAtRest:
    def test_the_refresh_token_is_not_in_the_database(self, connected):
        """What a stolen dump would yield: envelopes, not credentials."""
        with admin_session() as session:
            rows = session.execute(
                text("select refresh_token_sealed, access_token_sealed from oauth_tokens")
            ).all()
        assert len(rows) == 2
        for sealed_refresh, sealed_access in rows:
            assert REFRESH not in sealed_refresh
            assert crypto.is_sealed(sealed_refresh)
            assert crypto.is_sealed(sealed_access)

    def test_no_column_anywhere_holds_the_plaintext(self, connected):
        """Belt and braces: grep the whole table, not just the columns we expect."""
        with admin_session() as session:
            dumped = session.execute(text("select oauth_tokens::text from oauth_tokens")).all()
        for (row_text,) in dumped:
            assert REFRESH not in row_text

    def test_it_round_trips_through_the_repository(self, connected):
        with tenant_session(connected["a"]["org_id"]) as session:
            row = repository.get_oauth_token(session)
            assert repository.oauth_refresh_token(session, row) == f"{REFRESH}-a"

    def test_the_key_id_is_stored_in_the_clear(self, connected):
        """So a rotation sweep can find old rows without decrypting them."""
        with admin_session() as session:
            key_ids = session.execute(text("select distinct key_id from oauth_tokens")).scalars().all()
        assert key_ids == ["k2"]

    def test_the_pkce_verifier_is_sealed_too(self, two_orgs):
        verifier = oauth.new_code_verifier()
        with tenant_session(two_orgs["a"]["org_id"]) as session:
            repository.create_oauth_state(
                session,
                org_id=two_orgs["a"]["org_id"],
                redirect_uri="https://app.example/cb",
                verifier=verifier,
            )
        with admin_session() as session:
            stored = session.execute(
                text("select code_verifier_sealed from oauth_states")
            ).scalar_one()
        assert verifier not in stored
        assert crypto.is_sealed(stored)


class TestRowBinding:
    def test_a_ciphertext_moved_between_orgs_will_not_open(self, connected):
        """The privilege-escalation path that AAD closes.

        Suppose an attacker can write a row but not read a key - a SQL
        injection with an UPDATE, say. Copying org A's sealed token into org
        B's row would hand them A's Google access, if confidentiality were the
        only property. It is not: the seal names the org.
        """
        with admin_session() as session:
            a_sealed = session.execute(
                text(
                    "select refresh_token_sealed from oauth_tokens"
                    " where account_email = 'owner@a.example.in'"
                )
            ).scalar_one()
            session.execute(
                text(
                    "update oauth_tokens set refresh_token_sealed = :sealed"
                    " where account_email = 'owner@b.example.in'"
                ),
                {"sealed": a_sealed},
            )

        with tenant_session(connected["b"]["org_id"]) as session:
            row = repository.get_oauth_token(session)
            with pytest.raises(crypto.CryptoError):
                repository.oauth_refresh_token(session, row)

    def test_an_access_token_cannot_be_replayed_as_a_refresh_token(self, connected):
        """Different purposes, different contexts, even inside one row."""
        with admin_session() as session:
            sealed_access = session.execute(
                text(
                    "select access_token_sealed from oauth_tokens"
                    " where account_email = 'owner@a.example.in'"
                )
            ).scalar_one()
            session.execute(
                text(
                    "update oauth_tokens set refresh_token_sealed = :sealed"
                    " where account_email = 'owner@a.example.in'"
                ),
                {"sealed": sealed_access},
            )
        with tenant_session(connected["a"]["org_id"]) as session:
            row = repository.get_oauth_token(session)
            with pytest.raises(crypto.CryptoError):
                repository.oauth_refresh_token(session, row)

    def test_another_orgs_connection_is_invisible(self, connected):
        with tenant_session(connected["a"]["org_id"]) as session:
            assert (
                repository.get_oauth_token(session, account_email="owner@b.example.in")
                is None
            )


class TestAccessTokenCache:
    def test_a_fresh_token_is_returned(self, connected):
        with tenant_session(connected["a"]["org_id"]) as session:
            row = repository.get_oauth_token(session)
            assert repository.cached_access_token(session, row) == "ya29.access-a"

    def test_a_token_expiring_within_the_skew_does_not_count(self, connected):
        """It would expire mid-crawl, which is the failure the skew exists for."""
        with tenant_session(connected["a"]["org_id"]) as session:
            row = repository.get_oauth_token(session)
            # The token lives an hour; step to 30s inside the skew window
            # before its expiry, where it is still valid but not usable.
            nearly = _now() + dt.timedelta(
                seconds=3600 - oauth.ACCESS_TOKEN_SKEW_SECONDS + 30
            )
            assert repository.cached_access_token(session, row, now=nearly) is None

    def test_an_expired_token_does_not_count(self, connected):
        with tenant_session(connected["a"]["org_id"]) as session:
            row = repository.get_oauth_token(session)
            later = _now() + dt.timedelta(hours=2)
            assert repository.cached_access_token(session, row, now=later) is None

    def test_a_connection_with_no_cached_token_returns_none(self, two_orgs):
        with tenant_session(two_orgs["a"]["org_id"]) as session:
            row = repository.save_oauth_token(
                session,
                org_id=two_orgs["a"]["org_id"],
                account_email="owner@a.example.in",
                refresh_token=REFRESH,
            )
            assert repository.cached_access_token(session, row) is None

    def test_storing_a_new_access_token_seals_it(self, connected):
        with tenant_session(connected["a"]["org_id"]) as session:
            row = repository.get_oauth_token(session)
            repository.store_access_token(session, row, "ya29.second", expires_in=3600)
            assert repository.cached_access_token(session, row) == "ya29.second"
            assert "ya29.second" not in row.access_token_sealed


class TestConnectionLifecycle:
    def test_reconnecting_the_same_account_replaces_the_row(self, connected):
        org_id = connected["a"]["org_id"]
        with tenant_session(org_id) as session:
            repository.save_oauth_token(
                session,
                org_id=org_id,
                account_email="owner@a.example.in",
                refresh_token="1//second-grant",
            )
        with tenant_session(org_id) as session:
            rows = list(session.query(OAuthToken).all())
            assert len(rows) == 1
            assert repository.oauth_refresh_token(session, rows[0]) == "1//second-grant"

    def test_a_second_account_is_a_second_row(self, connected):
        org_id = connected["a"]["org_id"]
        with tenant_session(org_id) as session:
            repository.save_oauth_token(
                session,
                org_id=org_id,
                account_email="second@a.example.in",
                refresh_token="1//other",
            )
        with tenant_session(org_id) as session:
            assert session.query(OAuthToken).count() == 2

    def test_marking_invalid_keeps_the_evidence_and_drops_the_access_token(self, connected):
        org_id = connected["a"]["org_id"]
        with tenant_session(org_id) as session:
            row = repository.get_oauth_token(session)
            repository.mark_oauth_invalid(session, row, "refresh failed: invalid_grant")
        with admin_session() as session:
            status, detail, access = session.execute(
                text(
                    "select status, status_detail, access_token_sealed from oauth_tokens"
                    " where account_email = 'owner@a.example.in'"
                )
            ).one()
        assert status == "invalid"
        assert "invalid_grant" in detail
        assert access is None

    def test_an_invalid_connection_is_not_handed_out(self, connected):
        org_id = connected["a"]["org_id"]
        with tenant_session(org_id) as session:
            repository.mark_oauth_invalid(
                session, repository.get_oauth_token(session), "dead"
            )
        with tenant_session(org_id) as session:
            assert repository.get_oauth_token(session) is None

    def test_deleting_forgets_the_connection(self, connected):
        org_id = connected["a"]["org_id"]
        with tenant_session(org_id) as session:
            repository.delete_oauth_token(session, repository.get_oauth_token(session))
        with admin_session() as session:
            assert session.execute(
                text("select count(*) from oauth_tokens")
            ).scalar_one() == 1


class TestKeyRotation:
    def test_rows_on_an_old_key_are_found_and_resealed(self, connected, monkeypatch):
        """The whole rotation story, end to end, against the database."""
        org_id = connected["a"]["org_id"]
        old_spec = __import__("os").environ[crypto.KEY_ENV]
        old_ring = crypto.parse_keyring(old_spec)
        fresh = crypto.generate_key()
        rotated = f"k3:{fresh}," + old_spec
        monkeypatch.setenv(crypto.KEY_ENV, rotated)

        with tenant_session(org_id) as session:
            stale = repository.oauth_tokens_on_old_keys(session)
            assert [row.key_id for row in stale] == ["k2"]
            for row in stale:
                repository.reseal_oauth_token(session, row)

        with tenant_session(org_id) as session:
            row = repository.get_oauth_token(session)
            assert row.key_id == "k3"
            # Still the same secret, now readable without the old key.
            assert repository.oauth_refresh_token(session, row) == f"{REFRESH}-a"

        only_new = crypto.parse_keyring(f"k3:{fresh}")
        assert crypto.decrypt(
            row.refresh_token_sealed,
            aad=repository._oauth_aad(org_id, "google", "refresh_token"),
            keyring=only_new,
        ) == f"{REFRESH}-a"
        assert old_ring.active_id == "k2"

    def test_resealing_is_idempotent(self, connected):
        org_id = connected["a"]["org_id"]
        with tenant_session(org_id) as session:
            row = repository.get_oauth_token(session)
            repository.reseal_oauth_token(session, row)
            repository.reseal_oauth_token(session, row)
            assert repository.oauth_refresh_token(session, row) == f"{REFRESH}-a"

    def test_nothing_is_stale_when_no_rotation_is_in_progress(self, connected):
        with tenant_session(connected["a"]["org_id"]) as session:
            assert repository.oauth_tokens_on_old_keys(session) == []


class TestOAuthState:
    def _start(self, org_id, **kwargs):
        with tenant_session(org_id) as session:
            row = repository.create_oauth_state(
                session,
                org_id=org_id,
                redirect_uri="https://app.example/cb",
                verifier=kwargs.pop("verifier", "verifier-value"),
                **kwargs,
            )
            return row.state

    def test_a_state_round_trips_the_verifier(self, two_orgs):
        org_id = two_orgs["a"]["org_id"]
        state = self._start(org_id, verifier="the-verifier")
        with tenant_session(org_id) as session:
            row, verifier = repository.claim_oauth_state(session, state)
            assert verifier == "the-verifier"
            assert row.redirect_uri == "https://app.example/cb"

    def test_the_state_names_its_org(self, two_orgs):
        org_id = two_orgs["a"]["org_id"]
        assert oauth.org_of_state(self._start(org_id)) == str(org_id)

    def test_a_state_cannot_be_used_twice(self, two_orgs):
        """Replay protection: the CSRF case `state` exists for."""
        org_id = two_orgs["a"]["org_id"]
        state = self._start(org_id)
        with tenant_session(org_id) as session:
            repository.claim_oauth_state(session, state)
        with tenant_session(org_id) as session:
            with pytest.raises(repository.OAuthStateInvalid):
                repository.claim_oauth_state(session, state)

    def test_an_expired_state_is_refused(self, two_orgs):
        org_id = two_orgs["a"]["org_id"]
        state = self._start(org_id)
        later = _now() + repository.OAUTH_STATE_TTL + dt.timedelta(minutes=1)
        with tenant_session(org_id) as session:
            with pytest.raises(repository.OAuthStateInvalid):
                repository.claim_oauth_state(session, state, now=later)

    def test_an_unknown_state_is_refused(self, two_orgs):
        with tenant_session(two_orgs["a"]["org_id"]) as session:
            with pytest.raises(repository.OAuthStateInvalid):
                repository.claim_oauth_state(session, "made-up-state")

    def test_another_orgs_state_is_not_visible(self, two_orgs):
        """Forging the org half of a state gets you nothing: RLS hides the row."""
        state = self._start(two_orgs["a"]["org_id"])
        with tenant_session(two_orgs["b"]["org_id"]) as session:
            with pytest.raises(repository.OAuthStateInvalid):
                repository.claim_oauth_state(session, state)

    def test_the_sweep_removes_consumed_and_expired_flows(self, two_orgs):
        org_id = two_orgs["a"]["org_id"]
        used = self._start(org_id)
        self._start(org_id)  # left pending
        with tenant_session(org_id) as session:
            repository.claim_oauth_state(session, used)
        with tenant_session(org_id) as session:
            assert repository.sweep_oauth_states(session) == 1
        later = _now() + repository.OAUTH_STATE_TTL + dt.timedelta(minutes=1)
        with tenant_session(org_id) as session:
            assert repository.sweep_oauth_states(session, now=later) == 1

    def test_a_state_can_remember_which_site_started_it(self, two_orgs):
        org_id = two_orgs["a"]["org_id"]
        site_id = two_orgs["a"]["site_id"]
        state = self._start(org_id, site_id=site_id)
        with tenant_session(org_id) as session:
            row, _ = repository.claim_oauth_state(session, state)
            assert row.site_id == site_id
