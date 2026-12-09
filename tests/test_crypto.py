"""The envelope: what it protects against, asserted rather than assumed.

Three properties carry the security value, and each gets its own test:
confidentiality (a dump yields nothing), integrity (altered bytes are
rejected), and binding (a ciphertext cannot be moved to another row). The
rotation tests exist because a key scheme that cannot be rotated is one that
will not be rotated.
"""

from __future__ import annotations

import pytest

from app import crypto

AAD = crypto.aad_for("org-a", "google", "refresh_token")


@pytest.fixture
def ring():
    return crypto.parse_keyring(f"k1:{crypto.generate_key()}")


class TestRoundTrip:
    def test_a_sealed_value_comes_back(self, ring):
        sealed = crypto.encrypt("1//refresh-token", aad=AAD, keyring=ring)
        assert crypto.decrypt(sealed, aad=AAD, keyring=ring) == "1//refresh-token"

    def test_the_plaintext_is_not_in_the_ciphertext(self, ring):
        """The property a leaked `pg_dump` depends on."""
        sealed = crypto.encrypt("super-secret-token", aad=AAD, keyring=ring)
        assert "super-secret-token" not in sealed

    def test_sealing_twice_gives_different_bytes(self, ring):
        """A fresh nonce each time, so identical secrets are not identifiable."""
        a = crypto.encrypt("same", aad=AAD, keyring=ring)
        b = crypto.encrypt("same", aad=AAD, keyring=ring)
        assert a != b
        assert crypto.decrypt(a, aad=AAD, keyring=ring) == crypto.decrypt(
            b, aad=AAD, keyring=ring
        )

    def test_unicode_survives(self, ring):
        value = "टोकन-\u00e9\u00e8-\U0001f512"
        sealed = crypto.encrypt(value, aad=AAD, keyring=ring)
        assert crypto.decrypt(sealed, aad=AAD, keyring=ring) == value

    def test_empty_string_is_allowed(self, ring):
        sealed = crypto.encrypt("", aad=AAD, keyring=ring)
        assert crypto.decrypt(sealed, aad=AAD, keyring=ring) == ""

    def test_the_envelope_is_ascii_and_url_safe(self, ring):
        sealed = crypto.encrypt("x" * 200, aad=AAD, keyring=ring)
        sealed.encode("ascii")  # would raise if not
        assert "+" not in sealed and "/" not in sealed and "=" not in sealed

    def test_the_envelope_is_self_describing(self, ring):
        sealed = crypto.encrypt("x", aad=AAD, keyring=ring)
        assert sealed.startswith("v1.k1.")
        assert crypto.is_sealed(sealed)
        assert crypto.key_id_of(sealed) == "k1"

    def test_plaintext_is_not_mistaken_for_an_envelope(self):
        assert not crypto.is_sealed("1//a-google-refresh-token")
        assert not crypto.is_sealed("v1.k1.only-three-parts")


class TestBinding:
    """AAD is what stops a ciphertext being useful in a different row."""

    def test_a_different_org_cannot_open_it(self, ring):
        sealed = crypto.encrypt("token", aad=AAD, keyring=ring)
        other = crypto.aad_for("org-b", "google", "refresh_token")
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(sealed, aad=other, keyring=ring)

    def test_a_different_purpose_cannot_open_it(self, ring):
        """So a cached access token cannot be replayed as a refresh token."""
        sealed = crypto.encrypt("token", aad=AAD, keyring=ring)
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(
                sealed,
                aad=crypto.aad_for("org-a", "google", "access_token"),
                keyring=ring,
            )

    def test_the_error_points_at_the_likely_cause(self, ring):
        sealed = crypto.encrypt("token", aad=AAD, keyring=ring)
        with pytest.raises(crypto.CryptoError) as caught:
            crypto.decrypt(sealed, aad=crypto.aad_for("org-b"), keyring=ring)
        assert "different row" in str(caught.value)

    def test_aad_components_cannot_be_confused_by_shifting(self):
        """`a|bc` and `ab|c` must not produce the same context."""
        assert crypto.aad_for("a", "bc") != crypto.aad_for("ab", "c")

    def test_none_renders_as_empty(self):
        """Documented equivalence, so a nullable component is not a surprise."""
        assert crypto.aad_for(None, "x") == crypto.aad_for("", "x")


class TestIntegrity:
    def test_a_flipped_byte_is_rejected(self, ring):
        sealed = crypto.encrypt("token", aad=AAD, keyring=ring)
        head, _, tail = sealed.rpartition(".")
        altered = head + "." + ("A" if tail[0] != "A" else "B") + tail[1:]
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(altered, aad=AAD, keyring=ring)

    def test_a_truncated_envelope_is_rejected(self, ring):
        sealed = crypto.encrypt("token", aad=AAD, keyring=ring)
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(sealed[:-6], aad=AAD, keyring=ring)

    def test_nonsense_is_rejected_with_a_readable_message(self, ring):
        with pytest.raises(crypto.CryptoError) as caught:
            crypto.decrypt("not-an-envelope", aad=AAD, keyring=ring)
        assert "sealed value" in str(caught.value)

    def test_an_unknown_version_is_rejected(self, ring):
        sealed = crypto.encrypt("token", aad=AAD, keyring=ring)
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt("v2" + sealed[2:], aad=AAD, keyring=ring)

    def test_a_swapped_nonce_is_rejected(self, ring):
        """Integrity covers the nonce, not just the body."""
        a = crypto.encrypt("token", aad=AAD, keyring=ring)
        b = crypto.encrypt("token", aad=AAD, keyring=ring)
        _, _, a_nonce, a_body = a.split(".")
        _, _, b_nonce, _ = b.split(".")
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(f"v1.k1.{b_nonce}.{a_body}", aad=AAD, keyring=ring)


class TestRotation:
    def test_a_retained_old_key_still_reads(self):
        old = crypto.generate_key()
        old_ring = crypto.parse_keyring(f"k1:{old}")
        sealed = crypto.encrypt("token", aad=AAD, keyring=old_ring)

        rotated = crypto.parse_keyring(f"k2:{crypto.generate_key()},k1:{old}")
        assert crypto.decrypt(sealed, aad=AAD, keyring=rotated) == "token"

    def test_new_writes_use_the_first_key(self):
        rotated = crypto.parse_keyring(
            f"k2:{crypto.generate_key()},k1:{crypto.generate_key()}"
        )
        assert rotated.active_id == "k2"
        assert crypto.key_id_of(crypto.encrypt("t", aad=AAD, keyring=rotated)) == "k2"

    def test_dropping_a_key_too_early_says_exactly_that(self):
        """The failure an operator will actually hit, with the fix in the message."""
        old_ring = crypto.parse_keyring(f"k1:{crypto.generate_key()}")
        sealed = crypto.encrypt("token", aad=AAD, keyring=old_ring)
        new_ring = crypto.parse_keyring(f"k2:{crypto.generate_key()}")
        with pytest.raises(crypto.KeyUnavailable) as caught:
            crypto.decrypt(sealed, aad=AAD, keyring=new_ring)
        message = str(caught.value)
        assert "k1" in message and "re-encrypted" in message

    def test_key_id_is_readable_without_the_key(self):
        """What the re-encryption sweep relies on."""
        old_ring = crypto.parse_keyring(f"k1:{crypto.generate_key()}")
        sealed = crypto.encrypt("token", aad=AAD, keyring=old_ring)
        assert crypto.key_id_of(sealed) == "k1"


class TestKeyringConfiguration:
    def test_no_keys_fails_loudly_on_encrypt(self):
        with pytest.raises(crypto.KeyUnavailable):
            crypto.encrypt("x", aad=AAD, keyring=crypto.parse_keyring(""))

    def test_a_short_key_is_refused(self):
        import base64

        short = base64.urlsafe_b64encode(b"too-short").decode().rstrip("=")
        with pytest.raises(crypto.CryptoError) as caught:
            crypto.parse_keyring(f"k1:{short}")
        assert "AES-256" in str(caught.value)

    def test_bad_base64_is_refused(self):
        with pytest.raises(crypto.CryptoError):
            crypto.parse_keyring("k1:!!!not base64!!!")

    def test_a_duplicate_key_id_is_refused(self):
        spec = f"k1:{crypto.generate_key()},k1:{crypto.generate_key()}"
        with pytest.raises(crypto.CryptoError) as caught:
            crypto.parse_keyring(spec)
        assert "duplicate" in str(caught.value)

    def test_a_key_id_containing_the_separator_is_refused(self):
        """Ids go into the envelope, which is split on dots."""
        with pytest.raises(crypto.CryptoError):
            crypto.parse_keyring(f"k.1:{crypto.generate_key()}")

    def test_one_bad_entry_fails_the_whole_keyring(self):
        """Not partially loaded: a process that boots and then cannot read is worse."""
        spec = f"k2:{crypto.generate_key()},k1:nonsense"
        with pytest.raises(crypto.CryptoError):
            crypto.parse_keyring(spec)

    def test_whitespace_and_trailing_commas_are_tolerated(self):
        spec = f" k1:{crypto.generate_key()} , "
        assert crypto.parse_keyring(spec).key_ids == ("k1",)

    def test_generated_keys_are_distinct_and_the_right_size(self):
        import base64

        a, b = crypto.generate_key(), crypto.generate_key()
        assert a != b
        padded = a + "=" * (-len(a) % 4)
        assert len(base64.urlsafe_b64decode(padded)) == crypto.KEY_BYTES

    def test_the_environment_is_read_on_every_call(self, monkeypatch):
        """Not cached, so an operator can rotate without a restart."""
        first = crypto.generate_key()
        monkeypatch.setenv(crypto.KEY_ENV, f"ka:{first}")
        assert crypto.keyring_from_env().active_id == "ka"
        monkeypatch.setenv(crypto.KEY_ENV, f"kb:{crypto.generate_key()},ka:{first}")
        assert crypto.keyring_from_env().active_id == "kb"

    def test_the_env_default_is_used_when_no_keyring_is_passed(self, monkeypatch):
        monkeypatch.setenv(crypto.KEY_ENV, f"kz:{crypto.generate_key()}")
        sealed = crypto.encrypt("token", aad=AAD)
        assert crypto.key_id_of(sealed) == "kz"
        assert crypto.decrypt(sealed, aad=AAD) == "token"
