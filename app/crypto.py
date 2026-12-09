"""Encrypting secrets before they reach the database.

Milestone 5 is the first time this service holds a credential that belongs to
someone else: a Google refresh token, which is long-lived and grants read
access to a customer's Search Console. That changes the threat model. Up to
now a stolen database dump leaked SEO findings; from here it would leak keys to
other people's Google data.

**Why application-layer encryption and not just disk encryption.** Managed
Postgres already encrypts at rest, which protects a stolen disk. It does not
protect a leaked `pg_dump`, a backup copied to the wrong bucket, a read replica
someone pointed a BI tool at, or a SQL-injection read. In all of those the
database hands the bytes over willingly. Encrypting in the application means
the ciphertext is useless without a key that lives in the process environment,
not in the database - so a dump alone is not enough.

**Why the ciphertext is bound to its row.** Every value is sealed with
additional authenticated data (AAD) naming the org and the purpose. AES-GCM
verifies the AAD on decryption, so a ciphertext lifted from one row and pasted
into another fails to decrypt rather than silently granting one tenant another
tenant's token. Confidentiality without that binding would still leave a
privilege-escalation path for anyone who can write a row but not read a key.

**Key rotation is designed in, not retrofitted.** The envelope carries the id
of the key that sealed it, and several keys can be loaded at once: the first is
used for new writes, the rest only for reads. Rotating is therefore
(1) prepend a new key, (2) re-encrypt at leisure, (3) drop the old one. No
flag day, and no ciphertext that cannot be read because its key is gone.

Format, deliberately self-describing and ASCII-safe::

    v1.<key_id>.<nonce_b64>.<ciphertext_b64>

urlsafe base64 without padding, so a value can sit in a text column, a log line
or a URL without escaping. The version prefix exists so a future change of
cipher is a readable migration rather than a guess about what the bytes are.
"""

from __future__ import annotations

import base64
import os
import re
import secrets
from dataclasses import dataclass
from typing import Mapping, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Comma-separated `key_id:base64_key`, highest priority first. An operator sets
# this; nothing in the application writes it.
KEY_ENV = "SEO_AGENT_SECRET_KEYS"

ENVELOPE_VERSION = "v1"
KEY_BYTES = 32  # AES-256
NONCE_BYTES = 12  # the AES-GCM standard nonce size

# Key ids appear in the envelope, so keep them boring: they must not contain
# the separator, and they want to be greppable in a dump.
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


class CryptoError(Exception):
    """Something is wrong with the key configuration or a ciphertext."""


class KeyUnavailable(CryptoError):
    """No key is configured, or the key a ciphertext names is not loaded.

    Separate from `CryptoError` because the responses differ: this one is an
    operator problem (a missing or prematurely-dropped key) and is recoverable
    by fixing the environment, whereas a tag failure means the data is wrong.
    """


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(value: str) -> bytes:
    pad = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + pad)


def generate_key() -> str:
    """A fresh base64 key, for an operator to paste into the environment."""
    return _b64e(secrets.token_bytes(KEY_BYTES))


@dataclass(frozen=True)
class Keyring:
    """The keys this process can use. First key encrypts; all keys decrypt."""

    keys: tuple[tuple[str, bytes], ...]

    @property
    def active_id(self) -> str:
        if not self.keys:
            raise KeyUnavailable(f"{KEY_ENV} is not set; no key to encrypt with")
        return self.keys[0][0]

    def key(self, key_id: str) -> bytes:
        for candidate, material in self.keys:
            if secrets.compare_digest(candidate, key_id):
                return material
        raise KeyUnavailable(
            f"ciphertext was sealed with key {key_id!r}, which is not loaded; "
            f"it must stay in {KEY_ENV} until every value using it is re-encrypted"
        )

    @property
    def key_ids(self) -> tuple[str, ...]:
        return tuple(key_id for key_id, _ in self.keys)


def parse_keyring(spec: str) -> Keyring:
    """Parse `id:base64,id:base64`. Raises rather than half-loading.

    A misconfigured keyring must fail loudly at startup. Skipping a bad entry
    would mean a process that boots fine and then cannot read half its rows.
    """
    keys: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        key_id, _, material = chunk.partition(":")
        key_id = key_id.strip()
        if not _KEY_ID_RE.match(key_id):
            raise CryptoError(
                f"bad key id {key_id!r} in {KEY_ENV}: "
                "expected 1-32 chars of [A-Za-z0-9_-]"
            )
        if key_id in seen:
            raise CryptoError(f"duplicate key id {key_id!r} in {KEY_ENV}")
        try:
            raw = _b64d(material.strip())
        except Exception as exc:
            raise CryptoError(f"key {key_id!r} in {KEY_ENV} is not valid base64") from exc
        if len(raw) != KEY_BYTES:
            raise CryptoError(
                f"key {key_id!r} is {len(raw)} bytes; AES-256 needs {KEY_BYTES}"
            )
        seen.add(key_id)
        keys.append((key_id, raw))
    return Keyring(tuple(keys))


def keyring_from_env(env: Optional[Mapping[str, str]] = None) -> Keyring:
    """Read the keyring from the environment on every call.

    Not cached: a cached keyring is one that a test cannot change and an
    operator cannot rotate without a restart, and parsing a short string is far
    cheaper than either of those problems.
    """
    source = env if env is not None else os.environ
    return parse_keyring(source.get(KEY_ENV, ""))


def aad_for(*parts: object) -> bytes:
    """Build the authenticated context that binds a ciphertext to its row.

    Order and content matter: the same parts must be passed on decryption, so
    callers should derive them from immutable row identity (org id, provider),
    never from anything a request can vary.
    """
    rendered = "|".join("" if part is None else str(part) for part in parts)
    return rendered.encode("utf-8")


def encrypt(
    plaintext: str,
    *,
    aad: bytes,
    keyring: Optional[Keyring] = None,
) -> str:
    """Seal `plaintext` under the active key, bound to `aad`."""
    ring = keyring or keyring_from_env()
    key_id = ring.active_id
    key = ring.key(key_id)
    nonce = secrets.token_bytes(NONCE_BYTES)
    sealed = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return ".".join([ENVELOPE_VERSION, key_id, _b64e(nonce), _b64e(sealed)])


def decrypt(
    envelope: str,
    *,
    aad: bytes,
    keyring: Optional[Keyring] = None,
) -> str:
    """Open a sealed value. Raises if the key, the AAD or the bytes are wrong."""
    ring = keyring or keyring_from_env()
    try:
        version, key_id, nonce_b64, body_b64 = envelope.split(".")
    except ValueError as exc:
        raise CryptoError("not a sealed value: expected v1.key.nonce.ciphertext") from exc
    if version != ENVELOPE_VERSION:
        raise CryptoError(f"unsupported envelope version {version!r}")
    key = ring.key(key_id)
    try:
        opened = AESGCM(key).decrypt(_b64d(nonce_b64), _b64d(body_b64), aad)
    except InvalidTag as exc:
        # One message for three causes - wrong key, wrong AAD, tampered bytes -
        # because AES-GCM cannot tell them apart and guessing in the message
        # would be a lie. The AAD hint is the common case in this codebase.
        raise CryptoError(
            "could not open sealed value: wrong key, wrong context (is this "
            "ciphertext from a different row?), or the data has been altered"
        ) from exc
    return opened.decode("utf-8")


def key_id_of(envelope: str) -> str:
    """Which key sealed this value, without needing that key.

    Used by a re-encryption pass to find rows still on an old key.
    """
    try:
        version, key_id, _, _ = envelope.split(".")
    except ValueError as exc:
        raise CryptoError("not a sealed value") from exc
    if version != ENVELOPE_VERSION:
        raise CryptoError(f"unsupported envelope version {version!r}")
    return key_id


def is_sealed(value: str) -> bool:
    """Cheap shape check, for asserting a column is not holding plaintext."""
    parts = value.split(".")
    return len(parts) == 4 and parts[0] == ENVELOPE_VERSION


__all__ = [
    "CryptoError",
    "KEY_ENV",
    "KeyUnavailable",
    "Keyring",
    "aad_for",
    "decrypt",
    "encrypt",
    "generate_key",
    "is_sealed",
    "key_id_of",
    "keyring_from_env",
    "parse_keyring",
]
