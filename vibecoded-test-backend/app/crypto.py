"""Signing / nonce / token primitives.

Post-quantum first, classical fallback
---------------------------------------
Default backend is **ML-DSA-65 (FIPS 204)** via ``dilithium-py`` (pure
Python). It is fast enough for a test server (~0.1 s/sign) and satisfies
the spec's "intention is for all crypto algorithms to be post-quantum".

If ``dilithium-py`` is not installed, or ``CRYPTO_BACKEND=ed25519`` is set,
the server falls back to **Ed25519** (via ``cryptography``). Both backends
share the same interface below, so switching is a one-line env change —
but **server and client must switch together**: key/signature sizes differ
(ML-DSA-65: pk 1952 B, sig 3309 B; Ed25519: pk 32 B, sig 64 B).

> ⚠️ ``dilithium-py`` is a pure-Python reference implementation. It is
> fine for testing/interop, but a production server should use a vetted
> implementation (e.g. liboqs / liboqs-python) and side-channel review.

What the server does / does not do
-----------------------------------
* Server signs the client's nonce (``/auth/init``) with the *server*
  keypair and verifies the client's signature over the server nonce
  (``/auth/login``) with the *user's* public key.
* Message encryption (AEAD) and key wrapping (asymmetric ciphertext in
  ``message_key.key``) are **end-to-end, client-side only**. The server
  treats ``encrypted_message`` and ``message_key.key`` as opaque base64
  blobs: it stores and relays them, never decrypts or verifies them.
  See ``client_example.py`` for a demo (AES-256-GCM + X25519 wrapping;
  replace X25519 with ML-KEM in a PQ production design).

Canonical signed message
------------------------
Signatures are over the **raw decoded nonce bytes** (``base64decode(nonce)``).
For test-client interop the verifier *also* accepts a signature over the
base64 string's UTF-8 bytes (some implementers sign the JSON string
directly). The signer in this codebase always signs raw bytes.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import secrets
from typing import Protocol

from .config import settings

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# base64 helpers (spec uses base64 for every byte field)
# ---------------------------------------------------------------------------
# We emit URL-safe base64 (RFC 4648 §5: '-'/'_' instead of '+'/'/') so that
# values appearing in URL paths (user_id, groupchat_id) never contain '/'
# and break routing. Standard base64 uids contain '/' ~75% of the time.
# The decoder accepts BOTH alphabets (and missing padding) for interop
# leniency: a client using standard base64 still works, as long as it
# URL-encodes path params or uses the urlsafe form returned by the server.

def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def b64d(s: str) -> bytes:
    """Decode base64 (standard or URL-safe), raising ValueError if invalid."""
    if not isinstance(s, str):
        raise ValueError("expected base64 string")
    try:
        text = s.strip()
        # Normalise URL-safe alphabet to standard, restore padding.
        text = text.replace("-", "+").replace("_", "/")
        text += "=" * (-len(text) % 4)
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("invalid base64") from exc


def is_valid_b64(s: str) -> bool:
    try:
        b64d(s)
        return True
    except ValueError:
        return False


def is_nonempty_b64(s: str) -> bool:
    try:
        return bool(b64d(s))
    except ValueError:
        return False


def is_valid_public_key_b64(encoded: str) -> bool:
    """Check base64 and raw byte length for the configured signature suite."""
    try:
        raw = b64d(encoded)
    except ValueError:
        return False
    expected = getattr(backend, "public_key_size", None)
    return expected is not None and len(raw) == expected


# ---------------------------------------------------------------------------
# IDs / nonces / tokens
# ---------------------------------------------------------------------------

def generate_nonce(nbytes: int = 32) -> str:
    """Non-deterministic, unique nonce as base64 (spec: minLength 44).

    32 random bytes -> 44 base64 chars (with padding), satisfying the
    schema minimum. Uses the OS CSPRNG via ``secrets``.
    """
    return b64e(secrets.token_bytes(nbytes))


def generate_token() -> str:
    """Session token: 32 random bytes as base64."""
    return b64e(secrets.token_bytes(32))


def generate_id(nbytes: int = 16) -> str:
    """Random id (groupchat_id / message_id) as base64."""
    return b64e(secrets.token_bytes(nbytes))


def uid_from_username(username: str) -> str:
    """user_id = base64(SHA-256(username)).

    Spec: "hash username'a którego używa dany klient, przekształcony na
    base64. serwer nie zna nazwy użytkownika dla prywatności". The hash
    function is not specified; SHA-256 is the natural default and is what
    the seed data and client example use. Clients MUST use the same
    construction or the server will not find their user.
    """
    digest = hashlib.sha256(username.encode("utf-8")).digest()
    return b64e(digest)


# ---------------------------------------------------------------------------
# Signing backends
# ---------------------------------------------------------------------------

class SignBackend(Protocol):
    name: str
    public_key_size: int

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key_bytes, private_key_bytes)."""
        ...

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        ...

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        ...


class MLDSABackend:
    name = "ml-dsa-65"
    public_key_size = 1952

    def __init__(self) -> None:
        from dilithium_py.ml_dsa import ML_DSA_65  # noqa: F401  (import check)

        self._impl = ML_DSA_65

    def generate_keypair(self) -> tuple[bytes, bytes]:
        pk, sk = self._impl.keygen()
        return pk, sk

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        return self._impl.sign(private_key, message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            return bool(self._impl.verify(public_key, message, signature))
        except Exception:
            return False


class Ed25519Backend:
    name = "ed25519"
    public_key_size = 32

    def generate_keypair(self) -> tuple[bytes, bytes]:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives import serialization

        sk_obj = Ed25519PrivateKey.generate()
        sk = sk_obj.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        pk = sk_obj.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return pk, sk

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives import serialization

        sk_obj = Ed25519PrivateKey.from_private_bytes(private_key)
        return sk_obj.sign(message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
        from cryptography.exceptions import InvalidSignature

        try:
            pk_obj = Ed25519PublicKey.from_public_bytes(public_key)
            pk_obj.verify(signature, message)
            return True
        except (InvalidSignature, ValueError, Exception):
            return False


def get_backend() -> SignBackend:
    """Return the configured backend, falling back to Ed25519 if needed."""
    want = settings.CRYPTO_BACKEND
    if want in ("ml-dsa", "mldsa", "ml_dsa", "dilithium"):
        try:
            backend: SignBackend = MLDSABackend()
            log.info("crypto backend: %s (post-quantum)", backend.name)
            return backend
        except ImportError:
            log.warning(
                "dilithium-py not installed; falling back to Ed25519. "
                "Install with: pip install dilithium-py  (client must match!)"
            )
    elif want == "ed25519":
        backend = Ed25519Backend()
        log.info("crypto backend: %s (classical fallback)", backend.name)
        return backend
    else:
        log.warning("unknown CRYPTO_BACKEND=%r; using Ed25519", want)
        return Ed25519Backend()
    return Ed25519Backend()


# Module-level singleton (initialised once at import; tests may replace it).
backend: SignBackend = get_backend()


def sign_b64(private_key_b64: str, message: bytes) -> str:
    return b64e(backend.sign(b64d(private_key_b64), message))


def verify_b64(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    try:
        return backend.verify(b64d(public_key_b64), message, b64d(signature_b64))
    except ValueError:
        return False


def verify_challenge(public_key_b64: str, nonce_b64: str, signature_b64: str) -> bool:
    """Verify a challenge signature.

    Canonical: signature over raw nonce bytes. Also accepts signature over
    the base64 string bytes for interop leniency (see module docstring).
    """
    try:
        raw = b64d(nonce_b64)
        sig = b64d(signature_b64)
        pk = b64d(public_key_b64)
    except ValueError:
        return False
    if backend.verify(pk, raw, sig):
        return True
    # Leniency: some clients sign the base64 text itself.
    return backend.verify(pk, nonce_b64.encode("utf-8"), sig)
