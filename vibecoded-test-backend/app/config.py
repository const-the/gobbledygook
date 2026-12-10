"""Central configuration. All values can be overridden via environment variables.

This is a *test* server: defaults are chosen for local testing convenience,
not for production hardening. See README.md "Production checklist".
"""
from __future__ import annotations

import os


def _get_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _get_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


class Settings:
    # Server bind (spec servers.url is http://127.0.0.1:2137)
    HOST: str = os.environ.get("HOST", "0.0.0.0")
    PORT: int = _get_int("PORT", 2137)

    # Crypto backend: "ml-dsa" (FIPS 204 ML-DSA-65, post-quantum, default)
    #                "ed25519" (classical fallback, easier interop)
    # Both sides (server + client) MUST use the same backend: public keys
    # and signatures have different sizes. See app/crypto.py.
    CRYPTO_BACKEND: str = os.environ.get("CRYPTO_BACKEND", "ml-dsa").lower()

    # Auth challenge lifetime. Spec says "Trzeba zaimplementować timeout"
    # but gives no value. 60 s is a sensible default for interactive login.
    CHALLENGE_TTL_SECONDS: int = _get_int("CHALLENGE_TTL_SECONDS", 60)

    # Session token lifetime. Spec gives no value. 24 h for testing.
    TOKEN_TTL_SECONDS: int = _get_int("TOKEN_TTL_SECONDS", 24 * 60 * 60)

    # Rate limiting (in-memory, per IP, sliding 60 s window).
    # Auth endpoints are stricter. Exceeding -> 429.
    RATE_LIMIT_PER_MINUTE: int = _get_int("RATE_LIMIT_PER_MINUTE", 120)
    AUTH_RATE_LIMIT_PER_MINUTE: int = _get_int("AUTH_RATE_LIMIT_PER_MINUTE", 30)

    # Status returned for missing/invalid bearer token.
    # Spec lists no 401; standard HTTP is 401, spec-only alternative is 403.
    # Set AUTH_FAILURE_STATUS=403 if your client expects spec-only codes.
    AUTH_FAILURE_STATUS: int = _get_int("AUTH_FAILURE_STATUS", 401)

    # Persistence files (test server only). Server private key and test-user
    # private keys are written here with 0600 permissions. NEVER commit them.
    SERVER_KEYS_FILE: str = os.environ.get("SERVER_KEYS_FILE", "server_keys.json")
    SEED_FILE: str = os.environ.get("SEED_FILE", "test_users.json")
    SEED_ON_STARTUP: bool = _get_bool("SEED_ON_STARTUP", True)

    # Optional explicit server keypair (base64 raw bytes). If unset, the
    # server loads/generates SERVER_KEYS_FILE.
    SERVER_PRIVATE_KEY_B64: str | None = os.environ.get("SERVER_PRIVATE_KEY_B64")
    SERVER_PUBLIC_KEY_B64: str | None = os.environ.get("SERVER_PUBLIC_KEY_B64")

    # Test-only endpoint GET /test/users exposes test private keys so a
    # remote test client can log in without filesystem access.
    # TEST ONLY — disable in any real deployment.
    ALLOW_TEST_USERS_ENDPOINT: bool = _get_bool("ALLOW_TEST_USERS_ENDPOINT", True)


settings = Settings()
