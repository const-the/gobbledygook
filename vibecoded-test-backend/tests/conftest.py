"""Test fixtures: isolated app + seeded users per pytest session."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Use a unique temporary directory, never the live server's default seed
# files. This also keeps a pytest run safe while a local server is running.
_TEST_RUNTIME = tempfile.TemporaryDirectory(prefix="cyber-secs-test-")
os.environ["SERVER_KEYS_FILE"] = os.path.join(_TEST_RUNTIME.name, "server_keys.json")
os.environ["SEED_FILE"] = os.path.join(_TEST_RUNTIME.name, "test_users.json")

from app import crypto  # noqa: E402
from app.main import create_app  # noqa: E402
from app.ratelimit import limiter  # noqa: E402
from app.store import store  # noqa: E402


def b64d(s: str) -> bytes:
    return crypto.b64d(s)


@pytest.fixture(scope="session")
def client():
    store.clear_transient()
    store.users.clear()
    limiter.clear()
    app = create_app()
    try:
        with TestClient(app) as c:
            yield c
    finally:
        shutil.rmtree(_TEST_RUNTIME.name, ignore_errors=True)


@pytest.fixture(scope="session")
def users_by_name(client):
    # Depend on client so app lifespan has created the test seed first.
    with open(os.environ["SEED_FILE"], encoding="utf-8") as f:
        return {r["username"]: r for r in json.load(f)}


def login_as(client: TestClient, user: dict) -> str:
    """Full init+login flow; returns bearer token."""
    client_challenge = crypto.generate_nonce()
    r = client.post("/auth/init", json={"uid": user["uid"], "client_challenge": client_challenge})
    assert r.status_code == 200, r.text
    server_challenge = r.json()["server_challenge"]
    sig = crypto.sign_b64(user["private_key"], b64d(server_challenge))
    r = client.post("/auth/login", json={"uid": user["uid"], "client_login": sig})
    assert r.status_code == 200, r.text
    return r.json()["token"]


@pytest.fixture(scope="session")
def alice_token(client, users_by_name):
    return login_as(client, users_by_name["alice"])


@pytest.fixture(scope="session")
def bob_token(client, users_by_name):
    return login_as(client, users_by_name["bob"])


def auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
