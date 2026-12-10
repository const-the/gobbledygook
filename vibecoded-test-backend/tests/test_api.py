"""End-to-end tests for every endpoint in the spec (plus error paths)."""
from __future__ import annotations

import base64
import time

from app import crypto
from app.store import store
from tests.conftest import auth_headers, login_as


def b64d(s: str) -> bytes:
    return crypto.b64d(s)


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def assert_error_shape(resp, status: int) -> None:
    assert resp.status_code == status, resp.text
    body = resp.json()
    assert set(body.keys()) == {"html", "response_reason"}
    assert isinstance(body["html"], str) and body["html"]
    assert isinstance(body["response_reason"], str) and body["response_reason"]


# ---------------------------------------------------------------------------
# health / root
# ---------------------------------------------------------------------------

def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.json()["server_public_key"]


# ---------------------------------------------------------------------------
# /auth/init + /auth/login
# ---------------------------------------------------------------------------

def test_init_unknown_user_is_400(client):
    fake_uid = crypto.generate_nonce()  # valid b64, unknown user
    r = client.post("/auth/init", json={"uid": fake_uid, "client_challenge": crypto.generate_nonce()})
    assert_error_shape(r, 400)


def test_init_short_nonce_is_400(client, users_by_name):
    r = client.post(
        "/auth/init",
        json={"uid": users_by_name["alice"]["uid"], "client_challenge": "short"},
    )
    assert_error_shape(r, 400)


def test_init_returns_verifiable_server_signature(client, users_by_name):
    alice = users_by_name["alice"]
    client_challenge = crypto.generate_nonce()
    r = client.post("/auth/init", json={"uid": alice["uid"], "client_challenge": client_challenge})
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["server_challenge"]) >= 44
    server_pk = client.get("/health").json()["server_public_key"]
    assert crypto.verify_b64(server_pk, b64d(client_challenge), body["server_challenge_response"])


def test_login_happy_and_replay_rejected(client, users_by_name):
    alice = users_by_name["alice"]
    token = login_as(client, alice)
    assert token
    # Replay: same server challenge cannot be reused (challenge consumed).
    # login_as already consumed it; a second login without init -> 403.
    sig = crypto.sign_b64(alice["private_key"], b"whatever")
    r = client.post("/auth/login", json={"uid": alice["uid"], "client_login": sig})
    assert_error_shape(r, 403)


def test_login_wrong_signature_is_403(client, users_by_name):
    alice = users_by_name["alice"]
    r = client.post("/auth/init", json={"uid": alice["uid"], "client_challenge": crypto.generate_nonce()})
    assert r.status_code == 200
    bad_sig = b64e(b"\x00" * 64)
    r = client.post("/auth/login", json={"uid": alice["uid"], "client_login": bad_sig})
    assert_error_shape(r, 403)


def test_login_expired_challenge_is_408(client, users_by_name):
    alice = users_by_name["alice"]
    r = client.post("/auth/init", json={"uid": alice["uid"], "client_challenge": crypto.generate_nonce()})
    assert r.status_code == 200
    server_challenge = r.json()["server_challenge"]
    # Force expiry.
    pending = store.get_pending(alice["uid"])
    assert pending is not None
    pending.expires_at = time.time() - 1
    sig = crypto.sign_b64(alice["private_key"], b64d(server_challenge))
    r = client.post("/auth/login", json={"uid": alice["uid"], "client_login": sig})
    assert_error_shape(r, 408)


def test_login_teapot_header_is_418(client, users_by_name):
    alice = users_by_name["alice"]
    r = client.post(
        "/auth/login",
        json={"uid": alice["uid"], "client_login": b64e(b"x")},
        headers={"X-Teapot": "true"},
    )
    assert_error_shape(r, 418)


# ---------------------------------------------------------------------------
# /user/{id}
# ---------------------------------------------------------------------------

def test_get_user_requires_auth(client, users_by_name):
    r = client.get(f"/user/{users_by_name['alice']['uid']}")
    assert_error_shape(r, 401)


def test_get_user_ok_and_404(client, users_by_name, alice_token):
    bob = users_by_name["bob"]
    r = client.get(f"/user/{bob['uid']}", headers=auth_headers(alice_token))
    assert r.status_code == 200
    assert r.json()["public_key"] == bob["public_key"]

    fake = crypto.generate_nonce()
    r = client.get(f"/user/{fake}", headers=auth_headers(alice_token))
    assert_error_shape(r, 404)


def test_get_user_gcs_self_only(client, users_by_name, alice_token):
    alice, bob = users_by_name["alice"], users_by_name["bob"]
    r = client.get(f"/user/{bob['uid']}/gcs", headers=auth_headers(alice_token))
    assert_error_shape(r, 403)
    r = client.get(f"/user/{alice['uid']}/gcs", headers=auth_headers(alice_token))
    assert r.status_code == 200
    assert "group_chats" in r.json()


# ---------------------------------------------------------------------------
# groupchats + messages
# ---------------------------------------------------------------------------

def _make_gc(client, token, creator, members):
    keys = {
        m["uid"]: [
            {"id": crypto.generate_id(), "users": [m["uid"]], "key": b64e(b"wrapped-key-demo")}
        ]
        for m in members
    }
    r = client.post("/gc/new", json={"keys": keys}, headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()["group_chats"]


def test_make_groupchat_and_get(client, users_by_name, alice_token, bob_token):
    alice, bob, carol = users_by_name["alice"], users_by_name["bob"], users_by_name["carol"]
    chats = _make_gc(client, alice_token, alice, [alice, bob, carol])
    assert chats, "expected at least the new groupchat"
    gc = chats[-1]
    assert gc["leader"] == alice["uid"]
    assert set(gc["users"]) == {alice["uid"], bob["uid"], carol["uid"]}

    r = client.get(f"/gc/{gc['id']}", headers=auth_headers(bob_token))
    assert r.status_code == 200, r.text
    assert r.json()["group_chat"]["id"] == gc["id"]
    assert len(r.json()["message_keys"]) == 3

    # Non-member forbidden, unknown 404.
    dave_token = login_as(client, users_by_name["dave"])
    r = client.get(f"/gc/{gc['id']}", headers=auth_headers(dave_token))
    assert_error_shape(r, 403)
    r = client.get(f"/gc/{crypto.generate_id()}", headers=auth_headers(alice_token))
    assert_error_shape(r, 404)


def test_make_groupchat_unknown_member_is_400(client, users_by_name, alice_token):
    fake = crypto.generate_nonce()
    r = client.post(
        "/gc/new",
        json={"keys": {fake: [{"id": crypto.generate_id(), "users": [fake], "key": b64e(b"k")}]}},
        headers=auth_headers(alice_token),
    )
    assert_error_shape(r, 400)


def test_send_and_fetch_messages_with_pagination(client, users_by_name, alice_token, bob_token):
    alice, bob = users_by_name["alice"], users_by_name["bob"]
    chats = _make_gc(client, alice_token, alice, [alice, bob])
    gc_id = chats[-1]["id"]

    ids = []
    for i in range(3):
        mid = crypto.generate_id()
        ids.append(mid)
        r = client.post(
            f"/msg/send/{gc_id}",
            json={"message_id": mid, "groupchat_id": gc_id, "encrypted_message": b64e(f"ct-{i}".encode())},
            headers=auth_headers(alice_token),
        )
        assert r.status_code == 200, r.text
        assert set(r.json().keys()) == {"html", "response_reason"}

    # Duplicate message_id -> 400.
    r = client.post(
        f"/msg/send/{gc_id}",
        json={"message_id": ids[0], "groupchat_id": gc_id, "encrypted_message": b64e(b"dup")},
        headers=auth_headers(alice_token),
    )
    assert_error_shape(r, 400)

    # Mismatched body groupchat_id -> 400.
    r = client.post(
        f"/msg/send/{gc_id}",
        json={"message_id": crypto.generate_id(), "groupchat_id": "other", "encrypted_message": b64e(b"x")},
        headers=auth_headers(alice_token),
    )
    assert_error_shape(r, 400)

    # Fetch all (as bob, a member), then paginate.
    r = client.get(f"/gc/{gc_id}/message", headers=auth_headers(bob_token))
    assert r.status_code == 200
    got = [m["message_id"] for m in r.json()["messages"]]
    assert got[-3:] == ids  # last three are ours, in order

    r = client.get(f"/gc/{gc_id}/message", params={"last_seen_id": ids[0]}, headers=auth_headers(bob_token))
    assert r.status_code == 200
    assert [m["message_id"] for m in r.json()["messages"]] == ids[1:]

    r = client.get(f"/gc/{gc_id}/message", params={"last_seen_id": ids[-1]}, headers=auth_headers(bob_token))
    assert r.json()["messages"] == []

    r = client.get(f"/gc/{gc_id}/message", params={"last_seen_id": "nope"}, headers=auth_headers(bob_token))
    assert_error_shape(r, 400)

    # Non-member cannot send.
    dave_token = login_as(client, users_by_name["dave"])
    r = client.post(
        f"/msg/send/{gc_id}",
        json={"message_id": crypto.generate_id(), "encrypted_message": b64e(b"x")},
        headers=auth_headers(dave_token),
    )
    assert_error_shape(r, 403)


def test_send_without_message_id_server_generates_one(client, users_by_name, alice_token):
    alice, bob = users_by_name["alice"], users_by_name["bob"]
    chats = _make_gc(client, alice_token, alice, [alice, bob])
    gc_id = chats[-1]["id"]
    r = client.post(
        f"/msg/send/{gc_id}",
        json={"encrypted_message": b64e(b"no-id")},
        headers=auth_headers(alice_token),
    )
    assert r.status_code == 200
    r = client.get(f"/gc/{gc_id}/message", headers=auth_headers(alice_token))
    assert r.json()["messages"][-1]["message_id"]


def test_validation_errors_are_400_not_422(client, alice_token):
    # Missing required field -> spec 400 (not FastAPI default 422).
    r = client.post("/gc/new", json={}, headers=auth_headers(alice_token))
    assert_error_shape(r, 400)
    r = client.post("/auth/init", json={"uid": "x"})
    assert_error_shape(r, 400)
