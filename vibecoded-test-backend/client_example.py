"""Example client: exercise the auth, groupchat, key-wrap and message flow.

Run the server first (``python run.py``), then::

    python client_example.py

The client uses the same signing backend imported from this project
(ML-DSA-65 by default; Ed25519 if configured). The message body is
AES-256-GCM encrypted client-side; the server sees only an opaque blob.

The example creates separate, temporary X25519 encryption keypairs for
Alice and Bob and wraps one random group key for each recipient. X25519 is
classical and is only a demonstration placeholder: replace it with ML-KEM
for a post-quantum design. The API spec has no encryption-public-key
publication endpoint, so a real client must arrange separate KEM key
provisioning out of band. The timestamp token is also a placeholder, not
an RFC 3161 TSA token.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import time

import httpx

BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:2137")
SEED_FILE = os.environ.get("SEED_FILE", "test_users.json")


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(s: str) -> bytes:
    # Accept both standard base64 and URL-safe base64 (used in path IDs).
    return base64.b64decode(s.encode("ascii"), altchars=b"-_")


def load_test_user(username: str) -> dict:
    with open(SEED_FILE, encoding="utf-8") as f:
        for rec in json.load(f):
            if rec["username"] == username:
                return rec
    raise SystemExit(f"user {username!r} not in {SEED_FILE} — is the server seeded?")


def get_backend():
    # Reuse the configured server backend so the client/server match.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from app import crypto

    return crypto.backend


def register_demo_account(http: httpx.Client, backend, server_pk: bytes) -> tuple[dict, str]:
    """Register a throwaway user, prove its key, receive then revoke a token."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from app import crypto

    username = f"demo-{os.urandom(8).hex()}"
    uid = crypto.uid_from_username(username)
    public_key, private_key = backend.generate_keypair()
    public_key_b64 = b64e(public_key)
    client_challenge = b64e(os.urandom(32))

    response = http.post(
        "/auth/register/begin",
        json={
            "uid": uid,
            "public_key": public_key_b64,
            "client_challenge": client_challenge,
        },
    )
    print(f"register begin -> {response.status_code}")
    response.raise_for_status()
    challenge = response.json()
    assert backend.verify(
        server_pk,
        b64d(client_challenge),
        b64d(challenge["server_challenge_response"]),
    ), "server registration signature invalid"

    client_login = b64e(backend.sign(private_key, b64d(challenge["server_challenge"])))
    response = http.post(
        "/auth/register/confirm",
        json={"uid": uid, "client_login": client_login},
    )
    print(f"register confirm -> {response.status_code}")
    response.raise_for_status()
    token = response.headers["X-Session-Token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = http.get(f"/user/{uid}", headers=headers)
    response.raise_for_status()
    assert response.json()["public_key"] == public_key_b64

    # Exercise logout without affecting the seeded Alice session used below.
    response = http.post("/auth/logout", json={"uid": uid}, headers=headers)
    print(f"logout -> {response.status_code}")
    response.raise_for_status()
    response = http.get(f"/user/{uid}", headers=headers)
    assert response.status_code in (401, 403), "logout should revoke this session token"
    return {"username": username, "uid": uid, "public_key": public_key_b64}, token


def public_raw(public_key) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def wrap_group_key(recipient_public_key, recipient_uid: str, group_key: bytes) -> str:
    """Demo X25519 + HKDF + AES-GCM envelope; returns base64 opaque bytes."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    ephemeral_private = X25519PrivateKey.generate()
    shared = ephemeral_private.exchange(recipient_public_key)
    wrap_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"cyber-secs demo group key v1",
    ).derive(shared)
    nonce = os.urandom(12)
    aad = recipient_uid.encode("utf-8")
    ciphertext = AESGCM(wrap_key).encrypt(nonce, group_key, aad)
    envelope = public_raw(ephemeral_private.public_key()) + nonce + ciphertext
    return b64e(envelope)


def unwrap_group_key(recipient_private_key, recipient_uid: str, wrapped_key_b64: str) -> bytes:
    """Inverse of wrap_group_key(), used locally to verify the demo envelope."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    envelope = b64d(wrapped_key_b64)
    ephemeral_public = X25519PublicKey.from_public_bytes(envelope[:32])
    nonce, ciphertext = envelope[32:44], envelope[44:]
    shared = recipient_private_key.exchange(ephemeral_public)
    wrap_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"cyber-secs demo group key v1",
    ).derive(shared)
    return AESGCM(wrap_key).decrypt(nonce, ciphertext, recipient_uid.encode("utf-8"))


def main() -> None:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    backend = get_backend()
    print(f"backend: {backend.name}  base_url: {BASE_URL}")

    alice = load_test_user("alice")
    bob = load_test_user("bob")
    uid_a, uid_b = alice["uid"], bob["uid"]
    sk_a = b64d(alice["private_key"])

    # Separate encryption keys for the demo; signing keys are not encryption keys.
    enc_sk_a = X25519PrivateKey.generate()
    enc_sk_b = X25519PrivateKey.generate()

    with httpx.Client(base_url=BASE_URL, timeout=15.0) as http:
        # Read server key once (in real deployments it should be pinned).
        health = http.get("/health")
        health.raise_for_status()
        server_pk = b64d(health.json()["server_public_key"])

        # --- registration + logout additions -----------------------------
        registered_user, _ = register_demo_account(http, backend, server_pk)
        print(f"  registered throwaway user uid={registered_user['uid'][:16]}...")

        # --- 1. init -----------------------------------------------------
        client_challenge = b64e(os.urandom(32))
        r = http.post("/auth/init", json={"uid": uid_a, "client_challenge": client_challenge})
        print(f"init -> {r.status_code}")
        r.raise_for_status()
        challenge = r.json()
        server_challenge = challenge["server_challenge"]
        server_sig = challenge["server_challenge_response"]

        # Verify server signature using the public key advertised by /health.
        assert backend.verify(server_pk, b64d(client_challenge), b64d(server_sig)), "server signature invalid"
        print("  server signature verified")

        # --- 2. login ----------------------------------------------------
        client_login = b64e(backend.sign(sk_a, b64d(server_challenge)))
        r = http.post("/auth/login", json={"uid": uid_a, "client_login": client_login})
        print(f"login -> {r.status_code}")
        r.raise_for_status()
        token = r.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        # --- 3. fetch public signing keys --------------------------------
        r = http.get(f"/user/{uid_b}", headers=headers)
        r.raise_for_status()
        print(f"get Bob signing public key -> {r.status_code}")
        r = http.get(f"/user/{uid_a}", headers=headers)
        r.raise_for_status()
        alice_public_key = b64d(r.json()["public_key"])

        # --- 4. create groupchat with separate per-user wrapped keys ------
        group_key = os.urandom(32)
        keys = {
            uid_a: [{
                "id": b64e(os.urandom(16)),
                "users": [uid_a],
                "key": wrap_group_key(enc_sk_a.public_key(), uid_a, group_key),
            }],
            uid_b: [{
                "id": b64e(os.urandom(16)),
                "users": [uid_b],
                "key": wrap_group_key(enc_sk_b.public_key(), uid_b, group_key),
            }],
        }
        r = http.post("/gc/new", json={"keys": keys}, headers=headers)
        print(f"create groupchat -> {r.status_code}")
        r.raise_for_status()
        group_chats = r.json()["group_chats"]
        gc = group_chats[-1]  # newly created; endpoint returns creator's list
        gc_id = gc["id"]
        print(f"  groupchat id={gc_id} leader={gc['leader'][:12]}... users={len(gc['users'])}")

        # Fetch stored keys and prove Bob's demo envelope opens locally.
        r = http.get(f"/gc/{gc_id}", headers=headers)
        r.raise_for_status()
        bob_wrapped = next(k["key"] for k in r.json()["message_keys"] if uid_b in k["users"])
        assert unwrap_group_key(enc_sk_b, uid_b, bob_wrapped) == group_key
        print("  Bob's wrapped group key decrypts in the local demo")

        # --- 5. send an encrypted, signed message -------------------------
        plaintext = b"Hello Bob! (demo plaintext)"
        signature = backend.sign(sk_a, plaintext)
        ts_token = b64e(f"demo-tsa-token-{int(time.time())}".encode())
        inner = json.dumps(
            {
                "plaintext": b64e(plaintext),
                "signature": b64e(signature),
                "timestamp": ts_token,
            }
        ).encode()
        nonce = os.urandom(12)
        encrypted = nonce + AESGCM(group_key).encrypt(nonce, inner, None)
        message_id = b64e(os.urandom(16))
        r = http.post(
            f"/msg/send/{gc_id}",
            json={
                "message_id": message_id,
                "groupchat_id": gc_id,
                "encrypted_message": b64e(encrypted),
            },
            headers=headers,
        )
        print(f"send message -> {r.status_code} {r.json()}")
        r.raise_for_status()

        # --- 6. fetch, decrypt and verify the message locally --------------
        r = http.get(f"/gc/{gc_id}/message", headers=headers)
        r.raise_for_status()
        messages = r.json()["messages"]
        sent = next(m for m in messages if m["message_id"] == message_id)
        received = b64d(sent["encrypted_message"])
        inner_bytes = AESGCM(group_key).decrypt(received[:12], received[12:], None)
        decoded = json.loads(inner_bytes)
        received_plaintext = b64d(decoded["plaintext"])
        assert received_plaintext == plaintext
        assert backend.verify(alice_public_key, received_plaintext, b64d(decoded["signature"]))
        print(f"fetch/decrypt/verify -> OK ({len(messages)} message(s) in chat)")

        r = http.get(
            f"/gc/{gc_id}/message",
            params={"last_seen_id": message_id},
            headers=headers,
        )
        r.raise_for_status()
        print(f"fetch after last_seen_id -> {len(r.json()['messages'])} message(s) (expect 0)")

    print("OK — full flow succeeded.")


if __name__ == "__main__":
    main()
