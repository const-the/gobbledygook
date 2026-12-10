"""Test data: server keypair + seeded users/groupchats/messages.

There is **no registration endpoint** in the spec, so users can only exist
via out-of-band provisioning. For testing this module:

* loads/generates the server keypair (``SERVER_KEYS_FILE``, 0600),
* loads/generates test users (``SEED_FILE``) — private keys are stored
  there so a test client can log in across restarts. **TEST ONLY.**
* creates two demo groupchats and a few demo messages on first seed.

Default test users (username -> uid = base64(SHA-256(username))):
    alice, bob, carol, dave

The seed file is JSON:
    [{"username": "alice", "uid": "...", "public_key": "...",
      "private_key": "..."}, ...]

Never commit the seed/server-key files. They are in .gitignore.
"""
from __future__ import annotations

import json
import logging
import os
import stat
import time

from . import crypto
from .config import settings
from .models import GroupChat, MessageKey, ServerMessage
from .store import StoredGroupChat, User, store

log = logging.getLogger(__name__)

TEST_USERNAMES = ["alice", "bob", "carol", "dave"]

# Server keypair (base64), set by init_server_keys().
server_public_key_b64: str | None = None
server_private_key_b64: str | None = None


def _write_private_json(path: str, data: object) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)  # 0600
    os.replace(tmp, path)


def init_server_keys() -> tuple[str, str]:
    """Load or generate the server signing keypair. Returns (pk, sk) b64."""
    global server_public_key_b64, server_private_key_b64

    if settings.SERVER_PRIVATE_KEY_B64 and settings.SERVER_PUBLIC_KEY_B64:
        server_private_key_b64 = settings.SERVER_PRIVATE_KEY_B64
        server_public_key_b64 = settings.SERVER_PUBLIC_KEY_B64
        log.info("server keypair from environment")
        return server_public_key_b64, server_private_key_b64

    path = settings.SERVER_KEYS_FILE
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        server_public_key_b64 = data["public_key"]
        server_private_key_b64 = data["private_key"]
        log.info("server keypair loaded from %s (pk=%s...)", path, server_public_key_b64[:16])
        return server_public_key_b64, server_private_key_b64

    pk, sk = crypto.backend.generate_keypair()
    server_public_key_b64 = crypto.b64e(pk)
    server_private_key_b64 = crypto.b64e(sk)
    _write_private_json(
        path,
        {
            "backend": crypto.backend.name,
            "public_key": server_public_key_b64,
            "private_key": server_private_key_b64,
        },
    )
    log.info("generated server keypair (%s) -> %s", crypto.backend.name, path)
    log.info("server public key fingerprint: %s...", server_public_key_b64[:24])
    return server_public_key_b64, server_private_key_b64


def load_or_seed_users() -> list[dict]:
    """Ensure test users exist in the store. Returns seed records."""
    path = settings.SEED_FILE
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            records = json.load(f)
        for rec in records:
            store.add_user(User(uid=rec["uid"], public_key=rec["public_key"]))
        log.info("loaded %d test users from %s", len(records), path)
        return records

    if not settings.SEED_ON_STARTUP:
        log.warning("no seed file and SEED_ON_STARTUP=false; no users")
        return []

    records = []
    for username in TEST_USERNAMES:
        uid = crypto.uid_from_username(username)
        pk, sk = crypto.backend.generate_keypair()
        rec = {
            "username": username,
            "uid": uid,
            "public_key": crypto.b64e(pk),
            "private_key": crypto.b64e(sk),
        }
        records.append(rec)
        store.add_user(User(uid=uid, public_key=rec["public_key"]))
    _write_private_json(path, records)
    log.info("seeded %d test users -> %s (TEST PRIVATE KEYS — do not commit)", len(records), path)
    for rec in records:
        log.info("  %s uid=%s", rec["username"], rec["uid"])
    return records


def seed_demo_groupchats(records: list[dict]) -> None:
    """Create demo groupchats/messages if none exist yet (first seed only)."""
    if store.groupchats:
        return
    by_name = {r["username"]: r for r in records}
    if not all(n in by_name for n in ("alice", "bob", "carol", "dave")):
        return

    def uid(name: str) -> str:
        return by_name[name]["uid"]

    def dummy_keys(members: list[str], tag: str) -> list[MessageKey]:
        # Opaque placeholder ciphertexts: real clients wrap the groupchat
        # AEAD key per-recipient. Server never inspects these.
        return [
            MessageKey(
                id=crypto.generate_id(),
                users=[m],
                key=crypto.b64e(f"demo-wrapped-key-{tag}-{m}".encode()),
            )
            for m in members
        ]

    # GC1: alice (leader) + bob + carol
    gc1_id = crypto.generate_id()
    gc1_members = [uid("alice"), uid("bob"), uid("carol")]
    store.create_groupchat(
        StoredGroupChat(
            group_chat=GroupChat(id=gc1_id, users=gc1_members, leader=uid("alice")),
            message_keys=dummy_keys(gc1_members, "gc1"),
        )
    )
    # GC2: alice (leader) + dave
    gc2_id = crypto.generate_id()
    gc2_members = [uid("alice"), uid("dave")]
    store.create_groupchat(
        StoredGroupChat(
            group_chat=GroupChat(id=gc2_id, users=gc2_members, leader=uid("alice")),
            message_keys=dummy_keys(gc2_members, "gc2"),
        )
    )
    # A couple of demo messages in GC1 (opaque ciphertext placeholders).
    for i in range(2):
        store.add_message(
            gc1_id,
            ServerMessage(
                message_id=crypto.generate_id(),
                groupchat_id=gc1_id,
                encrypted_message=crypto.b64e(f"demo-encrypted-message-{i}".encode()),
            ),
        )
    log.info("seeded demo groupchats gc1=%s gc2=%s", gc1_id, gc2_id)
    _ = time.time()  # keep linters quiet about unused import in some envs
