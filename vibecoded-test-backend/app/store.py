"""In-memory store (test server only).

A human implementation should replace this with a database. The interface
is intentionally small so swapping the backend does not touch routers.

Thread-safety: a single lock guards all dicts (FastAPI runs sync
endpoints in a threadpool; async endpoints share the event loop).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from .models import GroupChat, MessageKey, ServerMessage


@dataclass
class User:
    uid: str
    public_key: str  # base64


@dataclass
class PendingChallenge:
    uid: str
    server_challenge: str  # base64 nonce
    client_challenge: str  # base64 nonce (as sent by client)
    expires_at: float  # time.time()


@dataclass
class PendingRegistration:
    uid: str
    public_key: str  # base64 public signing key proved by client_login
    server_challenge: str  # base64 nonce
    client_challenge: str  # base64 nonce (as sent by client)
    expires_at: float  # time.time()


@dataclass
class TokenRecord:
    token: str
    uid: str
    expires_at: float


@dataclass
class StoredGroupChat:
    group_chat: GroupChat
    message_keys: list[MessageKey] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)


@dataclass
class StoredMessage:
    message: ServerMessage
    seq: int  # per-groupchat insertion order
    created_at: float = field(default_factory=time.time)


class Store:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.users: dict[str, User] = {}
        self.pending: dict[str, PendingChallenge] = {}  # uid -> login challenge (one active per user)
        self.pending_registrations: dict[str, PendingRegistration] = {}  # uid -> registration proof
        self.tokens: dict[str, TokenRecord] = {}
        self.groupchats: dict[str, StoredGroupChat] = {}
        self.messages: dict[str, list[StoredMessage]] = {}  # groupchat_id -> messages
        self._seq: dict[str, int] = {}  # groupchat_id -> next seq

    # -- users -------------------------------------------------------------
    def add_user(self, user: User) -> None:
        with self._lock:
            self.users[user.uid] = user

    def get_user(self, uid: str) -> User | None:
        with self._lock:
            return self.users.get(uid)

    def add_user_if_absent(self, user: User) -> bool:
        """Atomically create a user without ever replacing an existing key."""
        with self._lock:
            if user.uid in self.users:
                return False
            self.users[user.uid] = user
            return True

    # -- challenges ----------------------------------------------------------
    def set_pending(self, pc: PendingChallenge) -> None:
        with self._lock:
            self.pending[pc.uid] = pc

    def get_pending(self, uid: str) -> PendingChallenge | None:
        with self._lock:
            return self.pending.get(uid)

    def pop_pending(self, uid: str) -> PendingChallenge | None:
        with self._lock:
            return self.pending.pop(uid, None)

    def set_pending_registration(self, pending: PendingRegistration) -> None:
        with self._lock:
            self.pending_registrations[pending.uid] = pending

    def get_pending_registration(self, uid: str) -> PendingRegistration | None:
        with self._lock:
            return self.pending_registrations.get(uid)

    def pop_pending_registration(self, uid: str) -> PendingRegistration | None:
        with self._lock:
            return self.pending_registrations.pop(uid, None)

    # -- tokens --------------------------------------------------------------
    def add_token(self, rec: TokenRecord) -> None:
        with self._lock:
            self.tokens[rec.token] = rec

    def get_token_uid(self, token: str) -> str | None:
        with self._lock:
            rec = self.tokens.get(token)
            if rec is None:
                return None
            if rec.expires_at < time.time():
                del self.tokens[token]
                return None
            return rec.uid

    def revoke_token(self, token: str, expected_uid: str | None = None) -> bool:
        """Revoke exactly one active token; optionally enforce its owner."""
        with self._lock:
            rec = self.tokens.get(token)
            if rec is None:
                return False
            if rec.expires_at < time.time():
                del self.tokens[token]
                return False
            if expected_uid is not None and rec.uid != expected_uid:
                return False
            del self.tokens[token]
            return True

    # -- groupchats ------------------------------------------------------------
    def create_groupchat(self, stored: StoredGroupChat) -> None:
        with self._lock:
            self.groupchats[stored.group_chat.id] = stored
            self.messages.setdefault(stored.group_chat.id, [])
            self._seq.setdefault(stored.group_chat.id, 0)

    def get_groupchat(self, gid: str) -> StoredGroupChat | None:
        with self._lock:
            return self.groupchats.get(gid)

    def list_user_groupchats(self, uid: str) -> list[GroupChat]:
        with self._lock:
            return [
                s.group_chat
                for s in self.groupchats.values()
                if uid in s.group_chat.users
            ]

    # -- messages --------------------------------------------------------------
    def add_message(self, gid: str, message: ServerMessage) -> StoredMessage | None:
        """Store a message. Returns None if message_id already exists in gc."""
        with self._lock:
            existing = self.messages.setdefault(gid, [])
            if any(m.message.message_id == message.message_id for m in existing):
                return None
            seq = self._seq.get(gid, 0)
            self._seq[gid] = seq + 1
            stored = StoredMessage(message=message, seq=seq)
            existing.append(stored)
            return stored

    def list_messages(self, gid: str) -> list[StoredMessage]:
        with self._lock:
            return sorted(self.messages.get(gid, []), key=lambda m: m.seq)

    def clear_transient(self) -> None:
        """Drop challenges/tokens/groupchats/messages (tests). Keeps users."""
        with self._lock:
            self.pending.clear()
            self.pending_registrations.clear()
            self.tokens.clear()
            self.groupchats.clear()
            self.messages.clear()
            self._seq.clear()


# Process-wide singleton; main.py lifespan (re)initialises it on startup.
store = Store()
