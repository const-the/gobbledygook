"""POST /auth/init and POST /auth/login (no bearer token required).

Flow (challenge-response handshake):
  1. Client -> POST /auth/init {uid, client_challenge}
     Server generates server_challenge, signs client_challenge with the
     server private key, stores the pending challenge (with timeout),
     returns {server_challenge_response, server_challenge}.
  2. Client signs server_challenge with its private key and
     -> POST /auth/login {uid, client_login}
     Server verifies against the user's public key, checks the timeout,
     consumes the one-shot challenge and returns {token}.

Status codes (per spec + documented extensions):
  init:  200, 400 (bad body / unknown uid), 429, 500
  login: 200, 400, 403 (no/failed challenge), 408 (expired), 418 (teapot
         easter egg, see below), 429, 500
"""
from __future__ import annotations

import logging
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .. import crypto, seed
from ..config import settings
from ..errors import error_response
from ..models import Challenge, ChallengeRequest, Login, LoginRequest
from ..ratelimit import check_rate_limit
from ..store import PendingChallenge, TokenRecord, store

log = logging.getLogger(__name__)
router = APIRouter(tags=["auth", "login"])


@router.post("/auth/init", response_model=Challenge, operation_id="initiate_login")
async def initiate_login(body: ChallengeRequest, request: Request):
    if not check_rate_limit(request, "auth"):
        return error_response(429, headers={"Retry-After": "60"})

    # Validate base64 fields -> 400 (vague, per spec).
    if not crypto.is_valid_b64(body.uid) or not crypto.is_valid_b64(body.client_challenge):
        return error_response(400)

    user = store.get_user(body.uid)
    if user is None:
        # Spec lists no 404/403 for init; 400 keeps us within listed codes
        # and avoids confirming/denying user existence in detail.
        log.info("init: unknown uid")
        return error_response(400)

    if seed.server_private_key_b64 is None:
        return error_response(500)

    server_challenge = crypto.generate_nonce()
    # Sign the raw client nonce bytes with the server private key.
    try:
        server_challenge_response = crypto.sign_b64(
            seed.server_private_key_b64, crypto.b64d(body.client_challenge)
        )
    except Exception:
        log.exception("init: signing failed")
        return error_response(500)

    # One active challenge per user: a new init invalidates the old one.
    store.set_pending(
        PendingChallenge(
            uid=body.uid,
            server_challenge=server_challenge,
            client_challenge=body.client_challenge,
            expires_at=time.time() + settings.CHALLENGE_TTL_SECONDS,
        )
    )
    return Challenge(
        server_challenge_response=server_challenge_response,
        server_challenge=server_challenge,
    )


@router.post("/auth/login", response_model=Login, operation_id="login")
async def login(body: LoginRequest, request: Request):
    if not check_rate_limit(request, "auth"):
        return error_response(429, headers={"Retry-After": "60"})

    # 418 easter egg: the spec defines im_a_teapot_418 for this endpoint
    # but no trigger. Explicit opt-in header keeps normal flow unaffected.
    if request.headers.get("x-teapot", "").lower() in ("1", "true", "yes"):
        return error_response(418)

    if not crypto.is_valid_b64(body.uid) or not crypto.is_valid_b64(body.client_login):
        return error_response(400)

    # Atomically consume before checking/signature work: two concurrent
    # logins must not both succeed with the same challenge.
    pending = store.pop_pending(body.uid)
    if pending is None:
        # No challenge (never inited, already consumed, or failed before).
        return error_response(403)

    if pending.expires_at < time.time():
        # Expired -> 408. (Spec's 403 description also mentions timeout;
        # 408 is the more precise code and both are listed for login.)
        return error_response(408)

    user = store.get_user(body.uid)
    if user is None:
        return error_response(403)

    ok = crypto.verify_challenge(
        user.public_key, pending.server_challenge, body.client_login
    )
    # One-shot: the challenge has already been consumed, whether signature
    # verification succeeds or fails, preventing replay/brute force.
    if not ok:
        log.info("login: signature verification failed")
        return error_response(403)

    token = crypto.generate_token()
    store.add_token(
        TokenRecord(token=token, uid=body.uid, expires_at=time.time() + settings.TOKEN_TTL_SECONDS)
    )
    return Login(token=token)
