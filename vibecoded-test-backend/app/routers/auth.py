"""Registration, login, and logout endpoints.

Registration flow:
  1. POST /auth/register/begin with {uid, public_key, client_challenge}.
     The server signs the client's challenge, creates its own random
     challenge, and stores the proposed public key with an expiry.
  2. Client signs the raw decoded server challenge using the private key
     matching public_key and POSTs {uid, client_login} to
     /auth/register/confirm.
  3. Only after proof verification does the server atomically create the
     user. It creates a session as the spec description says "logs in" the
     new user; the exact HTML response body is preserved and the token is
     returned in X-Session-Token because the OpenAPI response schema has no
     token field.

Login flow:
  POST /auth/init -> signed server reply + challenge; POST /auth/login
  with a signature over the challenge -> bearer session token.

Logout revokes only the bearer token used for that request. A client can
have other active sessions on other devices.
"""
from __future__ import annotations

import logging
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from .. import crypto, seed
from ..auth import require_auth
from ..config import settings
from ..errors import error_response
from ..models import (
    Challenge,
    ChallengeRequest,
    HtmlResponse,
    Login,
    LoginRequest,
    LogoutRequest,
    RegisterRequest,
)
from ..ratelimit import check_rate_limit
from ..store import PendingChallenge, PendingRegistration, TokenRecord, User, store

log = logging.getLogger(__name__)
router = APIRouter()


@router.post(
    "/auth/register/begin",
    response_model=Challenge,
    operation_id="register_account",
    tags=["auth", "register"],
)
async def register_account(body: RegisterRequest, request: Request):
    """Begin registration; no user is created until proof of key possession."""
    if not check_rate_limit(request, "auth"):
        return error_response(429, headers={"Retry-After": "60"})

    if (
        not crypto.is_nonempty_b64(body.uid)
        or not crypto.is_valid_public_key_b64(body.public_key)
        or not crypto.is_nonempty_b64(body.client_challenge)
    ):
        return error_response(400)

    # Do not allow a registration attempt to replace an existing account's
    # public key. Use the same vague 400 for duplicate and malformed input.
    if store.get_user(body.uid) is not None:
        return error_response(400)

    if seed.server_private_key_b64 is None:
        return error_response(500)

    server_challenge = crypto.generate_nonce()
    try:
        server_challenge_response = crypto.sign_b64(
            seed.server_private_key_b64, crypto.b64d(body.client_challenge)
        )
    except Exception:
        log.exception("registration begin: server signing failed")
        return error_response(500)

    # One pending registration per uid; a newer begin invalidates an older
    # challenge. Login challenges live in a separate namespace.
    store.set_pending_registration(
        PendingRegistration(
            uid=body.uid,
            public_key=body.public_key,
            server_challenge=server_challenge,
            client_challenge=body.client_challenge,
            expires_at=time.time() + settings.CHALLENGE_TTL_SECONDS,
        )
    )
    return Challenge(
        server_challenge_response=server_challenge_response,
        server_challenge=server_challenge,
    )


@router.post(
    "/auth/register/confirm",
    response_model=HtmlResponse,
    operation_id="confirm_registration",
    tags=["auth", "register"],
    responses={
        200: {
            "description": "Registration accepted; X-Session-Token contains the new bearer token.",
            "headers": {
                "X-Session-Token": {
                    "description": "Bearer token created after successful proof of key possession (response-schema extension).",
                    "schema": {"type": "string"},
                }
            },
        }
    },
)
async def confirm_registration(body: LoginRequest, request: Request):
    if not check_rate_limit(request, "auth"):
        return error_response(429, headers={"Retry-After": "60"})
    if not crypto.is_nonempty_b64(body.uid) or not crypto.is_nonempty_b64(body.client_login):
        return error_response(400)

    # Atomically consume before verifying: this challenge can never be
    # replayed or retried with guessed signatures.
    pending = store.pop_pending_registration(body.uid)
    if pending is None:
        return error_response(400)
    if pending.expires_at < time.time():
        return error_response(408)

    verified = crypto.verify_challenge(
        pending.public_key, pending.server_challenge, body.client_login
    )
    if not verified:
        log.info("registration confirm: proof-of-key verification failed")
        return error_response(400)

    # Atomic create-if-absent closes the race between concurrent register
    # attempts and prevents overwriting a previously registered key.
    if not store.add_user_if_absent(User(uid=body.uid, public_key=pending.public_key)):
        return error_response(400)

    # The spec description says registration also logs the user in, but
    # its 200 schema only allows HtmlResponse. Preserve that body and return
    # the just-created token via a documented response header.
    token = crypto.generate_token()
    store.add_token(
        TokenRecord(token=token, uid=body.uid, expires_at=time.time() + settings.TOKEN_TTL_SECONDS)
    )
    payload = HtmlResponse(html="<h1>200 OK</h1>", response_reason="ok")
    return JSONResponse(
        status_code=200,
        content=payload.model_dump(),
        headers={"X-Session-Token": token, "Cache-Control": "no-store"},
    )


@router.post(
    "/auth/init",
    response_model=Challenge,
    operation_id="initiate_login",
    tags=["auth", "login"],
)
async def initiate_login(body: ChallengeRequest, request: Request):
    if not check_rate_limit(request, "auth"):
        return error_response(429, headers={"Retry-After": "60"})

    if not crypto.is_nonempty_b64(body.uid) or not crypto.is_nonempty_b64(body.client_challenge):
        return error_response(400)

    user = store.get_user(body.uid)
    if user is None:
        # No 404/403 is specified for init; keep the response generic.
        log.info("init: unknown uid")
        return error_response(400)

    if seed.server_private_key_b64 is None:
        return error_response(500)

    server_challenge = crypto.generate_nonce()
    try:
        server_challenge_response = crypto.sign_b64(
            seed.server_private_key_b64, crypto.b64d(body.client_challenge)
        )
    except Exception:
        log.exception("init: signing failed")
        return error_response(500)

    # A new init for this uid replaces the previous pending login challenge.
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


@router.post(
    "/auth/login",
    response_model=Login,
    operation_id="login",
    tags=["auth", "login"],
)
async def login(body: LoginRequest, request: Request):
    if not check_rate_limit(request, "auth"):
        return error_response(429, headers={"Retry-After": "60"})

    # 418 easter egg: the spec defines im_a_teapot_418 but no trigger.
    if request.headers.get("x-teapot", "").lower() in ("1", "true", "yes"):
        return error_response(418)

    if not crypto.is_nonempty_b64(body.uid) or not crypto.is_nonempty_b64(body.client_login):
        return error_response(400)

    # Atomically consume before checking/signature work: no concurrent
    # duplicate login can succeed with one challenge.
    pending = store.pop_pending(body.uid)
    if pending is None:
        return error_response(403)
    if pending.expires_at < time.time():
        return error_response(408)

    user = store.get_user(body.uid)
    if user is None:
        return error_response(403)

    ok = crypto.verify_challenge(user.public_key, pending.server_challenge, body.client_login)
    if not ok:
        log.info("login: signature verification failed")
        return error_response(403)

    token = crypto.generate_token()
    store.add_token(
        TokenRecord(token=token, uid=body.uid, expires_at=time.time() + settings.TOKEN_TTL_SECONDS)
    )
    return Login(token=token)


@router.post(
    "/auth/logout",
    response_model=HtmlResponse,
    operation_id="logout",
    tags=["auth", "logout"],
)
async def logout(
    body: LogoutRequest,
    request: Request,
    uid: str = Depends(require_auth),
):
    if not check_rate_limit(request, "general"):
        return error_response(429, headers={"Retry-After": "60"})
    if not crypto.is_nonempty_b64(body.uid) or body.uid != uid:
        return error_response(400)

    # require_auth has already validated this bearer token. Revoke the
    # particular current session, not every session belonging to the uid.
    authorization = request.headers.get("authorization", "")
    if not authorization.lower().startswith("bearer "):
        return error_response(400)
    token = authorization[7:].strip()
    if not store.revoke_token(token, expected_uid=uid):
        return error_response(400)

    return HtmlResponse(html="<h1>200 OK</h1>", response_reason="ok")
