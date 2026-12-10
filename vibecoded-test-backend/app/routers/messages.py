"""POST /msg/send/{groupchat_id} — store an opaque AEAD ciphertext.

The server never decrypts or verifies ``encrypted_message``: by design it
is an end-to-end encrypted blob (plaintext + signature + TSA timestamp,
AEAD-encrypted, base64 — see spec and client_example.py). The server only
checks membership, base64 shape, id consistency and duplicates.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from .. import crypto
from ..auth import require_auth
from ..errors import error_body, error_response
from ..models import HtmlResponse, ServerMessage
from ..ratelimit import check_rate_limit
from ..store import store

router = APIRouter(tags=["msg"])


@router.post("/msg/send/{groupchat_id}", response_model=HtmlResponse, operation_id="send_message")
async def send_message(
    groupchat_id: str,
    body: ServerMessage,
    request: Request,
    uid: str = Depends(require_auth),
):
    if not check_rate_limit(request, "general"):
        return error_response(429, headers={"Retry-After": "60"})

    stored = store.get_groupchat(groupchat_id)
    if stored is None:
        # Spec lists no 404 here; 404 is the correct code and is covered
        # by the spec's `default` generic_error. See README.
        return error_response(404)
    if uid not in stored.group_chat.users:
        return error_response(403)

    if not crypto.is_valid_b64(body.encrypted_message):
        return error_response(400)
    # If the client sent a groupchat_id in the body it must match the path.
    if body.groupchat_id is not None and body.groupchat_id != groupchat_id:
        return error_response(400)

    message_id = body.message_id or crypto.generate_id()
    message = ServerMessage(
        message_id=message_id,
        groupchat_id=groupchat_id,
        encrypted_message=body.encrypted_message,
    )
    if store.add_message(groupchat_id, message) is None:
        # Duplicate message_id in this groupchat.
        return error_response(400)

    # Spec OK_200 is an html_response, not an empty body.
    return HtmlResponse(html="<h1>200 OK</h1>", response_reason="ok")
