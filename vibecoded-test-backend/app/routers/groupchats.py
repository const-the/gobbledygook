"""Groupchat endpoints: POST /gc/new, GET /gc/{id}, GET /gc/{id}/message."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from .. import crypto
from ..auth import require_auth
from ..errors import error_response
from ..models import (
    GetGroupChatMessagesResponse,
    GetGroupChatResponse,
    GetUserGroupChatsResponse,
    GroupChat,
    MakeGroupChatRequest,
)
from ..ratelimit import check_rate_limit
from ..store import StoredGroupChat, store

router = APIRouter(tags=["gc"])


@router.post("/gc/new", response_model=GetUserGroupChatsResponse, operation_id="make_groupchat")
async def make_groupchat(
    body: MakeGroupChatRequest, request: Request, uid: str = Depends(require_auth)
):
    if not check_rate_limit(request, "general"):
        return error_response(429, headers={"Retry-After": "60"})

    # Members are the keys of the `keys` dict; the creator (leader) is
    # always a member even if they sent no keys for themselves.
    member_ids = set(body.keys.keys())
    member_ids.add(uid)

    # Validate: every member must be a known user; every wrapped key must
    # be base64. Failures are vague 400s (spec: do not be specific).
    for mid in member_ids:
        if not crypto.is_valid_b64(mid) or store.get_user(mid) is None:
            return error_response(400)
    flat_keys = []
    for recipient_uid, keys in body.keys.items():
        if not crypto.is_valid_b64(recipient_uid):
            return error_response(400)
        for mk in keys:
            if not crypto.is_valid_b64(mk.key) or not crypto.is_valid_b64(mk.id):
                return error_response(400)
            flat_keys.append(mk)

    gid = crypto.generate_id()
    # Deterministic order: leader first, then other members sorted.
    users = [uid] + sorted(m for m in member_ids if m != uid)
    store.create_groupchat(
        StoredGroupChat(
            group_chat=GroupChat(id=gid, users=users, leader=uid),
            message_keys=flat_keys,
        )
    )
    # Spec reuses get_user_groupchats_200 here: return the creator's list.
    return GetUserGroupChatsResponse(group_chats=store.list_user_groupchats(uid))


@router.get("/gc/{groupchat_id}", response_model=GetGroupChatResponse, operation_id="get_groupchat")
async def get_groupchat(
    groupchat_id: str, request: Request, uid: str = Depends(require_auth)
):
    if not check_rate_limit(request, "general"):
        return error_response(429, headers={"Retry-After": "60"})
    stored = store.get_groupchat(groupchat_id)
    if stored is None:
        return error_response(404)
    if uid not in stored.group_chat.users:
        return error_response(403)
    return GetGroupChatResponse(
        group_chat=stored.group_chat, message_keys=stored.message_keys
    )


@router.get("/gc/{groupchat_id}/message", response_model=GetGroupChatMessagesResponse, operation_id="get_groupchat_messages")
async def get_groupchat_messages(
    groupchat_id: str,
    request: Request,
    last_seen_id: str | None = Query(default=None),
    # Extension (optional, backward-compatible): cap page size.
    limit: int = Query(default=100, ge=1, le=1000),
    uid: str = Depends(require_auth),
):
    if not check_rate_limit(request, "general"):
        return error_response(429, headers={"Retry-After": "60"})
    stored = store.get_groupchat(groupchat_id)
    if stored is None:
        return error_response(404)
    if uid not in stored.group_chat.users:
        return error_response(403)

    all_msgs = store.list_messages(groupchat_id)
    if last_seen_id is None:
        page = all_msgs[:limit]
    else:
        idx = next(
            (i for i, m in enumerate(all_msgs) if m.message.message_id == last_seen_id),
            None,
        )
        if idx is None:
            return error_response(400)
        page = all_msgs[idx + 1 : idx + 1 + limit]
    return GetGroupChatMessagesResponse(messages=[m.message for m in page])
