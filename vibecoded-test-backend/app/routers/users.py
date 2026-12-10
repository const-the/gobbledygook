"""GET /user/{user_id} and GET /user/{user_id}/gcs (bearer required)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from .. import crypto
from ..auth import require_auth
from ..errors import error_response
from ..models import GetUserGroupChatsResponse, GetUserResponse
from ..ratelimit import check_rate_limit
from ..store import store

router = APIRouter(tags=["user"])


@router.get("/user/{user_id}", response_model=GetUserResponse, operation_id="get_user")
async def get_user(user_id: str, request: Request, uid: str = Depends(require_auth)):
    if not check_rate_limit(request, "general"):
        return error_response(429, headers={"Retry-After": "60"})
    if not crypto.is_valid_b64(user_id):
        return error_response(400)
    user = store.get_user(user_id)
    if user is None:
        return error_response(404)
    # Only the public key is public (spec). Any authenticated user may
    # fetch any user's public key (needed to wrap keys / verify sigs).
    return GetUserResponse(public_key=user.public_key)


@router.get("/user/{user_id}/gcs", response_model=GetUserGroupChatsResponse, operation_id="get_user_groupchats")
async def get_user_groupchats(user_id: str, request: Request, uid: str = Depends(require_auth)):
    if not check_rate_limit(request, "general"):
        return error_response(429, headers={"Retry-After": "60"})
    if not crypto.is_valid_b64(user_id):
        return error_response(400)
    # Assumption (spec silent): you may only list your *own* groupchats.
    if uid != user_id:
        return error_response(403)
    if store.get_user(user_id) is None:
        return error_response(404)
    return GetUserGroupChatsResponse(group_chats=store.list_user_groupchats(user_id))
