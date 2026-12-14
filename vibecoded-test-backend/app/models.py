"""Pydantic models mirroring the Cyber-SECS OpenAPI schemas.

Spec quirks preserved on purpose:
* ``ServerMessage`` requires only ``encrypted_message`` (``message_id`` and
  ``groupchat_id`` are optional in the request). The server fills them in
  for storage/responses.
* ``POST /gc/new`` returns ``GetUserGroupChatsResponse`` (same as
  ``GET /user/{id}/gcs``), not a single groupchat.
* ``POST /msg/send`` and registration/logout confirmations return
  ``HtmlResponse`` rather than an empty body.
"""
from __future__ import annotations

from pydantic import BaseModel, Field


class ChallengeRequest(BaseModel):
    uid: str
    # nonce: minLength 44 per spec
    client_challenge: str = Field(min_length=44)


class RegisterRequest(BaseModel):
    uid: str
    public_key: str
    client_challenge: str = Field(min_length=44)


class Challenge(BaseModel):
    server_challenge_response: str
    server_challenge: str


class LoginRequest(BaseModel):
    uid: str
    client_login: str


class LogoutRequest(BaseModel):
    uid: str


class Login(BaseModel):
    token: str


class GetUserResponse(BaseModel):
    public_key: str


class GroupChat(BaseModel):
    id: str
    users: list[str]
    leader: str


class GetUserGroupChatsResponse(BaseModel):
    group_chats: list[GroupChat]


class MessageKey(BaseModel):
    id: str
    users: list[str]
    key: str


class MakeGroupChatRequest(BaseModel):
    # dict: user_id -> message_key[]
    keys: dict[str, list[MessageKey]]


class GetGroupChatResponse(BaseModel):
    group_chat: GroupChat
    message_keys: list[MessageKey]


class ServerMessage(BaseModel):
    message_id: str | None = None
    groupchat_id: str | None = None
    encrypted_message: str


class GetGroupChatMessagesResponse(BaseModel):
    messages: list[ServerMessage]


class HtmlResponse(BaseModel):
    html: str
    response_reason: str
