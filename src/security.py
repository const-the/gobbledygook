from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from openapi_server.models.extra_models import TokenModel
from openapi_server.security_api import bearer_auth

from util import hash_bytes, sql_query

current_token: ContextVar[Optional[TokenModel]] = ContextVar("current_token", default=None)


async def verify_bearer_token(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_auth),
) -> TokenModel:
    token_value = credentials.credentials
    if not token_value:
        raise HTTPException(status_code=401, detail="invalid token")

    try:
        token_bytes = token_value.encode("ascii")
    except UnicodeEncodeError:
        raise HTTPException(status_code=401, detail="invalid token") # not default 500

    current_time = datetime.now(timezone.utc)
    token_hash = hash_bytes(token_bytes)
    sessions = await sql_query(
        "SELECT uid FROM sessions WHERE token_hash = %s AND expires_at > %s AND revoked_at IS NULL LIMIT 1",
        [token_hash, current_time],
    )
    if len(sessions) == 0:
        raise HTTPException(status_code=401, detail="invalid token")

    token = TokenModel(sub=sessions[0][0])
    current_token.set(token)
    return token
