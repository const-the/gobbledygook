from contextvars import ContextVar
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials
from openapi_server.models.extra_models import TokenModel
from openapi_server.security_api import bearer_auth

current_token: ContextVar[Optional[TokenModel]] = ContextVar("current_token", default=None)


async def verify_bearer_token(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_auth),
) -> TokenModel:
    token_value = credentials.credentials
    if not token_value:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    token = TokenModel(sub=token_value)
    current_token.set(token)
    return token
