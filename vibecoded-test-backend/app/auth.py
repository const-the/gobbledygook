"""Bearer-token dependency for all protected endpoints.

The OpenAPI spec declares ``bearer_http_authentication`` globally and
explicitly disables it on ``/auth/init`` and ``/auth/login``. Using
FastAPI's ``HTTPBearer`` dependency here keeps generated docs in sync while
the auth endpoints remain public.

Missing/invalid/expired token -> 401 by default (standard HTTP).
Set ``AUTH_FAILURE_STATUS=403`` if your client expects spec-only codes
(the spec lists 403 but no 401). See README "Assumptions".
"""
from __future__ import annotations

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import settings
from .store import store

# The scheme name matches components.securitySchemes in the supplied spec.
bearer_scheme = HTTPBearer(
    scheme_name="bearer_http_authentication",
    auto_error=False,
    description="Session token returned by POST /auth/login",
)


def require_auth(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> str:
    """Return the authenticated uid or raise a vague 401/403 response."""
    token = ""
    if credentials is not None and credentials.scheme.lower() == "bearer":
        token = credentials.credentials.strip()
    uid = store.get_token_uid(token) if token else None
    if uid is None:
        # The Starlette HTTPException handler formats this as {html, response_reason}.
        raise HTTPException(status_code=settings.AUTH_FAILURE_STATUS, detail="unauthorized")
    return uid
