"""Spec-compliant error responses.

Every error in the spec uses ``html_response``: ``{html, response_reason}``.
The ``reason`` schema explicitly says:

    "VERY VAGUE DESCRIPTION OF WHAT CAUSED THE ERROR CODE.
     DO NOT BE SPECIFIC!!!!!!!!!"

So all errors with the same status share the same vague reason/html and
never leak *which* user/signature/challenge failed. That also prevents
user enumeration. Details go to the server log only.
"""
from __future__ import annotations

import logging

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .models import HtmlResponse

log = logging.getLogger(__name__)

# status -> (phrase, vague reason). Keep reasons generic on purpose.
_VAGUE: dict[int, tuple[str, str]] = {
    400: ("Bad Request", "bad request"),
    401: ("Unauthorized", "unauthorized"),
    403: ("Forbidden", "forbidden"),
    404: ("Not Found", "not found"),
    405: ("Method Not Allowed", "method not allowed"),
    408: ("Request Timeout", "request timeout"),
    418: ("I'm a teapot", "i am a teapot"),
    429: ("Too Many Requests", "too many requests"),
    500: ("Internal Server Error", "internal server error"),
}


def error_body(status: int) -> HtmlResponse:
    phrase, reason = _VAGUE.get(status, ("Error", "error"))
    return HtmlResponse(
        html=f"<h1>{status} {phrase}</h1><p>{reason}</p>",
        response_reason=reason,
    )


def error_response(status: int, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content=error_body(status).model_dump(),
        headers=headers,
    )


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    # FastAPI defaults to 422; the spec only defines 400 for bad requests.
    log.info("validation error on %s %s: %s", request.method, request.url.path, exc.errors())
    return error_response(400)


async def http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    # Map framework 404/405 etc. onto the spec's html_response shape.
    # Preserve 401/403 etc. raised by our own code.
    status = exc.status_code if exc.status_code in _VAGUE else 500
    if exc.status_code not in _VAGUE:
        log.warning("unmapped HTTP %s on %s", exc.status_code, request.url.path)
    return error_response(status)


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return error_response(500)
