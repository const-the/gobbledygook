from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from openapi_server.models.html_response import HtmlResponse
from starlette.exceptions import HTTPException as StarletteHTTPException


async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)
    body = HtmlResponse(html=f"<h1>{exc.status_code}</h1>", response_reason=str(exc.detail))
    return JSONResponse(status_code=exc.status_code, content=body.to_dict(), headers=exc.headers)


async def validation_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    body = HtmlResponse(html="<h1>400</h1>", response_reason="Bad request")
    return JSONResponse(status_code=400, content=body.to_dict())


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
