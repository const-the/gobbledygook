"""FastAPI application factory + lifespan (key loading, seeding)."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import crypto, seed
from .config import settings
from .errors import (
    error_response,
    http_exception_handler,
    unhandled_exception_handler,
    validation_exception_handler,
)
from .routers import auth, groupchats, messages, users

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    seed.init_server_keys()
    records = seed.load_or_seed_users()
    seed.seed_demo_groupchats(records)
    log.info(
        "ready: backend=%s challenge_ttl=%ss token_ttl=%ss",
        crypto.backend.name,
        settings.CHALLENGE_TTL_SECONDS,
        settings.TOKEN_TTL_SECONDS,
    )
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="Cyber-SECS API",
        version="0.1",
        description=(
            "Test implementation of the Cyber-SECS OpenAPI spec. "
            "Post-quantum signatures (ML-DSA-65) by default; see README.md."
        ),
        lifespan=lifespan,
    )
    # Test server: permissive CORS. Restrict origins in production.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(groupchats.router)
    app.include_router(messages.router)

    @app.get("/health")
    async def health():
        return {
            "status": "ok",
            "crypto_backend": crypto.backend.name,
            "server_public_key": seed.server_public_key_b64,
        }

    @app.get("/test/users")
    async def test_users():
        """TEST ONLY: expose seeded users incl. private keys for test clients.

        Disable with ALLOW_TEST_USERS_ENDPOINT=false outside local testing.
        """
        if not settings.ALLOW_TEST_USERS_ENDPOINT:
            return error_response(404)
        import json
        import os

        if os.path.exists(settings.SEED_FILE):
            with open(settings.SEED_FILE, encoding="utf-8") as f:
                return JSONResponse(content=json.load(f))
        return JSONResponse(content=[])

    @app.get("/")
    async def root():
        return {
            "service": "Cyber-SECS API (test server)",
            "docs": "/docs",
            "health": "/health",
            "crypto_backend": crypto.backend.name,
        }

    return app


app = create_app()
