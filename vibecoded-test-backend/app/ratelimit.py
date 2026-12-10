"""Minimal in-memory sliding-window rate limiter (test server only).

Per-IP, per-bucket (general vs auth). Exceeding the limit -> 429 with a
``Retry-After`` header. A production server should use a shared store
(Redis etc.) and per-account limits.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict

from .config import settings


class RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = defaultdict(list)

    def allow(self, key: str, limit_per_minute: int, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        window_start = now - 60.0
        with self._lock:
            hits = [t for t in self._hits[key] if t > window_start]
            if len(hits) >= limit_per_minute:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            return True

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def client_ip(request) -> str:
    # Trust X-Forwarded-For only as a hint for tests behind a proxy.
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client:
        return request.client.host
    return "unknown"


def check_rate_limit(request, bucket: str) -> bool:
    """Return True if allowed. ``bucket`` is 'general' or 'auth'."""
    ip = client_ip(request)
    if bucket == "auth":
        return limiter.allow(f"auth:{ip}", settings.AUTH_RATE_LIMIT_PER_MINUTE)
    return limiter.allow(f"general:{ip}", settings.RATE_LIMIT_PER_MINUTE)
