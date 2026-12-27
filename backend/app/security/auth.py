"""Operator authentication and in-memory sliding-window rate limiter."""

from __future__ import annotations

import hmac
import time
from collections import defaultdict, deque
from threading import Lock
from typing import Optional

from fastapi import Header, HTTPException, Request, status

from app.config import settings


class SlidingWindowRateLimiter:
    def __init__(self, limit_per_minute: int) -> None:
        self.limit = max(10, limit_per_minute)
        self.window = 60.0
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False, 0
            q.append(now)
            return True, self.limit - len(q)


rate_limiter = SlidingWindowRateLimiter(settings.rate_limit_per_minute)


def enforce_rate_limit(request: Request) -> None:
    client = request.client.host if request.client else "unknown"
    allowed, remaining = rate_limiter.check(client)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Retry in a few seconds.",
            headers={"X-RateLimit-Remaining": str(remaining)},
        )


def verify_operator(
    x_operator_token: Optional[str] = Header(default=None, alias="X-Operator-Token"),
) -> str:
    """Protect operator control actions (pause/resume/stop/approve/reset).

    In production (TRUSTMESH_REQUIRE_AUTH=true or TRUSTMESH_ENV=production),
    a valid X-Operator-Token matching TRUSTMESH_OPERATOR_TOKEN is mandatory.
    In local demo mode, requests without a token are permitted as 'demo-operator'
    so judges can explore immediately, while an invalid supplied token is rejected.
    """
    strict = settings.require_operator_auth or settings.environment.lower() == "production"
    expected = settings.operator_token

    if x_operator_token:
        if not hmac.compare_digest(x_operator_token.strip(), expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid operator token.",
            )
        return "authenticated-operator"

    if strict:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Operator authentication required. Provide X-Operator-Token header.",
        )

    return "demo-operator"

