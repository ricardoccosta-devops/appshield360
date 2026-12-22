from __future__ import annotations

import json
import logging
import threading
import time
from collections import deque
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from app.core.accounts import ROLE_RANK, Role, accounts
from app.core.config import settings
from app.core.db import Database, database

MAX_TRACKED_CLIENTS = 10_000

audit_logger = logging.getLogger("appshield.audit")


def audit(event: str, **fields: Any) -> None:
    # JSON encoding escapes CR/LF, so user-controlled values cannot forge log lines.
    audit_logger.info(json.dumps({"event": event, **fields}, ensure_ascii=True, default=str))


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _active(self, key: str, now: float) -> deque[float]:
        hits = self._hits.setdefault(key, deque())
        while hits and now - hits[0] >= self.window:
            hits.popleft()
        return hits

    def _sweep(self, now: float) -> None:
        if len(self._hits) <= MAX_TRACKED_CLIENTS:
            return
        for key in [k for k, hits in self._hits.items() if not hits or now - hits[-1] >= self.window]:
            del self._hits[key]

    def allow(self, key: str) -> bool:
        """Record a hit and report whether the key is still within its limit."""
        now = time.monotonic()
        with self._lock:
            self._sweep(now)
            hits = self._active(key, now)
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True

    def retry_after(self, key: str) -> int:
        now = time.monotonic()
        with self._lock:
            hits = self._active(key, now)
            return max(1, int(self.window - (now - hits[0]))) if hits else 1

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class FailureTracker:
    """Failed-login counter kept in SQLite so a restart does not lift an ongoing lockout."""

    def __init__(self, db: Database, bucket: str, limit: int, window_seconds: float) -> None:
        self._db = db
        self.bucket = bucket
        self.limit = limit
        self.window = window_seconds

    def record(self, key: str) -> None:
        now = time.time()
        with self._db.transaction() as conn:
            conn.execute("DELETE FROM auth_failures WHERE bucket = ? AND ts < ?", (self.bucket, now - self.window))
            conn.execute("INSERT INTO auth_failures (bucket, key, ts) VALUES (?, ?, ?)", (self.bucket, key, now))

    def _recent(self, key: str) -> list[float]:
        rows = self._db.query(
            "SELECT ts FROM auth_failures WHERE bucket = ? AND key = ? AND ts >= ? ORDER BY ts",
            (self.bucket, key, time.time() - self.window),
        )
        return [row["ts"] for row in rows]

    def exceeded(self, key: str) -> bool:
        return len(self._recent(key)) >= self.limit

    def retry_after(self, key: str) -> int:
        recent = self._recent(key)
        return max(1, int(self.window - (time.time() - recent[0]))) if recent else 1

    def clear(self, key: str) -> None:
        self._db.execute("DELETE FROM auth_failures WHERE bucket = ? AND key = ?", (self.bucket, key))

    def reset(self) -> None:
        self._db.execute("DELETE FROM auth_failures WHERE bucket = ?", (self.bucket,))


request_limiter = SlidingWindowLimiter(settings.rate_limit_per_minute, 60)
ip_failures = FailureTracker(database, "ip", settings.auth_failure_limit, settings.auth_failure_window_seconds)
user_failures = FailureTracker(database, "user", settings.user_failure_limit, settings.user_failure_window_seconds)

bearer_scheme = HTTPBearer(auto_error=False)


class Principal(BaseModel):
    username: str
    role: Role
    must_change_password: bool
    session_hash: str


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def enforce_rate_limit(request: Request) -> None:
    ip = client_ip(request)
    if not request_limiter.allow(ip):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(request_limiter.retry_after(ip))},
        )


def current_principal(
    request: Request, credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme)
) -> Principal:
    resolved = accounts.resolve_session(credentials.credentials) if credentials else None
    if resolved is None:
        audit(
            "auth_invalid_session",
            client_ip=client_ip(request),
            path=request.url.path,
            token_provided=credentials is not None,
        )
        raise HTTPException(
            status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"}
        )
    user, session_hash = resolved
    return Principal(
        username=user.username,
        role=user.role,
        must_change_password=user.must_change_password,
        session_hash=session_hash,
    )


def require_role(minimum: Role) -> Callable[..., Principal]:
    def dependency(request: Request, principal: Principal = Depends(current_principal)) -> Principal:
        if principal.must_change_password:
            raise HTTPException(status_code=403, detail="password_change_required")
        if ROLE_RANK[principal.role] < ROLE_RANK[minimum]:
            audit(
                "authorization_denied",
                client_ip=client_ip(request),
                username=principal.username,
                role=principal.role.value,
                required=minimum.value,
                path=request.url.path,
            )
            raise HTTPException(status_code=403, detail="Insufficient role for this operation")
        return principal

    return dependency
