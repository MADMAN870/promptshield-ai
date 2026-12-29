import os
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.config import settings

METRICS = {
    "start_time": time.time(),
    "total_analyzed": 0,
    "allowed_count": 0,
    "flagged_count": 0,
    "blocked_count": 0,
}

_MONITOR_LOCK = threading.Lock()
REQUEST_MONITOR = {"total": 0, "errors": 0}
DB_MONITOR = {"errors": 0, "last_success": None, "last_error": None}


def record_request_outcome(status_code: int) -> None:
    with _MONITOR_LOCK:
        REQUEST_MONITOR["total"] += 1
        if status_code >= 500:
            REQUEST_MONITOR["errors"] += 1


def get_request_error_summary() -> dict:
    with _MONITOR_LOCK:
        total = REQUEST_MONITOR["total"]
        errors = REQUEST_MONITOR["errors"]
    return {
        "total_requests": total,
        "error_count": errors,
        "error_rate": round(errors / total, 4) if total else 0.0,
    }


def record_db_success() -> None:
    with _MONITOR_LOCK:
        DB_MONITOR["last_success"] = datetime.now(timezone.utc).isoformat()


def record_db_error(message: str) -> None:
    with _MONITOR_LOCK:
        DB_MONITOR["errors"] += 1
        DB_MONITOR["last_error"] = str(message)[:300]
        DB_MONITOR["last_success"] = None


def get_db_monitor() -> dict:
    with _MONITOR_LOCK:
        return dict(DB_MONITOR)


class RequestMonitoringMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        record_request_outcome(response.status_code)
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "connect-src 'self' http://localhost:* http://127.0.0.1:*; "
            "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com; "
            "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
            "font-src 'self' https://cdnjs.cloudflare.com data:; "
            "img-src 'self' data: https:;"
        )
        return response


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Rejects oversized requests using both the header and streamed body bytes."""

    async def dispatch(self, request: Request, call_next):
        max_bytes = settings.MAX_REQUEST_SIZE_BYTES
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Payload Too Large: Request exceeds maximum allowed size."}
                    )
            except ValueError:
                pass

        if content_length is None and request.method in ("POST", "PUT", "PATCH"):
            buffered = bytearray()
            async for chunk in request.stream():
                buffered.extend(chunk)
                if len(buffered) > max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Payload Too Large: Request exceeds maximum allowed size."}
                    )

            async def replay_receive():
                return {"type": "http.request", "body": bytes(buffered), "more_body": False}

            request._receive = replay_receive

        return await call_next(request)


class SlidingWindowRateLimiter:
    """SQLite-backed sliding window, shared by all worker processes."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS rate_limits "
                    "(client_ip TEXT NOT NULL, timestamp REAL NOT NULL)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_rate_limits_ip_ts "
                    "ON rate_limits (client_ip, timestamp)"
                )
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.DatabaseError:
            pass
        return conn

    def check(
        self,
        client_ip: str,
        limit: int,
        window: float = 60.0,
        now: float | None = None
    ) -> tuple[bool, int, float]:
        now = time.time() if now is None else now
        try:
            with self._lock, closing(self._connect()) as conn, conn:
                conn.execute("DELETE FROM rate_limits WHERE timestamp <= ?", (now - window,))
                count = conn.execute(
                    "SELECT COUNT(*) FROM rate_limits WHERE client_ip = ?",
                    (client_ip,)
                ).fetchone()[0]
                if count >= limit:
                    oldest = conn.execute(
                        "SELECT MIN(timestamp) FROM rate_limits WHERE client_ip = ?",
                        (client_ip,)
                    ).fetchone()[0]
                    retry_after = max(1, int(window - (now - oldest)) + 1)
                    record_db_success()
                    return False, 0, float(retry_after)
                conn.execute(
                    "INSERT INTO rate_limits (client_ip, timestamp) VALUES (?, ?)",
                    (client_ip, now)
                )
                record_db_success()
                return True, max(0, limit - count - 1), 0.0
        except sqlite3.Error as exc:
            record_db_error(exc)
            raise

    def reset(self) -> None:
        try:
            with self._lock, closing(self._connect()) as conn, conn:
                conn.execute("DELETE FROM rate_limits")
            record_db_success()
        except sqlite3.Error as exc:
            record_db_error(exc)
            raise


RATE_LIMITER = SlidingWindowRateLimiter(settings.RATE_LIMIT_DB)


def reset_rate_limits():
    """Helper to reset rate limit tracking (primarily for tests)."""
    RATE_LIMITER.reset()


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding window rate limiting per client IP, shared across workers."""

    async def dispatch(self, request: Request, call_next):
        if not settings.RATE_LIMIT_ENABLED:
            return await call_next(request)

        if request.url.path in ("/health",):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        allowed, remaining, retry_after = RATE_LIMITER.check(
            client_ip,
            settings.RATE_LIMIT_PER_MINUTE,
            window=60.0
        )

        if not allowed:
            headers = {
                "Retry-After": str(int(retry_after)),
                "X-RateLimit-Limit": str(settings.RATE_LIMIT_PER_MINUTE),
                "X-RateLimit-Remaining": "0"
            }
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Please slow down."},
                headers=headers
            )

        response: Response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(settings.RATE_LIMIT_PER_MINUTE)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
