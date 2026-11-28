
"""Authentication primitives for the Glory control plane.

Passwords are stored with PBKDF2-HMAC-SHA256 and a fresh random 16-byte salt per
user (a static salt is deliberately not reused). Sessions
live in the shared SQLite database so they survive a dashboard restart.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict
from functools import wraps
from typing import Any, Awaitable, Callable, Optional

from aiohttp import web

from squad_worker import config
from squad_worker.db import Database

PBKDF2_ITERATIONS = 200_000
SALT_BYTES = 16
COOKIE_NAME = "glory_session"
CSRF_HEADER = "X-CSRF-Token"
CSRF_FIELD = "csrf_token"
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

# A process-local secret: CSRF tokens are invalidated on dashboard restart.
_CSRF_SECRET = secrets.token_bytes(32)
_DUMMY_SALT = secrets.token_bytes(SALT_BYTES)


def _waste_login_time() -> None:
    """Keep failed logins for unknown users roughly as costly as real ones."""
    hashlib.pbkdf2_hmac("sha256", b"invalid-login", _DUMMY_SALT, PBKDF2_ITERATIONS)


class ApiError(Exception):
    """Error raised by auth/API helpers and rendered as JSON by the middleware."""

    def __init__(self, status: int, message: str, code: Optional[str] = None) -> None:
        super().__init__(message)
        self.status = int(status)
        self.message = str(message)
        self.code = code


# --------------------------------------------------------------------- passwords
def _normalize_salt(salt: str | bytes | None) -> bytes:
    if salt is None:
        return secrets.token_bytes(SALT_BYTES)
    if isinstance(salt, (bytes, bytearray)):
        raw = bytes(salt)
    else:
        text = str(salt).strip()
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raw = text.encode("utf-8")
    if not raw:
        return secrets.token_bytes(SALT_BYTES)
    return raw


def hash_password(password: str, salt: str | bytes | None = None) -> str:
    """Return a self-contained ``pbkdf2_sha256$iterations$salt$hash`` string.

    ``salt`` may be supplied (hex or bytes) so it can also be stored in the
    dedicated ``users.salt`` column; when omitted a fresh random salt is made.
    """
    salt_bytes = _normalize_salt(salt)
    digest = hashlib.pbkdf2_hmac(
        "sha256", str(password).encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_bytes.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str, salt: str | bytes | None = None) -> bool:
    """Constant-time verification of a password against a stored hash.

    Accepts the encoded format from :func:`hash_password` and, for callers that
    store the digest separately, a plain hex digest together with ``salt``.
    """
    if not stored_hash:
        return False
    try:
        parts = str(stored_hash).split("$")
        if len(parts) == 4 and parts[0] == "pbkdf2_sha256":
            iterations = int(parts[1])
            salt_bytes = bytes.fromhex(parts[2])
            expected = bytes.fromhex(parts[3])
        else:
            if salt is None:
                _waste_login_time()
                return False
            iterations = PBKDF2_ITERATIONS
            salt_bytes = _normalize_salt(salt)
            expected = bytes.fromhex(str(stored_hash))
    except (ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256", str(password).encode("utf-8"), salt_bytes, iterations
    )
    return hmac.compare_digest(actual, expected)


def new_salt_hex() -> str:
    """Return a fresh salt suitable for ``users.salt``."""
    return secrets.token_bytes(SALT_BYTES).hex()


def authenticate(db: Database, username: str, password: str) -> Optional[dict[str, Any]]:
    """Return the user row when credentials are valid, otherwise ``None``."""
    user = db.get_user_by_name(str(username).strip().lower())
    if not user or not user.get("enabled"):
        # Spend comparable work on unknown users to reduce timing leakage.
        _waste_login_time()
        return None
    if not verify_password(password, user.get("password_hash", ""), user.get("salt")):
        return None
    return user


def ensure_bootstrap_admin(db: Database) -> Optional[str]:
    """Create an admin with a random password on a completely empty user table.

    The password is printed to stdout exactly once; it is never hardcoded.
    """
    if db.one("SELECT id FROM users LIMIT 1"):
        return None
    password = secrets.token_urlsafe(18)
    salt = new_salt_hex()
    quota = config.env_int("GLORY_ADMIN_QUOTA", 100)
    db.add_user("admin", hash_password(password, salt), salt, "admin", quota)
    print("[auth] No users found: created bootstrap administrator.", flush=True)
    print("[auth]   username: admin", flush=True)
    print(f"[auth]   password: {password}", flush=True)
    print("[auth] Save this password now; it is not shown again.", flush=True)
    return password


# ---------------------------------------------------------------------- sessions
def create_session(db: Database, user_id: int) -> str:
    """Create a fresh session in the database and return its bearer token."""
    token = secrets.token_urlsafe(32)
    db.add_session(token, int(user_id), config.SESSION_TTL_SECONDS)
    return token


def _token_from_request(request: web.Request) -> Optional[str]:
    token = request.cookies.get(COOKIE_NAME)
    if token:
        return token
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        candidate = auth_header[7:].strip()
        if candidate:
            return candidate
    return None


def current_user(request: web.Request, db: Optional[Database] = None) -> Optional[dict[str, Any]]:
    """Resolve the logged-in user from an httpOnly cookie or Bearer token."""
    if request.get("user"):
        return request["user"]
    token = _token_from_request(request)
    if not token:
        return None
    database = db or request.app.get("db")
    if database is None:
        return None
    session = database.get_session(token)
    if not session:
        return None
    user = session.get("user")
    if not user or not user.get("enabled"):
        return None
    return user


def session_token(request: web.Request) -> Optional[str]:
    """Return the raw session token if present (do not expose in API output)."""
    return _token_from_request(request)


def _cookie_secure(request: Optional[web.Request]) -> bool:
    if request is None:
        return config.env_bool("GLORY_COOKIE_SECURE", False)
    forwarded = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
    scheme = forwarded or request.url.scheme
    return scheme == "https" or config.env_bool("GLORY_COOKIE_SECURE", False)


def set_session_cookie(
    response: web.Response,
    token: str,
    request: Optional[web.Request] = None,
    max_age: Optional[int] = None,
) -> web.Response:
    response.set_cookie(
        COOKIE_NAME,
        token,
        path="/",
        max_age=max_age if max_age is not None else config.SESSION_TTL_SECONDS,
        httponly=True,
        secure=_cookie_secure(request),
        samesite="Lax",
    )
    return response


def clear_session_cookie(response: web.Response) -> web.Response:
    response.del_cookie(COOKIE_NAME, path="/")
    return response


# -------------------------------------------------------------------------- CSRF
def csrf_token_for_session(token: str | None) -> str:
    """Derive a per-session CSRF token (unpredictable without the server secret)."""
    if not token:
        return ""
    digest = hmac.new(
        _CSRF_SECRET, b"glory-csrf|" + token.encode("utf-8"), hashlib.sha256
    ).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def new_csrf_token(request: web.Request) -> str:
    return csrf_token_for_session(session_token(request))


async def require_csrf(request: web.Request) -> None:
    """Validate a CSRF token for cookie-authenticated state-changing requests.

    Bearer-token clients are exempt: their credential is not sent automatically
    by browsers, so they are not subject to cross-site request forgery.
    """
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return
    expected = csrf_token_for_session(session_token(request))
    if not expected:
        raise ApiError(401, "Unauthorized")
    supplied = request.headers.get(CSRF_HEADER, "")
    if not supplied and request.can_read_body:
        try:
            payload = await request.json()
        except Exception:
            payload = None
        if isinstance(payload, dict):
            supplied = str(payload.get(CSRF_FIELD) or payload.get("_csrf") or "")
    if not supplied or not hmac.compare_digest(str(supplied), expected):
        raise ApiError(403, "Invalid or missing CSRF token")


# ------------------------------------------------------------ decorators / limits
def require_user(
    handler: Optional[Callable[..., Awaitable[web.Response]]] = None, *, csrf: bool = False
):
    """Require an authenticated user; optionally enforce CSRF for mutations."""

    def decorate(func):
        @wraps(func)
        async def wrapped(request: web.Request) -> web.Response:
            user = current_user(request)
            if not user:
                raise ApiError(401, "Unauthorized")
            if csrf:
                await require_csrf(request)
            request["user"] = user
            return await func(request)

        return wrapped

    return decorate(handler) if handler is not None else decorate


def require_admin(
    handler: Optional[Callable[..., Awaitable[web.Response]]] = None, *, csrf: bool = False
):
    """Require an authenticated user with the ``admin`` role."""

    def decorate(func):
        @wraps(func)
        async def wrapped(request: web.Request) -> web.Response:
            user = current_user(request)
            if not user:
                raise ApiError(401, "Unauthorized")
            if user.get("role") != "admin":
                raise ApiError(403, "Admin access required")
            if csrf:
                await require_csrf(request)
            request["user"] = user
            return await func(request)

        return wrapped

    return decorate(handler) if handler is not None else decorate


class LoginRateLimiter:
    """Small in-memory per-IP backoff for failed login attempts."""

    def __init__(self, max_failures: int = 5, base_delay: float = 1.0,
                 max_delay: float = 60.0, forget_after: float = 900.0) -> None:
        self.max_failures = max_failures
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.forget_after = forget_after
        self._attempts: dict[str, dict[str, float]] = defaultdict(dict)

    @staticmethod
    def client_ip(request: web.Request) -> str:
        return request.remote or "unknown"

    def _prune(self, now: float) -> None:
        stale = [ip for ip, item in self._attempts.items()
                 if now - item.get("last", 0) > self.forget_after]
        for ip in stale:
            self._attempts.pop(ip, None)

    def check(self, ip: str) -> None:
        now = time.monotonic()
        self._prune(now)
        item = self._attempts.get(ip)
        if item and now < item.get("blocked_until", 0):
            wait = int(item["blocked_until"] - now) + 1
            raise ApiError(429, f"Too many failed logins; retry in {wait}s")

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        item = self._attempts[ip]
        item["last"] = now
        item["failures"] = item.get("failures", 0) + 1
        if item["failures"] >= self.max_failures:
            over = item["failures"] - self.max_failures
            delay = min(self.base_delay * (2 ** over), self.max_delay)
            item["blocked_until"] = now + delay

    def clear(self, ip: str) -> None:
        self._attempts.pop(ip, None)


LOGIN_LIMITER = LoginRateLimiter()


def check_login_rate(request: web.Request) -> None:
    LOGIN_LIMITER.check(LoginRateLimiter.client_ip(request))


def note_login_failure(request: web.Request) -> None:
    LOGIN_LIMITER.record_failure(LoginRateLimiter.client_ip(request))


def clear_login_failures(request: web.Request) -> None:
    LOGIN_LIMITER.clear(LoginRateLimiter.client_ip(request))

