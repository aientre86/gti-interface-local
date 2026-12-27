"""Authentication, rate limiting, and expiring session tokens for GTI Bulk Client.

Supports two password roles via environment variables (zero database required):
  - AUTH_ADMIN_PASSWORD_HASH : Master Admin password (pbkdf2_sha256$...)
  - AUTH_TEAM_PASSWORD_HASH  : Shared Team password  (pbkdf2_sha256$...)
  - AUTH_TOKEN_SECRET        : Optional HMAC secret for signing tokens
  - AUTH_SESSION_TTL_HOURS   : Session lifetime in hours (default: 8)

If neither password hash env var is configured, authentication is automatically
bypassed (convenient for local development).
"""

from __future__ import annotations

import base64
from collections import deque
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any

PBKDF2_ITERATIONS = 310_000
MAX_FAILED_ATTEMPTS = 5
RATE_LIMIT_WINDOW_SECONDS = 15 * 60  # 15 minutes


# =============================================================================
# PASSWORD HASHING (PBKDF2-SHA256, stdlib only)
# =============================================================================

def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Returns a salted hash string: pbkdf2_sha256$<iterations>$<salt_hex>$<dk_hex>."""
    if not password:
        raise ValueError("Password cannot be empty.")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies a plaintext password against a stored pbkdf2_sha256 hash in constant time."""
    if not password or not stored_hash:
        return False
    try:
        parts = stored_hash.strip().split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_dk = bytes.fromhex(parts[3])
        actual_dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual_dk, expected_dk)
    except (ValueError, TypeError):
        return False


# =============================================================================
# CONFIG HELPERS
# =============================================================================

def get_admin_hash() -> str:
    return os.getenv("AUTH_ADMIN_PASSWORD_HASH", "").strip()


def get_team_hash() -> str:
    return os.getenv("AUTH_TEAM_PASSWORD_HASH", "").strip()


def is_auth_enabled() -> bool:
    return bool(get_admin_hash() or get_team_hash())


def get_session_ttl_seconds() -> int:
    raw = os.getenv("AUTH_SESSION_TTL_HOURS", "8").strip()
    try:
        hours = float(raw)
        if hours <= 0:
            hours = 8.0
    except ValueError:
        hours = 8.0
    return int(hours * 3600)


def _get_signing_key() -> bytes:
    """Returns the HMAC signing key.

    Combines AUTH_TOKEN_SECRET (if set) with the active password hashes so rotating
    either password in your environment immediately invalidates previously issued tokens.
    """
    explicit = os.getenv("AUTH_TOKEN_SECRET", "").strip()
    material = f"{explicit}|{get_admin_hash()}|{get_team_hash()}".encode("utf-8")
    return hashlib.sha256(material).digest()


# =============================================================================
# EXPIRING SIGNED SESSION TOKENS
# =============================================================================

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def create_session_token(role: str, ttl_seconds: int | None = None) -> tuple[str, int]:
    """Creates a signed expiring session token and returns (token, expires_at_unix)."""
    now = int(time.time())
    ttl = ttl_seconds if ttl_seconds is not None else get_session_ttl_seconds()
    exp = now + ttl
    payload = {"role": role, "iat": now, "exp": exp}
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(_get_signing_key(), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}", exp


def verify_session_token(token: str) -> dict[str, Any] | None:
    """Validates signature and expiry of a session token. Returns payload dict or None."""
    if not token or "." not in token:
        return None
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(_get_signing_key(), payload_b64.encode("ascii"), hashlib.sha256).digest()
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(actual_sig, expected_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp", 0)) <= int(time.time()):
            return None
        if payload.get("role") not in ("admin", "team"):
            return None
        return payload
    except Exception:
        return None


# =============================================================================
# IN-MEMORY SLIDING-WINDOW BRUTE-FORCE RATE LIMITER
# =============================================================================

class LoginRateLimiter:
    """Tracks failed login timestamps per client IP within a sliding window."""

    def __init__(
        self,
        max_attempts: int = MAX_FAILED_ATTEMPTS,
        window_seconds: int = RATE_LIMIT_WINDOW_SECONDS,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    def _prune(self, ip: str, now: float) -> deque[float]:
        dq = self._failures.get(ip)
        if dq is None:
            dq = deque()
            self._failures[ip] = dq
        cutoff = now - self.window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if not dq:
            self._failures.pop(ip, None)
        return dq

    def check_allowed(self, ip: str) -> tuple[bool, int]:
        """Returns (is_allowed, retry_after_seconds)."""
        now = time.time()
        with self._lock:
            dq = self._prune(ip, now)
            if len(dq) >= self.max_attempts:
                retry_after = max(1, int(self.window_seconds - (now - dq[0])))
                return False, retry_after
            return True, 0

    def record_failure(self, ip: str) -> int:
        """Records a failed attempt and returns remaining attempts before lockout."""
        now = time.time()
        with self._lock:
            dq = self._prune(ip, now)
            dq.append(now)
            self._failures[ip] = dq
            return max(0, self.max_attempts - len(dq))

    def clear_ip(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)

    def clear_all(self) -> int:
        with self._lock:
            count = len(self._failures)
            self._failures.clear()
            return count

    def get_lockout_summary(self) -> list[dict[str, Any]]:
        now = time.time()
        summary: list[dict[str, Any]] = []
        with self._lock:
            for ip in list(self._failures.keys()):
                dq = self._prune(ip, now)
                if not dq:
                    continue
                locked = len(dq) >= self.max_attempts
                retry_after = max(0, int(self.window_seconds - (now - dq[0]))) if locked else 0
                summary.append({
                    "ip": ip,
                    "failed_attempts": len(dq),
                    "locked": locked,
                    "retry_after_seconds": retry_after,
                })
        return summary


login_rate_limiter = LoginRateLimiter()


def authenticate_password(password: str) -> str | None:
    """Checks password against Admin hash first, then Team hash. Returns 'admin', 'team', or None."""
    admin_hash = get_admin_hash()
    team_hash = get_team_hash()
    if admin_hash and verify_password(password, admin_hash):
        return "admin"
    if team_hash and verify_password(password, team_hash):
        return "team"
    return None
