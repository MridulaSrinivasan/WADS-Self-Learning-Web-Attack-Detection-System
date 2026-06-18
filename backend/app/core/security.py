"""Security utilities."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from datetime import datetime, timedelta
from typing import Any, Optional, cast

from jose import JWTError, jwt


def hash_value(value: str) -> str:
    """Hash a value using SHA256."""
    return hashlib.sha256(value.encode()).hexdigest()


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256."""
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120000)
    return f"pbkdf2_sha256${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a PBKDF2 password hash."""
    try:
        algorithm, salt_b64, digest_b64 = password_hash.split("$", 2)
        if algorithm != "pbkdf2_sha256":
            return False
        expected = base64.b64decode(digest_b64)
        actual_hash = hash_password(password, base64.b64decode(salt_b64)).split("$", 2)[2]
        actual = base64.b64decode(actual_hash)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def create_access_token(
    subject: str,
    role: str,
    secret_key: str,
    expires_minutes: int = 30,
) -> str:
    """Create a short-lived JWT access token."""
    expires_at = datetime.utcnow() + timedelta(minutes=expires_minutes)
    payload: dict[str, Any] = {"sub": subject, "role": role, "exp": expires_at}
    return cast(str, jwt.encode(payload, secret_key, algorithm="HS256"))


def decode_access_token(token: str, secret_key: str) -> dict[str, Any]:
    """Decode and validate an access token."""
    try:
        payload = jwt.decode(token, secret_key, algorithms=["HS256"])
        return dict(payload)
    except JWTError as exc:
        raise ValueError("invalid token") from exc


def redact_sensitive_header(header_name: str, header_value: str) -> str:
    """Redact sensitive header values."""
    sensitive_headers = {
        "authorization",
        "x-api-key",
        "x-auth-token",
        "cookie",
        "x-csrf-token",
        "x-access-token",
        "set-cookie",
    }

    if header_name.lower() in sensitive_headers:
        if len(header_value) > 20:
            return f"{header_value[:10]}...{header_value[-10:]}"
        return "[REDACTED]"

    return header_value


def redact_url(url: str) -> str:
    """Redact sensitive parameters from URL."""
    sensitive_params = {
        "password",
        "token",
        "api_key",
        "apikey",
        "secret",
        "access_token",
        "refresh_token",
        "auth",
    }

    parts = url.split("?", 1)
    if len(parts) < 2:
        return url

    base_url = parts[0]
    query_string = parts[1]

    # Simple redaction of common sensitive params
    for param in sensitive_params:
        if f"{param}=" in query_string:
            query_string = query_string.replace(f"{param}=", f"{param}=[REDACTED]&")

    return f"{base_url}?{query_string}".rstrip("&")


def fingerprint_from_string(value: str) -> str:
    """Generate a fingerprint from a string value."""
    return hashlib.sha256(value.encode()).hexdigest()[:16]
