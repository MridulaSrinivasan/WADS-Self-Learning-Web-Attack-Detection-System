"""Security utilities."""

import hashlib


def hash_value(value: str) -> str:
    """Hash a value using SHA256."""
    return hashlib.sha256(value.encode()).hexdigest()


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
