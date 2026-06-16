"""Sensitive data redaction service."""

import json
from typing import Any, Union, Optional
from urllib.parse import parse_qsl, urlencode

REDACTION_MARKER = "[REDACTED]"

SENSITIVE_KEYS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "session",
    "session_id",
    "jwt",
    "private_key",
    "credit_card",
    "card_number",
    "cardnumber",
    "cvv",
    "pin",
}


def _should_redact(key: str) -> bool:
    """Check if a key should be redacted (case-insensitive)."""
    return key.lower() in SENSITIVE_KEYS


def redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Redact sensitive values in a dictionary recursively.

    Does not mutate the input dictionary.
    """
    if not isinstance(data, dict):
        return data

    redacted: dict[str, Any] = {}
    for key, value in data.items():
        if _should_redact(key):
            redacted[key] = REDACTION_MARKER
        elif isinstance(value, dict):
            redacted[key] = redact_dict(value)
        elif isinstance(value, list):
            redacted[key] = redact_list(value)
        else:
            redacted[key] = value
    return redacted


def redact_list(data: list[Any]) -> list[Any]:
    """Redact sensitive values in a list recursively.

    Does not mutate the input list.
    """
    redacted: list[Any] = []
    for item in data:
        if isinstance(item, dict):
            redacted.append(redact_dict(item))
        elif isinstance(item, list):
            redacted.append(redact_list(item))
        else:
            redacted.append(item)
    return redacted


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Redact sensitive headers (case-insensitive key matching).

    Always redacts: Authorization, Proxy-Authorization, Cookie, Set-Cookie,
    X-API-Key, API-Key.
    Does not mutate the input dictionary.
    """
    ALWAYS_REDACT = {"x-api-key", "api-key"}
    redacted = {}
    for key, value in headers.items():
        key_lower = key.lower()
        if _should_redact(key) or key_lower in ALWAYS_REDACT:
            redacted[key] = REDACTION_MARKER
        else:
            redacted[key] = value
    return redacted


def redact_query_params(params: dict[str, Any]) -> dict[str, Any]:
    """Redact sensitive query parameters.

    Does not mutate the input dictionary.
    """
    return redact_dict(params)


def redact_body(
    body: Union[str, dict, bytes, None], content_type: Optional[str] = None
) -> Union[str, dict, None]:
    """Redact sensitive data in request/response body.

    Handles JSON objects, nested JSON, arrays, URL-encoded form data,
    invalid JSON, and binary content.
    Does not mutate the input.
    """
    if body is None:
        return None

    if isinstance(body, dict):
        return redact_dict(body)

    if isinstance(body, bytes):
        try:
            body_str = body.decode("utf-8", errors="replace")
        except Exception:
            return None
    else:
        body_str = body

    # Try JSON parsing
    try:
        data = json.loads(body_str)
        if isinstance(data, dict):
            return json.dumps(redact_dict(data))
        elif isinstance(data, list):
            return json.dumps(redact_list(data))
    except (json.JSONDecodeError, ValueError):
        pass

    # Try Form Data parsing if content_type matches or as fallback
    is_form = content_type and "application/x-www-form-urlencoded" in content_type.lower()
    if is_form or (not content_type and "=" in body_str and "&" in body_str):
        # parse_qsl parses 'a=b&c=d' into [('a', 'b'), ('c', 'd')]
        # keep_blank_values=True ensures we don't drop empty params
        parsed = parse_qsl(body_str, keep_blank_values=True)
        if parsed:
            redacted_params = []
            for k, v in parsed:
                if _should_redact(k):
                    redacted_params.append((k, REDACTION_MARKER))
                else:
                    redacted_params.append((k, v))
            return urlencode(redacted_params)

    return body_str
