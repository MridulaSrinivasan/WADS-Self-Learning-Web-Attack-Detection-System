"""Versioned, privacy-safe feature contract shared by training and inference."""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import parse_qs, unquote, urlparse

import pandas as pd

from app.detection.features import NormalizedRequestFeatures

FEATURE_SCHEMA_VERSION = "wads-http-v1"
CATEGORICAL_FEATURES = ("method", "content_type")
NUMERIC_FEATURES = (
    "path_depth",
    "query_parameter_count",
    "query_length",
    "body_length",
    "header_count",
    "status_code",
    "response_duration_ms",
    "special_character_ratio",
    "encoded_character_ratio",
    "sql_keyword_indicator",
    "script_tag_indicator",
    "path_traversal_indicator",
    "command_separator_indicator",
    "suspicious_url_indicator",
    "failed_login_count",
    "request_rate",
    "endpoint_diversity",
    "error_rate_ratio",
    "session_age_seconds",
    "repeated_detection_count",
)
FEATURE_NAMES = CATEGORICAL_FEATURES + NUMERIC_FEATURES
FEATURE_DEFAULTS: dict[str, object] = {
    **{name: 0.0 for name in NUMERIC_FEATURES},
    "method": "UNKNOWN",
    "content_type": "unknown",
}


def schema_document() -> dict[str, object]:
    """Return the serializable artifact compatibility contract."""
    return {
        "version": FEATURE_SCHEMA_VERSION,
        "names": list(FEATURE_NAMES),
        "categorical": list(CATEGORICAL_FEATURES),
        "numeric": list(NUMERIC_FEATURES),
        "defaults": FEATURE_DEFAULTS,
    }


def schema_hash() -> str:
    """Return a stable hash used to reject incompatible artifacts."""
    payload = json.dumps(schema_document(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def validate_feature_mapping(values: dict[str, object]) -> dict[str, object]:
    """Coerce a feature mapping to the exact schema without accepting extra inputs."""
    result: dict[str, object] = {}
    for name in FEATURE_NAMES:
        value = values.get(name, FEATURE_DEFAULTS[name])
        if name in CATEGORICAL_FEATURES:
            result[name] = str(value or FEATURE_DEFAULTS[name]).lower()
        else:
            try:
                numeric = float(value)  # type: ignore[arg-type]
                result[name] = (
                    numeric if numeric == numeric and abs(numeric) != float("inf") else 0.0
                )
            except (TypeError, ValueError):
                result[name] = 0.0
    return result


def feature_frame(rows: list[dict[str, object]]) -> pd.DataFrame:
    """Build a correctly ordered and typed model frame."""
    return pd.DataFrame([validate_feature_mapping(row) for row in rows], columns=FEATURE_NAMES)


def from_live_request(features: NormalizedRequestFeatures) -> dict[str, object]:
    """Extract only bounded, non-sensitive values from a normalized live request."""
    # Detection features already apply the bounded two-pass URL normalization.
    text = features.searchable_text.lower()
    query_text = "&".join(f"{key}={value}" for key, value in features.safe_query_values.items())
    return validate_feature_mapping(
        {
            "method": features.method,
            "content_type": features.content_type or "unknown",
            "path_depth": len([part for part in features.normalized_path.split("/") if part]),
            "query_parameter_count": features.query_count,
            "query_length": len(query_text),
            "body_length": features.body_size,
            "header_count": features.header_count,
            "status_code": features.response_status,
            "response_duration_ms": features.duration_ms,
            "special_character_ratio": features.special_character_ratio,
            "encoded_character_ratio": features.encoded_character_ratio,
            "sql_keyword_indicator": _indicator(
                r"\b(union\s+select|select\s+.+\s+from|sleep\s*\(|or\s+1\s*=\s*1)\b", text
            ),
            "script_tag_indicator": _indicator(
                r"<\s*script|javascript\s*:|on(?:error|load)\s*=", text
            ),
            "path_traversal_indicator": _indicator(r"\.\.[/\\]|%2e%2e|/etc/passwd", text),
            "command_separator_indicator": _indicator(
                r"[;|`]\s*(?:cat|id|whoami|curl|wget)\b", text
            ),
            "suspicious_url_indicator": _indicator(
                r"(?:file|gopher)://|169\.254\.169\.254|https?://(?:127\.0\.0\.1|localhost)", text
            ),
            "failed_login_count": features.auth_failure_count,
            "request_rate": features.request_rate,
            "endpoint_diversity": features.endpoint_diversity,
            "error_rate_ratio": min(
                features.status_4xx_count / max(features.request_rate, 1.0), 1.0
            ),
            "session_age_seconds": features.session_age_seconds,
            "repeated_detection_count": features.sensitive_sequence_count,
        }
    )


def from_http_dataset_row(row: pd.Series) -> dict[str, object]:
    """Extract the live schema from a CSIC-style row without retaining raw values."""
    lowered = {str(key).strip().lower(): value for key, value in row.items()}
    url = str(lowered.get("url") or "")
    content = str(lowered.get("content") or "")
    parsed = urlparse(url)
    query = parsed.query
    text = unquote(f"{parsed.path} {query} {content}").lower()
    encoded = len(re.findall(r"%[0-9a-fA-F]{2}", f"{url} {content}"))
    special = len(re.findall(r"[^A-Za-z0-9\s/._=&%-]", text))
    denominator = max(len(text), 1)
    return validate_feature_mapping(
        {
            "method": lowered.get("method") or "UNKNOWN",
            "content_type": lowered.get("content-type") or "unknown",
            "path_depth": len([part for part in parsed.path.split("/") if part]),
            "query_parameter_count": len(parse_qs(query, keep_blank_values=True)),
            "query_length": len(query),
            "body_length": len(content),
            "header_count": sum(
                1 for key in ("user-agent", "accept", "host", "content-type") if lowered.get(key)
            ),
            "special_character_ratio": special / denominator,
            "encoded_character_ratio": encoded / denominator,
            "sql_keyword_indicator": _indicator(
                r"\b(union\s+select|select\s+.+\s+from|sleep\s*\(|or\s+1\s*=\s*1)\b", text
            ),
            "script_tag_indicator": _indicator(
                r"<\s*script|javascript\s*:|on(?:error|load)\s*=", text
            ),
            "path_traversal_indicator": _indicator(r"\.\.[/\\]|%2e%2e|/etc/passwd", text),
            "command_separator_indicator": _indicator(
                r"[;|`]\s*(?:cat|id|whoami|curl|wget)\b", text
            ),
            "suspicious_url_indicator": _indicator(
                r"(?:file|gopher)://|169\.254\.169\.254|https?://(?:127\.0\.0\.1|localhost)", text
            ),
        }
    )


def _indicator(pattern: str, text: str) -> float:
    return 1.0 if re.search(pattern, text, re.I | re.S) else 0.0
