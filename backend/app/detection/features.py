"""Typed normalized request features for detection and risk scoring."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import unquote, urlparse
from uuid import UUID


ENCODED_PATTERN = re.compile(r"%[0-9a-fA-F]{2}|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}")
SPECIAL_PATTERN = re.compile(r"[^A-Za-z0-9\s/._=-]")
STATIC_ASSET_EXTENSIONS = {
    "js",
    "css",
    "svg",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "ico",
    "woff",
    "woff2",
    "map",
}


@dataclass(frozen=True)
class NormalizedRequestFeatures:
    """Safe normalized values used by detection and risk scoring."""

    request_id: UUID
    session_fingerprint: str
    source_fingerprint: str
    user_agent_fingerprint: str
    method: str
    normalized_path: str
    query_count: int
    parameter_names: tuple[str, ...]
    header_count: int
    body_size: int
    content_type: Optional[str]
    response_status: int
    duration_ms: float
    encoded_character_ratio: float
    special_character_ratio: float
    entropy: float
    request_rate: float = 0.0
    endpoint_diversity: int = 0
    session_age_seconds: float = 0.0
    previous_risk: float = 0.0
    auth_failure_count: int = 0
    status_4xx_count: int = 0
    user_agent_change_count: int = 0
    payload_size_change_count: int = 0
    sensitive_sequence_count: int = 0
    safe_query_values: dict[str, Any] = field(default_factory=dict)
    safe_headers: dict[str, str] = field(default_factory=dict)
    safe_body: Optional[str] = None
    file_extension: Optional[str] = None
    is_static_asset: bool = False
    ml_score: Optional[float] = None

    @property
    def searchable_text(self) -> str:
        """Combine only safe normalized values for rule matching."""
        query_bits = " ".join(self.parameter_names)
        value_bits = " ".join(str(value) for value in self.safe_query_values.values())
        header_bits = " ".join(f"{key}:{value}" for key, value in self.safe_headers.items())
        body = self.safe_body or ""
        return (
            f"{self.method} {self.normalized_path} {query_bits} {value_bits} {header_bits} {body}"
        )


def normalize_path(path: str) -> str:
    """Return a lowercased, decoded path without query string."""
    parsed = urlparse(path)
    decoded = unquote(parsed.path or "/")
    decoded = re.sub(r"/+", "/", decoded)
    if len(decoded) > 1:
        decoded = decoded.rstrip("/")
    return decoded.lower()


def calculate_entropy(value: str) -> float:
    """Calculate Shannon entropy for a safe text value."""
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def ratio(pattern: re.Pattern[str], value: str) -> float:
    """Calculate the ratio of matched characters/sequences to input length."""
    if not value:
        return 0.0
    return len(pattern.findall(value)) / max(len(value), 1)


def build_normalized_features(
    *,
    request_id: UUID,
    session_fingerprint: str,
    source_fingerprint: str,
    user_agent_fingerprint: str,
    method: str,
    path: str,
    query_params: dict[str, Any],
    headers: dict[str, str],
    body_size: int,
    content_type: Optional[str],
    response_status: int,
    duration_ms: float,
    safe_body: Optional[str],
    request_rate: float = 0.0,
    endpoint_diversity: int = 0,
    session_age_seconds: float = 0.0,
    previous_risk: float = 0.0,
    auth_failure_count: int = 0,
    status_4xx_count: int = 0,
    user_agent_change_count: int = 0,
    payload_size_change_count: int = 0,
    sensitive_sequence_count: int = 0,
    ml_score: Optional[float] = None,
) -> NormalizedRequestFeatures:
    """Build normalized features from already-redacted proxy telemetry."""
    normalized_path = normalize_path(path)
    parameter_names = tuple(sorted(query_params.keys()))
    safe_text = f"{path} {query_params} {headers} {safe_body or ''}"
    extension_match = re.search(r"\.([A-Za-z0-9]{1,12})$", normalized_path)
    file_extension = extension_match.group(1).lower() if extension_match else None
    return NormalizedRequestFeatures(
        request_id=request_id,
        session_fingerprint=session_fingerprint,
        source_fingerprint=source_fingerprint,
        user_agent_fingerprint=user_agent_fingerprint,
        method=method.upper(),
        normalized_path=normalized_path,
        query_count=sum(
            len(value) if isinstance(value, list) else 1 for value in query_params.values()
        ),
        parameter_names=parameter_names,
        header_count=len(headers),
        body_size=body_size,
        content_type=content_type,
        response_status=response_status,
        duration_ms=duration_ms,
        encoded_character_ratio=ratio(ENCODED_PATTERN, safe_text),
        special_character_ratio=ratio(SPECIAL_PATTERN, safe_text),
        entropy=calculate_entropy(safe_text),
        request_rate=request_rate,
        endpoint_diversity=endpoint_diversity,
        session_age_seconds=session_age_seconds,
        previous_risk=previous_risk,
        auth_failure_count=auth_failure_count,
        status_4xx_count=status_4xx_count,
        user_agent_change_count=user_agent_change_count,
        payload_size_change_count=payload_size_change_count,
        sensitive_sequence_count=sensitive_sequence_count,
        safe_query_values=query_params,
        safe_headers=headers,
        safe_body=safe_body,
        file_extension=file_extension,
        is_static_asset=file_extension in STATIC_ASSET_EXTENSIONS,
        ml_score=ml_score,
    )
