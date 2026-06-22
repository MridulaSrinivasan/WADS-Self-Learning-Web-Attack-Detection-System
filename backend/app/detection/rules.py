"""Configurable rule-based detection engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Optional
from urllib.parse import urlparse
from uuid import UUID

from .features import NormalizedRequestFeatures, normalize_detection_value


SEVERITY_WEIGHTS = {"low": 25.0, "medium": 50.0, "high": 75.0, "critical": 95.0}
URL_PARAMETER_NAMES = {
    "url",
    "uri",
    "u",
    "target",
    "next",
    "redirect",
    "redirect_uri",
    "return",
    "return_url",
    "callback",
    "endpoint",
    "resource",
    "site",
}
SSRF_HOST_PATTERNS = (
    r"localhost",
    r"127(?:\.\d{1,3}){3}",
    r"0\.0\.0\.0",
    r"::1",
    r"169\.254\.169\.254",
    r"169\.254\.\d{1,3}\.\d{1,3}",
    r"10(?:\.\d{1,3}){3}",
    r"172\.(?:1[6-9]|2\d|3[0-1])(?:\.\d{1,3}){2}",
    r"192\.168(?:\.\d{1,3}){2}",
    r"metadata\.google\.internal",
    r"demo-shop",
)
SSRF_UNSUPPORTED_SCHEMES = ("file", "gopher", "dict", "ftp", "sftp", "ldap", "jar")


@dataclass(frozen=True)
class DetectionFinding:
    """Explainable detection output from one rule."""

    rule_id: str
    category: str
    severity: str
    confidence: float
    evidence: dict[str, object]
    request_id: UUID
    session_fingerprint: str
    timestamp: datetime
    owasp: Optional[str] = None
    mitre: Optional[str] = None


@dataclass(frozen=True)
class DetectionRule:
    """Single configurable detection rule."""

    rule_id: str
    category: str
    severity: str
    confidence: float
    patterns: tuple[str, ...] = ()
    methods: tuple[str, ...] = ()
    sensitive_paths: tuple[str, ...] = ()
    min_request_rate: Optional[float] = None
    min_endpoint_diversity: Optional[int] = None
    min_auth_failures: Optional[int] = None
    min_status_4xx: Optional[int] = None
    min_encoded_ratio: Optional[float] = None
    min_special_ratio: Optional[float] = None
    upload_extensions: tuple[str, ...] = ()
    owasp: Optional[str] = None
    mitre: Optional[str] = None
    enabled: bool = True

    def evaluate(self, features: NormalizedRequestFeatures) -> Optional[DetectionFinding]:
        """Return a finding when this rule matches."""
        if not self.enabled:
            return None

        evidence: dict[str, object] = {}
        text = features.searchable_text.lower()

        if self.category == "ssrf":
            matched = self._ssrf_matches(features)
            if not matched:
                return None
            evidence["matched_value_count"] = len(matched)
        elif self.category == "excessive_request_rate":
            if features.is_static_asset or not self._is_dynamic_rate_candidate(features):
                return None
        elif self.category == "scanner_recon":
            is_probe = features.response_status in (401, 403, 404) or any(
                marker in features.normalized_path
                for marker in ("/admin", "/.env", "/config", "/backup", "/wp-admin")
            )
            if not is_probe:
                return None

        if self.patterns and self.category != "ssrf":
            matched = [pattern for pattern in self.patterns if re.search(pattern, text, re.I)]
            if not matched:
                return None
            evidence["matched_patterns"] = matched[:3]

        if self.methods:
            if features.method not in self.methods:
                return None
            evidence["method"] = features.method

        if self.sensitive_paths:
            matched_paths = [
                path for path in self.sensitive_paths if path in features.normalized_path
            ]
            if not matched_paths:
                return None
            evidence["paths"] = matched_paths[:3]

        if self.min_request_rate is not None and features.request_rate < self.min_request_rate:
            return None
        if self.min_request_rate is not None:
            evidence["request_rate"] = features.request_rate

        if self.min_endpoint_diversity is not None and (
            features.endpoint_diversity < self.min_endpoint_diversity
        ):
            return None
        if self.min_endpoint_diversity is not None:
            evidence["endpoint_diversity"] = features.endpoint_diversity

        if (
            self.min_auth_failures is not None
            and features.auth_failure_count < self.min_auth_failures
        ):
            return None
        if self.min_auth_failures is not None:
            evidence["auth_failure_count"] = features.auth_failure_count

        if self.min_status_4xx is not None and features.status_4xx_count < self.min_status_4xx:
            return None
        if self.min_status_4xx is not None:
            evidence["status_4xx_count"] = features.status_4xx_count

        if self.min_encoded_ratio is not None and (
            features.encoded_character_ratio < self.min_encoded_ratio
        ):
            return None
        if self.min_encoded_ratio is not None:
            evidence["encoded_character_ratio"] = features.encoded_character_ratio

        if self.min_special_ratio is not None and (
            features.special_character_ratio < self.min_special_ratio
        ):
            return None
        if self.min_special_ratio is not None:
            evidence["special_character_ratio"] = features.special_character_ratio

        if self.upload_extensions:
            if features.file_extension not in self.upload_extensions:
                return None
            evidence["file_extension"] = features.file_extension

        evidence.setdefault("path", features.normalized_path)
        evidence.setdefault("parameter_names", features.parameter_names)
        return DetectionFinding(
            rule_id=self.rule_id,
            category=self.category,
            severity=self.severity,
            confidence=self.confidence,
            evidence=evidence,
            request_id=features.request_id,
            session_fingerprint=features.session_fingerprint,
            timestamp=datetime.utcnow(),
            owasp=self.owasp,
            mitre=self.mitre,
        )

    def _is_dynamic_rate_candidate(self, features: NormalizedRequestFeatures) -> bool:
        normal_commerce_prefixes = (
            "/api/products",
            "/api/cart",
            "/api/checkout",
            "/api/orders",
            "/api/profile",
        )
        if features.normalized_path.startswith(normal_commerce_prefixes):
            return False
        return (
            features.normalized_path.startswith("/api/")
            or features.normalized_path in {"/login", "/signin", "/auth", "/admin"}
            or features.method not in {"GET", "HEAD", "OPTIONS"}
        )

    def _ssrf_matches(self, features: NormalizedRequestFeatures) -> list[str]:
        values = list(self._user_controlled_values(features))
        matches: list[str] = []
        for value in values:
            normalized = normalize_detection_value(value).lower()
            if not normalized:
                continue
            parsed = urlparse(normalized)
            if parsed.scheme in SSRF_UNSUPPORTED_SCHEMES:
                matches.append(normalized)
                continue
            has_url_shape = bool(parsed.scheme and (parsed.netloc or parsed.path))
            if not has_url_shape and not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", normalized):
                continue
            if any(re.search(pattern, normalized, re.I) for pattern in SSRF_HOST_PATTERNS):
                matches.append(normalized)
        return matches

    def _user_controlled_values(self, features: NormalizedRequestFeatures) -> list[str]:
        values: list[str] = []
        for key, value in features.safe_query_values.items():
            if key.lower() in URL_PARAMETER_NAMES or value:
                if isinstance(value, list):
                    values.extend(str(item) for item in value)
                else:
                    values.append(str(value))
        if features.safe_body:
            values.append(features.safe_body)
        return values


def default_rules() -> list[DetectionRule]:
    """Return the default detection rule set."""
    return [
        DetectionRule(
            "RULE_SQLI_001",
            "sql_injection",
            "critical",
            0.9,
            patterns=(
                r"\bunion\s+select\b",
                r"\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?",
                r"sleep\s*\(",
                r"--\s*$",
            ),
            owasp="A03:2021 Injection",
            mitre="T1190",
        ),
        DetectionRule(
            "RULE_XSS_001",
            "xss",
            "high",
            0.85,
            patterns=(r"<\s*script", r"javascript\s*:", r"onerror\s*=", r"onload\s*="),
            owasp="A03:2021 Injection",
            mitre="T1059",
        ),
        DetectionRule(
            "RULE_PATH_TRAVERSAL_001",
            "path_traversal",
            "high",
            0.88,
            patterns=(r"\.\./", r"\.\.\\", r"%2e%2e", r"/etc/passwd", r"windows/win.ini"),
            owasp="A01:2021 Broken Access Control",
            mitre="T1083",
        ),
        DetectionRule(
            "RULE_CMD_INJECTION_001",
            "command_injection",
            "critical",
            0.88,
            patterns=(r";\s*(cat|id|whoami|curl|wget)\b", r"\|\s*(cat|id|whoami)\b", r"`[^`]+`"),
            owasp="A03:2021 Injection",
            mitre="T1059",
        ),
        DetectionRule(
            "RULE_SSRF_001",
            "ssrf",
            "high",
            0.82,
            patterns=(r"169\.254\.169\.254", r"127\.0\.0\.1", r"localhost", r"file://"),
            owasp="A10:2021 SSRF",
            mitre="T1190",
        ),
        DetectionRule(
            "RULE_FILE_INCLUSION_001",
            "file_inclusion",
            "high",
            0.8,
            patterns=(r"php://", r"data://", r"expect://", r"include=", r"template="),
            owasp="A03:2021 Injection",
            mitre="T1105",
        ),
        DetectionRule(
            "RULE_UPLOAD_001",
            "suspicious_upload",
            "medium",
            0.75,
            upload_extensions=("php", "jsp", "asp", "aspx", "exe", "sh", "bat", "ps1"),
            owasp="A05:2021 Security Misconfiguration",
            mitre="T1105",
        ),
        DetectionRule(
            "RULE_ENCODING_001",
            "suspicious_encoding",
            "medium",
            0.7,
            min_encoded_ratio=0.035,
            owasp="A03:2021 Injection",
        ),
        DetectionRule(
            "RULE_RECON_001",
            "scanner_recon",
            "medium",
            0.75,
            min_endpoint_diversity=12,
            min_status_4xx=5,
            mitre="T1595",
        ),
        DetectionRule(
            "RULE_BRUTE_FORCE_001",
            "brute_force",
            "high",
            0.86,
            sensitive_paths=("/login", "/signin", "/auth"),
            min_auth_failures=5,
            owasp="A07:2021 Identification and Authentication Failures",
            mitre="T1110",
        ),
        DetectionRule(
            "RULE_USERNAME_ENUM_001",
            "username_enumeration",
            "medium",
            0.72,
            sensitive_paths=("/login", "/forgot", "/reset"),
            min_status_4xx=6,
            mitre="T1589",
        ),
        DetectionRule(
            "RULE_CREDENTIAL_STUFFING_001",
            "credential_stuffing",
            "high",
            0.82,
            sensitive_paths=("/login", "/signin", "/auth"),
            min_request_rate=20,
            min_auth_failures=8,
            mitre="T1110.004",
        ),
        DetectionRule(
            "RULE_RATE_001",
            "excessive_request_rate",
            "medium",
            0.7,
            min_request_rate=100,
            mitre="T1499",
        ),
        DetectionRule(
            "RULE_AUTH_FAILURE_001",
            "repeated_authorization_failures",
            "medium",
            0.76,
            min_auth_failures=5,
            owasp="A07:2021 Identification and Authentication Failures",
            mitre="T1110",
        ),
        DetectionRule(
            "RULE_SENSITIVE_PROBING_001",
            "sensitive_endpoint_probing",
            "medium",
            0.78,
            sensitive_paths=(
                "/admin",
                "/api/users",
                "/.env",
                "/wp-admin",
                "/config",
                "/backup",
            ),
            mitre="T1595",
        ),
        DetectionRule(
            "RULE_ABNORMAL_METHOD_001",
            "abnormal_http_method",
            "low",
            0.65,
            methods=("TRACE", "CONNECT", "PROPFIND", "DEBUG"),
            owasp="A05:2021 Security Misconfiguration",
        ),
    ]


class RuleEngine:
    """Evaluate normalized features against configured detection rules."""

    def __init__(self, rules: Optional[list[DetectionRule]] = None):
        self.rules = rules or default_rules()

    def evaluate(self, features: NormalizedRequestFeatures) -> list[DetectionFinding]:
        """Evaluate all enabled rules."""
        findings = []
        for rule in self.rules:
            finding = rule.evaluate(features)
            if finding is not None:
                findings.append(finding)
        return findings
