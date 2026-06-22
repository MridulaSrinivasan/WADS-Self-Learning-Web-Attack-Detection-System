"""Explainable risk scoring for detected web attack activity."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.detection.behavior import BehaviorSnapshot
from app.detection.features import NormalizedRequestFeatures
from app.detection.rules import DetectionFinding, SEVERITY_WEIGHTS


SENSITIVE_ENDPOINT_MARKERS = (
    "/admin",
    "/login",
    "/signin",
    "/auth",
    "/.env",
    "/config",
    "/backup",
    "/reset",
)
DETERMINISTIC_MINIMUMS = {
    "sql_injection": 80.0,
    "command_injection": 80.0,
    "xss": 60.0,
    "path_traversal": 60.0,
    "ssrf": 60.0,
    "file_inclusion": 60.0,
}


@dataclass(frozen=True)
class RiskScore:
    """Risk score and explainable component breakdown."""

    score: float
    components: dict[str, float] = field(default_factory=dict)


class RiskScorer:
    """Calculate request/session risk using rules and context."""

    def __init__(
        self,
        *,
        rule_weight: float = 0.55,
        behavior_weight: float = 0.20,
        ml_weight: float = 0.25,
        normal_request_risk_cap: float = 5.0,
        ml_attack_threshold: float = 75.0,
    ) -> None:
        self.rule_weight = rule_weight
        self.behavior_weight = behavior_weight
        self.ml_weight = ml_weight
        self.normal_request_risk_cap = normal_request_risk_cap
        self.ml_attack_threshold = ml_attack_threshold

    def score(
        self,
        features: NormalizedRequestFeatures,
        findings: list[DetectionFinding],
        behavior: BehaviorSnapshot,
        *,
        entity_history: float = 0.0,
        analyst_feedback_adjustment: float = 0.0,
    ) -> RiskScore:
        """Return an explainable 0-100 risk score."""
        rule_component = 0.0
        severity_floor = 0.0
        if findings:
            weighted = [
                SEVERITY_WEIGHTS.get(finding.severity.lower(), 25.0) * finding.confidence
                for finding in findings
            ]
            rule_component = min(max(weighted), 100.0)
            if len(findings) > 1:
                rule_component = min(rule_component + (len(findings) - 1) * 5.0, 100.0)
            elif findings[0].confidence <= 0.75:
                rule_component *= 0.2
            severity_floor = max(
                DETERMINISTIC_MINIMUMS.get(finding.category, 0.0) for finding in findings
            )

        endpoint_component = (
            15.0 if findings and self._is_sensitive_endpoint(features.normalized_path) else 0.0
        )
        repeated_attack_component = min(max(len(findings) - 1, 0) * 8.0, 20.0)
        ml_component = min(max(features.ml_score or 0.0, 0.0), 100.0)

        has_current_detection = bool(findings)
        has_current_auth_failure = features.response_status in (
            401,
            403,
        ) and self._is_sensitive_endpoint(features.normalized_path)
        has_current_sensitive_context = self._is_sensitive_endpoint(features.normalized_path)
        behavior_component = behavior.anomaly_score * self.behavior_weight
        if not has_current_detection and not has_current_auth_failure:
            behavior_component = min(behavior_component, 5.0)
        repeated_failure_component = (
            min(5.0 + max(features.auth_failure_count - 1, 0) * 2.0, 20.0)
            if has_current_auth_failure
            else 0.0
        )
        chain_component = (
            min(features.sensitive_sequence_count * 8.0, 20.0)
            if has_current_detection or has_current_sensitive_context
            else 0.0
        )

        components = {
            "rule_score": rule_component * self.rule_weight,
            "behavior_score": behavior_component,
            "session_history": 0.0,
            "entity_history": 0.0,
            "endpoint_sensitivity": endpoint_component,
            "repeated_failures": repeated_failure_component,
            "repeated_attacks": repeated_attack_component,
            "chain_context": chain_component,
            "analyst_feedback": analyst_feedback_adjustment,
            "ml_score": (
                ml_component * self.ml_weight if ml_component >= self.ml_attack_threshold else 0.0
            ),
        }
        score = max(severity_floor, min(sum(components.values()), 100.0))
        if ml_component >= 90.0:
            score = max(score, 60.0)
        if features.is_static_asset and not findings and not has_current_auth_failure:
            score = min(score, 3.0)
        elif (
            not findings
            and not has_current_auth_failure
            and ml_component < self.ml_attack_threshold
        ):
            score = min(score, self.normal_request_risk_cap)
        if has_current_auth_failure and features.auth_failure_count <= 1 and not findings:
            score = min(max(score, 5.0), 15.0)
        score = max(0.0, min(score, 100.0))
        return RiskScore(
            score=round(score, 2), components={k: round(v, 2) for k, v in components.items()}
        )

    def _is_sensitive_endpoint(self, path: str) -> bool:
        return any(marker in path for marker in SENSITIVE_ENDPOINT_MARKERS)
