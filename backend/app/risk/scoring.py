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


@dataclass(frozen=True)
class RiskScore:
    """Risk score and explainable component breakdown."""

    score: float
    components: dict[str, float] = field(default_factory=dict)


class RiskScorer:
    """Calculate request/session risk using rules and context."""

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
        if findings:
            weighted = [
                SEVERITY_WEIGHTS.get(finding.severity.lower(), 25.0) * finding.confidence
                for finding in findings
            ]
            rule_component = min(max(weighted), 100.0)
            if len(findings) > 1:
                rule_component = min(rule_component + (len(findings) - 1) * 5.0, 100.0)

        endpoint_component = 15.0 if self._is_sensitive_endpoint(features.normalized_path) else 0.0
        repeated_failure_component = min(features.auth_failure_count * 4.0, 20.0)
        ml_component = min(max(features.ml_score or 0.0, 0.0), 100.0)

        components = {
            "rule_score": rule_component * 0.42,
            "behavior_score": behavior.anomaly_score * 0.22,
            "session_history": min(features.previous_risk, 100.0) * 0.12,
            "entity_history": min(entity_history, 100.0) * 0.08,
            "endpoint_sensitivity": endpoint_component,
            "repeated_failures": repeated_failure_component,
            "analyst_feedback": analyst_feedback_adjustment,
            "ml_score": ml_component * 0.08,
        }
        score = max(0.0, min(sum(components.values()), 100.0))
        return RiskScore(
            score=round(score, 2), components={k: round(v, 2) for k, v in components.items()}
        )

    def _is_sensitive_endpoint(self, path: str) -> bool:
        return any(marker in path for marker in SENSITIVE_ENDPOINT_MARKERS)
