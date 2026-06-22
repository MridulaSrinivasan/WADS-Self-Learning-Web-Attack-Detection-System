"""Explainable request risk scoring for detected web activity."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.detection.behavior import BehaviorSnapshot
from app.detection.features import NormalizedRequestFeatures
from app.detection.rules import DetectionFinding, SEVERITY_WEIGHTS


DETERMINISTIC_MINIMUMS = {
    "sql_injection": 80.0,
    "command_injection": 80.0,
    "xss": 60.0,
    "path_traversal": 60.0,
    "ssrf": 60.0,
    "file_inclusion": 60.0,
}
STRONG_DETERMINISTIC_CATEGORIES = frozenset(DETERMINISTIC_MINIMUMS)
AUTH_BEHAVIOR_CATEGORIES = {
    "brute_force",
    "credential_stuffing",
    "username_enumeration",
    "repeated_authorization_failures",
}
NORMAL_COMMERCE_PREFIXES = (
    "/api/products",
    "/api/cart",
    "/api/checkout",
    "/api/orders",
    "/api/profile",
)


@dataclass(frozen=True)
class RiskScore:
    """Request risk score and its explainable component breakdown."""

    score: float
    components: dict[str, float] = field(default_factory=dict)


class RiskScorer:
    """Calculate current-request risk without copying session/entity history."""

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
        """Return an explainable 0-100 score for only the current request."""
        del entity_history  # Entity history is intentionally excluded from request risk.
        categories = {finding.category for finding in findings}
        strong_categories = categories & STRONG_DETERMINISTIC_CATEGORIES
        auth_categories = categories & AUTH_BEHAVIOR_CATEGORIES
        is_auth_failure = self._is_auth_endpoint(features.normalized_path) and (
            features.response_status in (401, 403)
        )

        rule_component = self._rule_component(findings)
        behavior_component = self._behavior_component(
            features, behavior, bool(findings), is_auth_failure
        )
        endpoint_component = self._endpoint_sensitivity(features.normalized_path)
        repeated_failure_component = self._failed_login_component(
            features.auth_failure_count if is_auth_failure else 0,
            has_auth_finding=bool(auth_categories),
        )
        repeated_attack_component = min(max(len(findings) - 1, 0) * 4.0, 12.0)
        anomaly_component = 0.0
        ml_component = self._ml_component(
            features.ml_score,
            corroborated=bool(findings)
            or (is_auth_failure and features.auth_failure_count >= 3)
            or behavior.anomaly_score >= 60.0,
        )

        # A confident benign prediction may soften weak heuristic suspicion, but
        # never deterministic injection/traversal/SSRF evidence.
        if (
            features.ml_score is not None
            and features.ml_score <= 25.0
            and findings
            and not strong_categories
        ):
            rule_component *= 0.65
            behavior_component *= 0.65

        components = {
            "rule_score": rule_component,
            "behavior_score": behavior_component,
            "ml_score": ml_component,
            "anomaly_score": anomaly_component,
            "endpoint_sensitivity": endpoint_component,
            "repeated_failures": repeated_failure_component,
            "repeated_attacks": repeated_attack_component,
            "session_context_used": 0.0,
            # Retained as explicit zeroes for API/backward compatibility.
            "session_history": 0.0,
            "entity_history": 0.0,
            "chain_context": 0.0,
            "analyst_feedback": analyst_feedback_adjustment,
        }
        score = sum(components.values())

        deterministic_floor = max(
            (DETERMINISTIC_MINIMUMS[category] for category in strong_categories),
            default=0.0,
        )
        score = max(score, deterministic_floor)

        if features.is_static_asset and not strong_categories:
            score = min(score, 3.0)
        elif is_auth_failure and not strong_categories:
            lower, upper = self._failed_login_range(features.auth_failure_count)
            score = min(max(score, lower), upper)
        elif not findings:
            score = min(score, self._normal_cap(features.normalized_path))
        elif self._is_normal_commerce_endpoint(features.normalized_path) and not strong_categories:
            # Weak behavioral/ML signals must not turn ordinary shopping into an attack.
            score = min(score, 8.0 if features.normalized_path.startswith("/api/cart") else 10.0)

        score = round(max(0.0, min(score, 100.0)), 2)
        components["final_request_risk_score"] = score
        return RiskScore(
            score=score,
            components={key: round(value, 2) for key, value in components.items()},
        )

    def _rule_component(self, findings: list[DetectionFinding]) -> float:
        if not findings:
            return 0.0
        weighted = [
            SEVERITY_WEIGHTS.get(finding.severity.lower(), 25.0) * finding.confidence
            for finding in findings
        ]
        component = min(max(weighted) * self.rule_weight, 100.0)
        if len(findings) > 1:
            component = min(component + (len(findings) - 1) * 2.5, 100.0)
        elif findings[0].confidence <= 0.75:
            component *= 0.2
        return component

    def _behavior_component(
        self,
        features: NormalizedRequestFeatures,
        behavior: BehaviorSnapshot,
        has_findings: bool,
        is_auth_failure: bool,
    ) -> float:
        component = behavior.anomaly_score * self.behavior_weight
        if features.is_static_asset:
            return 0.0
        if not has_findings and not is_auth_failure:
            return min(component, 2.0)
        return min(component, 10.0)

    def _ml_component(self, ml_score: float | None, *, corroborated: bool) -> float:
        probability = min(max(ml_score or 0.0, 0.0), 100.0)
        if not corroborated or probability < self.ml_attack_threshold:
            return 0.0
        excess_confidence = (probability - self.ml_attack_threshold) / max(
            100.0 - self.ml_attack_threshold, 1.0
        )
        return min(excess_confidence * 100.0 * self.ml_weight, 25.0)

    def _endpoint_sensitivity(self, path: str) -> float:
        if path.startswith(("/admin", "/api/admin", "/api/users")):
            return 12.0
        if path.startswith(("/.env", "/config", "/backup")):
            return 18.0
        if self._is_auth_endpoint(path):
            return 1.0
        if path.startswith("/api/checkout"):
            return 2.0
        if path.startswith("/api/cart"):
            return 1.0
        return 0.0

    def _normal_cap(self, path: str) -> float:
        if path.startswith("/api/checkout"):
            return 10.0
        if path.startswith("/api/cart"):
            return 8.0
        if self._is_auth_endpoint(path):
            return 8.0
        if self._is_normal_commerce_endpoint(path):
            return self.normal_request_risk_cap
        return self.normal_request_risk_cap

    def _failed_login_component(self, count: int, *, has_auth_finding: bool) -> float:
        if count <= 0:
            return 0.0
        if count >= 5 and has_auth_finding:
            return 30.0
        return {1: 14.0, 2: 26.0, 3: 40.0, 4: 55.0}.get(count, 30.0)

    def _failed_login_range(self, count: int) -> tuple[float, float]:
        if count <= 1:
            return 10.0, 20.0
        if count == 2:
            return 20.0, 35.0
        if count == 3:
            return 35.0, 50.0
        if count == 4:
            return 50.0, 65.0
        return 65.0, 85.0

    def _is_auth_endpoint(self, path: str) -> bool:
        return any(marker in path for marker in ("/login", "/signin", "/auth"))

    def _is_normal_commerce_endpoint(self, path: str) -> bool:
        return path.startswith(NORMAL_COMMERCE_PREFIXES)
