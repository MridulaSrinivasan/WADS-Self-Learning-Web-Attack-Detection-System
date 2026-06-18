"""Detection orchestration and persistence."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.behavior import BehaviorSnapshot
from app.detection.features import NormalizedRequestFeatures
from app.detection.rules import DetectionFinding, RuleEngine
from app.models import (
    Alert,
    AlertSeverity,
    AlertStatus,
    EntityRisk,
    HttpRequest,
    SecurityEvent,
    SessionProfile,
)
from app.risk.scoring import RiskScore, RiskScorer


SEVERITY_TO_ALERT = {
    "low": AlertSeverity.LOW,
    "medium": AlertSeverity.MEDIUM,
    "high": AlertSeverity.HIGH,
    "critical": AlertSeverity.CRITICAL,
}


class DetectionService:
    """Evaluate detections, score risk, and persist outcomes."""

    def __init__(
        self,
        session: AsyncSession,
        rule_engine: Optional[RuleEngine] = None,
        risk_scorer: Optional[RiskScorer] = None,
    ):
        self.session = session
        self.rule_engine = rule_engine or RuleEngine()
        self.risk_scorer = risk_scorer or RiskScorer()

    async def analyze_and_persist(
        self,
        features: NormalizedRequestFeatures,
        behavior: BehaviorSnapshot,
        *,
        analyst_feedback_adjustment: float = 0.0,
    ) -> tuple[list[DetectionFinding], RiskScore]:
        """Run detection/risk scoring and persist events, alerts, and risk profiles."""
        entity = await self.session.scalar(
            select(EntityRisk).where(EntityRisk.entity_fingerprint == features.source_fingerprint)
        )
        entity_history = entity.risk_score if isinstance(entity, EntityRisk) else 0.0
        findings = self.rule_engine.evaluate(features)
        risk = self.risk_scorer.score(
            features,
            findings,
            behavior,
            entity_history=entity_history,
            analyst_feedback_adjustment=analyst_feedback_adjustment,
        )

        try:
            for finding in findings:
                event = SecurityEvent(
                    request_id=features.request_id,
                    session_id=features.session_fingerprint,
                    event_type=finding.category,
                    severity=finding.severity,
                    description=f"Rule {finding.rule_id} matched",
                    details={
                        "rule_id": finding.rule_id,
                        "confidence": finding.confidence,
                        "evidence": finding.evidence,
                        "owasp": finding.owasp,
                        "mitre": finding.mitre,
                        "risk_components": risk.components,
                    },
                    timestamp=finding.timestamp,
                )
                self.session.add(event)

                if finding.severity in ("medium", "high", "critical"):
                    self.session.add(
                        Alert(
                            request_id=features.request_id,
                            alert_type=finding.category,
                            severity=SEVERITY_TO_ALERT[finding.severity],
                            status=AlertStatus.OPEN,
                            risk_score=risk.score,
                            summary=f"{finding.category} detected",
                            details={
                                "rule_id": finding.rule_id,
                                "confidence": finding.confidence,
                                "evidence": finding.evidence,
                                "risk_components": risk.components,
                            },
                            timestamp=finding.timestamp,
                        )
                    )

            request = await self.session.get(HttpRequest, features.request_id)
            if isinstance(request, HttpRequest):
                request.risk_score = risk.score
                request.is_blocked = request.is_blocked or risk.score >= 90.0

            await self._update_session_risk(features, behavior, risk)
            await self._update_entity_risk(features, risk)
            await self.session.commit()
            return findings, risk
        except Exception:
            await self.session.rollback()
            raise

    async def _update_session_risk(
        self,
        features: NormalizedRequestFeatures,
        behavior: BehaviorSnapshot,
        risk: RiskScore,
    ) -> None:
        now = datetime.utcnow()
        profile = await self.session.scalar(
            select(SessionProfile).where(
                SessionProfile.session_id_fingerprint == features.session_fingerprint
            )
        )
        if isinstance(profile, SessionProfile):
            profile.risk_score = max(
                profile.risk_score,
                risk.score,
                min(profile.risk_score + behavior.auth_failure_count * 2.0, 100.0),
                min(profile.risk_score + behavior.sensitive_sequence_count * 3.0, 100.0),
            )
            profile.anomaly_score = max(profile.anomaly_score, behavior.anomaly_score)
            profile.is_blocked = profile.is_blocked or risk.score >= 90.0
            profile.last_seen = now
            return

        self.session.add(
            SessionProfile(
                session_id_fingerprint=features.session_fingerprint,
                session_id=features.session_fingerprint,
                request_count=0,
                error_count=0,
                anomaly_score=behavior.anomaly_score,
                risk_score=risk.score,
                is_blocked=risk.score >= 90.0,
                first_seen=now,
                last_seen=now,
                extra_metadata={},
            )
        )

    async def _update_entity_risk(
        self,
        features: NormalizedRequestFeatures,
        risk: RiskScore,
    ) -> None:
        now = datetime.utcnow()
        entity = await self.session.scalar(
            select(EntityRisk).where(EntityRisk.entity_fingerprint == features.source_fingerprint)
        )
        if isinstance(entity, EntityRisk):
            entity.risk_score = max(entity.risk_score, risk.score)
            entity.last_seen = now
            entity.is_blacklisted = entity.is_blacklisted or risk.score >= 95.0
            return

        self.session.add(
            EntityRisk(
                entity_fingerprint=features.source_fingerprint,
                entity_type="IP",
                risk_score=risk.score,
                is_whitelisted=False,
                is_blacklisted=risk.score >= 95.0,
                first_seen=now,
                last_seen=now,
                extra_metadata={"last_session": features.session_fingerprint},
            )
        )
