"""Attack-chain correlation from detection events."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.rules import DetectionFinding
from app.models import Alert, AttackChain, AttackChainStage, AttackChainStageAlerts


CATEGORY_STAGE = {
    "scanner_recon": "reconnaissance",
    "sensitive_endpoint_probing": "probing",
    "username_enumeration": "credential_access",
    "brute_force": "credential_attack",
    "credential_stuffing": "credential_attack",
    "sql_injection": "exploitation",
    "xss": "exploitation",
    "command_injection": "exploitation",
    "ssrf": "exploitation",
    "path_traversal": "traversal",
    "file_inclusion": "file_access",
    "suspicious_upload": "persistence",
    "successful_login": "initial_access",
}

STAGE_ORDER = {
    "reconnaissance": 1,
    "probing": 2,
    "credential_access": 3,
    "credential_attack": 4,
    "initial_access": 5,
    "exploitation": 6,
    "traversal": 7,
    "file_access": 8,
    "persistence": 9,
    "campaign": 10,
}

CHAIN_PATTERNS = {
    "reconnaissance -> probing -> exploitation": (
        "reconnaissance",
        "probing",
        "exploitation",
    ),
    "username enumeration -> brute force -> successful login": (
        "credential_access",
        "credential_attack",
        "initial_access",
    ),
    "injection attempt -> sensitive endpoint access": ("exploitation", "probing"),
    "traversal attempt -> file-access attempt": ("traversal", "file_access"),
}


@dataclass(frozen=True)
class CorrelationInput:
    """Safe event context used for chain correlation."""

    request_id: UUID
    session_fingerprint: str
    source_fingerprint: str
    user_agent_fingerprint: str
    category: str
    path: str
    timestamp: datetime
    risk_score: float
    severity: str
    alert_ids: tuple[UUID, ...] = ()
    mitre: Optional[str] = None
    evidence: dict[str, object] = field(default_factory=dict)

    @classmethod
    def from_finding(
        cls,
        finding: DetectionFinding,
        *,
        source_fingerprint: str,
        user_agent_fingerprint: str,
        path: str,
        risk_score: float,
        alert_ids: tuple[UUID, ...] = (),
    ) -> "CorrelationInput":
        """Build correlation context from a detection finding."""
        return cls(
            request_id=finding.request_id,
            session_fingerprint=finding.session_fingerprint,
            source_fingerprint=source_fingerprint,
            user_agent_fingerprint=user_agent_fingerprint,
            category=finding.category,
            path=path,
            timestamp=finding.timestamp,
            risk_score=risk_score,
            severity=finding.severity,
            alert_ids=alert_ids,
            mitre=finding.mitre,
            evidence=finding.evidence,
        )


class AttackChainCorrelator:
    """Correlate related detections into attack chains."""

    def __init__(self, session: AsyncSession, window_minutes: int = 30):
        self.session = session
        self.window = timedelta(minutes=window_minutes)

    async def correlate(self, event: CorrelationInput) -> AttackChain:
        """Create or update an attack chain for the event."""
        chain = await self._find_matching_chain(event)
        if chain is None:
            chain = self._new_chain(event)
            self.session.add(chain)
            await self.session.flush()

        await self._add_or_update_stage(chain, event)
        self._update_chain_metadata(chain, event)
        await self.session.commit()
        return chain

    async def _find_matching_chain(self, event: CorrelationInput) -> Optional[AttackChain]:
        cutoff = event.timestamp - self.window
        stmt = select(AttackChain).where(
            AttackChain.status == "active",
            AttackChain.source_entity_fingerprint == event.source_fingerprint,
            AttackChain.last_seen >= cutoff,
        )
        result = await self.session.execute(stmt)
        for chain in result.scalars().all():
            metadata = chain.extra_metadata or {}
            same_session = metadata.get("session_fingerprint") == event.session_fingerprint
            same_source_and_ua = (
                metadata.get("source_fingerprint") == event.source_fingerprint
                and metadata.get("user_agent_fingerprint") == event.user_agent_fingerprint
            )
            if same_session or same_source_and_ua:
                return chain
        return None

    def _new_chain(self, event: CorrelationInput) -> AttackChain:
        stage = self._stage_for(event)
        return AttackChain(
            title=f"Attack chain from {event.source_fingerprint[:12]}",
            description=f"Correlated activity beginning with {event.category}",
            source_entity_fingerprint=event.source_fingerprint,
            status="active",
            risk_score=event.risk_score,
            confidence=self._confidence(event),
            severity=event.severity,
            first_seen=event.timestamp,
            last_seen=event.timestamp,
            extra_metadata={
                "start_time": event.timestamp.isoformat(),
                "session_fingerprint": event.session_fingerprint,
                "source_fingerprint": event.source_fingerprint,
                "user_agent_fingerprint": event.user_agent_fingerprint,
                "categories": [event.category],
                "endpoint_sequence": [event.path],
                "request_ids": [str(event.request_id)],
                "mitre_mappings": [event.mitre] if event.mitre else [],
                "safe_explanation": f"Started with {event.category} at {event.path}",
                "matched_patterns": self._matched_patterns((stage,)),
            },
        )

    async def _add_or_update_stage(self, chain: AttackChain, event: CorrelationInput) -> None:
        stage_name = self._stage_for(event)
        stmt = select(AttackChainStage).where(
            AttackChainStage.attack_chain_id == chain.id,
            AttackChainStage.stage == stage_name,
        )
        stage = (await self.session.execute(stmt)).scalars().first()
        if isinstance(stage, AttackChainStage):
            stage.last_detected = event.timestamp
            stage.evidence_count += 1
            stage.confidence = max(stage.confidence, self._confidence(event))
        else:
            stage = AttackChainStage(
                attack_chain_id=chain.id,
                stage=stage_name,
                stage_number=STAGE_ORDER.get(stage_name, 99),
                first_detected=event.timestamp,
                last_detected=event.timestamp,
                evidence_count=1,
                confidence=self._confidence(event),
                extra_metadata={
                    "categories": [event.category],
                    "request_ids": [str(event.request_id)],
                    "evidence": event.evidence,
                },
            )
            self.session.add(stage)
            await self.session.flush()

        if event.alert_ids:
            alert_stmt = select(Alert.id).where(Alert.id.in_(event.alert_ids))
            alert_ids = list((await self.session.execute(alert_stmt)).scalars().all())
            for alert_id in alert_ids:
                existing_link = await self.session.scalar(
                    select(AttackChainStageAlerts).where(
                        AttackChainStageAlerts.attack_chain_stage_id == stage.id,
                        AttackChainStageAlerts.alert_id == alert_id,
                    )
                )
                if existing_link is None:
                    self.session.add(
                        AttackChainStageAlerts(
                            attack_chain_stage_id=stage.id,
                            alert_id=alert_id,
                        )
                    )

    def _update_chain_metadata(self, chain: AttackChain, event: CorrelationInput) -> None:
        metadata = dict(chain.extra_metadata or {})
        categories = list(metadata.get("categories", []))
        endpoints = list(metadata.get("endpoint_sequence", []))
        request_ids = list(metadata.get("request_ids", []))
        mitre_mappings = list(metadata.get("mitre_mappings", []))

        categories.append(event.category)
        endpoints.append(event.path)
        request_ids.append(str(event.request_id))
        if event.mitre and event.mitre not in mitre_mappings:
            mitre_mappings.append(event.mitre)

        stages = tuple(self._stage_for_category(category) for category in categories)
        matched = self._matched_patterns(stages)
        if len([category for category in categories if event.severity == "low"]) >= 5:
            matched.append("repeated low-severity campaign")

        metadata.update(
            {
                "categories": categories[-50:],
                "endpoint_sequence": endpoints[-50:],
                "request_ids": request_ids[-50:],
                "mitre_mappings": mitre_mappings,
                "matched_patterns": matched,
                "safe_explanation": self._explain(categories, endpoints, matched),
            }
        )
        chain.extra_metadata = metadata
        chain.last_seen = event.timestamp
        chain.risk_score = max(chain.risk_score, event.risk_score)
        chain.confidence = max(chain.confidence, self._confidence(event))
        chain.severity = self._max_severity(chain.severity, event.severity)

    def _stage_for(self, event: CorrelationInput) -> str:
        return self._stage_for_category(event.category)

    def _stage_for_category(self, category: str) -> str:
        return CATEGORY_STAGE.get(category, "campaign")

    def _matched_patterns(self, stages: tuple[str, ...]) -> list[str]:
        matched = []
        for name, required in CHAIN_PATTERNS.items():
            index = 0
            for stage in stages:
                if stage == required[index]:
                    index += 1
                    if index == len(required):
                        matched.append(name)
                        break
        return matched

    def _explain(self, categories: list[str], endpoints: list[str], matched: list[str]) -> str:
        pattern_text = ", ".join(matched) if matched else "correlated suspicious activity"
        return f"{pattern_text}; categories={categories[-5:]}; endpoints={endpoints[-5:]}"

    def _confidence(self, event: CorrelationInput) -> float:
        severity_bonus = {"low": 0.45, "medium": 0.6, "high": 0.78, "critical": 0.9}
        return severity_bonus.get(event.severity, 0.5)

    def _max_severity(self, current: str, incoming: str) -> str:
        order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        return incoming if order.get(incoming, 0) > order.get(current, 0) else current
