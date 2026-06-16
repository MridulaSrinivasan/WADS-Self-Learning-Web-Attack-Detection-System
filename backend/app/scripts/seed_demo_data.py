"""Seed script for demo data - Phase 2."""

import asyncio
import os
import sys
import uuid
from pathlib import Path
from datetime import datetime, timedelta
from typing import Callable

try:
    from dotenv import load_dotenv as _load_dotenv

    load_dotenv: Callable[[str], bool] = _load_dotenv
except ImportError:
    load_dotenv = lambda x: False  # noqa: E731

from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker
from sqlalchemy import text

# Configure path for app imports
_project_root = Path(__file__).parent.parent.parent.parent
sys.path.insert(0, str(_project_root))

from app.models import (  # noqa: E402
    HttpRequest,
    HttpResponse,
    SecurityEvent,
    Alert,
    AlertStatus,
    AlertSeverity,
    SessionProfile,
    EntityRisk,
    AttackChain,
    AttackChainStage,
    ResponseActionLog,
    BlockedEntity,
    ModelArtifact,
    ModelMetric,
    AnalystFeedback,
    FeedbackLabel,
    TrainingRun,
    SystemSetting,
    AuditLog,
    ModelStatus,
)

# Load environment variables
if callable(load_dotenv):
    env_path = _project_root / ".env"
    if not env_path.exists():
        env_path = _project_root / "backend" / ".env"
    load_dotenv(str(env_path))

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    print("❌ DATABASE_URL environment variable not set")
    print("   Please set DATABASE_URL or create a .env file in the backend directory")
    sys.exit(1)

now = datetime.utcnow()


async def seed_data():
    """Seed demo data."""
    print(
        f"Connecting to database: {DATABASE_URL.split('@')[-1] if '@' in DATABASE_URL else DATABASE_URL}"
    )
    engine = create_async_engine(DATABASE_URL, echo=False)
    async_session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with async_session() as session:
        print("Seeding demo data...")

        # Delete existing demo data to avoid duplicates
        await session.execute(
            text("DELETE FROM audit_log WHERE details->>'reason' = 'High risk score'")
        )
        await session.execute(text("DELETE FROM system_setting WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM training_run WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM analyst_feedback WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM model_metric WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM model_artifact WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM blocked_entity WHERE metadata->>'demo' = 'true'"))
        await session.execute(
            text("DELETE FROM response_action_log WHERE details->>'demo' = 'true'")
        )
        await session.execute(
            text("DELETE FROM attack_chain_stage WHERE metadata->>'demo' = 'true'")
        )
        await session.execute(text("DELETE FROM attack_chain WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM entity_risk WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM session_profile WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM alert WHERE details->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM security_event WHERE details->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM http_response WHERE metadata->>'demo' = 'true'"))
        await session.execute(text("DELETE FROM http_request WHERE metadata->>'demo' = 'true'"))
        await session.commit()
        print("Cleaned existing demo data")

        # http_request: session_id, method, path, url, source_ip_fingerprint,
        #   user_agent_fingerprint, risk_score, is_blocked, request_body_hash,
        #   headers_hash, metadata, timestamp
        demo_requests = []
        for i in range(5):
            req = HttpRequest(
                id=uuid.uuid4(),
                session_id="demo_session_001",
                method="GET" if i % 2 == 0 else "POST",
                path=f"/api/resource/{i}",
                url=f"http://localhost:3000/api/resource/{i}",
                source_ip_fingerprint="ip_demo_001",
                user_agent_fingerprint="ua_demo_001",
                risk_score=float(i * 15),
                is_blocked=False,
                request_body_hash="hash_request_001",
                headers_hash="hash_headers_001",
                extra_metadata={"demo": True, "index": i},
                timestamp=now - timedelta(minutes=i * 10),
            )
            session.add(req)
            demo_requests.append(req)

        # http_response: request_id, status_code, response_body_hash, headers_hash,
        #   metadata, timestamp
        for i, req in enumerate(demo_requests):
            resp = HttpResponse(
                id=uuid.uuid4(),
                request_id=req.id,
                status_code=200 if i < 3 else 403,
                response_body_hash="hash_response_001",
                headers_hash="hash_resp_headers_001",
                extra_metadata={"demo": True},
                timestamp=now - timedelta(minutes=i * 10),
            )
            session.add(resp)

        # security_event: request_id, session_id, event_type, severity, description,
        #   details, timestamp
        for i, req in enumerate(demo_requests[:3]):
            event = SecurityEvent(
                id=uuid.uuid4(),
                request_id=req.id,
                session_id="demo_session_001",
                event_type="PAYLOAD_INJECTION" if i == 0 else "SUSPICIOUS_PATTERN",
                severity="medium" if i < 2 else "high",
                description=f"Demo security event {i}",
                details={"demo": True, "detection_method": "signature"},
                timestamp=now - timedelta(minutes=i * 10),
            )
            session.add(event)

        # alert: request_id, alert_type, severity, status, risk_score, summary,
        #   details, analyst_notes, timestamp
        demo_alerts = []
        for i, req in enumerate(demo_requests[:3]):
            alert = Alert(
                id=uuid.uuid4(),
                request_id=req.id,
                alert_type="INJECTION_ATTEMPT" if i == 0 else "ANOMALY",
                severity=AlertSeverity.HIGH if i == 0 else AlertSeverity.MEDIUM,
                status=AlertStatus.OPEN if i < 2 else AlertStatus.ACKNOWLEDGED,
                risk_score=float(60 + i * 10),
                summary=f"Demo alert {i}",
                details={"demo": True, "confidence": 0.8},
                analyst_notes="Demo comment" if i > 0 else None,
                timestamp=now - timedelta(minutes=i * 10),
            )
            session.add(alert)
            demo_alerts.append(alert)

        # session_profile: session_id_fingerprint, session_id, request_count,
        #   risk_score, first_seen, last_seen, metadata
        session_profile = SessionProfile(
            id=uuid.uuid4(),
            session_id_fingerprint="session_fp_demo_001",
            session_id="demo_session_001",
            request_count=5,
            risk_score=35.0,
            first_seen=now - timedelta(hours=1),
            last_seen=now,
            extra_metadata={"demo": True},
        )
        session.add(session_profile)

        # entity_risk: entity_fingerprint, entity_type, risk_score, is_whitelisted,
        #   is_blacklisted, first_seen, last_seen, metadata
        entity_risk = EntityRisk(
            id=uuid.uuid4(),
            entity_fingerprint="ip_demo_001",
            entity_type="IP",
            risk_score=25.0,
            is_whitelisted=False,
            is_blacklisted=False,
            first_seen=now - timedelta(hours=2),
            last_seen=now,
            extra_metadata={"demo": True, "geo": "US"},
        )
        session.add(entity_risk)

        # attack_chain: title, description, source_entity_fingerprint, status,
        #   risk_score, confidence, severity, first_seen, last_seen, metadata
        attack_chain = AttackChain(
            id=uuid.uuid4(),
            title="Demo Attack Chain",
            description="Demonstration attack chain for testing",
            source_entity_fingerprint="ip_demo_001",
            status="active",
            risk_score=65.0,
            confidence=0.7,
            severity="high",
            first_seen=now - timedelta(hours=1),
            last_seen=now,
            extra_metadata={"demo": True},
        )
        session.add(attack_chain)

        # attack_chain_stage: attack_chain_id, stage, stage_number, first_detected,
        #   last_detected, evidence_count, confidence, metadata
        for i, stage_name in enumerate(["RECONNAISSANCE", "EXPLOITATION", "COLLECTION"]):
            stage = AttackChainStage(
                id=uuid.uuid4(),
                attack_chain_id=attack_chain.id,
                stage=stage_name,
                stage_number=i + 1,
                first_detected=now - timedelta(hours=i + 1),
                last_detected=now - timedelta(hours=max(0, i - 1)),
                evidence_count=i + 2,
                confidence=0.6 + (i * 0.1),
                extra_metadata={"demo": True},
            )
            session.add(stage)

        # response_action_log: entity_fingerprint, entity_type, action_type, status,
        #   reason, details, timestamp
        response_action = ResponseActionLog(
            id=uuid.uuid4(),
            entity_fingerprint="ip_demo_001",
            entity_type="IP",
            action_type="BLOCK_IP",
            status="pending",
            reason="High risk score from demo attack chain",
            details={"demo": True, "threshold": 60},
            timestamp=now,
        )
        session.add(response_action)

        # blocked_entity: entity_fingerprint, entity_type, reason, blocked_at,
        #   expires_at, is_active, metadata
        blocked = BlockedEntity(
            id=uuid.uuid4(),
            entity_fingerprint="ip_demo_block_001",
            entity_type="IP",
            reason="Demo block - suspicious pattern",
            blocked_at=now - timedelta(hours=1),
            expires_at=now + timedelta(hours=23),
            is_active=True,
            extra_metadata={"demo": True, "auto_block": False},
        )
        session.add(blocked)

        # model_artifact: model_name, version, model_type, description, s3_path,
        #   metadata_path, status, is_active, metadata
        model = ModelArtifact(
            id=uuid.uuid4(),
            model_name="attack_detector_v1",
            version="1.0.0",
            model_type="xgboost",
            description="Demo attack detection model",
            s3_path="models/attack_detector_v1/1.0.0/model.pkl",
            metadata_path="models/attack_detector_v1/1.0.0/metadata.json",
            status=ModelStatus.ACTIVE,
            is_active=True,
            extra_metadata={"demo": True, "framework": "xgboost"},
        )
        session.add(model)

        # model_metric: model_id, metric_name, metric_value, metric_type,
        #   dataset_size, recorded_at, metadata
        for metric_name, value in [("accuracy", 0.92), ("precision", 0.88), ("recall", 0.85)]:
            metric = ModelMetric(
                id=uuid.uuid4(),
                model_id=model.id,
                metric_name=metric_name,
                metric_value=value,
                metric_type="performance",
                dataset_size=5000,
                recorded_at=now - timedelta(days=1),
                extra_metadata={"demo": True},
            )
            session.add(metric)

        # analyst_feedback: alert_id, label, analyst_id, comments,
        #   used_in_training, metadata
        if demo_alerts:
            feedback = AnalystFeedback(
                id=uuid.uuid4(),
                alert_id=demo_alerts[0].id,
                label=FeedbackLabel.TRUE_POSITIVE,
                analyst_id="demo_analyst",
                comments="This is a legitimate attack attempt",
                used_in_training=False,
                extra_metadata={"demo": True},
            )
            session.add(feedback)

        # training_run: run_name, model_id, dataset_size, training_duration_seconds,
        #   metrics, status, metadata
        training_run = TrainingRun(
            id=uuid.uuid4(),
            run_name="demo_training_001",
            model_id=model.id,
            dataset_size=5000,
            training_duration_seconds=120.5,
            metrics={"accuracy": 0.92, "loss": 0.08},
            status="completed",
            extra_metadata={"demo": True, "gpu": False},
        )
        session.add(training_run)

        # system_setting: key, value, description, metadata
        for key, value, desc in [
            ("alert_severity_threshold", "medium", "Minimum alert severity"),
            ("auto_block_threshold", "75.0", "Risk score threshold for auto blocking"),
        ]:
            session.add(
                SystemSetting(
                    id=uuid.uuid4(),
                    key=key,
                    value=value,
                    description=desc,
                    extra_metadata={"demo": True},
                )
            )

        # audit_log: action_type, resource_type, resource_id, actor, status,
        #   details, timestamp
        audit_log = AuditLog(
            id=uuid.uuid4(),
            action_type="BLOCK",
            resource_type="IP",
            resource_id="ip_demo_block_001",
            actor="system",
            status="success",
            details={"reason": "High risk score", "threshold": 60},
            timestamp=now - timedelta(hours=1),
        )
        session.add(audit_log)

        await session.commit()
        print("✅ Demo data seeded successfully!")


if __name__ == "__main__":
    asyncio.run(seed_data())
