"""Initial migration: Create all core tables.

Revision ID: 001_initial_schema
Revises: 
Create Date: 2024-01-01 00:00:00.000000
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers
revision = "001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create initial schema with all tables."""
    # Create ENUM types
    alert_status = postgresql.ENUM(
        "OPEN", "ACKNOWLEDGED", "CLOSED",
        name="alertstatus", create_type=False
    )
    alert_status.create(op.get_bind(), checkfirst=True)

    alert_severity = postgresql.ENUM(
        "LOW", "MEDIUM", "HIGH", "CRITICAL",
        name="alertseverity", create_type=False
    )
    alert_severity.create(op.get_bind(), checkfirst=True)

    response_action_type = postgresql.ENUM(
        "BLOCK_IP", "THROTTLE", "ALERT", "CHALLENGE",
        name="responseactiontype", create_type=False
    )
    response_action_type.create(op.get_bind(), checkfirst=True)

    attack_stage = postgresql.ENUM(
        "RECONNAISSANCE", "WEAPONIZATION", "DELIVERY",
        "EXPLOITATION", "INSTALLATION", "COMMAND_AND_CONTROL",
        "ACTIONS_ON_OBJECTIVES",
        name="attackstage", create_type=False
    )
    attack_stage.create(op.get_bind(), checkfirst=True)

    feedback_label = postgresql.ENUM(
        "TRUE_POSITIVE", "FALSE_POSITIVE", "UNCERTAIN",
        name="feedbacklabel", create_type=False
    )
    feedback_label.create(op.get_bind(), checkfirst=True)

    model_status = postgresql.ENUM(
        "TRAINING", "CANDIDATE", "ACTIVE", "ARCHIVED",
        name="modelstatus", create_type=False
    )
    model_status.create(op.get_bind(), checkfirst=True)

    # HttpRequest table
    op.create_table(
        "http_request",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("session_id", sa.String(), nullable=False),
        sa.Column("method", sa.String(), nullable=False),
        sa.Column("path", sa.String(), nullable=False),
        sa.Column("url", sa.String(), nullable=False),
        sa.Column("source_ip_fingerprint", sa.String(), nullable=False),
        sa.Column("user_agent_fingerprint", sa.String(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("is_blocked", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("request_body_hash", sa.String(), nullable=True),
        sa.Column("headers_hash", sa.String(), nullable=True),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_http_request_session_id", "http_request", ["session_id"])
    op.create_index("ix_http_request_source_ip_fingerprint", "http_request", ["source_ip_fingerprint"])
    op.create_index("ix_http_request_timestamp", "http_request", ["timestamp"])
    op.create_index("ix_http_request_is_blocked", "http_request", ["is_blocked"])

    # HttpResponse table
    op.create_table(
        "http_response",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("request_id", postgresql.UUID(), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("response_body_hash", sa.String(), nullable=False),
        sa.Column("headers_hash", sa.String(), nullable=False),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["request_id"], ["http_request.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_http_response_request_id", "http_response", ["request_id"])
    op.create_index("ix_http_response_status_code", "http_response", ["status_code"])

    # SecurityEvent table
    op.create_table(
        "security_event",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("request_id", postgresql.UUID(), nullable=False),
        sa.Column("session_id", sa.String(), nullable=False),
        sa.Column("event_type", sa.String(), nullable=False),
        sa.Column("severity", sa.String(), nullable=False),
        sa.Column("description", sa.String(), nullable=True),
        sa.Column("details", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["request_id"], ["http_request.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_event_request_id", "security_event", ["request_id"])
    op.create_index("ix_security_event_session_id", "security_event", ["session_id"])
    op.create_index("ix_security_event_event_type", "security_event", ["event_type"])

    # Alert table
    op.create_table(
        "alert",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("request_id", postgresql.UUID(), nullable=False),
        sa.Column("alert_type", sa.String(), nullable=False),
        sa.Column("severity", alert_severity, nullable=False),
        sa.Column("status", alert_status, nullable=False, server_default="OPEN"),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("summary", sa.String(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("analyst_notes", sa.String(), nullable=True),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["request_id"], ["http_request.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_request_id", "alert", ["request_id"])
    op.create_index("ix_alert_severity", "alert", ["severity"])
    op.create_index("ix_alert_status", "alert", ["status"])
    op.create_index("ix_alert_timestamp", "alert", ["timestamp"])

    # SessionProfile table
    op.create_table(
        "session_profile",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("session_id_fingerprint", sa.String(), nullable=False),
        sa.Column("session_id", sa.String(), nullable=False),
        sa.Column("request_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("session_id_fingerprint"),
    )
    op.create_index("ix_session_profile_session_id_fingerprint", "session_profile", ["session_id_fingerprint"])
    op.create_index("ix_session_profile_risk_score", "session_profile", ["risk_score"])

    # EntityRisk table
    op.create_table(
        "entity_risk",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("entity_fingerprint", sa.String(), nullable=False),
        sa.Column("entity_type", sa.String(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("is_whitelisted", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("is_blacklisted", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("entity_fingerprint"),
    )
    op.create_index("ix_entity_risk_entity_fingerprint", "entity_risk", ["entity_fingerprint"])
    op.create_index("ix_entity_risk_risk_score", "entity_risk", ["risk_score"])
    op.create_index("ix_entity_risk_is_whitelisted", "entity_risk", ["is_whitelisted"])
    op.create_index("ix_entity_risk_is_blacklisted", "entity_risk", ["is_blacklisted"])

    # AttackChain table
    op.create_table(
        "attack_chain",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("title", sa.String(), nullable=False),
        sa.Column("description", sa.String(), nullable=True),
        sa.Column("source_entity_fingerprint", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False, server_default="active"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="50.0"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.5"),
        sa.Column("severity", sa.String(), nullable=False, server_default="medium"),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("analyst_comments", sa.String(), nullable=True),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_attack_chain_source_entity_fingerprint", "attack_chain", ["source_entity_fingerprint"])
    op.create_index("ix_attack_chain_status", "attack_chain", ["status"])
    op.create_index("ix_attack_chain_severity", "attack_chain", ["severity"])

    # AttackChainStage table
    op.create_table(
        "attack_chain_stage",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("attack_chain_id", postgresql.UUID(), nullable=False),
        sa.Column("stage", sa.String(), nullable=False),
        sa.Column("stage_number", sa.Integer(), nullable=False),
        sa.Column("first_detected", sa.DateTime(), nullable=False),
        sa.Column("last_detected", sa.DateTime(), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["attack_chain_id"], ["attack_chain.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_attack_chain_stage_attack_chain_id", "attack_chain_stage", ["attack_chain_id"])
    op.create_index("ix_attack_chain_stage_stage", "attack_chain_stage", ["stage"])

    # AttackChainStageAlerts association table
    op.create_table(
        "attack_chain_stage_alerts",
        sa.Column("attack_chain_stage_id", postgresql.UUID(), nullable=False),
        sa.Column("alert_id", postgresql.UUID(), nullable=False),
        sa.ForeignKeyConstraint(["attack_chain_stage_id"], ["attack_chain_stage.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["alert_id"], ["alert.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("attack_chain_stage_id", "alert_id"),
    )

    # ResponseActionLog table
    op.create_table(
        "response_action_log",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("entity_fingerprint", sa.String(), nullable=False),
        sa.Column("entity_type", sa.String(), nullable=False),
        sa.Column("action_type", response_action_type, nullable=False),
        sa.Column("status", sa.String(), nullable=False, server_default="pending"),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_response_action_log_entity_fingerprint", "response_action_log", ["entity_fingerprint"])
    op.create_index("ix_response_action_log_action_type", "response_action_log", ["action_type"])

    # BlockedEntity table
    op.create_table(
        "blocked_entity",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("entity_fingerprint", sa.String(), nullable=False),
        sa.Column("entity_type", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("blocked_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_blocked_entity_entity_fingerprint", "blocked_entity", ["entity_fingerprint"])
    op.create_index("ix_blocked_entity_is_active", "blocked_entity", ["is_active"])
    op.create_index("ix_blocked_entity_expires_at", "blocked_entity", ["expires_at"])

    # ModelArtifact table
    op.create_table(
        "model_artifact",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("model_name", sa.String(), nullable=False),
        sa.Column("version", sa.String(), nullable=False),
        sa.Column("model_type", sa.String(), nullable=False),
        sa.Column("description", sa.String(), nullable=True),
        sa.Column("s3_path", sa.String(), nullable=False),
        sa.Column("metadata_path", sa.String(), nullable=False),
        sa.Column("status", model_status, nullable=False, server_default="TRAINING"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("model_name", "version"),
    )
    op.create_index("ix_model_artifact_status", "model_artifact", ["status"])
    op.create_index("ix_model_artifact_is_active", "model_artifact", ["is_active"])

    # ModelMetric table
    op.create_table(
        "model_metric",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("model_id", postgresql.UUID(), nullable=False),
        sa.Column("metric_name", sa.String(), nullable=False),
        sa.Column("metric_value", sa.Float(), nullable=False),
        sa.Column("metric_type", sa.String(), nullable=False),
        sa.Column("dataset_size", sa.Integer(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(), nullable=False),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["model_id"], ["model_artifact.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_metric_model_id", "model_metric", ["model_id"])

    # AnalystFeedback table
    op.create_table(
        "analyst_feedback",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("alert_id", postgresql.UUID(), nullable=False),
        sa.Column("label", feedback_label, nullable=False),
        sa.Column("analyst_id", sa.String(), nullable=False),
        sa.Column("comments", sa.String(), nullable=True),
        sa.Column("used_in_training", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["alert.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_analyst_feedback_alert_id", "analyst_feedback", ["alert_id"])
    op.create_index("ix_analyst_feedback_label", "analyst_feedback", ["label"])
    op.create_index("ix_analyst_feedback_used_in_training", "analyst_feedback", ["used_in_training"])

    # TrainingRun table
    op.create_table(
        "training_run",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("run_name", sa.String(), nullable=False),
        sa.Column("model_id", postgresql.UUID(), nullable=False),
        sa.Column("dataset_size", sa.Integer(), nullable=False),
        sa.Column("training_duration_seconds", sa.Float(), nullable=False),
        sa.Column("metrics", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("status", sa.String(), nullable=False, server_default="completed"),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["model_id"], ["model_artifact.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_training_run_model_id", "training_run", ["model_id"])

    # SystemSetting table
    op.create_table(
        "system_setting",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("key", sa.String(), nullable=False),
        sa.Column("value", sa.String(), nullable=False),
        sa.Column("description", sa.String(), nullable=True),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("key"),
    )

    # AuditLog table
    op.create_table(
        "audit_log",
        sa.Column("id", postgresql.UUID(), nullable=False),
        sa.Column("action_type", sa.String(), nullable=False),
        sa.Column("resource_type", sa.String(), nullable=False),
        sa.Column("resource_id", sa.String(), nullable=False),
        sa.Column("actor", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_log_action_type", "audit_log", ["action_type"])
    op.create_index("ix_audit_log_resource_type", "audit_log", ["resource_type"])
    op.create_index("ix_audit_log_actor", "audit_log", ["actor"])
    op.create_index("ix_audit_log_timestamp", "audit_log", ["timestamp"])


def downgrade() -> None:
    """Drop all tables and types."""
    # Drop tables in reverse order of creation
    op.drop_table("audit_log")
    op.drop_table("system_setting")
    op.drop_table("training_run")
    op.drop_table("analyst_feedback")
    op.drop_table("model_metric")
    op.drop_table("model_artifact")
    op.drop_table("blocked_entity")
    op.drop_table("response_action_log")
    op.drop_table("attack_chain_stage_alerts")
    op.drop_table("attack_chain_stage")
    op.drop_table("attack_chain")
    op.drop_table("entity_risk")
    op.drop_table("session_profile")
    op.drop_table("alert")
    op.drop_table("security_event")
    op.drop_table("http_response")
    op.drop_table("http_request")

    # Drop ENUM types
    op.execute("DROP TYPE IF EXISTS modelstatus")
    op.execute("DROP TYPE IF EXISTS feedbacklabel")
    op.execute("DROP TYPE IF EXISTS attackstage")
    op.execute("DROP TYPE IF EXISTS responseactiontype")
    op.execute("DROP TYPE IF EXISTS alertseverity")
    op.execute("DROP TYPE IF EXISTS alertstatus")
