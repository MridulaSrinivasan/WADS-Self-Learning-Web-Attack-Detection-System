"""Add session profile telemetry counters.

Revision ID: 002_session_profile_telemetry
Revises: 001_initial_schema
Create Date: 2026-06-17 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "002_session_profile_telemetry"
down_revision = "001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add counters and state used by proxy session persistence."""
    op.add_column(
        "session_profile",
        sa.Column("error_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "session_profile",
        sa.Column("anomaly_score", sa.Float(), nullable=False, server_default="0.0"),
    )
    op.add_column(
        "session_profile",
        sa.Column("is_blocked", sa.Boolean(), nullable=False, server_default="false"),
    )


def downgrade() -> None:
    """Remove proxy session telemetry counters."""
    op.drop_column("session_profile", "is_blocked")
    op.drop_column("session_profile", "anomaly_score")
    op.drop_column("session_profile", "error_count")
