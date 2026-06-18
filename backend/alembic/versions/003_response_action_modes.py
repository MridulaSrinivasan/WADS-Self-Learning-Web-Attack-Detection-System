"""Add defensive response action modes.

Revision ID: 003_response_action_modes
Revises: 002_session_profile_telemetry
Create Date: 2026-06-17 00:00:00.000000
"""

from alembic import op


revision = "003_response_action_modes"
down_revision = "002_session_profile_telemetry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add response action enum values used by the policy engine."""
    values = (
        "MONITOR",
        "CREATE_ALERT",
        "RATE_LIMIT",
        "TEMP_BLOCK_SESSION",
        "TEMP_BLOCK_SOURCE",
        "ANALYST_REVIEW",
        "UNBLOCK",
        "EXPIRE",
    )
    for value in values:
        op.execute(f"ALTER TYPE responseactiontype ADD VALUE IF NOT EXISTS '{value}'")


def downgrade() -> None:
    """PostgreSQL enum values are intentionally left in place."""
    # PostgreSQL cannot safely remove enum values without recreating the type.
    pass
