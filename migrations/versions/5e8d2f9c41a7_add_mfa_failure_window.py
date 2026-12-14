"""Add a bounded per-account MFA verification failure window.

Revision ID: 5e8d2f9c41a7
Revises: 299179b5f572
Create Date: 2026-12-14 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "5e8d2f9c41a7"
down_revision = "299179b5f572"
branch_labels = None
depends_on = None


def upgrade():
    # Existing MFA rows start with no recorded failures and no active window.
    op.add_column(
        "user_mfa",
        sa.Column(
            "failed_attempts",
            sa.Integer(),
            server_default="0",
            nullable=False,
        ),
    )
    op.add_column(
        "user_mfa",
        sa.Column(
            "failure_window_started_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )


def downgrade():
    # These columns contain only temporary throttling state, not credentials.
    op.drop_column("user_mfa", "failure_window_started_at")
    op.drop_column("user_mfa", "failed_attempts")
