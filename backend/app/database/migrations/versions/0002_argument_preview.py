"""Cleaned arguments of approvals that wait for a decision"""

from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"


def upgrade() -> None:
    op.add_column("approvals", sa.Column("arguments_preview", sa.JSON()))


def downgrade() -> None:
    op.drop_column("approvals", "arguments_preview")
