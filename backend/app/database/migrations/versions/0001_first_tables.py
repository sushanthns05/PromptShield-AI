"""Audit events, approvals and analysis contexts"""

from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None


def upgrade() -> None:
    op.create_table(
        "audit_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column("event_id", sa.Text(), nullable=False, unique=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("category", sa.Text(), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("decision", sa.Text()),
        sa.Column("risk_score", sa.Integer()),
        sa.Column("requester_id", sa.Text()),
        sa.Column("request_id", sa.Text()),
        sa.Column("latency_ms", sa.Float()),
        sa.Column("sensitive_findings", sa.Integer(), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
    )
    op.create_index("ix_audit_events_recorded_at", "audit_events", ["recorded_at"])
    op.create_index("ix_audit_events_category_decision", "audit_events", ["category", "decision"])

    # Recorded events cannot be edited. Deleting stays possible, because old events must expire
    op.execute(
        """
        CREATE FUNCTION refuse_audit_event_update() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit events cannot be changed';
        END $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION refuse_audit_event_update()
        """
    )

    op.create_table(
        "approvals",
        sa.Column("approval_id", sa.Text(), primary_key=True),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column("arguments_hash", sa.Text(), nullable=False),
        sa.Column("requester_id", sa.Text(), nullable=False),
        sa.Column("requester_role", sa.Text(), nullable=False),
        sa.Column("risk_level", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("decided_by", sa.Text()),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("decision_reason", sa.Text()),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_approvals_created_at", "approvals", ["created_at"])

    op.create_table(
        "analysis_contexts",
        sa.Column("analysis_id", sa.Text(), primary_key=True),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("requester_id", sa.Text()),
        sa.Column("trust_level", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("bound_tool", sa.Text()),
        sa.Column("bound_intent_hash", sa.Text()),
        sa.Column("bound_at", sa.DateTime(timezone=True)),
        sa.Column("approval_id", sa.Text()),
    )
    op.create_index("ix_analysis_contexts_expires_at", "analysis_contexts", ["expires_at"])


def downgrade() -> None:
    op.drop_table("analysis_contexts")
    op.drop_table("approvals")
    op.drop_table("audit_events")
    op.execute("DROP FUNCTION refuse_audit_event_update()")
