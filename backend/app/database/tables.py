"""
Tables for audit events, approvals and analysis contexts.

No column holds a prompt, a document or a model reply. Tool arguments are kept as a SHA-256 hash,
which is enough to check that they have not changed. While an approval waits for a decision, it also
holds a version of the arguments without secrets, for the reviewer.

After changing a table, add a migration (see docs/DATABASE.md). A test compares the two.
"""

from sqlalchemy import JSON, BigInteger, Column, DateTime, Float, Identity, Index, Integer, MetaData, Table, Text

metadata = MetaData()

audit_events = Table(
    "audit_events",
    metadata,
    Column("id", BigInteger, Identity(always=True), primary_key=True),
    Column("event_id", Text, nullable=False, unique=True),
    Column("recorded_at", DateTime(timezone=True), nullable=False, index=True),
    Column("category", Text, nullable=False),
    Column("event_type", Text, nullable=False),
    Column("decision", Text),
    Column("risk_score", Integer),
    Column("requester_id", Text),
    Column("request_id", Text),
    Column("latency_ms", Float),
    Column("sensitive_findings", Integer, nullable=False),
    Column("metadata", JSON, nullable=False),
    Index("ix_audit_events_category_decision", "category", "decision"),
)

approvals = Table(
    "approvals",
    metadata,
    Column("approval_id", Text, primary_key=True),
    Column("tool_name", Text, nullable=False),
    Column("arguments_hash", Text, nullable=False),
    Column("requester_id", Text, nullable=False),
    Column("requester_role", Text, nullable=False),
    Column("risk_level", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, index=True),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("status", Text, nullable=False),
    Column("decided_by", Text),
    Column("decided_at", DateTime(timezone=True)),
    Column("decision_reason", Text),
    Column("consumed_at", DateTime(timezone=True)),
    Column("arguments_preview", JSON(none_as_null=True)),
)

analysis_contexts = Table(
    "analysis_contexts",
    metadata,
    Column("analysis_id", Text, primary_key=True),
    Column("risk_score", Integer, nullable=False),
    Column("decision", Text, nullable=False),
    Column("requester_id", Text),
    Column("trust_level", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
    Column("bound_tool", Text),
    Column("bound_intent_hash", Text),
    Column("bound_at", DateTime(timezone=True)),
    Column("approval_id", Text),
)
