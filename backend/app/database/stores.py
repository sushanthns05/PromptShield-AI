"""
PostgreSQL versions of the audit log, approval queue and analysis contexts.

They only change where records are kept. Every security rule stays in the parent classes, so both
kinds of storage behave the same. A row is locked while its rules are checked, which keeps an
approval single-use even with several servers.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import logging
import threading
import time
from typing import Any, Iterator, Optional

from sqlalchemy import and_, case, func, insert, select, update
from sqlalchemy.exc import SQLAlchemyError

from backend.app.database.engine import Database, describe_error
from backend.app.database.tables import analysis_contexts, approvals, audit_events
from backend.app.monitoring.event_store import LATENCY_SAMPLE, EventStore, EventTotals, SecurityEvent
from backend.app.policies.analysis_context import AnalysisContext, AnalysisContextStore, ToolIntentBinding
from backend.app.policies.approval_manager import ApprovalManager, ApprovalRequest, ApprovalStatus
from backend.app.policies.tool_registry import ToolRiskLevel, UserRole

logger = logging.getLogger("promptshield.database")

STORAGE = "postgresql"
HEALTH_CACHE_SECONDS = 10


class DatabaseEventStore(EventStore):
    storage = STORAGE

    def __init__(self, database: Database):
        super().__init__()
        self._db = database
        self._health_lock = threading.Lock()
        self._health_checked: Optional[float] = None
        self._health: Optional[int] = None

    def _append(self, event: SecurityEvent) -> None:
        with self._db.transaction() as connection:
            connection.execute(
                insert(audit_events).values(
                    event_id=event.event_id,
                    recorded_at=datetime.fromisoformat(event.timestamp),
                    category=event.category,
                    event_type=event.event_type,
                    decision=event.decision,
                    risk_score=event.risk_score,
                    requester_id=event.requester_id,
                    request_id=event.request_id,
                    latency_ms=event.latency_ms,
                    sensitive_findings=event.sensitive_findings,
                    metadata=event.metadata,
                )
            )
        self._db.clean_up()

    def get_events(
        self,
        limit: int = 50,
        offset: int = 0,
        category: Optional[str] = None,
        event_type: Optional[str] = None,
        decision: Optional[str] = None,
        risk_range: Optional[tuple[int, int]] = None,
    ) -> tuple[list[dict[str, Any]], int]:
        filters = {"category": category, "event_type": event_type, "decision": decision}
        where = [audit_events.c[name] == value.strip().upper() for name, value in filters.items() if value]
        if risk_range:
            where.append(audit_events.c.risk_score.between(*risk_range))
        newest_first = select(audit_events).where(*where).order_by(audit_events.c.id.desc())
        with self._db.transaction() as connection:
            total = connection.scalar(select(func.count()).select_from(audit_events).where(*where))
            rows = connection.execute(newest_first.limit(limit).offset(offset)).mappings().all()
        return [self._to_event(row).to_dict() for row in rows], total

    def _to_event(self, row) -> SecurityEvent:
        return SecurityEvent(
            timestamp=row["recorded_at"].astimezone(timezone.utc).isoformat(),
            session_only=False,
            storage=self.storage,
            **{
                name: row[name]
                for name in (
                    "event_id", "category", "event_type", "decision", "risk_score",
                    "requester_id", "request_id", "latency_ms", "metadata",
                )
            },
        )

    def _totals(self) -> EventTotals:
        events = audit_events.c
        newest = select(events.latency_ms).order_by(events.id.desc()).limit(LATENCY_SAMPLE).subquery()
        median = select(func.percentile_cont(0.5).within_group(newest.c.latency_ms))
        grouped = select(
            events.category, events.decision, func.count(), func.sum(events.sensitive_findings)
        ).group_by(events.category, events.decision)
        with self._db.transaction() as connection:
            rows = connection.execute(grouped).all()
            median_latency = connection.scalar(median)
        return EventTotals(
            decisions={(category, decision): count for category, decision, count, _ in rows},
            sensitive_findings=sum(findings for *_, findings in rows),
            stored=sum(count for _, _, count, _ in rows),
            median_latency_ms=median_latency,
        )

    def stored_events(self) -> Optional[int]:
        """Cached, because the health check has no rate limit."""
        with self._health_lock:
            now = time.monotonic()
            if self._health_checked is not None and now - self._health_checked < HEALTH_CACHE_SECONDS:
                return self._health
            self._health_checked = now
        try:
            with self._db.transaction() as connection:
                self._health = connection.scalar(select(func.count()).select_from(audit_events))
        except SQLAlchemyError as exc:
            logger.error("Database unavailable: %s", describe_error(exc))
            self._health = None
        return self._health


class DatabaseApprovalManager(ApprovalManager):
    storage = STORAGE

    def __init__(self, database: Database, default_ttl_seconds: int = 300):
        super().__init__(default_ttl_seconds)
        self._db = database

    def _add(self, req: ApprovalRequest) -> None:
        with self._db.transaction() as connection:
            connection.execute(
                insert(approvals).values(
                    approval_id=req.approval_id,
                    tool_name=req.tool_name,
                    arguments_hash=req.arguments_hash,
                    requester_id=req.requester_id,
                    requester_role=UserRole(req.requester_role).value,
                    risk_level=ToolRiskLevel(req.risk_level).value,
                    created_at=req.created_at,
                    expires_at=req.expires_at,
                    status=req.status.value,
                    arguments_preview=req.arguments_preview,
                )
            )

    @contextmanager
    def _edit(self, approval_id: str) -> Iterator[Optional[ApprovalRequest]]:
        query = select(approvals).where(approvals.c.approval_id == approval_id).with_for_update()
        with self._db.transaction() as connection:
            row = connection.execute(query).mappings().first()
            if row is None:
                yield None
                return
            req = self._to_request(row)
            before = self._mutable_values(req)
            yield req
            after = self._mutable_values(req)
            if after != before:
                connection.execute(update(approvals).where(approvals.c.approval_id == approval_id).values(after))

    @staticmethod
    def _mutable_values(req: ApprovalRequest) -> dict[str, Any]:
        return {
            "status": req.status.value,
            "decided_by": req.decided_by,
            "decided_at": req.decided_at,
            "decision_reason": req.decision_reason,
            "consumed_at": req.consumed_at,
            "arguments_preview": req.arguments_preview,
        }

    @staticmethod
    def _to_request(row) -> ApprovalRequest:
        values = dict(row)
        for name in ("created_at", "expires_at", "decided_at", "consumed_at"):
            values[name] = values[name] and values[name].astimezone(timezone.utc)
        return ApprovalRequest(
            **{
                **values,
                "arguments": None,
                "requester_role": UserRole(values["requester_role"]),
                "risk_level": ToolRiskLevel(values["risk_level"]),
                "status": ApprovalStatus(values["status"]),
            }
        )

    def _list(self, status: Optional[ApprovalStatus], limit: int, offset: int) -> tuple[list[ApprovalRequest], int]:
        expired = and_(
            approvals.c.status == ApprovalStatus.PENDING.value,
            approvals.c.expires_at < datetime.now(timezone.utc),
        )
        current_status = case((expired, ApprovalStatus.EXPIRED.value), else_=approvals.c.status)
        where = [current_status == status.value] if status else []
        columns = [current_status.label("status") if c.name == "status" else c for c in approvals.c]
        newest_first = select(*columns).where(*where).order_by(approvals.c.created_at.desc(), approvals.c.approval_id)
        with self._db.transaction() as connection:
            total = connection.scalar(select(func.count()).select_from(approvals).where(*where))
            rows = connection.execute(newest_first.limit(limit).offset(offset)).mappings().all()
        return [self._to_request(row) for row in rows], total


class DatabaseAnalysisContextStore(AnalysisContextStore):
    def __init__(self, database: Database, default_ttl_seconds: int = 300):
        super().__init__(default_ttl_seconds)
        self._db = database

    def _add(self, ctx: AnalysisContext) -> None:
        with self._db.transaction() as connection:
            connection.execute(
                insert(analysis_contexts).values(
                    analysis_id=ctx.analysis_id,
                    risk_score=ctx.risk_score,
                    decision=ctx.decision,
                    trust_level=ctx.context_trust_level,
                    created_at=ctx.created_at,
                    expires_at=ctx.expires_at,
                    **self._mutable_values(ctx),
                )
            )

    @contextmanager
    def _edit(self, analysis_id: str) -> Iterator[Optional[AnalysisContext]]:
        key = analysis_contexts.c.analysis_id == analysis_id
        with self._db.transaction() as connection:
            row = connection.execute(select(analysis_contexts).where(key).with_for_update()).mappings().first()
            if row is None:
                yield None
                return
            ctx = self._to_context(row)
            before = self._mutable_values(ctx)
            yield ctx
            after = self._mutable_values(ctx)
            if after != before:
                connection.execute(update(analysis_contexts).where(key).values(after))

    def _discard(self, analysis_id: str) -> None:
        """Expired rows are deleted by the regular clean-up."""

    @staticmethod
    def _mutable_values(ctx: AnalysisContext) -> dict[str, Any]:
        intent = ctx.bound_intent
        return {
            "requester_id": ctx.requester_id,
            "bound_tool": intent.tool_name if intent else None,
            "bound_intent_hash": intent.intent_hash if intent else None,
            "bound_at": intent.bound_at if intent else None,
            "approval_id": intent.approval_id if intent else None,
        }

    @staticmethod
    def _to_context(row) -> AnalysisContext:
        intent = None
        if row["bound_tool"] is not None:
            intent = ToolIntentBinding(
                tool_name=row["bound_tool"],
                canonical_arguments_json=None,
                intent_hash=row["bound_intent_hash"],
                bound_at=row["bound_at"],
                approval_id=row["approval_id"],
            )
        return AnalysisContext(
            analysis_id=row["analysis_id"],
            risk_score=row["risk_score"],
            decision=row["decision"],
            requester_id=row["requester_id"],
            context_trust_level=row["trust_level"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            bound_intent=intent,
        )

    def purge_expired(self) -> int:
        self._db.clean_up()
        return 0
