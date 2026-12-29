"""
PromptShield AI — Security Event and Audit Log Service
Thread-safe event store capturing sanitized operational security telemetry.

CRITICAL PRIVACY GUARANTEES:
- Raw prompt text is NEVER stored.
- Raw passwords, API keys, tokens, and PII are NEVER stored.
- Tool invocation arguments and approval payloads are NEVER stored.
- Only redacted tokens, rule IDs, and non-sensitive metadata are kept.

LIMITATION NOTICE:
EventStore keeps events in memory and loses them on restart. With a database configured, the gateway
uses DatabaseEventStore (backend/app/database/stores.py), which builds on this class.
"""

from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from itertools import islice
import logging
from statistics import median
import threading
from typing import Any, Optional
from uuid import uuid4

from backend.app.monitoring.request_context import current_request
from backend.app.privacy.pii_detector import redact_sensitive_data

logger = logging.getLogger("promptshield.event_store")


# Response time is reported over this many of the newest events
LATENCY_SAMPLE = 500

# Conservative allowlist of safe metadata keys
SAFE_METADATA_KEYS = {
    "analysis_id",
    "tool_name",
    "risk_level",
    "rule_findings_count",
    "triggered_rules",
    "sensitive_findings_count",
    "document_id",
    "trust_level",
    "source",
    "requester_role",
    "requires_approval",
    "approval_id",
    "execution_id",
    "reason",
    "error",
    "approver_role",
    "status",
    "format",
    "category",
    "severity",
    "decision",
    "intent_hash",
    "bound_tool",
    "details",
    "metadata",
    "info",
    "items",
    "sub_array",
    "findings",
    "tags",
}

# Forbidden substrings matching sensitive / secret keys in any casing (camelCase, snake_case, etc.)
FORBIDDEN_KEY_FRAGMENTS = (
    "password",
    "secret",
    "token",
    "apikey",
    "api_key",
    "key",
    "auth",
    "credential",
    "prompt",
    "content",
    "argument",
    "arg",
    "command",
    "body",
    "raw",
    "cookie",
    "session",
    "jwt",
    "bearer",
    "private",
)


@dataclass
class SecurityEvent:
    """Sanitized security event record for dashboard analytics and telemetry."""

    event_id: str
    timestamp: str  # ISO 8601 UTC
    category: str   # PROMPT_ANALYSIS, DOCUMENT_SCAN, OUTPUT_SCAN, TOOL_AUTHORIZATION, TOOL_EXECUTION, APPROVAL
    event_type: str # PROMPT_EVALUATED, DOCUMENT_SCANNED, TOOL_AUTHORIZED, TOOL_DENIED, etc.
    decision: Optional[str] = None
    risk_score: Optional[int] = None
    requester_id: Optional[str] = None
    request_id: Optional[str] = None
    latency_ms: Optional[float] = None  # from the arrival of the request to this event
    metadata: dict[str, Any] = field(default_factory=dict)
    session_only: bool = True
    storage: str = "in_memory"

    @property
    def sensitive_findings(self) -> int:
        return int(self.metadata.get("sensitive_findings_count", 0))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EventTotals:
    """What the dashboard overview is calculated from."""

    decisions: dict[tuple[str, Optional[str]], int]  # events per (category, decision)
    sensitive_findings: int
    stored: int
    median_latency_ms: Optional[float]


class EventStore:
    """
    Thread-safe, bounded circular audit log store for security gateway events.
    """

    storage = "in_memory"

    def __init__(self, max_events: int = 10000):
        self.max_events = max_events
        self._events: deque[SecurityEvent] = deque(maxlen=max_events)
        self._lock = threading.RLock()

        # Totals since the start, including events that the bounded log has dropped
        self._decisions: Counter[tuple[str, Optional[str]]] = Counter()
        self._sensitive_findings = 0
        self._rejections: Counter[str] = Counter()

    def count_rejection(self, reason: str) -> None:
        """Count a request that was refused by the size, time or rate limits."""
        with self._lock:
            self._rejections[reason] += 1

    def record_event(
        self,
        category: str,
        event_type: str,
        decision: Optional[str] = None,
        risk_score: Optional[int] = None,
        requester_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> SecurityEvent:
        """
        Record a sanitized operational security event.
        Guarantees that sensitive data fields are stripped before storage.
        """
        now = datetime.now(timezone.utc).isoformat()
        event_id = f"evt-{uuid4().hex}"

        # Sanitize metadata defensively: strip any accidental argument or prompt fields
        safe_meta = self._sanitize_metadata(metadata or {})
        request = current_request.get()

        event = SecurityEvent(
            event_id=event_id,
            timestamp=now,
            category=str(category).upper(),
            event_type=str(event_type).upper(),
            decision=str(decision).upper() if decision else None,
            risk_score=int(risk_score) if risk_score is not None else None,
            requester_id=str(requester_id)[:128] if requester_id else None,
            request_id=request.request_id if request else None,
            latency_ms=request.elapsed_ms() if request else None,
            metadata=safe_meta,
            session_only=self.storage == "in_memory",
            storage=self.storage,
        )
        self._append(event)
        return event

    def _append(self, event: SecurityEvent) -> None:
        with self._lock:
            self._events.append(event)
            self._decisions[event.category, event.decision] += 1
            self._sensitive_findings += event.sensitive_findings

    @classmethod
    def _is_safe_key(cls, key: str) -> bool:
        """Check if a metadata key is safe and not matching any sensitive key fragments."""
        if not isinstance(key, str):
            return False
        k_lower = key.strip().lower()
        for frag in FORBIDDEN_KEY_FRAGMENTS:
            if frag in k_lower:
                return False
        norm = k_lower.replace("_", "")
        safe_norms = {sk.replace("_", "") for sk in SAFE_METADATA_KEYS}
        return norm in safe_norms

    @classmethod
    def _sanitize_value(cls, val: Any, max_depth: int = 5) -> Any:
        """Recursively sanitize metadata values to prevent sensitive data leakage."""
        if max_depth <= 0:
            return None

        if isinstance(val, bool):
            return val

        if isinstance(val, (int, float)):
            return val

        if isinstance(val, str):
            # Redact before shortening: a secret cut in half would no longer be recognised
            return redact_sensitive_data(val[:10_000])[:120]

        if isinstance(val, (list, tuple)):
            clean_list = []
            for item in val[:20]:
                cleaned_item = cls._sanitize_value(item, max_depth=max_depth - 1)
                if cleaned_item is not None:
                    clean_list.append(cleaned_item)
            return clean_list

        if isinstance(val, dict):
            clean_dict = {}
            for k, v in val.items():
                if not cls._is_safe_key(str(k)):
                    continue
                cleaned_val = cls._sanitize_value(v, max_depth=max_depth - 1)
                if cleaned_val is not None:
                    clean_dict[str(k)] = cleaned_val
            return clean_dict

        # Unsupported or dangerous object types are safely discarded
        return None

    @classmethod
    def _sanitize_metadata(cls, meta: dict[str, Any]) -> dict[str, Any]:
        """
        Deep recursive metadata sanitizer applying conservative allowlisting,
        forbidden-fragment rejection (camelCase/snake_case), string length limits,
        and embedded secret redaction at all depths.
        """
        if not isinstance(meta, dict):
            return {}
        cleaned = cls._sanitize_value(meta, max_depth=5)
        return cleaned if isinstance(cleaned, dict) else {}

    def get_events(
        self,
        limit: int = 50,
        offset: int = 0,
        category: Optional[str] = None,
        event_type: Optional[str] = None,
        decision: Optional[str] = None,
        risk_range: Optional[tuple[int, int]] = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """
        Retrieve paginated, filtered security events in reverse chronological order.
        """
        with self._lock:
            # Copy snapshot of events
            filtered = list(self._events)

        if category:
            cat_norm = category.strip().upper()
            filtered = [e for e in filtered if e.category == cat_norm]
        if event_type:
            et_norm = event_type.strip().upper()
            filtered = [e for e in filtered if e.event_type == et_norm]
        if decision:
            dec_norm = decision.strip().upper()
            filtered = [e for e in filtered if e.decision == dec_norm]

        if risk_range:
            lowest, highest = risk_range
            filtered = [e for e in filtered if e.risk_score is not None and lowest <= e.risk_score <= highest]

        total = len(filtered)
        # Reverse chronological ordering (newest first)
        reversed_events = list(reversed(filtered))
        paginated = reversed_events[offset : offset + limit]

        return [e.to_dict() for e in paginated], total

    def _totals(self) -> EventTotals:
        with self._lock:
            newest = islice(reversed(self._events), LATENCY_SAMPLE)
            latencies = [e.latency_ms for e in newest if e.latency_ms is not None]
            return EventTotals(
                decisions=dict(self._decisions),
                sensitive_findings=self._sensitive_findings,
                stored=len(self._events),
                median_latency_ms=median(latencies) if latencies else None,
            )

    def stored_events(self) -> Optional[int]:
        """Number of stored events, or None if the storage cannot be reached."""
        with self._lock:
            return len(self._events)

    def get_overview_statistics(self, pending_approvals_count: int = 0) -> dict[str, Any]:
        """
        Return real aggregated statistics for the dashboard overview.
        """
        totals = self._totals()

        def count(category: str, decision: Optional[str] = None) -> int:
            return sum(
                n for (c, d), n in totals.decisions.items() if c == category and decision in (None, d)
            )

        return {
            "total_analyzed_prompts": count("PROMPT_ANALYSIS"),
            "allow_decisions": count("PROMPT_ANALYSIS", "ALLOW"),
            "sanitize_decisions": count("PROMPT_ANALYSIS", "SANITIZE"),
            "review_decisions": count("PROMPT_ANALYSIS", "REVIEW"),
            "block_decisions": count("PROMPT_ANALYSIS", "BLOCK"),
            "documents_scanned": count("DOCUMENT_SCAN"),
            "outputs_scanned": count("OUTPUT_SCAN"),
            "tool_authorization_requests": count("TOOL_AUTHORIZATION"),
            "tool_deny_decisions": count("TOOL_AUTHORIZATION", "DENY"),
            "tool_require_approval_decisions": count("TOOL_AUTHORIZATION", "REQUIRE_APPROVAL"),
            "tool_execution_attempts": count("TOOL_EXECUTION"),
            "tools_executed": count("TOOL_EXECUTION", "SUCCESS"),
            "pending_approvals": pending_approvals_count,
            "privacy_findings": totals.sensitive_findings,
            "recent_security_event_count": totals.stored,
            "median_latency_ms": None if totals.median_latency_ms is None else round(totals.median_latency_ms, 1),
            "rejected_requests": sum(self._rejections.values()),
            "storage": self.storage,
            "session_only": self.storage == "in_memory",
        }

    def clear(self) -> None:
        """Clear all events and reset counters (used in testing)."""
        with self._lock:
            self._events.clear()
            self._decisions.clear()
            self._sensitive_findings = 0
            self._rejections.clear()
