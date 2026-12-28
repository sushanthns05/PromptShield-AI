from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import logging
import threading
from typing import Any, Iterator, Optional
from uuid import uuid4

from backend.app.policies.argument_preview import describe_arguments
from backend.app.policies.canonicalization import hash_arguments, validate_ttl
from backend.app.policies.tool_registry import ToolRiskLevel, UserRole
from backend.app.privacy.pii_detector import redact_sensitive_data

logger = logging.getLogger("promptshield.approval_manager")

MAX_APPROVALS = 1_000


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


@dataclass
class ApprovalRequest:
    """
    Cryptographically tracked human approval record.
    Binds the approval to exact tool, arguments hash, requester, and risk parameters.
    """

    approval_id: str
    tool_name: str
    arguments: Optional[dict[str, Any]]  # None when read from the database, which keeps only the hash
    arguments_hash: str
    requester_id: str
    requester_role: UserRole
    risk_level: ToolRiskLevel
    created_at: datetime
    expires_at: datetime
    status: ApprovalStatus = ApprovalStatus.PENDING
    decided_by: Optional[str] = None
    decided_at: Optional[datetime] = None
    decision_reason: Optional[str] = None
    consumed_at: Optional[datetime] = None
    # Cleaned for the reviewer, and deleted once the request is decided or has expired
    arguments_preview: Optional[dict[str, Any]] = None

    @property
    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) > self.expires_at

    def to_dict(self, include_preview: bool = False) -> dict[str, Any]:
        waiting = self.status == ApprovalStatus.PENDING and not self.is_expired
        return {
            "approval_id": self.approval_id,
            "tool_name": self.tool_name,
            "requester_id": self.requester_id,
            "requester_role": getattr(self.requester_role, "value", str(self.requester_role)),
            "risk_level": getattr(self.risk_level, "value", str(self.risk_level)),
            "status": getattr(self.status, "value", str(self.status)),
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "decided_by": self.decided_by,
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
            "decision_reason": self.decision_reason,
            "consumed_at": self.consumed_at.isoformat() if self.consumed_at else None,
            "arguments_preview": self.arguments_preview if include_preview and waiting else None,
        }


_DEFAULT_TTL = object()


def _clean_reason(reason: Optional[str]) -> Optional[str]:
    """Reviewers type this freely, so it can contain anything."""
    return redact_sensitive_data(reason.replace("\0", "")) if reason else None


class ApprovalManager:
    """
    Thread-safe in-memory human approval management workflow.

    LIMITATION NOTICE: This class keeps approval requests in memory and loses them on restart.
    With a database configured, the gateway uses DatabaseApprovalManager
    (backend/app/database/stores.py), which replaces only the storage methods.
    """

    storage = "in_memory"

    def __init__(self, default_ttl_seconds: int = 300):
        self.default_ttl_seconds = validate_ttl(default_ttl_seconds, "default_ttl_seconds")
        self._approvals: dict[str, ApprovalRequest] = {}
        self._lock = threading.RLock()

    def _add(self, req: ApprovalRequest) -> None:
        with self._lock:
            if len(self._approvals) >= MAX_APPROVALS:
                # Drop the oldest finished request, or the oldest of all. Using it then fails
                finished = (k for k, r in self._approvals.items() if r.status != ApprovalStatus.PENDING or r.is_expired)
                del self._approvals[next(finished, next(iter(self._approvals)))]
            self._approvals[req.approval_id] = req

    @contextmanager
    def _edit(self, approval_id: str) -> Iterator[Optional[ApprovalRequest]]:
        """Give one caller at a time the stored request. Changes made to it are kept."""
        with self._lock:
            yield self._approvals.get(approval_id)

    @contextmanager
    def _open(self, approval_id: str) -> Iterator[Optional[ApprovalRequest]]:
        with self._edit(approval_id) as req:
            if req and req.status == ApprovalStatus.PENDING and req.is_expired:
                req.status = ApprovalStatus.EXPIRED
                req.arguments_preview = None
            yield req

    def _snapshot(self, req: Optional[ApprovalRequest]) -> Optional[ApprovalRequest]:
        """Return a defensive, deep-copied snapshot of an ApprovalRequest record."""
        if req is None:
            return None
        return ApprovalRequest(
            approval_id=req.approval_id,
            tool_name=req.tool_name,
            arguments=deepcopy(req.arguments),
            arguments_hash=req.arguments_hash,
            requester_id=req.requester_id,
            requester_role=req.requester_role,
            risk_level=req.risk_level,
            created_at=req.created_at,
            expires_at=req.expires_at,
            status=req.status,
            decided_by=req.decided_by,
            decided_at=req.decided_at,
            decision_reason=req.decision_reason,
            consumed_at=req.consumed_at,
            arguments_preview=deepcopy(req.arguments_preview),
        )

    def create_request(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        requester_id: str,
        requester_role: UserRole,
        risk_level: ToolRiskLevel,
        ttl_seconds: Any = _DEFAULT_TTL,
    ) -> ApprovalRequest:
        ttl = self.default_ttl_seconds if ttl_seconds is _DEFAULT_TTL else validate_ttl(ttl_seconds, "ttl_seconds")

        # Also validates the argument structure before queuing
        arguments_hash = hash_arguments(arguments)

        now = datetime.now(timezone.utc)
        expires_at = datetime.fromtimestamp(now.timestamp() + ttl, tz=timezone.utc)

        approval_id = f"appr-{uuid4().hex[:12]}"
        req = ApprovalRequest(
            approval_id=approval_id,
            tool_name=tool_name,
            arguments=deepcopy(arguments),
            arguments_hash=arguments_hash,
            requester_id=requester_id,
            requester_role=requester_role,
            risk_level=risk_level,
            created_at=now,
            expires_at=expires_at,
            status=ApprovalStatus.PENDING,
            arguments_preview=describe_arguments(arguments),
        )
        self._add(req)

        logger.info(
            "Created approval request: %s for tool '%s' by requester '%s' (expires in %ds)",
            approval_id,
            tool_name,
            requester_id,
            ttl,
        )
        return self._snapshot(req)

    def get_request(self, approval_id: str) -> Optional[ApprovalRequest]:
        """Return a defensive deep-copied snapshot of an approval request."""
        with self._open(approval_id) as req:
            return self._snapshot(req)

    def approve(
        self,
        approval_id: str,
        approver_id: str,
        approver_role: UserRole,
        reason: Optional[str] = None,
    ) -> ApprovalRequest:
        with self._open(approval_id) as req:
            if not req:
                raise KeyError(f"Approval request '{approval_id}' not found")

            if req.is_expired or req.status == ApprovalStatus.EXPIRED:
                req.status = ApprovalStatus.EXPIRED
                raise ValueError("Cannot approve: approval request has expired")

            if req.status != ApprovalStatus.PENDING:
                raise ValueError(f"Cannot approve: request is already {req.status.value}")

            # Approver authorization: Only ADMIN can approve high/critical risk tools
            if req.risk_level in (ToolRiskLevel.HIGH, ToolRiskLevel.CRITICAL) and approver_role != UserRole.ADMIN:
                raise PermissionError("Only users with role ADMIN can approve high/critical risk tools")

            # Separation of duties: Requester cannot self-approve privileged operations
            if req.requester_id == approver_id:
                raise PermissionError("Separation of duties violation: Requester cannot self-approve tool action")

            now = datetime.now(timezone.utc)
            req.status = ApprovalStatus.APPROVED
            req.arguments_preview = None
            req.decided_by = approver_id
            req.decided_at = now
            req.decision_reason = _clean_reason(reason) or "Approved by authorized reviewer"

            logger.info("Approval '%s' APPROVED by '%s' (%s)", approval_id, approver_id, approver_role.value)
            return self._snapshot(req)

    def reject(
        self,
        approval_id: str,
        approver_id: str,
        approver_role: UserRole,
        reason: Optional[str] = None,
    ) -> ApprovalRequest:
        with self._open(approval_id) as req:
            if not req:
                raise KeyError(f"Approval request '{approval_id}' not found")

            if req.is_expired or req.status == ApprovalStatus.EXPIRED:
                req.status = ApprovalStatus.EXPIRED
                raise ValueError("Cannot reject: approval request has expired")

            if req.status != ApprovalStatus.PENDING:
                raise ValueError(f"Cannot reject: request is already {req.status.value}")

            now = datetime.now(timezone.utc)
            req.status = ApprovalStatus.REJECTED
            req.arguments_preview = None
            req.decided_by = approver_id
            req.decided_at = now
            req.decision_reason = _clean_reason(reason) or "Rejected by authorized reviewer"

            logger.info("Approval '%s' REJECTED by '%s' (%s)", approval_id, approver_id, approver_role.value)
            return self._snapshot(req)

    def consume(
        self,
        approval_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        requester_id: Optional[str] = None,
    ) -> bool:
        """
        Thread-safe atomic consumption of a valid approval token for a single execution.
        Enforces strict parameter and requester binding to prevent approval replay,
        token hijacking, or argument tampering.
        """
        with self._open(approval_id) as req:
            if not req:
                raise KeyError(f"Approval request '{approval_id}' not found")

            if req.status == ApprovalStatus.CONSUMED:
                raise ValueError(f"Approval token '{approval_id}' has already been consumed (replay attack prevention)")

            if req.is_expired or req.status == ApprovalStatus.EXPIRED:
                req.status = ApprovalStatus.EXPIRED
                raise ValueError(f"Approval token '{approval_id}' has expired")

            if req.status != ApprovalStatus.APPROVED:
                raise ValueError(f"Approval token '{approval_id}' is not in APPROVED state (current: {req.status.value})")

            # Verify requester binding (prevent token hijacking)
            if requester_id is not None and req.requester_id != requester_id:
                raise ValueError(
                    f"Approval token '{approval_id}' is bound to requester '{req.requester_id}', not '{requester_id}'"
                )

            # Verify tool binding
            if req.tool_name != tool_name:
                raise ValueError(f"Approval token bound to '{req.tool_name}', not requested tool '{tool_name}'")

            # Verify argument binding using canonical representation
            if req.arguments_hash != hash_arguments(arguments):
                raise ValueError("Approval token argument mismatch: arguments have been modified since approval")

            # Atomic transition to CONSUMED
            req.status = ApprovalStatus.CONSUMED
            req.consumed_at = datetime.now(timezone.utc)
            logger.info("Approval token '%s' successfully consumed for tool '%s'", approval_id, tool_name)
            return True

    def list_requests(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        include_preview: bool = False,
    ) -> tuple[list[dict[str, Any]], int]:
        """
        Thread-safe paginated list of approval requests for administrative dashboard monitoring.

        Raw arguments are never returned. With `include_preview`, requests that wait for a decision
        carry the cleaned version made by describe_arguments. Use it only for a verified administrator.
        """
        status_filter: Optional[ApprovalStatus] = None
        if status:
            try:
                status_filter = ApprovalStatus(status.strip().upper())
            except ValueError:
                return [], 0

        requests, total = self._list(status_filter, limit, offset)
        return [r.to_dict(include_preview) for r in requests], total

    def _list(self, status: Optional[ApprovalStatus], limit: int, offset: int) -> tuple[list[ApprovalRequest], int]:
        """One page of requests, newest first, and the total number that match."""
        with self._lock:
            for req in self._approvals.values():
                if req.status == ApprovalStatus.PENDING and req.is_expired:
                    req.status = ApprovalStatus.EXPIRED
                    req.arguments_preview = None

            found = [r for r in self._approvals.values() if status in (None, r.status)]
            found.sort(key=lambda r: r.created_at, reverse=True)
            return [self._snapshot(r) for r in found[offset : offset + limit]], len(found)

    def count_pending(self) -> int:
        """Return the count of active, unexpired pending approvals."""
        return self._list(ApprovalStatus.PENDING, limit=0, offset=0)[1]
