"""The request being handled, so that logs and audit events can be traced back to it."""

from contextvars import ContextVar
from dataclasses import dataclass, field
import logging
import time
from typing import Optional
from uuid import uuid4


@dataclass(frozen=True)
class RequestInfo:
    # Always generated here: an ID chosen by the caller could imitate another request
    request_id: str = field(default_factory=lambda: f"req-{uuid4().hex}")
    started: float = field(default_factory=time.perf_counter)

    def elapsed_ms(self) -> float:
        return round((time.perf_counter() - self.started) * 1000, 1)


current_request: ContextVar[Optional[RequestInfo]] = ContextVar("current_request", default=None)


class RequestIdFilter(logging.Filter):
    """Adds `request_id` to every log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        info = current_request.get()
        record.request_id = info.request_id if info else "-"
        return True
