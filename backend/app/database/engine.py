"""PostgreSQL connection, migrations and clean-up of old records."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
import threading
import time
from typing import Iterator, Optional

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, create_engine, delete, event, func, select, text, update
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import OperationalError, SQLAlchemyError

from backend.app.database.tables import analysis_contexts, approvals, audit_events
from backend.app.privacy.pii_detector import redact_sensitive_data

logger = logging.getLogger("promptshield.database")

URL_ENV = "PROMPTSHIELD_DATABASE_URL"
RETENTION_ENV = "PROMPTSHIELD_RETENTION_DAYS"
DEFAULT_RETENTION_DAYS = 30

# Keeps a flood of requests from filling the disk, which would stop the gateway
MAX_STORED_EVENTS = 100_000
CLEANUP_INTERVAL_SECONDS = 60
STATEMENT_TIMEOUT_MS = 5_000
CONNECT_ATTEMPTS = 3

MIGRATIONS = Path(__file__).parent / "migrations"
MIGRATION_LOCK = 7_203_114  # any constant: it only has to be the same in every process


class DatabaseConfigError(RuntimeError):
    """The database settings are wrong or the database cannot be reached. Never holds the password."""


def describe_error(exc: SQLAlchemyError) -> str:
    """What went wrong, without the statement's values."""
    cause = getattr(exc, "orig", None) or exc
    return redact_sensitive_data(f"{type(cause).__name__}: {cause}".replace("\n", " "))[:300]


def _parse_url(value: str) -> URL:
    try:
        url = make_url(value.strip())
    except (SQLAlchemyError, ValueError):
        url = None
    if url is None or url.drivername not in ("postgres", "postgresql") or not url.host or not url.database:
        raise DatabaseConfigError(f"{URL_ENV} must look like postgresql://USER:PASSWORD@HOST/DATABASE") from None
    return url.set(drivername="postgresql+psycopg")


def _parse_retention(value: str) -> int:
    # isascii: isdigit alone also accepts characters such as "²"
    if not (value.isascii() and value.isdigit() and 1 <= int(value) <= 3650):
        raise DatabaseConfigError(f"{RETENTION_ENV} must be a whole number of days from 1 to 3650")
    return int(value)


class Database:
    def __init__(self, url: str, retention_days: int = DEFAULT_RETENTION_DAYS):
        self.retention_days = retention_days
        self._engine = create_engine(
            _parse_url(url),
            pool_size=5,
            max_overflow=0,
            pool_timeout=5,
            pool_pre_ping=True,  # hosted databases close idle connections
            hide_parameters=True,  # keeps values out of error messages
            connect_args={
                "connect_timeout": 10,
                "prepare_threshold": None,  # connection poolers do not support prepared statements
                "keepalives_idle": 30,
                "keepalives_interval": 10,
                "keepalives_count": 3,
            },
        )
        event.listen(self._engine, "begin", _limit_statement_time)
        self._current = threading.local()
        self._cleanup_lock = threading.Lock()
        self._last_cleanup: Optional[float] = None

    @classmethod
    def from_env(cls, env=os.environ) -> Optional["Database"]:
        """Return None when no database is configured: records are then kept in memory."""
        url = env.get(URL_ENV, "").strip()
        if not url:
            return None
        return cls(url, _parse_retention(env.get(RETENTION_ENV, "").strip() or str(DEFAULT_RETENTION_DAYS)))

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        """Commit on success and roll back on an exception. Inner calls join the outer transaction."""
        outer = getattr(self._current, "connection", None)
        if outer is not None:
            yield outer
            return
        with self._engine.begin() as connection:
            self._current.connection = connection
            try:
                yield connection
            finally:
                self._current.connection = None

    def prepare(self) -> None:
        """Connect and bring the tables up to date."""
        for attempt in range(1, CONNECT_ATTEMPTS + 1):
            try:
                self._migrate()
                break
            except OperationalError as exc:
                logger.warning("Database attempt %d of %d failed: %s", attempt, CONNECT_ATTEMPTS, describe_error(exc))
                if attempt == CONNECT_ATTEMPTS:
                    raise DatabaseConfigError(
                        f"Cannot use the database in {URL_ENV}: {describe_error(exc)}"
                    ) from None
                time.sleep(2)
        self.clean_up()

    def _migrate(self) -> None:
        config = Config()
        config.set_main_option("script_location", str(MIGRATIONS).replace("%", "%%"))
        with self._engine.begin() as connection:
            # Two servers starting together must not both create the tables
            connection.execute(text("SET LOCAL statement_timeout = '60s'"))
            connection.execute(select(func.pg_advisory_xact_lock(MIGRATION_LOCK)))
            config.attributes["connection"] = connection
            command.upgrade(config, "head")

    def clean_up(self) -> None:
        """Delete records past their keeping time, at most once a minute."""
        if getattr(self._current, "connection", None) is not None:
            return  # a failure here must not undo the caller's transaction
        if not self._cleanup_lock.acquire(blocking=False):
            return
        try:
            now = time.monotonic()
            if self._last_cleanup is not None and now - self._last_cleanup < CLEANUP_INTERVAL_SECONDS:
                return
            self._last_cleanup = now
            self._delete_old_records()
        except SQLAlchemyError as exc:
            logger.warning("Could not delete old records: %s", describe_error(exc))
        finally:
            self._cleanup_lock.release()

    def _delete_old_records(self) -> None:
        now = datetime.now(timezone.utc)
        unneeded = (
            select(approvals.c.approval_id)
            .where(approvals.c.expires_at < now, approvals.c.arguments_preview.is_not(None))
            .with_for_update(skip_locked=True)
        )
        with self.transaction() as connection:
            connection.execute(
                update(approvals).where(approvals.c.approval_id.in_(unneeded)).values(arguments_preview=None)
            )
        cutoff = now - timedelta(days=self.retention_days)
        newest = select(func.max(audit_events.c.id)).scalar_subquery()
        for table, key, condition in (
            (analysis_contexts, analysis_contexts.c.analysis_id, analysis_contexts.c.expires_at < now),
            (approvals, approvals.c.approval_id, approvals.c.created_at < cutoff),
            (audit_events, audit_events.c.id, audit_events.c.recorded_at < cutoff),
            (audit_events, audit_events.c.id, audit_events.c.id <= newest - MAX_STORED_EVENTS),
        ):
            # Rows in use elsewhere are left for next time, so two clean-ups cannot block each other
            old = select(key).where(condition).with_for_update(skip_locked=True)
            with self.transaction() as connection:
                connection.execute(delete(table).where(key.in_(old)))

    def close(self) -> None:
        self._engine.dispose()


def _limit_statement_time(connection: Connection) -> None:
    connection.exec_driver_sql(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
