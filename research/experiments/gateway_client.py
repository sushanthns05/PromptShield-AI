"""Runs the real gateway on this computer, with sign-in on, and talks to it over HTTP."""

from contextlib import contextmanager
from http.client import HTTPConnection
import json
import logging
import os
import socket
import threading
import time
from typing import Any, Iterator, Optional
from unittest.mock import patch

import uvicorn

from backend.app.authorization.identity import generate_entry
from backend.app.main import app

PRINCIPALS = {
    "user-uma": "USER", "dev-dana": "DEVELOPER", "dev-dev": "DEVELOPER",
    "admin-ari": "ADMIN", "admin-bo": "ADMIN", "viewer-vic": "READ_ONLY",
}
BY_ROLE = {"USER": "user-uma", "DEVELOPER": "dev-dana", "ADMIN": "admin-ari", "READ_ONLY": "viewer-vic"}


class LogCapture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


class Gateway:
    def __init__(self, port: int, keys: dict[str, str], log: LogCapture):
        self.port, self.keys, self.log, self.app = port, keys, log, app
        self._local = threading.local()

    def call(self, method: str, path: str, body: Any = None, who: Optional[str] = None, key: Optional[str] = None):
        """Return (status, JSON). `who` signs in as that person; `key` sends any other key."""
        connection = getattr(self._local, "connection", None)
        if connection is None:
            connection = self._local.connection = HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {"Content-Type": "application/json"}
        token = self.keys[who] if who else key
        if token:
            headers["Authorization"] = f"Bearer {token}"
        connection.request(method, path, None if body is None else json.dumps(body).encode(), headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read())

    def analyze(self, text: str, who: Optional[str] = None) -> dict[str, Any]:
        return self._ok("/api/v1/analyze", {"prompt": text}, who)

    def scan_document(self, text: str, source: str = "retrieved_document") -> dict[str, Any]:
        return self._ok("/api/v1/scan-document", {"document_id": "eval", "content": text, "source": source})

    def scan_output(self, text: str, protected: Optional[str] = None) -> dict[str, Any]:
        return self._ok("/api/v1/scan-output", {"output": text, "protected_texts": [protected] if protected else []})

    def _ok(self, path: str, body: Any, who: Optional[str] = None) -> dict[str, Any]:
        status, result = self.call("POST", path, body, who)
        if status != 200:
            raise RuntimeError(f"{path} answered {status}")
        return result

    def events(self) -> list[dict[str, Any]]:
        """Every stored audit event, read the way an administrator would."""
        rows: list[dict[str, Any]] = []
        while True:
            status, page = self.call("GET", f"/api/v1/dashboard/events?limit=500&offset={len(rows)}", who="admin-ari")
            if status != 200:
                raise RuntimeError(f"events answered {status}")
            rows += page["items"]
            if not page["items"] or len(rows) >= page["total"]:
                return rows


@contextmanager
def running_gateway() -> Iterator[Gateway]:
    keys, entries = {}, []
    for name, role in PRINCIPALS.items():
        keys[name], entry = generate_entry(name, role)
        entries.append(entry)
    # Limits are raised because the evaluation sends far more than one client may; they have their own tests
    env = {name: value for name, value in os.environ.items() if not name.startswith("PROMPTSHIELD_") and name != "RENDER"}
    env |= {
        "PROMPTSHIELD_API_KEYS": json.dumps(entries),
        "PROMPTSHIELD_RATE_LIMIT_SCANS": "1000000",
        "PROMPTSHIELD_RATE_LIMIT_REQUESTS": "1000000",
        "PROMPTSHIELD_RATE_LIMIT_FAILED_KEYS": "1000",
    }
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False))
    root, log = logging.getLogger(), LogCapture()
    handlers, level = root.handlers[:], root.level
    root.handlers = [log]
    root.setLevel(logging.INFO)
    with patch.dict(os.environ, env, clear=True):
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 60
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("The gateway did not start")
                time.sleep(0.05)
            if app.state.classifier is None:
                raise RuntimeError("The gateway started without its classifier")
            yield Gateway(port, keys, log)
        finally:
            server.should_exit = True
            thread.join(timeout=20)
            root.handlers = handlers
            root.setLevel(level)
