"""
Protects the gateway from oversized, slow and excessive requests before any other work is done.

Limits are per client address and held in memory, so they apply to one server process and start
afresh when it restarts. They slow down a single abusive client; they do not stop a flood that
comes from many addresses.
"""

import asyncio
from collections import OrderedDict
from dataclasses import dataclass
import ipaddress
import json
import logging
import math
import os
import threading
import time
from typing import Callable, Mapping, Optional

from backend.app.monitoring.request_context import RequestInfo, current_request

logger = logging.getLogger("promptshield.limits")

MAX_BODY_BYTES = 1_048_576
BODY_TIMEOUT_SECONDS = 10
MAX_TRACKED_CLIENTS = 10_000

SCANS_ENV = "PROMPTSHIELD_RATE_LIMIT_SCANS"
REQUESTS_ENV = "PROMPTSHIELD_RATE_LIMIT_REQUESTS"
FAILED_KEYS_ENV = "PROMPTSHIELD_RATE_LIMIT_FAILED_KEYS"
IP_HEADER_ENV = "PROMPTSHIELD_CLIENT_IP_HEADER"

# The endpoints that run the detectors, which cost the most
SCAN_PATHS = {"/api/v1/analyze", "/api/v1/scan-document", "/api/v1/scan-output"}


@dataclass(frozen=True)
class LimitSettings:
    """Requests allowed per minute and client."""

    scans: int = 60
    requests: int = 240
    failed_keys: int = 10
    # Header holding the client address. Only safe if the proxy in front always overwrites it
    ip_header: Optional[str] = None

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "LimitSettings":
        """Invalid values raise, so the gateway does not start with a limit nobody intended."""
        env = os.environ if env is None else env

        def number(name: str, default: int) -> int:
            raw = env.get(name, "").strip()
            if not raw:
                return default
            if not raw.isascii() or not raw.isdigit() or int(raw) < 1:
                raise ValueError(f"{name} must be a whole number of at least 1")
            return int(raw)

        # Render sets RENDER and sits behind Cloudflare, which overwrites this header.
        # X-Forwarded-For is not usable there: Render keeps whatever the caller put in it.
        on_render = env.get("RENDER", "").lower() == "true"
        header = env.get(IP_HEADER_ENV, "").strip().lower() or ("cf-connecting-ip" if on_render else None)
        return cls(
            scans=number(SCANS_ENV, cls.scans),
            requests=number(REQUESTS_ENV, cls.requests),
            failed_keys=number(FAILED_KEYS_ENV, cls.failed_keys),
            ip_header=header,
        )


class RateLimiter:
    """
    A bucket of tokens for each client and kind of request. It refills continuously, so a client
    may use a minute's allowance at once and then continues at the steady rate.
    """

    def __init__(self, settings: Optional[LimitSettings] = None, clock: Callable[[], float] = time.monotonic):
        self.settings = settings or LimitSettings()
        self._clock = clock
        self._buckets: OrderedDict[tuple[str, str], tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def check(self, kind: str, client: str, take: bool = True) -> tuple[int, float]:
        """Return the requests left and, if there were none, the seconds until the next one."""
        limit = getattr(self.settings, kind)
        now = self._clock()
        with self._lock:
            tokens, updated = self._buckets.pop((kind, client), (float(limit), now))
            tokens = min(limit, tokens + (now - updated) * limit / 60)
            wait = 0.0 if tokens >= 1 else (1 - tokens) * 60 / limit
            if take and not wait:
                tokens -= 1
            self._buckets[(kind, client)] = (tokens, now)
            while len(self._buckets) > MAX_TRACKED_CLIENTS:
                self._buckets.popitem(last=False)  # the client seen longest ago
        return int(tokens), wait


def client_address(scope: dict, ip_header: Optional[str]) -> str:
    raw = (scope.get("client") or ("unknown",))[0]
    if ip_header:
        values = [value for name, value in scope["headers"] if name == ip_header.encode()]
        if len(values) == 1:
            raw = values[0].decode("latin-1").strip()
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return "unknown"  # shared by all callers without a usable address
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        # One customer usually controls a whole /64, so count it as one client
        return str(ipaddress.ip_network((address, 64), strict=False))
    return str(address)


class RequestLimitsMiddleware:
    """Gives each request an ID, then applies the rate, size and time limits."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        info = RequestInfo()
        token = current_request.set(info)
        try:
            await self._handle(info, scope, receive, send)
        finally:
            current_request.reset(token)

    async def _handle(self, info, scope, receive, send):
        state = scope["app"].state
        limiter: RateLimiter = state.rate_limiter
        headers = dict(scope["headers"])
        client = client_address(scope, limiter.settings.ip_header)
        extra = [(b"x-request-id", info.request_id.encode())]
        status = None

        async def respond(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message = {**message, "headers": [*message.get("headers", []), *extra]}
            await send(message)

        async def refuse(code: int, detail: str, reason: str):
            # Counted, not stored as an event: a flood must not push real events out of the log
            state.event_store.count_rejection(reason)
            logger.warning("Refused %s %.200r: %s", scope["method"], scope["path"], reason)
            await _send_json(respond, code, detail)

        async def refuse_rate(wait: float, reason: str):
            seconds = math.ceil(wait)
            extra.append((b"retry-after", str(seconds).encode()))
            await refuse(429, f"Too many requests. Try again in {seconds} seconds", reason)

        if scope["path"] != "/health":  # monitoring must keep working under load
            kind = "scans" if scope["path"] in SCAN_PATHS else "requests"
            left, wait = limiter.check(kind, client)
            extra.append((b"x-ratelimit-limit", str(getattr(limiter.settings, kind)).encode()))
            extra.append((b"x-ratelimit-remaining", str(left).encode()))
            if wait:
                return await refuse_rate(wait, "rate_limited")

        has_key = b"authorization" in headers
        if has_key:
            _, wait = limiter.check("failed_keys", client, take=False)
            if wait:
                return await refuse_rate(wait, "rate_limited")

        if scope["method"] not in ("GET", "HEAD", "OPTIONS"):
            length = headers.get(b"content-length", b"0")
            body = None
            if not length.isdigit() or int(length) <= MAX_BODY_BYTES:
                try:
                    async with asyncio.timeout(BODY_TIMEOUT_SECONDS):
                        body = await _read_body(receive)
                except TimeoutError:
                    return await refuse(408, "The request took too long to arrive", "too_slow")
            if body is None:
                return await refuse(413, f"The request is larger than {MAX_BODY_BYTES} bytes", "too_large")
            receive = _replay(body, receive)

        try:
            await self.app(scope, receive, respond)
        except Exception:
            logger.exception("Unhandled error")
            if status is not None:
                raise
            await _send_json(respond, 500, f"Internal error. Request ID: {info.request_id}")
        if has_key and status == 401:
            limiter.check("failed_keys", client)


async def _read_body(receive) -> Optional[bytes]:
    """Read the whole body, or return None as soon as it exceeds the limit."""
    chunks = []
    size = 0
    while True:
        message = await receive()
        if message["type"] != "http.request":  # the client disconnected
            return b"".join(chunks)
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            return None
        chunks.append(chunk)
        if not message.get("more_body"):
            return b"".join(chunks)


def _replay(body: bytes, receive):
    sent = False

    async def replay():
        nonlocal sent
        if sent:
            return await receive()
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return replay


async def _send_json(send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})
