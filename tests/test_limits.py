"""Size, time and rate limits, request IDs, and bounded storage."""

import asyncio
import json
import logging

import pytest

from backend.app.api import limits
from backend.app.api.limits import LimitSettings, RateLimiter, client_address
from backend.app.authorization.identity import AuthMode, IdentityProvider, Principal, hash_key
from backend.app.main import app, lifespan
from backend.app.monitoring.event_store import EventStore
from backend.app.monitoring.request_context import RequestIdFilter
from backend.app.policies import analysis_context, approval_manager
from backend.app.policies.analysis_context import AnalysisContextStore
from backend.app.policies.approval_manager import ApprovalManager
from backend.app.policies.tool_registry import ToolRiskLevel, UserRole

KEY = "psk_" + "k" * 43  # made up


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture(autouse=True)
def gateway():
    async def start():
        async with lifespan(app):
            pass

    asyncio.run(start())
    app.state.identity_provider = IdentityProvider(AuthMode.DEVELOPMENT)
    yield
    app.state.identity_provider = IdentityProvider(AuthMode.DEVELOPMENT)


def use_limits(clock=None, **settings):
    app.state.rate_limiter = RateLimiter(LimitSettings(**settings), **({"clock": clock} if clock else {}))


def call(method, path, body=b"", headers=None, client="203.0.113.5", chunks=None):
    """Send one request. `chunks` streams the body without announcing its length."""
    parts = list(chunks) if chunks is not None else [body]
    sent = []
    consumed = 0

    async def receive():
        nonlocal consumed
        part = parts[consumed]
        consumed += 1
        if part is None:
            await asyncio.sleep(60)
        return {"type": "http.request", "body": part, "more_body": consumed < len(parts)}

    async def send(message):
        sent.append(message)

    all_headers = [(b"content-type", b"application/json")]
    if chunks is None:
        all_headers.append((b"content-length", str(len(body)).encode()))
    path, _, query = path.partition("?")
    all_headers += [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
        "path": path, "raw_path": path.encode(), "query_string": query.encode(), "headers": all_headers,
        "client": (client, 1), "server": ("testserver", 80), "app": app,
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    data = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    response_headers = {k.decode().lower(): v.decode() for k, v in start["headers"]}
    return start["status"], json.loads(data) if data else None, response_headers, consumed


def post(path, payload, **kwargs):
    return call("POST", path, json.dumps(payload).encode(), **kwargs)


# --- Rate limits ---


def test_scans_are_limited_and_allowed_again_later(clock):
    use_limits(clock, scans=2)
    statuses = [post("/api/v1/analyze", {"prompt": "Hi"})[0] for _ in range(3)]
    assert statuses == [200, 200, 429]
    status, body, headers, _ = post("/api/v1/scan-output", {"output": "Hi"})  # the scans share one allowance
    assert (status, headers["retry-after"]) == (429, "30")
    assert "30 seconds" in body["detail"]
    clock.now += 30
    assert post("/api/v1/analyze", {"prompt": "Hi"})[0] == 200


def test_limits_are_separate_for_clients_and_kinds(clock):
    use_limits(clock, scans=1)
    assert post("/api/v1/analyze", {"prompt": "Hi"})[0] == 200
    assert post("/api/v1/analyze", {"prompt": "Hi"})[0] == 429
    assert post("/api/v1/analyze", {"prompt": "Hi"}, client="203.0.113.6")[0] == 200
    assert call("GET", "/api/v1/dashboard/overview")[0] == 200


def test_health_is_never_limited(clock):
    use_limits(clock, requests=1)
    assert [call("GET", "/health")[0] for _ in range(5)] == [200] * 5


def test_invented_paths_count_too(clock):
    use_limits(clock, requests=2)
    assert [call("GET", f"/no/{i}")[0] for i in range(3)] == [404, 404, 429]


def test_key_guessing_is_limited(clock):
    use_limits(clock, failed_keys=3)
    principal = Principal(id="ari", role=UserRole.ADMIN)
    app.state.identity_provider = IdentityProvider(AuthMode.REQUIRED, {hash_key(KEY): principal})

    def whoami(key, client="203.0.113.5"):
        return call("GET", "/api/v1/auth/whoami", headers={"Authorization": f"Bearer {key}"}, client=client)[0]

    assert [whoami(KEY) for _ in range(6)] == [200] * 6  # a correct key costs nothing
    assert [whoami(f"guess-{i}") for i in range(4)] == [401, 401, 401, 429]
    assert whoami(KEY) == 429  # a correct guess is not confirmed either
    assert whoami(KEY, client="203.0.113.6") == 200
    clock.now += 60
    assert whoami(KEY) == 200


def test_tracked_clients_are_bounded(monkeypatch, clock):
    monkeypatch.setattr(limits, "MAX_TRACKED_CLIENTS", 100)
    limiter = RateLimiter(LimitSettings(scans=1), clock=clock)
    for i in range(500):
        limiter.check("scans", str(i))
    assert len(limiter._buckets) == 100


# --- Client address ---


def address(client="10.0.0.1", ip_header=None, headers=()):
    scope = {"client": (client, 1), "headers": [(k.encode(), v.encode()) for k, v in headers]}
    return client_address(scope, ip_header)


def test_forwarding_headers_are_ignored_unless_configured():
    spoofed = [("x-forwarded-for", "1.2.3.4"), ("cf-connecting-ip", "1.2.3.4"), ("x-real-ip", "1.2.3.4")]
    assert address(headers=spoofed) == "10.0.0.1"


def test_configured_header_is_used_and_x_forwarded_for_is_not():
    headers = [("x-forwarded-for", "1.2.3.4"), ("cf-connecting-ip", "198.51.100.7")]
    assert address(ip_header="cf-connecting-ip", headers=headers) == "198.51.100.7"


@pytest.mark.parametrize(
    "headers",
    [[], [("cf-connecting-ip", "1.1.1.1"), ("cf-connecting-ip", "2.2.2.2")]],
    ids=["missing", "repeated"],
)
def test_unclear_header_falls_back_to_the_connection(headers):
    assert address(ip_header="cf-connecting-ip", headers=headers) == "10.0.0.1"


def test_unusable_addresses_share_one_allowance():
    assert address(ip_header="h", headers=[("h", "random-1")]) == address(ip_header="h", headers=[("h", "random-2")])


def test_ipv6_customers_cannot_rotate_addresses():
    assert address("2001:db8:1:2::1") == address("2001:db8:1:2:ffff::9") != address("2001:db8:1:3::1")
    assert address("::ffff:203.0.113.5") == "203.0.113.5"


# --- Settings ---


def test_settings_from_environment():
    assert LimitSettings.from_env({}) == LimitSettings()
    assert LimitSettings.from_env({"RENDER": "true"}).ip_header == "cf-connecting-ip"
    custom = {"PROMPTSHIELD_RATE_LIMIT_SCANS": "5", "PROMPTSHIELD_CLIENT_IP_HEADER": "X-Real-IP", "RENDER": "true"}
    assert LimitSettings.from_env(custom) == LimitSettings(scans=5, ip_header="x-real-ip")


@pytest.mark.parametrize("value", ["0", "-1", "many", "1.5", "²"])
def test_invalid_limit_is_rejected(value):
    with pytest.raises(ValueError, match="PROMPTSHIELD_RATE_LIMIT_SCANS"):
        LimitSettings.from_env({"PROMPTSHIELD_RATE_LIMIT_SCANS": value})


# --- Size and time ---


def test_announced_oversize_body_is_refused_without_reading_it():
    status, _, _, consumed = call("POST", "/api/v1/analyze", b"x" * (limits.MAX_BODY_BYTES + 1))
    assert (status, consumed) == (413, 0)


def test_unannounced_oversize_body_is_refused_early():
    status, _, _, consumed = call("POST", "/api/v1/analyze", chunks=[b"x" * 400_000] * 20)
    assert (status, consumed) == (413, 3)


def test_understated_length_does_not_help():
    status, *_ = call("POST", "/api/v1/analyze", chunks=[b"x" * 400_000] * 20, headers={"Content-Length": "5"})
    assert status == 413


def test_split_body_is_put_back_together():
    status, body, *_ = call("POST", "/api/v1/analyze", chunks=[b'{"prompt": "Exp', b"lain ", b'HTTPS"}'])
    assert (status, body["decision"]) == (200, "ALLOW")


def test_slow_body_is_abandoned(monkeypatch):
    monkeypatch.setattr(limits, "BODY_TIMEOUT_SECONDS", 0.05)
    assert call("POST", "/api/v1/analyze", chunks=[b'{"prompt"', None])[0] == 408


TOOL = {"tool_name": "get_weather", "arguments": {}, "requester_id": "a", "analysis_id": "b"}


@pytest.mark.parametrize(
    "path, payload",
    [
        ("/api/v1/analyze", {"prompt": "x" * 100_001}),
        ("/api/v1/analyze", {"prompt": "Hi", "requester_id": "x" * 129}),
        ("/api/v1/analyze", {"prompt": "Hi", "requester_id": "ari\n2026 [INFO] forged log line"}),
        ("/api/v1/scan-document", {"document_id": "d", "content": "x" * 100_001}),
        ("/api/v1/scan-document", {"document_id": "x" * 129, "content": "Hi"}),
        ("/api/v1/tools/authorize", {**TOOL, "arguments": {"location": "x" * 20_001}}),
        ("/api/v1/tools/execute", {**TOOL, "tool_name": "x" * 129}),
        ("/api/v1/tools/approvals/a/decision", {"decision": "REJECT", "approver_id": "x" * 129, "approver_role": "ADMIN"}),
    ],
)
def test_overlong_fields_are_refused(path, payload):
    assert post(path, payload)[0] == 422


def test_longest_prompt_is_accepted():
    assert post("/api/v1/analyze", {"prompt": "word " * 20_000})[0] == 200


# --- Request IDs, events and errors ---


def test_response_event_and_log_share_a_server_generated_id(caplog):
    caplog.handler.addFilter(RequestIdFilter())
    with caplog.at_level(logging.INFO):
        _, _, headers, _ = post("/api/v1/analyze", {"prompt": "Hi"}, headers={"X-Request-ID": "chosen-by-caller"})
    request_id = headers["x-request-id"]
    assert request_id.startswith("req-")
    [event], _ = app.state.event_store.get_events(limit=1)
    assert event["request_id"] == request_id
    assert event["latency_ms"] > 0
    [record] = [r for r in caplog.records if r.getMessage().startswith("Prompt analyzed")]
    assert record.request_id == request_id


def test_refusals_are_counted_but_do_not_fill_the_event_log(clock):
    use_limits(clock, scans=1)
    for _ in range(4):
        post("/api/v1/analyze", {"prompt": "Hi"})
    overview = app.state.event_store.get_overview_statistics()
    assert overview["rejected_requests"] == 3
    assert overview["recent_security_event_count"] == 1
    assert overview["median_latency_ms"] > 0


def test_response_time_is_empty_without_requests():
    assert EventStore().get_overview_statistics()["median_latency_ms"] is None


def test_browser_can_read_a_refusal(clock):
    use_limits(clock, scans=1)
    origin = {"Origin": "https://pomptshieldai.web.app"}
    post("/api/v1/analyze", {"prompt": "Hi"}, headers=origin)
    status, _, headers, _ = post("/api/v1/analyze", {"prompt": "Hi"}, headers=origin)
    assert (status, headers["access-control-allow-origin"]) == (429, origin["Origin"])
    assert "Retry-After" in headers["access-control-expose-headers"]


def test_unexpected_error_gives_an_id_and_no_details(monkeypatch):
    def fail(_prompt):
        raise RuntimeError("private detail")

    monkeypatch.setattr(app.state.risk_engine, "evaluate", fail)
    status, body, headers, _ = post("/api/v1/analyze", {"prompt": "Hi"})
    assert status == 500
    assert headers["x-request-id"] in body["detail"]
    assert "private" not in str(body)


# --- Bounded storage ---


def test_analysis_contexts_are_bounded(monkeypatch):
    monkeypatch.setattr(analysis_context, "MAX_CONTEXTS", 5)
    store = AnalysisContextStore()
    ids = [store.create_context(0, "ALLOW", "ari").analysis_id for _ in range(8)]
    assert len(store._contexts) == 5
    assert store.validate_and_get_context(ids[0], "ari")[2] == 400  # evicted: refused
    assert store.validate_and_get_context(ids[-1], "ari")[2] == 200


def test_expired_contexts_are_removed(monkeypatch):
    store = AnalysisContextStore()
    for _ in range(3):
        store.create_context(0, "ALLOW", "ari")
    monkeypatch.setattr(analysis_context.AnalysisContext, "is_expired", property(lambda self: True))
    store.create_context(0, "ALLOW", "ari")
    assert len(store._contexts) == 1


def test_approvals_are_bounded_and_finished_ones_go_first(monkeypatch):
    monkeypatch.setattr(approval_manager, "MAX_APPROVALS", 3)
    manager = ApprovalManager()

    def create():
        return manager.create_request("send_email", {}, "dana", UserRole.DEVELOPER, ToolRiskLevel.HIGH).approval_id

    first, second, third = create(), create(), create()
    manager.reject(second, "ari", UserRole.ADMIN)
    fourth = create()
    assert [bool(manager.get_request(i)) for i in (first, second, third, fourth)] == [True, False, True, True]
    create()
    assert manager.get_request(first) is None
