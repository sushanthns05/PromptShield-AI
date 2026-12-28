"""
Authentication and server-side identity tests.
All keys are random values generated at test time.
"""

import asyncio
import json
import logging
import re

import pytest

from backend.app.authorization.identity import (
    AuthMode,
    IdentityConfigError,
    IdentityProvider,
    generate_entry,
    hash_key,
    main as identity_cli,
)
from backend.app.main import app, lifespan
from tests.test_dashboard_api import DashboardASGIClient

EMAIL_ARGS = {"recipient": "ops@example.com", "subject": "Status", "body": "All good"}
PROTECTED = [
    ("POST", "/api/v1/tools/authorize"),
    ("POST", "/api/v1/tools/execute"),
    ("POST", "/api/v1/tools/approvals/appr-x/decision"),
    ("GET", "/api/v1/dashboard/events"),
    ("GET", "/api/v1/dashboard/approvals"),
    ("GET", "/api/v1/auth/whoami"),
]


@pytest.fixture(scope="module")
def started_app():
    async def start():
        async with lifespan(app):
            pass

    asyncio.run(start())
    return DashboardASGIClient(app)


@pytest.fixture
def secured(started_app):
    """The app in required mode with one developer, two admins and one read-only user."""
    keys, entries = {}, []
    for name, role in [
        ("dev-dana", "DEVELOPER"),
        ("admin-ari", "ADMIN"),
        ("admin-bo", "ADMIN"),
        ("viewer-vic", "READ_ONLY"),
    ]:
        key, entry = generate_entry(name, role)
        keys[name] = {"Authorization": f"Bearer {key}"}
        entries.append(entry)
    previous = app.state.identity_provider
    app.state.identity_provider = IdentityProvider.from_env({"PROMPTSHIELD_API_KEYS": json.dumps(entries)})
    yield started_app, keys
    app.state.identity_provider = previous


def _analyze(client, headers=None, requester_id="ignored"):
    status, body, _ = client.post(
        "/api/v1/analyze",
        json_data={"prompt": "Explain how HTTPS works", "requester_id": requester_id},
        headers=headers,
    )
    assert status == 200 and body["decision"] == "ALLOW"
    return body["analysis_id"]


def _call(analysis_id, tool="send_email", args=None, **claims):
    return {
        "tool_name": tool,
        "arguments": EMAIL_ARGS if args is None else args,
        "requester_id": "claimed-name",
        "requester_role": "ADMIN",
        "analysis_id": analysis_id,
        **claims,
    }


def _decision(approver="someone-else"):
    return {"decision": "APPROVE", "approver_id": approver, "approver_role": "ADMIN"}


# --- Access without a valid key ---


@pytest.mark.parametrize("method,path", PROTECTED)
@pytest.mark.parametrize(
    "header",
    [None, "Bearer wrong-key", "Bearer ", "Bearer", "Basic YTpi", ""],
    ids=["missing", "unknown", "empty", "no-key", "basic", "blank"],
)
def test_protected_endpoints_reject_callers_without_valid_key(secured, method, path, header):
    client, _ = secured
    headers = None if header is None else {"Authorization": header}
    if method == "GET":
        status, body, resp = client.get(path, headers=headers)
    else:
        status, body, resp = client.post(path, json_data={}, headers=headers)
    assert status == 401
    assert body == {"detail": "A valid API key is required"}
    assert resp["www-authenticate"] == "Bearer"


def test_invalid_key_is_not_downgraded_to_anonymous(secured):
    client, _ = secured
    bad = {"Authorization": "Bearer wrong-key"}
    assert client.post("/api/v1/analyze", {"prompt": "hi"}, headers=bad)[0] == 401
    doc = {"document_id": "d", "content": "Quarterly notes"}
    assert client.post("/api/v1/scan-document", doc, headers=bad)[0] == 401


def test_open_endpoints_work_without_key(secured):
    client, _ = secured
    assert client.get("/health")[1]["auth_mode"] == "required"
    for path in ("/", "/api/v1/dashboard/overview", "/api/v1/tools/registry"):
        assert client.get(path)[0] == 200
    doc = {"document_id": "d", "content": "Quarterly notes"}
    assert client.post("/api/v1/scan-document", doc)[0] == 200


# --- Identity and role come from the key ---


def test_self_approval_under_second_name_is_blocked(secured):
    """Regression for audit finding S1: one caller claimed ADMIN and approved itself."""
    client, keys = secured
    dev = keys["dev-dana"]
    call = _call(_analyze(client, dev))

    status, auth, _ = client.post("/api/v1/tools/authorize", call, headers=dev)
    assert status == 200
    assert auth["decision"] == "REQUIRE_APPROVAL"
    assert (auth["requester_id"], auth["requester_role"]) == ("dev-dana", "DEVELOPER")

    decide = f"/api/v1/tools/approvals/{auth['approval_id']}/decision"
    assert client.post(decide, _decision(), headers=dev)[0] == 403
    status, _, _ = client.post(
        "/api/v1/tools/execute", {**call, "approval_id": auth["approval_id"]}, headers=dev
    )
    assert status == 403


def test_admin_cannot_approve_own_request_by_claiming_another_name(secured):
    client, keys = secured
    ari = keys["admin-ari"]
    call = _call(_analyze(client, ari))
    _, auth, _ = client.post("/api/v1/tools/authorize", call, headers=ari)
    decide = f"/api/v1/tools/approvals/{auth['approval_id']}/decision"

    status, body, _ = client.post(decide, _decision("admin-bo"), headers=ari)
    assert status == 403
    assert "Separation of duties" in body["detail"]


def test_approval_by_second_admin_permits_exactly_one_execution(secured):
    client, keys = secured
    dev, ari = keys["dev-dana"], keys["admin-ari"]
    call = _call(_analyze(client, dev))
    _, auth, _ = client.post("/api/v1/tools/authorize", call, headers=dev)
    decide = f"/api/v1/tools/approvals/{auth['approval_id']}/decision"

    status, body, _ = client.post(decide, _decision("forged-name"), headers=ari)
    assert status == 200
    assert body["decided_by"] == "admin-ari"

    execute = {**call, "approval_id": auth["approval_id"]}
    status, body, _ = client.post("/api/v1/tools/execute", execute, headers=dev)
    assert (status, body["status"], body["requester_id"]) == (200, "SUCCESS", "dev-dana")
    assert client.post("/api/v1/tools/execute", execute, headers=dev)[0] == 403


def test_claimed_admin_role_does_not_grant_tool_access(secured):
    client, keys = secured
    vic = keys["viewer-vic"]
    call = _call(_analyze(client, vic), "get_weather", {"location": "Mysuru"})
    status, body, _ = client.post("/api/v1/tools/authorize", call, headers=vic)
    assert status == 200
    assert (body["decision"], body["requester_role"]) == ("DENY", "READ_ONLY")


def test_analysis_context_cannot_be_used_by_another_principal(secured):
    client, keys = secured
    analysis_id = _analyze(client, keys["admin-ari"])
    call = _call(analysis_id, "get_weather", {"location": "Mysuru"}, requester_id="admin-ari")
    assert client.post("/api/v1/tools/authorize", call, headers=keys["dev-dana"])[0] == 403


def test_anonymous_context_cannot_be_used_for_tools(secured):
    client, keys = secured
    analysis_id = _analyze(client, headers=None, requester_id="dev-dana")
    call = _call(analysis_id, "get_weather", {"location": "Mysuru"})
    assert client.post("/api/v1/tools/authorize", call, headers=keys["dev-dana"])[0] == 403


def test_whoami_reports_identity_of_key(secured):
    client, keys = secured
    status, body, _ = client.get("/api/v1/auth/whoami", headers=keys["dev-dana"])
    assert status == 200
    assert body == {"auth_mode": "required", "id": "dev-dana", "role": "DEVELOPER"}


@pytest.mark.parametrize("path", ["/api/v1/dashboard/events", "/api/v1/dashboard/approvals"])
def test_audit_views_are_admin_only(secured, path):
    client, keys = secured
    assert client.get(path, headers=keys["dev-dana"])[0] == 403
    assert client.get(path, headers=keys["admin-ari"])[0] == 200


def test_events_record_verified_identity(secured):
    client, keys = secured
    _analyze(client, keys["dev-dana"], requester_id="forged-name")
    _, body, _ = client.get("/api/v1/dashboard/events?limit=1", headers=keys["admin-ari"])
    assert body["items"][0]["requester_id"] == "dev-dana"


def test_keys_never_reach_logs_or_events(secured, caplog):
    client, keys = secured
    secret = keys["dev-dana"]["Authorization"].split()[1]
    with caplog.at_level(logging.DEBUG):
        _analyze(client, keys["dev-dana"])
        client.get("/api/v1/dashboard/events", headers=keys["dev-dana"])
        client.get("/api/v1/dashboard/events", headers={"Authorization": f"Bearer {secret}x"})
    _, body, _ = client.get("/api/v1/dashboard/events?limit=500", headers=keys["admin-ari"])
    for text in (caplog.text, json.dumps(body)):
        assert secret not in text
        assert hash_key(secret) not in text


@pytest.mark.parametrize("source", ["system", "SYSTEM_TRUSTED", "developer", "system_prompt"])
def test_scanned_content_cannot_claim_trusted_source(started_app, source):
    """Regression for audit finding S4. Applies in every mode."""
    doc = {"document_id": "d", "content": "Quarterly notes", "source": source}
    status, body, _ = started_app.post("/api/v1/scan-document", doc)
    assert status == 422
    assert "trusted source" in body["detail"]


def test_browser_preflight_allows_authorization_header(started_app):
    status, _, headers = asyncio.run(
        started_app._request(
            "OPTIONS",
            "/api/v1/tools/authorize",
            headers={
                "Origin": "https://pomptshieldai.web.app",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            },
        )
    )
    assert status == 200
    assert "authorization" in headers["access-control-allow-headers"].lower()


# --- Configuration ---


def _env(entries=None, mode=None):
    env = {}
    if entries is not None:
        env["PROMPTSHIELD_API_KEYS"] = entries if isinstance(entries, str) else json.dumps(entries)
    if mode is not None:
        env["PROMPTSHIELD_AUTH_MODE"] = mode
    return env


def _entry(**overrides):
    return {"id": "a", "role": "ADMIN", "key_sha256": hash_key("k"), **overrides}


@pytest.mark.parametrize(
    "env,expected",
    [
        (_env(), AuthMode.DEVELOPMENT),
        (_env([_entry()]), AuthMode.REQUIRED),
        (_env([_entry()], "Required"), AuthMode.REQUIRED),
        (_env([_entry()], "development"), AuthMode.DEVELOPMENT),
    ],
    ids=["nothing-set", "keys-only", "explicit-required", "explicit-development"],
)
def test_mode_selection(env, expected):
    assert IdentityProvider.from_env(env).mode is expected


@pytest.mark.parametrize(
    "env",
    [
        _env(mode="required"),
        _env([], "required"),
        _env([_entry()], "off"),
        _env("not json"),
        _env({"id": "a"}),
        _env([_entry(role="ROOT")]),
        _env([_entry(role=None)]),
        _env([_entry(id="")]),
        _env([_entry(id="Anonymous")]),
        _env([_entry(key_sha256="plaintext-key")]),
        _env([_entry(extra=1)]),
        _env([_entry(), _entry(id="A", key_sha256=hash_key("k2"))]),
        _env([_entry(), _entry(id="b")]),
    ],
)
def test_invalid_configuration_is_rejected(env):
    with pytest.raises(IdentityConfigError):
        IdentityProvider.from_env(env)


def test_gateway_refuses_to_start_when_misconfigured(monkeypatch):
    monkeypatch.setenv("PROMPTSHIELD_AUTH_MODE", "required")
    monkeypatch.delenv("PROMPTSHIELD_API_KEYS", raising=False)

    async def start():
        async with lifespan(app):
            pass

    with pytest.raises(IdentityConfigError):
        asyncio.run(start())


def test_key_generator_output_is_usable(capsys):
    assert identity_cli(["dana", "developer", "ari", "ADMIN"]) == 0
    printed = capsys.readouterr()
    # Standard output is exactly the setting, so that it can be piped to the clipboard
    assert printed.out.count("\n") == 1
    provider = IdentityProvider.from_env(_env(printed.out))
    keys = re.findall(r"psk_[\w-]+", printed.err)
    principals = [provider.authenticate(key) for key in keys]
    assert [(p.id, p.role.value) for p in principals] == [("dana", "DEVELOPER"), ("ari", "ADMIN")]
    assert not any(key in printed.out for key in keys)


@pytest.mark.parametrize(
    "args, code",
    [([], 2), (["dana"], 2), (["dana", "ROOT"], 1), (["dana", "ADMIN", "Dana", "USER"], 1)],
    ids=["none", "no_role", "unknown_role", "same_id_twice"],
)
def test_key_generator_rejects_bad_arguments(capsys, args, code):
    assert identity_cli(args) == code
    assert capsys.readouterr().out == ""


def test_broken_setting_says_where_without_repeating_it():
    with pytest.raises(IdentityConfigError) as error:
        IdentityProvider.from_env(_env('[{"id":"ari"}\n{"id":"psk_private"}]'))
    assert "line 2 column 1" in str(error.value)
    assert "psk_private" not in str(error.value)
