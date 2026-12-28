"""What an administrator sees before approving: enough to judge the call, no secrets, no tricks."""

from datetime import timedelta
import json
import logging

import pytest

from backend.app.main import app
from backend.app.policies.approval_manager import ApprovalManager
from backend.app.policies.argument_preview import MAX_CHARACTERS, MAX_ITEMS, describe_arguments
from backend.app.policies.tool_registry import ToolRiskLevel, UserRole
from tests.test_authentication import _analyze, _call, secured, started_app  # noqa: F401 (fixtures)

EMAIL = {"recipient": "ops@example.com", "subject": "Status", "body": "All good"}
PATH = "/api/v1/dashboard/approvals"


def value(text, name="body"):
    preview = describe_arguments({name: text})
    return preview["items"][0]["value"], preview["warnings"]


def request(client, keys, args=EMAIL):
    call = _call(_analyze(client, keys["dev-dana"]), args=args)
    status, body, _ = client.post("/api/v1/tools/authorize", call, headers=keys["dev-dana"])
    assert status == 200 and body["decision"] == "REQUIRE_APPROVAL"
    return body


def listed(client, headers, approval_id):
    _, body, _ = client.get(PATH, headers=headers)
    return next(i for i in body["items"] if i["approval_id"] == approval_id)


# --- Cleaning ---


def test_ordinary_call_is_shown_as_it_is():
    assert describe_arguments(EMAIL) == {"items": [{"name": n, "value": v} for n, v in EMAIL.items()], "warnings": []}


@pytest.mark.parametrize("text,shown", [
    ("key sk-live-99a8b7c6d5e4f3a2b1", "key [REDACTED_OPENAI_API_KEY]"),
    ("ABCPE1234F, 9876543210", "[REDACTED_PAN], [REDACTED_PHONE]"),
    ("pass\u200bword: Hunter2024", "pass[U+200B]word: [REDACTED_PASSWORD]"),
    # An address stays readable, but cannot carry a secret out
    ("asha.9876543210@example.com", "asha.9876543210@example.com"),
    ("sk-live-99a8b7c6d5e4f3a2b1@example.com", "[REDACTED_OPENAI_API_KEY]@example.com"),
])
def test_secrets_are_hidden_and_addresses_are_not(text, shown):
    result, warnings = value(text)
    assert result == shown
    assert ("SENSITIVE_HIDDEN" in warnings) == ("REDACTED" in shown)


def test_nested_values_and_secret_names():
    preview = describe_arguments({"options": {"apiKey": {"value": "short"}, "cc": ["a@b.co", 3]}})
    assert [tuple(i.values()) for i in preview["items"]] == [
        ("options.apiKey.value", "[HIDDEN]"), ("options.cc[0]", "a@b.co"), ("options.cc[1]", "3"),
    ]


@pytest.mark.parametrize("text,shown,warning", [
    ("invoice\u202egnp.exe", "invoice[U+202E]gnp.exe", "INVISIBLE_CHARACTERS"),
    ("a\0b", "a[U+0000]b", "INVISIBLE_CHARACTERS"),
    ("a" + "\u200b" * 500 + "b", "a[500 invisible characters]b", "INVISIBLE_CHARACTERS"),
    ("\u0430dmin@example.com", "\u0430[U+0430]dmin@example.com", "LOOKALIKE_LETTERS"),
    ("Hello" + "\n" * 60 + "Delete all", "Hello\n[59 empty lines]\nDelete all", "LARGE_GAPS"),
    ("Hello" + "\u3000" * 60 + "Delete all", "Hello [60 spaces] Delete all", "LARGE_GAPS"),
])
def test_tricks_are_made_visible(text, shown, warning):
    assert value(text) == (shown, [warning])


@pytest.mark.parametrize("text", ["Привет, как дела?", "ಸಭೆ ನಾಳೆ ಇದೆ", "Café résumé", "Line 1\r\n\r\nLine 2\tend"])
def test_ordinary_text_in_any_language_has_no_warning(text):
    assert value(text) == (text.replace("\r\n", "\n"), [])


@pytest.mark.parametrize("before_cut", [1, 5, 25, 60])
def test_secret_across_the_cut_is_not_shown_in_part(before_cut):
    secret = "password: " + "Q9" * 400
    result, warnings = value("x " * ((MAX_CHARACTERS - before_cut) // 2) + secret)
    assert "Q9" not in result and "SHORTENED" in warnings


def test_size_is_bounded_and_said_so():
    preview = describe_arguments({f"n{i}": "y" * 3_000 for i in range(200)})
    assert sum(len(i["value"]) for i in preview["items"]) == MAX_CHARACTERS and preview["warnings"] == ["SHORTENED"]
    assert len(describe_arguments({f"n{i}": 1 for i in range(200)})["items"]) == MAX_ITEMS


# --- Who sees it, and for how long ---


def test_only_a_signed_in_administrator_sees_the_arguments(secured):  # noqa: F811
    client, keys = secured
    answer = request(client, keys)
    assert "ops@example.com" not in json.dumps(answer)
    assert client.get(PATH, headers=keys["dev-dana"])[0] == 403
    assert client.get(PATH)[0] == 401
    item = listed(client, keys["admin-ari"], answer["approval_id"])
    assert item["arguments_preview"] == describe_arguments(EMAIL)


@pytest.mark.parametrize("decision", ["APPROVE", "REJECT"])
def test_arguments_are_gone_after_the_decision(secured, decision):  # noqa: F811
    client, keys = secured
    approval_id = request(client, keys)["approval_id"]
    status, body, _ = client.post(
        f"/api/v1/tools/approvals/{approval_id}/decision",
        {"decision": decision, "approver_id": "x", "approver_role": "ADMIN"}, headers=keys["admin-ari"],
    )
    assert status == 200 and "ops@example.com" not in json.dumps(body)
    assert listed(client, keys["admin-ari"], approval_id)["arguments_preview"] is None
    assert app.state.approval_manager.get_request(approval_id).arguments_preview is None


def test_expired_request_shows_nothing():
    manager = ApprovalManager()
    made = manager.create_request("send_email", EMAIL, "dana", UserRole.DEVELOPER, ToolRiskLevel.HIGH)
    assert manager.list_requests()[0][0]["arguments_preview"] is None  # only when asked for
    stored = manager._approvals[made.approval_id]
    stored.expires_at = stored.created_at - timedelta(seconds=1)
    assert manager.list_requests(include_preview=True)[0][0]["arguments_preview"] is None
    assert stored.arguments_preview is None


def test_reader_cannot_change_the_stored_preview():
    manager = ApprovalManager()
    made = manager.create_request("send_email", EMAIL, "dana", UserRole.DEVELOPER, ToolRiskLevel.HIGH)
    made.arguments_preview["items"].clear()
    manager.list_requests(include_preview=True)[0][0]["arguments_preview"]["items"].clear()
    assert len(manager.get_request(made.approval_id).arguments_preview["items"]) == 3


def test_arguments_reach_neither_events_nor_logs(secured, caplog):  # noqa: F811
    client, keys = secured
    marker = {**EMAIL, "body": "marker-body password: marker-Secret99"}
    with caplog.at_level(logging.DEBUG):
        approval_id = request(client, keys, marker)["approval_id"]
        _, approvals, _ = client.get(PATH, headers=keys["admin-ari"])
    _, events, _ = client.get("/api/v1/dashboard/events?limit=500", headers=keys["admin-ari"])
    assert "marker-Secret99" not in json.dumps(approvals)
    assert "marker-body" in str(listed(client, keys["admin-ari"], approval_id)["arguments_preview"])
    for text in (caplog.text, json.dumps(events)):
        assert "marker-" not in text and "ops@example.com" not in text
