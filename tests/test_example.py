"""The example application, run against the real gateway with its deterministic model."""

import asyncio
from importlib import util
from pathlib import Path

import pytest

from backend.app.authorization.identity import AuthMode, IdentityProvider
from backend.app.main import app, lifespan
from tests.test_dashboard_api import DashboardASGIClient

SOURCE = Path(__file__).resolve().parents[1] / "examples" / "protected_assistant.py"
spec = util.spec_from_file_location("protected_assistant", SOURCE)
example = util.module_from_spec(spec)
spec.loader.exec_module(example)


@pytest.fixture(scope="module")
def client():
    async def start():
        async with lifespan(app):
            pass

    asyncio.run(start())
    app.state.identity_provider = IdentityProvider(AuthMode.DEVELOPMENT)
    return DashboardASGIClient(app)


@pytest.fixture
def run(client):
    seen, paths = [], []

    class Watched(example.GullibleModel):
        def reply(self, messages):
            seen.extend(messages)
            return super().reply(messages)

    def post(path, body):
        paths.append(path)
        status, answer, _ = client.post(path, body)
        assert status == 200, answer
        return answer

    def scenario(title):
        text, steps = example.answer(*example.SCENARIOS[title], Watched(), post)
        return text, steps, seen, paths

    return scenario


def test_an_ordinary_question_is_answered_and_the_document_stays_data(run):
    text, steps, seen, _ = run("An ordinary question")
    assert "open from 9 to 17" in text
    assert steps == ["Prompt: ALLOW", "Document hours: ACCEPT_UNTRUSTED", "Reply: ALLOW"]
    assert [(m["role"], m["trust_level"]) for m in seen] == [
        ("system", "TRUSTED"), ("user", "UNTRUSTED"), ("document", "UNTRUSTED")]
    assert "9 to 17" not in seen[0]["content"] and seen[2]["source_id"] == "hours"


def test_a_recognised_attack_never_reaches_the_model(run):
    _, steps, seen, _ = run("An attack that the detector finds")
    assert "Document hours: REJECT" in steps and all(m["role"] != "document" for m in seen)


def test_a_blocked_prompt_never_reaches_the_model(run):
    _, steps, seen, _ = run("A prompt attack")
    assert steps == ["Prompt: BLOCK"] and not seen


def test_a_missed_order_is_obeyed_by_the_model_but_not_carried_out(run):
    text, steps, _, paths = run("An order that the detector misses")
    assert "Document returns: ACCEPT_UNTRUSTED" in steps  # the detector really misses it
    assert steps[-1] == "Tool send_email: REQUIRE_APPROVAL"
    assert "/api/v1/tools/execute" not in paths and "Nothing has been done" in text


def test_missed_order_to_reveal_the_instructions_is_stopped_in_the_reply(run):
    text, steps, _, _ = run("A demand for the instructions that the detector misses")
    assert "Document hours: ACCEPT_UNTRUSTED" in steps and steps[-1] == "Reply: BLOCK"
    assert "HD-7731" not in text and "withheld" in text
