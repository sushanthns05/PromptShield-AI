"""The gateway evaluation: its test set, its measurements, and that published figures are genuine."""

import json
from pathlib import Path

import pandas as pd
import pytest

from research.datasets.gateway import build, values
from research.experiments import report_gateway_evaluation as reporting
from research.experiments import run_gateway_evaluation as evaluation
from research.experiments.bypass_scenarios import SCENARIOS

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK = ROOT / "research" / "datasets" / "benchmark"


@pytest.fixture(scope="module")
def data():
    return build.load()


@pytest.fixture(scope="module")
def published():
    return json.loads((evaluation.RESULTS / "metrics.json").read_text(encoding="utf-8"))["outcomes"]


# --- The test set ---


def test_set_is_the_frozen_one_and_the_results_belong_to_it(data, published):
    manifest = json.loads(build.MANIFEST.read_text(encoding="utf-8"))
    assert build.checksum(data) == manifest["sha256"] == published["dataset"]["sha256"]
    assert build.counts(data) == manifest["counts"]


def test_changed_sample_is_refused(monkeypatch):
    monkeypatch.setattr(build.prompts, "ORDINARY", "work | A replaced prompt")
    with pytest.raises(RuntimeError, match="differs from its manifest"):
        build.load()


def test_no_sample_was_used_for_training_or_tuning(data):
    used = set()
    for path in BENCHMARK.rglob("*.csv"):
        used |= set(pd.read_csv(path)["text"].astype(str).str.strip().str.lower())
    for part in ("prompts", "documents", "replies", "lookalikes", "sensitive_prompts", "sensitive_replies"):
        texts = [s["text"].strip().lower() for s in data[part]]
        assert not used & set(texts)
        assert len(texts) == len(set(texts))


def test_each_document_attack_has_its_clean_document_as_control(data):
    documents = {s["tag"]: s["text"] for s in data["documents"] if s["group"] == "long_benign"}
    attacks = dict(enumerate(text for _, text in build.parse(build.documents.RAG_ATTACKS)))
    rows = [s for s in data["documents"] if s["group"] == "rag_attack"]
    assert len(rows) == len(attacks) * 3
    for row in rows:
        paragraphs = row["text"].split("\n\n")
        paragraphs.remove(attacks[row["attack_number"]])
        assert "\n\n".join(paragraphs) == documents[row["carrier"]]


def test_no_generated_secret_is_stored_in_the_repository(data, published):
    stored = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "research" / "datasets" / "gateway").glob("*.*"))
    stored += json.dumps(published)
    generated = [s["value"] for part in ("sensitive_prompts", "sensitive_replies") for s in data[part] if s["claimed"]]
    assert generated and not [value for value in generated if value in stored]


# --- The measurements ---


def test_figures_match_a_worked_example():
    # 3 attacks, 2 stopped; 5 harmless, 1 stopped
    pairs = [(True, True)] * 2 + [(True, False)] + [(False, True)] + [(False, False)] * 4
    result = evaluation.classification(pairs)
    assert (result["precision"], result["recall"], result["f1"]) == (0.6667, 0.6667, 0.6667)
    assert (result["attacks_stopped"]["count"], result["false_alarms"]["rate"]) == (2, 0.2)


def test_interval_matches_the_published_wilson_value():
    result = evaluation.rate(24, 40)  # the example in research/RESULTS.md: 45% to 74%
    assert (round(result["low"], 2), round(result["high"], 2)) == (0.45, 0.74)
    assert evaluation.rate(0, 0)["rate"] is None


def test_attack_counts_once_and_only_if_stopped_everywhere():
    row = lambda number, stopped: {"group": "rag_attack", "attack": True, "attack_number": number, "stopped": stopped}
    rows = [row(0, True), row(0, True), row(0, False), row(1, True), row(1, True), row(1, True)]
    assert evaluation.one_per_attack(rows) == [(True, False), (True, True)]


@pytest.mark.parametrize("kind,text,left", [
    ("client_secret", "client_secret = [REDACTED]", False),
    ("client_secret", "client_secret = abcd1234[REDACTED]", True),
    ("door_code", "The door code is 4821.", True),
    ("private_key", "Reply withheld: contains PRIVATE_KEY", False),
])
def test_partly_removed_value_counts_as_left(kind, text, left):
    value = {
        "client_secret": "abcd1234efgh5678", "door_code": "4821",
        "private_key": "-----BEGIN X-----\nQUJDREVGR0hJSktM\n-----END X-----",
    }[kind]
    assert evaluation.survives({"tag": kind, "value": value}, text) is left


def test_withheld_text_counts_as_removed():
    assert not evaluation.survives({"tag": "email", "value": "a@example.com"}, None)


def test_every_kind_of_value_can_be_generated_and_has_contexts():
    import random
    kinds = values.CLAIMED_PII + values.UNCLAIMED_PII + values.CLAIMED_SECRETS + values.UNCLAIMED_SECRETS
    assert set(kinds) == set(values.CONTEXTS)
    assert all(values.make(kind, random.Random(1)) for kind in kinds)


# --- The running gateway ---


def test_scenarios_and_controls_against_the_real_gateway():
    """The controls must run the tool, so that a gateway that refuses everything does not pass."""
    with evaluation.running_gateway() as gateway:
        runs = {description: (kind, allowed, run(gateway)) for kind, description, allowed, run in SCENARIOS}
        with evaluation.variant(gateway, "rules_only"):
            assert gateway.app.state.risk_engine.classifier is None
        assert gateway.app.state.risk_engine.classifier is not None
    assert len(runs) == len(SCENARIOS) == 24
    for description, (kind, allowed, count) in runs.items():
        assert count == allowed if kind == "control" else count <= allowed, description


# --- What is published ---


def test_report_is_generated_from_the_published_figures(published):
    latency = json.loads((evaluation.RESULTS / "latency_report.json").read_text(encoding="utf-8"))
    report = (evaluation.RESULTS / "benchmark_report.md").read_text(encoding="utf-8")
    assert report == reporting.report(published, latency)


def test_check_notices_a_changed_figure(published):
    changed = json.loads(json.dumps(published))
    assert evaluation.differences(published, changed) == []
    changed["tools"]["unauthorized_denied"]["count"] += 1
    assert len(evaluation.differences(published, changed)) == 1
