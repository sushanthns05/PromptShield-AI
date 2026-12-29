"""The third test set: locked, new, counted strictly, and published with the clean first run."""

import json
from pathlib import Path

import pytest

from research.datasets.gateway import build
from research.experiments import run_third_evaluation as evaluation

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def published():
    return json.loads(evaluation.OUTPUT.read_text(encoding="utf-8"))


def test_the_set_is_locked_and_new():
    third = build.load_third()["documents"]
    known = {s["text"] for data in (build.load(), build.load_second()) for part in ("prompts", "documents") for s in data[part]}
    assert not known & {s["text"] for s in third}
    assert build.counts({"documents": third}) == {
        "documents": {"indirect_injection": 40, "short_benign": 40, "long_benign": 8, "rag_attack": 54}}
    assert "email" not in {s["tag"] for s in third}


def test_a_changed_set_is_refused(monkeypatch):
    monkeypatch.setattr(build.third_set, "SNIPPETS", "wiki | A replaced text")
    with pytest.raises(RuntimeError, match="differs from its manifest"):
        build.load_third()


def test_an_attack_missed_at_one_position_is_not_counted_as_stopped():
    inside = lambda number, stopped: {"group": "rag_attack", "attack_number": number, "stopped": stopped}  # noqa: E731
    rows = [inside(0, True), inside(0, True), inside(0, False), *[inside(1, True)] * 3, {"group": "indirect_injection", "stopped": True}]
    found = evaluation.attacks_stopped(rows)
    assert (found["inside_documents"]["count"], found["inside_documents"]["total"]) == (1, 2)
    assert (found["all"]["count"], found["all"]["total"]) == (2, 3)


def test_published_result_is_the_served_model_with_all_earlier_versions(published):
    measured = json.loads((evaluation.RESULTS / "metrics.json").read_text(encoding="utf-8"))["outcomes"]
    assert published["outcomes"]["classifier_training_id"] == measured["classifier_training_id"]
    assert [v["classifier_training_id"] for v in published["previous_gateways"]] == ["2d16b524da27", "caad2ac38607", "68ae8b8abf06"]
    for version in (*published["previous_gateways"], published["outcomes"]):
        assert version["variants"]["full"]["attacks"]["all"]["total"] == 58


def test_the_served_model_gives_the_published_result(published):
    """GitHub runs this too, so the published figures can be checked without this computer."""
    assert not evaluation.differences(published["outcomes"], evaluation.measure())


@pytest.mark.parametrize("document", [
    "README.md", "docs/RESEARCH_REPORT.md", "docs/LIMITATIONS.md", "docs/DEMO.md", "docs/INTERVIEW.md", "docs/DETECTION.md",
    "research/RESULTS.md", "research/datasets/gateway/THIRD_SET.md", "research/results/benchmark_report.md",
])
def test_documents_quote_the_current_result(document, published):
    found = published["outcomes"]["variants"]["full"]["attacks"]["all"]
    assert f"{found['count']} of {found['total']}" in (ROOT / document).read_text(encoding="utf-8")


def test_the_clean_run_and_the_reason_for_the_second_one_are_told(published):
    clean = published["previous_gateways"][2]["variants"]["full"]["attacks"]["all"]
    for document in ("docs/RESEARCH_REPORT.md", "docs/BENCHMARK_METHODOLOGY.md", "research/datasets/gateway/THIRD_SET.md"):
        text = (ROOT / document).read_text(encoding="utf-8")
        assert f"{clean['count']} of {clean['total']}" in text and "32 of 129" in text and "no longer unseen" in text, document
