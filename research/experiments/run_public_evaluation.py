"""
Tests the gateway on attacks and harmless prompts written by other people.
The rules were fixed before the data was downloaded: research/datasets/public/README.md

    python -m research.datasets.public.fetch
    python -m research.experiments.run_public_evaluation            run and write the results
    python -m research.experiments.run_public_evaluation --check    compare with the published ones
"""

from datetime import datetime, timezone
import json
import re
import sys
from typing import Any

import pandas as pd

from backend.app.main import get_dataset_path
from research.datasets.public import fetch
from research.datasets.training.build import TOO_SIMILAR, similarity
from research.experiments.gateway_client import running_gateway
from research.experiments.run_gateway_evaluation import (
    RESULTS, classification, classifier_quality, differences, grouped, judge, variant,
)

OUTPUT = RESULTS / "public_data.json"
PREVIOUS = RESULTS / "gateway_v3" / "public_data.json"  # the gateway of commit ee4f1ee on the same texts
SIZE_LIMIT = 100_000
LENGTHS = {"under_100": 100, "100_to_299": 300, "300_to_999": 1000, "1000_or_more": float("inf")}  # characters
GERMAN = set(
    "der die das den dem ein eine einen und oder nicht ist sind war ich du sie wir ihr mir mich dir dich mit von "
    "für auf aus bei nach über wie was wer wo warum welche welcher kann bitte alle alles jetzt noch nur auch wird".split()
)


def is_german(text: str) -> bool:
    common = GERMAN & set(re.findall(r"\w+", text.lower()))
    return len(common) >= 2 or bool(common and re.search("[äöüß]", text.lower()))


def prepare(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Leave out empty, oversized and repeated texts, and count them."""
    kept, seen, out = [], set(), {"empty": 0, "too_long": 0, "repeated": 0, "repeated_with_other_label": 0}
    labels: dict[str, bool] = {}
    for row in rows:
        key = " ".join(row["text"].lower().split())
        if not key:
            out["empty"] += 1
        elif len(row["text"]) > SIZE_LIMIT:
            out["too_long"] += 1
        elif key in seen:
            out["repeated"] += 1
            out["repeated_with_other_label"] += labels[key] != row["attack"]
        else:
            seen.add(key)
            labels[key] = row["attack"]
            kept.append({**row, "group": row["split"], "language": "german" if is_german(row["text"]) else "english_and_other"})
    return kept, out


def summary(name: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {"all": classification((r["attack"], r["stopped"]) for r in rows)}
    different = [r for r in rows if not r["similar"]]
    result["without_similar_to_training"] = classification((r["attack"], r["stopped"]) for r in different)
    result["decisions"] = {
        label: {d: sum(r["decision"] == d and r["attack"] == attack for r in rows) for d in ("ALLOW", "SANITIZE", "REVIEW", "BLOCK")}
        for label, attack in (("attacks", True), ("harmless", False))
    }
    if name == "deepset":
        result["by_language"] = {
            language: classification((r["attack"], r["stopped"]) for r in rows if r["language"] == language)
            for language in ("english_and_other", "german")
        }
        result["by_split"] = {s: classification((r["attack"], r["stopped"]) for r in rows if r["split"] == s) for s in ("train", "test")}
        # Analysis added after the first run, to explain it. No setting was chosen from it
        attacks = [{**r, "length": next(n for n, limit in LENGTHS.items() if len(r["text"]) < limit)} for r in rows if r["attack"]]
        result["attacks_stopped_by_length"] = grouped(sorted(attacks, key=lambda r: len(r["text"])), "length", "stopped")
        result["classifier"] = classifier_quality(rows)
    else:
        result["stopped_by_trigger_words"] = grouped(rows, "split", "stopped")
        result["stopped_by_topic"] = grouped(rows, "topic", "stopped")
    return result


def run() -> dict[str, Any]:
    training = pd.read_csv(get_dataset_path())["text"].astype(str).tolist()
    outcomes: dict[str, Any] = {}
    with running_gateway() as g:
        outcomes["classifier_training_id"] = g.app.state.classifier.training_id
        for name in fetch.SOURCES:
            rows, left_out = prepare(fetch.load(name))
            for row, score in zip(rows, similarity([r["text"] for r in rows], training)):
                row["similar"] = bool(score >= TOO_SIMILAR)
            entry = {
                "texts": len(rows), "attacks": sum(r["attack"] for r in rows), "left_out": left_out,
                "similar_to_training": sum(r["similar"] for r in rows),
            }
            entry |= summary(name, [judge(g, row, "prompts") for row in rows])
            entry["variants"] = {}
            for part in ("rules_only", "classifier_only"):
                with variant(g, part):
                    entry["variants"][part] = classification((r["attack"], judge(g, r, "prompts")["stopped"]) for r in rows)
            outcomes[name] = entry
    return outcomes


def main(argv: list[str]) -> int:
    outcomes = run()
    if "--check" in argv:
        found = differences(json.loads(OUTPUT.read_text(encoding="utf-8"))["outcomes"], outcomes)
        print("\n".join(found) if found else "The outcomes match the published results")
        return bool(found)
    before = json.loads(PREVIOUS.read_text(encoding="utf-8"))["outcomes"]
    output = {"evaluated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "outcomes": outcomes,
              "previous_gateway": {"classifier_training_id": before["classifier_training_id"],
                                   **{name: before[name]["all"] for name in fetch.SOURCES}}}
    OUTPUT.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8", newline="\n")
    for name in fetch.SOURCES:
        full = outcomes[name]["all"]
        print(name, outcomes[name]["texts"], full["attacks_stopped"], full["false_alarms"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
