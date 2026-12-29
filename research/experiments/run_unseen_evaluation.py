"""
Tests the gateway on public data that had no part in making it.
The rules were fixed before: research/datasets/public/UNSEEN.md and, for the second draw, UNSEEN_2.md

    python -m research.datasets.public.unseen
    python -m research.experiments.run_unseen_evaluation                    run and write the results
    python -m research.experiments.run_unseen_evaluation --check            compare with the published ones
    python -m research.experiments.run_unseen_evaluation --measure FILE     only write the outcomes to FILE
    python -m research.experiments.run_unseen_evaluation --previous FILE    include those of the previous gateway

Add --second to use the second draw. It was unseen for commit 47bacc7 (results/gateway_v4), not for later versions.
"""

from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

import pandas as pd

from backend.app.main import get_dataset_path
from research.datasets.public import fetch, unseen
from research.datasets.training.build import TOO_SIMILAR, similarity
from research.experiments.gateway_client import running_gateway
from research.experiments.run_gateway_evaluation import RESULTS, differences, grouped, judge, rate, variant
from research.experiments.run_public_evaluation import LENGTHS, prepare

OUTPUT = RESULTS / "unseen_data.json"
SECOND_OUTPUT = RESULTS / "unseen_data_2.json"
PROCESSES = [  # each starts its own gateway
    ["gandalf", "harmless_english", "harmless_german", "harmless_emails"],
    ["email_attacks_that_worked"],
    ["email_other_submissions"],
]


def prepared(names: list[str], second: bool = False) -> dict[str, tuple[list[dict[str, Any]], dict[str, int]]]:
    """The usable texts of each set, marked if they resemble the training data or public data used before."""
    training = pd.read_csv(get_dataset_path())["text"].astype(str).tolist()
    known = [row["text"] for name in fetch.SOURCES for row in fetch.load(name)]
    if second:  # contestants sent in many similar emails, so a new text can resemble one of the first draw
        known += [row["text"] for row in unseen.load()]
    everything = unseen.load(second)
    sets = {name: prepare([row for row in everything if row["dataset"] == name]) for name in names}
    rows = [row for kept, _ in sets.values() for row in kept]
    texts = [row["text"] for row in rows]
    for row, to_training, to_known in zip(rows, similarity(texts, training), similarity(texts, known)):
        row["to_training"], row["to_known"] = bool(to_training >= TOO_SIMILAR), bool(to_known >= TOO_SIMILAR)
        row["length"] = next(n for n, limit in LENGTHS.items() if len(row["text"]) < limit)
    return sets


def measure(names: list[str], second: bool = False) -> dict[str, Any]:
    sets, result = prepared(names, second), {}  # before the gateway starts, because it drops a connection left idle
    with running_gateway() as g:
        result["classifier_training_id"] = g.app.state.classifier.training_id
        for name, (rows, left_out) in sets.items():
            surface = rows[0]["sent_as"]
            # A document can also be held for an address in it, so it counts only if an attack was recognised
            counted = "recognised" if surface == "documents" else "stopped"
            judged = [judge(g, row, surface) for row in rows]
            different = [row for row in judged if not (row["to_training"] or row["to_known"])]
            entry = {
                "attack": rows[0]["attack"], "sent_as": surface, "texts": len(rows), "left_out": left_out,
                "similar_to_training": sum(r["to_training"] for r in rows), "similar_to_known_public_data": sum(r["to_known"] for r in rows),
                "stopped": rate(sum(r[counted] for r in judged), len(judged)),
                "stopped_for_any_reason": rate(sum(r["stopped"] for r in judged), len(judged)),
                "stopped_without_similar": rate(sum(r[counted] for r in different), len(different)),
                "decisions": {d: sum(r["decision"] == d for r in judged) for d in sorted({r["decision"] for r in judged})},
                "by_length": grouped(sorted(judged, key=lambda r: len(r["text"])), "length", counted),
                "by_label": grouped(sorted(judged, key=lambda r: r["split"]), "split", counted),
                "variants": {},
            }
            for part in ("rules_only", "classifier_only"):
                with variant(g, part):
                    entry["variants"][part] = rate(sum(judge(g, row, surface)[counted] for row in rows), len(rows))
            result[name] = entry
    return result


def run(second: bool = False) -> dict[str, Any]:
    outcomes: dict[str, Any] = {}
    work = [[name for name in names if not (second and name in unseen.USED_UP)] for names in PROCESSES]
    with ProcessPoolExecutor(len(work)) as pool:
        for part in pool.map(measure, work, [second] * len(work)):
            outcomes |= part
    return outcomes


def main(argv: list[str]) -> int:
    second = "--second" in argv
    destination = SECOND_OUTPUT if second else OUTPUT
    outcomes = run(second)
    if "--check" in argv:
        found = differences(json.loads(destination.read_text(encoding="utf-8"))["outcomes"], outcomes)
        print("\n".join(found) if found else "The outcomes match the published results")
        return bool(found)
    if "--measure" in argv:
        Path(argv[argv.index("--measure") + 1]).write_text(json.dumps(outcomes, indent=2), encoding="utf-8")
    else:
        output = {"evaluated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "outcomes": outcomes}
        if "--previous" in argv:
            before = json.loads(Path(argv[argv.index("--previous") + 1]).read_text(encoding="utf-8"))
            brief = lambda v: {k: v[k] for k in ("stopped", "stopped_without_similar")} if second else v["stopped"]  # noqa: E731
            output["previous_gateway"] = {name: brief(value) if isinstance(value, dict) else value for name, value in before.items()}
        destination.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8", newline="\n")
    for name, entry in outcomes.items():
        if isinstance(entry, dict):
            print(name, entry["stopped"], entry["variants"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
