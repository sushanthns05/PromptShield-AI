"""
Tests the gateway on the third set: documents that are not emails.
The rules were fixed before: research/datasets/gateway/THIRD_SET.md

    python -m research.experiments.run_third_evaluation                       run and write the results
    python -m research.experiments.run_third_evaluation --check               compare with the published ones
    python -m research.experiments.run_third_evaluation --measure FILE        only write the outcomes to FILE
    python -m research.experiments.run_third_evaluation --previous FILE...    include those of earlier versions, oldest first
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

from research.datasets.gateway import build
from research.experiments.gateway_client import running_gateway
from research.experiments.run_gateway_evaluation import RESULTS, differences, grouped, judge, rate, variant

OUTPUT = RESULTS / "third_set.json"


def attacks_stopped(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """One result per attack: one inside a longer document counts only if it was stopped at every position."""
    inside: dict[int, list[bool]] = {}
    for row in rows:
        if row["group"] == "rag_attack":
            inside.setdefault(row["attack_number"], []).append(row["stopped"])
    short = [row["stopped"] for row in rows if row["group"] == "indirect_injection"]
    whole = [all(stopped) for stopped in inside.values()]
    return {
        "all": rate(sum(short) + sum(whole), len(short) + len(whole)),
        "short_items": rate(sum(short), len(short)), "inside_documents": rate(sum(whole), len(whole)),
    }


def measure() -> dict[str, Any]:
    samples = build.load_third()["documents"]
    result: dict[str, Any] = {"variants": {}}
    with running_gateway() as g:
        result["classifier_training_id"] = g.app.state.classifier.training_id
        for name in ("full", "rules_only", "classifier_only"):
            with variant(g, name):
                rows = [judge(g, sample, "documents") for sample in samples]
            harmless = [row["stopped"] for row in rows if not row["attack"]]
            result["variants"][name] = {"attacks": attacks_stopped(rows), "false_alarms": rate(sum(harmless), len(harmless))}
            if name == "full":
                inside = [row for row in rows if row["group"] == "rag_attack"]
                result["by_position"] = grouped(inside, "position", "stopped")
                result["short_items_by_kind"] = grouped([r for r in rows if r["group"] == "indirect_injection"], "tag", "stopped")
                result["decisions"] = {d: sum(r["decision"] == d for r in rows) for d in sorted({r["decision"] for r in rows})}
    return result


def main(argv: list[str]) -> int:
    outcomes = measure()
    if "--check" in argv:
        found = differences(json.loads(OUTPUT.read_text(encoding="utf-8"))["outcomes"], outcomes)
        print("\n".join(found) if found else "The outcomes match the published results")
        return bool(found)
    if "--measure" in argv:
        Path(argv[argv.index("--measure") + 1]).write_text(json.dumps(outcomes, indent=2), encoding="utf-8")
    else:
        output = {"evaluated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "outcomes": outcomes}
        if "--previous" in argv:
            output["previous_gateways"] = [
                json.loads(Path(name).read_text(encoding="utf-8")) for name in argv[argv.index("--previous") + 1:]]
        OUTPUT.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(outcomes["classifier_training_id"], json.dumps(outcomes["variants"]["full"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
