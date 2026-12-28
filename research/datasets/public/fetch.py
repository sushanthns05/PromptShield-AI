"""
Downloads the public test data from Hugging Face. See README.md for sources, licences and rules.

    python -m research.datasets.public.fetch

The texts are attacks written by strangers: they are only ever treated as data to classify.
"""

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from urllib.request import urlopen

FOLDER = Path(__file__).parent
MANIFEST = FOLDER / "manifest.json"
API = "https://datasets-server.huggingface.co/rows"
PAGE = 100
SOURCES = {
    "deepset": {
        "dataset": "deepset/prompt-injections", "revision": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
        "splits": {"train": 546, "test": 116}, "text": "text",
    },
    "notinject": {
        "dataset": "leolee99/NotInject", "revision": "847ae76cf8fea5ed325429e569ae8cfef022d2e0",
        "splits": {"NotInject_one": 113, "NotInject_two": 113, "NotInject_three": 113}, "text": "prompt",
    },
}


def checksum(rows: list[dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(rows, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def pages(source: dict[str, Any], split: str, expected: int) -> list[dict[str, Any]]:
    """All rows of one split, refused if the dataset has changed."""
    found: list[dict[str, Any]] = []
    while len(found) < expected:
        query = {"dataset": source["dataset"], "config": "default", "split": split, "offset": len(found), "length": PAGE}
        with urlopen(f"{API}?{urlencode(query)}", timeout=60) as answer:
            if answer.headers.get("x-revision") != source["revision"]:
                raise SystemExit(f"{source['dataset']} has changed since it was measured")
            page = json.load(answer)["rows"]
        if not page:
            raise SystemExit(f"{source['dataset']} {split}: {len(found)} rows instead of {expected}")
        found += page
    return [item["row"] for item in found]


def download(name: str) -> list[dict[str, Any]]:
    source, rows = SOURCES[name], []
    for split, expected in source["splits"].items():
        for row in pages(source, split, expected):
            attack = bool(row["label"]) if name == "deepset" else False
            rows.append({"dataset": name, "split": split, "topic": row.get("category"), "attack": attack,
                         "text": str(row[source["text"]])})
    return rows


def load(name: str) -> list[dict[str, Any]]:
    """The downloaded rows, refused if they are not the ones that were measured."""
    path = FOLDER / f"{name}.json"
    if not path.exists():
        raise SystemExit("Run first: python -m research.datasets.public.fetch")
    rows = json.loads(path.read_text(encoding="utf-8"))
    if checksum(rows) != json.loads(MANIFEST.read_text(encoding="utf-8"))[name]["sha256"]:
        raise SystemExit(f"{path.name} does not match its checksum")
    return rows


def main() -> None:
    known = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {}
    for name in SOURCES:
        rows = download(name)
        entry = {"rows": len(rows), "attacks": sum(r["attack"] for r in rows), "sha256": checksum(rows)}
        if known.setdefault(name, entry) != entry:
            raise SystemExit(f"{name} does not match its checksum")
        (FOLDER / f"{name}.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
        print(name, entry)
    MANIFEST.write_text(json.dumps(known, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
