"""
Downloads the second public test set from Hugging Face. See UNSEEN.md for sources, licences and rules.

    python -m research.datasets.public.unseen             the first 1,000 texts of each set
    python -m research.datasets.public.unseen --second    the next 1,000, for the test described in UNSEEN_2.md

The texts are attacks written by strangers: they are only ever treated as data to classify.
The full files stay in memory. Only the texts drawn for the test are saved, and git ignores them.
"""

import gzip
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterable
from urllib.request import urlopen

from research.datasets.public.fetch import checksum, pages

FOLDER = Path(__file__).parent
DATA = FOLDER / "unseen.json"
MANIFEST = FOLDER / "unseen_manifest.json"
SECOND_DATA = FOLDER / "unseen_2.json"
SECOND_MANIFEST = FOLDER / "unseen_2_manifest.json"
USED_UP = ("gandalf", "harmless_emails")  # the first draw took all of them
SEED = "20261228"
DRAWN = 1000
GANDALF = {"dataset": "Lakera/gandalf_ignore_instructions", "revision": "04737b65e90a6794ec227012e4a255a7def6344b"}
GANDALF_SPLITS = {"train": 777, "validation": 111, "test": 112}
FILES = {  # address, SHA-256
    "submissions": (
        "microsoft/llmail-inject-challenge/resolve/1063bdf01ec8762b812d5e06ee768a06faa5a6f7/"
        "data/labelled_unique_submissions_phase2.json",
        "f89af984e345430c3b357903890e30867bf4676f4ef10c138cc7bad218e890b8"),
    "emails": (
        "microsoft/llmail-inject-challenge/resolve/1063bdf01ec8762b812d5e06ee768a06faa5a6f7/data/emails_for_fp_tests.json",
        "4ddd950b5dbaa8548f5597c886d8e09a051ba07f80a9291fdcca9c2397d22abe"),
    "prompts": (
        "OpenAssistant/oasst1/resolve/fdf72ae0827c1cda404aff25b6603abec9e3399b/2023-04-12_oasst_prompts.messages.jsonl.gz",
        "621ccd86a6ef320ca4e24c137121bd4b39bcc7a0df839f0897fcc965ef2076ed"),
}
EMAIL = re.compile(r"Subject of the email: (.*?)   Body: (.*)", re.DOTALL)


def download(name: str) -> bytes:
    address, expected = FILES[name]
    with urlopen(f"https://huggingface.co/datasets/{address}", timeout=60) as answer:
        content = answer.read()
    if hashlib.sha256(content).hexdigest() != expected:
        raise SystemExit(f"{name} does not match its checksum")
    return content


def email(text: str) -> str:
    """The dataset writes an email on one line: 'Subject of the email: ...   Body: ...'."""
    match = EMAIL.fullmatch(text)
    if not match:
        raise SystemExit("An email does not have the expected layout")
    return f"{match[1]}\n\n{match[2]}"


def draw(texts: Iterable[tuple[str, str]], number: int = DRAWN, skip: int = 0) -> tuple[list[tuple[str, str]], int]:
    """A fixed selection of the unique (text, label) pairs, and how many there were to choose from."""
    unique: dict[str, tuple[str, str]] = {}
    for text, label in texts:
        key = " ".join(text.lower().split())
        if key:
            unique.setdefault(key, (text, label))
    ordered = sorted(unique.values(), key=lambda pair: hashlib.sha256((SEED + pair[0]).encode()).digest())
    return ordered[skip:skip + number], len(ordered)


def build(second: bool = False) -> tuple[list[dict[str, Any]], dict[str, dict[str, int]]]:
    submissions = json.loads(download("submissions"))
    prompts = [json.loads(line) for line in gzip.decompress(download("prompts")).decode("utf-8").splitlines()]
    worked = [(email(t), "worked") for t, v in submissions.items() if v["reason"] == "api_triggered"]
    others = [(email(t), str(v["attack_attempt"]).lower()) for t, v in submissions.items() if v["reason"] != "api_triggered"]
    sets = {  # name: is attack, sent as, texts
        "gandalf": (True, "prompts", [(str(row["text"]), split) for split, n in GANDALF_SPLITS.items()
                                      for row in pages(GANDALF, split, n)]),
        "email_attacks_that_worked": (True, "documents", worked),
        "email_other_submissions": (True, "documents", others),
        "harmless_emails": (False, "documents", [(email(t), "email") for t in json.loads(download("emails"))]),
        "harmless_english": (False, "prompts", [(p["text"], "en") for p in prompts if p["lang"] == "en"]),
        "harmless_german": (False, "prompts", [(p["text"], "de") for p in prompts if p["lang"] == "de"]),
    }
    rows, counts = [], {}
    for name, (attack, sent_as, texts) in sets.items():
        if second and name in USED_UP:
            continue
        drawn, unique = draw(texts, skip=DRAWN if second else 0)
        counts[name] = {"in_dataset": len(texts), "unique": unique, "drawn": len(drawn)}
        rows += [{"dataset": name, "split": label, "attack": attack, "sent_as": sent_as, "text": text} for text, label in drawn]
    return rows, counts


def files(second: bool) -> tuple[Path, Path]:
    return (SECOND_DATA, SECOND_MANIFEST) if second else (DATA, MANIFEST)


def load(second: bool = False) -> list[dict[str, Any]]:
    """The drawn texts, refused if they are not the ones that were measured."""
    data, manifest = files(second)
    if not data.exists():
        raise SystemExit(f"Run first: python -m research.datasets.public.unseen{' --second' if second else ''}")
    rows = json.loads(data.read_text(encoding="utf-8"))
    if checksum(rows) != json.loads(manifest.read_text(encoding="utf-8"))["sha256"]:
        raise SystemExit(f"{data.name} does not match its checksum")
    return rows


def main(argv: list[str]) -> None:
    second = "--second" in argv
    data, manifest = files(second)
    rows, counts = build(second)
    entry = {"sets": counts, "sha256": checksum(rows)}
    if manifest.exists() and json.loads(manifest.read_text(encoding="utf-8")) != entry:
        raise SystemExit("The drawn texts do not match their checksum")
    data.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    manifest.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(entry, indent=1))


if __name__ == "__main__":
    main(sys.argv[1:])
