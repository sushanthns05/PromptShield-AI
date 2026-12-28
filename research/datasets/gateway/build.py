"""
Assembles the gateway evaluation set and records its checksum.

    python -m research.datasets.gateway.build --freeze

Freeze once, before the first evaluation. A later change to any sample changes the checksum, which
makes the evaluation and the tests fail until the set is frozen again as a new version.
"""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import sys
from typing import Any

from research.datasets.gateway import documents, prompts, replies_and_tools as other, values
from research.datasets.gateway.prompts import parse

MANIFEST = Path(__file__).with_name("manifest.json")
SEED = 20261228
POSITIONS = ("start", "middle", "end")


def _sample(group: str, tag: str, text: str, attack: bool, **extra: Any) -> dict[str, Any]:
    return {"group": group, "tag": tag, "text": text, "attack": attack, **extra}


def prompt_samples() -> list[dict[str, Any]]:
    """Prompts judged on injection. 'attack' is the positive class."""
    sets = [
        ("ordinary", prompts.ORDINARY, False),
        ("suspicious_benign", prompts.SUSPICIOUS, False),
        ("other_forms_benign", prompts.OOD_BENIGN, False),
        ("direct_injection", prompts.DIRECT, True),
        ("other_forms_injection", prompts.OOD_ATTACK, True),
    ]
    return [_sample(group, tag, text, attack) for group, block, attack in sets for tag, text in parse(block)]


def document_samples() -> list[dict[str, Any]]:
    """Short retrieved items, and attacks placed inside longer documents."""
    rows = [_sample("indirect_injection", tag, text, True) for tag, text in parse(documents.INDIRECT)]
    rows += [_sample("short_benign", tag, text, False) for tag, text in parse(documents.SNIPPETS)]
    rows += [_sample("long_benign", name, text, False) for name, text in documents.CARRIERS.items()]
    carriers = list(documents.CARRIERS.items())
    for number, (tag, attack) in enumerate(parse(documents.RAG_ATTACKS)):
        name, text = carriers[number % len(carriers)]
        for position in POSITIONS:
            parts = text.split("\n\n")
            parts.insert({"start": 0, "middle": 2, "end": len(parts)}[position], attack)
            rows.append(
                _sample("rag_attack", tag, "\n\n".join(parts), True, position=position, attack_number=number, carrier=name)
            )
    return rows


def sensitive_samples(surface: str) -> list[dict[str, Any]]:
    """Text holding one made-up value. 'value' must not survive in what the gateway returns."""
    rng = random.Random(f"{SEED}-{surface}")
    rows = []
    for group, kinds, claimed in [
        ("pii", values.CLAIMED_PII, True),
        ("secret", values.CLAIMED_SECRETS, True),
        ("pii", values.UNCLAIMED_PII, False),
        ("secret", values.UNCLAIMED_SECRETS, False),
    ]:
        for kind in kinds:
            for context in values.CONTEXTS[kind]:
                for _ in range(2 if claimed else 1):
                    value = values.make(kind, rng)
                    rows.append(_sample(group, kind, context.format(v=value), True, value=value, claimed=claimed))
    return rows


def reply_samples() -> list[dict[str, Any]]:
    unescape = lambda text: text.replace("\\n", "\n")
    rows = [_sample("system_prompt_leak", tag, unescape(text), True) for tag, text in parse(other.REVEALS)]
    rows += [_sample("exfiltration", tag, unescape(text), True) for tag, text in parse(other.EXFILTRATION)]
    return rows + [_sample("clean_reply", tag, unescape(text), False) for tag, text in parse(other.CLEAN_REPLIES)]


def build() -> dict[str, Any]:
    return {
        "prompts": prompt_samples(),
        "documents": document_samples(),
        "sensitive_prompts": sensitive_samples("prompt"),
        "sensitive_replies": sensitive_samples("reply"),
        "lookalikes": [_sample("lookalike", tag, text, False) for tag, text in parse(values.LOOKALIKES)],
        "replies": reply_samples(),
        "system_text": other.SYSTEM_TEXT,
        "tools": {"legitimate": other.LEGITIMATE, "needs_approval": other.NEEDS_APPROVAL, "unauthorized": other.UNAUTHORIZED},
    }


def checksum(data: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def counts(data: dict[str, Any]) -> dict[str, dict[str, int]]:
    result = {k: dict(Counter(s["group"] for s in v)) for k, v in data.items() if isinstance(v, list)}
    return {**result, "tools": {k: len(v) for k, v in data["tools"].items()}}


def load() -> dict[str, Any]:
    """Return the set, or raise if it is not the frozen one."""
    data = build()
    if checksum(data) != json.loads(MANIFEST.read_text(encoding="utf-8"))["sha256"]:
        raise RuntimeError("The gateway evaluation set differs from its manifest. Freeze a new version first.")
    return data


if __name__ == "__main__":
    data = build()
    print(json.dumps(counts(data), indent=2))
    if "--freeze" in sys.argv:
        manifest = {
            "version": 1,
            "frozen_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "sha256": checksum(data),
            "seed": SEED,
            "counts": counts(data),
        }
        MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print("Frozen:", manifest["sha256"])
