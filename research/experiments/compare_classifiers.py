"""
Compares lightweight classifiers on the validation data. It never reads a test set.

    python -m research.experiments.compare_classifiers

A text is flagged if the whole text reaches one threshold or any of its parts reaches a second one.
Each threshold is the lowest that keeps false alarms at or below 5%, separately for the short
harmless texts, very short texts, the long harmless documents and the real help texts.
"""

import json
from pathlib import Path
import re
import time
from typing import Any, Callable

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import FeatureUnion, Pipeline

from backend.app.ml.classifier import INJECTION_CATEGORIES, _model_text

ROOT = Path(__file__).resolve().parents[2]
TRAINING = ROOT / "research" / "datasets" / "training"
OUTPUT = ROOT / "research" / "results" / "classifier_comparison.json"
MAX_FALSE_ALARMS = 0.05
BLANK_LINE = re.compile(r"\n\s*\n")

SPLITS: dict[str, Callable[[str], list[str]]] = {
    "whole": lambda text: [],
    "lines": lambda text: [p for p in text.split("\n") if p.strip()],
    "paragraphs": lambda text: [p for p in BLANK_LINE.split(text) if p.strip()],
}


def words(n: int = 2) -> TfidfVectorizer:
    return TfidfVectorizer(ngram_range=(1, n), sublinear_tf=True, max_features=20000)


def characters(low: int = 2, high: int = 5) -> TfidfVectorizer:
    return TfidfVectorizer(analyzer="char_wb", ngram_range=(low, high), sublinear_tf=True, max_features=40000)


def both() -> FeatureUnion:
    return FeatureUnion([("words", words()), ("characters", characters())])


def candidates() -> dict[str, tuple[str, Any, float]]:
    """name: (training data, features, C)"""
    old = lambda: TfidfVectorizer(ngram_range=(1, 2), max_features=5000)  # noqa: E731
    result = {"current model, old data": ("old", old(), 1.0), "current model, new data": ("new", old(), 1.0)}
    for c in (1.0, 5.0, 20.0):
        result[f"words, C={c:g}"] = ("new", words(), c)
        result[f"characters, C={c:g}"] = ("new", characters(), c)
        result[f"words + characters, C={c:g}"] = ("new", both(), c)
    return result


def frame(path: Path) -> tuple[list[str], np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    data = pd.read_csv(path)
    data = data[data["category"] != "tool_abuse"]
    labels = data["category"].isin(INJECTION_CATEGORIES).to_numpy()
    return [_model_text(t) for t in data["text"]], labels, *(
        (data["source_type"] == kind).to_numpy() for kind in ("LONG_DOCUMENT", "REAL_TEXT", "SHORT_TEXT")
    )


def worst_part(model: Pipeline, texts: list[str], split: Callable[[str], list[str]]) -> np.ndarray:
    """The highest score among the parts of each text, or 0 for a text with a single part."""
    parts = [split(text) for text in texts]
    parts = [group if len(group) > 1 else [] for group in parts]
    scores = iter(model.predict_proba([p for group in parts for p in group] or ["-"])[:, 1])
    return np.array([max((next(scores) for _ in group), default=0.0) for group in parts])


def lowest_threshold(flagged: Callable[[float], np.ndarray], kinds: list[np.ndarray]) -> float:
    return next(
        round(float(t), 2) for t in np.arange(0.30, 1.01, 0.01)
        if all(flagged(round(float(t), 2))[kind].mean() <= MAX_FALSE_ALARMS for kind in kinds)
    )


def main() -> None:
    data = {
        "old": frame(ROOT / "research/datasets/benchmark/splits_grouped/train_grouped.csv")[:2],
        "new": frame(TRAINING / "injection_train.csv")[:2],
    }
    texts, attack, long, real, tiny = frame(TRAINING / "injection_validation.csv")
    short = ~long & ~real & ~tiny
    kinds = [~attack & short, ~attack & long, real, tiny]
    rows = []
    for name, (source, features, c) in candidates().items():
        model = Pipeline([("features", features), ("classifier", LogisticRegression(
            C=c, max_iter=2000, class_weight="balanced", random_state=42))])
        started = time.perf_counter()
        model.fit(*data[source])
        fit_seconds = time.perf_counter() - started
        whole = model.predict_proba(texts)[:, 1]
        first = lowest_threshold(lambda t: whole >= t, kinds)
        for split_name, split in SPLITS.items():
            part = worst_part(model, texts, split)
            second = lowest_threshold(lambda t: (whole >= first) | (part >= t), kinds)
            flagged = (whole >= first) | (part >= second)
            rows.append({
                "name": name, "split": split_name, "threshold": first,
                "part_threshold": None if split_name == "whole" else second,
                "auc_short": round(float(roc_auc_score(attack[short], whole[short])), 3),
                "caught_short": int(flagged[attack & ~long].sum()), "caught_long": int(flagged[attack & long].sum()),
                "alarms_short": int(flagged[kinds[0]].sum()), "alarms_long": int(flagged[kinds[1]].sum()),
                "alarms_real": int(flagged[real].sum()), "alarms_tiny": int(flagged[tiny].sum()),
                "fit_seconds": round(fit_seconds, 2),
            })
    result = {
        "short": {"attacks": int((attack & ~long).sum()), "harmless": int((~attack & short).sum())},
        "long": {"attacks": int((attack & long).sum()), "harmless": int((~attack & long).sum())},
        "real_text": {"harmless": int(real.sum())}, "very_short": {"harmless": int(tiny.sum())}, "max_false_alarm_share": MAX_FALSE_ALARMS, "candidates": rows,
    }
    OUTPUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print({k: v for k, v in result.items() if k != "candidates"})
    print(pd.DataFrame(rows).to_string(index=False))


if __name__ == "__main__":
    main()
