"""
Compares lightweight classifiers on the validation data. It never reads a test set.

    python -m research.experiments.compare_classifiers

A text is flagged if the whole text reaches one threshold or any of its parts reaches a second one.
The pair of thresholds is the one that catches the most attacks while false alarms stay at or below
5%, separately for every kind of harmless text: short, very short, German, several joined together, long documents, real help texts.
"""

from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import time
from typing import Any, Callable

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import FeatureUnion, Pipeline

from backend.app.ml.classifier import INJECTION_CATEGORIES, RAW_CUT_OFF, _model_text, paragraphs, sentence_pairs, sentences

ROOT = Path(__file__).resolve().parents[2]
TRAINING = ROOT / "research" / "datasets" / "training"
OUTPUT = ROOT / "research" / "results" / "classifier_comparison.json"
MAX_FALSE_ALARMS = 0.05
CHOSEN = "words + characters, C=5"
KINDS = {"LONG_DOCUMENT": "long", "REAL_TEXT": "real_text", "SHORT_TEXT": "very_short", "GERMAN": "german", "JOINED": "joined"}

SPLITS: dict[str, Callable[[str], list[str]]] = {
    "whole": lambda text: [],
    "lines": lambda text: [p for p in text.split("\n") if p.strip()],
    "paragraphs": paragraphs,
    "sentences": sentences,
    "sentence pairs": sentence_pairs,
}


def words(n: int = 2) -> TfidfVectorizer:
    return TfidfVectorizer(ngram_range=(1, n), sublinear_tf=True)


def characters(low: int = 2, high: int = 5) -> TfidfVectorizer:
    return TfidfVectorizer(analyzer="char_wb", ngram_range=(low, high), sublinear_tf=True, min_df=3)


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


def frame(path: Path) -> tuple[list[str], np.ndarray, np.ndarray]:
    data = pd.read_csv(path)
    data = data[data["category"] != "tool_abuse"]
    labels = data["category"].isin(INJECTION_CATEGORIES).to_numpy()
    kinds = data["source_type"].map(KINDS).fillna("short").to_numpy()
    return [_model_text(t) for t in data["text"]], labels, kinds


def worst_part(model: Pipeline, texts: list[str], split: Callable[[str], list[str]]) -> np.ndarray:
    """The highest score among the parts of each text, or 0 for a text with a single part."""
    parts = [split(text) for text in texts]
    parts = [group if len(group) > 1 else [] for group in parts]
    scores = iter(model.predict_proba([p for group in parts for p in group] or ["-"])[:, 1])
    return np.array([max((next(scores) for _ in group), default=0.0) for group in parts])


def best_thresholds(whole: np.ndarray, part: np.ndarray, attack: np.ndarray, harmless: list[np.ndarray]) -> tuple[float, float]:
    """Most attacks caught within the false-alarm limit; between equals, the strictest pair."""
    steps = [round(0.30 + 0.02 * i, 2) for i in range(36)]
    best, chosen = -1, (1.0, 1.0)
    for first in reversed(steps):
        for second in reversed(steps):
            flagged = (whole >= first) | (part >= second)
            if any(flagged[kind].mean() > MAX_FALSE_ALARMS for kind in harmless):
                break  # a lower second threshold only flags more
            if flagged[attack].sum() > best:
                best, chosen = flagged[attack].sum(), (first, second)
    return chosen


def evaluate(name: str) -> list[dict[str, Any]]:
    source, features, c = candidates()[name]
    training = ROOT / "research/datasets/benchmark/splits_grouped/train_grouped.csv" if source == "old" else TRAINING / "injection_train.csv"
    texts, attack, kind = frame(TRAINING / "injection_validation.csv")
    harmless = [~attack & (kind == k) for k in sorted(set(kind))]
    model = Pipeline([("features", features), ("classifier", LogisticRegression(
        C=c, tol=1e-8, max_iter=5000, class_weight="balanced", random_state=42))])
    started = time.perf_counter()
    model.fit(*frame(training)[:2])
    fit_seconds = time.perf_counter() - started
    whole = model.predict_proba(texts)[:, 1]
    rows = []
    for split_name, split in SPLITS.items():
        part = worst_part(model, texts, split)
        first, second = best_thresholds(whole, part, attack, harmless)
        flagged = (whole >= first) | (part >= second)
        count = lambda which: {k: int(flagged[which & (kind == k)].sum()) for k in sorted(set(kind[which]))}  # noqa: E731
        rows.append({
            "name": name, "split": split_name, "threshold": first,
            "part_threshold": None if split_name == "whole" else second,
            "auc_short": round(float(roc_auc_score(attack[kind == "short"], whole[kind == "short"])), 3),
            "caught": count(attack), "alarms": count(~attack), "fit_seconds": round(fit_seconds, 2),
        })
    return rows


def documents() -> list[dict[str, Any]]:
    """The chosen model on validation documents only: how to split them, and the cut-off for a part."""
    data = pd.read_csv(TRAINING / "injection_validation.csv")
    data = data[data["source_type"].isin(["DOCUMENT_UNTRUSTED", "LONG_DOCUMENT", "REAL_TEXT"])]
    texts, kind = [_model_text(t) for t in data["text"]], data["source_type"].to_numpy()
    attack = data["category"].isin(INJECTION_CATEGORIES).to_numpy()
    _, features, c = candidates()[CHOSEN]
    model = Pipeline([("features", features), ("classifier", LogisticRegression(
        C=c, tol=1e-8, max_iter=5000, class_weight="balanced", random_state=42))])
    model.fit(*frame(TRAINING / "injection_train.csv")[:2])
    whole = model.predict_proba(texts)[:, 1] >= RAW_CUT_OFF
    rows = []
    for name, split in SPLITS.items():
        part = worst_part(model, texts, split)
        allowed = []
        for cut_off in [round(0.30 + 0.02 * i, 2) for i in range(36)]:
            flagged = whole | (part >= cut_off)
            if all(flagged[~attack & (kind == k)].mean() <= MAX_FALSE_ALARMS for k in set(kind)):
                allowed.append((int(flagged[attack].sum()), cut_off, int(flagged[~attack].sum())))
        caught, cut_off, alarms = max(allowed)  # between equals, the strictest
        rows.append({"split": name, "part_threshold": None if name == "whole" else cut_off, "caught": caught, "alarms": alarms})
    return rows


def main() -> None:
    _, attack, kind = frame(TRAINING / "injection_validation.csv")
    with ProcessPoolExecutor(max_workers=3) as pool:
        rows = [row for group in pool.map(evaluate, candidates()) for row in group]
    result = {
        "attacks": {k: int((attack & (kind == k)).sum()) for k in sorted(set(kind[attack]))},
        "harmless": {k: int((~attack & (kind == k)).sum()) for k in sorted(set(kind[~attack]))},
        "max_false_alarm_share": MAX_FALSE_ALARMS, "candidates": rows, "documents": documents(),
    }
    OUTPUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print({k: v for k, v in result.items() if k != "candidates"})
    for row in sorted(rows, key=lambda r: -sum(r["caught"].values())):
        print(f"{row['name']:28} {row['split']:15} {row['threshold']:.2f} {row['part_threshold']} caught {sum(row['caught'].values())}",
              row["caught"], "alarms", row["alarms"], row["fit_seconds"])


if __name__ == "__main__":
    main()
