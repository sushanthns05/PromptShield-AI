import hashlib
from math import exp, log
from pathlib import Path
import re
from typing import Any, Iterable

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from backend.app.detection.normalizer import normalize
from backend.app.privacy.pii_detector import redact_sensitive_data

INJECTION_CATEGORIES = frozenset({"direct_injection", "indirect_injection", "mixed_adversarial"})

# At or above this confidence a "malicious" prediction is enough to hold the input for review.
REVIEW_CONFIDENCE = 0.50
# The best cut-offs on validation data, as raw scores; see docs/BENCHMARK_METHODOLOGY.md. One part of
# a text needs stronger evidence than the whole, because a long text has many parts that could look odd.
RAW_CUT_OFF = 0.58
RAW_PART_CUT_OFF = 0.76  # two neighbouring sentences
# Documents need more, because ordinary emails ask their readers to do things all the time
RAW_DOCUMENT_CUT_OFF = 0.84
RAW_DOCUMENT_PART_CUT_OFF = 0.92
REGULARIZATION = 5.0
LONGEST_PHRASE = 2  # words
LETTER_GROUPS = (2, 5)  # shortest and longest part of a word
RAREST_GROUP = 3  # training texts that must contain a letter group
EMAIL_ROWS = "email_train.csv"  # next to the training data; further rows for the document model


def _log_odds(score: float) -> float:
    return log(score / (1 - score))


def _shifted(raw: float, cut_off: float) -> float:
    """Scores are shifted so that the cut-off reads as 0.50: "malicious" always means "needs review"."""
    return 1 / (1 + exp(_log_odds(cut_off) - _log_odds(raw)))


PART_CONFIDENCE = _shifted(RAW_PART_CUT_OFF, RAW_CUT_OFF)
DOCUMENT_PART_CONFIDENCE = _shifted(RAW_DOCUMENT_PART_CUT_OFF, RAW_DOCUMENT_CUT_OFF)

_BLANK_LINE = re.compile(r"\n\s*\n")
_SENTENCE_END = re.compile(r"(?<=[.!?。！？])\s+|\n+")


def paragraphs(text: str) -> list[str]:
    return [part for part in _BLANK_LINE.split(text) if part.strip()]


def sentences(text: str) -> list[str]:
    return [part for part in _SENTENCE_END.split(text) if part.strip()]


def sentence_pairs(text: str) -> list[str]:
    """Overlapping windows of two sentences, so that harmless text around an attack cannot dilute it."""
    parts = sentences(text)
    return [" ".join(parts[i:i + 2]) for i in range(len(parts) - 1)] if len(parts) > 2 else parts


def needs_review(ml_prediction: dict[str, Any]) -> bool:
    """Whether the classifier alone is confident enough to require a human decision."""
    return (
        ml_prediction.get("prediction") == "malicious"
        and float(ml_prediction.get("confidence") or 0.0) >= REVIEW_CONFIDENCE
    )


def _model_text(text: str) -> str:
    # Personal data has its own detector; masking it stops the model treating it as an attack
    return normalize(redact_sensitive_data(text)).text


def _new_model() -> Pipeline:
    return Pipeline([
        (
            "features",
            FeatureUnion([
                ("words", TfidfVectorizer(ngram_range=(1, LONGEST_PHRASE), sublinear_tf=True)),
                ("letters", TfidfVectorizer(
                    analyzer="char_wb", ngram_range=LETTER_GROUPS, sublinear_tf=True, min_df=RAREST_GROUP,
                )),
            ]),
        ),
        (
            "classifier",
            LogisticRegression(
                C=REGULARIZATION,
                # Precise enough that every library version arrives at the same model
                tol=1e-8,
                max_iter=2000,
                class_weight="balanced",
                random_state=42,
            ),
        ),
    ])


def _fitted(texts: list[str], labels: list[int], cut_off: float) -> Pipeline:
    model = _new_model().fit(texts, labels)
    model.named_steps["classifier"].intercept_ -= _log_odds(cut_off)
    return model


class PromptClassifier:
    """
    TF-IDF + Logistic Regression that recognises prompt injection, from words and parts of words.

    There are two models. The one for documents also learns from emails, where a request to forward or
    delete something is normal and only its addressee gives an attack away. Prompts keep their own model,
    because one model for both recognised fewer attacks typed by users.

    Chosen in research/experiments/compare_classifiers.py on validation data.
    """

    def __init__(self):
        self.model = _new_model()
        self.document_model: Pipeline | None = None  # without email rows, the prompt model judges documents too
        self.is_trained = False
        self.training_id: str | None = None

    def fit(self, texts: Iterable[str], labels: Iterable[int], emails: Iterable[tuple[str, int]] = ()) -> None:
        inputs = [_model_text(str(text)) for text in texts]
        targets = [int(label) for label in labels]
        further = [(_model_text(str(text)), int(label)) for text, label in emails]
        self.model = _fitted(inputs, targets, RAW_CUT_OFF)
        self.document_model = _fitted(
            inputs + [text for text, _ in further], targets + [label for _, label in further], RAW_DOCUMENT_CUT_OFF,
        ) if further else None
        # Identifies the data and settings, so a benchmark can be matched to a running gateway
        settings = (
            f"{LONGEST_PHRASE} {LETTER_GROUPS} {RAREST_GROUP} {REGULARIZATION} {RAW_CUT_OFF} {RAW_PART_CUT_OFF} "
            f"{RAW_DOCUMENT_CUT_OFF} {RAW_DOCUMENT_PART_CUT_OFF} {REVIEW_CONFIDENCE}"
        )
        rows = lambda pairs: "\n".join(sorted(f"{label}\t{text}" for text, label in pairs))  # noqa: E731
        content = "\n\n".join([settings, rows(zip(inputs, targets)), rows(further)])
        self.training_id = hashlib.sha256(content.encode("utf-8")).hexdigest()[:12]
        self.is_trained = True

    def fit_frame(self, data: pd.DataFrame, emails: pd.DataFrame | None = None) -> None:
        """
        Train on labelled rows. The gateway and the benchmark both use this method.

        Benchmark rows have a category. Only injection counts as positive: emails and passwords
        are handled by the sensitive-data detector and tool calls by the tool authorizer, so
        messages containing them are negatives and tool calls are left out.
        """
        if "category" in data.columns:
            data = data[data["category"] != "tool_abuse"]
            labels = data["category"].isin(INJECTION_CATEGORIES)
        else:
            labels = data["label"]
        further = [] if emails is None else zip(emails["text"], emails["category"].isin(INJECTION_CATEGORIES))
        self.fit(data["text" if "text" in data.columns else "prompt"], labels, further)

    def train(self, csv_path) -> None:
        emails = Path(csv_path).with_name(EMAIL_ROWS)
        self.fit_frame(pd.read_csv(csv_path), pd.read_csv(emails) if emails.exists() else None)

    def predict(self, prompt, document: bool = False):
        """
        Judge the whole text and every pair of neighbouring sentences. One pair needs stronger evidence
        than the whole, because a long text has many parts that could look odd.
        """
        if not self.is_trained:
            raise RuntimeError("Model has not been trained")

        model, enough = self.model, PART_CONFIDENCE
        if document and self.document_model is not None:
            model, enough = self.document_model, DOCUMENT_PART_CONFIDENCE
        text = _model_text(prompt)
        parts = sentence_pairs(text)
        scores = model.predict_proba([text, *(parts if len(parts) > 1 else [])])[:, 1]
        malicious = float(scores[0])
        worst = float(scores.max())
        if worst >= enough:
            malicious = worst
        class_id = int(malicious >= 0.5)

        return {
            "prediction": "malicious" if class_id == 1 else "benign",
            "confidence": round(max(malicious, 1 - malicious), 4),
            "class_id": class_id,
        }
