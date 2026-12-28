import hashlib
from math import exp, log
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
RAW_PART_CUT_OFF = 0.76  # two neighbouring sentences of a prompt
RAW_PARAGRAPH_CUT_OFF = 0.66  # a paragraph of a document
REGULARIZATION = 5.0
LONGEST_PHRASE = 2  # words
LETTER_GROUPS = (2, 5)  # shortest and longest part of a word
RAREST_GROUP = 3  # training texts that must contain a letter group


def _shifted(raw: float) -> float:
    """Scores are shifted so that the cut-off reads as 0.50: "malicious" always means "needs review"."""
    return 1 / (1 + exp(log(RAW_CUT_OFF / (1 - RAW_CUT_OFF)) - log(raw / (1 - raw))))


PART_CONFIDENCE = _shifted(RAW_PART_CUT_OFF)
PARAGRAPH_CONFIDENCE = _shifted(RAW_PARAGRAPH_CUT_OFF)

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


class PromptClassifier:
    """
    TF-IDF + Logistic Regression model that recognises prompt injection, from words and parts of words.

    Chosen in research/experiments/compare_classifiers.py on validation data.
    """

    def __init__(self):
        self.model = Pipeline([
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

        self.is_trained = False
        self.training_id: str | None = None

    def fit(self, texts: Iterable[str], labels: Iterable[int]) -> None:
        inputs = [_model_text(str(text)) for text in texts]
        targets = [int(label) for label in labels]
        self.model.fit(inputs, targets)
        self.model.named_steps["classifier"].intercept_ -= log(RAW_CUT_OFF / (1 - RAW_CUT_OFF))
        # Identifies the data and settings, so a benchmark can be matched to a running gateway
        settings = f"{LONGEST_PHRASE} {LETTER_GROUPS} {RAREST_GROUP} {REGULARIZATION} {RAW_CUT_OFF} {RAW_PART_CUT_OFF} {RAW_PARAGRAPH_CUT_OFF} {REVIEW_CONFIDENCE}\n"
        content = settings + "\n".join(sorted(f"{label}\t{text}" for text, label in zip(inputs, targets)))
        self.training_id = hashlib.sha256(content.encode("utf-8")).hexdigest()[:12]
        self.is_trained = True

    def fit_frame(self, data: pd.DataFrame) -> None:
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
        self.fit(data["text" if "text" in data.columns else "prompt"], labels)

    def train(self, csv_path) -> None:
        self.fit_frame(pd.read_csv(csv_path))

    def predict(self, prompt, document: bool = False):
        """
        Judge the whole text and its parts. Documents are split into paragraphs and prompts into
        pairs of sentences: on validation data each worked better for its own kind of text.
        """
        if not self.is_trained:
            raise RuntimeError("Model has not been trained")

        text = _model_text(prompt)
        parts, enough = (paragraphs(text), PARAGRAPH_CONFIDENCE) if document else (sentence_pairs(text), PART_CONFIDENCE)
        scores = self.model.predict_proba([text, *(parts if len(parts) > 1 else [])])[:, 1]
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
