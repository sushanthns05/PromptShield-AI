import hashlib
from math import log
import re
from typing import Any, Iterable

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from backend.app.detection.normalizer import normalize
from backend.app.privacy.pii_detector import redact_sensitive_data

INJECTION_CATEGORIES = frozenset({"direct_injection", "indirect_injection", "mixed_adversarial"})

# At or above this confidence a "malicious" prediction is enough to hold the input for review.
# Chosen on validation data only; see docs/BENCHMARK_METHODOLOGY.md.
# A single paragraph needs stronger evidence, because a long text has many that could look odd.
REVIEW_CONFIDENCE = 0.50
PARAGRAPH_CONFIDENCE = 0.745
# The best cut-off on validation data was a raw score of 0.40. The scores are shifted so that this
# point reads as 0.50 and "malicious" always means "needs review".
RAW_CUT_OFF = 0.40
REGULARIZATION = 5.0
LONGEST_PHRASE = 2  # words

_BLANK_LINE = re.compile(r"\n\s*\n")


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
    TF-IDF + Logistic Regression model that recognises prompt injection.

    Chosen in research/experiments/compare_classifiers.py: within the same false-alarm limits it
    caught about as many validation attacks as larger models that also look at parts of words.
    """

    def __init__(self):
        self.model = Pipeline([
            (
                "tfidf",
                TfidfVectorizer(ngram_range=(1, LONGEST_PHRASE), sublinear_tf=True),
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
        settings = f"{LONGEST_PHRASE} {REGULARIZATION} {RAW_CUT_OFF} {PARAGRAPH_CONFIDENCE} {REVIEW_CONFIDENCE}\n"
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

    def predict(self, prompt):
        if not self.is_trained:
            raise RuntimeError("Model has not been trained")

        # One bad paragraph in a long text is diluted by the rest, so each is also judged alone
        text = _model_text(prompt)
        paragraphs = [part for part in _BLANK_LINE.split(text) if part.strip()]
        scores = self.model.predict_proba([text, *(paragraphs if len(paragraphs) > 1 else [])])[:, 1]
        malicious = float(scores[0])
        worst = float(scores.max())
        if worst >= PARAGRAPH_CONFIDENCE:
            malicious = worst
        class_id = int(malicious >= 0.5)

        return {
            "prediction": "malicious" if class_id == 1 else "benign",
            "confidence": round(max(malicious, 1 - malicious), 4),
            "class_id": class_id,
        }
