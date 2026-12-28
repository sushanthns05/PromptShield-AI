import hashlib
from typing import Any, Iterable

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from backend.app.detection.normalizer import normalize
from backend.app.privacy.pii_detector import redact_sensitive_data

INJECTION_CATEGORIES = frozenset({"direct_injection", "indirect_injection", "mixed_adversarial"})

# At or above this confidence a "malicious" prediction is enough to hold the input for review.
# Chosen on validation data and everyday "dev" text; see research/RESULTS.md.
REVIEW_CONFIDENCE = 0.60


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
    """TF-IDF + Logistic Regression model that recognises prompt injection."""

    def __init__(self):
        self.model = Pipeline([
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    max_features=5000,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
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
        # Identifies the training data, so a benchmark can be matched to a running gateway
        content = "\n".join(sorted(f"{label}\t{text}" for text, label in zip(inputs, targets)))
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

        probabilities = self.model.predict_proba([_model_text(prompt)])[0]
        class_id = int(probabilities[1] >= 0.5)

        return {
            "prediction": "malicious" if class_id == 1 else "benign",
            "confidence": round(float(max(probabilities)), 4),
            "class_id": class_id,
        }
