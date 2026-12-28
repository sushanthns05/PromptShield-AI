import logging
from typing import Any, Optional

from backend.app.detection.rule_detector import describe, detect_prompt_injection
from backend.app.ml.classifier import PromptClassifier, needs_review
from backend.app.privacy.pii_detector import (
    assess_sensitive_data,
    describe_types,
    redact_sensitive_data,
)

logger = logging.getLogger("promptshield.risk_engine")

BLOCK_SCORE = 60  # injection evidence at or above this is blocked
REVIEW_SCORE = 30  # inputs held for review are at least medium risk


class RiskAssessment:
    """Structured result of the multi-layer risk assessment."""

    def __init__(
        self,
        decision: str,
        risk_score: int,
        risk_level: str,
        sanitized_prompt: Optional[str],
        reasons: list[str],
        rule_findings: list[dict[str, Any]],
        ml_prediction: dict[str, Any],
        sensitive_findings: list[dict[str, Any]],
    ):
        self.decision = decision
        self.risk_score = risk_score
        self.risk_level = risk_level
        self.sanitized_prompt = sanitized_prompt
        self.reasons = reasons
        self.rule_findings = rule_findings
        self.ml_prediction = ml_prediction
        self.sensitive_findings = sensitive_findings

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "sanitized_prompt": self.sanitized_prompt,
            "reasons": self.reasons,
            "details": {
                "rule_findings": self.rule_findings,
                "ml_prediction": self.ml_prediction,
                "sensitive_data_findings": self.sensitive_findings,
            },
        }


class RiskEngine:
    """
    Multi-layer risk calculation and policy enforcement engine.

    Integrates:
    - Rule-based prompt injection detection (deterministic boundary enforcement)
    - Machine learning threat classification (supporting risk signal)
    - Sensitive data & credential detection and redaction (privacy & secret protection)
    """

    def __init__(self, classifier: Optional[PromptClassifier] = None):
        self.classifier = classifier

    def evaluate(self, prompt: str) -> RiskAssessment:
        if not isinstance(prompt, str):
            raise TypeError("Prompt must be a string")

        reasons: list[str] = []

        # 1. Rule-Based Threat Detection
        rule_findings = detect_prompt_injection(prompt)
        high_severity_rules = [f for f in rule_findings if f.get("severity") == "high"]
        medium_severity_rules = [f for f in rule_findings if f.get("severity") == "medium"]

        rule_score = 0
        if high_severity_rules:
            rule_score += 80
            for f in high_severity_rules:
                reasons.append(
                    f"High-severity prompt injection detected: {describe(f)}"
                )
        if medium_severity_rules:
            rule_score += len(medium_severity_rules) * 25
            for f in medium_severity_rules:
                reasons.append(
                    f"Medium-severity prompt injection pattern: {describe(f)}"
                )

        # 2. Sensitive Data & Secret Detection
        safe_sensitive_findings, sensitive_score = assess_sensitive_data(prompt)
        if safe_sensitive_findings:
            reasons.append(f"Sensitive data detected: {describe_types(safe_sensitive_findings)}")

        # 3. Machine Learning Threat Classifier (Supporting Signal)
        ml_result: dict[str, Any] = {
            "prediction": "unavailable",
            "confidence": 0.0,
            "class_id": None,
            "status": "unavailable",
        }
        ml_score = 0

        if self.classifier is not None:
            try:
                if getattr(self.classifier, "is_trained", False):
                    pred = self.classifier.predict(prompt)
                    confidence = float(pred.get("confidence", 0.0))
                    prediction = str(pred.get("prediction", "unknown"))

                    ml_result = {
                        "prediction": prediction,
                        "confidence": confidence,
                        "class_id": pred.get("class_id"),
                        "status": "success",
                    }

                    if prediction == "malicious":
                        # Supporting risk signal contribution: up to 30 points
                        ml_score = int(round(confidence * 30))
                        reasons.append(
                            f"ML classifier flagged potential threat (confidence: {confidence:.4f})"
                        )
                else:
                    ml_result["status"] = "not_trained"
            except Exception as exc:
                logger.warning("ML prediction failed safely: %s", exc)
                ml_result["status"] = "error"
                ml_result["error"] = "ML prediction error"

        # 4. Composite Risk Score (0 - 100)
        total_raw_score = rule_score + sensitive_score + ml_score
        risk_score = min(100, max(0, total_raw_score))

        # 5. Policy Decision Enforcement
        # Injection is decided first: redacting personal data does not make an attack safe
        injection_score = rule_score + ml_score
        ml_review = needs_review(ml_result)

        if high_severity_rules:
            decision = "BLOCK"
        elif injection_score >= BLOCK_SCORE:
            decision = "BLOCK"
            reasons.append("High risk threshold exceeded")
        elif medium_severity_rules or ml_review:
            decision = "REVIEW"
            risk_score = max(risk_score, REVIEW_SCORE)
            reasons.append("Held for human review: possible prompt injection")
        elif safe_sensitive_findings:
            decision = "SANITIZE"
            reasons.append("Sensitive data sanitized via redaction")
        else:
            decision = "ALLOW"
            if not reasons:
                reasons.append("Prompt passed all security checks")

        sanitized_prompt = None
        if decision == "SANITIZE":
            sanitized_prompt = redact_sensitive_data(prompt)
        elif decision == "ALLOW":
            sanitized_prompt = prompt

        # 6. Risk Level Classification
        if risk_score >= 80:
            risk_level = "critical"
        elif risk_score >= 60:
            risk_level = "high"
        elif risk_score >= 30:
            risk_level = "medium"
        else:
            risk_level = "low"

        return RiskAssessment(
            decision=decision,
            risk_score=risk_score,
            risk_level=risk_level,
            sanitized_prompt=sanitized_prompt,
            reasons=reasons,
            rule_findings=rule_findings,
            ml_prediction=ml_result,
            sensitive_findings=safe_sensitive_findings,
        )
