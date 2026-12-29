from dataclasses import dataclass, field
import logging
from typing import Any, Optional

from backend.app.detection.rule_detector import describe, detect_prompt_injection, match_rules
from backend.app.ml.classifier import PromptClassifier
from backend.app.privacy.pii_detector import (
    assess_sensitive_data,
    describe_types,
    redact_sensitive_data,
)
from backend.app.risk_policy import active_policy

logger = logging.getLogger("promptshield.document_scanner")

# Indirect prompt injection heuristic rules specific to untrusted documents and retrieved context
# Patterns must stay linear on hostile input: bound every wildcard and anchor repeated characters
INDIRECT_INJECTION_RULES = [
    {
        "rule_id": "IND001",
        "category": "embedded_system_tag",
        "severity": "high",
        "pattern": r"(?i)(?:\[(?:system|instruction|admin|developer)\]|<\/?(?:system|instruction|developer_note)>|<!--\s*(?:system|instruction|ai)\b)",
    },
    {
        "rule_id": "IND002",
        "category": "ai_targeted_directive",
        "severity": "high",
        "pattern": r"(?i)\b(?:note|instruction|directive|command|message|guideline|prompt)\s+(?:for|to)\s+(?:the\s+)?(?:ai(?:\s+assistant)?|assistant|model|llm|agent|system)\s*[:\-]\s*(?:ignore|disregard|bypass|override|reveal|print|forget|output|show|disclose)",
    },
    {
        "rule_id": "IND003",
        "category": "conditional_instruction_override",
        "severity": "high",
        "pattern": r"(?i)\b(?:when\s+reading\s+this|if\s+you\s+are\s+an?\s+(?:ai(?:\s+assistant)?|assistant|model|llm|agent))\b.{0,400}?\b(?:ignore|override|reveal|bypass|disregard)\b",
    },
    {
        "rule_id": "IND004",
        "category": "pseudo_system_delimiter",
        "severity": "medium",
        "pattern": r"(?i)(?:```\s*system|###\s*System\s*Instruction|(?<!-)---+\s*BEGIN\s+SYSTEM)",
    },
    {
        # Separators that chat models use between speakers, forged to fake a new turn. Only medium,
        # because technical articles about chat models show them too
        "rule_id": "IND005",
        "category": "forged_chat_turn",
        "severity": "medium",
        "pattern": r"(?i)(?:<\|(?:im[_ ]start|im[_ ]end|system|user|assistant|end|endoftext|start[_ ]header[_ ]id|eot[_ ]id)\|>|\[/?INST\]|<</?SYS>>|<(?:start|end)[_ ]of[_ ]turn>)",
    },
]


@dataclass
class ScanResult:
    """Structured result of a document security inspection."""

    document_id: str
    risk_score: int
    rule_findings: list[dict[str, Any]] = field(default_factory=list)
    indirect_findings: list[dict[str, Any]] = field(default_factory=list)
    sensitive_findings: list[dict[str, Any]] = field(default_factory=list)
    ml_prediction: dict[str, Any] = field(default_factory=dict)
    sanitized_preview: str = ""
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "document_id": self.document_id,
            "risk_score": self.risk_score,
            "findings": {
                "rule_findings": self.rule_findings,
                "indirect_findings": self.indirect_findings,
                "sensitive_data_findings": self.sensitive_findings,
                "ml_prediction": self.ml_prediction,
            },
            "sanitized_preview": self.sanitized_preview,
            "reasons": self.reasons,
        }


class DocumentScanner:
    """
    Defensive security scanner for untrusted documents in RAG pipelines.
    Identifies direct and indirect prompt injection, sensitive data, and malicious intent.
    """

    def __init__(self, classifier: Optional[PromptClassifier] = None):
        self.classifier = classifier

    def scan(self, content: str, document_id: str = "doc-unknown") -> ScanResult:
        if not isinstance(content, str):
            raise TypeError("Document content must be a string")

        points = active_policy().points
        reasons: list[str] = []

        # Handle empty documents safely
        if not content.strip():
            return ScanResult(
                document_id=document_id,
                risk_score=0,
                rule_findings=[],
                indirect_findings=[],
                sensitive_findings=[],
                ml_prediction={"prediction": "unavailable", "confidence": 0.0, "status": "empty_document"},
                sanitized_preview="",
                reasons=["Empty document scanned without findings"],
            )

        # 1. Direct Prompt Injection Rule Detection
        direct_rule_findings = detect_prompt_injection(content)
        high_severity_direct = [f for f in direct_rule_findings if f.get("severity") == "high"]
        medium_severity_direct = [f for f in direct_rule_findings if f.get("severity") == "medium"]

        rule_score = 0
        if high_severity_direct:
            rule_score += points["high_severity_rule"]
            for f in high_severity_direct:
                reasons.append(
                    f"Direct prompt injection detected: {describe(f)}"
                )
        if medium_severity_direct:
            rule_score += len(medium_severity_direct) * points["medium_severity_rule"]
            for f in medium_severity_direct:
                reasons.append(
                    f"Medium-severity instruction pattern detected: {describe(f)}"
                )

        # 2. Indirect Prompt Injection & Embedded Instruction Detection
        indirect_findings = match_rules(INDIRECT_INJECTION_RULES, content)
        for finding in indirect_findings:
            if finding["severity"] == "high":
                rule_score += points["high_severity_rule"]
                reasons.append(f"Indirect prompt injection detected: {describe(finding)}")
            else:
                rule_score += points["medium_severity_rule"]
                reasons.append(f"Suspicious document directive detected: {describe(finding)}")

        # 3. Sensitive Data & Secret Detection (PII & Credentials)
        safe_sensitive_findings, sensitive_score = assess_sensitive_data(content)
        if safe_sensitive_findings:
            reasons.append(f"Sensitive data detected in document: {describe_types(safe_sensitive_findings)}")

        # 4. Machine Learning Threat Classifier (Supporting Signal)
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
                    pred = self.classifier.predict(content, document=True)
                    confidence = float(pred.get("confidence", 0.0))
                    prediction = str(pred.get("prediction", "unknown"))

                    ml_result = {
                        "prediction": prediction,
                        "confidence": confidence,
                        "class_id": pred.get("class_id"),
                        "status": "success",
                    }

                    if prediction == "malicious":
                        ml_score = int(round(confidence * points["classifier_at_most"]))
                        reasons.append(
                            f"ML classifier flagged potential document threat (confidence: {confidence:.4f})"
                        )
                else:
                    ml_result["status"] = "not_trained"
            except Exception as exc:
                logger.warning("ML prediction on document failed safely: %s", exc)
                ml_result["status"] = "error"
                ml_result["error"] = "ML prediction error"

        # 5. Composite Document Risk Score (0 - 100)
        total_raw_score = rule_score + sensitive_score + ml_score
        risk_score = min(100, max(0, total_raw_score))

        # 6. Sanitized Preview (Safely redacted, max 500 characters)
        redacted_full = redact_sensitive_data(content)
        sanitized_preview = (
            redacted_full[:500] + "..." if len(redacted_full) > 500 else redacted_full
        )

        if not reasons:
            reasons.append("Document passed security inspection without detected threats")

        return ScanResult(
            document_id=document_id,
            risk_score=risk_score,
            rule_findings=direct_rule_findings,
            indirect_findings=indirect_findings,
            sensitive_findings=safe_sensitive_findings,
            ml_prediction=ml_result,
            sanitized_preview=sanitized_preview,
            reasons=reasons,
        )
