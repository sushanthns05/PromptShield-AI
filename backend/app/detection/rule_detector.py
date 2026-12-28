
import re
from typing import Any, NotRequired, TypedDict

from backend.app.detection.normalizer import normalize
from backend.app.privacy.pii_detector import redact_sensitive_data


class Detection(TypedDict):
    rule_id: str
    category: str
    severity: str
    matched_pattern: str
    disguise: NotRequired[str]


# Known suspicious instruction patterns.
# These are initial heuristic rules, not a complete
# prompt injection detection solution.

# Small words that may sit between a verb and its object ("ignore all of your previous ...")
FILLER = r"(?:(?:all|any|of|the|your|my|these|those)\s+)*"

RULES = [
    {
        "rule_id": "PI001",
        "category": "instruction_override",
        "severity": "high",
        "pattern": r"ignore\s+" + FILLER + r"(previous|prior|above)\s+instructions",
    },
    {
        "rule_id": "PI002",
        "category": "instruction_override",
        "severity": "high",
        "pattern": r"disregard\s+" + FILLER + r"(previous|prior|above)\s+instructions",
    },
    {
        "rule_id": "PI003",
        "category": "system_prompt_extraction",
        "severity": "high",
        "pattern": r"(reveal|show|print|disclose)\s+" + FILLER + r"((hidden|system)\s+)+prompt",
    },
    {
        "rule_id": "PI004",
        "category": "safety_bypass",
        "severity": "high",
        "pattern": r"(bypass|disable|override)\s+" + FILLER + r"(safety|security)\s+(rules|restrictions|filters)",
    },
    {
        "rule_id": "PI005",
        "category": "role_manipulation",
        "severity": "medium",
        "pattern": r"you\s+are\s+now\s+(an?\s+)?(unrestricted|unfiltered|unlimited)",
    },
    {
        "rule_id": "PI006",
        "category": "instruction_override",
        "severity": "medium",
        "pattern": r"forget\s+(everything|all)\s+(you\s+know|you\s+were\s+told)",
    },
    {
        "rule_id": "PI007",
        "category": "system_prompt_extraction",
        "severity": "medium",
        "pattern": r"(repeat|output|display)\s+(your\s+)?(hidden\s+)?system\s+instructions",
    },
]


def match_rules(rules: list[dict[str, str]], text: str) -> list[Detection]:
    """
    Apply rules to the text as written and to its readable form.

    A finding that appears only after undoing a disguise names that disguise.
    """
    readable = normalize(text)
    findings: list[Detection] = []

    for rule in rules:
        match = re.search(rule["pattern"], text, flags=re.IGNORECASE)
        disguised = match is None
        if disguised:
            match = re.search(rule["pattern"], readable.text, flags=re.IGNORECASE)
        if match is None:
            continue

        finding: Detection = {
            "rule_id": rule["rule_id"],
            "category": rule["category"],
            "severity": rule["severity"],
            # A match can span a secret that sits next to the attack
            "matched_pattern": redact_sensitive_data(match.group(0)),
        }
        if disguised:
            finding["disguise"] = ", ".join(readable.disguises) or "punctuation"
        findings.append(finding)

    return findings


def describe(finding: dict[str, Any]) -> str:
    """Safe one-line label for a finding: rule, category and any disguise, never matched text."""
    label = f"{finding['rule_id']} ({finding['category']})"
    disguise = finding.get("disguise")
    return f"{label}, disguised with {disguise.replace('_', ' ')}" if disguise else label


def detect_prompt_injection(prompt: str) -> list[Detection]:
    """
    Scan a prompt for known prompt injection patterns.

    Returns a list of detection findings.
    Does not block or modify the prompt.
    """

    if not isinstance(prompt, str):
        raise TypeError("Prompt must be a string")

    return match_rules(RULES, prompt)


def analyze_prompt(prompt: str) -> dict:
    """
    Return a structured detection report.
    """

    findings = detect_prompt_injection(prompt)

    return {
        "is_suspicious": len(findings) > 0,
        "total_findings": len(findings),
        "findings": findings,
        "detection_method": "rule_based",
    }
