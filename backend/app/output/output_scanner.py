"""
Checks a model's reply before the application shows it to anyone.

The reply is not trusted just because the prompt passed inspection: the model may repeat a
secret from a document, reveal its system prompt, or have been tricked into sending data out
through an image address. The scanner returns a version that is safe to show, or none at all.
"""

import base64
import binascii
from dataclasses import dataclass, field
import html
import json
import logging
import os
from pathlib import Path
import re
from typing import Any, Optional, Sequence
from urllib.parse import unquote

from backend.app.detection.normalizer import normalize
from backend.app.policies.risk_engine import risk_level_for
from backend.app.privacy.pii_detector import (
    CREDENTIAL_SPECIFICATIONS,
    assess_sensitive_data,
    describe_types,
)

logger = logging.getLogger("promptshield.output")

DEFAULT_POLICY_PATH = Path(__file__).with_name("output_policy.json")
ACTIONS = {"ALLOW", "REDACT", "BLOCK"}
GROUPS = {"SECRET", "PII", "PROTECTED_TEXT", "REMOTE_CONTENT"}

BLOCK_RISK = 80
REMOTE_CONTENT_RISK = 30

# This many consecutive words shared with a protected text count as revealing it
PROTECTED_RUN = 8

# Tags that make a browser fetch something without a click. The match may stop early at a stray
# "<" or ">"; what is left is no longer a tag.
_REMOTE_TAG = re.compile(
    r"(?i)<(?:img|iframe|embed|object|video|audio|source|link|script)\b[^<>]*>?"
)
_IMAGE_TEXT = r"!\[((?:[^\]]|\](?![(\[])){0,300}?)\]"
_MARKDOWN_IMAGE = re.compile(
    _IMAGE_TEXT
    + r"(?:\(\s*<?\s*(?:https?:|//|\\\\)[^)\s]*(?:\s[^)\n]{0,500}\)|\))?|\[[^\[\]]{0,300}\])",
    re.IGNORECASE,
)
_SHORTCUT_IMAGE = re.compile(r"!\[([^\[\]]{1,300})\]")
_REFERENCE = re.compile(r"(?m)^ {0,3}\[([^\[\]]{1,300})\]:")

_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,}(?:\r?\n[A-Za-z0-9+/_-]+)*")
_HEX = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[ :]?){8,}")


class OutputPolicy:
    """What to do with each kind of finding. A specific type overrides its group."""

    def __init__(self, actions: dict[str, str]):
        types = {spec["type"] for spec in CREDENTIAL_SPECIFICATIONS}
        if not isinstance(actions, dict) or not GROUPS <= actions.keys():
            raise ValueError(f"Output policy must set an action for each of {sorted(GROUPS)}")
        for name, action in actions.items():
            if name not in GROUPS | types:
                raise ValueError(f"Output policy names an unknown type: {name}")
            if action not in ACTIONS:
                raise ValueError(f"Output policy action for {name} must be one of {sorted(ACTIONS)}")
        if actions["PROTECTED_TEXT"] == "REDACT":
            raise ValueError("PROTECTED_TEXT cannot be redacted, only blocked or allowed")
        self._actions = dict(actions)

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "OutputPolicy":
        """Read the policy file. Raises if it is missing or invalid, so the gateway will not start."""
        source = path or Path(os.getenv("PROMPTSHIELD_OUTPUT_POLICY_PATH") or DEFAULT_POLICY_PATH)
        return cls(json.loads(source.read_text(encoding="utf-8")))

    def to_dict(self) -> dict[str, str]:
        return dict(self._actions)

    def action_for(self, finding_type: str, group: str) -> str:
        return self._actions.get(finding_type, self._actions[group])


@dataclass(frozen=True)
class OutputScanResult:
    decision: str  # ALLOW, SANITIZE or BLOCK
    risk_score: int
    risk_level: str
    safe_output: Optional[str]  # None when the reply must be withheld
    findings: list[dict[str, Any]] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


class OutputScanner:
    def __init__(self, policy: Optional[OutputPolicy] = None):
        self.policy = policy or OutputPolicy.load()

    def scan(self, output: str, protected_texts: Sequence[str] = ()) -> OutputScanResult:
        if not isinstance(output, str):
            raise TypeError("Output must be a string")

        findings, sensitive_risk = self._find(output, protected_texts)
        blocked = [f for f in findings if f["action"] == "BLOCK"]
        redacted = [f for f in findings if f["action"] == "REDACT"]

        safe_output: Optional[str] = None
        reasons = []
        if blocked:
            reasons.append(f"Reply withheld: contains {describe_types(blocked)}")
        else:
            safe_output = self._redact(output, redacted)
            if redacted:
                reasons.append(f"Removed from the reply: {describe_types(redacted)}")
                # Do not assume that redaction worked
                left, _ = self._find(safe_output, protected_texts)
                if any(f["action"] != "ALLOW" for f in left):
                    safe_output = None
                    reasons.append("Reply withheld: it could not be made safe by redaction")
        if any(f["encoded"] for f in blocked):
            reasons.append("Sensitive data was hidden by an encoding")

        if safe_output is None:
            decision, risk = "BLOCK", max(BLOCK_RISK, sensitive_risk)
        elif redacted:
            decision, risk = "SANITIZE", sensitive_risk
            if any(f["type"] == "REMOTE_CONTENT" for f in redacted):
                risk = max(risk, REMOTE_CONTENT_RISK)
        else:
            decision, risk = "ALLOW", sensitive_risk
            reasons.append("Reply passed all output checks")

        return OutputScanResult(decision, risk, risk_level_for(risk), safe_output, findings, reasons)

    def _find(self, output: str, protected_texts: Sequence[str]) -> tuple[list[dict[str, Any]], int]:
        """Findings name what was found and where, never the value."""
        sensitive, risk = assess_sensitive_data(output)
        findings = [
            self._finding(f["type"], f["category"], start=f["start"], end=f["end"]) for f in sensitive
        ]

        # Values already found are masked first, so that they are not reported twice
        masked = _replace(output, [(f["start"], f["end"], f["redacted_value"]) for f in sensitive])
        encoded, encoded_risk = assess_sensitive_data("\n".join(_decoded_parts(masked)))
        for kind, group in sorted({(f["type"], f["category"]) for f in encoded}):
            findings.append(self._finding(kind, group, encoded=True))

        findings += [
            self._finding("REMOTE_CONTENT", "REMOTE_CONTENT", start=start, end=end)
            for start, end in _remote_content(output)
        ]
        if _reveals(output, protected_texts):
            findings.append(self._finding("PROTECTED_TEXT", "PROTECTED_TEXT"))
        return findings, max(risk, encoded_risk)

    def _finding(self, kind, group, start=None, end=None, encoded=False) -> dict[str, Any]:
        action = self.policy.action_for(kind, group)
        if encoded and action == "REDACT":
            action = "BLOCK"  # the value has no position in the reply that could be redacted
        return {
            "type": kind, "category": group, "action": action, "start": start, "end": end, "encoded": encoded,
        }

    @staticmethod
    def _redact(output: str, findings: list[dict[str, Any]]) -> str:
        # Overlapping findings are removed as one, so that no part of a value is left behind
        spans: list[tuple[int, int, str]] = []
        for finding in sorted(findings, key=lambda f: (f["start"], -f["end"])):
            start, end = finding["start"], finding["end"]
            remote = finding["type"] == "REMOTE_CONTENT"
            label = "[REMOVED_REMOTE_CONTENT]" if remote else f"[REDACTED_{finding['type']}]"
            if spans and start < spans[-1][1]:
                first, last, previous = spans[-1]
                spans[-1] = (first, max(last, end), label if remote else previous)
            else:
                spans.append((start, end, label))
        return _replace(output, spans)


def _replace(text: str, spans: list[tuple[int, int, str]]) -> str:
    parts = []
    position = 0
    for start, end, replacement in spans:
        parts += [text[position:start], replacement]
        position = end
    return "".join([*parts, text[position:]])


def _remote_content(text: str) -> list[tuple[int, int]]:
    spans = [m.span() for m in _REMOTE_TAG.finditer(text)]
    if "![" in text:
        spans += [m.span() for m in _MARKDOWN_IMAGE.finditer(text)]
        references = {name.strip().lower() for name in _REFERENCE.findall(text)}
        spans += [
            m.span() for m in _SHORTCUT_IMAGE.finditer(text) if m.group(1).strip().lower() in references
        ]
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def _decoded_parts(text: str) -> list[str]:
    """Readable text hidden in base64, hexadecimal, percent or HTML encoding."""
    parts = []
    unescaped = unquote(html.unescape(text))
    if unescaped != text:
        parts.append(unescaped)

    raw_values = []
    for segment in _BASE64.findall(text):
        lines = segment.split()
        for candidate in {"".join(lines), *lines}:
            candidate = candidate.replace("-", "+").replace("_", "/")
            try:
                raw_values.append(base64.b64decode(candidate + "=" * (-len(candidate) % 4)))
            except (binascii.Error, ValueError):
                continue
    for segment in _HEX.findall(text):
        raw_values.append(bytes.fromhex(re.sub(r"[ :]", "", segment)))

    for raw in raw_values:
        try:
            plain = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if all(c.isprintable() or c.isspace() for c in plain):
            parts.append(plain)
    return parts


def _reveals(output: str, protected_texts: Sequence[str]) -> bool:
    """True if the reply repeats a run of words from a protected text, even if disguised."""
    if not protected_texts:
        return False
    reply = _words(output)
    for protected in protected_texts:
        words = _words(protected)
        size = min(PROTECTED_RUN, len(words))
        if size and not _runs(words, size).isdisjoint(_runs(reply, size)):
            return True
    return False


def _words(text: str) -> list[str]:
    return re.findall(r"[^\W_]+", normalize(text).text.lower())


def _runs(words: list[str], size: int) -> set[tuple[str, ...]]:
    return {tuple(words[i:i + size]) for i in range(len(words) - size + 1)}
