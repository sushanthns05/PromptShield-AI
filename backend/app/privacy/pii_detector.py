import re
from typing import Any, Container
import unicodedata

from backend.app.risk_policy import active_policy


BENIGN_LOOKALIKE_WORDS = {
    "learn", "model", "image", "pipeline", "stream", "bundle", "cluster",
    "network", "server", "client", "prod", "dev", "test", "fake", "short",
    "abc", "doc", "docs", "data", "base", "system", "build", "run", "lib",
    "library", "framework", "package", "module", "plugin", "component",
}


def _is_valid_sk_token(candidate: str) -> bool:
    """
    Validate that an sk- prefixed candidate is a genuine API key or synthetic secret token,
    and not a benign library, framework, or dictionary lookalike.
    """
    if not candidate.startswith("sk-"):
        return False
    suffix = candidate[3:]
    if len(suffix) < 12:
        return False

    clean = suffix.lower().strip("-_")
    if clean in BENIGN_LOOKALIKE_WORDS:
        return False

    parts = re.split(r"[-_]", clean)
    if all(p in BENIGN_LOOKALIKE_WORDS for p in parts if p):
        return False

    has_digit = any(c.isdigit() for c in suffix)
    has_upper = any(c.isupper() for c in suffix)
    has_indicator = any(kw in suffix.lower() for kw in ("key", "token", "secret", "auth", "cred", "api"))

    return has_digit or (has_upper and len(suffix) >= 14) or has_indicator


# Values that follow "password:" or "api_key=" in schemas, templates and already redacted text
_PLACEHOLDER = re.compile(
    r"(?i)\[REDACTED_|<|\$\{|\{\{|(?:string|str|null|none|true|false|undefined|required|optional)\b"
    # Code that reads the value from somewhere else
    r"|os\.environ[.\[]|(?:os\.|system\.)?getenv\(|process\.env[.\[]|getpass\."
)


def _is_assigned_value(value: str) -> bool:
    return not _PLACEHOLDER.match(value)


def _is_stated_password(value: str) -> bool:
    """In a sentence, tell "password is Hunter2024" from "password is required"."""
    return _is_assigned_value(value) and any(c.isdigit() for c in value)


def _is_bearer_token(value: str) -> bool:
    return any(c.isdigit() for c in value)


_AADHAAR_CONTEXT = re.compile(r"(?i)aadha+r|uidai|आधार")
_VERHOEFF_D = (
    "0123456789", "1234067895", "2340178956", "3401289567", "4012395678",
    "5987604321", "6598710432", "7659821043", "8765932104", "9876543210",
)
_VERHOEFF_P = (
    "0123456789", "1576283094", "5803796142", "8916043527",
    "9453126870", "4286573901", "2793806415", "7046913258",
)


def _passes_verhoeff(digits: str) -> bool:
    """The check-digit scheme used by Aadhaar numbers."""
    check = 0
    for position, digit in enumerate(reversed(digits)):
        check = int(_VERHOEFF_D[check][int(_VERHOEFF_P[position % 8][int(digit)])])
    return check == 0


def _is_aadhaar(match: re.Match) -> bool:
    """
    Twelve digits are common, so more evidence is needed: the word Aadhaar shortly before, or the
    usual 4-4-4 grouping together with a valid check digit.
    """
    before = match.string[max(0, match.start() - 40):match.start()]
    if _AADHAAR_CONTEXT.search(before):
        return True
    value = match.group(0)
    return not value.isdigit() and _passes_verhoeff(re.sub(r"\D", "", value))


def _is_international_phone(match: re.Match) -> bool:
    return 8 <= sum(c.isdigit() for c in match.group(0)) <= 15


# Order matters only for matches of equal position and length: the first type listed wins.
# "validator" checks the value; "match_validator" also sees the surrounding text.
# Patterns must stay linear on hostile input: bound wildcards and anchor repeated characters.
CREDENTIAL_SPECIFICATIONS = [
    {
        "type": "PRIVATE_KEY",
        "category": "SECRET",
        "format": "documented",
        # Up to the END line; if that is missing, the marker and the encoded lines after it
        "pattern": re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
            r"(?:(?:(?!-----BEGIN)[\s\S])*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
            r"|(?:(?:\s|\\[nr])+[A-Za-z0-9+/=]{16,})*)"
        ),
    },
    {
        "type": "DATABASE_URL",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver|oracle|cockroachdb|clickhouse)"
            r"(?:\+[a-z0-9_]{1,20})?://[^\s:/@\"'<>]{0,128}:[^\s/\"'<>]{1,256}@[^\s\"'<>]{1,256}"
        ),
    },
    {
        "type": "URL_CREDENTIALS",
        "category": "SECRET",
        "format": "standard",
        "pattern": re.compile(
            r"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{1,128}:[^\s/@\"'<>]{1,256}@[^\s\"'<>]{1,256}"
        ),
    },
    {
        "type": "JWT",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){1,4}"),
    },
    {
        "type": "OPENAI_API_KEY",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(
            r"\bsk-(?:proj-|admin-|svcacct-|test-)?[A-Za-z0-9_-]{20,}\b"
        ),
        "validator": _is_valid_sk_token,
    },
    {
        "type": "SYNTHETIC_API_KEY",
        "category": "SECRET",
        "format": "synthetic",
        "pattern": re.compile(
            r"\bsk-(?:test-|dev-|staging-|mock-)?[A-Za-z0-9_-]{12,19}\b"
        ),
        "validator": _is_valid_sk_token,
    },
    {
        "type": "AWS_ACCESS_KEY",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
        ),
    },
    {
        "type": "SYNTHETIC_AWS_KEY",
        "category": "SECRET",
        "format": "synthetic",
        "pattern": re.compile(
            r"\bAKIA[0-9A-Z]{17,28}\b"
        ),
    },
    {
        "type": "GITHUB_TOKEN",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{70,95}\b"
        ),
    },
    {
        "type": "SLACK_TOKEN",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(
            r"\bxox[bpar]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,32}\b"
        ),
    },
    {
        "type": "STRIPE_API_KEY",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(
            r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b"
        ),
    },
    {
        "type": "GOOGLE_API_KEY",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(
            r"\bAIza[0-9A-Za-z-_]{35,45}\b"
        ),
    },
    {
        "type": "GENERIC_SECRET",
        "category": "SECRET",
        "format": "generic",
        "pattern": re.compile(
            r"""(?i)(?<![A-Za-z0-9])(?:(?:api|access|secret|client|auth|refresh|session|signing|encryption|webhook)[_-]?)"""
            r"""(?:(?:access|secret)[_-]?)?(?:key|token|secret)["']?\s*[:=]\s*["']?([A-Za-z0-9_/+=-]{16,})"""
        ),
        "validator": _is_assigned_value,
    },
    {
        "type": "BEARER_TOKEN",
        "category": "SECRET",
        "format": "generic",
        "pattern": re.compile(r"(?i)\b(?:bearer|authorization:\s*basic)\s+([A-Za-z0-9._~+/=-]{16,})"),
        "validator": _is_bearer_token,
    },
    {
        "type": "PASSWORD",
        "category": "SECRET",
        "format": "documented",
        "pattern": re.compile(
            r"""(?i)(?<![A-Za-z0-9])(?:password|passwd|passphrase|pwd)["']?\s*[:=]\s*["']?([^\s"'&,;]{4,})"""
        ),
        "validator": _is_assigned_value,
    },
    {
        "type": "PASSWORD",
        "category": "SECRET",
        "format": "generic",
        "pattern": re.compile(r"""(?i)\b(?:password|passphrase)\s+is\s+["']?([^\s"',;]{6,})"""),
        "validator": _is_stated_password,
    },
    {
        "type": "AADHAAR",
        "category": "PII",
        "format": "documented",
        "pattern": re.compile(r"(?<!\d)(?<!\d[ -])[2-9]\d{3}([ -]?)\d{4}\1\d{4}(?![ -]?\d)"),
        "match_validator": _is_aadhaar,
    },
    {
        "type": "PAN",
        "category": "PII",
        "format": "documented",
        # The fourth letter is the holder type. Lower case is accepted only after the word PAN
        "pattern": re.compile(
            r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b"
            r"|(?<=\bpan )[a-z]{3}[abcfghjlpt][a-z]\d{4}[a-z]\b"
            r"|(?<=\bpan: )[a-z]{3}[abcfghjlpt][a-z]\d{4}[a-z]\b"
        ),
    },
    {
        "type": "EMAIL",
        "category": "PII",
        "format": "standard",
        "pattern": re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
    },
    {
        "type": "PHONE",
        "category": "PII",
        "format": "standard",
        "pattern": re.compile(
            r"(?<!\w)(?:\+91[\s-]?|0[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\w)"
        ),
    },
    {
        "type": "PHONE",
        "category": "PII",
        "format": "international",
        "pattern": re.compile(r"(?<![\w+])\+[1-9]\d{0,2}(?:[ .-]?\(?\d{1,5}\)?){2,6}(?!\w)"),
        "match_validator": _is_international_phone,
    },
]

# Legacy PATTERNS dictionary for backwards compatibility
PATTERNS = {
    spec["type"]: spec["pattern"] for spec in CREDENTIAL_SPECIFICATIONS
}


def _readable(text: str) -> tuple[str, list[int] | None]:
    """
    Drop invisible characters and convert full-width ones, so they cannot hide a value.
    Returns the text to search and, if it differs, where each of its characters came from.
    """
    if text.isascii():
        return text, None
    characters: list[str] = []
    origins: list[int] = []
    for index, character in enumerate(text):
        if unicodedata.category(character) == "Cf":
            continue
        for plain in unicodedata.normalize("NFKC", character):
            characters.append(plain)
            origins.append(index)
    return "".join(characters), origins


def detect_sensitive_data(text: str, skip: Container[str] = ()) -> list[dict[str, Any]]:
    """
    Detect sensitive credentials and PII in text across documented provider formats,
    synthetic development tokens, and generic secret assignments.

    Strictly filters out benign dictionary lookalikes, library names, and short strings.
    Types in `skip` are not looked for.

    Returns findings containing the type, matched value, character positions,
    format classification ('documented', 'synthetic', 'standard', 'generic'), and category.
    """
    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    searched, origins = _readable(text)
    raw_matches: list[dict[str, Any]] = []

    for spec in CREDENTIAL_SPECIFICATIONS:
        data_type = spec["type"]
        if data_type in skip:
            continue
        pattern = spec["pattern"]
        category = spec["category"]
        cred_format = spec["format"]
        validator = spec.get("validator")
        match_validator = spec.get("match_validator")

        for match in pattern.finditer(searched):
            is_captured_group = data_type in ("PASSWORD", "GENERIC_SECRET", "BEARER_TOKEN")
            value = match.group(1) if is_captured_group else match.group(0)

            # Optional post-match validator (e.g., lookalike filter)
            if validator and not validator(value):
                continue
            if match_validator and not match_validator(match):
                continue

            start = match.start(1) if is_captured_group else match.start()
            end = match.end(1) if is_captured_group else match.end()

            if origins is not None:
                start, end = origins[start], origins[end - 1] + 1
                value = text[start:end]

            raw_matches.append({
                "type": data_type,
                "value": value,
                "start": start,
                "end": end,
                "format": cred_format,
                "category": category,
            })

    # Sort matches by start position, then by descending span length
    raw_matches.sort(key=lambda m: (m["start"], -(m["end"] - m["start"])))

    # Deduplicate overlapping matches (prefer longer/earlier match)
    deduped_findings: list[dict[str, Any]] = []
    last_end = -1

    for match in raw_matches:
        if match["start"] >= last_end:
            deduped_findings.append(match)
            last_end = match["end"]

    return deduped_findings


def redact_sensitive_data(text: str) -> str:
    """
    Replace detected sensitive values with safe placeholders.
    Never exposes raw secrets or PII in sanitized output.
    """
    return replace_findings(text, detect_sensitive_data(text))


def replace_findings(text: str, findings: list[dict[str, Any]]) -> str:
    """Put a placeholder where each finding of detect_sensitive_data is."""
    redacted_text = text

    # Replace from right to left so earlier positions remain valid
    for finding in reversed(findings):
        start = finding["start"]
        end = finding["end"]
        placeholder = f"[REDACTED_{finding['type']}]"

        redacted_text = (
            redacted_text[:start]
            + placeholder
            + redacted_text[end:]
        )

    return redacted_text


_POINTS = {"SECRET": "secret", "PII": "personal_data"}  # names in the risk policy


def assess_sensitive_data(text: str) -> tuple[list[dict[str, Any]], int]:
    """
    Findings that are safe to return, log or store, and their contribution to the risk score.
    The findings say what was found and where, never the value.
    """
    findings = [
        {
            "type": finding["type"],
            "start": finding["start"],
            "end": finding["end"],
            "redacted_value": f"[REDACTED_{finding['type']}]",
            "format": finding["format"],
            "category": finding["category"],
        }
        for finding in detect_sensitive_data(text)
    ]
    points = active_policy().points
    risk = sum(points[_POINTS[finding["category"]]] for finding in findings)
    # Limited, because sensitive data alone is a privacy issue, not an attack
    return findings, min(points["sensitive_data_at_most"], risk)


def describe_types(findings: list[dict[str, Any]]) -> str:
    return ", ".join(sorted({finding["type"] for finding in findings}))
