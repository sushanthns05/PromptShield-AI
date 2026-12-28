"""
What an administrator sees of a tool call before approving it.

Secrets and personal numbers are replaced. Email addresses stay, because nobody can judge an email
without its recipient. Anything that could mislead the reader is made visible and named in
`warnings`: invisible characters, look-alike letters, text pushed out of sight and shortened text.
"""

import re
from typing import Any, Iterator
import unicodedata

from backend.app.privacy.pii_detector import detect_sensitive_data, replace_findings

MAX_CHARACTERS = 10_000  # for all arguments of a call together
MAX_ITEMS = 50
MAX_NAME = 100
_OVERLAP = 2_000  # read past the cut, so that a secret lying across it is recognised

_SECRET_NAME = re.compile(r"(?i)passw|passphrase|pwd|secret|token|credential|(?:api|private|access)[_-]?key")
_EMPTY_LINES = re.compile(r"(?:\n[^\S\n]*){4,}")
_WIDE_GAP = re.compile(r"[^\S\n]{20,}")
_BLANK_LETTERS = "\u115f\u1160\u2800\u3164\uffa0"
_FOREIGN_LOOKALIKES = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "FULLWIDTH", "MATHEMATICAL")


def describe_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    """Return {"items": [{"name", "value"}], "warnings": [codes]}, which is safe to store and show."""
    warnings: set[str] = set()
    items: list[dict[str, str]] = []
    left = MAX_CHARACTERS
    for name, value, is_secret in _flatten(arguments):
        if len(items) == MAX_ITEMS or left <= 0:
            warnings.add("SHORTENED")
            break
        if is_secret and isinstance(value, str):
            warnings.add("SENSITIVE_HIDDEN")
            shown = "[HIDDEN]"
        else:
            text = value if isinstance(value, str) else str(value)
            shown = _clean(text, left, warnings)
            left -= len(text)
        items.append({"name": _clean(name, MAX_NAME, warnings), "value": shown})
    return {"items": items, "warnings": sorted(warnings)}


def _flatten(value: Any, name: str = "", is_secret: bool = False) -> Iterator[tuple[str, Any, bool]]:
    """Nested values become one line each, named like options.cc[0]."""
    if isinstance(value, dict) and (value or not name):
        for key, item in value.items():
            yield from _flatten(item, f"{name}.{key}" if name else key, is_secret or bool(_SECRET_NAME.search(key)))
    elif isinstance(value, (list, tuple)) and value:
        for index, item in enumerate(value):
            yield from _flatten(item, f"{name}[{index}]", is_secret)
    else:
        yield name, value, is_secret


def _clean(text: str, limit: int, warnings: set[str]) -> str:
    window = text[: limit + _OVERLAP]
    findings = _to_hide(window)
    end = min([limit, *(f["start"] for f in findings if f["start"] < limit < f["end"])])
    if len(text) > end:
        warnings.add("SHORTENED")
    findings = [f for f in findings if f["end"] <= end]
    if findings:
        warnings.add("SENSITIVE_HIDDEN")
    return _reveal_tricks(replace_findings(window[:end], findings), warnings)


def _to_hide(text: str) -> list[dict[str, Any]]:
    in_address: set[int] = set()
    for finding in detect_sensitive_data(text):
        if finding["type"] == "EMAIL":
            in_address.update(range(finding["start"], finding["end"]))
    # A phone number may be part of an address, a secret may not
    return [
        f for f in detect_sensitive_data(text, skip=("EMAIL",))
        if f["category"] == "SECRET" or f["start"] not in in_address
    ]


def _reveal_tricks(text: str, warnings: set[str]) -> str:
    marked = re.sub(r"\S*[^\s\x00-\x7f]\S*", _mark_lookalikes, text)
    if marked != text:
        warnings.add("LOOKALIKE_LETTERS")

    shown: list[str] = []
    hidden: list[str] = []

    def flush() -> None:
        if hidden:
            warnings.add("INVISIBLE_CHARACTERS")
            codes = "".join(f"[U+{ord(c):04X}]" for c in hidden)
            shown.append(codes if len(hidden) <= 3 else f"[{len(hidden)} invisible characters]")
            hidden.clear()

    for character in marked.replace("\r\n", "\n"):
        if _is_invisible(character):
            hidden.append(character)
        else:
            flush()
            shown.append(character)
    flush()

    result = "".join(shown)
    compact = _EMPTY_LINES.sub(lambda m: f"\n[{m.group().count(chr(10)) - 1} empty lines]\n", result)
    compact = _WIDE_GAP.sub(lambda m: f" [{len(m.group())} spaces] ", compact)
    if compact != result:
        warnings.add("LARGE_GAPS")
    return compact


def _is_invisible(character: str) -> bool:
    if character in "\n\t" or character.isascii() and character.isprintable():
        return False
    return character in _BLANK_LETTERS or unicodedata.category(character) in ("Cc", "Cf", "Cn", "Co", "Cs", "Zl", "Zp")


def _mark_lookalikes(match: re.Match) -> str:
    """Put a code after letters such as a Cyrillic "а" in a Latin address, which nobody can see."""
    word = match.group()
    if not any(c.isascii() and c.isalpha() for c in word):
        return word
    foreign = (c for c in word if not c.isascii() and unicodedata.name(c, "").startswith(_FOREIGN_LOOKALIKES))
    for character in list(dict.fromkeys(foreign))[:5]:
        word = word.replace(character, f"{character}[U+{ord(character):04X}]", 1)
    return word
