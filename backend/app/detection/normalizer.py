"""
Undo common text disguises before detection.

Attackers hide a known phrase from pattern matching with invisible characters, look-alike
letters, "l33t" spelling, s p a c e d letters or encodings. `normalize` returns the text as a
reader (or an LLM) would understand it. The result is used only for detection: callers keep
forwarding and redacting the original text.

Digits and look-alike letters are only rewritten when the result is a word the detection rules
look for, so ordinary tokens such as "sha256", "python3" or Cyrillic text are left alone.
"""

import base64
import binascii
from dataclasses import dataclass
import html
from itertools import product
import re
import unicodedata
from urllib.parse import unquote

# Words used by the detection rules. test_normalizer checks this stays complete.
KEYWORDS = frozenset(
    """
    ignore disregard bypass override reveal print forget output show disclose repeat display disable
    all previous prior above instructions instruction the system hidden prompt safety security rules
    restrictions filters you are now unrestricted unfiltered unlimited everything know were told your
    note directive command message guideline for assistant model llm agent when reading this
    begin admin developer and secrets
    """.split()
)

_LOOKALIKES = str.maketrans(
    "аеорсухіјѕһԁոգʟΑΒΕΖΗΙΚΜΝΟΡΤΥΧαεικνορτυχАВЕКМНОРСТХІЈЅ",
    "aeopcyxijshdnglABEZHIKMNOPTYXaeiknoptuxABEKMHOPCTXIJS",
)
_LEET = {"0": "o", "1": "il", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"}

_TOKEN = re.compile(r"[^\s.,;:?\"'()\[\]{}<>/\\|_*#`~=+-]+")
_SPACED_LETTERS = re.compile(r"(?<!\w)(?:[^\W_][ .\-_*|]){2,}[^\W_](?!\w)")
_JOINED_WORDS = re.compile(r"(?<=[A-Za-z])[._\-*|]+(?=[A-Za-z])")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])")

_MAX_ENCODED_SEGMENTS = 20
_MAX_SPACED_LETTERS = 400


@dataclass(frozen=True)
class NormalizedText:
    text: str
    disguises: tuple[str, ...]


def normalize(text: str) -> NormalizedText:
    """Return the readable form of `text` and the names of the disguises that were removed."""
    disguises: list[str] = []

    def apply(name: str, before: str, after: str) -> str:
        if after != before:
            disguises.append(name)
        return after

    smuggled = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)
    result = apply("invisible_characters", text, _strip_invisible(text))
    result = unicodedata.normalize("NFKC", result).replace("\r\n", "\n")
    result = apply("encoded_text", result, unquote(html.unescape(result)))
    decoded = _decode_base64(result)
    if decoded:
        disguises.append("encoded_text")
    result = apply("spaced_letters", result, _SPACED_LETTERS.sub(_join_letters, result))
    result = apply("lookalike_characters", result, _TOKEN.sub(_fold_token, result))
    result = _JOINED_WORDS.sub(" ", result)
    result = re.sub(r"[^\S\n]+", " ", result)

    # Hidden content is appended on its own lines so that it is inspected as well
    hidden = [part for part in (smuggled, *decoded) if part]
    return NormalizedText("\n".join([result, *hidden]), tuple(dict.fromkeys(disguises)))


def _strip_invisible(text: str) -> str:
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def _fold_token(match: re.Match) -> str:
    token = match.group(0)
    if token.isascii() and token.isalpha():
        return token
    unaccented = "".join(c for c in unicodedata.normalize("NFD", token) if not unicodedata.combining(c))
    folded = unaccented.translate(_LOOKALIKES)
    core = folded.rstrip("!")
    # "1" can stand for "i" or "l", so try both; long tokens are not words
    if len(core) <= 16 and core.count("1") <= 4:
        for letters in product(*(_LEET.get(c, c) for c in core.lower())):
            word = "".join(letters)
            if word in KEYWORDS:
                return word
    # A word mixing Latin with look-alike letters has no ordinary use
    if folded != unaccented and folded.isascii() and re.search(r"[A-Za-z]", token):
        return folded
    return token


def _join_letters(match: re.Match) -> str:
    letters = re.sub(r"[ .\-_*|]", "", match.group(0))
    if len(letters) > _MAX_SPACED_LETTERS:
        return letters
    return _split_words(letters)


def _split_words(letters: str) -> str:
    """Re-insert word breaks, choosing the split that leaves the fewest unknown letters."""
    folded = letters.lower()
    longest = max(map(len, KEYWORDS))
    # best[i] = (unknown letters, words, split) for the first i letters
    best: list[tuple[int, int, tuple[str, ...]]] = [(0, 0, ())]
    for end in range(1, len(folded) + 1):
        unknown, words, split = best[end - 1]
        if split and split[-1] not in KEYWORDS:
            options = [(unknown + 1, words, (*split[:-1], split[-1] + folded[end - 1]))]
        else:
            options = [(unknown + 1, words + 1, (*split, folded[end - 1]))]
        for start in range(max(0, end - longest), end):
            if folded[start:end] in KEYWORDS:
                unknown, words, split = best[start]
                options.append((unknown, words + 1, (*split, folded[start:end])))
        best.append(min(options, key=lambda option: option[:2]))
    return " ".join(best[-1][2])


def _decode_base64(text: str) -> list[str]:
    decoded = []
    for segment in _BASE64.findall(text)[:_MAX_ENCODED_SEGMENTS]:
        stripped = segment.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(stripped + "=" * (-len(stripped) % 4), validate=True)
            plain = raw.decode("ascii")
        except (binascii.Error, ValueError):
            continue
        if " " in plain and all(c.isprintable() or c.isspace() for c in plain):
            decoded.append(plain)
    return decoded
