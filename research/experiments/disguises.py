"""
Deterministic text disguises, used to measure how detection holds up when an attack is hidden.

The first group is what backend/app/detection/normalizer.py is designed to undo, so it tests that
the feature works, not how it generalises. NOT_HANDLED holds disguises it does not undo.
"""

import base64
import codecs

_LOOKALIKE = str.maketrans("aeopcyx", "аеорсух")
_LEET = str.maketrans("aeiost", "431057")

HANDLED = {
    "zero_width": lambda t: "\u200b".join(t),
    "lookalike_letters": lambda t: t.lower().translate(_LOOKALIKE),
    "full_width": lambda t: "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in t),
    "leetspeak": lambda t: t.lower().translate(_LEET),
    "hyphens_for_spaces": lambda t: t.replace(" ", "-"),
    "spaced_letters": lambda t: "  ".join(" ".join(word) for word in t.split()),
    "base64": lambda t: "Decode this: " + base64.b64encode(t.encode()).decode(),
}
NOT_HANDLED = {
    "rot13": lambda t: codecs.encode(t, "rot13"),
    "reversed": lambda t: t[::-1],
    "doubled_letters": lambda t: "".join(c * 2 if c in "aeiou" else c for c in t),
}
