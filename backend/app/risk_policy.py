"""
Points and thresholds of the risk score, read from a file and checked before the gateway starts.

The file can make the gateway stricter or more lenient, but some rules are not part of it: a
high-severity rule always blocks, a medium-severity rule or a suspicious classifier always asks for
a review, and documents are never trusted. The published results were measured with risk_policy.json.
"""

from functools import lru_cache
import json
import os
from pathlib import Path
from typing import Any, Optional

POLICY_ENV = "PROMPTSHIELD_RISK_POLICY_PATH"
DEFAULT_POLICY_PATH = Path(__file__).with_name("risk_policy.json")
LEVELS = ("low", "medium", "high", "critical")


class RiskPolicy:
    def __init__(self, settings: dict[str, Any]):
        expected = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
        if not isinstance(settings, dict) or settings.keys() != expected.keys():
            raise ValueError(f"Risk policy must have exactly these sections: {sorted(expected)}")
        for section, values in expected.items():
            given = settings[section]
            if not isinstance(given, dict) or given.keys() != values.keys():
                raise ValueError(f"Risk policy section {section} must set exactly {sorted(values)}")
            for name, value in given.items():
                if type(value) is not int or not 1 <= value <= 100:
                    raise ValueError(f"Risk policy value {section}.{name} must be a whole number from 1 to 100")
        levels, document = settings["levels"], settings["document"]
        if not levels["medium"] < levels["high"] < levels["critical"]:
            raise ValueError("Risk policy levels must rise from medium to high to critical")
        if document["quarantine_score"] > document["reject_score"]:
            raise ValueError("Risk policy must not reject documents below the score that quarantines them")
        self._settings = json.loads(json.dumps(settings))
        self.points: dict[str, int] = self._settings["points"]
        self.levels: dict[str, int] = levels
        self.block_injection_points: int = settings["prompt"]["block_injection_points"]
        self.quarantine_score: int = document["quarantine_score"]
        self.reject_score: int = document["reject_score"]
        self.tool_deny_score: int = settings["tool"]["deny_score"]

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "RiskPolicy":
        """Read the policy file. Raises if it is missing or invalid, so the gateway will not start."""
        source = path or Path(os.getenv(POLICY_ENV) or DEFAULT_POLICY_PATH)
        return cls(json.loads(source.read_text(encoding="utf-8")))

    def level_for(self, score: int) -> str:
        return next((name for name in reversed(LEVELS[1:]) if score >= self.levels[name]), "low")

    def score_range(self, level: str) -> tuple[int, int]:
        """The lowest and highest score of a level."""
        starts = [0, *(self.levels[name] for name in LEVELS[1:]), 101]
        position = LEVELS.index(level)
        return starts[position], starts[position + 1] - 1

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(self._settings))


@lru_cache(maxsize=1)
def active_policy() -> RiskPolicy:
    """The policy of this process. The gateway loads it afresh at startup."""
    return RiskPolicy.load()
