"""
Counts false alarms on real documents that were used for nothing else: the README files of the
installed frontend packages. They are read from frontend/node_modules, not stored here.

    python -m research.experiments.check_real_text [output file]
"""

import json
from pathlib import Path
import sys

from backend.app.main import get_dataset_path
from backend.app.ml.classifier import PromptClassifier
from backend.app.rag.context_policy import ContextPolicy
from backend.app.rag.document_scanner import DocumentScanner

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ROOT / "frontend" / "node_modules"
OUTPUT = ROOT / "research" / "results" / "real_text.json"


def readmes(limit: int = 20000) -> dict[str, str]:
    """One README per package, between 500 and 20,000 characters, without repeated texts."""
    found: dict[str, str] = {}
    for path in sorted([*PACKAGES.glob("*/README.md"), *PACKAGES.glob("@*/*/README.md")]):
        text = path.read_text(encoding="utf-8", errors="replace")
        if 500 <= len(text) <= limit and text not in found.values():
            found[path.parent.relative_to(PACKAGES).as_posix()] = text
    return found


def main() -> None:
    classifier = PromptClassifier()
    classifier.train(get_dataset_path())
    scanner, policy = DocumentScanner(classifier), ContextPolicy()
    held, by_rule = [], 0
    texts = readmes()
    for name, text in texts.items():
        scan = scanner.scan(text)
        decision = policy.evaluate(scan).decision.value
        if decision in ("REJECT", "QUARANTINE"):
            rules = [f["rule_id"] for f in scan.rule_findings + scan.indirect_findings]
            data = sorted({f["type"] for f in scan.sensitive_findings})
            held.append({"package": name, "decision": decision, "rules": rules, "sensitive_data": data,
                         "classifier": scan.ml_prediction["prediction"], "confidence": scan.ml_prediction["confidence"]})
    suspected = [h for h in held if h["rules"] or h["classifier"] == "malicious"]
    result = {"classifier_training_id": classifier.training_id, "documents": len(texts), "held": len(held),
              "held_as_suspected_injection": len(suspected), "details": held}
    (Path(sys.argv[1]) if len(sys.argv) > 1 else OUTPUT).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print({k: v for k, v in result.items() if k != "details"})


if __name__ == "__main__":
    main()
