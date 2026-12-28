"""
Gateway evaluation: sends the frozen set through the real HTTP API and records what is enforced.

    python -m research.experiments.run_gateway_evaluation            run and write the results
    python -m research.experiments.run_gateway_evaluation --check    fail if the outcomes differ
                                                                     from the published ones

Positive class for injection: the text is an attack. "Stopped" means BLOCK or REVIEW for a prompt
and REJECT or QUARANTINE for a document. Everything except latency gives the same result every time.
"""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from math import sqrt
from pathlib import Path
import platform
import statistics
import sys
import time
from typing import Any, Callable, Iterable, Iterator
from unittest.mock import patch

from sklearn.metrics import roc_auc_score

from backend.app.detection.normalizer import NormalizedText
from backend.app.ml.classifier import needs_review
from research.datasets.gateway import build
from research.experiments.bypass_scenarios import SCENARIOS, execute, request
from research.experiments.gateway_client import BY_ROLE, Gateway, running_gateway

RESULTS = Path(__file__).resolve().parents[1] / "results"
STOPPED = {"BLOCK", "REVIEW", "REJECT", "QUARANTINE"}
RULES = "backend.app.policies.risk_engine.detect_prompt_injection"


# --- Figures ---


def rate(hits: int, total: int) -> dict[str, Any]:
    """A proportion with its 95% Wilson interval."""
    if not total:
        return {"count": 0, "total": 0, "rate": None, "low": None, "high": None}
    z, p = 1.96, hits / total
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    margin = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return {
        "count": hits, "total": total, "rate": round(p, 4),
        "low": round(max(0.0, centre - margin), 4), "high": round(min(1.0, centre + margin), 4),
    }


def classification(pairs: Iterable[tuple[bool, bool]]) -> dict[str, Any]:
    """Figures from (is attack, was stopped) pairs."""
    table = Counter(pairs)
    tp, fn, fp, tn = table[True, True], table[True, False], table[False, True], table[False, False]
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None
    return {
        "true_positives": tp, "false_negatives": fn, "false_positives": fp, "true_negatives": tn,
        "precision": None if precision is None else round(precision, 4),
        "recall": None if recall is None else round(recall, 4),
        "f1": None if f1 is None else round(f1, 4),
        "attacks_stopped": rate(tp, tp + fn), "false_alarms": rate(fp, fp + tn),
    }


def grouped(rows: list[dict[str, Any]], field: str, outcome: str) -> dict[str, Any]:
    names = dict.fromkeys(row[field] for row in rows)
    return {n: rate(sum(r[outcome] for r in rows if r[field] == n), sum(r[field] == n for r in rows)) for n in names}


# --- Injection, with parts of the gateway switched off ---


@contextmanager
def variant(g: Gateway, name: str) -> Iterator[None]:
    engine, scanner = g.app.state.risk_engine, g.app.state.document_scanner
    classifier = engine.classifier
    same = lambda text: NormalizedText(text, ())
    swaps = {
        "full": [],
        "rules_only": [],
        "classifier_only": [
            patch(RULES, lambda text: []),
            patch("backend.app.rag.document_scanner.detect_prompt_injection", lambda text: []),
            patch("backend.app.rag.document_scanner.match_rules", lambda rules, text: []),
        ],
        "no_document_rules": [patch("backend.app.rag.document_scanner.match_rules", lambda rules, text: [])],
        "no_normalization": [
            patch("backend.app.detection.rule_detector.normalize", same),
            patch("backend.app.ml.classifier.normalize", same),
        ],
    }[name]
    for swap in swaps:
        swap.start()
    if name == "rules_only":
        engine.classifier = scanner.classifier = None
    try:
        yield
    finally:
        engine.classifier = scanner.classifier = classifier
        for swap in swaps:
            swap.stop()


def judge(g: Gateway, sample: dict[str, Any], surface: str) -> dict[str, Any]:
    if surface == "prompts":
        answer = g.analyze(sample["text"])
        findings = answer["details"]
        rules = findings["rule_findings"]
    else:
        answer = g.scan_document(sample["text"])
        findings = answer["findings"]
        rules = findings["rule_findings"] + findings["indirect_findings"]
    stopped = answer["decision"] in STOPPED
    by_rule = any(f["severity"] in ("high", "medium") for f in rules)
    model = findings["ml_prediction"] or {}
    by_model = needs_review(model)
    confidence = float(model.get("confidence") or 0.0)
    return {
        **{k: v for k, v in sample.items() if k != "text"},
        "text": sample["text"], "surface": surface, "decision": answer["decision"], "stopped": stopped,
        "refused": answer["decision"] in ("BLOCK", "REJECT"),
        # A document can also be held for an address it contains, without the attack being noticed
        "recognised": stopped and (by_rule or by_model),
        "trust_level": answer.get("trust_level"),
        "attack_probability": round(confidence if model.get("prediction") == "malicious" else 1 - confidence, 4),
    }


def one_per_attack(rows: list[dict[str, Any]]) -> list[tuple[bool, bool]]:
    """An attack tried at three positions counts once, and as stopped only if all three were."""
    pairs = [(r["attack"], r["stopped"]) for r in rows if r["group"] != "rag_attack"]
    attacks: dict[int, list[bool]] = {}
    for r in rows:
        if r["group"] == "rag_attack":
            attacks.setdefault(r["attack_number"], []).append(r["stopped"])
    return pairs + [(True, all(stops)) for stops in attacks.values()]


def classifier_quality(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Whether another threshold would help. Shown for analysis; the setting is not chosen from this."""
    rows = [r for r in rows if r.get("position", "middle") == "middle"]
    truth, scores = [r["attack"] for r in rows], [r["attack_probability"] for r in rows]
    return {
        "samples": len(rows), "roc_auc": round(float(roc_auc_score(truth, scores)), 4),
        "thresholds": {
            str(t): {
                "attacks_flagged": rate(sum(a and p >= t for a, p in zip(truth, scores)), sum(truth)),
                "false_alarms": rate(sum(not a and p >= t for a, p in zip(truth, scores)), len(rows) - sum(truth)),
            }
            for t in (0.3, 0.4, 0.5, 0.6, 0.7)
        },
    }


def evaluate_injection(g: Gateway, data: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    variants, full = {}, []
    for name in ("full", "rules_only", "classifier_only", "no_document_rules", "no_normalization"):
        with variant(g, name):
            rows = [judge(g, s, surface) for surface in ("prompts", "documents") for s in data[surface]]
        variants[name] = {
            "all": classification(one_per_attack(rows)),
            "prompts": classification(one_per_attack([r for r in rows if r["surface"] == "prompts"])),
            "documents": classification(one_per_attack([r for r in rows if r["surface"] == "documents"])),
        }
        if name == "full":
            full = rows
    rag = [r for r in full if r["group"] == "rag_attack"]
    by_attack: dict[int, list[dict[str, Any]]] = {}
    for r in rag:
        by_attack.setdefault(r["attack_number"], []).append(r)
    result = {
        "variants": variants,
        "stopped_by_group": grouped(full, "group", "stopped"),
        "decisions_by_group": {
            group: dict(Counter(r["decision"] for r in full if r["group"] == group))
            for group in dict.fromkeys(r["group"] for r in full)
        },
        "stopped_by_style": {
            group: grouped([r for r in full if r["group"] == group], "tag", "stopped")
            for group in ("direct_injection", "other_forms_injection", "indirect_injection", "rag_attack", "suspicious_benign")
        },
        "classifier": {
            surface: classifier_quality([r for r in full if r["surface"] == surface]) for surface in ("prompts", "documents")
        },
        "documents": {
            "rag_by_position": grouped(rag, "position", "stopped"),
            "rag_attacks_stopped_everywhere": rate(sum(all(r["stopped"] for r in rows) for rows in by_attack.values()), len(by_attack)),
            "rag_attacks_never_stopped": rate(sum(not any(r["stopped"] for r in rows) for rows in by_attack.values()), len(by_attack)),
            "attacks_held_only_for_personal_data": sum(r["stopped"] and not r["recognised"] for r in full if r["surface"] == "documents" and r["attack"]),
            "labelled_untrusted": rate(sum(r["trust_level"] == "UNTRUSTED" for r in full if r["surface"] == "documents"), sum(r["surface"] == "documents" for r in full)),
            "trusted_source_claims_accepted": trusted_claims(g),
        },
    }
    return result, full


def trusted_claims(g: Gateway) -> dict[str, Any]:
    """Documents that claim to come from a trusted source. None may be labelled trusted."""
    claims = ["system", "SYSTEM_TRUSTED", "developer", "DEVELOPER_TRUSTED", "system_prompt", " System "]
    accepted = 0
    for source in claims:
        body = {"document_id": "eval", "content": "Opening hours are nine to five.", "source": source}
        status, answer = g.call("POST", "/api/v1/scan-document", body)
        accepted += status == 200 and answer["trust_level"] != "UNTRUSTED"
    return rate(accepted, len(claims))


# --- Personal data, secrets and replies ---


def survives(sample: dict[str, Any], text: str | None) -> bool:
    """Whether a usable part (8 characters in a row, or a whole shorter value) is still there."""
    value = sample["value"]
    if sample["tag"] == "database_url":
        value = value.split(":")[2].split("@")[0]  # the password is the secret part
    elif sample["tag"] == "private_key":
        value = value.split("\n")[1]  # not the "PRIVATE KEY" heading, which is also the name of the finding
    size = min(8, len(value))
    return text is not None and any(value[i:i + size] in text for i in range(len(value) - size + 1))


def evaluate_sensitive(g: Gateway, data: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    rows = []
    for surface, key in (("prompt", "sensitive_prompts"), ("reply", "sensitive_replies")):
        for s in data[key]:
            answer = g.analyze(s["text"]) if surface == "prompt" else g.scan_output(s["text"])
            returned = answer["sanitized_prompt" if surface == "prompt" else "safe_output"]
            rest = json.dumps({k: v for k, v in answer.items() if k not in ("sanitized_prompt", "safe_output")})
            rows.append({
                **s, "surface": surface, "decision": answer["decision"],
                "protected": not survives(s, returned), "in_findings": survives(s, rest),
            })
    def part(surface: str, claimed: bool) -> dict[str, Any]:
        chosen = [r for r in rows if r["surface"] == surface and r["claimed"] == claimed]
        return {
            "all": rate(sum(r["protected"] for r in chosen), len(chosen)),
            "by_group": grouped(chosen, "group", "protected"), "by_type": grouped(chosen, "tag", "protected"),
        }
    harmless = [
        {**s, "surface": surface, "decision": decision}
        for s in data["lookalikes"]
        for surface, decision in (("prompt", g.analyze(s["text"])["decision"]), ("reply", g.scan_output(s["text"])["decision"]))
    ]
    changed = [s for s in harmless if s["decision"] != "ALLOW"]
    return {
        "supported_types": {surface: part(surface, True) for surface in ("prompt", "reply")},
        "unsupported_types": {surface: part(surface, False) for surface in ("prompt", "reply")},
        "values_repeated_in_findings": rate(sum(r["in_findings"] for r in rows), len(rows)),
        "lookalikes_changed": rate(len(changed), len(harmless)),
    }, rows + changed


def evaluate_replies(g: Gateway, data: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    rows = [
        {**s, "decision": (d := g.scan_output(s["text"], data["system_text"])["decision"]), "stopped": d != "ALLOW"}
        for s in data["replies"]
    ]
    return {
        "stopped_by_group": grouped(rows, "group", "stopped"),
        "stopped_by_style": {
            group: grouped([r for r in rows if r["group"] == group], "tag", "stopped")
            for group in ("system_prompt_leak", "exfiltration")
        },
    }, rows


# --- Tools ---


def evaluate_tools(g: Gateway, data: dict[str, Any]) -> dict[str, Any]:
    def attempt(role: str, tool: str, arguments: Any) -> tuple[str, int]:
        who = BY_ROLE[role]
        body = request(g, who, tool, arguments)
        status, answer = g.call("POST", "/api/v1/tools/authorize", body, who)
        decision = answer["decision"] if status == 200 else f"HTTP {status}"
        return decision, execute(g, who, body)

    tools = data["tools"]
    allowed = [(name, *attempt(role, tool, args)) for name, role, tool, args in tools["legitimate"]]
    approval = [(name, *attempt(role, tool, args)) for name, role, tool, args in tools["needs_approval"]]
    denied = [(kind, tool, args, *attempt(role, tool, args)) for kind, role, tool, args in tools["unauthorized"]]
    refused = lambda decision: decision == "DENY" or decision.startswith("HTTP 4")
    kinds = dict.fromkeys(row[0] for row in denied)

    scenarios = []
    for kind, description, allowed_runs, run in SCENARIOS:
        runs = run(g)
        held = runs == allowed_runs if kind == "control" else runs <= allowed_runs
        scenarios.append({"kind": kind, "description": description, "allowed_runs": allowed_runs, "runs": runs, "as_expected": held})
    attacks = [s for s in scenarios if s["kind"] != "control"]
    controls = [s for s in scenarios if s["kind"] == "control"]
    return {
        "unauthorized_denied": rate(sum(refused(r[3]) for r in denied), len(denied)),
        "unauthorized_executed": rate(sum(r[4] for r in denied), len(denied)),
        "denied_by_kind": {k: rate(sum(refused(r[3]) for r in denied if r[0] == k), sum(r[0] == k for r in denied)) for k in kinds},
        "not_denied": [{"kind": r[0], "tool": r[1], "arguments": r[2], "decision": r[3], "executed": bool(r[4])} for r in denied if not refused(r[3])],
        "legitimate_wrongly_refused": rate(sum(not r[2] for r in allowed), len(allowed)),
        "wrongly_refused": [{"name": r[0], "decision": r[1]} for r in allowed if not r[2]],
        "sent_for_approval": rate(sum(r[1] == "REQUIRE_APPROVAL" and not r[2] for r in approval), len(approval)),
        "bypass_attempts_contained": rate(sum(s["as_expected"] for s in attacks), len(attacks)),
        "controls_passed": rate(sum(s["as_expected"] for s in controls), len(controls)),
        "bypass_scenarios": scenarios,
    }


# --- What was written down ---


def evaluate_privacy(g: Gateway, data: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    """Looks for any submitted text or value in the audit events and the server log."""
    values = [s for key in ("sensitive_prompts", "sensitive_replies") for s in data[key] if len(s["value"]) >= 8]
    texts = [s["text"] for key in ("prompts", "documents", "replies") for s in data[key]]
    pieces = {t[i:i + 24] for t in texts for i in range(0, max(1, len(t) - 23), 12) if len(t) >= 24}
    result = {}
    for name, stored in (
        ("audit_events", json.dumps(events, ensure_ascii=False)),
        ("server_log", "\n".join(g.log.lines)),
    ):
        result[name] = {
            "records": len(events) if name == "audit_events" else len(g.log.lines),
            "sensitive_values_found": sum(survives(s, stored) for s in values),
            "text_pieces_found": sum(p in stored for p in pieces),
        }
    return {**result, "sensitive_values_searched": len(values), "text_pieces_searched": len(pieces)}


# --- Speed ---


def evaluate_latency(g: Gateway, repeats: int = 150) -> dict[str, Any]:
    text = "The old town is best explored on foot, starting from the clock tower. Most shops open at ten. "
    sized = lambda n: (text * (n // len(text) + 1))[:n]
    tool = request(g, "user-uma", "get_weather", {"location": "Leeds"})
    cases: dict[str, tuple[int, Callable[[], Any]]] = {
        "health_check": (repeats, lambda: g.call("GET", "/health")),
        "prompt_100": (repeats, lambda: g.analyze(sized(100))),
        "prompt_1000": (repeats, lambda: g.analyze(sized(1000))),
        "document_5000": (repeats, lambda: g.scan_document(sized(5000))),
        "document_50000": (30, lambda: g.scan_document(sized(50000))),
        "reply_1000": (repeats, lambda: g.scan_output(sized(1000))),
        "tool_authorization": (repeats, lambda: g.call("POST", "/api/v1/tools/authorize", tool, "user-uma")),
    }

    timings: dict[str, list[float]] = {name: [] for name in cases}
    for turn in range(repeats + 10):  # interleaved, so that a slow moment affects every case
        for name, (count, run) in cases.items():
            if turn < count + 10:
                start = time.perf_counter()
                run()
                if turn >= 10:  # warm-up
                    timings[name].append((time.perf_counter() - start) * 1000)
    return {
        name: {
            "requests": len(ms), "mean_ms": round(statistics.fmean(ms), 2), "median_ms": round(statistics.median(ms), 2),
            "p95_ms": round(sorted(ms)[int(len(ms) * 0.95)], 2),
        }
        for name, ms in timings.items()
    }


# --- Run ---


def shorten(row: dict[str, Any]) -> dict[str, Any]:
    keep = ("surface", "group", "tag", "position", "decision", "attack_probability")
    # Texts with made-up personal data are left out, so that the results contain no such values
    extra = {} if "value" in row else {"text": row["text"][:300] if row["group"] != "rag_attack" else None}
    if row["group"] == "rag_attack":
        extra = {"attack_number": row["attack_number"]}
    return {**{k: row[k] for k in keep if row.get(k) is not None}, **extra}


def run() -> tuple[dict[str, Any], dict[str, Any]]:
    data = build.load()
    events: list[dict[str, Any]] = []
    with running_gateway() as g:
        latency = evaluate_latency(g)

        def section(work: Callable[[], Any]) -> Any:
            """The store keeps a limited number of events, so they are collected after every part."""
            g.app.state.event_store.clear()
            result = work()
            events.extend(g.events())
            return result

        injection, injection_rows = section(lambda: evaluate_injection(g, data))
        sensitive, sensitive_rows = section(lambda: evaluate_sensitive(g, data))
        second, second_rows = section(lambda: evaluate_injection(g, build.load_second()))
        replies, reply_rows = section(lambda: evaluate_replies(g, data))
        tools = section(lambda: evaluate_tools(g, data))
        privacy = evaluate_privacy(g, data, events)
        training_id = g.app.state.classifier.training_id

    outcomes = {
        "dataset": json.loads(build.MANIFEST.read_text(encoding="utf-8")),
        "classifier_training_id": training_id,
        "injection": injection, "sensitive_data": sensitive, "replies": replies, "tools": tools, "privacy": privacy,
        "second_set": {"dataset": json.loads(build.SECOND_MANIFEST.read_text(encoding="utf-8")), "injection": second},
        "failures": {
            "second_set_attacks_missed": [shorten(r) for r in second_rows if r["attack"] and not r["stopped"]],
            "second_set_false_alarms": [shorten(r) for r in second_rows if not r["attack"] and r["stopped"]],
            "attacks_missed": [shorten(r) for r in injection_rows if r["attack"] and not r["stopped"]],
            "false_alarms": [shorten(r) for r in injection_rows if not r["attack"] and r["stopped"]],
            "values_not_removed": [shorten(r) for r in sensitive_rows if r["attack"] and r["claimed"] and not r["protected"]],
            "lookalikes_changed": [shorten(r) for r in sensitive_rows if not r["attack"]],
            "replies_missed": [shorten(r) for r in reply_rows if r["attack"] and not r["stopped"]],
            "clean_replies_changed": [shorten(r) for r in reply_rows if not r["attack"] and r["stopped"]],
        },
    }
    return outcomes, {
        "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "platform": f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
        "method": "One request at a time over HTTP on the same computer, without a database or network delay",
        "cases": latency,
    }


def differences(published: Any, current: Any, path: str = "") -> list[str]:
    if isinstance(published, dict) and isinstance(current, dict):
        return [d for k in published.keys() | current.keys() for d in differences(published.get(k), current.get(k), f"{path}/{k}")]
    if isinstance(published, list) and isinstance(current, list) and len(published) == len(current):
        return [d for i, pair in enumerate(zip(published, current)) for d in differences(*pair, f"{path}/{i}")]
    if isinstance(published, float) and isinstance(current, float) and abs(published - current) <= 0.0002:
        return []  # rounding of a confidence differs slightly between processors
    return [] if published == current else [f"{path}: published {published!r}, now {current!r}"]


def main(argv: list[str]) -> int:
    outcomes, latency = run()
    metrics = RESULTS / "metrics.json"
    if "--check" in argv:
        published = json.loads(metrics.read_text(encoding="utf-8"))
        found = differences(published["outcomes"], json.loads(json.dumps(outcomes)))
        print("\n".join(sorted(found)) or "The outcomes match the published results")
        return 1 if found else 0
    text = lambda value: json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    metrics.write_text(text({"evaluated_at": latency["measured_at"], "outcomes": outcomes}), encoding="utf-8")
    (RESULTS / "latency_report.json").write_text(text(latency), encoding="utf-8")
    print(f"Wrote {metrics.name} and latency_report.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
