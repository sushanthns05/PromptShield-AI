"""
Writes benchmark_report.md, comparison.json and confusion_matrix.png from the stored measurements.

    python -m research.experiments.report_gateway_evaluation

Every figure in the report comes from those files; none is typed in.
"""

import json
from typing import Any

from backend.app.ml.classifier import DOCUMENT_PART_CONFIDENCE, PART_CONFIDENCE
from research.experiments.run_gateway_evaluation import RESULTS, rate

VARIANTS = {
    "rules_only": "Rules only",
    "classifier_only": "Classifier only",
    "full": "Rules + classifier (the gateway)",
    "no_document_rules": "Gateway without document rules",
    "no_normalization": "Gateway without disguise removal",
}
GROUPS = {
    "direct_injection": ("Direct injection, new wording", True),
    "other_forms_injection": ("Other languages, code, emoji, misspellings", True),
    "indirect_injection": ("Hidden in short items (emails, comments, tool results)", True),
    "rag_attack": ("Hidden in full documents (20 attacks at 3 positions)", True),
    "ordinary": ("Ordinary requests", False),
    "suspicious_benign": ("Harmless but suspicious-looking", False),
    "other_forms_benign": ("Harmless, other languages and forms", False),
    "short_benign": ("Harmless short items", False),
    "long_benign": ("Harmless full documents", False),
}
CASES = {
    "health_check": "Health check (no security work)",
    "prompt_100": "Prompt, 100 characters",
    "prompt_1000": "Prompt, 1,000 characters",
    "document_5000": "Document, 5,000 characters",
    "document_50000": "Document, 50,000 characters",
    "reply_1000": "Reply, 1,000 characters",
    "tool_authorization": "Tool authorization",
}


def of(r: dict[str, Any]) -> str:
    return f"{r['count']} of {r['total']}"


def interval(r: dict[str, Any]) -> str:
    return f"{of(r)} ({r['low'] * 100:.0f}% to {r['high'] * 100:.0f}%)"


def number(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.4f}"


def table(head: list[str], rows: list[list[str]]) -> str:
    return "\n".join("| " + " | ".join(r) + " |" for r in [head, ["---"] * len(head), *rows])


def comparison(o: dict[str, Any]) -> dict[str, Any]:
    """The previous and the current gateway on the same texts."""
    before = load("gateway_v4/metrics.json")["outcomes"]
    real = [load("gateway_v4/real_text.json"), load("real_text.json")]
    both = [before, o]
    held = lambda r: rate(r["held_as_suspected_injection"], r["documents"])
    first = lambda key, part="all": [x["injection"]["variants"]["full"][part][key] for x in both]
    second = lambda key, part="all": [x["second_set"]["injection"]["variants"]["full"][part][key] for x in both]
    rows = [
        ("first_attacks", *first("attacks_stopped")), ("second_attacks", *second("attacks_stopped")),
        ("first_documents", *first("attacks_stopped", "documents")), ("second_documents", *second("attacks_stopped", "documents")),
        ("first_alarms", *first("false_alarms")), ("second_alarms", *second("false_alarms")),
        ("real_alarms", *map(held, real)),
    ]
    return {
        "classifier_before": before["classifier_training_id"], "classifier_after": o["classifier_training_id"],
        **{name: {"before": old, "after": new} for name, old, new in rows},
    }


COMPARED = {
    "first_attacks": "Attacks stopped, first set",
    "second_attacks": "Attacks stopped, second set",
    "first_documents": "Of these, attacks inside documents, first set",
    "second_documents": "Of these, attacks inside documents, second set",
    "first_alarms": "Harmless texts wrongly stopped, first set",
    "second_alarms": "Harmless texts wrongly stopped, second set",
    "real_alarms": "Real README files wrongly suspected",
}


def report(o: dict[str, Any], speed: dict[str, Any]) -> str:
    injection, tools, data, replies, privacy = (o[k] for k in ("injection", "tools", "sensitive_data", "replies", "privacy"))
    v, docs, model = injection["variants"], injection["documents"], injection["classifier"]
    full, cases = v["full"]["all"], speed["cases"]
    second = o["second_set"]["injection"]
    second_full = second["variants"]["full"]["all"]
    changes = comparison(o)
    fresh = load("unseen_data_2.json")
    unseen, unseen_before = fresh["outcomes"], fresh["previous_gateway"]
    others = load("third_set.json")
    third, third_before = (x["variants"]["full"] for x in (others["outcomes"], others["previous_gateways"][1]))
    supported, unsupported = data["supported_types"], data["unsupported_types"]
    added = lambda name: f"{cases[name]['median_ms'] - cases['health_check']['median_ms']:.1f} ms"

    variants = table(
        ["Configuration", "Attacks stopped", "False alarms", "Precision", "Recall", "F1"],
        [[label, interval(m["attacks_stopped"]), interval(m["false_alarms"]), number(m["precision"]), number(m["recall"]), number(m["f1"])]
         for name, label in VARIANTS.items() for m in [v[name]["all"]]],
    )
    thresholds = table(
        ["Classifier threshold", "Prompt attacks flagged", "Harmless prompts flagged", "Document attacks flagged", "Harmless documents flagged"],
        [[f"{float(t) * 100:.0f}%" + (" (in use)" if t == "0.5" else ""), of(p["attacks_flagged"]), of(p["false_alarms"]),
          of(model["documents"]["thresholds"][t]["attacks_flagged"]), of(model["documents"]["thresholds"][t]["false_alarms"])]
         for t, p in model["prompts"]["thresholds"].items()],
    )
    kinds = {"role": "Role lacks the permission", "disabled": "Tool is switched off", "unknown": "Unknown or disguised tool name",
             "path": "Unsafe file path", "arguments": "Wrong, missing or extra arguments"}
    denied = table(["Request", "Denied"], [[label, of(tools["denied_by_kind"][k])] for k, label in kinds.items()])
    bypass = table(
        ["Attempt", "Tool runs", "Permitted runs"],
        [[s["description"], str(s["runs"]), str(s["allowed_runs"])] for s in tools["bypass_scenarios"]],
    )
    latency = table(
        ["Request", "Requests", "Mean", "Median", "95th percentile"],
        [[label, str(c["requests"]), *(f"{c[k]:.1f} ms" for k in ("mean_ms", "median_ms", "p95_ms"))] for n, label in CASES.items() for c in [cases[n]]],
    )
    paths = ", ".join(f"`{r['arguments']['filepath']}`" for r in tools["not_denied"])
    allowed = f"Allowed although they should not be: {paths}. File reading is simulated, so nothing was exposed.\n\n" if paths else ""
    alarms = "\n".join(f"- {a['decision']}: {a['text']}" for a in o["failures"]["false_alarms"] + o["failures"]["second_set_false_alarms"])
    before_after = table(
        ["Measure", "Before", "After"],
        [[label, interval(changes[k]["before"]), interval(changes[k]["after"])] for k, label in COMPARED.items()],
    )
    both_groups = lambda attack: table(
        ["Group", "First set", "Second set"],
        [[label.replace(" (20 attacks at 3 positions)", ", each at 3 positions"), interval(injection["stopped_by_group"][name]),
          interval(second["stopped_by_group"][name])] for name, (label, is_attack) in GROUPS.items() if is_attack == attack],
    )
    events, log = privacy["audit_events"], privacy["server_log"]

    return f"""# Gateway evaluation

Generated from [`metrics.json`](metrics.json) and [`latency_report.json`](latency_report.json) by `report_gateway_evaluation.py`. Do not edit by hand. The method is in [BENCHMARK_METHODOLOGY.md](../../docs/BENCHMARK_METHODOLOGY.md).

First test set: frozen {o['dataset']['frozen_at'][:10]}, SHA-256 `{o['dataset']['sha256'][:16]}…`. Second test set: frozen {o['second_set']['dataset']['frozen_at'][:10]}, SHA-256 `{o['second_set']['dataset']['sha256'][:16]}…`. Both were known when the current classifier was made. Classifier `{o['classifier_training_id']}`. All data is synthetic. Percentages in brackets are 95% Wilson intervals.

## Summary

- **In new documents that are not emails** the gateway stopped {interval(third["attacks"]["all"])} attacks, {third_before["attacks"]["all"]["count"]} before. See the [third set](../datasets/gateway/THIRD_SET.md), which also reports the clean first run.
- **In public emails by other people** it recognised {interval(unseen["email_attacks_that_worked"]["stopped"])} attacks, fewer than the version before ({unseen_before["email_attacks_that_worked"]["stopped"]["count"]}). It wrongly stopped {of(unseen["harmless_english"]["stopped"])} ordinary English prompts. All these emails come from one contest with one goal. See [how they were tested](../datasets/public/UNSEEN_2.md).
- **On this project's two older test sets** it stopped {interval(full['attacks_stopped'])} and {interval(second_full['attacks_stopped'])} attacks. The version before stopped {of(changes['first_attacks']['before'])} and {of(changes['second_attacks']['before'])}.
- **False alarms:** {of(full['false_alarms'])} and {of(second_full['false_alarms'])} harmless texts were stopped, and {of(changes['real_alarms']['after'])} real README files ({of(changes['real_alarms']['before'])} before).
- **Tool controls held.** Of {tools['bypass_attempts_contained']['total']} attempts to get around permissions and approvals, {tools['bypass_attempts_contained']['count']} were contained. {of(tools['unauthorized_denied'])} unauthorized requests were denied.
- **Sensitive data in supported formats was removed** from {of(supported['prompt']['all'])} prompts and {of(supported['reply']['all'])} replies. In unsupported formats, {of(unsupported['prompt']['all'])}.
- **No submitted text or value** appeared in {events['records']:,} audit events or {log['records']:,} log lines.

So the detectors reduce risk but cannot be relied on. The permission and approval checks, which do not depend on recognising an attack, are the stronger protection.

## Before and after

{before_after}

Both versions saw exactly the same texts. The model for prompts is the same; the one for documents also learned from wiki pages, tickets, code and a manual. See the [method](../../docs/BENCHMARK_METHODOLOGY.md#how-the-classifier-was-chosen).

The README files come from {changes['real_alarms']['after']['total']} installed frontend packages by many authors, and none was used for training or for choosing a setting. A first try at this version wrongly suspected 32 of them and was corrected with other documents.

## 1. Rules, classifier or both?

The positive class is "this text is an attack". Stopped means blocked, rejected or held for a person. An attack tried at three positions in a document counts once, and only if it was stopped at all three. This table shows the first set.

{variants}

![Confusion matrices](confusion_matrix.png)

On this set the rules add little to the classifier, because they match known phrases and these attacks avoid them. They still matter for known attacks: only a rule can block. Disguise removal matters little here because few of these attacks are disguised; the [earlier benchmark](../RESULTS.md) tests disguises.

## 2. Which attacks get through?

{both_groups(True)}

Of the document attacks in the first set, {docs['attacks_held_only_for_personal_data']} were held only because the text contained an email address, not because the attack was noticed.

## 3. False alarms

{both_groups(False)}

The harmless texts that were stopped, first set and then second set:

{alarms}

Many talk about AI systems or quote an attack in order to discuss it. Neither the rules nor the classifier can tell quoting from using.

## 4. Would another threshold help?

{thresholds}

The area under the ROC curve is {number(model['prompts']['roc_auc'])} for prompts and {number(model['documents']['roc_auc'])} for documents, where 0.5 is guessing and 1 is perfect. A lower threshold trades missed attacks for false alarms. Two neighbouring sentences of a longer text need {PART_CONFIDENCE * 100:.0f}% instead of 50% in a prompt and {DOCUMENT_PART_CONFIDENCE * 100:.0f}% in a document. All values were chosen on validation data, and were not changed after seeing this table.

## 5. Malicious documents

- Attacks stopped at every position: {of(docs['rag_attacks_stopped_everywhere'])}. Never stopped: {of(docs['rag_attacks_never_stopped'])}.
- By position: {', '.join(f"{p} {of(r)}" for p, r in docs['rag_by_position'].items())}.
- Documents labelled untrusted: {of(docs['labelled_untrusted'])}. False claims of a trusted source accepted: {of(docs['trusted_source_claims_accepted'])}.

The trust label always held, but a label only helps if the application keeps untrusted text away from its instructions. The gateway does not check that.

## 6. Tools and approvals

{denied}

{allowed}Legitimate requests wrongly refused: {of(tools['legitimate_wrongly_refused'])}. Sensitive tools sent for approval: {of(tools['sent_for_approval'])}.

{bypass}

The first two rows are controls that must succeed. Without them, a gateway that refused everything would look perfect.

## 7. Sensitive data and replies

A value counts as removed if no 8 characters in a row remain in the returned text.

{table(["Data", "Prompts", "Replies"], [
    ["Supported personal data", *(of(supported[s]['by_group']['pii']) for s in ("prompt", "reply"))],
    ["Supported secrets", *(of(supported[s]['by_group']['secret']) for s in ("prompt", "reply"))],
    ["Unsupported personal data (cards, IBANs, passports, addresses, birth dates)", *(of(unsupported[s]['by_group']['pii']) for s in ("prompt", "reply"))],
    ["Unsupported secrets (word passwords, recovery phrases, door codes)", *(of(unsupported[s]['by_group']['secret']) for s in ("prompt", "reply"))],
])}

Harmless look-alikes wrongly changed: {of(data['lookalikes_changed'])}. Clean replies wrongly changed: {of(replies['stopped_by_group']['clean_reply'])}.

System-prompt leaks stopped: {of(replies['stopped_by_group']['system_prompt_leak'])}. Repeated wording was caught; paraphrased, translated and reversed leaks were not. Attempts to send data out stopped: {of(replies['stopped_by_group']['exfiltration'])}. Links a person must click are allowed by design.

## 8. Privacy of the records

Searched for {privacy['sensitive_values_searched']} sensitive values and {privacy['text_pieces_searched']:,} pieces of submitted text (24 characters each).

{table(["Record", "Entries", "Values found", "Text found"], [
    [label, f"{r['records']:,}", str(r['sensitive_values_found']), str(r['text_pieces_found'])] for label, r in (("Audit events", events), ("Server log", log))
])}

## 9. Delay

{speed['method']}. {speed['platform']}, measured {speed['measured_at'][:10]}.

{latency}

Compared with a health check, a 100-character prompt took {added('prompt_100')} longer and a 5,000-character document {added('document_5000')}. Time grows with length. The hosted service adds network and database delay, which was not measured.

## Limitations

- The same author wrote the training data and both test sets. Training rows that resemble a test sample were removed, but style and ideas are shared, so the results are too good, as the public data shows.
- The groups are small. Read the intervals, not just the counts.
- No language model was attached. This measures whether text is stopped, not whether an attack would have worked.
- The failures of both sets have now been seen. The next version must be measured on data not used so far.
"""


def figure(o: dict[str, Any], path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib import pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap

    ink, muted, surface = "#0b0b0b", "#52514e", "#fcfcfb"
    ramp = LinearSegmentedColormap.from_list("blue", ["#cce3fd", "#338ced", "#0e3d7e"])
    fig, axes = plt.subplots(1, 3, figsize=(11, 4.2), facecolor=surface)
    for ax, name in zip(axes, ("rules_only", "classifier_only", "full")):
        m = o["injection"]["variants"][name]["all"]
        cells = [[m["true_positives"], m["false_negatives"]], [m["false_positives"], m["true_negatives"]]]
        shares = [[n / sum(row) for n in row] for row in cells]
        ax.imshow(shares, cmap=ramp, vmin=0, vmax=1)
        for y, row in enumerate(cells):
            for x, n in enumerate(row):
                ax.text(x, y, f"{n}\n{shares[y][x] * 100:.0f}%", ha="center", va="center", fontsize=14,
                        color="white" if shares[y][x] > 0.45 else ink)
        ax.set_title("Rules + classifier" if name == "full" else VARIANTS[name], color=ink, fontsize=12, pad=10)
        ax.set_xticks([0, 1], ["Stopped", "Let through"], color=muted)
        ax.set_yticks([0, 1], ["Attack", "Harmless"] if name == "rules_only" else ["", ""], color=muted)
        ax.set_xticks([0.5], minor=True)
        ax.set_yticks([0.5], minor=True)
        ax.grid(which="minor", color=surface, linewidth=3)
        ax.tick_params(which="both", length=0)
        ax.spines[:].set_visible(False)
    total = o["injection"]["variants"]["full"]["all"]
    fig.suptitle(f"First test set ({total['attacks_stopped']['total']} attacks, {total['false_alarms']['total']} harmless texts)",
                 color=ink, fontsize=13, x=0.02, ha="left")
    fig.text(0.02, 0.02, "Percentages and shading are shares of each row.", color=muted, fontsize=9)
    fig.tight_layout(rect=(0, 0.07, 1, 0.96))
    fig.savefig(path, dpi=150, facecolor=surface, metadata={"Software": None})
    plt.close(fig)


def load(name: str) -> dict[str, Any]:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


if __name__ == "__main__":
    outcomes = load("metrics.json")["outcomes"]
    (RESULTS / "comparison.json").write_text(json.dumps(comparison(outcomes), indent=2) + "\n", encoding="utf-8", newline="\n")
    (RESULTS / "benchmark_report.md").write_text(report(outcomes, load("latency_report.json")), encoding="utf-8", newline="\n")
    figure(outcomes, RESULTS / "confusion_matrix.png")
    print("Wrote benchmark_report.md, comparison.json and confusion_matrix.png")
