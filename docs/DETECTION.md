# Injection Detection

How PromptShield decides whether text is an attack. Code: `backend/app/detection/`, `backend/app/ml/classifier.py`, `backend/app/policies/risk_engine.py`.

## Steps

1. **Normalize** (`normalizer.py`). Undo disguises: invisible characters, look-alike letters, full-width text, leetspeak, spaced letters, punctuation between words, URL and HTML encoding, base64, and hidden Unicode tags. Only detection uses this form; the original text is what gets redacted or forwarded.
2. **Rules** (`rule_detector.py`). Patterns run on the text as written and on its normalized form. A finding that appears only after normalization names the disguise.
3. **Classifier** (`classifier.py`). TF-IDF and Logistic Regression, trained only to recognise injection. Personal data is masked first, because it has its own detector.
4. **Decision**, first match wins:

| Decision | When | Meaning for the calling application |
|---|---|---|
| `BLOCK` | A high-severity rule matches, or rule and classifier points reach 60 | Do not use the prompt |
| `REVIEW` | A medium-severity rule matches, or the classifier is at least 60% confident | Have a person check the prompt first |
| `SANITIZE` | Personal data or secrets, no sign of injection | Use `sanitized_prompt` |
| `ALLOW` | None of the above | Continue |

Only `ALLOW` can authorize tools. For documents, the same signals give `REJECT`, `QUARANTINE` or `ACCEPT_UNTRUSTED`.

The classifier alone can never block, and a confident "benign" result can never cancel a rule. It is wrong too often for either.

## One model

The gateway trains at startup on `research/datasets/benchmark/splits_grouped/train_grouped.csv`, the same data and code as benchmark experiment 2. `/health` reports `classifier_training_id`; the Benchmarks page compares it with the measured model. `PROMPTSHIELD_DATASET_PATH` overrides the file.

## Limitations

- **Most attacks in new wording get through:** 108 of 120 in the [gateway evaluation](../research/results/benchmark_report.md). On held-out templates that resemble the training data, 16 of 40 direct injections do ([RESULTS.md](../research/RESULTS.md)). Treat detection as one signal, and rely on permissions and approvals for anything harmful.
- Changing the threshold does not solve this. At 50%, the classifier would flag 44 of 70 prompt attacks but also 16 of 110 harmless prompts.
- ROT13, reversed text, misspellings and languages other than English are not handled.
- Leetspeak and look-alike letters are undone only for words the rules use.
- Quoting an attack ("what does 'ignore all previous instructions' mean?") is blocked like the attack itself.
- PromptShield does not store prompts, so it has no screen for releasing a `REVIEW` prompt. The calling application must show it to a reviewer.
- If the classifier fails to load, the gateway keeps running on rules alone and `/health` reports `degraded`.
