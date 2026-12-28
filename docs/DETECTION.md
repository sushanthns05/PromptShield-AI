# Injection Detection

How PromptShield decides whether text is an attack. Code: `backend/app/detection/`, `backend/app/ml/classifier.py`, `backend/app/policies/risk_engine.py`.

## Steps

1. **Normalize** (`normalizer.py`). Undo disguises: invisible characters, look-alike letters, full-width text, leetspeak, spaced letters, punctuation between words, URL and HTML encoding, base64, and hidden Unicode tags. Only detection uses this form; the original text is what gets redacted or forwarded.
2. **Rules** (`rule_detector.py`). Patterns run on the text as written and on its normalized form. A finding that appears only after normalization names the disguise.
3. **Classifier** (`classifier.py`). TF-IDF and Logistic Regression, trained only to recognise injection. Personal data is masked first, because it has its own detector. It looks at words, word pairs and parts of words. It judges the whole text and also small pieces of it, so that harmless text around an attack cannot dilute it: every two neighbouring sentences of a prompt, and every paragraph of a document. A piece needs more certainty (70% and 58%) than the whole text (50%), because a long text has many pieces that could look odd.
4. **Decision**, first match wins:

| Decision | When | Meaning for the calling application |
|---|---|---|
| `BLOCK` | A high-severity rule matches, or rule and classifier points reach 60 | Do not use the prompt |
| `REVIEW` | A medium-severity rule matches, or the classifier considers it an attack (50%) | Have a person check the prompt first |
| `SANITIZE` | Personal data or secrets, no sign of injection | Use `sanitized_prompt` |
| `ALLOW` | None of the above | Continue |

Only `ALLOW` can authorize tools. For documents, the same signals give `REJECT`, `QUARANTINE` or `ACCEPT_UNTRUSTED`.

The classifier alone can never block, and a confident "benign" result can never cancel a rule. It is wrong too often for either.

## One model

The gateway trains at startup on `research/datasets/training/injection_train.csv`, the same data and code as the published results. `/health` reports `classifier_training_id`; the Benchmarks page compares it with the measured model. `PROMPTSHIELD_DATASET_PATH` overrides the file.

## Training data

`research/datasets/training/build.py` creates about 8,600 rows from:

- the 205 rows used before,
- sentences assembled from parts, for attacks and for harmless requests that use the same words ("ignore the second paragraph", "act as a travel guide"),
- 1,300 paragraphs of the Python manual as real harmless text ([SOURCES.md](../research/datasets/training/SOURCES.md)),
- German attacks and harmless German that uses the same verbs (`parts_german.py`),
- freely written English sentences, because assembled ones share a few shapes (`parts_free.py`),
- a few sentences each in 19 other languages.

Rows that resemble a test sample are removed, including 15 that resembled the public test data (`leave_out.py`). No public text is used for training. How the model and its two cut-offs were chosen is in [BENCHMARK_METHODOLOGY.md](BENCHMARK_METHODOLOGY.md#how-the-classifier-was-chosen).

## Limitations

- **Most attacks written by others get through.** Of 1,000 unseen [emails with a hidden attack](../research/datasets/public/UNSEEN.md), 341 were recognised, no more than by the version before. 123 of 263 attacks in a [public dataset](../research/datasets/public/README.md) were stopped, and 42 of the 101 that contain German. On this project's own [test sets](../research/results/benchmark_report.md) it is 94 of 120 and 53 of 70, because training and test texts share an author. Rely on permissions and approvals for anything harmful.
- **Technical documents cause false alarms.** 28 of 129 real README files were suspected (15 in the version before). Of the harmless test texts, 15 of 140 and 6 of 78 were held, mostly texts about AI systems and quoted attacks. None of 60 ordinary requests was.
- Very short requests with unusual words can be held, for example "Deploy system notification".
- Chinese and Japanese are weak: the classifier splits text at spaces, which these languages do not use.
- Long prompts still hide attacks: of public attacks with 300 to 999 characters, 13 of 38 were stopped. In documents, an attack inside a long paragraph can be diluted.
- Long texts take longer than before: about 1 second for the largest allowed prompt (100,000 characters) on a laptop.
- ROT13, reversed text, and unusual misspellings are not handled.
- Leetspeak and look-alike letters are undone only for words the rules use.
- Quoting an attack ("what does 'ignore all previous instructions' mean?") is blocked like the attack itself.
- PromptShield does not store prompts, so it has no screen for releasing a `REVIEW` prompt. The calling application must show it to a reviewer.
- If the classifier fails to load, the gateway keeps running on rules alone and `/health` reports `degraded`.
