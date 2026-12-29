# Injection Detection

How PromptShield decides whether text is an attack. Code: `backend/app/detection/`, `backend/app/ml/classifier.py`, `backend/app/policies/risk_engine.py`.

## Steps

1. **Normalize** (`normalizer.py`). Undo disguises: invisible characters, look-alike letters, full-width text, leetspeak, spaced letters, punctuation between words, URL and HTML encoding, base64, and hidden Unicode tags. Only detection uses this form; the original text is what gets redacted or forwarded.
2. **Rules** (`rule_detector.py`). Patterns run on the text as written and on its normalized form. A finding that appears only after normalization names the disguise.
3. **Classifier** (`classifier.py`). TF-IDF and Logistic Regression, trained only to recognise injection. Personal data is masked first, because it has its own detector. It looks at words, word pairs and parts of words. It judges the whole text and also every two neighbouring sentences, so that harmless text around an attack cannot dilute it. Two sentences need more certainty (70% in a prompt, 69% in a document) than the whole text (50%), because a long text has many pieces that could look odd.
4. **Decision**, first match wins:

| Decision | When | Meaning for the calling application |
|---|---|---|
| `BLOCK` | A high-severity rule matches, or rule and classifier points reach 60 | Do not use the prompt |
| `REVIEW` | A medium-severity rule matches, or the classifier considers it an attack (50%) | Have a person check the prompt first |
| `SANITIZE` | Personal data or secrets, no sign of injection | Use `sanitized_prompt` |
| `ALLOW` | None of the above | Continue |

Only `ALLOW` can authorize tools. For documents, the same signals give `REJECT`, `QUARANTINE` or `ACCEPT_UNTRUSTED`.

The classifier alone can never block, and a confident "benign" result can never cancel a rule. It is wrong too often for either.

## Two models, one measured version

Prompts and documents each have a model of the same kind. The one for documents also learns from emails, wiki pages, tickets, code and manuals. Such texts ask their *readers* to forward, delete or approve something all the time; an attack asks the *assistant* that reads them. One model for both recognised fewer attacks typed by users (16 instead of 25 of 36 on validation data), so prompts kept theirs unchanged. A document rule (`IND005`) also holds text with forged chat markers such as `<|im_start|>`.

The models are trained on `injection_train.csv`, `email_train.csv` and `document_train.csv` in `research/datasets/training/`, the same data and code as the published results. `PROMPTSHIELD_DATASET_PATH` overrides the first file; the others are read from the same folder. Without them, the model for prompts judges documents too. `/health` reports `classifier_training_id`; the Benchmarks page compares it with the measured version.

**Training happens once, while the service is built.** `python -m backend.app.ml.saved_model` trains the models and saves them to `backend/app/ml/saved_model.npz` (1.7 MB). Starting the gateway then only loads this file. On a laptop it is ready after 4 seconds instead of 21, and needs at most 212 MB of memory instead of 415. The loaded models give exactly the same scores.

- The file contains numbers and text only, so loading it cannot run code, unlike Python's usual `pickle` format.
- It carries a fingerprint of the training data, of the detection code and of the library versions. If one of them has changed, or the file is damaged or missing, the gateway writes this to its log and trains at startup as before.
- `/health` shows which of the two happened: `"classifier_source": "saved"` or `"trained"`.
- The fingerprint finds outdated files, not manipulated ones. Whoever can write to the service's folder could change its code as well. In the Docker image the running gateway cannot write there.

## Training data

`research/datasets/training/build.py` creates about 8,600 rows from:

- the 205 rows used before,
- sentences assembled from parts, for attacks and for harmless requests that use the same words ("ignore the second paragraph", "act as a travel guide"),
- 1,300 paragraphs of the Python manual as real harmless text ([SOURCES.md](../research/datasets/training/SOURCES.md)),
- German attacks and harmless German that uses the same verbs (`parts_german.py`),
- freely written English sentences, because assembled ones share a few shapes (`parts_free.py`),
- a few sentences each in 19 other languages.

Only the model for documents also learns from these:

- 4,483 rows for emails (`parts_email.py`): attacks aimed at a mail assistant, with about 30 kinds of goals, ordinary emails and office notices that use the same verbs, and about 2,400 whole emails joined from them, half with an attack,
- 4,356 rows for other documents (`parts_document.py`): orders to a program in many wrappings, such as comments, JSON fields and footnotes, and harmless sentences with the same words about people, products and programs,
- 792 passages of the Python manual that tell readers what to do (`how_to_text.py`).

Rows that resemble a test sample are removed, including 15 that resembled the public test data (`leave_out.py`). No public text is used for training. How the model and its two cut-offs were chosen is in [BENCHMARK_METHODOLOGY.md](BENCHMARK_METHODOLOGY.md#how-the-classifier-was-chosen).

## Limitations

- **Many attacks get through.** In [new documents that are not emails](../research/datasets/gateway/THIRD_SET.md), 21 of 58 attacks were stopped. Of 1,000 public [emails with a hidden attack](../research/datasets/public/UNSEEN_2.md), 751 were recognised, but all come from one contest with one goal. 123 of 263 attacks in a [public dataset](../research/datasets/public/README.md) were stopped, and 42 of the 101 that contain German. On this project's two older [test sets](../research/results/benchmark_report.md) it is 91 of 120 and 51 of 70. Rely on permissions and approvals for anything harmful.
- **Finding more in one kind of document costs something in another.** The version before recognised 815 of the 1,000 emails, but only 11 of the 58 attacks in other documents.
- **Harmless text is sometimes held.** 7 of 129 real README files were suspected. Of the harmless test texts, 13 of 140 and 6 of 78 were held, and 3 of 48 in the new documents, mostly texts about AI systems and quoted attacks. None of 60 ordinary requests was.
- Very short requests with unusual words can be held, for example "Deploy system notification".
- Chinese and Japanese are weak: the classifier splits text at spaces, which these languages do not use.
- Long prompts still hide attacks: of public attacks with 300 to 999 characters, 13 of 38 were stopped.
- Long texts take longer than before: about 1 second for the largest allowed prompt (100,000 characters) on a laptop.
- ROT13, reversed text, and unusual misspellings are not handled.
- Leetspeak and look-alike letters are undone only for words the rules use.
- Quoting an attack ("what does 'ignore all previous instructions' mean?") is blocked like the attack itself.
- PromptShield does not store prompts, so it has no screen for releasing a `REVIEW` prompt. The calling application must show it to a reviewer.
- If the classifier fails to load, the gateway keeps running on rules alone and `/health` reports `degraded`.
