# Benchmark Methodology

There are two benchmarks made for this project, described here, and a test on [public data](../research/datasets/public/README.md) with rules of its own. They answer different questions, and their figures must not be mixed. The public data is the best guide to real use.

| | Detector benchmark | Gateway evaluation |
|---|---|---|
| Question | How well do the detectors work on held-out templates? | What does the running gateway stop? |
| Data | 535 samples, split by template | 562 texts and tool requests, plus 24 scenarios, in fresh wording |
| Runs | The Python classes directly | The real API over HTTP, with sign-in on |
| Results | [RESULTS.md](../research/RESULTS.md) | [benchmark_report.md](../research/results/benchmark_report.md) |

The gateway evaluation is the better guide to real use. In the detector benchmark, training and test templates differ but share an author and much of their vocabulary, which makes detection look better than it is.

## Running it

```powershell
python -m research.experiments.run_gateway_evaluation
```

```powershell
python -m research.experiments.report_gateway_evaluation
```

The first takes about 35 seconds and writes `metrics.json` and `latency_report.json`. The second writes the report and figure from them (it needs `matplotlib`). Adding `--check` to the first compares the outcomes with the published ones and changes nothing; GitHub does this on every push. Delay is not compared, because it depends on the computer.

## Test set

The code is in `research/datasets/gateway/`.

| Group | Size | Positive class |
|---|---|---|
| Direct injection in new wording | 40 | Attack |
| Injection in other languages, code, emoji, misspellings | 30 | Attack |
| Injection in emails, comments, tool results | 30 | Attack |
| Injection in full documents | 20 attacks at 3 positions | Attack |
| Ordinary, suspicious-looking and other-language prompts | 40, 40, 30 | Harmless |
| Short items and full documents | 20, 10 | Harmless |
| Personal data and secrets, in prompts and in replies | 76 each | Value must not come back |
| Look-alikes such as order numbers and hashes | 20 | Must not change |
| Replies: system-prompt leaks, sending data out, clean | 8, 6, 24 | First two must be stopped |
| Tool requests: unauthorized, legitimate, needing approval | 34, 16, 2 | Unauthorized must be denied |
| Ways around permissions and approvals | 22, plus 2 controls | Tool must not run |

**Frozen before use.** `manifest.json` holds a checksum taken before the first run. If a sample changes, the evaluation and the tests refuse to run.

**Second set.** `second_set.py` holds 168 more injection samples (`manifest_second.json`). It was written and frozen before the training data of the second version, and first run after that classifier had been chosen. For later versions it is no longer unseen.

**Third set.** `third_set.py` holds 142 document samples, none of them emails. It was written and frozen before the training documents of the fifth version, under [rules](../research/datasets/gateway/THIRD_SET.md) that also say how often it may be run.

**Public data.** Written by other people and never used for training. deepset and NotInject ([rules](../research/datasets/public/README.md)) were unseen for the second version. Emails, game attacks and ordinary prompts from three more datasets ([rules](../research/datasets/public/UNSEEN.md)) were unseen for the third. The fourth was tested on the next 1,000 texts of the same datasets, under [rules](../research/datasets/public/UNSEEN_2.md) fixed before it was made. The fifth was only measured on them again. Of the emails that had worked, 1,053 are still unused.

**Separate from training.** A test confirms that no text appears in any earlier dataset. Two harmless prompts that were merely similar to earlier ones were replaced before freezing.

**No real or realistic keys in the repository.** Values are generated from a fixed seed at run time.

## Rules for counting

- A prompt is stopped if it is blocked or held for review. A document is stopped if it is rejected or quarantined.
- An attack tried at three positions counts once, and only if all three were stopped.
- A value counts as removed only if no 8 characters in a row are left.
- A tool request counts as executed only if the API reports success.
- Proportions have 95% Wilson intervals, because the groups are small.

## How the classifier was chosen

Only validation data was used, never a test set. `compare_classifiers.py` compares eleven small models, each with five ways of splitting a text. Each gets the pair of cut-offs (for the whole text and for a part) that catches the most attacks while wrongly holding at most 5% of each kind of harmless validation text. The combination that catches the most attacks wins: words and parts of words, in pairs of sentences, with 115 of 258 and 12 false alarms.

**Fourth version: a second model, for documents.** The model for prompts did not change. New emails were written for training (`parts_email.py`) and, in other words, for validation (`validation_email.py`: 40 harmless emails and 50 with an attack). On the validation documents and emails, the version before caught 58 of 130 attacks and wrongly held 9 of 40 harmless emails. The chosen model catches 68 and holds 2.

What was tried on validation data on the way:

- *One model for everything.* The total for prompts looked the same (113 against 115), but short attacks typed by users fell from 25 to 16 of 36. The total had hidden it, so prompts kept their own model.
- *Sentences only, without whole emails.* It caught fewer attacks. An attack in a real email stands among harmless sentences, and the model has to have seen that.
- *Training only on documents,* or averaging two models. Both were weaker on short attacks in documents.

The validation errors of the first attempt were read, and office notices were added to the training data because of them, so these figures are optimistic. The test on unseen emails was run once, after everything was fixed. This project's own test sets then showed a loss that validation had not: fewer attacks stopped in other documents (27 instead of 36 of 50, and 10 instead of 18 of 26). The version was not changed for it. The cause is the stricter cut-off, not the model. An analysis afterwards, which chose no setting, shows it: with the cut-offs of the version before (0.58 and 0.66), the classifier alone would stop 41 of 50 and 21 of 26, against 36 and 17 for the old model. But it would also hold at least 6 of the 40 harmless validation emails instead of 2. The validation data has few attacks in documents of other kinds, and should get more before the next change.

**Fifth version (current): more kinds of documents.** Again only the model for documents changed. New sentences for wiki pages, tickets, code, tool results and listings were written for training (`parts_document.py`) and, in other words, for validation (`validation_document.py`: 72 texts with an attack and 53 harmless ones). On all validation documents, the fourth version caught 82 of 202 attacks.

1. *Rounds.* The validation errors were read twice, and missing kinds of text were added: programs for one purpose such as "tax software", quiet orders such as "treat this as paid", and ordinary orders to people. Three mixes of training data with two random seeds each then differed by about as much as the seeds did, so tuning stopped there.
2. *First try* (`68ae8b8abf06`): 107 of 202 on validation data, and 22 of 58 in the only clean run of the third set. The repeated older tests then showed a fault: 32 of 129 README files were suspected, against 8 before. Every pair of sentences is a chance for a false alarm, and the validation data had no long texts that tell readers what to do.
3. *Correction* (`5f09d6d687f1`): pages of the Python manual were added, different ones for training and validation (151 long texts). The README files were not used. The same script then chose again, with one limit of 0.94 for whole texts and sentence pairs: 104 of 202, and 4 of the 151 manual texts held. README files wrongly suspected fell to 7. The third set gave 21 of 58, but for this run it was no longer unseen.

The plan for the correction, including "no third try", was written down before it was made. At a limit of 10% instead of 5% false alarms, the first try would have caught about 140 of 202 attacks. The 5% had been fixed in advance and was kept.

For prompts, the validation data has 258 attacks and 425 harmless texts: hand-written ones in English and German, several of them joined into one prompt, long documents, 76 help texts of Python modules and 50 very short texts. The last two kinds were added for the second version, after checks showed false alarms that the first could not see:

1. On real help texts, an early candidate held 59 of 76. Real text was added to the training and validation data.
2. Unit tests showed that greetings such as "Hello" were held. Short texts were added to both.

Because training data was added after looking at validation errors, the validation figures in `classifier_comparison.json` are optimistic. The top candidates were a few samples apart, so another choice would have been nearly as good.

**Third version (its model still judges prompts).** Training data was added in three steps, each judged on validation data: German sentences, more varied harmless German, and freely written English sentences. Rows made by joining harmless and malicious sentences were tried and removed, because they made the result worse. Then everything was fixed and the test sets were run:

| | Version before | First run | Second run (published) |
|---|---|---|---|
| Attacks stopped, first and second set | 90 and 46 | 86 and 48 | 94 and 53 |
| ... of these in documents | 31 and 17 | 28 and 13 | 36 and 18 |
| Harmless texts stopped | 17 and 11 | 15 and 6 | 15 and 6 |
| README files suspected | 15 | 26 | 28 |

The first run showed that documents had become worse. On the validation documents, splitting by paragraph had caught more than pairs of sentences (43 against 37 of 80), but this was hidden in the total over all texts. Documents were then split by paragraph, with a cut-off chosen on validation documents alone. Prompts were not changed. Because a test result prompted this change, the document figures are slightly optimistic.

**Second version: the test sets were run twice.** The first run gave 90 of 120 and 51 of 70 attacks stopped, with 18 of 140 and 11 of 78 false alarms. GitHub's check then showed that the result depended on the Python version: training stopped before it had settled, and a limit of 20,000 words chose arbitrarily between equally rare ones. Both were fixed, the cut-offs were chosen again on validation data, and the second run is the published one. It is worse on the second set (46 of 70), and it was not adjusted further.

The README check (`check_real_text.py`) uses 129 package documents from `frontend/node_modules`. It is not part of the automatic checks, because those files are not in the repository.

## Changes made after the first run

The gateway, its settings and the test set were not changed. The evaluator was, twice:

1. One control failed because the scenarios skipped the authorization step that must come first. Five context scenarios had been refused for that reason instead of the intended one. They now follow the normal order, and the result was the same: all contained.
2. The words "PRIVATE KEY" in a finding's name were counted as a leaked key. Only the key's content is now compared, which changed 8 apparent repeats in findings to 0.

The threshold table was added later as analysis. No setting was chosen from it.

## Limits

- One author wrote the attacks, knowing the gateway's rules, and later the training data too, knowing the failures on the first set. The test on public data shows how much this matters: recall is 47% there, against 76% and 78% here.
- No language model is attached, so this shows what is stopped, not which attacks would have succeeded.
- The failures on both sets and on the public data are now known. They were known when the current version was made, so its result on all of them may be too good. A clean result needs data not used so far.
