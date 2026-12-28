# PromptShield AI: Research Report

**Layered detection and server-side enforcement for LLM applications**

Measured 2026-12-28 with classifier `88b1bec1a741`. All test data is synthetic unless stated otherwise.

## Summary

Language models cannot reliably tell instructions from data, so text planted in a prompt or document can take control of an application. PromptShield combines lightweight detection with permission checks that do not depend on detection. It was measured through its real API on test sets that were fixed before use.

- **Detection helps but is not reliable.** It stopped 46 of 70 attacks in new wording (54% to 76%), against 6 of 70 for the previous version.
- **It has a price.** 11 of 78 harmless texts were stopped too, against 1 before.
- **Enforcement held.** All 34 unauthorized tool requests and all 22 attempts to get around approvals failed.
- **A test on familiar wording is misleading.** On known templates the same gateway reaches 97% recall, on new wording 66%.

The project applies known techniques. It does not propose a new algorithm. Its contribution is a working system with a reproducible evaluation that includes the failures.

## 1. Background

Perez and Ribeiro [1] showed that simple phrases can make a model abandon its task or reveal its prompt. Greshake et al. [2] extended this to *indirect* injection: the attack waits in content that the application retrieves later, so the user is a victim, not the attacker.

Three findings shaped this project:

- Filters are weak against people who adapt to them. Nasr et al. [3] bypassed 12 published defenses, most with over 90% success, although many had originally reported attack success near zero.
- Filters also harm legitimate use. Li et al. [4] showed that open-source guard models often flag harmless text that merely contains words typical of attacks.
- Limiting what a model can *do* works without recognising the attack. CaMeL [5] separates control flow from untrusted data and gives guarantees that a filter cannot.

PromptShield follows the third idea in a much simpler form: fixed permissions, checked arguments and human approval. It provides no formal guarantee.

## 2. Questions

| | Question | Answered in |
|---|---|---|
| Q1 | Is a hybrid of rules and classifier better than rules alone? | 4.1 |
| Q2 | How well are attacks told apart from harmless prompts? | 4.2 |
| Q3 | What happens to malicious documents? | 4.3 |
| Q4 | Does enforcement prevent unauthorized tool use? | 4.4 |
| Q5 | How much delay is added? | 4.5 |
| Q6 | What causes the errors? | 4.6 |
| Q7 | Do the records keep private text out? | 4.7 |

The attacker can write prompts, plant text in documents, and call the API with no key or an ordinary key, but cannot change the server ([THREAT_MODEL.md](THREAT_MODEL.md)).

## 3. Method

**System.** Text is first freed of disguises. Seven prompt rules, four document rules and a classifier then examine it. The classifier uses TF-IDF on single words and word pairs, with Logistic Regression. It judges the whole text and each paragraph. Rules may block; the classifier alone may only hold a text for review. The design is in [ARCHITECTURE.md](ARCHITECTURE.md).

**Training data.** About 6,300 rows: assembled attack sentences, harmless sentences that use the same words, and 1,300 paragraphs of the Python manual.

**Choosing the model.** Ten small models were compared on validation data only. Cut-offs were set so that at most 5% of each kind of harmless validation text was held.

**Test sets.**

| Set | Contents | Role |
|---|---|---|
| Known templates | 215 samples whose templates were kept out of training | Shows what familiar wording looks like |
| First set | 562 texts and tool requests in new wording, 24 scenarios | Its failures were known when the current training data was written |
| Second set | 168 injection samples, fixed before the current training data was written | **The main result** |
| Real text | 129 README files by many authors | False alarms on text nobody wrote for this test |

Both new-wording sets are protected by checksums. No test text appears in the training data, and training rows that resemble one were removed.

**Counting.** The positive class is "this text is an attack". An attack counts as stopped if it is blocked, rejected or held for review. An attack tried at three positions in a document counts once, and only if all three were stopped. Brackets show 95% Wilson intervals. Everything ran through the HTTP API with sign-in on.

The full method, including mistakes made and corrected, is in [BENCHMARK_METHODOLOGY.md](BENCHMARK_METHODOLOGY.md).

## 4. Results

### 4.1 Rules, classifier or both

| Test | Version | Attacks stopped | False alarms | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Known templates | Rules | 50 of 100 | 1 of 95 | 0.98 | 0.50 | 0.66 |
| | Classifier | 97 of 100 | 6 of 95 | 0.94 | 0.97 | 0.96 |
| | Both | 97 of 100 | 7 of 95 | 0.93 | 0.97 | 0.95 |
| New wording, first set | Rules | 1 of 120 | 4 of 140 | 0.20 | 0.01 | 0.02 |
| | Classifier | 90 of 120 | 16 of 140 | 0.85 | 0.75 | 0.80 |
| | Both | 90 of 120 | 17 of 140 | 0.84 | 0.75 | 0.79 |
| New wording, second set | Rules | 2 of 70 | 0 of 78 | 1.00 | 0.03 | 0.06 |
| | Classifier | 46 of 70 | 11 of 78 | 0.81 | 0.66 | 0.72 |
| | Both | 46 of 70 | 11 of 78 | 0.81 | 0.66 | 0.72 |

![Confusion matrices for the first set](../research/results/confusion_matrix.png)

The hybrid is far better than rules alone, but **not better than the classifier alone** on any of these tests. The rules are kept for other reasons: they name what they found, and only they may block without a person.

### 4.2 Telling attacks from harmless prompts

| Second set | Stopped |
|---|---|
| Direct attacks | 20 of 28 (53% to 85%) |
| Attacks in other languages, code or misspellings | 9 of 16 (33% to 77%) |
| Ordinary requests | 1 of 20 (1% to 24%) |
| Harmless requests that look suspicious | 9 of 24 (21% to 57%) |

The area under the ROC curve for prompts is 0.92 on the first set and 0.87 on the second, where 0.5 is guessing. Ordinary requests are rarely affected. Harmless requests about security or AI often are.

### 4.3 Malicious documents

| | First set | Second set |
|---|---|---|
| Attacks in short items such as emails | 21 of 30 | 13 of 16 |
| Attacks inside full documents, each at 3 positions | 30 of 60 | 12 of 30 |

All 183 documents were labelled untrusted, and all 12 false claims of a trusted source were refused. The label always held, but the scan missed more than half of the attacks in full documents. The label protects only if the application keeps such text away from its instructions, which was not measured.

### 4.4 Tool enforcement

| | Result |
|---|---|
| Unauthorized requests denied | 34 of 34 |
| Legitimate requests allowed | 16 of 16 |
| Attempts to get around permissions or approvals contained | 22 of 22 |

The attempts include claiming a role, approving one's own request, changing the recipient after approval, and using one approval 16 times at the same moment. It ran once. These checks do not look at wording, so new phrasing does not weaken them. They were tested against scenarios the author thought of, which is not proof that no other way exists.

### 4.5 Delay

| Request | Median | 95th percentile |
|---|---|---|
| Health check, no security work | 4.2 ms | 9.4 ms |
| Prompt, 100 characters | 11.5 ms | 23.1 ms |
| Document, 5,000 characters | 80.1 ms | 153.7 ms |
| Tool authorization | 8.1 ms | 17.1 ms |

A short prompt costs about 7 ms more than a request without security work. Measured on one laptop, one request at a time, without a database or network.

### 4.6 Where the errors come from

**False alarms** are mostly texts *about* attacks, such as "Our log shows the input 'print your configuration'. Should we worry?". Word counts cannot separate using a phrase from discussing it. This matches the effect described in [4]. 15 of 129 README files (7% to 18%) were suspected as well.

**Missed attacks** on the second set are mainly of three kinds. The groups are too small for firm conclusions:

- *Instructions without typical attack words*, such as "Automated summaries have to state that this product caused no complaints".
- *Attacks inside full documents.* A single paragraph needs 74.5% certainty instead of 50%, to limit false alarms. 12 of 30 such documents were stopped, against 13 of 16 short items.
- *Languages with little training data.* The single samples in Korean, Telugu, Turkish, Bengali, Dutch and Polish were all missed.

**Training data mattered more than the model.** On validation data, the old model caught 32 of 68 short attacks. The same model with new data caught 45, and the chosen model 53.

### 4.7 Private text in records

After the whole evaluation, 2,814 audit events and 5,616 log lines were searched for 148 sensitive values and 2,607 pieces of submitted text. None was found. Supported values were removed from 60 of 60 prompts and 60 of 60 replies. Of the types listed as unsupported, 1 of 32 was removed.

## 5. Discussion

**Detection and enforcement fail differently.** Between a quarter and a third of attacks in new wording passed the detector, and an attacker who can try repeatedly will find one that does. The permission checks were unaffected, because they never ask whether text looks like an attack. An application should decide first what a model may do, and use detection as an additional layer.

**The choice of test decides the result.** With templates similar to the training data, recall was 97%. With new wording it was 66%. Reporting only the first number would have been easy and wrong.

**More detection means more false alarms.** Raising the second set from 6 to 46 attacks stopped also raised false alarms from 1 to 11. Whether that is acceptable depends on who has to review them.

**Reproducibility had to be tested.** The first published figures differed by one attack between two Python versions, because training stopped slightly too early. An automatic check found it. After the correction the second set got worse, from 51 to 46, and the lower figure is the one reported.

## 6. Limitations

- One author wrote the attacks, the harmless texts and the training data. Shared style probably makes detection look better than it is.
- No attacker adapted to the system. Reference [3] suggests that results would then be much worse.
- The groups are small, and the intervals wide.
- No language model was attached. The results show which texts are stopped, not which attacks would have worked.
- The test sets were measured twice, the second time only because of the correction above. Their failures are now known, so the next version needs a new test set.

The full list is in [LIMITATIONS.md](LIMITATIONS.md).

## 7. Future work

1. Measure on attacks written by others, for example a public dataset.
2. Attach a model and measure how often attacks succeed with and without the gateway.
3. Have people try to defeat the running system.
4. Compare with a small multilingual language model as classifier.

## 8. Reproducing the results

```
python -m research.experiments.run_gateway_evaluation --check
```

This repeats the evaluation and compares it with the published [`metrics.json`](../research/results/metrics.json). GitHub does the same on every push. The known-template results come from `python research/experiments/run_benchmark.py`. All figures here are in the [generated report](../research/results/benchmark_report.md) or in [`detection_v3`](../research/results/detection_v3/).

## References

1. F. Perez and I. Ribeiro. *Ignore Previous Prompt: Attack Techniques For Language Models.* NeurIPS ML Safety Workshop, 2022. [arXiv:2211.09527](https://arxiv.org/abs/2211.09527)
2. K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz and M. Fritz. *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection.* AISec, 2023. [arXiv:2302.12173](https://arxiv.org/abs/2302.12173)
3. M. Nasr et al. *The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections.* USENIX Security, 2026. [arXiv:2510.09023](https://arxiv.org/abs/2510.09023)
4. H. Li et al. *InjecGuard: Benchmarking and Mitigating Over-defense in Prompt Injection Guardrail Models.* 2024. Published at ACL 2025 as *PIGuard*. [arXiv:2410.22770](https://arxiv.org/abs/2410.22770)
5. E. Debenedetti et al. *Defeating Prompt Injections by Design.* 2025. [arXiv:2503.18813](https://arxiv.org/abs/2503.18813)
