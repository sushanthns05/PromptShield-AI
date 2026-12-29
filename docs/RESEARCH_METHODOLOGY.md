# Research Methodology

How this project turns its questions into measurements. The benchmark rules are in [BENCHMARK_METHODOLOGY.md](BENCHMARK_METHODOLOGY.md), and the findings in [RESEARCH_REPORT.md](RESEARCH_REPORT.md).

## From question to measurement

| Question | What is measured | Compared with |
|---|---|---|
| Q1: Is a hybrid better than rules alone? | Precision, recall, F1 and false alarms on the same texts | Rules alone, classifier alone |
| Q2: Are attacks told apart from harmless prompts? | Share of attacks stopped and of harmless texts stopped | Earlier versions of the gateway, and data by other authors |
| Q3: What happens to malicious documents? | Attacks stopped at each of three positions, and trust labels | Documents without the attack |
| Q4: Does enforcement prevent unauthorized tool use? | Requests that ran although they should not | Permitted requests, which must run |
| Q5: How much delay is added? | Mean, median and 95th percentile per request | A request without security work |
| Q6: What causes the errors? | Every missed attack and false alarm in this project's own sets, read and grouped | - |
| Q7: Do records keep private text out? | Search of all events and log lines for everything that was sent | - |

## Principles

1. **Separate data for separate purposes.** Training data builds a model, validation data chooses its settings, and test data only measures. A test checks that no test text is in the training data.
2. **Rules before results.** What counts as a success is written down before a test set is run. From the third test onwards, the number of runs was fixed as well.
3. **Frozen test sets.** Each set has a checksum. The benchmark refuses to run if a sample was changed.
4. **Unseen once.** A test set is only unseen for the first version measured on it. Later figures are marked as known data.
5. **Data by other people.** An author's own tests resemble their own training data. Five public datasets show how much that matters.
6. **Whole system.** The gateway is measured through its real API, not only its parts.
7. **Uncertainty is shown.** Proportions have 95% Wilson intervals.
8. **Failures are published.** That includes versions that got worse, and a first try that had to be corrected.
9. **Anyone can check.** GitHub repeats the gateway evaluation and the third set on every push and compares them with the published figures.

## What could make the conclusions wrong

| Threat | What was done | What remains |
|---|---|---|
| The author's tests are too easy | Public data, and a set written to be unlike the training data | The author still wrote both |
| Settings fit the test data by accident | Chosen on validation data only | Results of earlier tests guided what to improve next |
| Datasets define an attack differently | Labels were kept as published | Figures of different sets cannot be compared directly |
| Small groups | Intervals | Differences of a few samples mean little |
| Stopping a text is not the same as preventing harm | Enforcement is measured separately | No real model was attached |
| Speed depends on the computer | Compared with a request without security work | One laptop, no network |

## Ethics

All secrets and personal data in the project's own tests are made up. Attacks were sent only to this project's own gateway. Public datasets were downloaded from their authors' pages under their licences and are not stored in this repository.
