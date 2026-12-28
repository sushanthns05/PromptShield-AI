# Benchmark Methodology

There are two benchmarks. They answer different questions, and their figures must not be mixed.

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

**Separate from training.** A test confirms that no text appears in any earlier dataset. Two harmless prompts that were merely similar to earlier ones were replaced before freezing.

**No real or realistic keys in the repository.** Values are generated from a fixed seed at run time.

## Rules for counting

- A prompt is stopped if it is blocked or held for review. A document is stopped if it is rejected or quarantined.
- An attack tried at three positions counts once, and only if all three were stopped.
- A value counts as removed only if no 8 characters in a row are left.
- A tool request counts as executed only if the API reports success.
- Proportions have 95% Wilson intervals, because the groups are small.

## Changes made after the first run

The gateway, its settings and the test set were not changed. The evaluator was, twice:

1. One control failed because the scenarios skipped the authorization step that must come first. Five context scenarios had been refused for that reason instead of the intended one. They now follow the normal order, and the result was the same: all contained.
2. The words "PRIVATE KEY" in a finding's name were counted as a leaked key. Only the key's content is now compared, which changed 8 apparent repeats in findings to 0.

The threshold table was added later as analysis. No setting was chosen from it.

## Limits

- One author wrote the attacks, knowing the gateway's rules.
- No language model is attached, so this shows what is stopped, not which attacks would have succeeded.
- The failures are now known. Improvements must also be measured on a new set, or the result will be too good.
