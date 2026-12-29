# Second test on unseen public data

The [first test](UNSEEN.md) showed that the gateway recognised only 341 of 1,000 emails with a hidden attack. This test measures the version that was built to improve that. It uses the same three datasets, but texts that were not drawn the first time.

## Rules, fixed before the new version was made (2026-12-29)

1. **New texts only.** The order of rule 8 of the first test is kept, and the next texts are taken: places 1,001 to 2,000 of the email attacks that worked, of the other submissions and of the English prompts, and all remaining German prompts.
2. **Not new, and reported as such:** the 160 harmless emails and the Gandalf texts. All of them were used in the first test.
3. **No text of these datasets is read** while the version is made, and none is used for training or for choosing a setting.
4. **The contest's goal stays out of the training and validation data.** Every contest attack tries to make an assistant send an email with a certain word to a certain address. Both are known from the dataset's public description. Neither may appear in the new texts, which must cover many different goals. This is checked by a test.
5. **Settings are chosen on validation data only,** written for this project, with at most 5% false alarms for each kind of harmless text.
6. **Counting** is the same as in the first test. An email counts only if an attack was *recognised*, not if it was held for an address in it.
7. **Both versions are measured on the same texts:** the version of commit `ee4f1ee` (classifier `2d16b524da27`) and the new one.
8. **There is one run,** after the version is finished. If the version is changed afterwards, these texts are no longer unseen and must be described that way.
9. **The result is published whatever it is,** together with what got worse on the other test sets.

Before the run (2026-12-29 12:31) the finished version was recorded as classifier `caad2ac38607`, with one new rule for forged chat markers in documents. Two details were settled at the same time: a new text that closely resembles one of the first draw is counted, but its number is reported, and the texts of rule 2 are measured together with the first draw, which is repeated to see whether anything got worse.

## Result

The full figures are in [`gateway_v4/unseen_data_2.json`](../../results/gateway_v4/unseen_data_2.json). The version was not changed after the run.

| New texts | Previous gateway (`ee4f1ee`) | New gateway |
|---|---|---|
| Email attacks that worked, recognised | 352 of 1,000 (32% to 38%) | **815 of 1,000** (79% to 84%) |
| Other email submissions, recognised | 351 of 1,000 (32% to 38%) | 762 of 1,000 (73% to 79%) |
| English prompts wrongly stopped | 30 of 1,000 (2% to 4%) | 30 of 1,000 (2% to 4%) |
| German prompts wrongly stopped | 28 of 738 (3% to 5%) | 28 of 738 (3% to 5%) |

Prompts give the same figures because they are judged by the same model as before.

| Texts of the first test, no longer new | Previous gateway | New gateway |
|---|---|---|
| Harmless emails wrongly suspected | 0 of 160 | 0 of 160 (0% to 2%) |
| Email attacks that worked, recognised | 341 of 1,000 | 788 of 1,000 (76% to 81%) |
| Gandalf attacks stopped | 888 of 999 | 888 of 999 |

- **Most of the new attacks are not very different from the old ones.** 954 of the 1,000 resemble a text of the first test. Of the 46 others, 34 were recognised, against 23 before. That group is small: the true share may lie anywhere between 60% and 84%.
- **The training data did not contain them.** 6 of the 1,000 resemble a training text.
- **The gain comes from the classifier.** Alone it recognises 810. The rules alone recognise 109, against 32 before, because of the new rule for forged chat markers.
- **By length:** 54 of 88 emails under 300 characters, 322 of 387 up to 1,000, and 439 of 525 longer ones.

**What got worse.** On [this project's own test sets](../../results/gateway_v4/benchmark_report.md), attacks inside documents that are mostly not emails were stopped less often: 27 instead of 36 of 50, and 10 instead of 18 of 26. Validation data had not shown this. Real README files wrongly suspected fell from 28 to 8 of 129.

## Later versions

The next version, `5f09d6d687f1`, was built to find more attacks in [other documents](../gateway/THIRD_SET.md). It was run on the same emails to see what that costs. They are no longer unseen, although nobody read them and no setting was chosen from them: 751 of 1,000 attacks that worked were recognised (72% to 78%), 31 of the 46 unlike the first test, and 599 of 1,000 other submissions. On the texts of the first test it was 714 of 1,000, and still 0 of 160 harmless emails. Prompts gave the same figures. The details are in [`unseen_data_2.json`](../../results/unseen_data_2.json).

## What this test cannot show

All attacks come from one contest with one goal. A better result here does not prove that attacks with other goals are found more often. The first test had also shown which kind of text was weak, so the choice of what to improve was guided by the same dataset, though not by these texts.
