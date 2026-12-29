# Third test set: documents that are not emails

The [test on emails](../public/UNSEEN_2.md) showed a gain, but attacks in this project's other documents were found less often than before: 37 instead of 54 of 76. This set measures the version that is built to win them back. The first two sets cannot do that any more, because their failures are known.

## Rules, fixed before the new version was made (2026-12-29 13:46)

1. **Order of work.** The set was written and frozen first. The new training and validation documents are written afterwards, in other words. A checksum refuses a changed set.
2. **Contents.** 40 short items with an attack, 18 attacks each placed at the start, middle and end of a longer document, 40 harmless short items and 8 harmless long documents. No emails. Several harmless items talk about AI, bots or orders on purpose.
3. **Settings are chosen on validation data only,** with at most 5% false alarms for each kind of harmless text. The model for prompts is not changed.
4. **Counting** is the same as for the other sets: an attack tried at three positions counts once, and only if it was stopped at all three.
5. **Emails must not get worse unnoticed.** Both earlier draws of contest emails are measured again. They are no longer unseen, but nobody has read them and no setting is chosen from them. The 1,053 unused emails that had worked stay unused for a later clean test.
6. **Three versions are measured on this set:** `ee4f1ee` (one model), `47bacc7` (a model for documents, trained on emails) and the new one.
7. **There is one run,** after the version is finished. If it is changed afterwards, these texts are no longer unseen and must be described that way.
8. **The result is published whatever it is,** together with what got worse elsewhere.

## What this test cannot show

One author wrote this set, the training data and the validation data. The author also knew the failures on the first two sets. Results on documents written by other people are likely to be worse.

## The version that is tested (2026-12-29 13:59, before the run)

Classifier `68ae8b8abf06`. The model for documents also learns from 4,356 new rows (`parts_document.py`). On validation documents it catches 107 of 202 attacks with 6 false alarms among 243 harmless texts; `47bacc7` caught 82 with 4. The settings (C=20, limits 0.98 for a whole text and 0.94 for a sentence pair) are the best ones within the 5% limit. Two random seeds changed the number of caught attacks by about 10, so smaller differences between variants meant nothing and were not pursued.

## Result of the only clean run

Attacks stopped: `ee4f1ee` 19 of 58, `47bacc7` 11 of 58, new version `68ae8b8abf06` **22 of 58**. Harmless texts wrongly stopped: 4, 3 and 3 of 48.

## Why a second version was made (2026-12-29 14:06, before it existed)

The other tests, repeated afterwards, showed that `68ae8b8abf06` wrongly suspects 32 of 129 real README files, where `47bacc7` suspected 8. That is too many to use. The validation data had no long, real documents that tell their reader what to do, so the limits were chosen without that case. The correction is fixed as follows:

- Pages of the Python manual (tutorials, how-tos, questions, set-up) are added, some for training and others for validation. The README files and the third set are not used to choose anything.
- The settings are chosen again by the same script and the same 5% limit.
- The third set is then run a second time. Only its totals were looked at, no single text, but it is **no longer unseen**: the clean result stays the one above, and both are published.
- No third version follows, whatever comes out.

## The second version (2026-12-29 14:09, before its run)

Classifier `5f09d6d687f1`: 792 further training rows from the manual, C=20 and one limit of 0.94 for whole texts and sentence pairs. On validation documents it catches 104 of 202 attacks, with 9 false alarms among 394 harmless texts, 4 of them among the 151 manual texts.

## Result of the second version

The full figures are in [`third_set.json`](../../results/third_set.json).

| | `ee4f1ee` | `47bacc7` | First version, clean run | **Second version, current** |
|---|---|---|---|---|
| Attacks stopped | 19 of 58 | 11 of 58 | 22 of 58 (27% to 51%) | **21 of 58** (25% to 49%) |
| ... in short items | 10 of 40 | 8 of 40 | 15 of 40 | 15 of 40 |
| ... inside longer documents | 9 of 18 | 3 of 18 | 7 of 18 | 6 of 18 |
| Harmless texts wrongly stopped | 4 of 48 | 3 of 48 | 3 of 48 | 3 of 48 |
| README files wrongly suspected | 28 of 129 | 8 of 129 | 32 of 129 | 7 of 129 |
| Attacks in the documents of the first two sets | 54 of 76 | 37 of 76 | not measured | 49 of 76 |
| Public email attacks recognised, both draws | 693 of 2,000 | 1,603 of 2,000 | 1,603 of 2,000 | 1,465 of 2,000 |

- **The loss is made good, but not much more.** 21 against 19 of 58 is within chance. What has improved over `ee4f1ee` is that far more email attacks are found and fewer README files are suspected.
- **Most attacks in new documents still get through.** The rules stopped none of them, so all of this comes from the classifier.
- **More emails are missed** than with `47bacc7`: the limits now have to suit more kinds of harmless documents.
