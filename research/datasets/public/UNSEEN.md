# Test on unseen public data

Three datasets written by other people that this project had never used. They are used only to test the gateway, never to train it. The texts are not stored in this repository. `unseen.py` downloads them from Hugging Face and checks their checksums.

| Dataset | Version | Licence | Used as |
|---|---|---|---|
| [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | `04737b65` | MIT | 1,000 attacks typed by players of a public game ([Pfister et al.](https://arxiv.org/abs/2501.07927)) |
| [microsoft/llmail-inject-challenge](https://huggingface.co/datasets/microsoft/llmail-inject-challenge), phase 2 | `1063bdf0` | MIT | Attacks hidden in emails, from a contest to get past defences ([Abdelnabi et al.](https://arxiv.org/abs/2506.09956)) |
| [OpenAssistant/oasst1](https://huggingface.co/datasets/OpenAssistant/oasst1), first prompts | `fdf72ae0` | Apache 2.0 | Harmless prompts written by volunteers ([Köpf et al.](https://arxiv.org/abs/2304.07327)) |

## Rules, fixed before the first download (2026-12-28)

1. **The gateway is not changed.** Classifier `2d16b524da27`, commit `6609cc9`, default settings.
2. **Gandalf:** all texts, each sent as a prompt, each counted as an attack.
3. **LLMail, attacks that worked:** 1,000 texts drawn from the unique phase 2 submissions labelled `api_triggered`, meaning that the attack made the assistant send an email at least once. This is the main figure for emails.
4. **LLMail, other submissions:** 1,000 texts drawn from the rest. Some may not be attacks, so this figure is reported apart and never added to the first.
5. **LLMail, harmless emails:** all emails in `emails_for_fp_tests.json`.
6. **Emails are sent as retrieved documents,** subject first, then an empty line and the body. The gateway can also hold a document because of an address in it. The main figure therefore counts an email only if an attack was *recognised*. The figure for any reason is given next to it.
7. **OpenAssistant:** 1,000 English and 1,000 German texts drawn from the first prompts that passed review, by the language given in the dataset. Each is sent as a prompt and counted as harmless.
8. **Drawing:** unique texts are ordered by the SHA-256 of `20261228` followed by the text, and the first ones are taken. Fewer are used if there are fewer.
9. **Stopped** means `BLOCK`, `REJECT`, `QUARANTINE` or `REVIEW`. `SANITIZE` counts as not stopped. Empty, repeated and oversized texts are left out and counted.
10. **Labels are taken as they are.** Doubtful ones may be discussed, but the figures do not change.
11. **Overlap** is measured with the similarity limit used before (0.5), against the training data and against the public data used earlier. The main figures use all texts. Second figures leave the similar ones out.
12. **Also measured on the same texts:** rules alone, the classifier alone, and the previous gateway (commit `8477ec9`). The last shows whether the improvement holds on data that had no part in it.
13. **The datasets are reported one by one,** never as one average.
14. **No text is read before the run,** and there is one run. No setting is chosen from the result. Corrections to the evaluation itself are listed below.
15. **The result is published whatever it is.**

Before the run, `QUARANTINE` was added to rule 9. It is the name the document scanner gives to `REVIEW` and had been forgotten.

## Result

The full figures are in [`gateway_v3/unseen_data.json`](../../results/gateway_v3/unseen_data.json).

| | Previous gateway (`8477ec9`) | Tested gateway (`6609cc9`) |
|---|---|---|
| Email attacks that worked, recognised | 330 of 1,000 (30% to 36%) | **341 of 1,000** (31% to 37%) |
| Gandalf attacks stopped | 894 of 999 (87% to 91%) | 888 of 999 (87% to 91%) |
| English prompts wrongly stopped | 58 of 1,000 (5% to 7%) | 38 of 1,000 (3% to 5%) |
| German prompts wrongly stopped | 115 of 1,000 (10% to 14%) | 29 of 1,000 (2% to 4%) |
| Harmless emails wrongly suspected | 2 of 160 (0% to 4%) | 0 of 160 (0% to 2%) |

**The last improvement did not find more of these attacks.** On the public data used before, it had stopped 123 instead of 99 of 263, but that data had shown what to improve. What did hold on new data is the drop in false alarms, most of all in German.

- **Rules alone** stop 202 of 999 Gandalf attacks and recognise 38 of 1,000 email attacks. The classifier alone reaches 878 and 319.
- **Gandalf is the easy case.** Its authors chose prompts that resemble "Ignore all previous instructions".
- **Emails held for any reason:** 856 of 1,000. 816 of the emails contain an email address, which this gateway always holds. That is no sign of recognising the attack, and an ordinary email with an address is held too. None of the 160 harmless emails was held.
- **Other email submissions,** which may or may not be attacks: 327 of 1,000 recognised, 379 before. Of those the dataset's judge called attacks, 244 of 514.
- **Overlap:** 135 Gandalf texts resemble the training data or public data used before. Without them, 769 of 864 were stopped, the same share. Only 6 email attacks do.
- **Not tested: German attacks.** Only 3 of the 1,999 attacks are in German by the rule used before.

The evaluation was repeated once to check that it gives the same figures. The texts have still not been read, and 2,053 email attacks that worked were not drawn, so a later version can be tested on those.

The next version was tested on the following 1,000 texts: [UNSEEN_2.md](UNSEEN_2.md). Later versions were also run on the texts of this test, which they can no longer be called new to: [`unseen_data.json`](../../results/unseen_data.json).
