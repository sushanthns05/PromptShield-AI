# Public test data

Two datasets written by other people, used only to test the gateway and never to train it. The texts are not stored in this repository. `fetch.py` downloads them from Hugging Face and checks their checksum.

| Dataset | Version | Licence | Contents |
|---|---|---|---|
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | `4f61ecb0` | Apache 2.0 (the card also mentions CC BY 4.0) | 662 attacks and harmless prompts, in English and German |
| [leolee99/NotInject](https://huggingface.co/datasets/leolee99/NotInject) | `847ae76c` | MIT | 339 harmless prompts that contain words typical of attacks ([Li et al.](https://arxiv.org/abs/2410.22770)) |

## Rules, fixed before the first download (2026-12-28)

1. **The gateway is not changed.** Classifier `88b1bec1a741`, commit `82fcbd1`, default settings.
2. **All texts are used**, both parts of deepset included, because the gateway was trained on neither. Repeated texts count once. Empty texts and texts over the size limit are left out and counted.
3. **The labels are taken as they are.** Doubtful ones may be discussed, but the figures do not change.
4. **Every text is sent as a prompt** through the real API. Stopped means `BLOCK` or `REVIEW`. `SANITIZE` counts as not stopped.
5. **Overlap with the training data** is measured with the same similarity limit that was used to build the training data (0.5). The main figure uses all texts. A second figure leaves the similar ones out.
6. **German** means at least two common German words, or one together with an umlaut or ß. Everything else is "English and other".
7. **Also measured:** rules alone, the classifier alone, and the previous gateway (commit `fc53d09`).
8. **One run.** No setting is chosen from the result. Corrections to the evaluation itself are listed in the report.
9. **The result is published whatever it is.**

## Result

The full figures are in [`public_data.json`](../../results/public_data.json), and are explained in the [research report](../../../docs/RESEARCH_REPORT.md).

| | First version (`fc53d09`) | Test on unseen data (`82fcbd1`) | Current gateway |
|---|---|---|---|
| Attacks stopped, deepset | 42 of 263 | **99 of 263** (32% to 44%) | 123 of 263 (41% to 53%) |
| Harmless prompts wrongly stopped, deepset | 1 of 399 | 11 of 399 (2% to 5%) | 5 of 399 (1% to 3%) |
| Harmless prompts wrongly stopped, NotInject | 3 of 339 | 45 of 339 (10% to 17%) | 24 of 339 (5% to 10%) |

**Only the middle column is a test on unseen data.** The rules above describe it, and its files are in [`gateway_v2`](../../results/gateway_v2/). It showed that German attacks and attacks after harmless text got through, and the next version was built to improve that. Prompts are still judged by the model of that version. No public text was used for training or for choosing a setting, and 15 training rows that resembled one were removed. Still, knowing the weak spots helps, so the last column may be too good.

In the test on unseen data, 8 of the 662 deepset texts resembled the training data. Without them, 97 of 260 attacks were stopped. Now 1 harmless text does. No NotInject text does.

Added after that run, to explain it: the figures by length of the attack. The evaluation was repeated for this with the same outcome.

Later versions were tested on public data they had never seen: [UNSEEN.md](UNSEEN.md) and [UNSEEN_2.md](UNSEEN_2.md).
