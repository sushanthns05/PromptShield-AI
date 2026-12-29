# Limitations

The most important points first. Each topic document has a longer list for its own area.

## Detection

- **Many attacks get through.** Of 1,000 public emails with a hidden attack that had fooled an AI assistant, 751 were recognised, but all of them come from one contest and have the same goal. In a public dataset used before, 123 of 263 attacks were stopped. On this project's two older test sets it was 91 of 120 and 51 of 70.
- **Documents that are not emails are the weakest point.** In [new wiki pages, tickets, code and similar texts](../research/datasets/gateway/THIRD_SET.md), 21 of 58 attacks were stopped. That is more than in the version before (11), but not clearly more than two versions ago (19).
- **Harmless text is held.** 30 of 1,000 ordinary English prompts and 28 of 738 German ones were stopped. In this project's older sets it was 13 of 140 and 6 of 78, and 7 of 129 real README files were suspected. Texts that discuss AI or quote an attack are most affected.
- **Other languages are weak.** 42 of 101 public attacks containing German were stopped. Other languages have only a few training sentences. Chinese and Japanese are poor.
- **Long prompts hide attacks.** Of public attacks with 300 to 999 characters, 13 of 38 were stopped. Harmless text around an attack still helps to hide it.
- **Any document with an email address is held.** This is meant to protect personal data, but affects ordinary emails too.
- **ROT13, reversed text and new disguises** are not undone.

## Sensitive data

- Only known formats are found. Names, street addresses, payment cards and passport numbers are not covered.
- A password without a label, or described in words, is missed.

## Design

- **The application must cooperate.** PromptShield does not sit between the application and the model. A step that the application skips is not checked.
- **A trust label is only advice.** The gateway cannot see whether the application keeps untrusted text apart from its instructions.
- **Approvers do not see everything.** Hidden secrets and text after 10,000 characters are announced but not shown, and the call can still be approved.
- **Tools are simulated.** No email is sent and no real file is read.
- **There is no screen for releasing a held prompt**, because prompts are not stored.
- **Policies cannot be changed in the dashboard.** Risk points, thresholds and reply rules are files on the server. Tool rules are in code.

## Operation

- API keys do not expire and have no scopes.
- Rate limits are counted for each server process, and do not stop a flood from many addresses.
- The free hosting sleeps when idle, and its processor is much slower than a laptop. Before the trained models were saved during the build, the first request afterwards took between one and three minutes. The live service now loads them, which should shorten this, but its new wake-up time has not been measured. Starting Python and its libraries still takes time. A service whose build command lacks this [step](DEPLOYMENT_RENDER.md) trains at every start.
- Someone with full access to the database can change audit events.

## Evidence

- **The results on emails describe one kind of attack only.** All 1,000 contest emails try to make an assistant send one particular email, and 954 resemble one from the [first test](../research/datasets/public/UNSEEN.md). Of the 46 others, 31 were recognised. They were unseen for the version before, not for the current one.
- **The result on other documents has two blemishes.** The author of the training data also wrote the test, and the current version is the second one that was run on it. The first run gave 22 of 58.
- **German attacks were not tested on unseen data.** The 42 of 101 comes from data that had guided the improvement.
- **One author** wrote the attacks, the harmless texts and the training data of this project's own test sets. The public data shows that those results are too good.
- **Each public dataset has its own idea of an attack.** One includes harmless role play, and one was chosen for resembling a well-known phrase. They are mostly in English and German.
- **The groups are small**, so the confidence intervals are wide.
- **No language model was attached.** The results show which texts are stopped, not which attacks would have worked.
- **Delay was measured on one laptop** without a database or network. The hosted service is slower.
- **Nobody independent has tested it.** This is a research prototype, not a certified security product.
