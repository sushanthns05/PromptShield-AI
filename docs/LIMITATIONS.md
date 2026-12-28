# Limitations

The most important points first. Each topic document has a longer list for its own area.

## Detection

- **Most attacks by other people get through.** Of 1,000 unseen emails with a hidden attack that had fooled an AI assistant, 341 were recognised. In a public dataset used before, 123 of 263 attacks were stopped. On this project's own test sets it was 94 of 120 and 53 of 70. Of 90 full documents containing an attack, 66 were stopped.
- **Harmless text is held.** 38 of 1,000 ordinary English prompts and 29 of 1,000 German ones were stopped. In this project's own sets it was 15 of 140 and 6 of 78. Technical documents are worst: 28 of 129 real README files were suspected, more than in the version before (15). Texts that discuss AI or quote an attack are also affected.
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
- **Policy is only partly configurable.** Reply rules are in a file. Tool rules and risk points are in code.

## Operation

- API keys do not expire and have no scopes.
- Rate limits are counted for each server process, and do not stop a flood from many addresses.
- The free hosting sleeps when idle. The first request afterwards once took 72 seconds.
- Someone with full access to the database can change audit events.

## Evidence

- **The last improvement helped less than it seemed.** It raised the result on known public data from 99 to 123 of 263, but found no more attacks in [unseen data](../research/datasets/public/UNSEEN.md). Only the drop in false alarms was confirmed.
- **German attacks were not tested on unseen data.** The 42 of 101 comes from data that had guided the improvement.
- **One author** wrote the attacks, the harmless texts and the training data of this project's own test sets. The public data shows that those results are too good.
- **Each public dataset has its own idea of an attack.** One includes harmless role play, and one was chosen for resembling a well-known phrase. They are mostly in English and German.
- **The groups are small**, so the confidence intervals are wide.
- **No language model was attached.** The results show which texts are stopped, not which attacks would have worked.
- **Delay was measured on one laptop** without a database or network. The hosted service is slower.
- **Nobody independent has tested it.** This is a research prototype, not a certified security product.
