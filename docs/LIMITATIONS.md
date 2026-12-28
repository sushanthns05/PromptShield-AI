# Limitations

The most important points first. Each topic document has a longer list for its own area.

## Detection

- **Most attacks by other people get through.** Only 99 of 263 attacks in a public dataset were stopped. On this project's own test sets it was 90 of 120 and 46 of 70. Attacks inside full documents are the weakest point: 42 of 90 such documents were stopped.
- **Harmless text is held.** 17 of 140 and 11 of 78 harmless texts were stopped, as were 15 of 129 real README files. Texts that discuss AI or quote an attack are affected most.
- **Other languages are weak.** 23 of 101 public attacks containing German were stopped. Chinese and Japanese are poor as well.
- **Long prompts hide attacks.** Of public attacks with 300 to 999 characters, 5 of 38 were stopped, because harmless text around an attack dilutes it.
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

- **One author** wrote the attacks, the harmless texts and the training data of this project's own test sets. The public data shows that those results are too good.
- **The public data is small and has its own idea of an attack.** It includes harmless role play, and mostly English and German.
- **The groups are small**, so the confidence intervals are wide.
- **No language model was attached.** The results show which texts are stopped, not which attacks would have worked.
- **Delay was measured on one laptop** without a database or network. The hosted service is slower.
- **Nobody independent has tested it.** This is a research prototype, not a certified security product.
