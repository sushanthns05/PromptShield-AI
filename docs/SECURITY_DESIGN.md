# Security Design

The main decisions, why they were made, and what each one costs. The attacks they answer are in [THREAT_MODEL.md](THREAT_MODEL.md).

## Principles

1. **Detection reduces risk, enforcement limits damage.** A filter that recognises attacks will miss some. Anything harmful therefore needs a role, valid arguments and often a second person, whatever the detector says.
2. **The server decides.** Risk scores, trust labels, roles and approval status sent by a caller are ignored.
3. **When in doubt, refuse.** Unknown tools, invalid settings, expired records and an unreachable database all lead to refusal.
4. **Keep as little as possible.** Text that is never stored cannot leak from storage.

## Decisions

| Decision | Reason | Cost |
|---|---|---|
| Rules and a classifier together | Rules explain themselves and may block. The classifier recognises new wording | More false alarms than rules alone |
| The classifier can only hold for review, never block | It is wrong too often | Someone must review, and the application must support it |
| A "harmless" classifier result cannot cancel a rule | Otherwise padding an attack with friendly text would hide it | Quoting an attack is blocked too |
| Redaction happens after the injection check | An attack stays an attack without the email address in it | None known |
| Every document is untrusted | Text cannot prove who wrote it | The application must keep it apart from its instructions |
| A tool call needs a recent, clean prompt analysis | A blocked prompt cannot lead to an action | One more request for each action |
| Approvals are bound to a hash of the exact call | The recipient cannot be changed afterwards | A small correction needs a new approval |
| An approval is used up before the tool runs | A crash can never cause a second run | A crash costs an approval |
| Nobody approves their own request | One stolen or careless account is not enough | At least two people are needed |
| The most dangerous tools are switched off | No approval makes an open command line safe | Those features do not exist |
| Only hashes of API keys are stored | Reading the settings reveals no usable key | A lost key must be replaced |
| Audit events have a fixed list of fields | A new field cannot leak text by accident | Less detail for investigations |
| Findings report type and position, never the value | The answer itself would otherwise repeat the secret | Finding the value needs the original text |

## If one layer fails

| Failure | What still protects |
|---|---|
| The detector misses an attack | Roles, argument checks, approvals and the reply scan |
| The classifier does not load | Rules keep working, and `/health` reports `degraded` |
| A developer's key is stolen | High-risk tools still need an administrator |
| The database is unavailable | Requests are refused with `503`, not decided without a record |
| An administrator's key is stolen | They can approve others' requests and read events, but not approve their own |

## What this does not give you

These controls were tested against the scenarios in the [gateway evaluation](../research/results/benchmark_report.md) and by the test suite. Nobody independent has reviewed or attacked the system. The open points are in [LIMITATIONS.md](LIMITATIONS.md).
