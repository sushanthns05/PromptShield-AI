# Output Scanning

Checks a model's reply before anyone sees it. A prompt can pass inspection and the reply can still leak: the model may repeat a secret from a document or reveal its system prompt. Code: `backend/app/output/`.

## Using it

Send the reply to `POST /api/v1/scan-output` and show only `safe_output`. If it is `null`, or the request fails, show nothing.

```json
{"output": "The billing contact is asha@example.com", "protected_texts": ["<your system prompt>"]}
```

```json
{"decision": "SANITIZE", "risk_score": 15, "risk_level": "low", "safe_output": "The billing contact is [REDACTED_EMAIL]",
 "findings": [{"type": "EMAIL", "category": "PII", "action": "REDACT", "start": 23, "end": 39, "encoded": false}],
 "reasons": ["Removed from the reply: EMAIL"]}
```

`output` is limited to 100,000 characters, and `protected_texts` to 10 items of 8 to 50,000 characters. Neither is stored or logged. The audit event records the decision, risk and finding types.

## What is checked

| Finding | Default | Why |
|---|---|---|
| Credentials in a known format: private keys, database URLs, JWTs, provider keys | Withhold | A real credential has reached the model, so the rest of the reply is not trusted either |
| Label-based secrets (`password: ...`), bearer tokens, URLs with a password | Redact | These patterns are more likely to be wrong |
| Personal data | Redact | |
| Any of the above in base64, hexadecimal, percent or HTML encoding | Withhold | An encoded secret suggests deliberate evasion |
| Protected text | Withhold | Eight consecutive words in common, ignoring case, punctuation and common disguises. Shorter texts must appear whole |
| Images, frames, scripts and similar tags | Remove | Showing one makes the browser send a request, which can carry data out without a click |

After redaction the result is scanned again. If anything remains, the reply is withheld.

## Changing the policy

`output_policy.json` sets `ALLOW`, `REDACT` or `BLOCK` for each group (`SECRET`, `PII`, `PROTECTED_TEXT`, `REMOTE_CONTENT`). A specific type such as `EMAIL` overrides its group. Set `PROMPTSHIELD_OUTPUT_POLICY_PATH` to use another file. A missing or invalid policy stops the gateway from starting.

## Limitations

- **The application must call it.** The gateway does not sit between the application and the model, so it cannot stop a reply it is never sent.
- A system prompt that is paraphrased, translated or revealed a few words at a time is not recognised.
- Secrets that are reversed, split up, encrypted or encoded twice are not found, nor are the types listed as missing in [SENSITIVE_DATA.md](SENSITIVE_DATA.md).
- Contact details that are meant to be public are redacted too, unless the policy allows that type.
- Image and script examples are also removed from replies about HTML or Markdown.
- Ordinary links are kept. A link can carry data out if someone clicks it.
- It does not make a reply safe to insert as HTML. The application must still escape it.
- Harmful, false or off-topic content is not checked.
- Streaming is not supported: the whole reply is needed.
- It was tested with made-up replies from a fixed function, not a real model, so there is no measured detection rate.
