# Sensitive-Data Detection

Finds personal data and secrets, and replaces them with labels such as `[REDACTED_PAN]`. Code: `backend/app/privacy/pii_detector.py`.

## What is detected

| Type | Evidence required |
|---|---|
| `PAN` | Ten characters in PAN layout with a valid holder-type letter. Lower case only after the word "PAN" |
| `AADHAAR` | Twelve digits after the word "Aadhaar" or "UIDAI", or grouped 4-4-4 with a valid check digit |
| `PHONE` | Indian mobile numbers; other countries when written with `+` |
| `EMAIL` | Standard address |
| `PRIVATE_KEY` | PEM block. If the end line is missing, the marker and the encoded lines after it |
| `DATABASE_URL`, `URL_CREDENTIALS` | A URL that contains a password |
| `JWT`, `BEARER_TOKEN` | Token layout, or an `Authorization` value containing a digit |
| `GENERIC_SECRET` | 16 or more characters assigned to a name such as `client_secret` or `access_token` |
| `PASSWORD` | A value assigned to a password field, or "password is ..." followed by a value containing a digit |
| Provider keys | OpenAI, AWS, GitHub, Slack, Stripe and Google formats |

Invisible and full-width characters are ignored when searching, so they cannot hide a value.

## What happens to a finding

- The API returns its type and position, never the value. Each secret adds 25 to the risk score and each personal item 15, up to 40.
- A prompt with sensitive data and no sign of injection gets `SANITIZE`. The redacted text can be resubmitted and is not flagged again.
- A document with sensitive data is quarantined.
- Prompt text is not written to the server log, even redacted.

## Limitations

- Patterns cannot recognise every secret. A password with no label, or one described in words, is missed.
- "Password is ..." needs a digit in the value, so "password is swordfish" is missed.
- About 1 in 10 random numbers grouped 4-4-4 and starting with 2 to 9 pass the Aadhaar check digit, so some reference numbers will be redacted.
- Not covered: names, street addresses, bank accounts, payment cards, passport and driving-licence numbers, and national IDs outside India.
- Values split up with spaces, or encoded in base64, are not found.
- For prompts and documents, the reaction is the same for every type. Only the risk points can be set, in the [risk policy](ARCHITECTURE.md#policies). For replies, each type can have its own action.
- Measured on made-up values in the [gateway evaluation](../research/results/benchmark_report.md): 60 of 60 values of the types above were removed from prompts and 60 of 60 from replies. Of the types not covered, 1 of 16 was removed from prompts and 0 of 16 from replies.
- Code that reads a password from the environment, such as `password = os.environ["DB_PASSWORD"]`, is left alone. A default value written in that code is not checked.
