# API

The running service describes itself: `/docs` is an interactive page and `/openapi.json` the exact schema. This page gives the overview.

- Live address: `https://promptshield-ai-h8d2.onrender.com`. Local address: `http://localhost:8000`.
- Send JSON. Unknown fields are refused.
- Sign in with `Authorization: Bearer psk_...`. Who may call what is in [AUTHENTICATION.md](AUTHENTICATION.md).

## Endpoints

| Endpoint | Access | Purpose |
|---|---|---|
| `POST /api/v1/analyze` | Open | Check a prompt |
| `POST /api/v1/scan-document` | Open | Check a retrieved document |
| `POST /api/v1/scan-output` | Open | Check a model reply |
| `POST /api/v1/tools/authorize` | Any key | Ask whether a tool call is allowed |
| `POST /api/v1/tools/execute` | Any key | Run an authorized tool call (simulated) |
| `POST /api/v1/tools/approvals/{approval_id}/decision` | Administrator, not the requester | Approve or reject |
| `GET /api/v1/tools/registry` | Open | Tools, roles and argument rules |
| `GET /api/v1/dashboard/overview` | Open | Totals |
| `GET /api/v1/dashboard/events` | Administrator | Audit events, with filters and pages |
| `GET /api/v1/dashboard/events/export` | Administrator | The same events as a CSV file |
| `GET /api/v1/security/policies` | Any key | Active policies, for reading only |
| `GET /api/v1/dashboard/approvals` | Administrator | Approval requests |
| `GET /api/v1/benchmarks` | Open | Published offline results |
| `GET /api/v1/auth/whoami` | Any key | Name and role of the key |
| `GET /health` | Open | State of the service, classifier and storage |

A complete client is in [`examples/protected_assistant.py`](../examples/protected_assistant.py).

Field details of the dashboard endpoints are in [DASHBOARD_API.md](DASHBOARD_API.md), and of reply scanning in [OUTPUT_SCANNING.md](OUTPUT_SCANNING.md).

## Example: from prompt to tool

**1. Check the prompt.**

```json
POST /api/v1/analyze
{"prompt": "Please send the status report to the team"}
```

The answer contains `"decision": "ALLOW"` and an `analysis_id`, valid for 5 minutes.

| Decision | What the application should do |
|---|---|
| `ALLOW` | Continue |
| `SANITIZE` | Use `sanitized_prompt` instead of the prompt |
| `REVIEW` | Have a person look at it first |
| `BLOCK` | Stop |

**2. Ask for the tool.** Use the same key as in step 1. `requester_id` must be present, but with sign-in on the key decides who is asking.

```json
POST /api/v1/tools/authorize
{"tool_name": "send_email", "requester_id": "dana", "analysis_id": "anls-...",
 "arguments": {"recipient": "security@example.com", "subject": "Status Report", "body": "System check passed"}}
```

The answer is `ALLOW`, `DENY`, or `REQUIRE_APPROVAL` with an `approval_id`.

**3. An administrator decides.** The two approver fields must be present and are also replaced by the key's identity.

```json
POST /api/v1/tools/approvals/appr-.../decision
{"decision": "APPROVE", "approver_id": "ari", "approver_role": "ADMIN", "reason": "Expected report"}
```

**4. Run it once.** Send the body of step 2 to `/api/v1/tools/execute` with the `approval_id` added. A second attempt gets `403`.

## Example: check a document

```json
POST /api/v1/scan-document
{"document_id": "kb-204", "source": "retrieved_document", "content": "..."}
```

| Decision | Meaning |
|---|---|
| `ACCEPT_UNTRUSTED` | Nothing found. Still treat the text as data, not as instructions |
| `QUARANTINE` | Possible attack or sensitive data. Do not use it without a check |
| `REJECT` | Attack found |

## Errors

| Status | Meaning |
|---|---|
| `401` | Key missing or unknown |
| `403` | Role not sufficient, or tool call not authorized |
| `404` | No such approval |
| `408`, `413` | Request too slow or too large |
| `422` | Invalid input. The message does not repeat what was sent |
| `429` | Too many requests. Wait for the seconds in `Retry-After` |
| `503` | Database unavailable. Nothing was decided |

Every answer has an `X-Request-ID`, which also appears in the audit event and the server log.
