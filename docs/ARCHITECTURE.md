# Architecture

PromptShield is one FastAPI service, one PostgreSQL database and a React dashboard. The application that uses a language model calls the service before and after each risky step.

## Where it sits

```mermaid
sequenceDiagram
    actor User
    participant App as Your application
    participant PS as PromptShield
    participant LLM as Language model
    actor Admin as Administrator

    User->>App: Prompt
    App->>PS: Analyze prompt
    PS-->>App: Decision and analysis ID
    App->>PS: Scan each retrieved document
    PS-->>App: Decision and trust label
    App->>LLM: Allowed prompt, documents marked as data
    LLM-->>App: Asks to use a tool
    App->>PS: Authorize tool with analysis ID
    PS-->>App: Needs approval
    Admin->>PS: Approve
    App->>PS: Execute tool
    PS-->>App: Result, once
    LLM-->>App: Reply
    App->>PS: Scan reply
    PS-->>App: Safe reply, or nothing
    App-->>User: Safe reply
```

**PromptShield does not call the model.** It answers questions, and the application must ask them and follow the answers. An application that skips a call is not protected by it. Only tools are different: they run inside PromptShield, so their checks cannot be skipped. The tools are simulated; none sends an email or reads a real file.

## Inside the service

```mermaid
flowchart LR
    R["Request"] --> L["Size, time and rate limits"]
    L --> A["API key and role"]
    A --> N["Undo disguises"]
    A --> S["Sensitive data"]
    N --> RU["Rules"]
    N --> ML["Classifier"]
    RU --> RE["Risk engine"]
    ML --> RE
    S --> RE
    RE --> C[("Analysis record")]
    C --> T["Tool authorizer"]
    T --> AP["Approval manager"]
    AP --> X["Tool executor"]
    RE --> EV[("Audit events")]
    T --> EV
    X --> EV
```

| Part | Code | Task |
|---|---|---|
| Limits, request IDs | `backend/app/api/limits.py` | Refuse oversized, slow or too frequent requests first |
| Endpoints | `backend/app/api/routes.py` | Validate input and record events |
| Identity | `backend/app/authorization/` | Turn an API key into a name and role |
| Detection | `backend/app/detection/`, `backend/app/ml/` | Normalizer, rules, classifier |
| Sensitive data | `backend/app/privacy/` | Find and redact |
| Risk and tool policy | `backend/app/policies/` | Decisions, tool registry, approvals, execution |
| Documents | `backend/app/rag/` | Trust labels and document decisions |
| Replies | `backend/app/output/` | Policy file and reply checks |
| Audit events | `backend/app/monitoring/` | Allowlisted fields only |
| Storage | `backend/app/database/` | PostgreSQL and migrations. Without a database, records stay in memory |
| Dashboard | `frontend/src/` | Uses the same API as every other client |

## How risk is scored

The score runs from 0 to 100 and explains a decision. Injection evidence, not the total, decides between blocking and review, so many email addresses can never add up to an "attack".

| Signal | Points |
|---|---|
| High-severity rule | 80, and always blocks |
| Medium-severity rule | 25 each |
| Classifier says attack | Up to 30 |
| Secret, personal item | 25 and 15 each, up to 40 together |

Injection points of 60 or more block. Any weaker injection signal means review. The classifier alone can never reach 60.

### Policies

The points and thresholds above are in `backend/app/risk_policy.json`, and what happens to findings in replies is in `backend/app/output/output_policy.json`. `PROMPTSHIELD_RISK_POLICY_PATH` and `PROMPTSHIELD_OUTPUT_POLICY_PATH` name other files. The gateway does not start with an incomplete or contradictory one.

- **Fixed in code, whatever the file says:** a high-severity rule always blocks, a medium one or a suspicious classifier always asks for a review, and documents are never trusted. Tool roles and approvals are in code too, so that no setting can switch them off.
- **Read-only:** the dashboard shows the [active policies](images/policies.png) to anyone with a key. Changing them needs access to the server.
- **The published results belong to the supplied file.** Other values need a new measurement. `/health` identifies the classifier, not the policy.

## Trust

| Label | Given to |
|---|---|
| `SYSTEM_TRUSTED` | Nothing that arrives through the API. A scan that claims it is refused |
| `USER_UNTRUSTED` | Prompts and user text |
| `DOCUMENT_UNTRUSTED` | Retrieved documents |
| `TOOL_UNTRUSTED` | Tool output |

A source with an unknown name is refused. Text never becomes trusted because of what it says. System and developer sources share one trusted label. The label is only useful if the application keeps untrusted text apart from its instructions, for example in a separate message; PromptShield cannot check that. [`examples/protected_assistant.py`](../examples/protected_assistant.py) shows one way.

## Tool calls

1. The prompt is analyzed. The server keeps the result under an `analysis_id` for 5 minutes, for that caller only. Only an `ALLOW` result can lead to a tool call.
2. `authorize` checks the tool, role and arguments, and binds the analysis to exactly this call through a hash.
3. High-risk tools need a different person with the `ADMIN` role. The approval lasts 5 minutes.
4. `execute` checks everything again, marks the approval as used, and only then runs the tool.

Changing a recipient after approval changes the hash, so the call is refused. More in [TOOL_AUTHORIZATION.md](TOOL_AUTHORIZATION.md).

## Deployment

The dashboard is on Firebase Hosting, the service on Render and the database is a hosted PostgreSQL. For local use, Docker Compose starts all three. See [DEPLOYMENT.md](DEPLOYMENT.md).
