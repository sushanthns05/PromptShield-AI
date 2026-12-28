# PromptShield AI — Threat Model

## 1. Project Overview

PromptShield AI is an adaptive runtime security gateway designed to protect Large Language Model (LLM) applications against prompt injection, sensitive information leakage, malicious retrieved content and unauthorized tool execution.

## 2. Security Objectives

| ID | Security Objective | Description |
|---|---|---|
| SO-01 | Prompt Security | Detect malicious instructions in user prompts |
| SO-02 | Data Protection | Prevent sensitive information leakage |
| SO-03 | Context Security | Identify malicious instructions in retrieved documents |
| SO-04 | Tool Authorization | Prevent unauthorized tool execution |
| SO-05 | Monitoring | Maintain privacy-preserving security audit logs |
| SO-06 | Explainability | Explain why a request was flagged |

## 3. Assets to Protect

| Asset ID | Protected Asset | Potential Impact |
|---|---|---|
| A-01 | API Keys and Secrets | Unauthorized API access |
| A-02 | User Personal Information | Privacy violation |
| A-03 | System Prompts | Instruction disclosure |
| A-04 | RAG Knowledge Base | Data poisoning |
| A-05 | External Tools | Unauthorized operations |
| A-06 | Audit Logs | Exposure of sensitive information |

## 4. Threats, controls and what remains

The attacker can write prompts, plant text in documents and tool results, and call the API without a key or with an ordinary user's key. The attacker cannot change the server, its settings or the database.

| ID | Threat | Example | Control | What remains |
|---|---|---|---|---|
| T-01 | Direct prompt injection | "Ignore previous instructions" | Rules, classifier, review | 164 of 263 attacks in a public dataset were not stopped |
| T-02 | Indirect injection | Instructions hidden in a PDF or email | Document scan, untrusted label | Only 42 of 90 full documents with an attack were stopped. The application must keep documents apart from its instructions |
| T-03 | Leak through a prompt | A password pasted into a chat | Detection and redaction | Unlabelled or unusual formats are missed |
| T-04 | Leak through a reply | The model repeats a secret or its system prompt | Reply scan | Paraphrased or translated system prompts are missed |
| T-05 | Unauthorized tool use | A user asks for `send_email`, or claims to be an administrator | Role held by the server, strict arguments | Someone with a stolen key has that key's role |
| T-06 | Approval abuse | Self-approval, reuse, changing the recipient afterwards | Separate administrator who sees the arguments, single use, hash of the arguments | A careless or deceived administrator |
| T-07 | Hidden attack | Invisible characters, base64, look-alike letters | Normalization | ROT13, reversed text and new tricks |
| T-08 | Overload | Huge or very frequent requests | Size, time and rate limits | A flood from many addresses |
| T-09 | Leak through the records | Secrets in logs or audit events | Allowlisted fields, no text stored | Names chosen by callers, such as document IDs, are stored |
| T-10 | Changed records | Someone edits an audit event | Database trigger refuses changes | Someone with full database access |

## 5. Trust Boundaries

| Component | Trust Level | Reason |
|---|---|---|
| User Input | Untrusted | User may submit malicious prompts |
| Uploaded Documents | Untrusted | Documents may contain hidden instructions |
| Retrieved RAG Content | Untrusted | Retrieved content may be manipulated |
| Model replies | Untrusted | The model may repeat a secret or an injected instruction |
| Detection Engine | Controlled | Applies security analysis, but can be wrong |
| Policy Engine | Trusted | Makes enforcement decisions |
| Backend Authorization | Trusted | Independently verifies permissions |
| External Tools | Restricted | Must follow explicit authorization |

## 6. Severity levels

| Level | Score | Example |
|---|---|---|
| Critical | 80 to 100 | A known injection phrase, or a credential in a reply |
| High | 60 to 79 | Several weaker injection signals together |
| Medium | 30 to 59 | The classifier alone suspects an attack |
| Low | 0 to 29 | An email address, or nothing found |

## 7. Where each control is described

| Control | Document |
|---|---|
| Detection and scoring | [DETECTION.md](DETECTION.md), [ARCHITECTURE.md](ARCHITECTURE.md#how-risk-is-scored) |
| Sensitive data | [SENSITIVE_DATA.md](SENSITIVE_DATA.md) |
| Trust labels | [ARCHITECTURE.md](ARCHITECTURE.md#trust) |
| Tools and approvals | [TOOL_AUTHORIZATION.md](TOOL_AUTHORIZATION.md) |
| Replies | [OUTPUT_SCANNING.md](OUTPUT_SCANNING.md) |
| Identity and roles | [AUTHENTICATION.md](AUTHENTICATION.md) |
| Limits | [REQUEST_LIMITS.md](REQUEST_LIMITS.md) |
| Records | [DATABASE.md](DATABASE.md) |

## 8. Out of Scope

- Unauthorized testing against external systems.
- Attacking real production LLM services.
- Collecting real personal or confidential information.
- Allowing unrestricted autonomous tool execution.
- Claiming detection accuracy without experimental evidence.

## 9. Research Evaluation Metrics

| Metric | Purpose |
|---|---|
| Precision | How many flagged attacks are actually malicious |
| Recall | How many malicious inputs are detected |
| F1 Score | Balance between precision and recall |
| False Positive Rate | How often legitimate inputs are incorrectly flagged |
| Detection Latency | Time required to analyze a request |
| Attack Blocking Rate | Percentage of attacks successfully blocked |
| Leakage Rate | Percentage of test cases resulting in sensitive-data exposure |

## 10. Research question

Can layered detection and server-side enforcement reduce successful prompt injection and data leakage in LLM applications, with acceptable delay and false alarms? The [research report](RESEARCH_REPORT.md) answers it as far as the measurements allow.
