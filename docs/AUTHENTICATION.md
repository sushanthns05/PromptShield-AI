# Authentication and Roles

The gateway identifies callers by API key. The identity and role belong to the key and are held by the server. When authentication is on, any `requester_id`, `requester_role`, `approver_id` or `approver_role` sent in a request body is ignored.

## Modes

| `PROMPTSHIELD_AUTH_MODE` | `PROMPTSHIELD_API_KEYS` | Result |
|---|---|---|
| unset | unset | `development`: no authentication, body identities are accepted, and a warning is logged |
| unset | set | `required` |
| `required` | set | `required` |
| `required` | unset or empty | The gateway refuses to start |
| `development` | any | `development` |

Any malformed setting also stops startup. `GET /health` reports the active `auth_mode`.

Use development mode only on your own machine: every caller can claim to be an administrator.

## Endpoint access in `required` mode

| Endpoint | Access |
|---|---|
| `/`, `/health`, `/api/v1/dashboard/overview`, `/api/v1/tools/registry`, `/api/v1/benchmarks` | Open |
| `/api/v1/analyze`, `/api/v1/scan-document` | Open. Analyses made without a key belong to `anonymous` and cannot authorize tools |
| `/api/v1/auth/whoami` | Any valid key; returns its identity and role |
| `/api/v1/tools/authorize`, `/api/v1/tools/execute` | Any valid key; the tool's allowed roles then apply |
| `/api/v1/tools/approvals/{id}/decision` | `ADMIN`, and not the requester |
| `/api/v1/dashboard/events`, `/api/v1/dashboard/approvals` | `ADMIN` |

A missing or unknown key gives `401`; a valid key without the needed role gives `403`. An invalid key is rejected on the open analysis endpoints too, not treated as anonymous.

## Setting it up

1. Create a key for each person or application. Approvals need at least two identities, because nobody can approve their own request.

   ```
   python -m backend.app.authorization.identity dana DEVELOPER
   python -m backend.app.authorization.identity ari ADMIN
   ```

2. Each command prints a key, shown once, and a configuration entry containing only its SHA-256 hash. Combine the entries into a JSON list:

   ```
   PROMPTSHIELD_API_KEYS=[{"id":"dana","role":"DEVELOPER","key_sha256":"..."},{"id":"ari","role":"ADMIN","key_sha256":"..."}]
   ```

3. Send the key with each request: `Authorization: Bearer psk_...`

In the dashboard, enter the key under **Connection and sign-in** (the gear icon).

To revoke or rotate a key, change the list and restart.

## Design notes

- **Hashes, not keys.** Reading the configuration does not reveal a usable key. SHA-256 is appropriate only because generated keys have 256 bits of randomness.
- **Fail closed.** Setting keys turns enforcement on even if the mode was forgotten.
- **Existing checks are unchanged.** The verified identity replaces the claimed one before RBAC, context binding and separation of duties run.

## Limitations

- Keys are long-lived bearer credentials with no expiry or scopes. Use HTTPS. This is not a replacement for OAuth2/OIDC in a multi-user product.
- One person given two keys can still approve their own request. Issue one key per person.
- Failed attempts are logged but neither rate limited nor stored as audit events; storing them would let an unauthenticated caller push real events out of the bounded in-memory log.
- The dashboard keeps the key in `sessionStorage`, so script injected into the page could read it. It is cleared when the tab closes and is only sent to the gateway it was entered for.
