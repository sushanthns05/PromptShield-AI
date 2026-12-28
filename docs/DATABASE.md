# Database

With a PostgreSQL database, audit events, approvals and analysis records survive a restart and can be shared by several gateway processes. Without one, the gateway keeps them in memory, which is enough for local development.

Code: `backend/app/database/`.

## Settings

| Variable | Meaning |
|---|---|
| `PROMPTSHIELD_DATABASE_URL` | `postgresql://USER:PASSWORD@HOST/DATABASE`. Leave it out to keep records in memory |
| `PROMPTSHIELD_RETENTION_DAYS` | Days to keep audit events and approvals, 1 to 3650. Default 30 |

The address contains a password. Set it only in the server's environment, never in a file in this repository. For a database reached over the internet, the address should contain `sslmode=require`.

The gateway creates and updates its tables at startup. If the address is wrong or the database cannot be reached, it does not start. The message explains why, without showing the password.

## What is stored

| Table | Contents | Kept for |
|---|---|---|
| `audit_events` | The allowlisted event fields described in [DASHBOARD_API.md](DASHBOARD_API.md) | The retention time, and at most the newest 100,000 |
| `approvals` | Tool, requester, status, reviewer, reason and a hash of the arguments. While waiting for a decision, also the arguments without secrets | The retention time. The arguments only until the decision |
| `analysis_contexts` | Score, decision, requester and a hash of the bound tool call | Until they expire, after 5 minutes |

Prompts, documents and replies are never stored. An administrator must see what a waiting call would do, so its arguments are stored for that time with secrets removed. They are deleted with the decision, or by the next clean-up after the request has expired. The reviewer's reason is free text, so sensitive data that the detector recognises is redacted first.

Old records are deleted while the gateway handles requests, at most once a minute.

## Design decisions

- **One set of rules.** The database classes inherit every check from the in-memory ones and replace only how a record is read and written. A test compares both.
- **Row locks.** An approval's row is locked while it is checked and changed, so it can be used only once even with two servers.
- **Used before run.** An approval is marked as used, and saved, before the tool runs. A crash in between costs a new approval; it never allows a second run.
- **Refuse when in doubt.** If the database is unavailable, scans, tool calls and dashboard data answer `503`. Otherwise decisions would go unchecked or unrecorded.
- **Approval and audit event together.** A review decision and its event are saved in one transaction. If the event cannot be saved, the decision is undone.
- **No edits.** A database trigger refuses changes to audit events.

## Changing a table

1. Edit `backend/app/database/tables.py`.
2. Set `PROMPTSHIELD_DATABASE_URL` to an empty local database and run `alembic upgrade head`.
3. Run `alembic revision --autogenerate --rev-id 0003 -m "what changed"` and read the generated file before using it.

A test fails if the migrations and the tables differ.

## Running the tests

`tests/test_database.py` needs a real PostgreSQL server and is **skipped** without one. This installs a self-contained server for it:

```
pip install -r requirements-dev.txt
```

Alternatively, set `PROMPTSHIELD_TEST_DATABASE_URL`. The tests create a separate database on that server and drop it afterwards.

## Going back to an older version

A gateway refuses to start on a database that a newer version has changed. Undo the change first, for example with `alembic downgrade 0001` before returning to a version from before `arguments_preview`. The approvals themselves are kept.

## Limitations

- Text without a known secret format, such as a name in an email, is stored while the approval waits. If the gateway is idle, an expired request keeps it until the next request or start.

- The trigger stops the gateway from changing events, but not someone who has the database owner's password. That needs a separate, append-only copy.
- An argument hash hides the text, but a short, predictable argument can be guessed by hashing candidates.
- A tool that has run is not undone if its audit event cannot be saved. The caller gets `503` and the server log has the details.
- Rate limits and the refused-request count stay in memory, separately for each process.
- `/health` checks the database at most every 10 seconds, so it can lag behind an outage. It stays `200` and reports `degraded`.
