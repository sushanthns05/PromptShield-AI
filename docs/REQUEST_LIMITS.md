# Request Limits and Tracing

Every request gets an ID and passes these checks before any other work is done. Code: `backend/app/api/limits.py`.

## Limits

| Limit | Default | Answer | Setting |
|---|---|---|---|
| Scans (`analyze`, `scan-document`, `scan-output` together) | 60 per minute per client | `429` | `PROMPTSHIELD_RATE_LIMIT_SCANS` |
| All other requests | 240 per minute per client | `429` | `PROMPTSHIELD_RATE_LIMIT_REQUESTS` |
| Wrong API keys | 10 per minute per client | `429` | `PROMPTSHIELD_RATE_LIMIT_FAILED_KEYS` |
| Request size | 1 MiB | `413` | in code |
| Time for the request body to arrive | 10 seconds | `408` | in code |
| Prompt, document or reply | 100,000 characters | `422` | in code |
| Tool arguments | 20,000 characters as JSON | `422` | in code |
| Identifiers | 128 characters on one line | `422` | in code |

- A `429` carries `Retry-After` in seconds. Responses also carry `X-RateLimit-Limit` and `X-RateLimit-Remaining`.
- An allowance refills continuously. A client can use a minute's worth at once, then continues at the steady rate.
- `/health` is not rate limited, so monitoring keeps working under load.
- After too many wrong keys, correct ones are refused from that address too until the wait is over. Otherwise the answer would confirm a guess.
- An invalid setting stops the gateway from starting.

Data in memory is bounded too: 10,000 audit events, 10,000 analysis contexts, 1,000 approvals and 10,000 tracked clients. The oldest go first. An analysis or approval that was dropped cannot be used, so a tool call that needs it is refused. With PostgreSQL, the limits in [DATABASE.md](DATABASE.md) apply instead.

## How a client is identified

By network address. Behind a proxy the gateway sees only the proxy's address, so it must read the visitor's from a header, and callers can invent headers.

- **On Render** it uses `CF-Connecting-IP`. Cloudflare, which sits in front of Render, [overwrites it](https://render.com/articles/host-pocketbase-on-render) on every request. `X-Forwarded-For` is not used: Render [keeps what the caller put in it](https://feedback.render.com/features/p/send-the-correct-xforwardedfor).
- **Elsewhere** headers are ignored. Behind another proxy, set `PROMPTSHIELD_CLIENT_IP_HEADER` to a header that the proxy always overwrites.
- **Uvicorn has a rule of its own:** it accepts `X-Forwarded-For` on connections from the same machine, before the gateway sees the request. Programs on that machine can therefore avoid the limits. Start Uvicorn with `--no-proxy-headers` to prevent it. This does not affect Render, where the Cloudflare header is used.
- IPv6 addresses are grouped by /64, because one customer usually controls that many.

## Tracing

Each response has an `X-Request-ID`. The same ID appears in server logs and in the audit event, next to `latency_ms`: the time from the request's arrival to the event. IDs sent by the caller are ignored. An unexpected error returns only this ID, and the details stay in the log.

The dashboard overview shows the median time over the 500 newest events and the number of refused requests. Refusals are counted but not stored as events, because a flood would push real events out of the log.

## Limitations

- A flood from many addresses is not stopped.
- People who share an address, such as an office or campus, share an allowance.
- Counters are in memory. They reset on restart, and each server process has its own.
- A scan that has started is not interrupted. Its length is bounded by the size limits instead.
