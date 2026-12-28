# Running with Docker

One command starts the gateway, the dashboard and a PostgreSQL database on your computer. You need [Docker](https://docs.docker.com/get-docker/) with Compose.

1. Copy `.env.example` to `.env`.
2. In `.env`, set `POSTGRES_PASSWORD` to a long value of letters and digits.
3. Start everything:

   ```
   docker compose up --build --wait
   ```

4. Open http://localhost:3000. The gateway itself is at http://localhost:8000, with its API description at http://localhost:8000/docs.

Stop with `docker compose down`. The database is kept. `docker compose down --volumes` deletes it, with every audit event and approval.

The database reads `POSTGRES_PASSWORD` only when it is first created. Changing it later locks the gateway out.

## Turning on sign-in

Without keys, any caller can claim any role. The ports are open to your computer only, but turn sign-in on to try the real behaviour. Create two administrators, because nobody can approve their own request:

```
docker compose run --rm --no-deps gateway python -m backend.app.authorization.identity admin-one ADMIN admin-two ADMIN
```

Save both `psk_...` keys somewhere private. Put the last line of the output into `.env`, between the single quotes of `PROMPTSHIELD_API_KEYS`, and run `docker compose up --wait` again.

## How the containers are protected

- **Listed files only.** `.dockerignore` excludes everything except the files the gateway needs, so `.env` cannot end up in an image.
- **No root.** The gateway and dashboard run as ordinary users with no Linux capabilities, on a read-only file system.
- **This computer only.** Ports 3000 and 8000 are bound to `127.0.0.1`. The database has no open port.

This setup is for one computer. It has no HTTPS, so do not open the ports to a network. The deployed service does not use Docker; see [DEPLOYMENT_RENDER.md](DEPLOYMENT_RENDER.md).

## Limitations

- Requests from your computer reach the gateway through Docker's network, so they all share one rate limit.
- Images follow a version such as `python:3.12-slim`, not an exact copy. Rebuilding picks up security fixes, and is therefore not fully reproducible.

## Automatic checks

`.github/workflows/checks.yml` runs on every push to GitHub:

| Job | What it does |
|---|---|
| Backend | All tests on Linux with Python 3.11 and 3.12 and a real PostgreSQL |
| Dashboard | Tests and build |
| Containers | Builds and starts everything, then runs `tests/check_containers.sh` |

The container check covers sign-in, blocking, storage across a restart, and the protections above. With Docker installed you can run it yourself: `bash tests/check_containers.sh`. It uses a separate project and leaves your data alone.
