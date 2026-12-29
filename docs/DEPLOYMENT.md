# Deployment

| Part | Where | Updates | Guide |
|---|---|---|---|
| Dashboard | Firebase Hosting | By hand, after a build | [DEPLOYMENT_FIREBASE.md](DEPLOYMENT_FIREBASE.md) |
| Service | Render | Automatically with every push to `main` | [DEPLOYMENT_RENDER.md](DEPLOYMENT_RENDER.md) |
| Database | Hosted PostgreSQL | Tables are updated when the service starts | [DATABASE.md](DATABASE.md) |
| All three on one computer | Docker Compose | `docker compose up --build --wait` | [DOCKER.md](DOCKER.md) |

## Settings of the service

| Variable | Needed | Meaning |
|---|---|---|
| `PROMPTSHIELD_API_KEYS` | Yes, for any public service | Names, roles and key hashes ([AUTHENTICATION.md](AUTHENTICATION.md)) |
| `PROMPTSHIELD_AUTH_MODE` | Recommended | `required` makes the service refuse to start without keys |
| `PROMPTSHIELD_DATABASE_URL` | For lasting records | Contains a password. Set it only on the server |
| `PROMPTSHIELD_RETENTION_DAYS` | No | Days to keep records, 30 by default |
| `PROMPTSHIELD_ALLOWED_ORIGINS` | If the dashboard moves | Web addresses that may call the service from a browser |
| `PROMPTSHIELD_RATE_LIMIT_SCANS` and others | No | [REQUEST_LIMITS.md](REQUEST_LIMITS.md) |
| `PROMPTSHIELD_RISK_POLICY_PATH`, `PROMPTSHIELD_OUTPUT_POLICY_PATH` | No | Other policy files ([ARCHITECTURE.md](ARCHITECTURE.md#policies)) |

## After every deployment

1. Open `/health`. It should say `healthy`, `"auth_mode": "required"` and `"storage": "postgresql"`.
2. Compare `classifier_training_id` with the one in the [published results](../research/results/benchmark_report.md). If they differ, the figures do not describe the running service. The Benchmarks page shows the same comparison.
3. `"classifier_source"` should be `"saved"`. If it is `"trained"`, everything works, but every start is slower and needs twice the memory. Check the [build command](DEPLOYMENT_RENDER.md).
4. Check that `/api/v1/dashboard/events` answers `401` without a key.
