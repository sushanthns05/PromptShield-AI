# PromptShield AI

Adaptive Runtime Security Gateway for LLM Applications.

## Objective
Detect and mitigate prompt injection, sensitive information
leakage and unauthorized tool actions.

## Core Technologies
- Python
- FastAPI
- Scikit-learn
- PostgreSQL
- React
- Docker

## Research Focus
Context-aware threat detection and adaptive security
policy enforcement for LLM applications.

## Running It
With Docker, copy `.env.example` to `.env`, set a database password in it, and run:

```
docker compose up --build --wait
```

The dashboard is then at http://localhost:3000. See [docs/DOCKER.md](docs/DOCKER.md).

Without Docker, use Python 3.12 and Node 24, in two terminals:

```
pip install -r requirements-dev.txt
uvicorn backend.app.main:app --port 8000
```

```
cd frontend
npm ci
npm run dev
```

Run the tests with `pytest`, and with `npm test` in `frontend`.

## Project Status
Research and initial development.
