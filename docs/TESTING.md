# Testing

## Running the tests

| What | Command | Needs |
|---|---|---|
| Backend | `pytest` | `pip install -r requirements-dev.txt` |
| Dashboard | `npm test` in `frontend` | `npm ci` |
| Published results | `python -m research.experiments.run_gateway_evaluation --check` | About a minute |
| Public data | `python -m research.datasets.public.fetch`, then `python -m research.experiments.run_public_evaluation --check` | Internet for the first command |
| Public emails and prompts | After the first command above: `python -m research.datasets.public.unseen`, then `python -m research.experiments.run_unseen_evaluation --check`. Add `--second` to both for the second draw | Internet (82 MB), 2 to 4 minutes each |
| Third set: documents that are not emails | `python -m research.experiments.run_third_evaluation --check` | Nothing, 1 min |
| Containers | `bash tests/check_containers.sh` | Docker |

The database tests start a small PostgreSQL of their own. To use another server, set `PROMPTSHIELD_TEST_DATABASE_URL`. Never point it at a database with real records.

GitHub runs all of these except the public data on every push, the backend on Python 3.11 and 3.12.

**Known failure on Windows:** `test_symlink_escape_denied` expects one refusal message and gets another. The path is refused either way. The test passes on Linux.

## What is covered

| Area | Test files |
|---|---|
| Rules, disguises, review decisions, scoring | `test_rule_detector`, `test_normalizer`, `test_review_decision`, `test_risk_engine` |
| Classifier and training data | `test_injection_training`, `test_saved_model` |
| Personal data and secrets | `test_pii_detector`, `test_sensitive_formats` |
| Documents and trust | `test_rag` |
| Tools and approvals | `test_tool_authorizer`, `test_approval_manager`, `test_tool_executor` |
| Replies | `test_output_scanner` |
| Keys, roles, limits | `test_authentication`, `test_limits` |
| Endpoints and audit events | `test_api`, `test_dashboard_api` |
| Storage, migrations, simultaneous use | `test_database` |
| Dashboard and service agree | `test_frontend_contract` and `frontend/src/App.test.jsx` |
| Benchmark code and data | `test_benchmark_*`, `test_evaluator`, `test_gateway_evaluation`, `test_public_data`, `test_unseen_data`, `test_third_set` |

## How the tests stay honest

- **Real answers in dashboard tests.** They use recorded answers of the real service. If the service changes, `test_frontend_contract` fails until they are recorded again with `python -m tests.test_frontend_contract`.
- **Frozen test sets.** The benchmark refuses to run if a sample has changed.
- **Controls that must succeed.** The approval scenarios include legitimate calls. A gateway that refused everything would fail.
- **No real secrets.** Test values are made up, and most are generated while the tests run.

## Not covered

- No real language model takes part.
- No load test with many simultaneous users was done.
- The dashboard is tested in a simulated browser, plus manual checks in a real one.
- Nobody independent has tried to break in.
