# M12 Production Hardening Audit — Work in Progress

**Branch:** `audit/production-hardening-2026-11`  
**Base:** `master`  
**Audit method:** GitHub source inspection and targeted source edits  
**Execution status:** Static review only; no local checkout or container runtime was available in this session.

## Changes implemented on this branch

| Area | Change | Verification status |
|---|---|---|
| Compose secrets | Removed the hardcoded PostgreSQL password fallback; Compose now requires `POSTGRES_PASSWORD`. | Static diff inspected; `docker compose config` not run |
| Database configuration | Compose database URLs now use the configured `POSTGRES_USER`, `POSTGRES_PASSWORD`, and `POSTGRES_DB`. | Static diff inspected; live PostgreSQL connection not tested |
| UI health check | Replaced the Compose UI health check's `curl` dependency with Python's standard-library `urllib`. | Static diff inspected; container health not tested |
| Feed worker | Passed `INTELGRAPH_ABUSECH_API_KEY` to the worker service. | Static diff inspected; upstream authentication not tested |
| API CORS | Replaced wildcard origins with a comma-separated `INTELGRAPH_CORS_ALLOWED_ORIGINS` allowlist setting. Empty default means no cross-origin browser origins are allowed. | Static diff inspected; browser preflight not tested |
| API STIX export | Replaced the fixed 100/500 API limit with bounded 500-record pagination until the eligible public corpus is exhausted. | Static diff inspected; >1,000 record export not executed |
| API IOC type checks | Added requested-type enforcement to source and relationship endpoints. | Regression tests added; not executed |
| CI | Added Ruff lint/format checks and a production Docker image build to the workflow. | Workflow updated; CI result pending |

## Known limitations and work still required

1. The Streamlit OIDC sign-in button and full redirect/callback/session lifecycle have not been repaired or certified. The current UI message alone is not proof of authentication.
2. PostgreSQL passwords containing URI-reserved characters may need percent-encoding before use in the composed connection URL. Use a URL-safe generated password until connection construction is refactored to use a structured SQLAlchemy URL.
3. The CORS allowlist must be configured with the actual trusted browser origins in the deployment environment.
4. The Docker build, Compose interpolation, migration behavior, PostgreSQL connection, worker ingestion, browser acceptance, and complete test suite still require execution in a local environment or CI.
5. The full README link/image audit and every subsystem's functional behavior have not yet been exhaustively executed.
6. No production deployment was performed and no live database was modified.

## Required verification before merge

```bash
python -m pip install -r requirements.txt ruff
python -m ruff check .
python -m ruff format --check .
python -m pytest -v
docker compose config
docker build -t intelgraph:audit .
```

Then run a disposable Compose smoke test with a temporary PostgreSQL volume and non-production credentials. Do not use the real intelligence database for migration or destructive tests.

## Safety

This branch does not claim production readiness. Merge only after CI passes and the outstanding authentication, database URL encoding, and runtime checks have been resolved.
