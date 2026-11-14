# IntelGraph — Deployment Architecture & Operations Guide

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M10.1 — Public Product Cleanup, UI Repair & Architecture Hardening  
**Status**: Production & Staging Deployment Specification  

---

## 1. Deployment Readiness Statement

| Deployment Tier | Readiness Status | Operational Scope & Recommendations |
| :--- | :---: | :--- |
| **Local Development Workstation** | **READY FOR DAILY USE** | Recommended for local research and testing. Uses persistent SQLite (`data/intelgraph.db`) or PostgreSQL. Zero cloud lock-in. |
| **Private Hosted / Staging** | **READY FOR STAGING** | Hosted deployment requiring PostgreSQL via `DATABASE_URL`. Operates with persistent background ingestion worker. |
| **Public Threat Explorer** | **READY FOR CANDIDATE TESTING** | Direct anonymous threat lookups, infrastructure graph, STIX 2.1 exports. Private workspace features gated behind genuine OIDC SSO. |

---

## 2. Multi-Service Architecture

```text
+-----------------------+         +-------------------------------+         +----------------------------+
|   Public Visitor      | <=====> |   Streamlit Web UI            | <=====> |   PostgreSQL Database      |
|   (Anonymous Browser) |   HTTP  |   (Port 8502/8504)            |   SQL   |   (DATABASE_URL)           |
+-----------------------+         +-------------------------------+         +----------------------------+
                                                  ^                                       ^
+-----------------------+                         |                                       |
|   REST API Client     | <=======================+                                       |
|   (SIEM / Automation) |   HTTP (Port 8000)                                              |
+-----------------------+                                                                 |
                                                                                          |
                                  +-------------------------------+                       |
                                  |   Feed Ingestion Worker       | ======================+
                                  |   (python run.py worker)      |
                                  +-------------------------------+
                                                  |
                                                  v
                                  +-------------------------------+
                                  |   abuse.ch ThreatFox / URLhaus|
                                  |   (CC0 Threat Feeds via API)  |
                                  +-------------------------------+
```

### Architectural Principles:
1. **Shared Database in Hosted Mode**:
   - In `INTELGRAPH_APP_MODE=hosted`, a shared PostgreSQL instance configured via `DATABASE_URL` is mandatory.
   - Per-session SQLite database files are strictly eliminated.
   - If PostgreSQL is unreachable or unconfigured, the application fails closed with `DatabaseIsolationError`.
2. **Dedicated Background Ingestion**:
   - The UI and API do not perform long-running feed synchronizations during HTTP turns.
   - Ingestion is executed by `python run.py worker` (or container `intelgraph-worker`).
3. **Public/Private Segregation**:
   - Public queries only match records where `is_public = 1 AND is_synthetic = 0 AND (revocation_status = 'active' OR revocation_status IS NULL)`.

---

## 3. Configuration & Environment Variables

| Variable | Type | Default | Description |
| :--- | :---: | :---: | :--- |
| `PORT` | Integer | `8502` | TCP port for Streamlit web server. |
| `INTELGRAPH_API_PORT` | Integer | `8000` | TCP port for FastAPI REST service. |
| `BIND_HOST` | String | `127.0.0.1` | Host interface to bind exposed ports (keeps services safely behind reverse proxy). |
| `HOST` | String | `0.0.0.0` | Network interface for internal container servers to listen on. |
| `POSTGRES_DB` | String | `intelgraph_db` | PostgreSQL database name. |
| `POSTGRES_USER` | String | `intelgraph_user` | PostgreSQL database username. |
| `POSTGRES_PASSWORD` | String | *Required in Compose* | PostgreSQL database password (no insecure fallback). |
| `INTELGRAPH_APP_MODE` | String | `local` | `local` (SQLite or PostgreSQL) or `hosted` (shared PostgreSQL required). |
| `INTELGRAPH_DATABASE_URL` | String | `None` | PostgreSQL connection URL (e.g. `postgresql+psycopg://user:pass@host:5432/db`). |
| `INTELGRAPH_AUTH_ENABLED` | Boolean | `false` | Enable genuine OIDC single sign-on authentication. |
| `INTELGRAPH_OIDC_ISSUER` | String | `None` | OIDC issuer URL (e.g. `https://auth.corp.internal`). |
| `INTELGRAPH_OIDC_JWKS_URI` | String | `None` | OIDC JWKS URI for cryptographic token signature verification. |
| `INTELGRAPH_OIDC_AUDIENCE` | String | `None` | Expected audience claim for JWT verification. |
| `INTELGRAPH_ABUSECH_API_KEY` | String | `None` | Shared abuse.ch Auth-Key used by both ThreatFox and URLhaus. Legacy provider-specific aliases remain supported. |
| `INTELGRAPH_OTX_API_KEY` | String | `None` | OTX key for analyst-initiated, read-only, session-scoped enrichment; OTX data is excluded from public ingestion and STIX exports. |
| `INTELGRAPH_PROVIDER_TIMEOUT_SECONDS` | Float | `10.0` | Timeout in seconds for upstream threat feed API calls. |
| `INTELGRAPH_SYNC_INTERVAL_HOURS` | Integer | `6` | Base interval between automated feed collection cycles. |

---

## 4. Docker Compose Staging Deployment

```bash
# 1. Build and start services (UI, API, and Ingestion Worker)
docker compose up -d

# 2. Check service logs
docker compose logs -f intelgraph-worker

# 3. Verify health
docker compose exec intelgraph-ui python run.py health
```

---

## 5. System Health Check

```bash
python run.py health
```
Expected output:
```text
Status: healthy
  database_connected: True
  app_mode: local
  storage_accessible: True
```
