# IntelGraph — Deployment Architecture & Readiness Assessment

This document provides technical deployment guidelines, configuration specifications, and an honest readiness evaluation for **IntelGraph**.

---

## 1. Deployment Readiness Statement

| Deployment Tier | Readiness Status | Operational Scope & Recommendations |
| :--- | :---: | :--- |
| **Local Analyst Workstation** | **READY FOR DAILY USE** | Recommended standard deployment. Complete data sovereignty, rapid interactive graph exploration, instant startup, zero cloud lock-in. |
| **Private Hosted / Team Testing** | **READY FOR PRIVATE TESTING** | Suitable for internal air-gapped lab or team test instance behind VPN / bastion host. Supports `--host 0.0.0.0` or containerized deployment. |
| **Public Multi-User Cloud Service** | **NOT READY FOR PUBLIC USE** | Lacks multi-tenant authorization, enterprise RBAC, and distributed database clustering. Do not expose directly to the public internet without an authentication proxy. |

### Technical Gap Analysis for Public Cloud Multi-Tenancy:
1. **Authentication & Session Security**: IntelGraph currently operates without an integrated user directory (LDAP/SAML/OAuth2). Anyone reaching the HTTP port has full analyst capabilities.
2. **Database Concurrency**: The underlying SQLite WAL engine excels at single-analyst workflows and concurrent read-heavy operations, but high-concurrency multi-user batch ingestion requires PostgreSQL.
3. **Tenant Data Boundary**: Indicators and graph correlations reside in a single repository without tenant row-level partitioning.

---

## 2. Architecture Overview

```
                                  +---------------------------+
                                  |   Threat Intelligence     |
                                  |   Feeds (CSV, JSON, STIX) |
                                  +-------------+-------------+
                                                |
                                                v
+-----------------------+         +-------------+-------------+         +-----------------------+
|   Analyst Browser     | <=====> |   Streamlit UI Server     | <=====> |   Local SQLite DB     |
|   (Desktop / Tablet)  |   HTTP  |   (Port 8501, WAL Mode)   |   Disk  |   (intelgraph.db)     |
+-----------------------+         +-------------+-------------+         +-----------------------+
                                                |
                                                v
                                  +-------------+-------------+
                                  |   NetworkX & PyVis        |
                                  |   Correlation Engine      |
                                  +---------------------------+
```

### Core Architectural Characteristics:
- **Zero Cloud Leakage**: Local-first processing ensures sensitive investigation targets are never leaked to third parties.
- **Explainable Analytics**: Graph clustering and confidence scoring use fully transparent mathematical formulas without black-box machine learning dependencies.
- **Fail-Fast Networking**: `run.py` validates TCP port availability on launch. If port 8501 is occupied, the application exits immediately with PID attribution and remediation guidance rather than silently hopping to other ports.

---

## 3. Configuration & Environment Variables

IntelGraph reads configuration from environment variables (prefixed with `INTELGRAPH_` or standard cloud variables) and `.env` files.

| Variable | Type | Default | Description |
| :--- | :---: | :---: | :--- |
| `PORT` | Integer | `8501` | TCP port for Streamlit server. Overridden by CLI `--port`. |
| `HOST` | String | `127.0.0.1` | Network interface to bind. Overridden by CLI `--host`. |
| `INTELGRAPH_APP_MODE` | String | `local` | Operation mode: `local` (persistent db) or `hosted` (session isolated). |
| `INTELGRAPH_LOG_LEVEL` | String | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |
| `INTELGRAPH_AGING_ACTIVE_DAYS` | Integer | `14` | Observational recency window for active status. |
| `INTELGRAPH_AGING_STALE_DAYS` | Integer | `60` | Threshold beyond which indicators transition to stale. |
| `INTELGRAPH_WEIGHT_RELIABILITY` | Float | `0.35` | Scoring model weight: Admiralty Source Reliability. |
| `INTELGRAPH_WEIGHT_CORROBORATION`| Float | `0.25` | Scoring model weight: Multi-source corroboration boost. |
| `INTELGRAPH_WEIGHT_RECENCY` | Float | `0.25` | Scoring model weight: Temporal observation decay. |
| `INTELGRAPH_WEIGHT_COMPLETENESS` | Float | `0.15` | Scoring model weight: Forensic evidence completeness. |
| `INTELGRAPH_OTX_API_KEY` | String | `None` | (Optional) AlienVault OTX API key for passive enrichment. |

---

## 4. Private Hosted Deployment Instructions

When deploying to a private server or team staging environment:

### Step 1: Environment Setup
```bash
git clone https://github.com/omawachat07/IntelGraph.git
cd IntelGraph
python -m venv .venv
source .venv/bin/activate  # On Linux/macOS
pip install -e .
```

### Step 2: Reverse Proxy Integration (Nginx Example)
Always terminate SSL and gate access behind an authenticated reverse proxy:

```nginx
server {
    listen 443 ssl http2;
    server_name intelgraph.internal.company.com;

    ssl_certificate /etc/ssl/certs/intelgraph.crt;
    ssl_certificate_key /etc/ssl/private/intelgraph.key;

    # Basic Auth or Corporate SSO Header Validation
    auth_basic "IntelGraph Internal Investigation Workbench";
    auth_basic_user_file /etc/nginx/.htpasswd;

    location / {
        proxy_pass http://127.0.0.1:8501;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 86400;
    }
}
```

### Step 3: Service Daemonization (systemd Example)
```ini
[Unit]
Description=IntelGraph Threat Intelligence Workbench
After=network.target

[Service]
Type=simple
User=intelgraph
WorkingDirectory=/opt/IntelGraph
ExecStart=/opt/IntelGraph/.venv/bin/python run.py dashboard --host 127.0.0.1 --port 8501
Restart=always
RestartSec=5
Environment=INTELGRAPH_APP_MODE=local
Environment=PORT=8501

[Install]
WantedBy=multi-user.target
```
