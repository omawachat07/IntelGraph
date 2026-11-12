# IntelGraph — Production Operations, Backup & Monitoring Manual

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M10.1 — Public Product Cleanup, UI Repair & Architecture Hardening  
**Status**: Authoritative Operational Guide  

---

## 1. Service Management & CLI Commands

### 1.1 Starting the Web Explorer (Streamlit)
```bash
# Standard local development on designated port 8502
python run.py dashboard --port 8502

# Binding to all network interfaces for container staging
python run.py dashboard --host 0.0.0.0 --port 8502
```

### 1.2 Running the Public REST API (FastAPI)
```bash
python -m uvicorn intelgraph.api.main:app --host 0.0.0.0 --port 8000 --workers 4
```

### 1.3 Running the Background Ingestion Daemon
```bash
# Run persistent scheduler loop (polls every 60s, executes due sync cycles)
python run.py worker --interval 60
```

### 1.4 Manual Threat Feed Synchronization
```bash
# Synchronize all registered feeds (ThreatFox, URLhaus)
python run.py sync --provider all

# Force immediate synchronization regardless of interval timer
python run.py sync --provider all --force

# Synchronize single provider
python run.py sync --provider threatfox
```

---

## 2. Database Backup & Disaster Recovery

### 2.1 SQLite Hot Backup (Local Mode)
IntelGraph supports online non-blocking hot backup:
```bash
python -c "import sqlite3, shutil, datetime; src = sqlite3.connect('data/intelgraph.db'); ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S'); dst = sqlite3.connect(f'data/backups/intelgraph_backup_{ts}.db'); src.backup(dst); dst.close(); src.close(); print(f'Backup created: intelgraph_backup_{ts}.db')"
```

### 2.2 PostgreSQL Backup (Hosted Mode)
```bash
pg_dump -U intelgraph_user -d intelgraph_db -F c -b -v -f /backups/intelgraph_postgres_$(date +%Y%m%d_%H%M%S).dump
```

### 2.3 Quarantine & Eligibility Maintenance
If test data or legacy fixtures require quarantining:
```bash
python scripts/quarantine_test_data.py
```
This script audits every indicator in the active database against `is_indicator_eligible_for_public_corpus`, marks disqualified items as `is_public = 0, is_synthetic = 1, revocation_status = 'quarantined:test_data'`, and cascades the quarantine to dependent relationships.

---

## 3. Feed Health & Synchronization Monitoring

Check synchronization checkpoints and status via the REST API or CLI:
```bash
curl -s http://localhost:8000/api/v1/feeds/status | jq .
```

### Feed Metrics Monitored:
- `last_sync_timestamp`: ISO 8601 UTC timestamp of the most recent collection cycle.
- `last_successful_sync_timestamp`: Timestamp of the latest successful pull (retained across transient errors).
- `last_sync_status`: `success`, `failed`, `running`, or `never_run`.
- `last_attempt_status`: Status of the most recent network attempt.
- `total_indicators_ingested`: Cumulative indicator count.
- `last_batch_count`: Incremental delta count from the latest poll.
- `next_scheduled_run`: Forecasted next synchronization execution.

---

## 4. Structured Logging & Log Rotation

- Logs are written to stdout and structured with timestamp, log level, and component name:
  `[2026-11-13 02:26:12] [INFO] [intelgraph.ingestion] ThreatFox sync completed successfully: 42 indicators committed.`
- In Docker environments, container logs rotate via `json-file`:
  ```yaml
  logging:
    driver: "json-file"
    options:
      max-size: "50m"
      max-file: "5"
  ```
