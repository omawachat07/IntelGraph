# IntelGraph — Production Operations, Backup & Monitoring Manual

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M10  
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

### 1.3 Triggering Automated Threat Feed Synchronization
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

### 2.1 Online Hot SQLite Backup
IntelGraph supports SQLite online hot backup without downtime or table locking:
```python
import sqlite3
import shutil
from datetime import datetime

src = sqlite3.connect("data/intelgraph.db")
timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
dst = sqlite3.connect(f"data/backups/intelgraph_backup_{timestamp}.db")
with dst:
    src.backup(dst, pages=100)
dst.close()
src.close()
```

### 2.2 Database Integrity Verification
```bash
python -c "import sqlite3; conn = sqlite3.connect('data/intelgraph.db'); print(conn.execute('PRAGMA integrity_check').fetchall()); conn.close()"
```
Expected output: `[('ok',)]`

---

## 3. Feed Health & Synchronization Monitoring

Check synchronization checkpoints and status via the REST API or CLI:
```bash
curl -s http://localhost:8000/api/v1/feeds/status | jq .
```

### Feed Metrics Monitored:
- `last_sync_timestamp`: ISO 8601 UTC timestamp of the most recent collection cycle.
- `last_sync_status`: `success`, `failed`, `running`, or `never_run`.
- `total_indicators_ingested`: Cumulative indicator count.
- `last_batch_count`: Incremental delta count from the latest poll.
- `next_scheduled_run`: Forecasted next synchronization execution.

---

## 4. Structured Logging & Log Rotation

- Logs are written to stdout and structured with timestamp, log level, and component name:
  `[2026-11-13 00:30:00] [INFO] [intelgraph.ingestion] ThreatFox sync completed successfully: 42 indicators committed.`
- In Docker environments, logs are collected by the container logging driver (`json-file`) with automatic rotation:
  ```yaml
  logging:
    driver: "json-file"
    options:
      max-size: "50m"
      max-file: "5"
  ```
