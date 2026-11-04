# IntelGraph — Installation and Setup Guide

## System Requirements

- **Operating System**: Windows 10/11, macOS 12+, or Linux (Ubuntu 20.04+, Debian 11+, RHEL 9+)
- **Python**: Version 3.10, 3.11, 3.12, 3.13, or 3.14
- **Hardware**: 2 CPU cores, 4 GB RAM, 500 MB disk space
- **Git**: Installed and available on system PATH

---

## 1. Clone the Repository

```bash
git clone https://github.com/omawachat07/IntelGraph.git
cd IntelGraph
```

---

## 2. Set Up Virtual Environment

### Windows (PowerShell):
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Linux / macOS (Bash / Zsh):
```bash
python3 -m venv .venv
source .venv/bin/activate
```

---

## 3. Install Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 4. Configure Environment Variables (Optional)

Copy `.env.example` to `.env` if custom configurations are desired:

```bash
cp .env.example .env
```

Available environment variable overrides:
- `INTELGRAPH_ENV`: `development` | `testing` | `production`
- `INTELGRAPH_LOG_LEVEL`: `INFO` | `DEBUG` | `WARNING` | `ERROR`
- `INTELGRAPH_DB_PATH`: Custom path to SQLite database (default: `data/intelgraph.db`)
- `INTELGRAPH_AGING_ACTIVE_DAYS`: Active lifecycle threshold in days (default: `14`)
- `INTELGRAPH_AGING_STALE_DAYS`: Stale lifecycle threshold in days (default: `60`)

---

## 5. Verify Installation & System Health

Run the automated diagnostic check:

```bash
python run.py health
```

Expected output:
```text
[INFO] Health check passed: healthy
Status: healthy
  python_version: 3.14.8
  platform: Windows-11-...
  environment: development
  storage_writable: True
  database_connected: True
  libraries: {'networkx': '3.7', 'stix2': '3.0.2', 'streamlit': '1.66.1', ...}
```

---

## 6. Launch IntelGraph Analyst Dashboard

```bash
python run.py dashboard
# Or directly via streamlit:
streamlit run app/main.py
```

Access the dashboard at `http://localhost:8501`.
