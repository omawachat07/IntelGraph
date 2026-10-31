"""
Health check and diagnostics module for IntelGraph.
Verifies system dependencies, directory permissions, and database health.
"""

import sys
import platform
import sqlite3
from typing import Dict, Any
from pathlib import Path
from intelgraph.config import config
from intelgraph.logging_config import logger


def check_health() -> Dict[str, Any]:
    """Execute comprehensive health checks across platform components."""
    status = "healthy"
    checks: Dict[str, Any] = {}

    # 1. Environment and Python runtime
    checks["python_version"] = sys.version.split()[0]
    checks["platform"] = platform.platform()
    checks["environment"] = config.env

    # 2. Filesystem checks
    try:
        config.ensure_directories()
        test_file = config.data_dir / ".health_check_test"
        test_file.write_text("ok", encoding="utf-8")
        test_file.unlink()
        checks["storage_writable"] = True
    except Exception as e:
        status = "degraded"
        checks["storage_writable"] = False
        checks["storage_error"] = str(e)

    # 3. SQLite checks
    try:
        conn = sqlite3.connect(str(config.db_path), timeout=2.0)
        cursor = conn.cursor()
        cursor.execute("SELECT 1;")
        res = cursor.fetchone()
        conn.close()
        checks["database_connected"] = bool(res and res[0] == 1)
    except Exception as e:
        status = "degraded"
        checks["database_connected"] = False
        checks["database_error"] = str(e)

    # 4. Libraries check
    try:
        import networkx
        import stix2
        import streamlit
        import pyvis
        import pandas
        checks["libraries"] = {
            "networkx": networkx.__version__,
            "stix2": stix2.__version__,
            "streamlit": streamlit.__version__,
            "pyvis": pyvis.__version__,
            "pandas": pandas.__version__,
        }
    except Exception as e:
        status = "unhealthy"
        checks["libraries_error"] = str(e)

    report = {
        "status": status,
        "app_name": config.app_name,
        "version": config.app_version,
        "details": checks,
    }

    if status == "healthy":
        logger.info(f"Health check passed: {status}")
    else:
        logger.warning(f"Health check status: {status} - details: {checks}")

    return report


if __name__ == "__main__":
    import json
    report = check_health()
    print(json.dumps(report, indent=2))
