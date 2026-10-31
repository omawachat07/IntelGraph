#!/usr/bin/env python3
"""
IntelGraph Application Entrypoint.
Provides command-line actions to launch the Streamlit dashboard or run diagnostics.
"""

import sys
import argparse
import subprocess
from pathlib import Path
from intelgraph.config import config
from intelgraph.logging_config import logger
from intelgraph.health import check_health


def run_dashboard() -> None:
    """Launch the interactive Streamlit dashboard."""
    app_path = Path(__file__).parent / "app" / "main.py"
    logger.info(f"Starting IntelGraph Dashboard from {app_path}")
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path),
        "--server.port",
        str(config.server_port),
        "--server.headless",
        "true",
    ]
    try:
        subprocess.run(cmd, check=True)
    except KeyboardInterrupt:
        logger.info("Dashboard stopped by user.")
    except Exception as e:
        logger.error(f"Failed to start dashboard: {e}")
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="IntelGraph - Threat Intelligence & OSINT Interactive Intelligence Graph"
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    subparsers.add_parser("dashboard", help="Start the Streamlit analyst dashboard")
    subparsers.add_parser("health", help="Run system health checks")

    args = parser.parse_args()

    if args.command == "health":
        report = check_health()
        print(f"Status: {report['status']}")
        for k, v in report["details"].items():
            print(f"  {k}: {v}")
    else:
        # Default to running the dashboard
        run_dashboard()


if __name__ == "__main__":
    main()
