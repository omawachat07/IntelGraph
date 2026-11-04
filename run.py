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


import socket


def is_port_in_use(port: int) -> bool:
    """Check if a local TCP port is already bound."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("localhost", port)) == 0


def run_dashboard(port: int = None) -> None:
    """Launch the interactive Streamlit dashboard."""
    app_path = Path(__file__).parent / "app" / "main.py"
    
    selected_port = port or config.server_port
    if is_port_in_use(selected_port):
        fallback_port = 8506
        logger.warning(
            f"Port {selected_port} is already in use. Falling back to port {fallback_port}."
        )
        selected_port = fallback_port

    logger.info(f"Starting IntelGraph Dashboard on http://localhost:{selected_port} from {app_path}")
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path),
        "--server.port",
        str(selected_port),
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

    dash_parser = subparsers.add_parser("dashboard", help="Start the Streamlit analyst dashboard")
    dash_parser.add_argument("--port", type=int, default=None, help="TCP port to bind Streamlit server")

    subparsers.add_parser("health", help="Run system health checks")

    args = parser.parse_args()

    if args.command == "health":
        report = check_health()
        print(f"Status: {report['status']}")
        for k, v in report["details"].items():
            print(f"  {k}: {v}")
    elif args.command == "dashboard":
        run_dashboard(port=args.port)
    else:
        # Default to running the dashboard
        run_dashboard()


if __name__ == "__main__":
    main()
