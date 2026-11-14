#!/usr/bin/env python3
"""
IntelGraph Application Entrypoint.
Provides command-line actions to launch the Streamlit dashboard or run diagnostics.
"""

import argparse
import os
import socket
import subprocess
import sys
from pathlib import Path

from intelgraph.config import config
from intelgraph.health import check_health
from intelgraph.logging_config import logger


def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    """Check if a local TCP port is already bound."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        target_host = "127.0.0.1" if host in ("0.0.0.0", "localhost") else host
        return s.connect_ex((target_host, port)) == 0


def get_process_on_port(port: int) -> str | None:
    """Attempt to determine the PID / process name holding a port."""
    try:
        if sys.platform == "win32":
            output = subprocess.check_output(
                ["netstat", "-ano", "-p", "tcp"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            for line in output.splitlines():
                if f":{port} " in line and ("LISTENING" in line or "LISTENING" in line.upper()):
                    parts = line.strip().split()
                    if len(parts) >= 5:
                        pid = parts[-1]
                        try:
                            proc_info = subprocess.check_output(
                                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                                text=True,
                                stderr=subprocess.DEVNULL,
                            )
                            if proc_info.strip():
                                proc_name = proc_info.split(",")[0].strip('"')
                                return f"{proc_name} (PID {pid})"
                        except Exception:
                            pass
                        return f"PID {pid}"
        else:
            output = subprocess.check_output(
                ["lsof", "-i", f":{port}", "-t"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            pids = output.strip().split()
            if pids:
                return f"PID {pids[0]}"
    except Exception:
        pass
    return None


def resolve_host_and_port(
    cli_host: str | None = None,
    cli_port: int | None = None,
) -> tuple[str, int]:
    """Resolve the host and port using explicit priority: CLI > ENV > Config > Defaults."""
    env_host = os.environ.get("HOST")
    selected_host = cli_host or env_host or getattr(config, "server_address", "127.0.0.1")
    if selected_host == "localhost":
        selected_host = "127.0.0.1"

    env_port = os.environ.get("PORT")
    if cli_port is not None:
        selected_port = cli_port
    elif env_port:
        try:
            selected_port = int(env_port)
        except ValueError:
            logger.warning(f"Invalid PORT environment variable '{env_port}', defaulting to 8501")
            selected_port = getattr(config, "server_port", 8501)
    else:
        selected_port = getattr(config, "server_port", 8501)

    return selected_host, selected_port


def run_dashboard(host: str | None = None, port: int | None = None) -> None:
    """Launch the interactive Streamlit dashboard."""
    app_path = Path(__file__).resolve().parent / "app" / "main.py"
    selected_host, selected_port = resolve_host_and_port(host, port)

    if is_port_in_use(selected_port, host=selected_host):
        proc = get_process_on_port(selected_port)
        proc_desc = f" by {proc}" if proc else ""
        logger.error(f"Port {selected_port} is already in use{proc_desc} on {selected_host}.")
        logger.error("IntelGraph cannot start because the designated port is not available.")
        logger.error("Remediation options:")
        logger.error(f"  1. Free port {selected_port} by terminating the occupying process")
        logger.error(f"  2. Run on an alternate port: python run.py dashboard --port {selected_port + 1}")
        sys.exit(1)

    url = f"http://{selected_host}:{selected_port}"
    logger.info(f"Starting IntelGraph Dashboard at {url} (App: {app_path})")

    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path),
        "--server.address",
        str(selected_host),
        "--server.port",
        str(selected_port),
        "--server.headless",
        "true",
    ]
    try:
        subprocess.run(cmd, check=True)
    except KeyboardInterrupt:
        logger.info("IntelGraph Dashboard stopped by user.")
    except Exception as e:
        logger.error(f"Failed to start dashboard: {e}")
        sys.exit(1)


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser."""
    parser = argparse.ArgumentParser(
        description="IntelGraph - Threat Intelligence & OSINT Interactive Intelligence Graph"
    )
    # Common options that can be provided at top level
    parser.add_argument("--host", type=str, default=None, help="Host/IP to bind Streamlit server")
    parser.add_argument("--port", type=int, default=None, help="TCP port to bind Streamlit server")

    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    dash_parser = subparsers.add_parser("dashboard", help="Start the Streamlit analyst dashboard")
    dash_parser.add_argument("--host", type=str, default=None, help="Host/IP to bind Streamlit server")
    dash_parser.add_argument("--port", type=int, default=None, help="TCP port to bind Streamlit server")

    subparsers.add_parser("health", help="Run system health checks")

    sync_parser = subparsers.add_parser("sync", help="Synchronize threat intelligence feeds")
    sync_parser.add_argument(
        "--provider",
        type=str,
        default="all",
        choices=["all", "threatfox", "urlhaus"],
        help="Provider to synchronize",
    )
    sync_parser.add_argument("--force", action="store_true", help="Force sync even if not yet due")

    worker_parser = subparsers.add_parser("worker", help="Run background ingestion scheduler daemon")
    worker_parser.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Scheduler polling interval in seconds (default: 60)",
    )

    api_parser = subparsers.add_parser("api", help="Start the FastAPI REST service")
    api_parser.add_argument("--host", type=str, default="0.0.0.0", help="Host/IP to bind API server")
    api_parser.add_argument("--port", type=int, default=8000, help="TCP port to bind API server")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "health":
        report = check_health()
        print(f"Status: {report['status']}")
        for k, v in report["details"].items():
            print(f"  {k}: {v}")
    elif args.command == "api":
        import uvicorn

        logger.info(f"Starting IntelGraph REST API on {args.host}:{args.port}")
        uvicorn.run("intelgraph.api.main:app", host=args.host, port=args.port)
    elif args.command == "worker":
        from intelgraph.ingestion.worker import run_scheduler_loop

        print(f"Starting IntelGraph ingestion scheduler (poll interval: {args.interval}s)...")
        run_scheduler_loop(poll_interval_seconds=args.interval)
    elif args.command == "sync":
        from intelgraph.ingestion.worker import feed_worker

        print(f"Executing threat feed synchronization (Provider: {args.provider}, Force: {args.force})...")
        if args.provider == "threatfox":
            count = feed_worker.sync_threatfox()
            print(f"ThreatFox synchronization complete: {count} indicators ingested.")
        elif args.provider == "urlhaus":
            count = feed_worker.sync_urlhaus()
            print(f"URLhaus synchronization complete: {count} indicators ingested.")
        else:
            results = feed_worker.run_all_due_syncs(force=args.force)
            print(f"All feeds synchronized: {results}")
    elif args.command == "dashboard":
        run_dashboard(host=args.host, port=args.port)
    else:
        # Default to running the dashboard with top-level host/port if specified
        run_dashboard(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
