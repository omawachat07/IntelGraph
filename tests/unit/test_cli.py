"""
Unit tests for run.py CLI entrypoint, argument parsing, and port conflict handling.
"""

from unittest.mock import patch

import pytest

from run import build_parser, is_port_in_use, resolve_host_and_port, run_dashboard


def test_build_parser_defaults():
    """Verify default parser arguments when no arguments provided."""
    parser = build_parser()
    args = parser.parse_args([])
    assert args.command is None
    assert args.host is None
    assert args.port is None


def test_build_parser_dashboard_subcommand():
    """Verify parsing of dashboard subcommand with custom host and port."""
    parser = build_parser()
    args = parser.parse_args(["dashboard", "--host", "0.0.0.0", "--port", "8555"])
    assert args.command == "dashboard"
    assert args.host == "0.0.0.0"
    assert args.port == 8555


def test_build_parser_health_subcommand():
    """Verify parsing of health subcommand."""
    parser = build_parser()
    args = parser.parse_args(["health"])
    assert args.command == "health"


def test_resolve_host_and_port_precedence(monkeypatch):
    """Verify priority: CLI argument > ENV variable > Config."""
    # Case 1: CLI provided
    monkeypatch.setenv("PORT", "9000")
    monkeypatch.setenv("HOST", "192.168.1.1")
    host, port = resolve_host_and_port(cli_host="10.0.0.1", cli_port=8505)
    assert host == "10.0.0.1"
    assert port == 8505

    # Case 2: ENV provided, CLI None
    host, port = resolve_host_and_port(cli_host=None, cli_port=None)
    assert host == "192.168.1.1"
    assert port == 9000

    # Case 3: Neither provided, fallback to defaults
    monkeypatch.delenv("PORT", raising=False)
    monkeypatch.delenv("HOST", raising=False)
    host, port = resolve_host_and_port(cli_host=None, cli_port=None)
    assert host in ("127.0.0.1", "localhost")
    assert port == 8501


def test_is_port_in_use_detection():
    """Verify detection of in-use port vs free port."""
    import socket

    # Bind a temporary port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        bound_port = s.getsockname()[1]
        s.listen(1)
        assert is_port_in_use(bound_port, host="127.0.0.1") is True

    # After close, port should eventually be free (or another unassigned high port)
    assert is_port_in_use(65530, host="127.0.0.1") is False


def test_run_dashboard_aborts_on_port_conflict():
    """Verify run_dashboard immediately exits with sys.exit(1) on port conflict."""
    with patch("run.is_port_in_use", return_value=True):
        with pytest.raises(SystemExit) as exc_info:
            run_dashboard(port=8501)
        assert exc_info.value.code == 1
