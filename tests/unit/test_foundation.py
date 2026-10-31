"""
Unit tests for Milestone 1 - Foundation and Architecture.
"""

import logging
from intelgraph.config import IntelGraphConfig
from intelgraph.logging_config import setup_logging, StructuredJsonFormatter, ConsoleColorFormatter
from intelgraph.health import check_health


def test_config_defaults(test_config):
    """Test default configuration parameters."""
    assert test_config.app_name == "IntelGraph"
    assert test_config.app_version == "1.0.0"
    assert test_config.aging_active_days == 14
    assert test_config.aging_stale_days == 60
    assert (
        test_config.weight_reliability
        + test_config.weight_corroboration
        + test_config.weight_recency
        + test_config.weight_completeness
    ) == 1.0
    assert test_config.data_dir.exists()
    assert test_config.exports_dir.exists()


def test_logging_setup():
    """Test structured logger instantiation."""
    logger = setup_logging(level="DEBUG")
    assert logger.name == "intelgraph"
    assert logger.level == logging.DEBUG


def test_json_formatter():
    """Test JSON log record formatting."""
    formatter = StructuredJsonFormatter()
    record = logging.LogRecord(
        name="test_logger",
        level=logging.INFO,
        pathname="test.py",
        lineno=10,
        msg="Test message",
        args=(),
        exc_info=None,
    )
    formatted = formatter.format(record)
    assert '"message": "Test message"' in formatted
    assert '"level": "INFO"' in formatted
    assert '"timestamp"' in formatted


def test_health_check():
    """Test platform health checks."""
    report = check_health()
    assert "status" in report
    assert report["status"] in ("healthy", "degraded")
    assert "libraries" in report["details"]
    assert "networkx" in report["details"]["libraries"]
    assert "stix2" in report["details"]["libraries"]
