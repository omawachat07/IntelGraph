"""
Structured Logging Configuration for IntelGraph.
Provides consistent, informative logging across all platform components.
"""

import sys
import logging
import json
from datetime import datetime, timezone
from typing import Any, Dict


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as JSON lines for structured ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj: Dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "line": record.lineno,
        }
        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_obj)


class ConsoleColorFormatter(logging.Formatter):
    """Clean colorized console formatter for interactive development and CLI."""

    COLOR_RESET = "\033[0m"
    COLORS = {
        logging.DEBUG: "\033[36m",     # Cyan
        logging.INFO: "\033[32m",      # Green
        logging.WARNING: "\033[33m",   # Yellow
        logging.ERROR: "\033[31m",     # Red
        logging.CRITICAL: "\033[35m",  # Magenta
    }

    def format(self, record: logging.LogRecord) -> str:
        color = self.COLORS.get(record.levelno, self.COLOR_RESET)
        time_str = datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%H:%M:%S")
        prefix = f"[{time_str}] [{color}{record.levelname:<8}{self.COLOR_RESET}] [{record.name}]"
        return f"{prefix} {record.getMessage()}"


def setup_logging(
    level: str = "INFO",
    json_format: bool = False
) -> logging.Logger:
    """Configure root and intelgraph logger."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)

    # Avoid adding duplicate handlers if already configured
    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setLevel(numeric_level)
        if json_format:
            handler.setFormatter(StructuredJsonFormatter())
        else:
            handler.setFormatter(ConsoleColorFormatter())
        root_logger.addHandler(handler)

    logger = logging.getLogger("intelgraph")
    logger.setLevel(numeric_level)
    return logger


# Default logger instance
logger = setup_logging()
