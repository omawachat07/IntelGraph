"""
Pytest configuration and shared fixtures for IntelGraph.
"""

import tempfile
from pathlib import Path

import pytest

from intelgraph.config import IntelGraphConfig


@pytest.fixture
def temp_dir():
    """Provide a temporary directory for isolated tests."""
    with tempfile.TemporaryDirectory() as tmp:
        yield Path(tmp)


@pytest.fixture
def test_config(temp_dir):
    """Provide an IntelGraphConfig instance pointed to a temporary directory."""
    cfg = IntelGraphConfig(
        base_dir=temp_dir,
        data_dir=temp_dir / "data",
        samples_dir=temp_dir / "data" / "samples",
        exports_dir=temp_dir / "data" / "exports",
        db_path=temp_dir / "data" / "test_intelgraph.db",
        env="testing",
    )
    cfg.ensure_directories()
    return cfg
