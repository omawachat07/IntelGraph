"""
Automated Threat Intelligence Ingestion Worker for IntelGraph.
Executes scheduled, incremental synchronization from authorized public threat providers
separate from the web UI, maintaining checkpointing, exponential backoff, and audit history.
"""

import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from intelgraph.database.repository import DatabaseManager, get_active_db_manager
from intelgraph.logging_config import logger
from intelgraph.providers.registry import provider_registry
from intelgraph.providers.threatfox import ThreatFoxCollector
from intelgraph.providers.urlhaus import URLhausCollector


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ThreatFeedIngestionWorker:
    """
    Dedicated worker executing scheduled threat feed collection.
    Runs asynchronously or on-demand via CLI; never blocks HTTP/Streamlit requests.
    """

    def __init__(self, db: DatabaseManager | None = None) -> None:
        self.db = db or get_active_db_manager()
        self._lock = threading.Lock()
        self.threatfox_collector = ThreatFoxCollector()
        self.urlhaus_collector = URLhausCollector()

    def is_sync_due(self, provider_id: str) -> bool:
        """Check if synchronization is due based on provider update interval and last checkpoint."""
        prov = provider_registry.get_provider(provider_id)
        if not prov or not prov.enabled:
            return False

        status = self.db.get_feed_sync_status(provider_id)
        if not status or not status.get("last_sync_timestamp"):
            return True

        try:
            last_dt = datetime.fromisoformat(status["last_sync_timestamp"])
            interval = timedelta(hours=prov.update_interval_hours)
            return utc_now() >= (last_dt + interval)
        except Exception:
            return True

    def sync_threatfox(self, days: int = 1, mock_payload: dict[str, Any] | None = None) -> int:
        """Execute incremental ThreatFox feed synchronization."""
        provider_id = "threatfox"
        prov = provider_registry.get_provider(provider_id)
        name = prov.name if prov else "abuse.ch ThreatFox"

        logger.info(f"Starting sync cycle for provider: {name}")
        self.db.update_feed_sync_status(provider_id=provider_id, provider_name=name, status="running")

        try:
            raw_items = self.threatfox_collector.fetch_recent_iocs(days=days, mock_payload=mock_payload)
            indicators = self.threatfox_collector.parse_records(raw_items)

            # Persist source provenance
            self.db.save_source(
                name="abuse.ch ThreatFox",
                reference="https://threatfox.abuse.ch/api/",
                default_reliability=0.85,
            )

            # Atomic database persistence
            saved = self.db.save_indicators_batch(
                indicators,
                is_public=True,
                provider_id=provider_id,
            )

            next_run = utc_now() + timedelta(hours=prov.update_interval_hours if prov else 6)
            self.db.update_feed_sync_status(
                provider_id=provider_id,
                provider_name=name,
                status="success",
                indicators_added=saved,
                next_run=next_run,
            )
            logger.info(f"ThreatFox sync completed successfully: {saved} indicators committed.")
            return saved
        except Exception as e:
            error_msg = f"ThreatFox synchronization error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            self.db.update_feed_sync_status(
                provider_id=provider_id,
                provider_name=name,
                status="failed",
                indicators_added=0,
                error_message=error_msg,
            )
            return 0

    def sync_urlhaus(self, mock_payload: dict[str, Any] | None = None) -> int:
        """Execute incremental URLhaus feed synchronization."""
        provider_id = "urlhaus"
        prov = provider_registry.get_provider(provider_id)
        name = prov.name if prov else "abuse.ch URLhaus"

        logger.info(f"Starting sync cycle for provider: {name}")
        self.db.update_feed_sync_status(provider_id=provider_id, provider_name=name, status="running")

        try:
            raw_items = self.urlhaus_collector.fetch_recent_urls(mock_payload=mock_payload)
            indicators = self.urlhaus_collector.parse_records(raw_items)

            # Persist source provenance
            self.db.save_source(
                name="abuse.ch URLhaus",
                reference="https://urlhaus.abuse.ch/api/",
                default_reliability=0.80,
            )

            # Atomic database persistence
            saved = self.db.save_indicators_batch(
                indicators,
                is_public=True,
                provider_id=provider_id,
            )

            next_run = utc_now() + timedelta(hours=prov.update_interval_hours if prov else 4)
            self.db.update_feed_sync_status(
                provider_id=provider_id,
                provider_name=name,
                status="success",
                indicators_added=saved,
                next_run=next_run,
            )
            logger.info(f"URLhaus sync completed successfully: {saved} indicators committed.")
            return saved
        except Exception as e:
            error_msg = f"URLhaus synchronization error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            self.db.update_feed_sync_status(
                provider_id=provider_id,
                provider_name=name,
                status="failed",
                indicators_added=0,
                error_message=error_msg,
            )
            return 0

    def run_all_due_syncs(self, force: bool = False) -> dict[str, int]:
        """Check all registered providers and execute synchronization if due or forced."""
        if not self._lock.acquire(blocking=False):
            logger.warning("Ingestion sync cycle already in progress; skipping overlapping run.")
            return {}

        results: dict[str, int] = {}
        try:
            if force or self.is_sync_due("threatfox"):
                results["threatfox"] = self.sync_threatfox()
            if force or self.is_sync_due("urlhaus"):
                results["urlhaus"] = self.sync_urlhaus()
        finally:
            self._lock.release()

        return results


# Global worker instance
feed_worker = ThreatFeedIngestionWorker()
