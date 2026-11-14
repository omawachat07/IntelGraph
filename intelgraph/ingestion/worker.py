"""
Automated Threat Intelligence Ingestion Worker for IntelGraph.
Executes scheduled, incremental synchronization from authorized public threat providers
separate from the web UI, maintaining checkpointing, exponential backoff, and audit history.
"""

import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from intelgraph.config import config
from intelgraph.database.repository import DatabaseManager, get_active_db_manager
from intelgraph.indicators.eligibility import is_indicator_eligible_for_public_corpus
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
        config.reload_env()
        self.threatfox_collector = ThreatFoxCollector(
            api_key=config.get_threatfox_api_key(),
            timeout=config.provider_timeout_seconds,
        )
        self.urlhaus_collector = URLhausCollector(
            api_key=config.get_urlhaus_api_key(),
            timeout=config.provider_timeout_seconds,
        )

    def is_sync_due(self, provider_id: str) -> bool:
        """Check if synchronization is due based on provider update interval and last checkpoint."""
        prov = provider_registry.get_provider(provider_id)
        if not prov or not prov.enabled:
            return False

        status = self.db.get_feed_sync_status(provider_id)
        if not status or not status.get("last_successful_sync_timestamp"):
            return True

        try:
            last_dt = datetime.fromisoformat(status["last_successful_sync_timestamp"])
            interval = timedelta(hours=prov.update_interval_hours)
            return utc_now() >= (last_dt + interval)
        except Exception:
            return True

    def sync_threatfox(self, days: int = 1, mock_payload: dict[str, Any] | None = None) -> int:
        """Execute incremental ThreatFox feed synchronization."""
        provider_id = "threatfox"
        prov = provider_registry.get_provider(provider_id)
        name = prov.name if prov else "abuse.ch ThreatFox"

        # Reload configuration to capture runtime .env updates
        config.reload_env()
        self.threatfox_collector.api_key = config.get_threatfox_api_key()

        logger.info(f"Starting sync cycle for provider: {name}")
        self.db.update_feed_sync_status(provider_id=provider_id, provider_name=name, status="running")

        start_time = utc_now()
        api_reachable = False
        auth_successful = False
        records_received = 0
        records_parsed = 0
        records_eligible = 0
        records_duplicates = 0
        records_inserted = 0
        records_rejected = 0

        try:
            raw_items = self.threatfox_collector.fetch_recent_iocs(days=days, mock_payload=mock_payload)
            api_reachable = True
            auth_successful = True
            records_received = len(raw_items)
            indicators = self.threatfox_collector.parse_records(raw_items)
            records_parsed = len(indicators)
            parsing_rejected = max(0, records_received - records_parsed)

            # Persist source provenance
            self.db.save_source(
                name="abuse.ch ThreatFox",
                reference="https://threatfox.abuse.ch/api/",
                default_reliability=0.85,
            )

            # Filter for public eligibility
            eligible_indicators = []
            for ind in indicators:
                is_eligible, reason = is_indicator_eligible_for_public_corpus(ind)
                if is_eligible:
                    eligible_indicators.append(ind)
                else:
                    logger.debug(f"ThreatFox indicator disqualified: {ind.normalized_value} ({reason})")

            records_eligible = len(eligible_indicators)
            eligibility_rejected = records_parsed - records_eligible
            records_rejected = parsing_rejected + eligibility_rejected

            # Atomic database persistence tracking new vs duplicate updates
            inserted, duplicates = self.db.save_indicators_batch_with_stats(
                eligible_indicators,
                is_public=True,
                provider_id=provider_id,
            )
            records_inserted = inserted
            records_duplicates = duplicates

            final_count = self.db.count_indicators(public_only=True)
            logger.info(
                f"Ingestion Quality Report [threatfox]: reachable={api_reachable}, auth={auth_successful}, "
                f"received={records_received}, parsed={records_parsed}, eligible={records_eligible}, "
                f"duplicates_skipped={records_duplicates}, inserted={records_inserted}, "
                f"rejected={records_rejected}, final_public_corpus={final_count}"
            )

            sync_telemetry = {
                "api_reachable": api_reachable,
                "auth_successful": auth_successful,
                "records_received": records_received,
                "records_parsed": records_parsed,
                "records_eligible": records_eligible,
                "records_duplicates": records_duplicates,
                "records_inserted": records_inserted,
                "records_rejected": records_rejected,
                "start_time": start_time.isoformat(),
                "completed_time": utc_now().isoformat(),
                "error": None,
            }

            next_run = utc_now() + timedelta(hours=prov.update_interval_hours if prov else 6)
            self.db.update_feed_sync_status(
                provider_id=provider_id,
                provider_name=name,
                status="success",
                indicators_added=records_inserted,
                next_run=next_run,
                api_reachable=api_reachable,
                auth_successful=auth_successful,
                records_received=records_received,
                records_parsed=records_parsed,
                records_eligible=records_eligible,
                records_duplicates=records_duplicates,
                records_inserted=records_inserted,
                records_rejected=records_rejected,
                sync_telemetry=sync_telemetry,
            )
            logger.info(f"ThreatFox sync completed successfully: {records_inserted} indicators committed.")
            return records_inserted
        except Exception as e:
            error_msg = f"ThreatFox synchronization error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            err_lower = str(e).lower()
            is_connection_error = (
                "connection" in err_lower
                or "timeout" in err_lower
                or "unreachable" in err_lower
                or "failed to establish" in err_lower
                or "max retries exceeded" in err_lower
            )
            api_reachable = not is_connection_error
            auth_successful = False

            sync_telemetry = {
                "api_reachable": api_reachable,
                "auth_successful": auth_successful,
                "records_received": records_received,
                "records_parsed": records_parsed,
                "records_eligible": records_eligible,
                "records_duplicates": records_duplicates,
                "records_inserted": records_inserted,
                "records_rejected": records_rejected,
                "start_time": start_time.isoformat(),
                "completed_time": utc_now().isoformat(),
                "error": error_msg,
            }

            self.db.update_feed_sync_status(
                provider_id=provider_id,
                provider_name=name,
                status="failed",
                indicators_added=0,
                error_message=error_msg,
                api_reachable=api_reachable,
                auth_successful=auth_successful,
                records_received=records_received,
                records_parsed=records_parsed,
                records_eligible=records_eligible,
                records_duplicates=records_duplicates,
                records_inserted=0,
                records_rejected=records_rejected,
                sync_telemetry=sync_telemetry,
            )
            return 0

    def sync_urlhaus(self, mock_payload: dict[str, Any] | None = None) -> int:
        """Execute incremental URLhaus feed synchronization."""
        provider_id = "urlhaus"
        prov = provider_registry.get_provider(provider_id)
        name = prov.name if prov else "abuse.ch URLhaus"

        # Reload configuration to capture runtime .env updates
        config.reload_env()
        self.urlhaus_collector.api_key = config.get_urlhaus_api_key()

        logger.info(f"Starting sync cycle for provider: {name}")
        self.db.update_feed_sync_status(provider_id=provider_id, provider_name=name, status="running")

        start_time = utc_now()
        api_reachable = False
        auth_successful = False
        records_received = 0
        records_parsed = 0
        records_eligible = 0
        records_duplicates = 0
        records_inserted = 0
        records_rejected = 0

        try:
            raw_items = self.urlhaus_collector.fetch_recent_urls(mock_payload=mock_payload)
            api_reachable = True
            auth_successful = True
            records_received = len(raw_items)
            indicators, rel_specs = self.urlhaus_collector.parse_records_with_relationships(raw_items)
            records_parsed = len(indicators)
            parsing_rejected = max(0, records_received - records_parsed)

            # Persist source provenance
            self.db.save_source(
                name="abuse.ch URLhaus",
                reference="https://urlhaus.abuse.ch/api/",
                default_reliability=0.80,
            )

            # Filter for public eligibility
            eligible_indicators = []
            for ind in indicators:
                is_eligible, reason = is_indicator_eligible_for_public_corpus(ind)
                if is_eligible:
                    eligible_indicators.append(ind)
                else:
                    logger.debug(f"URLhaus indicator disqualified: {ind.normalized_value} ({reason})")

            records_eligible = len(eligible_indicators)
            eligibility_rejected = records_parsed - records_eligible
            records_rejected = parsing_rejected + eligibility_rejected

            # Atomic database persistence tracking new vs duplicate updates
            inserted, duplicates = self.db.save_indicators_batch_with_stats(
                eligible_indicators,
                is_public=True,
                provider_id=provider_id,
            )
            records_inserted = inserted
            records_duplicates = duplicates

            # Persist relationships for successfully saved indicators
            rels_saved = 0
            for spec in rel_specs:
                src_ind = self.db.get_indicator_by_value(spec["source_value"], public_only=True)
                tgt_ind = self.db.get_indicator_by_value(spec["target_value"], public_only=True)
                if src_ind and src_ind.id and tgt_ind and tgt_ind.id:
                    self.db.save_relationship(
                        source_id=src_ind.id,
                        target_id=tgt_ind.id,
                        relationship_type=spec["relationship_type"],
                        association_class=spec.get("association_class", "DIRECT_EVIDENCE"),
                        description=spec.get("description"),
                        source_ref=spec.get("source_ref"),
                        confidence=spec.get("confidence", 80.0),
                        is_public=True,
                        provider_id=provider_id,
                    )
                    rels_saved += 1

            final_count = self.db.count_indicators(public_only=True)
            logger.info(
                f"Ingestion Quality Report [urlhaus]: reachable={api_reachable}, auth={auth_successful}, "
                f"received={records_received}, parsed={records_parsed}, eligible={records_eligible}, "
                f"duplicates_skipped={records_duplicates}, inserted={records_inserted}, "
                f"rejected={records_rejected}, relationships_persisted={rels_saved}, final_public_corpus={final_count}"
            )

            sync_telemetry = {
                "api_reachable": api_reachable,
                "auth_successful": auth_successful,
                "records_received": records_received,
                "records_parsed": records_parsed,
                "records_eligible": records_eligible,
                "records_duplicates": records_duplicates,
                "records_inserted": records_inserted,
                "records_rejected": records_rejected,
                "relationships_persisted": rels_saved,
                "start_time": start_time.isoformat(),
                "completed_time": utc_now().isoformat(),
                "error": None,
            }

            next_run = utc_now() + timedelta(hours=prov.update_interval_hours if prov else 4)
            self.db.update_feed_sync_status(
                provider_id=provider_id,
                provider_name=name,
                status="success",
                indicators_added=records_inserted,
                next_run=next_run,
                api_reachable=api_reachable,
                auth_successful=auth_successful,
                records_received=records_received,
                records_parsed=records_parsed,
                records_eligible=records_eligible,
                records_duplicates=records_duplicates,
                records_inserted=records_inserted,
                records_rejected=records_rejected,
                sync_telemetry=sync_telemetry,
            )
            logger.info(f"URLhaus sync completed successfully: {records_inserted} indicators committed.")
            return records_inserted
        except Exception as e:
            error_msg = f"URLhaus synchronization error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            err_lower = str(e).lower()
            is_connection_error = (
                "connection" in err_lower
                or "timeout" in err_lower
                or "unreachable" in err_lower
                or "failed to establish" in err_lower
                or "max retries exceeded" in err_lower
            )
            api_reachable = not is_connection_error
            auth_successful = False

            sync_telemetry = {
                "api_reachable": api_reachable,
                "auth_successful": auth_successful,
                "records_received": records_received,
                "records_parsed": records_parsed,
                "records_eligible": records_eligible,
                "records_duplicates": records_duplicates,
                "records_inserted": records_inserted,
                "records_rejected": records_rejected,
                "start_time": start_time.isoformat(),
                "completed_time": utc_now().isoformat(),
                "error": error_msg,
            }

            self.db.update_feed_sync_status(
                provider_id=provider_id,
                provider_name=name,
                status="failed",
                indicators_added=0,
                error_message=error_msg,
                api_reachable=api_reachable,
                auth_successful=auth_successful,
                records_received=records_received,
                records_parsed=records_parsed,
                records_eligible=records_eligible,
                records_duplicates=records_duplicates,
                records_inserted=0,
                records_rejected=records_rejected,
                sync_telemetry=sync_telemetry,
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


def run_scheduler_loop(
    poll_interval_seconds: int = 60,
    stop_event: threading.Event | None = None,
    worker: ThreatFeedIngestionWorker | None = None,
) -> None:
    """
    Persistent daemon loop for background threat intelligence ingestion.
    Monitors synchronization schedules, executes incremental feed pulls,
    applies exponential backoff on transient network/API failures,
    and cleanly handles graceful shutdown.
    """
    import signal

    active_worker = worker or ThreatFeedIngestionWorker()
    event = stop_event or threading.Event()

    def handle_signal(sig: int, frame: Any) -> None:
        logger.info(f"Received shutdown signal ({sig}). Terminating ingestion worker gracefully...")
        event.set()

    # Register signal handlers if in main thread
    try:
        signal.signal(signal.SIGINT, handle_signal)
        signal.signal(signal.SIGTERM, handle_signal)
    except (ValueError, AttributeError):
        pass

    logger.info(
        f"IntelGraph Ingestion Scheduler started (poll interval: {poll_interval_seconds}s, "
        f"ThreatFox enabled: {config.threatfox_enabled}, URLhaus enabled: {config.urlhaus_enabled})"
    )

    backoff_seconds = config.sync_retry_backoff_seconds
    max_backoff = 300.0

    while not event.is_set():
        try:
            results = active_worker.run_all_due_syncs()
            if results:
                logger.info(f"Scheduled sync cycle executed: {results}")
            backoff_seconds = config.sync_retry_backoff_seconds
        except Exception as e:
            logger.error(f"Error in scheduler execution loop: {e}. Backing off for {backoff_seconds:.1f}s.")
            event.wait(timeout=backoff_seconds)
            backoff_seconds = min(backoff_seconds * 2.0, max_backoff)
            continue

        event.wait(timeout=poll_interval_seconds)

    logger.info("IntelGraph Ingestion Scheduler stopped.")


# Global worker instance
feed_worker = ThreatFeedIngestionWorker()
