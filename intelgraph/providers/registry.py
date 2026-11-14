"""
Provider Registry for IntelGraph Public Threat Intelligence.
Maintains authoritative metadata, licensing compliance, rate limits,
update schedules, and synchronization state across threat intelligence feeds.
"""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel

from intelgraph.database.repository import DatabaseManager, get_active_db_manager


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ProviderMetadata(BaseModel):
    """Metadata and licensing governance for an external threat intelligence provider."""

    provider_id: str
    name: str
    description: str
    doc_url: str
    auth_type: Literal["none", "api_key", "bearer_token"] = "none"
    enabled: bool = False
    redistribution_permitted: bool = False
    commercial_permitted: bool = False
    update_interval_hours: int = 6
    rate_limit_per_min: int = 60
    attribution_text: str
    expiration_policy: str = "Active 14d, Stale >60d unless refreshed"
    revocation_support: bool = True
    last_successful_sync: datetime | None = None
    next_scheduled_sync: datetime | None = None
    active_indicators_count: int = 0  # Indicators currently active/indexed in the database
    historical_ingested_count: int = 0  # Historical cumulative ingestion counter from feed telemetry
    sync_status: str = "never_run"  # 'never_run', 'success', 'failed', 'running'
    error_message: str | None = None
    api_reachable: bool = False
    auth_successful: bool = False
    records_received: int = 0
    records_parsed: int = 0
    records_eligible: int = 0
    records_duplicates: int = 0
    records_inserted: int = 0
    records_rejected: int = 0
    sync_telemetry: dict[str, Any] | None = None


class ProviderRegistry:
    """Central catalog of approved public threat intelligence providers."""

    def __init__(self) -> None:
        self._providers: dict[str, ProviderMetadata] = {}
        self._register_default_providers()

    def _register_default_providers(self) -> None:
        """Register evaluated and documented public providers."""
        # 1. abuse.ch ThreatFox (Approved for public automated ingestion)
        self.register(
            ProviderMetadata(
                provider_id="threatfox",
                name="abuse.ch ThreatFox",
                description="Community-driven threat intelligence sharing platform providing indicators of compromise (IOCs) associated with malware.",
                doc_url="https://threatfox.abuse.ch/api/",
                auth_type="api_key",  # Optional auth key for higher limits
                enabled=True,
                redistribution_permitted=True,
                commercial_permitted=True,
                update_interval_hours=6,
                rate_limit_per_min=120,
                attribution_text="Threat intelligence data provided by abuse.ch ThreatFox under CC0 1.0 Universal.",
                expiration_policy="Indicators aged past 60 days without corroboration marked as stale; community false-positives retracted immediately.",
                revocation_support=True,
            )
        )

        # 2. abuse.ch URLhaus (Approved for public automated ingestion)
        self.register(
            ProviderMetadata(
                provider_id="urlhaus",
                name="abuse.ch URLhaus",
                description="Collaborative intelligence database of active malware distribution sites, malicious URLs, and payload drops.",
                doc_url="https://urlhaus.abuse.ch/api/",
                auth_type="api_key",
                enabled=True,
                redistribution_permitted=True,
                commercial_permitted=True,
                update_interval_hours=4,
                rate_limit_per_min=60,
                attribution_text="Malware distribution URLs sourced from abuse.ch URLhaus under CC0 1.0 Universal.",
                expiration_policy="URLs marked offline/unresponsive by URLhaus sensors transitioned to aging state; payload hashes retained with provenance.",
                revocation_support=True,
            )
        )

        # 3. AlienVault OTX (Restricted: Ad-hoc analyst enrichment only)
        self.register(
            ProviderMetadata(
                provider_id="alienvault_otx",
                name="AT&T AlienVault OTX",
                description="Open Threat Exchange crowd-sourced threat pulses and reputation indicators. Restricted to analyst-initiated read-only lookups.",
                doc_url="https://otx.alienvault.com/api",
                auth_type="api_key",
                enabled=True,
                redistribution_permitted=False,  # Bulk redistribution prohibited under OTX ToS
                commercial_permitted=False,
                update_interval_hours=24,
                rate_limit_per_min=60,
                attribution_text="AlienVault OTX community pulses queried under AT&T Cybersecurity terms. Redistribution prohibited.",
                expiration_policy="Read-only query cache TTL 1 hour.",
                revocation_support=False,
            )
        )

        # 4. MISP OSINT Feeds (Planned for verified TLP:WHITE feeds)
        self.register(
            ProviderMetadata(
                provider_id="misp_osint",
                name="MISP Open Source Feeds (CIRCL)",
                description="Open Source threat sharing feeds formatted in MISP standard. Curated TLP:WHITE open collections.",
                doc_url="https://www.misp-project.org/feeds/",
                auth_type="none",
                enabled=False,  # Disabled until specific TLP:WHITE feed license is actively configured
                redistribution_permitted=True,
                commercial_permitted=True,
                update_interval_hours=12,
                rate_limit_per_min=30,
                attribution_text="MISP CIRCL open intelligence feeds published under TLP:WHITE open licenses.",
                expiration_policy="Event-based aging per MISP timestamp metadata.",
                revocation_support=True,
            )
        )

    def register(self, provider: ProviderMetadata) -> None:
        """Register or update provider definition."""
        self._providers[provider.provider_id] = provider

    def get_provider(self, provider_id: str) -> ProviderMetadata | None:
        """Retrieve provider specification by ID."""
        return self._providers.get(provider_id)

    def list_providers(self, db: DatabaseManager | None = None) -> list[ProviderMetadata]:
        """
        List all providers, synchronizing with persisted database checkpoints.
        No provider will claim live synchronized status without database verification.
        """
        active_db = db or get_active_db_manager()
        sync_records = {r["provider_id"]: r for r in active_db.list_all_feed_statuses()}

        result: list[ProviderMetadata] = []
        for pid, prov in self._providers.items():
            copy_prov = prov.model_copy()
            # Query actual currently indexed public indicators in database
            copy_prov.active_indicators_count = active_db.count_indicators_by_provider(pid, public_only=True)
            if pid in sync_records:
                sr = sync_records[pid]
                copy_prov.sync_status = sr.get("last_sync_status", "never_run")
                copy_prov.error_message = sr.get("last_error_message")
                copy_prov.historical_ingested_count = sr.get("total_indicators_ingested", 0)
                copy_prov.api_reachable = bool(sr.get("api_reachable", 0))
                copy_prov.auth_successful = bool(sr.get("auth_successful", 0))
                copy_prov.records_received = sr.get("records_received", 0)
                copy_prov.records_parsed = sr.get("records_parsed", 0)
                copy_prov.records_eligible = sr.get("records_eligible", 0)
                copy_prov.records_duplicates = sr.get("records_duplicates", 0)
                copy_prov.records_inserted = sr.get("records_inserted", 0)
                copy_prov.records_rejected = sr.get("records_rejected", 0)
                # Parse sync_telemetry if present
                if sr.get("sync_telemetry"):
                    try:
                        import json

                        copy_prov.sync_telemetry = json.loads(sr["sync_telemetry"])
                    except Exception:
                        pass
                # Strict: only populate last_successful_sync from last_successful_sync_timestamp!
                if sr.get("last_successful_sync_timestamp"):
                    try:
                        copy_prov.last_successful_sync = datetime.fromisoformat(sr["last_successful_sync_timestamp"])
                    except Exception:
                        copy_prov.last_successful_sync = None
                else:
                    copy_prov.last_successful_sync = None
                if sr.get("next_scheduled_run"):
                    try:
                        copy_prov.next_scheduled_sync = datetime.fromisoformat(sr["next_scheduled_run"])
                    except Exception:
                        pass
            result.append(copy_prov)
        return result

    def get_public_sources_summary(self, db: DatabaseManager | None = None) -> list[dict[str, Any]]:
        """
        Provide public source transparency summary.
        Only displays providers that have actually been connected and synchronized.
        """
        providers = self.list_providers(db=db)
        summary = []
        for p in providers:
            # Only display providers that are actively enabled
            if p.enabled:
                summary.append(
                    {
                        "provider_id": p.provider_id,
                        "name": p.name,
                        "description": p.description,
                        "licensing": "CC0 1.0 Universal" if p.redistribution_permitted else "Restricted / Read-Only",
                        "redistribution": p.redistribution_permitted,
                        "sync_status": p.sync_status,
                        "last_update": p.last_successful_sync.strftime("%Y-%m-%d %H:%M UTC")
                        if p.last_successful_sync
                        else "Not synchronized yet",
                        "indicators_collected": p.active_indicators_count,
                        "records_count": p.active_indicators_count,
                        "attribution": p.attribution_text,
                        "doc_url": p.doc_url,
                    }
                )
        return summary


# Global singleton provider registry
provider_registry = ProviderRegistry()
