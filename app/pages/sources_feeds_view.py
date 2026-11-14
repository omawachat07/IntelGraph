"""
Sources & Feeds Registry Page - IntelGraph Threat Intelligence & Infrastructure Explorer (M11 Multi-Tier Edition).
Presents verified provider specifications, licensing compliance, source attribution,
and public intelligence availability, clearly separating:
1. Authorized Public Ingestion Sources (abuse.ch ThreatFox, abuse.ch URLhaus - CC0 1.0)
2. On-Demand OSINT Enrichment (AlienVault OTX - Restricted Read-Only)
3. Reserved / Curated Feeds (MISP Open Source - Disabled pending verified feed license)
"""

from datetime import datetime
from typing import Any

import streamlit as st

from app.components.ui_cards import render_metric_card
from intelgraph.database.repository import get_active_db_manager
from intelgraph.providers.registry import provider_registry


def get_public_provider_status(sync_status: str, count: int, last_sync: datetime | None) -> tuple[str, str, str]:
    """
    Calculate understandable public provider status, badge class, and status note.
    Clear statuses:
      - Available
      - Updating
      - Temporarily unavailable
      - No data received yet
      - Freshness unknown
    """
    s = (sync_status or "never_run").lower()
    if count > 0:
        if s in ("running", "syncing"):
            return "Updating", "ig-badge-domain", "Intelligence updates in progress."
        elif s in ("failed", "error"):
            return "Temporarily unavailable", "ig-badge-aging", "Feed connection temporarily delayed."
        else:
            return "Available", "ig-badge-active", "Intelligence active and available."
    else:
        if s in ("running", "syncing"):
            return "Updating", "ig-badge-domain", "Initial synchronization in progress."
        elif s in ("failed", "error", "never_run"):
            return "No data received yet", "ig-badge-stale", "No verified public records received yet."
        elif s in ("success", "completed", "ok") and last_sync:
            return "Available", "ig-badge-active", "Intelligence active and available."
        else:
            return "Freshness unknown", "ig-badge-hash", "Freshness currently unconfirmed."


def render_provider_card(prov: Any) -> None:
    """Render a single standardized provider specification card."""
    status_text, status_cls, status_note = get_public_provider_status(
        prov.sync_status, prov.active_indicators_count, prov.last_successful_sync
    )

    redist_badge = (
        '<span class="ig-badge ig-badge-active">Redistribution Permitted (CC0)</span>'
        if prov.redistribution_permitted
        else '<span class="ig-badge ig-badge-stale">Restricted (Read-Only)</span>'
    )

    sync_display = (
        prov.last_successful_sync.strftime("%Y-%m-%d %H:%M UTC")
        if prov.last_successful_sync
        else "No data received yet"
    )

    with st.container(border=True, key=f"prov-card-{prov.provider_id}"):
        st.markdown(
            f"""
            <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; margin-bottom: 10px; gap: 8px;">
                <div>
                    <div style="font-size: 1.15rem; font-weight: 700; color: #F0F3FA;">{prov.name}</div>
                    <div style="font-size: 0.85rem; color: #9BA3B8; margin-top: 2px;">{prov.description}</div>
                </div>
                <div style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap;">
                    <span class="ig-badge {status_cls}">{status_text}</span>
                    {redist_badge}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        p1, p2, p3 = st.columns(3)
        with p1:
            st.markdown(f"**Availability Status:** {status_text}")
            st.caption(status_note)
        with p2:
            st.markdown(f"**Last Data Update:** {sync_display}")
            st.caption("Latest verified upstream ingest")
        with p3:
            st.markdown(f"**Indexed Observables:** {prov.active_indicators_count:,}")
            st.caption("Verified public records")

        if prov.error_message and prov.sync_status == "failed":
            st.markdown(
                f"""
                <div style="margin-top: 8px; padding: 8px 12px; background: rgba(239, 68, 68, 0.08); border-left: 3px solid #EF4444; border-radius: 4px; font-size: 0.78rem; color: #FCA5A5;">
                    <b>Sync Diagnostic:</b> {prov.error_message}
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown(
            f"""
            <div style="margin-top: 10px; padding: 10px 14px; background: #13161F; border-radius: 6px; border: 1px solid #252B3D; font-size: 0.82rem; color: #9BA3B8; line-height: 1.5;">
                <div><strong>Source Attribution:</strong> {prov.attribution_text}</div>
                <div style="margin-top: 4px;"><strong>Public Documentation:</strong> <a href="{prov.doc_url}" target="_blank" style="color: #00E5A3; text-decoration: none;">{prov.doc_url}</a></div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def render_sources_feeds_page():
    st.markdown(
        """
    <div>
        <h2>Threat Intelligence Sources & Feeds</h2>
        <div class="ig-page-subtitle">
            Authoritative provider registry, licensing compliance, attribution requirements, and public data availability.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    providers = provider_registry.list_providers(db=db)

    total_indicators = sum(p.active_indicators_count for p in providers)
    available_providers = sum(1 for p in providers if p.active_indicators_count > 0)
    redist_count = sum(1 for p in providers if p.redistribution_permitted)

    # Overview Cards
    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card(
            title="Cataloged Providers",
            value=str(len(providers)),
            subtitle="Authoritative upstream feeds",
            badge_text="Catalog",
            badge_class="ig-badge-domain",
        )
    with c2:
        render_metric_card(
            title="Available Observables",
            value=f"{total_indicators:,}",
            subtitle=f"{available_providers} of {len(providers)} providers supplying data",
            badge_text="Available" if total_indicators > 0 else "Initializing",
            badge_class="ig-badge-active" if total_indicators > 0 else "ig-badge-stale",
        )
    with c3:
        render_metric_card(
            title="Open Redistribution",
            value=f"{redist_count} Providers",
            subtitle="Creative Commons CC0 Public Domain",
            badge_text="CC0 License",
            badge_class="ig-badge-active",
        )

    # CATEGORY 1: Authorized Public Ingestion Sources (abuse.ch)
    st.markdown(
        "<h3 style='margin: 28px 0 6px 0; font-size: 1.15rem; color: #00E5A3;'>1. Authorized Public Ingestion Sources</h3>",
        unsafe_allow_html=True,
    )
    st.caption(
        "Open threat intelligence feeds ingested into the public corpus under Creative Commons CC0 1.0 Universal terms."
    )

    public_ingest_providers = [p for p in providers if p.provider_id in ("threatfox", "urlhaus")]
    for prov in public_ingest_providers:
        render_provider_card(prov)

    # On-Demand Sync Trigger Controls for Authorized Sources
    st.markdown(
        "<h4 style='margin: 20px 0 10px 0; font-size: 1.00rem; color: #F0F3FA;'>On-Demand Feed Synchronization</h4>",
        unsafe_allow_html=True,
    )
    with st.container(border=True, key="sources-sync-card"):
        st.markdown(
            """
            <div style="font-size: 0.85rem; color: #9BA3B8; line-height: 1.55; margin-bottom: 12px;">
                Trigger an on-demand synchronization of authorized public threat feeds.
                Both providers require a free API key registered at
                <a href="https://auth.abuse.ch" target="_blank" rel="noopener noreferrer"
                   style="color: #00E5A3; text-decoration: none; font-weight: 600;">auth.abuse.ch</a>
                (ThreatFox, URLhaus, and MalwareBazaar share one unified authentication account).
                Keys are configured locally in <code>.env</code> and are never transmitted to the browser or logs.
            </div>
            """,
            unsafe_allow_html=True,
        )

        sync_running = any(
            (db.get_feed_sync_status(pid) or {}).get("sync_status") == "running" for pid in ("threatfox", "urlhaus")
        )

        col_tf, col_uh, col_spacer = st.columns([1.2, 1.2, 1.6])
        with col_tf:
            tf_status = db.get_feed_sync_status("threatfox") or {}
            tf_error = str(tf_status.get("error_message", ""))
            tf_missing_key = "401" in tf_error or "key required" in tf_error.lower()
            tf_btn_label = "Sync ThreatFox" if not sync_running else "Sync Running..."
            if st.button(tf_btn_label, disabled=sync_running, use_container_width=True, key="btn_sync_tf"):
                from intelgraph.ingestion.worker import ThreatFeedIngestionWorker

                worker = ThreatFeedIngestionWorker()
                with st.spinner("Synchronizing ThreatFox..."):
                    added = worker.sync_threatfox()
                if added > 0:
                    st.success(f"ThreatFox: {added:,} new indicators indexed.")
                else:
                    tf_new_status = db.get_feed_sync_status("threatfox") or {}
                    if tf_new_status.get("sync_status") == "failed":
                        st.error(
                            "ThreatFox sync failed: API key required (HTTP 401). Register free at https://auth.abuse.ch and configure INTELGRAPH_THREATFOX_API_KEY in .env"
                        )
                    else:
                        st.info("ThreatFox: No new indicators since last sync.")
                st.rerun()
            if tf_missing_key:
                st.caption("⚠ API key required — register free at auth.abuse.ch")

        with col_uh:
            uh_status = db.get_feed_sync_status("urlhaus") or {}
            uh_error = str(uh_status.get("error_message", ""))
            uh_missing_key = "401" in uh_error or "key required" in uh_error.lower()
            uh_btn_label = "Sync URLhaus" if not sync_running else "Sync Running..."
            if st.button(uh_btn_label, disabled=sync_running, use_container_width=True, key="btn_sync_uh"):
                from intelgraph.ingestion.worker import ThreatFeedIngestionWorker

                worker = ThreatFeedIngestionWorker()
                with st.spinner("Synchronizing URLhaus..."):
                    added = worker.sync_urlhaus()
                if added > 0:
                    st.success(f"URLhaus: {added:,} new indicators indexed.")
                else:
                    uh_new_status = db.get_feed_sync_status("urlhaus") or {}
                    if uh_new_status.get("sync_status") == "failed":
                        st.error(
                            "URLhaus sync failed: API key required (HTTP 401). Register free at https://auth.abuse.ch and configure INTELGRAPH_URLHAUS_API_KEY in .env"
                        )
                    else:
                        st.info("URLhaus: No new indicators since last sync.")
                st.rerun()
            if uh_missing_key:
                st.caption("⚠ API key required — register free at auth.abuse.ch")

    # CATEGORY 2: On-Demand OSINT Enrichment (AlienVault OTX)
    st.markdown(
        "<h3 style='margin: 28px 0 6px 0; font-size: 1.15rem; color: #38BDF8;'>2. On-Demand OSINT Enrichment</h3>",
        unsafe_allow_html=True,
    )
    st.caption(
        "External crowd-sourced threat pulses queried on demand during analyst investigation. "
        "Records remain strictly external, read-only, and are never persisted to the public database or exported in STIX bundles."
    )

    enrichment_providers = [p for p in providers if p.provider_id == "alienvault_otx"]
    for prov in enrichment_providers:
        render_provider_card(prov)

    # CATEGORY 3: Reserved / Curated Feeds (MISP)
    st.markdown(
        "<h3 style='margin: 28px 0 6px 0; font-size: 1.15rem; color: #9BA3B8;'>3. Reserved / Curated Feeds (Disabled)</h3>",
        unsafe_allow_html=True,
    )
    st.caption(
        "Open-source threat sharing feeds requiring specific organizational peering agreements or license validation prior to public indexing."
    )

    other_providers = [p for p in providers if p.provider_id not in ("threatfox", "urlhaus", "alienvault_otx")]
    for prov in other_providers:
        render_provider_card(prov)

    # Attribution & Licensing Policy
    st.markdown(
        """
        <div class="ig-callout" style="margin-top: 24px; padding: 16px; background: #161922; border-left: 3px solid #00E5A3; border-radius: 6px;">
            <div style="font-weight: 600; color: #F0F3FA; font-size: 0.90rem; margin-bottom: 4px;">
                IntelGraph Attribution & Data Integrity Standards
            </div>
            <div style="font-size: 0.84rem; color: #9BA3B8; line-height: 1.55;">
                IntelGraph does not scrape unauthorized websites or claim third-party threat data as proprietary. Every ingested observation strictly maintains verbatim source timestamps, reporting organization names, and licensing classifications.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
