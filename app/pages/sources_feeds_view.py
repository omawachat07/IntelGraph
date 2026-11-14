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
from intelgraph.config import config
from intelgraph.database.repository import get_active_db_manager
from intelgraph.providers.registry import provider_registry


def get_public_provider_status(
    sync_status: str,
    count: int,
    last_sync: datetime | None,
    api_reachable: bool = False,
    auth_successful: bool = False,
    error_message: str | None = None,
) -> tuple[str, str, str]:
    """
    Calculate public provider status, badge class, and status note.
    Strictly distinguishes:
      - Active & Populated (when records > 0)
      - Synced (0 Public Records) (when sync succeeded upstream but 0 eligible public records qualified)
      - Auth Key Required (HTTP 401)
      - Access Forbidden (HTTP 403)
      - Rate Limited (HTTP 429)
      - Upstream Server Error (HTTP 5xx)
      - Response Parse Error
      - Unreachable / Network Failure
      - Sync Failed (generic error)
      - No data received yet (never run / unverified)
    """
    s = (sync_status or "never_run").lower()
    err = (error_message or "").lower()

    if count > 0:
        if s in ("running", "syncing"):
            return "Updating", "ig-badge-domain", "Intelligence updates in progress."
        elif s in ("failed", "error"):
            return (
                "Degraded (Cached Available)",
                "ig-badge-aging",
                f"Latest update failed, serving {count:,} cached records.",
            )
        else:
            return "Active & Populated", "ig-badge-active", f"{count:,} verified public records indexed."
    else:
        if s in ("running", "syncing"):
            return "Updating", "ig-badge-domain", "Initial feed synchronization in progress."
        elif s in ("failed", "error"):
            if not err:
                return "No data received yet", "ig-badge-stale", "No verified public records received yet."
            elif "403" in err or "forbidden" in err:
                return (
                    "Access Forbidden (HTTP 403)",
                    "ig-badge-stale",
                    "Upstream access forbidden. Verify account permissions at auth.abuse.ch.",
                )
            elif "401" in err or "key required" in err or "unauthorized" in err:
                return (
                    "Auth Key Required (HTTP 401)",
                    "ig-badge-stale",
                    "Authentication key required. Register free at auth.abuse.ch.",
                )
            elif "429" in err or "rate limit" in err:
                return "Rate Limited (HTTP 429)", "ig-badge-aging", "Upstream API rate limit reached. Backing off."
            elif any(f"http {c}" in err or f"status {c}" in err for c in range(500, 600)) or "server error" in err:
                return (
                    "Upstream Server Error (HTTP 5xx)",
                    "ig-badge-stale",
                    "Upstream provider returned a server error. Server temporarily unavailable.",
                )
            elif "json" in err or "schema" in err or "malformed" in err:
                return (
                    "Response Parse Error",
                    "ig-badge-stale",
                    "Upstream provider returned malformed or unexpected data schema.",
                )
            elif not api_reachable or "connection" in err or "timeout" in err or "unreachable" in err:
                return (
                    "Unreachable",
                    "ig-badge-stale",
                    "Upstream endpoint could not be reached (connection failure / timeout).",
                )
            else:
                return (
                    "Sync Failed",
                    "ig-badge-stale",
                    f"Synchronization failed: {error_message}",
                )
        elif s in ("success", "completed", "ok"):
            return (
                "Synced (0 Public Records)",
                "ig-badge-hash",
                "Sync succeeded upstream, but 0 eligible public records were received/qualified.",
            )
        else:
            return "No data received yet", "ig-badge-stale", "No synchronization cycle has been run yet."


def render_provider_card(prov: Any) -> None:
    """Render a single standardized provider specification card."""
    status_text, status_cls, status_note = get_public_provider_status(
        prov.sync_status,
        prov.active_indicators_count,
        prov.last_successful_sync,
        api_reachable=getattr(prov, "api_reachable", False),
        auth_successful=getattr(prov, "auth_successful", False),
        error_message=prov.error_message,
    )

    redist_badge = (
        '<span class="ig-badge ig-badge-active">Redistribution Permitted (CC0)</span>'
        if prov.redistribution_permitted
        else '<span class="ig-badge ig-badge-stale">Restricted (Read-Only)</span>'
    )

    sync_display = (
        prov.last_successful_sync.strftime("%Y-%m-%d %H:%M UTC")
        if prov.last_successful_sync
        else "No successful sync yet"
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

        p1, p2, p3, p4 = st.columns(4)
        with p1:
            st.markdown(f"**Availability Status:** {status_text}")
            st.caption(status_note)
        with p2:
            st.markdown(f"**Last Data Ingest:** {sync_display}")
            st.caption("Latest verified upstream ingest")
        with p3:
            st.markdown(f"**Indexed in Database:** {prov.active_indicators_count:,}")
            st.caption("Verified public records in DB")
        with p4:
            st.markdown(f"**Historical Telemetry:** {getattr(prov, 'historical_ingested_count', 0):,}")
            st.caption("Cumulative sync counter")

        # Telemetry detail row if sync has been attempted
        has_telemetry = (
            getattr(prov, "records_received", 0) > 0
            or getattr(prov, "api_reachable", False)
            or prov.sync_status != "never_run"
        )
        if has_telemetry:
            r_rec = getattr(prov, "records_received", 0)
            r_pars = getattr(prov, "records_parsed", 0)
            r_elig = getattr(prov, "records_eligible", 0)
            r_dups = getattr(prov, "records_duplicates", 0)
            r_ins = getattr(prov, "records_inserted", 0)
            r_rej = getattr(prov, "records_rejected", 0)
            # API Probe Reachability
            if prov.sync_status == "never_run":
                api_reach_str = "Not Checked"
            elif getattr(prov, "api_reachable", False):
                api_reach_str = "Reachable"
            else:
                api_reach_str = "Unreachable"

            # Auth State:
            # - Display Unknown / Not Verified before an authentication attempt
            # - Display Authentication Failed only when there is evidence of an authentication failure
            # - Distinguish HTTP 401, HTTP 403, HTTP 429
            p_err = (prov.error_message or "").lower()
            if prov.sync_status == "never_run":
                auth_str = "Unknown / Not Verified"
                auth_color = "#9BA3B8"
            elif getattr(prov, "auth_successful", False):
                auth_str = "Authenticated"
                auth_color = "#00E5A3"
            elif "403" in p_err or "forbidden" in p_err:
                auth_str = "Forbidden (403)"
                auth_color = "#EF4444"
            elif "401" in p_err or "key required" in p_err or "unauthorized" in p_err:
                auth_str = "Key Required (401)"
                auth_color = "#EF4444"
            elif "429" in p_err or "rate limit" in p_err:
                auth_str = "Rate Limited (429)"
                auth_color = "#E5A83B"
            elif not getattr(prov, "api_reachable", False):
                auth_str = "Unreachable (No Probe)"
                auth_color = "#9BA3B8"
            elif prov.sync_status == "failed":
                auth_str = "Auth / Request Failed"
                auth_color = "#EF4444"
            else:
                auth_str = "Unknown / Not Verified"
                auth_color = "#9BA3B8"

            st.markdown(
                f"""
                <div style="margin-top: 10px; padding: 10px 14px; background: #0E1118; border-radius: 6px; border: 1px solid #1E2333; font-size: 0.78rem;">
                    <div style="font-weight: 600; color: #9BA3B8; margin-bottom: 6px; text-transform: uppercase; font-size: 0.72rem; letter-spacing: 0.05em;">
                        Sync Telemetry &amp; Ingestion Quality
                    </div>
                    <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; color: #D1D5DB;">
                        <div>API Probe: <b style="color: #F0F3FA;">{api_reach_str}</b></div>
                        <div>Auth State: <b style="color: {auth_color};">{auth_str}</b></div>
                        <div>Records Received: <b style="color: #F0F3FA;">{r_rec:,}</b></div>
                        <div>Records Parsed: <b style="color: #F0F3FA;">{r_pars:,}</b></div>
                        <div>Eligible Indicators: <b style="color: #00E5A3;">{r_elig:,}</b></div>
                        <div>Duplicates Handled: <b style="color: #38BDF8;">{r_dups:,}</b></div>
                        <div>Records Committed: <b style="color: #00E5A3;">{r_ins:,}</b></div>
                        <div>Rejected / Disqualified: <b style="color: #EF4444;">{r_rej:,}</b></div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        if prov.error_message and prov.sync_status == "failed":
            st.markdown(
                f"""
                <div style="margin-top: 8px; padding: 10px 14px; background: rgba(239, 68, 68, 0.08); border-left: 3px solid #EF4444; border-radius: 4px; font-size: 0.80rem; color: #FCA5A5; line-height: 1.5;">
                    <div style="font-weight: 600; margin-bottom: 2px;">Provider Diagnostics:</div>
                    {prov.error_message}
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

    total_public_indicators = db.count_indicators(public_only=True)
    cataloged_count = len(providers)
    reachable_count = sum(
        1 for p in providers if getattr(p, "api_reachable", False) or p.provider_id == "alienvault_otx"
    )
    authenticated_count = sum(
        1
        for p in providers
        if getattr(p, "auth_successful", False) or (p.provider_id == "alienvault_otx" and config.otx_api_key)
    )
    supplying_data_count = sum(1 for p in providers if p.active_indicators_count > 0)

    # Overview Cards
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card(
            title="Cataloged Feeds",
            value=str(cataloged_count),
            subtitle="Configured threat providers",
            badge_text="Catalog",
            badge_class="ig-badge-domain",
        )
    with c2:
        if authenticated_count > 0:
            auth_badge_text = "Auth Verified"
            auth_badge_cls = "ig-badge-active"
        elif any(
            "403" in (p.error_message or "").lower() or "forbidden" in (p.error_message or "").lower()
            for p in providers
        ):
            auth_badge_text = "Access Forbidden (403)"
            auth_badge_cls = "ig-badge-stale"
        elif any(
            "401" in (p.error_message or "").lower() or "unauthorized" in (p.error_message or "").lower()
            for p in providers
        ):
            auth_badge_text = "Key Required (401)"
            auth_badge_cls = "ig-badge-stale"
        else:
            auth_badge_text = "Auth Required"
            auth_badge_cls = "ig-badge-stale"

        render_metric_card(
            title="API & Auth Reachability",
            value=f"{authenticated_count} / {cataloged_count}",
            subtitle=f"{reachable_count} of {cataloged_count} endpoints reachable",
            badge_text=auth_badge_text,
            badge_class=auth_badge_cls,
        )
    with c3:
        render_metric_card(
            title="Feeds Supplying Data",
            value=f"{supplying_data_count} Feeds",
            subtitle=f"{supplying_data_count} of {cataloged_count} providers populated",
            badge_text="Active Feeds" if supplying_data_count > 0 else "0 Populated",
            badge_class="ig-badge-active" if supplying_data_count > 0 else "ig-badge-stale",
        )
    with c4:
        render_metric_card(
            title="Genuine Public Corpus",
            value=f"{total_public_indicators:,}",
            subtitle="Verified indicators in database",
            badge_text="Indexed Corpus",
            badge_class="ig-badge-active" if total_public_indicators > 0 else "ig-badge-stale",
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
            tf_error = str(tf_status.get("last_error_message") or tf_status.get("error_message") or "")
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
                    sync_st = tf_new_status.get("last_sync_status") or tf_new_status.get("sync_status")
                    if sync_st == "failed":
                        actual_err = tf_new_status.get("last_error_message") or "Provider synchronization failed."
                        st.error(f"ThreatFox sync failed: {actual_err}")
                    else:
                        st.info("ThreatFox: Synchronization successful (0 new records received).")
                st.rerun()
            if "403" in tf_error.lower() or "forbidden" in tf_error.lower():
                st.caption("⚠ Access forbidden (HTTP 403) — verify permissions at auth.abuse.ch")
            elif "401" in tf_error.lower() or "key required" in tf_error.lower() or "unauthorized" in tf_error.lower():
                st.caption("⚠ API key required (HTTP 401) — register free at auth.abuse.ch")
            elif tf_error:
                st.caption(f"⚠ Latest sync notice: {tf_error[:65]}...")

        with col_uh:
            uh_status = db.get_feed_sync_status("urlhaus") or {}
            uh_error = str(uh_status.get("last_error_message") or uh_status.get("error_message") or "")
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
                    sync_st = uh_new_status.get("last_sync_status") or uh_new_status.get("sync_status")
                    if sync_st == "failed":
                        actual_err = uh_new_status.get("last_error_message") or "Provider synchronization failed."
                        st.error(f"URLhaus sync failed: {actual_err}")
                    else:
                        st.info("URLhaus: Synchronization successful (0 new records received).")
                st.rerun()
            if "403" in uh_error.lower() or "forbidden" in uh_error.lower():
                st.caption("⚠ Access forbidden (HTTP 403) — verify permissions at auth.abuse.ch")
            elif "401" in uh_error.lower() or "key required" in uh_error.lower() or "unauthorized" in uh_error.lower():
                st.caption("⚠ API key required (HTTP 401) — register free at auth.abuse.ch")
            elif uh_error:
                st.caption(f"⚠ Latest sync notice: {uh_error[:65]}...")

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
