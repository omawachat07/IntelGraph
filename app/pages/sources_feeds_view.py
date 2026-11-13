"""
Sources & Feeds Registry Page - IntelGraph Threat Intelligence & Infrastructure Explorer (M10.3 Premium UI Edition).
Presents verified provider specifications, licensing compliance, source attribution,
and public intelligence availability without exposing internal system operations or credentials.
"""

from datetime import datetime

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

    # Provider Specifications & Public Availability
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.15rem; color: #F0F3FA;'>Registered Intelligence Providers</h3>",
        unsafe_allow_html=True,
    )

    for prov in providers:
        with st.container(border=True, key=f"prov-card-{prov.provider_id}"):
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

            st.markdown(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; margin-bottom: 10px; gap: 8px;">
                    <div>
                        <div style="font-size: 1.20rem; font-weight: 700; color: #F0F3FA;">{prov.name}</div>
                        <div style="font-size: 0.86rem; color: #9BA3B8; margin-top: 2px;">{prov.description}</div>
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

            st.markdown(
                f"""
                <div style="margin-top: 12px; padding: 12px 14px; background: #13161F; border-radius: 6px; border: 1px solid #252B3D; font-size: 0.82rem; color: #9BA3B8; line-height: 1.5;">
                    <div><strong>Source Attribution:</strong> {prov.attribution_text}</div>
                    <div style="margin-top: 4px;"><strong>Public Documentation:</strong> <a href="{prov.doc_url}" target="_blank" style="color: #00E5A3; text-decoration: none;">{prov.doc_url}</a></div>
                </div>
                """,
                unsafe_allow_html=True,
            )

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
