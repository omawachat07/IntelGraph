"""
Sources & Feeds Registry Page - IntelGraph Threat Intelligence & Infrastructure Explorer.
Presents verified provider specifications, licensing compliance, rate limits,
update intervals, and real-time database synchronization checkpoints.
"""

import streamlit as st

from app.components.ui_cards import render_metric_card
from intelgraph.database.repository import get_active_db_manager
from intelgraph.providers.registry import provider_registry


def render_sources_feeds_page():
    st.markdown(
        """
    <div>
        <h2>Threat Intelligence Sources & Feeds</h2>
        <div class="ig-page-subtitle">
            Authoritative provider registry, licensing compliance, attribution requirements, and feed synchronization checkpoints.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    providers = provider_registry.list_providers(db=db)

    # Overview Cards
    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card(
            title="Registered Providers",
            value=str(len(providers)),
            subtitle="Cataloged intelligence feeds",
            badge_text="Catalog",
            badge_class="ig-badge-domain",
        )
    with c2:
        enabled_count = sum(1 for p in providers if p.enabled)
        render_metric_card(
            title="Active Connectors",
            value=str(enabled_count),
            subtitle="Scheduled ingestion enabled",
            badge_text="Automated",
            badge_class="ig-badge-active",
        )
    with c3:
        redist_count = sum(1 for p in providers if p.redistribution_permitted)
        render_metric_card(
            title="CC0 Public Domain",
            value=str(redist_count),
            subtitle="Redistribution permitted",
            badge_text="Open License",
            badge_class="ig-badge-domain",
        )

    # Provider Specifications & Sync Checkpoints
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.10rem; color: #F0F3FA;'>Provider Specifications & Licensing Governance</h3>",
        unsafe_allow_html=True,
    )

    for prov in providers:
        with st.container(border=True, key=f"prov-card-{prov.provider_id}"):
            s = (prov.sync_status or "never_run").lower()
            if s in ("success", "completed", "ok"):
                status_cls = "ig-badge-active"
                status_text = "SYNCHRONIZED"
            elif s in ("failed", "error"):
                status_cls = "ig-badge-stale"
                status_text = "SYNC FAILED"
            elif s in ("running", "syncing"):
                status_cls = "ig-badge-domain"
                status_text = "SYNCING"
            elif s in ("delayed", "stale"):
                status_cls = "ig-badge-aging"
                status_text = "DELAYED"
            else:
                status_cls = "ig-badge-hash"
                status_text = "NEVER RUN"

            redist_badge = (
                '<span class="ig-badge ig-badge-active">Redistribution Permitted (CC0)</span>'
                if prov.redistribution_permitted
                else '<span class="ig-badge ig-badge-stale">Restricted (Read-Only)</span>'
            )

            sync_display = (
                prov.last_successful_sync.strftime("%Y-%m-%d %H:%M UTC")
                if prov.last_successful_sync
                else "Never Synchronized"
            )

            st.markdown(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; margin-bottom: 8px;">
                    <div>
                        <div style="font-size: 1.15rem; font-weight: 700; color: #F0F3FA;">{prov.name}</div>
                        <div style="font-size: 0.84rem; color: #9BA3B8; margin-top: 2px;">{prov.description}</div>
                    </div>
                    <div style="display: flex; gap: 6px; align-items: center;">
                        <span class="ig-badge {status_cls}">{status_text}</span>
                        {redist_badge}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            p1, p2, p3, p4 = st.columns(4)
            with p1:
                st.markdown(f"**Update Interval:** Every {prov.update_interval_hours} hours")
            with p2:
                st.markdown(f"**Rate Limit:** {prov.rate_limit_per_min} req/min")
            with p3:
                st.markdown(f"**Last Sync:** {sync_display}")
            with p4:
                st.markdown(f"**Indicators Ingested:** {prov.active_indicators_count:,}")

            st.markdown(
                f"""
                <div style="margin-top: 10px; padding: 10px; background: #13161F; border-radius: 4px; border: 1px solid #252B3D; font-size: 0.80rem; color: #9BA3B8;">
                    <strong>Mandatory Attribution:</strong> {prov.attribution_text}<br>
                    <strong>Documentation:</strong> <a href="{prov.doc_url}" target="_blank" style="color: #00E5A3;">{prov.doc_url}</a>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Attribution & Licensing Policy
    st.markdown(
        """
        <div class="ig-callout" style="margin-top: 24px; padding: 16px; background: #161922; border-left: 3px solid #00E5A3; border-radius: 4px;">
            <div style="font-weight: 600; color: #F0F3FA; font-size: 0.90rem; margin-bottom: 4px;">
                IntelGraph Attribution & Data Integrity Standards
            </div>
            <div style="font-size: 0.84rem; color: #9BA3B8; line-height: 1.5;">
                IntelGraph does not scrape unauthorized websites or claim third-party threat data as proprietary. Every ingested observation strictly maintains verbatim source timestamps, reporting organization names, and licensing classifications.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
