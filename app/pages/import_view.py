"""
Data Import Center Page for IntelGraph.
Supports CSV/JSON file ingestion, pre-commit validation summaries,
rejection diagnostics, and source provenance preservation within a dark graphite research workbench aesthetic.
"""

import pandas as pd
import streamlit as st

from app.components.ui_cards import render_metric_card
from intelgraph.config import config
from intelgraph.database.repository import get_active_db_manager
from intelgraph.ingestion.parser import IngestionEngine


def render_import_page():
    st.markdown(
        """
    <div>
        <h2>Import Intelligence</h2>
        <div class="ig-page-subtitle">
            Ingest threat indicators from CSV or JSON feeds with automated RFC normalization, deduplication, and rejection logging.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    is_auth = config.auth_enabled and st.session_state.get("is_authenticated", False)
    user = st.session_state.get("authenticated_user")

    if not is_auth:
        st.markdown(
            """
            <div class="ig-callout ig-callout-review" style="margin-top: 16px;">
                <h4 style="margin: 0 0 8px 0; color: #F0F3FA; font-size: 0.95rem;">
                    Corpus Integrity & Access Control Policy
                </h4>
                <p style="margin: 0 0 8px 0; font-size: 0.85rem; color: #9BA3B8; line-height: 1.5;">
                    The public IntelGraph repository is strictly curated via scheduled ingestion workers from authoritative, legally redistributable threat providers.
                    Direct manual imports into the public intelligence corpus are disabled to protect data integrity, prevent telemetry poisoning, and ensure verifiable source provenance.
                </p>
                <p style="margin: 0; font-size: 0.82rem; color: #656D84;">
                    Personal threat intelligence imports require an authenticated corporate workspace via OIDC Single Sign-On (currently unconfigured or inactive).
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    # Authenticated Analyst Import View
    with st.container(border=True, key="import-feed-card"):
        st.subheader("Private Workspace Intelligence Import")
        st.caption(f"Authenticated as {user}. Imported indicators will be isolated to your private analyst workspace.")

        c_file, c_src = st.columns([2, 1])
        with c_file:
            uploaded_file = st.file_uploader(
                "Upload Threat Intelligence Feed",
                type=["csv", "json"],
                help="Upload a CSV with 'indicator' column or JSON containing an array of indicator objects.",
            )
        with c_src:
            source_override_input = st.text_input(
                "Reporting Source Attribution",
                value="Analyst Private Ingestion",
                help="Optional override for reporting organization or incident case reference.",
            )
            source_override = source_override_input.strip() or None

        if uploaded_file is not None:
            file_bytes = uploaded_file.getvalue()
            filename = uploaded_file.name
            engine = IngestionEngine(default_source=source_override or "Analyst Upload", is_synthetic=False)

            try:
                if filename.endswith(".csv"):
                    indicators, summary = engine.ingest_csv(file_bytes, source_override=source_override)
                else:
                    indicators, summary = engine.ingest_json(file_bytes, source_override=source_override)

                st.markdown(
                    "<h4 style='color: #F0F3FA; margin-top: 16px; font-size: 1.02rem;'>Pre-Ingestion Validation Summary</h4>",
                    unsafe_allow_html=True,
                )
                m1, m2, m3, m4 = st.columns(4)
                with m1:
                    render_metric_card("Total Records", str(summary.total_records), "Total lines in upload")
                with m2:
                    render_metric_card(
                        "Accepted",
                        str(summary.accepted_records),
                        "Passed RFC validation",
                        badge_text="Valid",
                        badge_class="ig-badge-active",
                    )
                with m3:
                    render_metric_card(
                        "Duplicates",
                        str(summary.duplicate_records),
                        "Merged with provenance",
                        badge_text="Merged",
                        badge_class="ig-badge-domain",
                    )
                with m4:
                    render_metric_card(
                        "Rejected",
                        str(summary.rejected_records),
                        "Malformed / invalid syntax",
                        badge_text="Rejected",
                        badge_class="ig-badge-stale",
                    )

                if summary.warnings:
                    st.markdown(
                        "<div class='ig-callout ig-callout-review' style='margin-top: 12px;'>", unsafe_allow_html=True
                    )
                    st.markdown(
                        f"<b>Ingestion Integrity Warnings ({len(summary.warnings)}):</b>", unsafe_allow_html=True
                    )
                    for w in summary.warnings[:10]:
                        st.markdown(
                            f"• <span style='font-size:0.80rem; font-family: IBM Plex Mono, monospace;'>{w}</span>",
                            unsafe_allow_html=True,
                        )
                    if len(summary.warnings) > 10:
                        st.caption(f"... and {len(summary.warnings) - 10} more warnings.")
                    st.markdown("</div>", unsafe_allow_html=True)

                if summary.accepted_by_type:
                    st.markdown(
                        "<p style='font-size: 0.84rem; font-weight: 600; color: #F0F3FA; margin-top: 12px;'>Accepted Indicators by Type:</p>",
                        unsafe_allow_html=True,
                    )
                    breakdown_items = [
                        f"<code class='ig-mono'>{k.upper()}</code>: <b style='color:#00E5A3;'>{v}</b>"
                        for k, v in summary.accepted_by_type.items()
                    ]
                    st.markdown(" &nbsp;|&nbsp; ".join(breakdown_items), unsafe_allow_html=True)

                if summary.rejections:
                    st.markdown(
                        "<h4 style='color: #EF4444; margin-top: 16px; font-size: 1.02rem;'>Rejected Records Diagnostics</h4>",
                        unsafe_allow_html=True,
                    )
                    rej_df = pd.DataFrame(
                        [
                            {
                                "Line": r.line_number or "-",
                                "Raw Value": r.raw_value,
                                "Provided Type": r.provided_type or "Auto-detect",
                                "Rejection Reason": r.reason,
                            }
                            for r in summary.rejections
                        ]
                    )
                    st.dataframe(rej_df, use_container_width=True, hide_index=True)

                st.info(f"Target Destination: Private Analyst Workspace ({user}). Private and isolated.")

                if st.button("Commit Accepted Indicators to Private Workspace", type="primary"):
                    saved_count = db.save_indicators_batch(
                        indicators,
                        is_public=False,
                        owner_id=user,
                    )
                    db.log_import(
                        summary,
                        filename=filename,
                        owner_id=user,
                        is_public=False,
                    )
                    st.success(
                        f"Persisted {saved_count} indicators to private workspace with complete source provenance."
                    )
                    st.rerun()

            except Exception as e:
                st.error(f"Failed to parse uploaded feed: {e}")
