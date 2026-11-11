"""
Data Import Center Page for IntelGraph.
Supports CSV/JSON file ingestion, pre-commit validation summaries,
rejection diagnostics, and source provenance preservation within a dark graphite research workbench aesthetic.
"""

import pandas as pd
import streamlit as st

from app.components.ui_cards import render_metric_card
from intelgraph.config import config
from intelgraph.correlation.seeder import seed_synthetic_relationships
from intelgraph.database.repository import get_active_db_manager
from intelgraph.ingestion.parser import IngestionEngine


def render_import_page():
    st.markdown(
        """
    <div>
        <h2>Data Import & Ingestion Center</h2>
        <div class="ig-page-subtitle">
            Ingest threat indicators from CSV or JSON feeds with automated RFC normalization, deduplication, and rejection logging.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()

    # Custom File Ingestion Panel
    with st.container(border=True, key="import-feed-card"):
        st.subheader("Ingest Threat Intelligence Feed (CSV or JSON)")
        st.caption("Upload raw intelligence feeds. Records are parsed and validated prior to database persistence.")

        c_file, c_src = st.columns([2, 1])
        with c_file:
            uploaded_file = st.file_uploader(
                "Upload Threat Intelligence Feed",
                type=["csv", "json"],
                help="Upload a CSV with 'indicator' column or JSON containing an array of indicator objects.",
            )
        with c_src:
            source_override = st.text_input(
                "Reporting Source Attribution",
                value="Analyst Upload",
                help="Name of reporting organization, team, or threat feed",
            )
            is_synthetic_feed = st.checkbox(
                "Tag as synthetic test dataset",
                value=False,
                help="Check only when importing synthetic documentation fixtures (RFC 5737/2606). Leave unchecked for authorized feeds.",
            )

        if uploaded_file is not None:
            file_bytes = uploaded_file.getvalue()
            filename = uploaded_file.name
            engine = IngestionEngine(default_source=source_override, is_synthetic=is_synthetic_feed)

            try:
                if filename.endswith(".csv"):
                    indicators, summary = engine.ingest_csv(file_bytes, source_override=source_override)
                else:
                    indicators, summary = engine.ingest_json(file_bytes, source_override=source_override)

                # Display Validation Summary Cards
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

                # Ingestion Warnings (Timestamps, parsing notes)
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

                # Accepted Records Breakdown by Type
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

                # Rejections Table if any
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

                # Explicit Confirmation Button to Persist
                if st.button("Commit Accepted Indicators to Intelligence Database", type="primary"):
                    saved_count = db.save_indicators_batch(indicators)
                    db.log_import(summary, filename=filename)
                    st.success(f"Persisted {saved_count} indicators to database with complete source provenance.")
                    st.rerun()

            except Exception as e:
                st.error(f"Failed to parse uploaded feed: {e}")

    # Manual Test Dataset Bootstrap (Optional Evaluation)
    with st.container(border=True, key="import-manual-test-card"):
        st.subheader("Manual Test Dataset Evaluation (RFC Reserved Test Data)")
        st.caption(
            "Optional evaluation fixture containing RFC 2606 test domains, RFC 5737 test IPs, and documented relationship topology."
        )

        c1, c2 = st.columns([2, 1])
        with c1:
            st.markdown(
                "<p style='color: #9BA3B8; font-size: 0.86rem; margin: 6px 0;'>"
                "Pre-packaged dataset located at <code>data/samples/threat_intel_sample.json</code>. "
                "Contains 15 mixed-type indicators, multi-source corroboration, defanged values, and explicit infrastructure links."
                "</p>",
                unsafe_allow_html=True,
            )
        with c2:
            if st.button("Load Manual Test Dataset"):
                sample_json = config.samples_dir / "threat_intel_sample.json"
                if sample_json.exists():
                    engine = IngestionEngine(default_source="Synthetic Feed", is_synthetic=True)
                    indicators, summary = engine.ingest_json(sample_json)
                    saved_count = db.save_indicators_batch(indicators)
                    db.log_import(summary, filename="threat_intel_sample.json")
                    seeded_rels = seed_synthetic_relationships(db)

                    st.success(
                        f"Successfully loaded {saved_count} test indicators and seeded {seeded_rels} relationships."
                    )
                    st.rerun()
                else:
                    st.error("Sample dataset file not found at expected path.")
