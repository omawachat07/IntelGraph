"""
Data Import Center Page for IntelGraph.
Supports CSV/JSON file ingestion, pre-commit validation summaries,
rejection diagnostics, and synthetic dataset bootstrapping within a research workbench aesthetic.
"""

from pathlib import Path
import pandas as pd
import streamlit as st

from intelgraph.config import config
from intelgraph.database.repository import db_manager
from intelgraph.ingestion.parser import IngestionEngine
from intelgraph.correlation.seeder import seed_synthetic_relationships
from app.components.ui_cards import render_metric_card


def render_import_page():
    st.markdown("""
    <div style="margin-bottom: 20px;">
        <h2 style="margin: 0; color: #282C3D; font-weight: 700; font-size: 1.5rem;">Data Import & Ingestion Center</h2>
        <p style="color: #666B7C; margin: 4px 0 0 0; font-size: 0.92rem;">
            Ingest threat indicators from CSV or JSON feeds with automated RFC normalization, deduplication, and rejection logging.
        </p>
    </div>
    """, unsafe_allow_html=True)

    # Top Option: Quick Load Synthetic Threat Intel Feed
    st.markdown('<div class="ig-card">', unsafe_allow_html=True)
    st.subheader("Synthetic Threat Intelligence Bootstrap")
    st.caption("Populate IntelGraph with realistic synthetic indicators adhering to RFC 2606 documentation domains, RFC 5737/3849 IP prefixes, and test hashes.")

    c1, c2 = st.columns([2, 1])
    with c1:
        st.markdown(
            "<p style='color: #666B7C; font-size: 0.88rem; margin: 8px 0;'>"
            "Pre-packaged dataset containing 15 mixed-type indicators, multi-source corroboration, defanged values, and explicit infrastructure links."
            "</p>",
            unsafe_allow_html=True
        )
    with c2:
        st.markdown("<div style='height: 4px;'></div>", unsafe_allow_html=True)
        if st.button("Load Synthetic Threat Dataset", type="primary"):
            sample_json = config.samples_dir / "threat_intel_sample.json"
            if sample_json.exists():
                engine = IngestionEngine(default_source="Synthetic Feed")
                indicators, summary = engine.ingest_json(sample_json)
                saved_count = db_manager.save_indicators_batch(indicators)
                db_manager.log_import(summary, filename="threat_intel_sample.json")
                seeded_rels = seed_synthetic_relationships(db_manager)

                st.success(f"Successfully loaded {saved_count} indicators and seeded {seeded_rels} relationships.")
                st.rerun()
            else:
                st.error("Sample dataset file not found at expected path.")

    st.markdown('</div>', unsafe_allow_html=True)

    # Custom File Ingestion Panel
    st.markdown('<div class="ig-card">', unsafe_allow_html=True)
    st.subheader("Ingest External Threat Feed (CSV or JSON)")

    c_file, c_src = st.columns([2, 1])
    with c_file:
        uploaded_file = st.file_uploader(
            "Upload Threat Intelligence Feed",
            type=["csv", "json"],
            help="Upload a CSV with 'indicator' column or JSON containing an array of indicator objects."
        )
    with c_src:
        source_override = st.text_input(
            "Reporting Source Attribution",
            value="Analyst Upload",
            help="Name of reporting organization, team, or threat feed"
        )

    if uploaded_file is not None:
        file_bytes = uploaded_file.getvalue()
        filename = uploaded_file.name
        engine = IngestionEngine(default_source=source_override)

        try:
            if filename.endswith(".csv"):
                indicators, summary = engine.ingest_csv(file_bytes, source_override=source_override)
            else:
                indicators, summary = engine.ingest_json(file_bytes, source_override=source_override)

            # Display Validation Summary Cards
            st.markdown("<h4 style='color: #282C3D; margin-top: 16px; font-size: 1.05rem;'>Pre-Ingestion Validation Summary</h4>", unsafe_allow_html=True)
            m1, m2, m3, m4 = st.columns(4)
            with m1:
                render_metric_card("Total Records", str(summary.total_records), "Total lines in upload")
            with m2:
                render_metric_card("Accepted", str(summary.accepted_records), "Passed RFC validation", badge_text="Valid", badge_class="ig-badge-active")
            with m3:
                render_metric_card("Duplicates", str(summary.duplicate_records), "Merged with provenance", badge_text="Merged", badge_class="ig-badge-domain")
            with m4:
                render_metric_card("Rejected", str(summary.rejected_records), "Malformed / invalid syntax", badge_text="Rejected", badge_class="ig-badge-stale")

            # Accepted Records Breakdown by Type
            if summary.accepted_by_type:
                st.markdown("<p style='font-size: 0.84rem; font-weight: 600; color: #282C3D; margin-top: 10px;'>Accepted Indicators by Type:</p>", unsafe_allow_html=True)
                breakdown_items = [f"<code class='ig-mono'>{k.upper()}</code>: <b>{v}</b>" for k, v in summary.accepted_by_type.items()]
                st.markdown(" &nbsp;|&nbsp; ".join(breakdown_items), unsafe_allow_html=True)

            # Rejections Table if any
            if summary.rejections:
                st.markdown("<h4 style='color: #A43E45; margin-top: 16px; font-size: 1.05rem;'>Rejected Records Diagnostics</h4>", unsafe_allow_html=True)
                rej_df = pd.DataFrame([
                    {
                        "Line": r.line_number or "-",
                        "Raw Value": r.raw_value,
                        "Provided Type": r.provided_type or "Auto-detect",
                        "Rejection Reason": r.reason,
                    }
                    for r in summary.rejections
                ])
                st.dataframe(rej_df, use_container_width=True, hide_index=True)

            # Commit Button
            st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)
            if st.button("Commit Accepted Indicators to Intelligence Database", type="primary"):
                saved_count = db_manager.save_indicators_batch(indicators)
                db_manager.log_import(summary, filename=filename)
                st.success(f"Persisted {saved_count} indicators to database with complete source provenance.")
                st.rerun()

        except Exception as e:
            st.error(f"Failed to parse uploaded feed: {e}")

    st.markdown('</div>', unsafe_allow_html=True)
