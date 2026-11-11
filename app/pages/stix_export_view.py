"""
STIX Export Page for IntelGraph.
Provides standards-based OASIS STIX 2.1 export, live validation reporting,
and bundle downloads within a dark graphite research workbench aesthetic.
"""

import streamlit as st

from intelgraph.config import config
from intelgraph.database.repository import get_active_db_manager
from intelgraph.stix.exporter import stix_exporter
from intelgraph.stix.validator import stix_validator


def render_stix_export_page():
    st.markdown(
        """
    <div>
        <h2>STIX 2.1 Export & Sharing Center</h2>
        <div class="ig-page-subtitle">
            Generate OASIS STIX 2.1 compliant bundles with observable patterns, identity attribution, and automated schema validation.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    include_sample = st.session_state.get("include_sample_data", False)
    indicators = db.list_indicators(limit=1000, include_synthetic=include_sample)
    relationships = db.get_relationships(include_synthetic=include_sample)
    synthetic_count = db.count_indicators(include_synthetic=True) - db.count_indicators(include_synthetic=False)

    if include_sample and indicators:
        st.markdown(
            """
            <div class="ig-callout ig-callout-info" style="margin-bottom: 16px;">
                <strong>Sample Data Mode Active:</strong> Exporting synthetic fixtures (RFC 5737 / RFC 2606). Uncheck &ldquo;Include sample test data&rdquo; in the sidebar to export operational intelligence exclusively.
            </div>
            """,
            unsafe_allow_html=True,
        )

    if not indicators:
        with st.container(border=True, key="stix-empty-card"):
            empty_title = (
                "No operational indicators available for STIX export"
                if not include_sample and synthetic_count > 0
                else "No indicators available for STIX export"
            )
            empty_desc = (
                "IntelGraph is currently filtered to operational indicators. Import an authorized threat feed or enable sample test data in the sidebar."
                if not include_sample and synthetic_count > 0
                else "Import threat intelligence data to generate standardized STIX 2.1 bundles."
            )
            st.markdown(
                f"""
                <div style="text-align: center; padding: 32px 16px;">
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">{empty_title}</h3>
                    <p style="color: #9BA3B8; max-width: 520px; margin: 0 auto 20px auto; font-size: 0.90rem;">
                        {empty_desc}
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if not include_sample and synthetic_count > 0:
                col_l, col_btn1, col_btn2, col_r = st.columns([1, 1.2, 1.2, 1])
                with col_btn1:
                    if st.button("Go to Data Import", type="primary", use_container_width=True):
                        st.session_state["nav_page"] = "Data Import"
                        st.rerun()
                with col_btn2:
                    if st.button("View Sample Test Data", use_container_width=True):
                        st.session_state["include_sample_data"] = True
                        st.rerun()
            else:
                col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
                with col_btn:
                    if st.button("Go to Data Import", type="primary", use_container_width=True):
                        st.session_state["nav_page"] = "Data Import"
                        st.rerun()
        return

    # Export Configuration Panel
    with st.container(border=True, key="stix-export-card"):
        st.subheader("Bundle Generation Settings")

        c1, c2, c3 = st.columns([1.5, 1.2, 1.2])
        with c1:
            type_options = ["All Types"] + ["domain", "ipv4", "ipv6", "md5", "sha1", "sha256"]
            chosen_type = st.selectbox("Filter Indicator Type", type_options)

        with c2:
            inc_relationships = st.checkbox("Include Graph Relationships", value=True)

        with c3:
            inc_identities = st.checkbox("Include Source Identities", value=True)

        # Filter indicators
        export_indicators = indicators
        if chosen_type != "All Types":
            export_indicators = [i for i in indicators if i.type.value == chosen_type]

        export_relationships = relationships if inc_relationships else []

        st.markdown(
            f"<p style='color: #9BA3B8; font-size: 0.88rem; margin: 8px 0 16px 0;'>"
            f"Export scope: <b style='color:#00E5A3;'>{len(export_indicators)}</b> indicator(s) and <b style='color:#00E5A3;'>{len(export_relationships)}</b> relationship(s)."
            f"</p>",
            unsafe_allow_html=True,
        )

        if st.button("Generate & Validate STIX 2.1 Bundle", type="primary"):
            with st.spinner("Serializing STIX 2.1 objects and performing validation..."):
                bundle, serialized_json, file_path = stix_exporter.export_indicators(
                    indicators=export_indicators,
                    relationships=export_relationships,
                    include_identities=inc_identities,
                )
                # Re-validate bundle
                val_report = stix_validator.validate_bundle(serialized_json)

                # Store in session state for downloading and inspection
                st.session_state["latest_stix_bundle"] = serialized_json
                st.session_state["latest_stix_filename"] = file_path.name
                st.session_state["latest_stix_report"] = val_report

                st.toast("STIX 2.1 Bundle successfully generated and validated.")

    # Display Validation Results and Download Button if generated
    if "latest_stix_report" in st.session_state:
        report = st.session_state["latest_stix_report"]
        bundle_text = st.session_state["latest_stix_bundle"]
        filename = st.session_state["latest_stix_filename"]

        with st.container(border=True, key="stix-report-card"):
            st.subheader("Validation Report & Artifact Download")

            if report.is_valid:
                st.success(f"STIX 2.1 Bundle validation passed. Bundle ID: {report.bundle_id}")
            else:
                st.error(f"STIX 2.1 Validation Notices: {', '.join(report.errors)}")

            v1, v2, v3, v4 = st.columns(4)
            with v1:
                st.metric("Total Objects", report.total_objects)
            with v2:
                st.metric("Indicators", report.object_breakdown.get("indicator", 0))
            with v3:
                st.metric("Relationships", report.object_breakdown.get("relationship", 0))
            with v4:
                st.metric("Valid Patterns", report.valid_patterns)

            # Download button
            st.download_button(
                label=f"Download {filename}",
                data=bundle_text,
                file_name=filename,
                mime="application/json",
                type="primary",
            )

            # JSON Preview Expander
            with st.expander("Inspect Raw STIX 2.1 JSON"):
                st.code(
                    bundle_text[:2500] + ("\n... [truncated for display]" if len(bundle_text) > 2500 else ""),
                    language="json",
                )

    # Previous Generated Exports in data/exports/
    exports_dir = config.exports_dir
    if exports_dir.exists():
        export_files = list(exports_dir.glob("*.json"))
        if export_files:
            with st.container(border=True, key="stix-history-card"):
                st.subheader("Previous Generated STIX Exports")
                for f in sorted(export_files, key=lambda x: x.stat().st_mtime, reverse=True)[:5]:
                    col_name, col_btn = st.columns([3, 1])
                    with col_name:
                        st.markdown(
                            f"<span style='font-size: 0.88rem;'><code class='ig-mono'>{f.name}</code> ({f.stat().st_size / 1024:.1f} KB)</span>",
                            unsafe_allow_html=True,
                        )
                    with col_btn:
                        st.download_button(
                            label="Download",
                            data=f.read_text(encoding="utf-8"),
                            file_name=f.name,
                            mime="application/json",
                            key=f"dl_{f.name}",
                        )
