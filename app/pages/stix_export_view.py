"""
STIX Export Page for IntelGraph (M10.3 Premium UI Edition).
Provides standards-based OASIS STIX 2.1 export, live validation reporting,
and bundle downloads within a dark graphite research workbench aesthetic.
Distinguishes verified public intelligence from synthetic demonstration fixtures in QA mode.
"""

import streamlit as st

from intelgraph.config import config
from intelgraph.database.repository import get_active_db_manager
from intelgraph.stix.exporter import filter_relationships_for_indicator_scope, stix_exporter
from intelgraph.stix.validator import stix_validator


def load_stix_export_indicators(db, current_user: str | None = None):
    """Load the complete database scope for STIX export without a fixed 1,000-row cap."""
    if current_user:
        scoped_count = db.count_indicators(owner_id=current_user)
        return db.list_indicators(limit=max(int(scoped_count or 0), 1), owner_id=current_user)

    scoped_count = db.count_indicators(public_only=True)
    return db.list_indicators(limit=max(int(scoped_count or 0), 1), public_only=True)


def render_stix_export_page():
    st.markdown(
        """
    <div>
        <h2>Export STIX</h2>
        <div class="ig-page-subtitle">
            Generate OASIS STIX 2.1 compliant bundles with observable patterns, identity attribution, and automated schema validation.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    is_auth = st.session_state.get("is_authenticated", False)
    current_user = st.session_state.get("authenticated_user") if is_auth else None

    if is_auth and current_user:
        indicators = load_stix_export_indicators(db, current_user=current_user)
        relationships = db.get_relationships(owner_id=current_user)
    else:
        indicators = load_stix_export_indicators(db)
        relationships = db.get_relationships(public_only=True)

    if not indicators:
        with st.container(border=True, key="stix-empty-card"):
            st.markdown(
                """
                <div style="text-align: center; padding: 40px 20px;">
                    <div style="display: inline-block; width: 44px; height: 44px; border-radius: 50%; background: rgba(0, 229, 163, 0.1); border: 1px solid rgba(0, 229, 163, 0.3); line-height: 44px; font-size: 20px; color: #00E5A3; margin-bottom: 12px;">
                        ⤓
                    </div>
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">No Public Indicators Available for STIX Export</h3>
                    <p style="color: #9BA3B8; max-width: 520px; margin: 0 auto 16px auto; font-size: 0.90rem; line-height: 1.55;">
                        Public indicators will appear here as authorized threat feeds synchronize.
                        Synthetic test records and documentation indicators are strictly excluded from public STIX 2.1 bundles.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
            with col_btn:
                if st.button(
                    "Search Threat Indicators", type="primary", use_container_width=True, key="stix_goto_search"
                ):
                    st.session_state["nav_page"] = "Threat Lookup"
                    st.rerun()
        return

    # QA Mode Notice vs Verified Public Notice
    if config.env == "qa":
        st.markdown(
            """
            <div class="ig-callout ig-callout-warning" style="margin-bottom: 16px;">
                <div style="font-weight: 600; color: #E5A83B; font-size: 0.88rem; margin-bottom: 2px;">
                    QA Demonstration Export Notice
                </div>
                <div style="font-size: 0.82rem; color: #F0F3FA; line-height: 1.45;">
                    The active environment is running in <strong>Manual QA Mode</strong>. The generated STIX 2.1 bundle contains synthetic demonstration fixtures.
                    Do not ingest this demonstration export into production SIEM/SOAR platforms for defensive blocking.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            """
            <div class="ig-callout" style="margin-bottom: 16px;">
                <div style="font-weight: 600; color: #00E5A3; font-size: 0.88rem; margin-bottom: 2px;">
                    Verified Public Intelligence Export
                </div>
                <div style="font-size: 0.82rem; color: #F0F3FA; line-height: 1.45;">
                    STIX 2.1 bundles export verified indicators and infrastructure relationships sourced from authorized public feeds. Private and test data are strictly excluded.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Export Configuration Panel
    with st.container(border=True, key="stix-export-card"):
        st.subheader("Bundle Generation Settings")
        st.caption("Customize observable filtering, relationship graph objects, and source identity attribution:")

        c1, c2, c3 = st.columns([1.5, 1.2, 1.2])
        with c1:
            type_options = ["All Types"] + ["domain", "ipv4", "ipv6", "url", "md5", "sha1", "sha256"]
            chosen_type = st.selectbox("Filter Indicator Type", type_options, key="stix_type_filter")

        with c2:
            st.markdown("<div style='height: 24px;'></div>", unsafe_allow_html=True)
            inc_relationships = st.checkbox("Include Graph Relationships", value=True, key="stix_inc_rels")

        with c3:
            st.markdown("<div style='height: 24px;'></div>", unsafe_allow_html=True)
            inc_identities = st.checkbox("Include Source Identities", value=True, key="stix_inc_ident")

        # Filter indicators
        export_indicators = indicators
        if chosen_type != "All Types":
            export_indicators = [i for i in indicators if i.type.value == chosen_type]

        export_relationships = (
            filter_relationships_for_indicator_scope(export_indicators, relationships) if inc_relationships else []
        )

        st.markdown(
            f"""
            <div style="background-color: #13161F; border: 1px solid #252B3D; border-radius: 6px; padding: 10px 14px; margin: 12px 0 16px 0; font-size: 0.86rem; color: #9BA3B8;">
                Export scope: <b style="color:#00E5A3;">{len(export_indicators)}</b> indicator(s) and <b style="color:#00E5A3;">{len(export_relationships)}</b> relationship(s).
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Generate & Validate STIX 2.1 Bundle", type="primary", use_container_width=True):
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

                if val_report.is_valid:
                    st.toast("STIX 2.1 Bundle successfully generated and validated.")
                else:
                    st.toast("STIX 2.1 validation failed; download is disabled.", icon="⚠️")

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

            # Do not offer an invalid artifact for download.
            if report.is_valid:
                st.download_button(
                    label=f"Download {filename}",
                    data=bundle_text,
                    file_name=filename,
                    mime="application/json",
                    type="primary",
                    use_container_width=True,
                )
            else:
                st.warning("Download is disabled because this bundle did not pass STIX 2.1 validation.")

            # JSON Preview Expander
            with st.expander("Inspect STIX 2.1 JSON Payload"):
                st.code(bundle_text[:2000] + ("..." if len(bundle_text) > 2000 else ""), language="json")
