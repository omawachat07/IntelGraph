"""
IntelGraph Threat Intelligence Platform - Main Application Entrypoint.
Orchestrates intelligence research workbench styling, navigation, and page routing.
"""

from pathlib import Path
import streamlit as st

from intelgraph.config import config
from intelgraph.database.repository import db_manager
from intelgraph.ingestion.parser import IngestionEngine
from intelgraph.correlation.seeder import seed_synthetic_relationships
from intelgraph.health import check_health

from app.components.styles import CUSTOM_CSS
from app.pages.overview import render_overview_page
from app.pages.explorer import render_explorer_page
from app.pages.graph_view import render_graph_page
from app.pages.sources_view import render_sources_page
from app.pages.assessment_view import render_assessment_page
from app.pages.stix_export_view import render_stix_export_page
from app.pages.import_view import render_import_page

# Configure page setup
st.set_page_config(
    page_title="IntelGraph — Cyber Threat Intelligence Workbench",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Inject design system styles
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# Auto-seed synthetic dataset on fresh run if DB is empty
if db_manager.count_indicators() == 0:
    sample_json = config.samples_dir / "threat_intel_sample.json"
    if sample_json.exists():
        engine = IngestionEngine(default_source="Synthetic OSINT Feed")
        indicators, summary = engine.ingest_json(sample_json)
        db_manager.save_indicators_batch(indicators)
        db_manager.log_import(summary, filename="threat_intel_sample.json")
        seed_synthetic_relationships(db_manager)

# Sidebar Navigation
with st.sidebar:
    st.markdown("""
    <div style="padding: 14px 4px 18px 4px; text-align: left;">
        <div style="font-size: 1.25rem; font-weight: 700; color: #FFFFFF; letter-spacing: -0.01em;">
            IntelGraph
        </div>
        <div style="font-size: 0.78rem; color: #898EA0; font-weight: 400; margin-top: 2px;">
            Threat Intelligence & OSINT Workbench
        </div>
    </div>
    """, unsafe_allow_html=True)

    page = st.radio(
        "Navigation",
        options=[
            "Overview",
            "Indicator Explorer",
            "Intelligence Graph",
            "Source & Evidence",
            "Intelligence Assessment",
            "STIX Export Center",
            "Data Import Center",
        ],
        label_visibility="collapsed",
    )

    st.markdown("<hr style='border: 0; border-top: 1px solid #3B4162; margin: 20px 0;'>", unsafe_allow_html=True)

    # Repository Status in Sidebar
    total_iocs = db_manager.count_indicators()
    st.markdown(f"""
    <div class="ig-sidebar-meta">
        <div class="ig-sidebar-title">Active Repository</div>
        <div class="ig-sidebar-value" style="font-family: 'IBM Plex Mono', monospace;">{total_iocs:,} Indicators</div>
        <div class="ig-sidebar-sub">SQLite persistent store</div>
    </div>
    """, unsafe_allow_html=True)

    # Sidebar Action Button
    if st.button("Reset Synthetic Dataset", use_container_width=True):
        sample_json = config.samples_dir / "threat_intel_sample.json"
        if sample_json.exists():
            engine = IngestionEngine(default_source="Synthetic OSINT Feed")
            indicators, summary = engine.ingest_json(sample_json)
            db_manager.save_indicators_batch(indicators)
            db_manager.log_import(summary, filename="threat_intel_sample.json")
            seed_synthetic_relationships(db_manager)
            st.toast("Synthetic intelligence dataset re-initialized.", icon=None)
            st.rerun()

    # Diagnostics health info in sidebar footer
    health = check_health()
    status_color = "#48775E" if health["status"] == "healthy" else "#A87935"
    st.markdown(f"""
    <div style="font-size: 0.72rem; color: #898EA0; margin-top: 24px; line-height: 1.4;">
        <span style="color: {status_color}; font-weight: bold;">●</span> System {health['status'].upper()} (v{config.app_version})<br>
        STIX 2.1 • NetworkX • SQLite
    </div>
    """, unsafe_allow_html=True)

# Main Workspace Route Dispatcher
if page == "Overview":
    render_overview_page()
elif page == "Indicator Explorer":
    render_explorer_page()
elif page == "Intelligence Graph":
    render_graph_page()
elif page == "Source & Evidence":
    render_sources_page()
elif page == "Intelligence Assessment":
    render_assessment_page()
elif page == "STIX Export Center":
    render_stix_export_page()
elif page == "Data Import Center":
    render_import_page()
