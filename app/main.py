"""
IntelGraph Threat Intelligence Platform - Main Application Entrypoint.
Orchestrates dark glassmorphism styling, floating navigation, and page routing.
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
    page_title="IntelGraph — Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Inject modern dark glassmorphic styles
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

# Sidebar Floating Navigation
with st.sidebar:
    st.markdown("""
    <div style="padding: 10px 0; text-align: left; margin-bottom: 8px;">
        <div style="font-size: 1.4rem; font-weight: 800; color: #f8fafc; letter-spacing: -0.02em;">
            🛡️ IntelGraph
        </div>
        <div style="font-size: 0.8rem; color: #38bdf8; font-weight: 500;">
            Threat Intelligence & OSINT Platform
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
        format_func=lambda x: {
            "Overview": "📊  Overview",
            "Indicator Explorer": "🔍  Indicator Explorer",
            "Intelligence Graph": "🕸️  Intelligence Graph",
            "Source & Evidence": "📜  Source & Evidence",
            "Intelligence Assessment": "🎯  Intelligence Assessment",
            "STIX Export Center": "📦  STIX Export Center",
            "Data Import Center": "📥  Data Import Center",
        }[x],
        label_visibility="collapsed",
    )

    st.markdown("<hr style='border: 0; border-top: 1px solid rgba(255, 255, 255, 0.08); margin: 20px 0;'>", unsafe_allow_html=True)

    # Quick Quick Stats in Sidebar
    total_iocs = db_manager.count_indicators()
    st.markdown(f"""
    <div style="background: rgba(15, 23, 42, 0.6); padding: 12px; border-radius: 8px; font-size: 0.82rem; margin-bottom: 16px;">
        <div style="color: #94a3b8; font-size: 0.75rem; text-transform: uppercase;">Active Repository</div>
        <div style="font-size: 1.25rem; font-weight: 700; color: #f8fafc;">{total_iocs:,} Indicators</div>
        <div style="color: #64748b; font-size: 0.75rem; margin-top: 2px;">SQLite persistent storage</div>
    </div>
    """, unsafe_allow_html=True)

    # Sidebar Action Buttons
    if st.button("🔄 Reset Synthetic Data", use_container_width=True):
        # Re-import synthetic dataset
        sample_json = config.samples_dir / "threat_intel_sample.json"
        if sample_json.exists():
            engine = IngestionEngine(default_source="Synthetic OSINT Feed")
            indicators, summary = engine.ingest_json(sample_json)
            db_manager.save_indicators_batch(indicators)
            db_manager.log_import(summary, filename="threat_intel_sample.json")
            seed_synthetic_relationships(db_manager)
            st.toast("Synthetic intelligence dataset re-initialized!", icon="✅")
            st.rerun()

    # Diagnostics health info in sidebar footer
    health = check_health()
    status_color = "#34d399" if health["status"] == "healthy" else "#f59e0b"
    st.markdown(f"""
    <div style="font-size: 0.72rem; color: #64748b; margin-top: 24px; text-align: center;">
        <span style="color: {status_color};">●</span> System {health['status'].upper()} (v{config.app_version})<br>
        OASIS STIX 2.1 • NetworkX • SQLite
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
