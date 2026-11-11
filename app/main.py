"""
IntelGraph Threat Intelligence Platform - Main Application Entrypoint.
Orchestrates dark graphite threat intelligence workbench styling, navigation, and page routing.
"""

import streamlit as st

from app.components.styles import CUSTOM_CSS
from app.pages.assessment_view import render_assessment_page
from app.pages.explorer import render_explorer_page
from app.pages.graph_view import render_graph_page
from app.pages.import_view import render_import_page
from app.pages.overview import render_overview_page
from app.pages.sources_view import render_sources_page
from app.pages.stix_export_view import render_stix_export_page

# Configure Streamlit page setup
st.set_page_config(
    page_title="IntelGraph — Threat Intelligence Workbench",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Inject dark graphite design system stylesheet
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# Navigation Options
NAV_OPTIONS = [
    "Overview",
    "Indicator Explorer",
    "Intelligence Graph",
    "Source & Evidence",
    "Intelligence Assessment",
    "STIX Export",
    "Data Import",
]

# Initialize navigation session state
if "nav_page" not in st.session_state or st.session_state["nav_page"] not in NAV_OPTIONS:
    st.session_state["nav_page"] = "Overview"

# Sidebar Navigation
with st.sidebar:
    st.markdown(
        """
    <div class="ig-sidebar-header">
        <div class="ig-sidebar-title">
            <span>IntelGraph</span><span class="ig-sidebar-title-badge">.</span>
        </div>
        <div class="ig-sidebar-sub">
            Threat Intelligence Workbench
        </div>
        <div class="ig-workspace-pill">
            <span class="ig-workspace-dot"></span>
            <span>Workspace: Active Investigation</span>
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    # Clean single primary navigation control
    selected_page = st.radio(
        "Navigation",
        options=NAV_OPTIONS,
        index=NAV_OPTIONS.index(st.session_state["nav_page"]),
        key="nav_radio",
        label_visibility="collapsed",
    )

    # Sync navigation state
    if selected_page != st.session_state["nav_page"]:
        st.session_state["nav_page"] = selected_page
        st.rerun()

# Main Workspace Route Dispatcher
current_page = st.session_state["nav_page"]

if current_page == "Overview":
    render_overview_page()
elif current_page == "Indicator Explorer":
    render_explorer_page()
elif current_page == "Intelligence Graph":
    render_graph_page()
elif current_page == "Source & Evidence":
    render_sources_page()
elif current_page == "Intelligence Assessment":
    render_assessment_page()
elif current_page == "STIX Export":
    render_stix_export_page()
elif current_page == "Data Import":
    render_import_page()
