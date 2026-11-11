"""
IntelGraph Threat Intelligence Platform - Main Application Entrypoint (M9.3 Public Product Edition).
Orchestrates dark graphite design system styling, brand logo identity, and 7 public routes.
"""

from pathlib import Path

import streamlit as st

from app.components.styles import CUSTOM_CSS
from app.pages.assessment_view import render_assessment_page
from app.pages.explorer import render_explorer_page
from app.pages.graph_view import render_graph_page
from app.pages.import_view import render_import_page
from app.pages.overview import render_overview_page
from app.pages.sources_view import render_sources_page
from app.pages.stix_export_view import render_stix_export_page

# Locate favicon
FAVICON_PATH = Path(__file__).resolve().parent.parent / "assets" / "branding" / "favicon.png"

# Configure Streamlit page setup with custom brand favicon
st.set_page_config(
    page_title="IntelGraph — Threat Intelligence & Infrastructure Explorer",
    page_icon=str(FAVICON_PATH) if FAVICON_PATH.exists() else "assets/branding/favicon.png",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Inject dark graphite design system stylesheet
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# Public Product Navigation Routes
NAV_OPTIONS = [
    "Dashboard",
    "Indicator Lookup",
    "Relationship Graph",
    "Sources & Evidence",
    "Evidence Assessment",
    "Import Intelligence",
    "Export STIX",
]

# Initialize navigation session state
if "nav_page" not in st.session_state or st.session_state["nav_page"] not in NAV_OPTIONS:
    st.session_state["nav_page"] = "Dashboard"

# Sidebar Navigation with Genuine Brand Logo
with st.sidebar:
    st.markdown(
        """
    <div class="ig-sidebar-header">
        <div class="ig-sidebar-brand">
            <svg class="ig-sidebar-logo-icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
                <polygon points="32.0,12.0 51.0,25.8 43.8,48.2 20.2,48.2 13.0,25.8" fill="none" stroke="#252B3D" stroke-width="1.6" stroke-linejoin="round" />
                <line x1="13.0" y1="25.8" x2="51.0" y2="25.8" stroke="#38BDF8" stroke-width="1.4" stroke-dasharray="3,2.5" stroke-opacity="0.75" />
                <line x1="20.2" y1="48.2" x2="32.0" y2="12.0" stroke="#252B3D" stroke-width="1.2" stroke-opacity="0.6" />
                <line x1="43.8" y1="48.2" x2="32.0" y2="12.0" stroke="#252B3D" stroke-width="1.2" stroke-opacity="0.6" />
                <line x1="32.0" y1="32.0" x2="32.0" y2="12.0" stroke="#00E5A3" stroke-width="2.2" stroke-linecap="round" />
                <line x1="32.0" y1="32.0" x2="51.0" y2="25.8" stroke="#00E5A3" stroke-width="2.0" stroke-linecap="round" />
                <line x1="32.0" y1="32.0" x2="43.8" y2="48.2" stroke="#00E5A3" stroke-width="2.0" stroke-linecap="round" />
                <line x1="32.0" y1="32.0" x2="20.2" y2="48.2" stroke="#00E5A3" stroke-width="2.0" stroke-linecap="round" />
                <line x1="32.0" y1="32.0" x2="13.0" y2="25.8" stroke="#00E5A3" stroke-width="2.0" stroke-linecap="round" />
                <circle cx="32.0" cy="12.0" r="4.2" fill="#161922" stroke="#00E5A3" stroke-width="2.0" />
                <circle cx="51.0" cy="25.8" r="3.6" fill="#38BDF8" />
                <circle cx="43.8" cy="48.2" r="3.6" fill="#00E5A3" />
                <circle cx="20.2" cy="48.2" r="3.6" fill="#00E5A3" />
                <circle cx="13.0" cy="25.8" r="3.6" fill="#38BDF8" />
                <circle cx="32.0" cy="32.0" r="7.5" fill="#161922" stroke="#00E5A3" stroke-width="2.2" />
                <circle cx="32.0" cy="32.0" r="3.6" fill="#00E5A3" />
            </svg>
            <div class="ig-sidebar-title">
                <span>Intel</span><span class="ig-brand-accent">Graph</span>
            </div>
        </div>
        <div class="ig-sidebar-sub">
            Threat Intelligence & Infrastructure Explorer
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

if current_page == "Dashboard":
    render_overview_page()
elif current_page == "Indicator Lookup":
    render_explorer_page()
elif current_page == "Relationship Graph":
    render_graph_page()
elif current_page == "Sources & Evidence":
    render_sources_page()
elif current_page == "Evidence Assessment":
    render_assessment_page()
elif current_page == "Import Intelligence":
    render_import_page()
elif current_page == "Export STIX":
    render_stix_export_page()
