"""
IntelGraph Threat Intelligence Platform - Main Application Entrypoint.
"""

import streamlit as st
from intelgraph.config import config
from intelgraph.health import check_health

# Configure page metadata
st.set_page_config(
    page_title="IntelGraph — Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.title("🛡️ IntelGraph")
st.caption("Threat Intelligence, OSINT & Interactive Intelligence Graph Platform")

st.markdown("""
Welcome to **IntelGraph**, a threat intelligence investigation platform designed to ingest, 
normalize, score, correlate, and visualize Indicators of Compromise (IOCs) with strict evidence provenance.
""")

health = check_health()
st.success(f"System status: {health['status'].upper()} (IntelGraph v{config.app_version})")
