"""
IntelGraph Threat Intelligence Platform - Main Application Entrypoint (M10 Public Product Edition).
Orchestrates dark graphite design system styling, brand logo identity, public threat exploration,
and authenticated analyst workspace separation.
"""

from pathlib import Path

import streamlit as st

from app.components.floating_ui import inject_floating_ui_runtime
from app.components.styles import CUSTOM_CSS
from app.pages.graph_view import render_graph_page
from app.pages.home_view import render_home_page
from app.pages.import_view import render_import_page
from app.pages.sources_feeds_view import render_sources_feeds_page
from app.pages.stix_export_view import render_stix_export_page
from app.pages.threat_intel_view import render_threat_intel_page
from app.pages.threat_lookup_view import render_threat_lookup_page
from intelgraph.config import config
from intelgraph.database.repository import get_active_db_manager

# Locate favicon
FAVICON_PATH = Path(__file__).resolve().parent.parent / "assets" / "branding" / "favicon.png"

# Configure Streamlit page setup with custom brand favicon
st.set_page_config(
    page_title="IntelGraph — Public Threat Intelligence & Infrastructure Explorer",
    page_icon=str(FAVICON_PATH) if FAVICON_PATH.exists() else "assets/branding/favicon.png",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Inject dark graphite design system stylesheet and Floating UI runtime
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)
inject_floating_ui_runtime()

# Public Product Navigation Routes (Strictly 6 Public Pages)
PUBLIC_NAV_OPTIONS = [
    "Home",
    "Threat Lookup",
    "Relationship Explorer",
    "Threat Intelligence",
    "Sources & Feeds",
    "Export STIX",
]

ANALYST_NAV_OPTIONS = [
    "My Intelligence",
    "Saved Watchlist",
    "Private Import",
]

# Legacy route aliases for backward compatibility
ROUTE_ALIASES = {
    "Dashboard": "Threat Intelligence",
    "Indicator Lookup": "Threat Lookup",
    "Relationship Graph": "Relationship Explorer",
    "Sources & Evidence": "Sources & Feeds",
    "Evidence Assessment": "Threat Lookup",
    "Import Intelligence": "Private Import",
    "API Documentation": "Home",
    "API Docs": "Home",
}

# Resolve active navigation page
if "nav_page" not in st.session_state:
    st.session_state["nav_page"] = "Home"

# Normalize alias if present
if st.session_state["nav_page"] in ROUTE_ALIASES:
    st.session_state["nav_page"] = ROUTE_ALIASES[st.session_state["nav_page"]]

# Analyst session state
if "is_authenticated" not in st.session_state:
    st.session_state["is_authenticated"] = False
if "authenticated_user" not in st.session_state:
    st.session_state["authenticated_user"] = None

# Check for incoming OIDC Bearer token via query parameter (e.g. from IdP redirect)
query_token = st.query_params.get("token")
if config.auth_enabled and query_token:
    from intelgraph.auth.oidc import validate_bearer_token

    claims = validate_bearer_token(query_token)
    if claims and "sub" in claims:
        st.session_state["is_authenticated"] = True
        st.session_state["authenticated_user"] = (
            claims.get("preferred_username") or claims.get("email") or claims["sub"]
        )
        st.query_params.clear()
        st.rerun()
    else:
        st.session_state["auth_error"] = "Invalid, expired, or untrusted OIDC token."
        st.query_params.clear()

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
            Public Threat Intelligence & Infrastructure Explorer
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    st.markdown(
        "<div style='font-size: 0.72rem; font-weight: 600; color: #656D84; text-transform: uppercase; margin: 12px 0 6px 4px;'>Public Explorer</div>",
        unsafe_allow_html=True,
    )

    # Active options list: Public routes always available
    nav_options = list(PUBLIC_NAV_OPTIONS)
    if config.auth_enabled and st.session_state["is_authenticated"]:
        nav_options.extend(ANALYST_NAV_OPTIONS)

    # Determine default index
    current_nav = st.session_state.get("nav_page", "Home")
    if current_nav not in nav_options:
        current_nav = "Home"
        st.session_state["nav_page"] = "Home"
    selected_idx = nav_options.index(current_nav)

    selected_page = st.radio(
        "Navigation",
        options=nav_options,
        index=selected_idx,
        label_visibility="collapsed",
    )

    # Sync navigation state
    if selected_page != st.session_state["nav_page"]:
        st.session_state["nav_page"] = selected_page
        st.rerun()

    # Sidebar Footer: Honest Status Indicator
    st.markdown("<div style='height: 24px;'></div>", unsafe_allow_html=True)
    with st.container(border=True, key="sidebar-auth-card"):
        if config.env == "qa":
            st.markdown(
                """
                <div style="font-size: 0.78rem; color: #9BA3B8;">
                    <div style="font-weight: 600; color: #E5A83B; margin-bottom: 2px;">
                        <span style="display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: #E5A83B; margin-right: 6px; vertical-align: middle;"></span>
                        Local QA Environment
                    </div>
                    <div style="font-size: 0.72rem; color: #656D84; line-height: 1.4; margin-top: 4px;">
                        Isolated synthetic test fixtures loaded. Changes never affect genuine public intelligence.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        elif not config.auth_enabled:
            # Genuine public anonymous mode: No fake sign in or popovers
            st.markdown(
                """
                <div style="font-size: 0.78rem; color: #9BA3B8;">
                    <div style="font-weight: 600; color: #F0F3FA; margin-bottom: 2px;">
                        <span style="display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: #00E5A3; margin-right: 6px; vertical-align: middle;"></span>
                        Public Intelligence Explorer
                    </div>
                    <div style="font-size: 0.72rem; color: #656D84; line-height: 1.4; margin-top: 4px;">
                        Direct anonymous threat search, infrastructure correlation graph, and STIX 2.1 exports. No account required.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        elif not st.session_state["is_authenticated"]:
            # Real OIDC configured: Display genuine sign in link or bearer validation
            st.markdown(
                """
                <div style="font-size: 0.78rem; color: #9BA3B8;">
                    <strong>Access Mode:</strong> <span style="color: #00E5A3;">Public Anonymous</span><br>
                    <span style="font-size: 0.72rem; color: #656D84;">OIDC SSO is enabled for private workspaces.</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.session_state.get("auth_error"):
                st.error(st.session_state.pop("auth_error"))

            if config.oidc_issuer:
                auth_url = f"{config.oidc_issuer.rstrip('/')}/authorize?client_id={config.oidc_client_id or ''}&response_type=token"
                st.markdown(
                    f"""
                    <a href="{auth_url}" target="_blank" style="display: block; text-align: center; background-color: #1E2230; border: 1px solid #252B3D; color: #00E5A3; padding: 6px 12px; border-radius: 4px; font-size: 0.82rem; text-decoration: none; margin: 8px 0;">
                        Sign In via IdP SSO &rarr;
                    </a>
                    """,
                    unsafe_allow_html=True,
                )

            with st.expander("Analyst Bearer Token", expanded=False):
                token_input = st.text_input("Paste JWT Token", type="password", key="sidebar_token_input")
                if st.button("Validate Token", use_container_width=True, key="sidebar_validate_btn"):
                    if token_input.strip():
                        from intelgraph.auth.oidc import validate_bearer_token

                        claims = validate_bearer_token(token_input.strip())
                        if claims and "sub" in claims:
                            st.session_state["is_authenticated"] = True
                            st.session_state["authenticated_user"] = (
                                claims.get("preferred_username") or claims.get("email") or claims["sub"]
                            )
                            st.rerun()
                        else:
                            st.error("Token verification failed (signature or claims invalid).")
                    else:
                        st.warning("Please enter a JWT token.")
        else:
            username = st.session_state["authenticated_user"] or "Analyst"
            st.markdown(
                f"""
                <div style="font-size: 0.78rem; color: #9BA3B8;">
                    <strong>Signed In:</strong> <span style="color: #38BDF8;">{username}</span><br>
                    <span style="font-size: 0.72rem; color: #656D84;">Private workspace active.</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Sign Out", use_container_width=True, key="sidebar_signout_btn"):
                st.session_state["is_authenticated"] = False
                st.session_state["authenticated_user"] = None
                st.session_state["nav_page"] = "Home"
                st.rerun()

# Conspicuous Local QA Environment Banner (Zero Database Implementation Disclosures)
if config.env == "qa":
    st.markdown(
        """
        <div class="ig-qa-banner">
            <span class="ig-qa-badge">LOCAL QA ENVIRONMENT</span>
            <span style="font-size: 0.86rem; color: #F0F3FA;">
                Demonstration data is being displayed for testing. These records are synthetic and are not genuine threat intelligence.
            </span>
        </div>
        """,
        unsafe_allow_html=True,
    )

# Main Workspace Route Dispatcher
current_page = st.session_state["nav_page"]

if current_page == "Home":
    render_home_page()
elif current_page == "Threat Lookup":
    render_threat_lookup_page()
elif current_page == "Relationship Explorer":
    render_graph_page()
elif current_page == "Threat Intelligence":
    render_threat_intel_page()
elif current_page == "Sources & Feeds":
    render_sources_feeds_page()
elif current_page == "Export STIX":
    render_stix_export_page()
elif current_page in ("My Intelligence", "Private Import"):
    render_import_page()
elif current_page == "Saved Watchlist":
    st.markdown("<h2>Saved Watchlist</h2>", unsafe_allow_html=True)
    st.caption("Monitored indicators saved to your private analyst profile.")
    db = get_active_db_manager()
    user = st.session_state.get("authenticated_user", "analyst")
    watchlist = db.get_saved_indicators(user_id=user)
    if watchlist:
        st.dataframe(watchlist, use_container_width=True)
    else:
        st.info("No indicators currently saved to your private watchlist.")
