"""
IntelGraph Threat Intelligence Platform - Main Application Entrypoint (M10 Public Product Edition).
Orchestrates dark graphite design system styling, brand logo identity, public threat exploration,
and authenticated analyst workspace separation.
"""

import sys
from datetime import datetime, timezone
from pathlib import Path

# Ensure repository root is on sys.path regardless of execution context or working directory
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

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
if "auth_session" not in st.session_state:
    st.session_state["auth_session"] = None

# Enforce active session expiration
if config.auth_enabled and st.session_state.get("is_authenticated"):
    from intelgraph.auth.oidc import is_session_valid

    if not is_session_valid(st.session_state.get("auth_session")):
        st.session_state["is_authenticated"] = False
        st.session_state["authenticated_user"] = None
        st.session_state["auth_session"] = None
        st.session_state["auth_error"] = "Analyst session has expired. Please sign in again."
        st.rerun()

# Handle incoming OIDC callbacks and tokens
if config.auth_enabled:
    from intelgraph.auth.oidc import (
        OIDCAuthenticationError,
        create_authenticated_session,
        exchange_code_for_tokens,
        validate_bearer_token,
        validate_id_token,
    )

    # 1. Identity Provider Error callback
    if "error" in st.query_params:
        err = st.query_params.get("error")
        err_desc = st.query_params.get("error_description", err)
        st.session_state["auth_error"] = f"IdP Authentication Error: {err_desc}"
        st.query_params.clear()
        st.rerun()

    # 2. Authorization Code callback (OIDC Authorization Code Flow with PKCE)
    elif "code" in st.query_params:
        callback_code = st.query_params.get("code")
        callback_state = st.query_params.get("state")
        expected_state = st.session_state.get("oidc_state")
        expected_nonce = st.session_state.get("oidc_nonce")
        code_verifier = st.session_state.get("oidc_code_verifier")

        # Strictly validate state to prevent CSRF attacks
        if not expected_state or callback_state != expected_state:
            st.session_state["auth_error"] = "Invalid OIDC state parameter (CSRF validation failed)."
            st.query_params.clear()
            st.rerun()
        else:
            try:
                redirect_uri = config.oidc_redirect_uri or f"http://localhost:{config.server_port}/"
                token_resp = exchange_code_for_tokens(
                    code=callback_code,
                    code_verifier=code_verifier,
                    redirect_uri=redirect_uri,
                )
                id_token = token_resp.get("id_token")
                if not id_token:
                    raise OIDCAuthenticationError("Token response missing required id_token.")

                claims = validate_id_token(id_token, expected_nonce=expected_nonce)
                if not claims:
                    raise OIDCAuthenticationError("ID token cryptographic, claim, or nonce verification failed.")

                session = create_authenticated_session(
                    claims=claims,
                    id_token=id_token,
                    max_age_seconds=config.oidc_session_max_age_seconds,
                )
                st.session_state["is_authenticated"] = True
                st.session_state["authenticated_user"] = session["username"]
                st.session_state["auth_session"] = session
                st.session_state.pop("oidc_state", None)
                st.session_state.pop("oidc_nonce", None)
                st.session_state.pop("oidc_code_verifier", None)
                st.query_params.clear()
                st.rerun()
            except Exception as e:
                st.session_state["auth_error"] = f"OIDC Authentication failed: {e}"
                st.query_params.clear()
                st.rerun()

    # 3. Direct Bearer token query parameter
    elif "token" in st.query_params:
        query_token = st.query_params.get("token")
        claims = validate_bearer_token(query_token)
        if claims and "sub" in claims:
            session = create_authenticated_session(
                claims=claims,
                id_token=query_token,
                max_age_seconds=config.oidc_session_max_age_seconds,
            )
            st.session_state["is_authenticated"] = True
            st.session_state["authenticated_user"] = session["username"]
            st.session_state["auth_session"] = session
            st.query_params.clear()
            st.rerun()
        else:
            st.session_state["auth_error"] = "Invalid, expired, or untrusted OIDC token."
            st.query_params.clear()
            st.rerun()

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

            from intelgraph.auth.oidc import (
                build_authorization_url,
                generate_nonce,
                generate_pkce_pair,
                generate_state,
            )

            # Prepare state, nonce, and PKCE parameters for authorization flow
            if "oidc_state" not in st.session_state:
                st.session_state["oidc_state"] = generate_state()
                st.session_state["oidc_nonce"] = generate_nonce()
                verifier, challenge = generate_pkce_pair()
                st.session_state["oidc_code_verifier"] = verifier
                st.session_state["oidc_code_challenge"] = challenge

            redirect_uri = config.oidc_redirect_uri or f"http://localhost:{config.server_port}/"
            try:
                auth_url = build_authorization_url(
                    state=st.session_state["oidc_state"],
                    nonce=st.session_state["oidc_nonce"],
                    code_challenge=st.session_state.get("oidc_code_challenge"),
                    redirect_uri=redirect_uri,
                )
                st.markdown(
                    f"""
                    <a href="{auth_url}" target="_self" style="display: block; text-align: center; background-color: #1E2230; border: 1px solid #252B3D; color: #00E5A3; padding: 6px 12px; border-radius: 4px; font-size: 0.82rem; text-decoration: none; margin: 8px 0; font-weight: 500;">
                        Sign In via IdP SSO &rarr;
                    </a>
                    """,
                    unsafe_allow_html=True,
                )
            except Exception as e:
                st.warning(f"OIDC SSO not configured: {e}")

            with st.expander("Analyst Bearer Token", expanded=False):
                token_input = st.text_input("Paste JWT Token", type="password", key="sidebar_token_input")
                if st.button("Validate Token", use_container_width=True, key="sidebar_validate_btn"):
                    if token_input.strip():
                        from intelgraph.auth.oidc import create_authenticated_session, validate_bearer_token

                        claims = validate_bearer_token(token_input.strip())
                        if claims and "sub" in claims:
                            session = create_authenticated_session(
                                claims=claims,
                                id_token=token_input.strip(),
                                max_age_seconds=config.oidc_session_max_age_seconds,
                            )
                            st.session_state["is_authenticated"] = True
                            st.session_state["authenticated_user"] = session["username"]
                            st.session_state["auth_session"] = session
                            st.rerun()
                        else:
                            st.error("Token verification failed (signature or claims invalid).")
                    else:
                        st.warning("Please enter a JWT token.")
        else:
            username = st.session_state["authenticated_user"] or "Analyst"
            session = st.session_state.get("auth_session") or {}
            expires_at = session.get("expires_at")
            expires_str = ""
            if expires_at:
                exp_dt = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%H:%M:%S UTC")
                expires_str = f"<br><span style='font-size: 0.68rem; color: #656D84;'>Expires: {exp_dt}</span>"

            st.markdown(
                f"""
                <div style="font-size: 0.78rem; color: #9BA3B8;">
                    <strong>Signed In:</strong> <span style="color: #38BDF8;">{username}</span>{expires_str}<br>
                    <span style="font-size: 0.72rem; color: #656D84;">Private workspace active.</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Sign Out", use_container_width=True, key="sidebar_signout_btn"):
                from intelgraph.auth.oidc import build_end_session_url

                id_token = session.get("id_token")
                logout_url = build_end_session_url(id_token=id_token)
                st.session_state["is_authenticated"] = False
                st.session_state["authenticated_user"] = None
                st.session_state["auth_session"] = None
                st.session_state["nav_page"] = "Home"
                if logout_url:
                    st.markdown(f"<meta http-equiv='refresh' content='0; url={logout_url}'>", unsafe_allow_html=True)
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
