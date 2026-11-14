"""
Public Home & Universal Search Portal - IntelGraph Threat Intelligence & Infrastructure Explorer.
Provides prominent universal indicator search, real-time threat feed synchronization status,
observable syntax guide, observable distribution breakdown, and direct navigation across all public tools.
Enhanced with Floating UI anchor-positioned suggestions, responsive layout, and dark graphite styling.
"""

import streamlit as st

from app.components.floating_ui import render_floating_search_helper
from app.components.ui_cards import render_metric_card
from intelgraph.database.repository import get_active_db_manager
from intelgraph.indicators.types import detect_and_normalize_ioc
from intelgraph.providers.registry import provider_registry


def get_provider_display_status(
    sync_status: str, records_count: int, last_update: str | None
) -> tuple[str, str, str, str]:
    """
    Calculate understandable public provider status, badge label, and CSS class.
    Statuses:
      - Available: Provider has supplied records and is operational.
      - Updating: Ingestion is actively in progress.
      - Temporarily unavailable: Has records, but recent sync failed.
      - No data received yet: Zero records ingested so far.
      - Freshness unknown: Uninitialized or unverified state.
    Returns: (value_text, subtitle_text, badge_label, badge_class)
    """
    s = (sync_status or "never_run").lower()
    has_update = last_update and "never" not in last_update.lower()
    sub_text = f"Last update: {last_update}" if has_update else "No updates recorded"

    if records_count > 0:
        val_text = f"{records_count:,} observables"
        if s in ("running", "syncing"):
            return val_text, sub_text, "Updating", "ig-badge-domain"
        elif s in ("failed", "error"):
            return val_text, sub_text, "Temporarily unavailable", "ig-badge-aging"
        else:
            return val_text, sub_text, "Available", "ig-badge-active"
    else:
        val_text = "0 observables"
        if s in ("running", "syncing"):
            return val_text, sub_text, "Updating", "ig-badge-domain"
        elif s in ("failed", "error", "never_run"):
            return val_text, sub_text, "No data received yet", "ig-badge-stale"
        elif s in ("success", "completed", "ok") and has_update:
            return val_text, sub_text, "Available", "ig-badge-active"
        else:
            return val_text, sub_text, "No data received yet", "ig-badge-hash"


def render_home_page():
    # Hero Title & Brand Identity
    st.markdown(
        """
    <div style="padding: 14px 0 24px 0;">
        <div style="font-size: 0.82rem; font-weight: 600; color: #00E5A3; text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 6px;">
            Public Threat Intelligence & Infrastructure Explorer
        </div>
        <h1 style="font-size: 2.15rem; font-weight: 700; color: #F0F3FA; margin-bottom: 8px; letter-spacing: -0.02em;">
            IntelGraph Explorer
        </h1>
        <div style="font-size: 1.02rem; color: #9BA3B8; max-width: 820px; line-height: 1.6; margin-bottom: 22px;">
            Investigate suspicious domains, IP addresses, URLs, and file hashes across verified threat feeds.
            Explore evidence-backed infrastructure correlation graphs, inspect source provenance, and export OASIS STIX 2.1 bundles.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    # Universal Prominent Search Box (No sign-in required)
    with st.container(border=True, key="home-universal-search-card"):
        st.markdown(
            """
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; flex-wrap: wrap; gap: 8px;">
                <h3 style="margin: 0; font-size: 1.15rem; color: #F0F3FA;">Universal Threat Search</h3>
                <span class="ig-badge ig-badge-active" style="text-transform: none; font-size: 0.74rem;">Anonymous Public Search</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.caption("Search across indexed public threat collections and external OSINT without creating an account:")

        with st.form("home_search_form", border=False):
            c_input, c_btn = st.columns([3.8, 1.2])
            with c_input:
                search_query = st.text_input(
                    "Search indicator",
                    placeholder="Enter domain, IPv4, IPv6, URL, or hash (MD5, SHA-1, SHA-256)...",
                    label_visibility="collapsed",
                    key="home_search_input",
                )
            with c_btn:
                search_clicked = st.form_submit_button("Investigate", type="primary", use_container_width=True)

            if search_clicked and search_query.strip():
                st.session_state["nav_page"] = "Threat Lookup"
                st.session_state["lookup_search_query"] = search_query.strip()
                st.rerun()

        # Instant syntax validation helper
        current_val = st.session_state.get("home_search_input", "")
        if current_val.strip():
            is_valid, norm_val, ioc_type, err = detect_and_normalize_ioc(current_val.strip())
            if is_valid and ioc_type and norm_val:
                st.markdown(
                    f"""
                    <div style="display: flex; align-items: center; gap: 8px; margin-top: 8px;">
                        <span style="font-size: 0.80rem; color: #9BA3B8;">Detected format:</span>
                        <span class="ig-badge ig-badge-domain" style="text-transform: uppercase;">{ioc_type.value}</span>
                        <code style="color: #00E5A3;">{norm_val}</code>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    f"""
                    <div style="color: #EF4444; font-size: 0.82rem; margin-top: 6px;">
                        {err or "Format not recognized. Enter a valid domain, IP address, URL, or hash."}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        # Floating UI Syntax Reference Examples
        sample_syntax_examples = [
            {"value": "c2-node.example.org", "label": "Syntax Reference: FQDN Domain", "type": "Domain"},
            {"value": "198.51.100.27", "label": "Syntax Reference: IPv4 Address", "type": "IPv4"},
            {"value": "2001:db8::1", "label": "Syntax Reference: IPv6 Address", "type": "IPv6"},
            {
                "value": "http://payload-stage.example.net/dropper.bin",
                "label": "Syntax Reference: HTTP URL",
                "type": "URL",
            },
            {
                "value": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                "label": "Syntax Reference: SHA-256 Digest",
                "type": "SHA-256",
            },
        ]
        render_floating_search_helper(
            sample_queries=sample_syntax_examples,
            target_input_selector="[data-testid='stTextInput'] input",
            container_key="home-search-floating",
        )

    # Real Feed Synchronization Status & Honest Metrics
    db = get_active_db_manager()
    feed_summary = provider_registry.get_public_sources_summary(db=db)
    total_public_indicators = db.count_indicators(public_only=True)
    public_indicators = db.list_indicators(limit=10000, public_only=True)

    # Compute actual observable category distribution from database
    dom_count = sum(1 for i in public_indicators if i.type.value == "domain")
    ip_count = sum(1 for i in public_indicators if i.type.value in ("ipv4", "ipv6"))
    url_count = sum(1 for i in public_indicators if i.type.value == "url")
    hash_count = sum(1 for i in public_indicators if i.type.value in ("md5", "sha1", "sha256"))

    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.15rem; color: #F0F3FA;'>Public Threat Intelligence Overview</h3>",
        unsafe_allow_html=True,
    )

    f1, f2, f3 = st.columns(3)
    with f1:
        tf_info = next((f for f in feed_summary if f["provider_id"] == "threatfox"), None)
        tf_status = tf_info["sync_status"] if tf_info else "never_run"
        tf_updated = tf_info["last_update"] if tf_info else None
        tf_count = (tf_info.get("records_count") or tf_info.get("indicators_collected") or 0) if tf_info else 0
        tf_val, tf_sub, b_label, b_class = get_provider_display_status(tf_status, tf_count, tf_updated)
        render_metric_card(
            title="abuse.ch ThreatFox",
            value=tf_val,
            subtitle=tf_sub,
            badge_text=b_label,
            badge_class=b_class,
        )
    with f2:
        uh_info = next((f for f in feed_summary if f["provider_id"] == "urlhaus"), None)
        uh_status = uh_info["sync_status"] if uh_info else "never_run"
        uh_updated = uh_info["last_update"] if uh_info else None
        uh_count = (uh_info.get("records_count") or uh_info.get("indicators_collected") or 0) if uh_info else 0
        uh_val, uh_sub, b_label, b_class = get_provider_display_status(uh_status, uh_count, uh_updated)
        render_metric_card(
            title="abuse.ch URLhaus",
            value=uh_val,
            subtitle=uh_sub,
            badge_text=b_label,
            badge_class=b_class,
        )
    with f3:
        render_metric_card(
            title="Public Threat Corpus",
            value=f"{total_public_indicators:,}",
            subtitle="Verified public observables",
            badge_text="Available" if total_public_indicators > 0 else "No data received yet",
            badge_class="ig-badge-active" if total_public_indicators > 0 else "ig-badge-stale",
        )

    # Observable Category Breakdown Row
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.15rem; color: #F0F3FA;'>Indexed Observable Breakdown</h3>",
        unsafe_allow_html=True,
    )
    b1, b2, b3, b4 = st.columns(4)
    with b1:
        render_metric_card(
            title="Domains",
            value=f"{dom_count:,}",
            subtitle="DNS infrastructure" if dom_count > 0 else "0 indexed",
            badge_text="Host",
            badge_class="ig-badge-domain",
        )
    with b2:
        render_metric_card(
            title="IP Addresses",
            value=f"{ip_count:,}",
            subtitle="IPv4 / IPv6 addresses" if ip_count > 0 else "0 indexed",
            badge_text="Network",
            badge_class="ig-badge-ipv4",
        )
    with b3:
        render_metric_card(
            title="Malicious URLs",
            value=f"{url_count:,}",
            subtitle="Distribution endpoints" if url_count > 0 else "0 indexed",
            badge_text="Payload",
            badge_class="ig-badge-url",
        )
    with b4:
        render_metric_card(
            title="File Hashes",
            value=f"{hash_count:,}",
            subtitle="MD5 / SHA-1 / SHA-256" if hash_count > 0 else "0 indexed",
            badge_text="Digest",
            badge_class="ig-badge-hash",
        )

    if total_public_indicators == 0:
        st.markdown(
            """
            <div class="ig-callout" style="margin-top: 16px;">
                <div style="font-weight: 600; color: #F0F3FA; font-size: 0.90rem; margin-bottom: 4px;">
                    Corpus Status
                </div>
                <div style="font-size: 0.84rem; color: #9BA3B8; line-height: 1.5;">
                    No verified public indicators are currently indexed in the active database.
                    Public intelligence synchronizes incrementally from authorized upstream feeds.
                    Synthetic and test data have been strictly quarantined to maintain public trust.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Section Navigation Directory
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.15rem; color: #F0F3FA;'>Public Platform Sections</h3>",
        unsafe_allow_html=True,
    )
    with st.container(border=True, key="home-sections-nav"):
        n1, n2, n3 = st.columns(3)
        with n1:
            st.markdown(
                """
                <div style="padding: 10px; background: #13161F; border: 1px solid #252B3D; border-radius: 6px; margin-bottom: 8px;">
                    <div style="font-weight: 600; color: #00E5A3; font-size: 0.92rem;">🔍 Threat Lookup</div>
                    <div style="font-size: 0.78rem; color: #9BA3B8; margin-top: 4px; line-height: 1.45;">
                        Single-observable search, normalized matching, and on-demand AlienVault OTX community enrichment.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Open Threat Lookup", use_container_width=True, key="home_nav_lookup"):
                st.session_state["nav_page"] = "Threat Lookup"
                st.rerun()

        with n2:
            st.markdown(
                """
                <div style="padding: 10px; background: #13161F; border: 1px solid #252B3D; border-radius: 6px; margin-bottom: 8px;">
                    <div style="font-weight: 600; color: #38BDF8; font-size: 0.92rem;">☍ Relationship Explorer</div>
                    <div style="font-size: 0.78rem; color: #9BA3B8; margin-top: 4px; line-height: 1.45;">
                        Interactive correlation graph, node inspector, path analyzer, and OTX pulse context networks.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Open Relationship Explorer", use_container_width=True, key="home_nav_graph"):
                st.session_state["nav_page"] = "Relationship Explorer"
                st.rerun()

        with n3:
            st.markdown(
                """
                <div style="padding: 10px; background: #13161F; border: 1px solid #252B3D; border-radius: 6px; margin-bottom: 8px;">
                    <div style="font-weight: 600; color: #818CF8; font-size: 0.92rem;">📊 Threat Intelligence</div>
                    <div style="font-size: 0.78rem; color: #9BA3B8; margin-top: 4px; line-height: 1.45;">
                        Observable distribution charts, temporal lifecycle aging, and filterable intelligence table.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Open Threat Intelligence", use_container_width=True, key="home_nav_intel"):
                st.session_state["nav_page"] = "Threat Intelligence"
                st.rerun()

        n4, n5, _ = st.columns([1, 1, 1])
        with n4:
            st.markdown(
                """
                <div style="padding: 10px; background: #13161F; border: 1px solid #252B3D; border-radius: 6px; margin-bottom: 8px;">
                    <div style="font-weight: 600; color: #E5A83B; font-size: 0.92rem;">🌐 Sources & Feeds</div>
                    <div style="font-size: 0.78rem; color: #9BA3B8; margin-top: 4px; line-height: 1.45;">
                        Provider registry, licensing compliance, CC0 attribution, and on-demand feed synchronization.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Open Sources & Feeds", use_container_width=True, key="home_nav_sources"):
                st.session_state["nav_page"] = "Sources & Feeds"
                st.rerun()

        with n5:
            st.markdown(
                """
                <div style="padding: 10px; background: #13161F; border: 1px solid #252B3D; border-radius: 6px; margin-bottom: 8px;">
                    <div style="font-weight: 600; color: #C084FC; font-size: 0.92rem;">⤓ Export STIX</div>
                    <div style="font-size: 0.78rem; color: #9BA3B8; margin-top: 4px; line-height: 1.45;">
                        OASIS STIX 2.1 compliant bundle generator with automated schema validation and download.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Open STIX Export", use_container_width=True, key="home_nav_stix"):
                st.session_state["nav_page"] = "Export STIX"
                st.rerun()

    # Supported Observable Formats
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.15rem; color: #F0F3FA;'>Supported Observable Formats</h3>",
        unsafe_allow_html=True,
    )

    with st.container(border=True, key="home-formats-card"):
        c1, c2 = st.columns(2)
        with c1:
            st.markdown(
                """
                <div style="font-size: 0.88rem; line-height: 1.85;">
                    <div><span class="ig-badge ig-badge-domain">Domain</span> RFC 1035 FQDNs (e.g. <code>c2-node.example.org</code>)</div>
                    <div><span class="ig-badge ig-badge-ipv4">IPv4</span> RFC 791 IPv4 addresses (e.g. <code>198.51.100.27</code>)</div>
                    <div><span class="ig-badge ig-badge-ipv6">IPv6</span> RFC 4291 IPv6 addresses (e.g. <code>2001:db8::1</code>)</div>
                    <div><span class="ig-badge ig-badge-url">URL</span> Standard HTTP/HTTPS endpoints (e.g. <code>https://...</code>)</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                """
                <div style="font-size: 0.88rem; line-height: 1.85;">
                    <div><span class="ig-badge ig-badge-hash">MD5</span> 32-character hexadecimal digest</div>
                    <div><span class="ig-badge ig-badge-hash">SHA-1</span> 40-character hexadecimal digest</div>
                    <div><span class="ig-badge ig-badge-hash">SHA-256</span> 64-character hexadecimal digest</div>
                    <div><span class="ig-badge ig-badge-active">Defanged</span> Automated refanging (<code>hxxp://</code>, <code>[.]</code>)</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Forensic Methodology & Legal Notice
    st.markdown(
        """
        <div class="ig-callout" style="margin-top: 24px; padding: 16px; background: #161922; border-left: 3px solid #38BDF8; border-radius: 6px;">
            <div style="font-weight: 600; color: #F0F3FA; font-size: 0.90rem; margin-bottom: 4px;">
                Forensic Methodology & Honest Timestamp Principles
            </div>
            <div style="font-size: 0.84rem; color: #9BA3B8; line-height: 1.55;">
                IntelGraph evaluates multi-source corroboration, source reliability, and observation recency using transparent mathematical heuristics. <strong>Evidence confidence does not represent probability of maliciousness.</strong> The absence of an indicator in currently indexed feeds does not guarantee that it is safe.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
