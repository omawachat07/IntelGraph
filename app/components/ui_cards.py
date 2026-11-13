"""
IntelGraph Design System - UI Components & Cards (M10.3 Premium UI Edition).
Provides clean, accessible, non-emojified intelligence presentation components:
- Metric cards with explicit reporting context and semantic accent borders
- Type badges and freshness indicators for Domain, IPv4, IPv6, URL, MD5, SHA1, SHA256
- Copyable observables with Floating UI anchor-positioned tooltips
- Observation provenance cards detailing Admiralty ratings and collection timestamps
- Purposeful empty states with clear resolution pathways
- Comprehensive Indicator Lookup result cards
"""

import html
import textwrap

import streamlit as st

from app.components.floating_ui import render_copy_button
from intelgraph.aging.lifecycle import AgingStatus
from intelgraph.indicators.models import Observation
from intelgraph.indicators.types import IOCType


def render_metric_card(
    title: str,
    value: str,
    subtitle: str,
    badge_text: str | None = None,
    badge_class: str = "ig-badge-domain",
) -> None:
    """Render an analytical metric card with clean typography and explicit context."""
    badge_html = f'<span class="ig-badge {badge_class}">{badge_text}</span>' if badge_text else ""
    card_html = f"""
<div class="ig-metric-card">
    <div class="ig-metric-title">
        <span>{html.escape(title)}</span>
        {badge_html}
    </div>
    <div class="ig-metric-value">{html.escape(str(value))}</div>
    <div class="ig-metric-subtitle">{html.escape(subtitle)}</div>
</div>
"""
    st.markdown(textwrap.dedent(card_html).strip(), unsafe_allow_html=True)


def get_type_badge(ioc_type: IOCType | str) -> str:
    """Generate restrained text badge for indicator type without emojis."""
    val = ioc_type.value if hasattr(ioc_type, "value") else str(ioc_type).lower()
    if "domain" in val:
        return '<span class="ig-badge ig-badge-domain">Domain</span>'
    elif "ipv4" in val:
        return '<span class="ig-badge ig-badge-ipv4">IPv4</span>'
    elif "ipv6" in val:
        return '<span class="ig-badge ig-badge-ipv6">IPv6</span>'
    elif "url" in val:
        return '<span class="ig-badge ig-badge-url">URL</span>'
    elif "md5" in val:
        return '<span class="ig-badge ig-badge-hash">MD5</span>'
    elif "sha1" in val:
        return '<span class="ig-badge ig-badge-hash">SHA-1</span>'
    elif "sha256" in val:
        return '<span class="ig-badge ig-badge-hash">SHA-256</span>'
    else:
        return f'<span class="ig-badge ig-badge-hash">{html.escape(val.upper())}</span>'


def get_confidence_pill(score: float) -> str:
    """Generate restrained rating pill for evidence confidence score."""
    if score >= 75.0:
        cls = "ig-conf-high"
        label = "High Confidence"
    elif score >= 50.0:
        cls = "ig-conf-med"
        label = "Moderate Confidence"
    else:
        cls = "ig-conf-low"
        label = "Limited Confidence"
    return f'<span class="ig-conf-pill {cls}">{score:.0f}/100 &bull; {label}</span>'


def get_aging_badge(status: AgingStatus, days: int) -> str:
    """Generate restrained lifecycle badge for indicator freshness."""
    if status == AgingStatus.ACTIVE:
        return f'<span class="ig-badge ig-badge-active">Active ({days}d)</span>'
    elif status == AgingStatus.AGING:
        return f'<span class="ig-badge ig-badge-aging">Aging ({days}d)</span>'
    else:
        return f'<span class="ig-badge ig-badge-stale">Stale ({days}d)</span>'


def render_empty_state(
    title: str = "No intelligence records located",
    description: str = "No indicators match the selected query or filter criteria. Adjust your search or inspect active feeds.",
    action_button: str | None = None,
    action_key: str = "empty-state-action",
) -> bool:
    """Render a clean, purposeful empty state notification with actionable resolution."""
    state_html = f"""
    <div class="ig-card" style="text-align: center; padding: 44px 24px;">
        <div style="display: inline-block; width: 44px; height: 44px; border-radius: 50%; background: rgba(0, 229, 163, 0.1); border: 1px solid rgba(0, 229, 163, 0.3); line-height: 44px; font-size: 20px; color: #00E5A3; margin-bottom: 14px;">
            ◎
        </div>
        <h3 style="margin-bottom: 8px; color: #F0F3FA;">{html.escape(title)}</h3>
        <p style="color: #9BA3B8; max-width: 520px; margin: 0 auto 18px auto; font-size: 0.90rem; line-height: 1.5;">
            {html.escape(description)}
        </p>
    </div>
    """
    st.markdown(textwrap.dedent(state_html).strip(), unsafe_allow_html=True)
    if action_button:
        col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
        with col_btn:
            return st.button(action_button, type="primary", use_container_width=True, key=action_key)
    return False


def render_observation_provenance_card(obs: Observation, index: int = 1) -> None:
    """Render an individual observation record with explicit collection time and source provenance."""
    if obs.source_reliability is not None:
        if obs.source_reliability >= 0.9:
            admiralty_grade = "A"
        elif obs.source_reliability >= 0.75:
            admiralty_grade = "B"
        elif obs.source_reliability >= 0.55:
            admiralty_grade = "C"
        elif obs.source_reliability >= 0.35:
            admiralty_grade = "D"
        elif obs.source_reliability >= 0.15:
            admiralty_grade = "E"
        else:
            admiralty_grade = "F"
        reliability_badge = f"Reliability: {obs.source_reliability * 100:.0f}% (Grade {admiralty_grade})"
    else:
        admiralty_grade = "F"
        reliability_badge = "Reliability: Unassessed (Grade F)"

    if obs.observed_time:
        observed_display = obs.observed_time.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        ingest_str = obs.ingested_at.strftime("%Y-%m-%d %H:%M:%S UTC") if obs.ingested_at else "Recorded"
        raw_note = f" (Raw: '{obs.raw_observed_time}')" if obs.raw_observed_time else ""
        observed_display = f"Undated observation{raw_note} — Ingested: {ingest_str}"

    safe_source = html.escape(obs.source_name)
    safe_ref = html.escape(obs.source_ref or "None")
    safe_desc = html.escape(obs.evidence_description or "Documented observation telemetry.")

    obs_html = f"""
    <div class="ig-card-secondary" style="margin-bottom: 10px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; flex-wrap: wrap; gap: 6px;">
            <span style="font-weight: 600; color: #F0F3FA; font-size: 0.88rem;">
                Observation #{index}: {safe_source}
            </span>
            <span class="ig-badge ig-badge-domain">
                {reliability_badge}
            </span>
        </div>
        <div style="font-size: 0.78rem; color: #9BA3B8; margin-bottom: 8px;">
            <span>Reference: <code class="ig-mono">{safe_ref}</code></span>
            <span style="margin: 0 8px;">|</span>
            <span>Observed: <span class="ig-mono">{observed_display}</span></span>
        </div>
        <div style="font-size: 0.84rem; color: #F0F3FA; background-color: #161922; border: 1px solid #252B3D; padding: 10px 14px; border-radius: 4px; line-height: 1.45;">
            {safe_desc}
        </div>
    </div>
    """
    st.markdown(textwrap.dedent(obs_html).strip(), unsafe_allow_html=True)


def render_copyable_observable_header(
    observable: str,
    ioc_type: IOCType | str,
    aging_status: AgingStatus | None = None,
    days_seen: int | None = None,
    button_suffix: str = "hdr",
) -> None:
    """
    Render observable header with type badge, freshness, and an anchor-positioned Floating UI copy button.
    """
    type_badge = get_type_badge(ioc_type)
    aging_html = get_aging_badge(aging_status, days_seen or 0) if aging_status else ""
    safe_val = html.escape(observable)

    c_left, c_copy = st.columns([5, 1])
    with c_left:
        st.markdown(
            f"""
            <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px; flex-wrap: wrap;">
                {type_badge}
                {aging_html}
                <span class="ig-badge ig-badge-domain" style="text-transform: uppercase;">Public Corpus</span>
            </div>
            <h3 style="font-family: 'IBM Plex Mono', monospace; font-size: 1.35rem; color: #F0F3FA; word-break: break-all; margin: 4px 0;">
                {safe_val}
            </h3>
            """,
            unsafe_allow_html=True,
        )
    with c_copy:
        st.markdown("<div style='height: 20px;'></div>", unsafe_allow_html=True)
        render_copy_button(value=observable, button_id=f"ioc-copy-{button_suffix}", label="Copy")
