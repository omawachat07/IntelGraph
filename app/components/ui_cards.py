"""
Reusable Floating UI Cards, Badges, and Visual Components for IntelGraph.
Provides humanized descriptions and clean HTML/markdown components.
"""

from typing import Optional, List
import streamlit as st
from intelgraph.indicators.types import IOCType
from intelgraph.indicators.models import IndicatorRecord, Observation
from intelgraph.aging.lifecycle import AgingStatus, AgingAssessment


def render_metric_card(
    title: str,
    value: str,
    subtitle: str,
    icon: str = "📊",
    badge_text: Optional[str] = None,
    badge_class: str = "ig-badge-domain"
) -> None:
    """Render a floating glassmorphic metric card with subtle glow."""
    badge_html = f'<span class="ig-badge {badge_class}">{badge_text}</span>' if badge_text else ""
    html = f"""
    <div class="ig-metric-card">
        <div class="ig-metric-title">
            <span>{icon} {title}</span>
            {badge_html}
        </div>
        <div class="ig-metric-value">{value}</div>
        <div class="ig-metric-subtitle">{subtitle}</div>
    </div>
    """
    st.markdown(html, unsafe_allow_html=True)


def get_type_badge(ioc_type: IOCType) -> str:
    """Generate HTML badge for indicator type."""
    val = ioc_type.value if hasattr(ioc_type, "value") else str(ioc_type)
    if "domain" in val:
        return f'<span class="ig-badge ig-badge-domain">🌐 Domain</span>'
    elif "ipv4" in val:
        return f'<span class="ig-badge ig-badge-ipv4">📍 IPv4</span>'
    elif "ipv6" in val:
        return f'<span class="ig-badge ig-badge-ipv6">📡 IPv6</span>'
    else:
        return f'<span class="ig-badge ig-badge-hash">📦 {val.upper()}</span>'


def get_confidence_pill(score: float) -> str:
    """Generate HTML pill for confidence score."""
    if score >= 75.0:
        cls = "ig-conf-high"
        label = "High"
    elif score >= 50.0:
        cls = "ig-conf-med"
        label = "Moderate"
    else:
        cls = "ig-conf-low"
        label = "Limited"
    return f'<span class="ig-conf-pill {cls}">{score:.0f}/100 ({label})</span>'


def get_aging_badge(status: AgingStatus, days: int) -> str:
    """Generate HTML badge for indicator freshness."""
    if status == AgingStatus.ACTIVE:
        return f'<span class="ig-badge ig-aging-active">🟢 Active ({days}d)</span>'
    elif status == AgingStatus.AGING:
        return f'<span class="ig-badge ig-aging-aging">🟡 Aging ({days}d)</span>'
    else:
        return f'<span class="ig-badge ig-aging-stale">⚪ Stale ({days}d)</span>'


def render_empty_state(
    title: str = "No indicators found",
    description: str = "No records match your selected criteria. Try adjusting filters or import a dataset.",
    action_button: Optional[str] = None
) -> bool:
    """Render an informative, friendly empty state card."""
    html = f"""
    <div class="ig-card" style="text-align: center; padding: 40px 20px;">
        <div style="font-size: 2.5rem; margin-bottom: 12px;">🛡️</div>
        <h3 style="color: #f8fafc; margin-bottom: 8px;">{title}</h3>
        <p style="color: #94a3b8; max-width: 480px; margin: 0 auto 16px auto; font-size: 0.92rem;">
            {description}
        </p>
    </div>
    """
    st.markdown(html, unsafe_allow_html=True)
    if action_button:
        return st.button(action_button, type="primary")
    return False


def render_observation_provenance_card(obs: Observation, index: int = 1) -> None:
    """Render an individual observation card detailing provenance and reliability."""
    admiralty_grade = "A" if obs.source_reliability >= 0.9 else (
        "B" if obs.source_reliability >= 0.75 else (
            "C" if obs.source_reliability >= 0.55 else "D"
        )
    )
    st.markdown(f"""
    <div class="ig-card" style="padding: 14px 18px; margin-bottom: 12px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
            <span style="font-weight: 600; color: #38bdf8; font-size: 0.92rem;">
                Observation #{index}: {obs.source_name}
            </span>
            <span class="ig-badge ig-badge-domain">
                Reliability: {obs.source_reliability * 100:.0f}% (Grade {admiralty_grade})
            </span>
        </div>
        <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 6px;">
            <b>Reference</b>: {obs.source_ref or 'None provided'} &nbsp;|&nbsp; 
            <b>Timestamp</b>: {obs.observed_time.strftime('%Y-%m-%d %H:%M UTC')}
        </div>
        <div style="font-size: 0.88rem; color: #e2e8f0; background: rgba(15, 23, 42, 0.5); padding: 8px 12px; border-radius: 6px;">
            {obs.evidence_description or 'No contextual description provided.'}
        </div>
    </div>
    """, unsafe_allow_html=True)
