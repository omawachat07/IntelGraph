"""
IntelGraph Design System - UI Components & Cards.
Provides clean, accessible, non-emojified intelligence presentation components:
- Metric cards with explicit reporting context
- Type badges and freshness indicators
- Monospace copyable indicator formatters
- Observation provenance cards
- Empty states with actionable guidance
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
    badge_text: Optional[str] = None,
    badge_class: str = "ig-badge-domain"
) -> None:
    """Render an analytical metric card with clean typography and explicit context."""
    badge_html = f'<span class="ig-badge {badge_class}">{badge_text}</span>' if badge_text else ""
    html = f"""
    <div class="ig-metric-card">
        <div class="ig-metric-title">
            <span>{title}</span>
            {badge_html}
        </div>
        <div class="ig-metric-value">{value}</div>
        <div class="ig-metric-subtitle">{subtitle}</div>
    </div>
    """
    st.markdown(html, unsafe_allow_html=True)


def get_type_badge(ioc_type: IOCType) -> str:
    """Generate restrained text badge for indicator type without emojis."""
    val = ioc_type.value if hasattr(ioc_type, "value") else str(ioc_type).lower()
    if "domain" in val:
        return '<span class="ig-badge ig-badge-domain">Domain</span>'
    elif "ipv4" in val:
        return '<span class="ig-badge ig-badge-ipv4">IPv4</span>'
    elif "ipv6" in val:
        return '<span class="ig-badge ig-badge-ipv6">IPv6</span>'
    elif "md5" in val:
        return '<span class="ig-badge ig-badge-hash">MD5</span>'
    elif "sha1" in val:
        return '<span class="ig-badge ig-badge-hash">SHA-1</span>'
    elif "sha256" in val:
        return '<span class="ig-badge ig-badge-hash">SHA-256</span>'
    else:
        return f'<span class="ig-badge ig-badge-hash">{val.upper()}</span>'


def get_confidence_pill(score: float) -> str:
    """Generate restrained rating pill for evidence confidence score."""
    if score >= 75.0:
        cls = "ig-conf-high"
        label = "High"
    elif score >= 50.0:
        cls = "ig-conf-med"
        label = "Moderate"
    else:
        cls = "ig-conf-low"
        label = "Limited"
    return f'<span class="ig-conf-pill {cls}">{score:.0f}/100 - {label}</span>'


def get_aging_badge(status: AgingStatus, days: int) -> str:
    """Generate restrained lifecycle badge for indicator freshness."""
    if status == AgingStatus.ACTIVE:
        return f'<span class="ig-badge ig-badge-active">Active ({days}d)</span>'
    elif status == AgingStatus.AGING:
        return f'<span class="ig-badge ig-badge-aging">Aging ({days}d)</span>'
    else:
        return f'<span class="ig-badge ig-badge-stale">Stale ({days}d)</span>'


def render_empty_state(
    title: str = "No records located",
    description: str = "No indicators match the selected criteria. Adjust filters or import a dataset.",
    action_button: Optional[str] = None
) -> bool:
    """Render a clean, restrained empty state notification."""
    html = f"""
    <div class="ig-card" style="text-align: center; padding: 36px 20px;">
        <h3 style="margin-bottom: 6px; color: #282C3D;">{title}</h3>
        <p style="color: #666B7C; max-width: 500px; margin: 0 auto 16px auto; font-size: 0.88rem;">
            {description}
        </p>
    </div>
    """
    st.markdown(html, unsafe_allow_html=True)
    if action_button:
        return st.button(action_button, type="primary")
    return False


def render_observation_provenance_card(obs: Observation, index: int = 1) -> None:
    """Render an individual observation record with explicit collection time and source provenance."""
    admiralty_grade = "A" if obs.source_reliability >= 0.9 else (
        "B" if obs.source_reliability >= 0.75 else (
            "C" if obs.source_reliability >= 0.55 else (
                "D" if obs.source_reliability >= 0.35 else (
                    "E" if obs.source_reliability >= 0.15 else "F"
                )
            )
        )
    )
    st.markdown(f"""
    <div class="ig-card-secondary" style="margin-bottom: 10px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
            <span style="font-weight: 600; color: #282C3D; font-size: 0.88rem;">
                Observation #{index}: {obs.source_name}
            </span>
            <span class="ig-badge ig-badge-domain">
                Reliability: {obs.source_reliability * 100:.0f}% (Grade {admiralty_grade})
            </span>
        </div>
        <div style="font-size: 0.78rem; color: #666B7C; margin-bottom: 6px;">
            <span>Reference: <code class="ig-mono">{obs.source_ref or 'None'}</code></span>
            <span style="margin: 0 8px;">|</span>
            <span>Observed: <span class="ig-mono">{obs.observed_time.strftime('%Y-%m-%d %H:%M:%S UTC')}</span></span>
        </div>
        <div style="font-size: 0.84rem; color: #282C3D; background-color: #FFFFFF; border: 1px solid #DCDDE7; padding: 8px 12px; border-radius: 4px;">
            {obs.evidence_description or 'No contextual description provided with observation.'}
        </div>
    </div>
    """, unsafe_allow_html=True)
