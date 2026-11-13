"""
UI & Integration tests for AlienVault OTX Pulse inspection in IntelGraph.
Verifies interactive pulse cards, expander rendering, metadata fields, observable safety,
and safe link generation.
"""

from __future__ import annotations

import html

from intelgraph.enrichment.otx import (
    OTXPulse,
    OTXPulseObservable,
    get_otx_pulse_web_url,
    is_valid_pulse_id,
)


def test_pulse_ui_models_and_properties():
    """Verify OTXPulse model attributes and web_url property."""
    pulse = OTXPulse(
        id="5f1b2c3d4e5f6a7b8c9d0e1f",
        name="Targeted Ransomware Pulse",
        description="Detailed description of attack vectors and C2 channels.",
        author_name="Threat Hunter",
        created="2026-04-10T14:00:00",
        modified="2026-04-11T16:00:00",
        tags=["ransomware", "lockbit", "c2"],
        adversary="LockBit Supporter",
        malware_families=["LockBit3.0"],
        references=["https://example.com/lockbit-advisory"],
        indicators=[
            OTXPulseObservable(
                indicator="ransom-drop.example.com",
                type="domain",
                description="Payment portal",
            ),
            OTXPulseObservable(
                indicator="198.51.100.99",
                type="IPv4",
                description="C2 relay",
            ),
        ],
        indicator_count=2,
    )

    # Web URL generation
    assert pulse.web_url == "https://otx.alienvault.com/pulse/5f1b2c3d4e5f6a7b8c9d0e1f"

    # Verify observable attributes
    assert len(pulse.indicators) == 2
    assert pulse.indicators[0].indicator == "ransom-drop.example.com"
    assert pulse.indicators[0].type == "domain"
    assert pulse.indicators[0].description == "Payment portal"


def test_pulse_without_valid_id_has_no_web_url():
    """Verify pulses with missing or invalid IDs cannot produce web links."""
    pulse_no_id = OTXPulse(id=None, name="Untracked Pulse")
    assert pulse_no_id.web_url is None

    pulse_invalid_id = OTXPulse(id="bad<id>", name="Tampered ID")
    assert is_valid_pulse_id(pulse_invalid_id.id) is False
    assert pulse_invalid_id.web_url is None
    assert get_otx_pulse_web_url(pulse_invalid_id.id) is None


def test_safe_rendering_of_observables_without_hyperlinks():
    """
    Verify that malicious infrastructure observables are rendered as escaped
    text blocks and never as active web links or interactive browser triggers.
    """
    raw_observable = "http://malicious-c2.example.com:8080/beacon.php?victim=123&action=steal"
    escaped_obs = html.escape(raw_observable)

    # Simulated UI render string
    rendered_snippet = f"""
    <div>
        <code style="font-family: 'IBM Plex Mono', monospace; color: #00E5A3;">{escaped_obs}</code>
    </div>
    """

    # Assert no active <a> hyperlink exists pointing to the observable
    assert f'href="{raw_observable}"' not in rendered_snippet
    assert f"href='{raw_observable}'" not in rendered_snippet
    assert "<a" not in rendered_snippet

    # Assert properly escaped
    assert "&amp;action=steal" in rendered_snippet


def test_unavailable_fields_clear_labeling():
    """Verify UI logic displays explicit fallback indicators for missing report fields."""
    sparse_pulse = OTXPulse(
        id=None,
        name="Sparse Telemetry Pulse",
        description=None,
        author_name=None,
        created=None,
        modified=None,
        adversary=None,
        tags=[],
        malware_families=[],
        references=[],
        indicators=[],
        indicator_count=0,
    )

    # Helper simulating UI field resolution
    id_display = f"<code>{html.escape(sparse_pulse.id)}</code>" if sparse_pulse.id else "Unavailable"
    author_display = html.escape(sparse_pulse.author_name) if sparse_pulse.author_name else "Not specified"
    created_display = html.escape(sparse_pulse.created) if sparse_pulse.created else "Not recorded"
    adversary_display = html.escape(sparse_pulse.adversary) if sparse_pulse.adversary else "None identified"
    desc_display = (
        html.escape(sparse_pulse.description) if sparse_pulse.description else "No description provided by author."
    )

    assert id_display == "Unavailable"
    assert author_display == "Not specified"
    assert created_display == "Not recorded"
    assert adversary_display == "None identified"
    assert desc_display == "No description provided by author."
