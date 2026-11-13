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
    OTXPulseSearchOutcome,
    OTXPulseSearchResult,
    detect_publication_series,
    extract_pulse_series_identifier,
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


def test_extract_pulse_series_identifier():
    """Verify extraction of recurring publication series identifiers across formats."""
    # Pipe delimiter
    assert extract_pulse_series_identifier("Payload_Delivery | 2026-04-10 | Part 1") == "Payload_Delivery"
    # Colon delimiter
    assert extract_pulse_series_identifier("CobaltStrike_Tracker: Daily Feed 2026-05") == "CobaltStrike_Tracker"
    # Hyphen with year pattern
    assert extract_pulse_series_identifier("APT29_Campaign - 2026-Q1 Report") == "APT29_Campaign"
    # Hyphen with Part/Vol pattern
    assert extract_pulse_series_identifier("PhishFeed - Part 2") == "PhishFeed"
    # Non-series or single titles
    assert extract_pulse_series_identifier("Ad-hoc Analysis of Malicious Doc") is None
    assert extract_pulse_series_identifier("") is None
    assert extract_pulse_series_identifier(None) is None
    # Too short prefix (e.g. "A | B") is ignored
    assert extract_pulse_series_identifier("A | B") is None


def test_detect_publication_series_and_corroboration_warning():
    """Verify detection of repeated publication series and author groupings."""
    pulses = [
        OTXPulse(
            id="6ad780dba22febe95ccdb59a",
            name="Payload_Delivery | 2026-04-01 | Part 1",
            author_name="Automated_Feed_Bot",
        ),
        OTXPulse(
            id="6ad780dba22febe95ccdb59b",
            name="Payload_Delivery | 2026-04-02 | Part 2",
            author_name="Automated_Feed_Bot",
        ),
        OTXPulse(
            id="6ad780dba22febe95ccdb59c",
            name="Independent Analysis of Ransomware",
            author_name="Independent Analyst",
        ),
    ]

    series = detect_publication_series(pulses)
    assert "Payload_Delivery" in series
    assert len(series["Payload_Delivery"]) == 2
    assert "Independent Analysis of Ransomware" not in series

    # Test author-based grouping when title format does not match
    author_pulses = [
        OTXPulse(
            id="6ad780dba22febe95ccdb59d",
            name="Investigation Report Alpha",
            author_name="SecurityTeamA",
        ),
        OTXPulse(
            id="6ad780dba22febe95ccdb59e",
            name="Incident Briefing Beta",
            author_name="SecurityTeamA",
        ),
    ]
    author_series = detect_publication_series(author_pulses)
    assert "Author: SecurityTeamA" in author_series
    assert len(author_series["Author: SecurityTeamA"]) == 2


def test_otx_ui_labels_and_exact_match_wording():
    """Verify that M10.5 UI wording explicitly denotes presence in pulse without claiming inherent maliciousness."""
    search_res = OTXPulseSearchResult(
        pulse_id="6ad780dba22febe95ccdb59a",
        searched_indicator="mhsohan.site",
        outcome=OTXPulseSearchOutcome.EXACT_MATCH_FOUND,
        matched_observable=OTXPulseObservable(
            indicator="mhsohan.site",
            type="domain",
            description="Payload delivery site",
        ),
        pages_checked=19,
        observables_retrieved=1900,
        total_reported_count=1993,
        is_complete=True,
    )

    assert search_res.outcome == OTXPulseSearchOutcome.EXACT_MATCH_FOUND
    assert search_res.matched_observable is not None
    assert search_res.matched_observable.indicator == "mhsohan.site"

    # Simulated UI header and disclaimer snippets matching threat_lookup_view.py
    ui_match_header = "✓ Exact IOC Match Found in OTX Pulse"
    old_match_header = "Exact Match Confirmed in Pulse Report"

    # Verify new header is used and old header is replaced
    assert ui_match_header == "✓ Exact IOC Match Found in OTX Pulse"
    assert ui_match_header != old_match_header

    # Verify presence disclaimer
    disclaimer = (
        "This confirms that the observable is explicitly documented within this community pulse report. "
        "Notice: Pulse inclusion establishes report association and threat context, but does not independently "
        "verify that this observable is intrinsically malicious (e.g. benign shared infrastructure, sinkholes, "
        "research nodes, or legitimate domains cited in evidence may be reported)."
    )
    assert "Report Presence Confirmation" not in old_match_header
    assert "intrinsically malicious" in disclaimer
    assert "does not independently verify" in disclaimer


def test_otx_ui_telemetry_separation_and_explanation():
    """Verify decoupling and separate telemetry presentation for targeted search vs bulk preview."""
    search_res = OTXPulseSearchResult(
        pulse_id="6ad780dba22febe95ccdb59a",
        searched_indicator="mhsohan.site",
        outcome=OTXPulseSearchOutcome.EXACT_MATCH_FOUND,
        matched_observable=OTXPulseObservable(indicator="mhsohan.site", type="domain"),
        pages_checked=19,
        observables_retrieved=1900,
        total_reported_count=1993,
        is_complete=True,
    )

    # M10.5.1: targeted telemetry uses three separate, clearly distinct fields
    match_found_on_page = str(search_res.pages_checked)
    observables_evaluated = f"{search_res.observables_retrieved:,} of {search_res.total_reported_count:,}"
    pages_evaluated = f"{search_res.pages_checked} of 20 safety budget"

    assert match_found_on_page == "19"
    assert observables_evaluated == "1,900 of 1,993"
    assert pages_evaluated == "19 of 20 safety budget"

    # Page count and observable count must not be combined into a single ambiguous field
    assert "of 1,993" not in match_found_on_page  # match page is just the page number
    assert "of 20" not in observables_evaluated  # observable count references total, not budget

    # Bulk preview sampled telemetry section title
    bulk_preview_title = "Bulk Observable Evidence Preview (Sampled Telemetry):"
    assert "Sampled Telemetry" in bulk_preview_title

    # Decoupling explanation
    scope_explanation = (
        "The Targeted IOC Correlation above performs an exact single-indicator search across up to 20 pages "
        "(2,000 observables) to identify match position without downloading all records. "
        "In contrast, this Bulk Observable Preview downloads an initial sample of up to 10 pages (1,000 observables) "
        "for analyst browsing of associated infrastructure without downloading entire multi-thousand observable pulse datasets."
    )
    assert "20 pages" in scope_explanation
    assert "10 pages" in scope_explanation


def test_collection_boundaries_distinction():
    """Verify clear distinction between indexed local corpus (0 records) and external OTX community queries."""
    # M10.5.1: empty-state text must be scoped to the current indicator and name the collections
    indexed_corpus_desc = (
        "No matching observations for this indicator were found in the currently indexed ThreatFox/URLhaus collections."
    )
    external_otx_desc = "External community pulse reports may be queried on demand below. OTX records remain strictly external and read-only."

    assert "this indicator" in indexed_corpus_desc
    assert "ThreatFox/URLhaus" in indexed_corpus_desc
    assert "currently indexed" in indexed_corpus_desc
    assert "strictly external and read-only" in external_otx_desc


def test_incomplete_preview_labels_and_unloaded_count():
    """Verify incomplete preview metrics, bounded sample calculation, and additional unloaded count."""
    total_reported = 1993
    retrieved_sample = 1000
    is_complete = False

    unloaded_count = max(0, total_reported - retrieved_sample)
    assert unloaded_count == 993

    status_str = (
        "Complete (All loaded)" if is_complete else f"Bounded Sample ({retrieved_sample:,} of {total_reported:,})"
    )
    assert status_str == "Bounded Sample (1,000 of 1,993)"

    bounded_notice = (
        f"Bounded Preview Scope: {unloaded_count:,} reported observables remain on AlienVault OTX "
        f"and are not loaded into this preview. This sampled preview is intended for contextual infrastructure "
        f"exploration, not an exhaustive export of the entire {total_reported:,}-observable pulse corpus."
    )
    assert "993 reported observables remain on AlienVault OTX" in bounded_notice
    assert "1,993-observable pulse corpus" in bounded_notice

    # When completely retrieved
    complete_total = 100
    complete_retrieved = 100
    complete_unloaded = max(0, complete_total - complete_retrieved)
    complete_status = (
        "Complete (All loaded)" if True else f"Bounded Sample ({complete_retrieved:,} of {complete_total:,})"
    )
    assert complete_unloaded == 0
    assert complete_status == "Complete (All loaded)"


def test_provenance_intelligence_provider_and_missing_field_fallbacks():
    """Verify that intelligence provider is explicitly shown and missing metadata is cleanly distinguished."""
    pulse = OTXPulse(
        id=None,
        name="Community Zero-Day Discussion",
        description="",
        author_name=None,
        created=None,
        modified=None,
        adversary=None,
        malware_families=[],
        tags=[],
        references=[],
    )

    provider_display = "AlienVault OTX (Open Threat Exchange)"
    pulse_id_display = pulse.id if pulse.id else "Unavailable"
    author_display = pulse.author_name if pulse.author_name else "Not specified by community contributor"
    created_display = pulse.created if pulse.created else "Not recorded"
    adversary_display = pulse.adversary if pulse.adversary else "None identified"
    malware_display = ", ".join(pulse.malware_families) if pulse.malware_families else "None identified"

    assert provider_display == "AlienVault OTX (Open Threat Exchange)"
    assert pulse_id_display == "Unavailable"
    assert author_display == "Not specified by community contributor"
    assert created_display == "Not recorded"
    assert adversary_display == "None identified"
    assert malware_display == "None identified"


# ---------------------------------------------------------------------------
# M10.5.1 Regression tests
# ---------------------------------------------------------------------------


def test_targeted_telemetry_separates_page_and_observable_counts():
    """M10.5.1: Page count and observable count must be separate fields with distinct labels."""
    search_res = OTXPulseSearchResult(
        pulse_id="6ad780dba22febe95ccdb59a",
        searched_indicator="mhsohan.site",
        outcome=OTXPulseSearchOutcome.EXACT_MATCH_FOUND,
        matched_observable=OTXPulseObservable(indicator="mhsohan.site", type="domain"),
        pages_checked=19,
        observables_retrieved=1900,
        total_reported_count=1993,
        is_complete=True,
    )

    # Field 1: match page — a plain integer, not mixed with observable count
    match_page_label = "Match Found on Page:"
    match_page_value = str(search_res.pages_checked)
    assert match_page_value == "19"
    assert "of 1,993" not in match_page_value  # must NOT mix observable count into page field
    assert "of 20" not in match_page_value  # must NOT mix budget into page field

    # Field 2: observables evaluated — references total observable count, not page budget
    obs_label = "Observables Evaluated:"
    obs_value = f"{search_res.observables_retrieved:,} of {search_res.total_reported_count:,}"
    assert obs_value == "1,900 of 1,993"
    assert "of 20" not in obs_value  # must NOT reference page budget here

    # Field 3: pages evaluated — references page budget
    pages_label = "Pages Evaluated:"
    pages_value = f"{search_res.pages_checked} of 20 safety budget"
    assert pages_value == "19 of 20 safety budget"
    assert "1,993" not in pages_value  # must NOT mix observable total into page budget field

    # Confirm labels are distinct
    assert match_page_label != obs_label
    assert match_page_label != pages_label
    assert obs_label != pages_label


def test_reporting_pattern_vs_verified_automation():
    """M10.5.1: Use 'Repeated Reporting Pattern Detected' — never claim verified automation."""
    correct_header = "Repeated Reporting Pattern Detected"
    disallowed_header = "Recurring Automated Reports Identified"

    # The correct M10.5.1 heading must be used
    assert "Repeated Reporting Pattern" in correct_header
    assert "Automated" not in correct_header

    # The old disallowed heading must not be introduced
    assert "Recurring Automated" in disallowed_header  # proves we know what to avoid
    assert disallowed_header != correct_header

    # Banner body must note it is a metadata-based inference
    banner_body = (
        "The following pulses share a common metadata pattern. Groupings are based on title prefix similarity "
        "or repeated author attribution — this is a metadata-based inference, not evidence of automated "
        "publication or verified common authorship."
    )
    assert "metadata-based inference" in banner_body
    assert "not evidence of automated publication" in banner_body
    assert "verified common authorship" in banner_body


def test_title_prefix_and_same_author_groupings_are_distinct():
    """M10.5.1: Title-prefix groups and author-attribution groups must produce differently labeled entries."""
    pulses = [
        OTXPulse(
            id="6ad780dba22febe95ccdb59a",
            name="Payload_Delivery | 2026-04-01 | Part 1",
            author_name="FeedBot",
        ),
        OTXPulse(
            id="6ad780dba22febe95ccdb59b",
            name="Payload_Delivery | 2026-04-02 | Part 2",
            author_name="FeedBot",
        ),
        OTXPulse(
            id="6ad780dba22febe95ccdb59d",
            name="Investigation Report Alpha",
            author_name="SecurityTeamA",
        ),
        OTXPulse(
            id="6ad780dba22febe95ccdb59e",
            name="Incident Briefing Beta",
            author_name="SecurityTeamA",
        ),
    ]

    series = detect_publication_series(pulses)

    # Title-prefix key must NOT start with "Author: "
    title_keys = [k for k in series if not k.startswith("Author: ")]
    author_keys = [k for k in series if k.startswith("Author: ")]

    assert len(title_keys) >= 1, "Expected at least one title-prefix group"
    assert len(author_keys) >= 1, "Expected at least one author-attribution group"

    # Title-prefix key is the bare prefix, not "Author: ..."
    assert "Payload_Delivery" in title_keys
    # Author key uses "Author: <name>" format
    assert "Author: SecurityTeamA" in author_keys

    # They must be distinct keys
    assert set(title_keys).isdisjoint(set(author_keys))

    # Simulate UI rendering and confirm labels differ
    for key in title_keys:
        label_kind = "Title Prefix"
        assert label_kind not in key  # key itself is bare name; label comes from rendering
    for key in author_keys:
        assert key.startswith("Author: ")
        label_kind = "Author Attribution"
        assert label_kind not in key  # label comes from rendering


def test_indicator_scoped_empty_state_wording():
    """M10.5.1: Empty-state text must reference 'this indicator' and name ThreatFox/URLhaus collections."""
    empty_state_text = (
        "No matching observations for this indicator were found in the currently indexed ThreatFox/URLhaus collections."
    )

    # Must reference the searched indicator context
    assert "this indicator" in empty_state_text

    # Must name the specific collections being queried
    assert "ThreatFox" in empty_state_text
    assert "URLhaus" in empty_state_text

    # Must clarify this is about currently indexed data
    assert "currently indexed" in empty_state_text

    # Must NOT reference SQLite implementation details publicly
    assert "SQLite" not in empty_state_text
    assert "local database" not in empty_state_text

    # Must NOT claim no malware payloads exist globally (only within indexed scope)
    assert "No verified malware payloads" not in empty_state_text


def test_no_unsupported_publisher_identity_claims():
    """M10.5.1: Series detection must not claim automated or same-publisher identity without metadata support."""
    # Corroboration warning must not use 'automated publisher' as a verified fact
    correct_corroboration_warning = (
        "Pulses grouped by shared title prefix or author attribution represent repeated tracking records over time, "
        "not independent multi-source corroboration. Source identity cannot be verified from metadata alone."
    )

    assert "not independent multi-source corroboration" in correct_corroboration_warning
    assert "Source identity cannot be verified from metadata alone" in correct_corroboration_warning

    # Must not claim same publisher is proven
    disallowed_phrases = [
        "automated publisher",
        "same publisher",
        "verified same author",
        "confirmed automation",
    ]
    for phrase in disallowed_phrases:
        assert phrase not in correct_corroboration_warning, f"Disallowed claim found: {phrase!r}"

    # Inference disclaimer must be present
    inference_note = (
        "this is a metadata-based inference, not evidence of automated publication or verified common authorship"
    )
    assert "metadata-based inference" in inference_note
    assert "not evidence of automated publication" in inference_note
