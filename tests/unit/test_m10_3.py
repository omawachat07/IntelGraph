"""
IntelGraph M10.3 Premium UI Redesign, Floating Interactions & Public Polish Test Suite.

Verifies:
1. QA Banner text in app/main.py strictly removes 'intelgraph_qa.db' and matches user-facing specification.
2. Public navigation is strictly 6 public items without API Documentation.
3. Floating UI component and UMD bundles are present and functional.
4. Node visual styling map in IntelligenceGraph properly defines IOCType.URL with distinct color and shape.
5. Authoritative DESIGN.md specifies v2.3.0, 4 target viewports, and Floating UI positioning rules.
6. Design tokens in CUSTOM_CSS include responsive media queries, floating UI classes, and heading anchor cleanup.
7. Public view files do not expose internal paths, .db filenames, or server ports.
"""

from pathlib import Path

from app.components.floating_ui import get_floating_ui_script
from app.components.styles import CUSTOM_CSS
from app.components.ui_cards import get_type_badge
from app.main import PUBLIC_NAV_OPTIONS
from intelgraph.correlation.graph import NODE_STYLE_MAP
from intelgraph.indicators.types import IOCType


def test_public_navigation_structure():
    """Verify strictly 6 public navigation items."""
    expected = [
        "Home",
        "Threat Lookup",
        "Relationship Explorer",
        "Threat Intelligence",
        "Sources & Feeds",
        "Export STIX",
    ]
    assert PUBLIC_NAV_OPTIONS == expected
    assert len(PUBLIC_NAV_OPTIONS) == 6
    assert "API Documentation" not in PUBLIC_NAV_OPTIONS


def test_qa_banner_contains_no_db_filenames():
    """Verify QA banner in app/main.py does not expose database filenames."""
    main_py = (Path(__file__).resolve().parent.parent.parent / "app" / "main.py").read_text(encoding="utf-8")

    # Strictly forbidden
    assert "intelgraph_qa.db" not in main_py
    assert "intelgraph.db" not in main_py

    # Strictly required user-facing wording
    assert "LOCAL QA ENVIRONMENT" in main_py
    assert "Demonstration data is being displayed for testing" in main_py
    assert "These records are synthetic and are not genuine threat intelligence" in main_py


def test_floating_ui_bundle_and_script_generation():
    """Verify Floating UI UMD script bundle is populated and non-empty."""
    script = get_floating_ui_script()
    assert "FloatingUIDOM" in script
    assert "computePosition" in script
    assert len(script) > 1000


def test_node_style_map_includes_url():
    """Verify IOCType.URL has distinctive purple styling and triangleDown shape."""
    assert IOCType.URL in NODE_STYLE_MAP
    url_style = NODE_STYLE_MAP[IOCType.URL]
    assert url_style["color"] == "#C084FC"
    assert url_style["shape"] == "triangleDown"


def test_get_type_badge_supports_url():
    """Verify get_type_badge generates purple badge for URL observables."""
    badge = get_type_badge(IOCType.URL)
    assert "ig-badge-url" in badge
    assert "URL" in badge


def test_custom_css_design_tokens_and_responsive_rules():
    """Verify design tokens, floating classes, and responsive breakpoints in CUSTOM_CSS."""
    assert "#0D0F14" in CUSTOM_CSS  # Canvas
    assert "#161922" in CUSTOM_CSS  # Surface
    assert "#00E5A3" in CUSTOM_CSS  # Primary mint accent
    assert "#38BDF8" in CUSTOM_CSS  # Cyan / sky blue
    assert "#C084FC" in CUSTOM_CSS  # Purple URL badge

    # Floating UI classes
    assert ".ig-floating-panel" in CUSTOM_CSS
    assert ".ig-floating-tooltip" in CUSTOM_CSS
    assert ".ig-copy-btn" in CUSTOM_CSS

    # Responsive breakpoints
    assert "@media (max-width: 1024px)" in CUSTOM_CSS
    assert "@media (max-width: 768px)" in CUSTOM_CSS

    # Header anchor cleanup
    assert ".stMarkdown a.header-anchor" in CUSTOM_CSS


def test_design_md_authoritative_rules():
    """Verify DESIGN.md defines v2.3.0, 4 viewports, and Floating UI principles."""
    design_md = (Path(__file__).resolve().parent.parent.parent / "DESIGN.md").read_text(encoding="utf-8")
    assert "2.3.0" in design_md
    assert "Floating UI" in design_md
    assert "1440 × 900" in design_md
    assert "1280 × 800" in design_md
    assert "768 × 1024" in design_md
    assert "390 × 844" in design_md
    assert "LOCAL QA ENVIRONMENT" in design_md


def test_no_internal_disclosures_in_public_view_source():
    """Audit all public page source code for internal filesystem paths or port numbers."""
    pages_dir = Path(__file__).resolve().parent.parent.parent / "app" / "pages"
    for page_file in pages_dir.glob("*.py"):
        content = page_file.read_text(encoding="utf-8")
        assert "C:\\IntelGraph" not in content
        assert "intelgraph_qa.db" not in content
        assert "localhost:8000" not in content
        assert "INTELGRAPH_AUTH_ENABLED" not in content
