"""
IntelGraph Design System - Dark Graphite Theme Stylesheet (M9.3 Public Product Edition).
Authoritative implementation of DESIGN.md specifications and Floating UI principles:
- Surface Palette: #0D0F14 (Canvas), #161922 (Surface), #1E2230 (Elevated), #13161F (Subtle)
- Accent: #00E5A3 (Electric Mint primary highlight), #00C78E (Hover)
- Borders: #252B3D (Primary), #1D2230 (Subtle)
- Text: #F0F3FA (Crisp high-contrast primary), #9BA3B8 (Readable secondary), #656D84 (Muted)
- Floating UI: Popovers, dialogs, dropdowns, tooltips at z-index 99999 with viewport containment
- Material Symbol & Icon Font Protection: Prevents ligature degradation
"""

CUSTOM_CSS = """
<style>
/* Import IBM Plex Sans & IBM Plex Mono fonts */
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600;700&family=IBM+Plex+Sans:wght@300;400;500;600;700&display=swap');

/* =============================================================================
   1. Base Canvas & Global Resets
   ============================================================================= */
html, body, .stApp, [data-testid="stAppViewContainer"] {
    background-color: #0D0F14 !important;
    color: #F0F3FA !important;
    font-family: 'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
}

[data-testid="stHeader"] {
    background-color: rgba(13, 15, 20, 0.85) !important;
    backdrop-filter: blur(8px);
}

/* =============================================================================
   2. Typography Discipline
   ============================================================================= */
h1, h2, h3, h4, h5, h6,
.stMarkdown p, .stText, .ig-text {
    font-family: 'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    color: #F0F3FA;
}

h2 {
    font-size: 1.35rem !important;
    font-weight: 700 !important;
    margin-bottom: 4px !important;
    letter-spacing: -0.01em;
}

h3 {
    font-size: 1.05rem !important;
    font-weight: 600 !important;
    margin-bottom: 4px !important;
}

.ig-page-subtitle {
    font-size: 0.88rem;
    color: #9BA3B8;
    margin-bottom: 18px;
    line-height: 1.45;
}

/* Monospace overrides for observables, hashes, and identifiers */
code, pre, .ig-mono, span[data-testid="stCode"] {
    font-family: 'IBM Plex Mono', 'SFMono-Regular', Consolas, monospace !important;
    font-size: 0.84rem !important;
    letter-spacing: -0.01em;
}

code {
    background-color: #13161F !important;
    color: #00E5A3 !important;
    border: 1px solid #252B3D !important;
    border-radius: 3px !important;
    padding: 2px 6px !important;
    user-select: all !important;
    word-break: break-all !important;
}

/* =============================================================================
   3. Material Symbols & Icons Preservation (Floating UI Guard)
   ============================================================================= */
[data-testid*="stIcon"],
[data-testid="stIconMaterial"],
.material-symbols-rounded,
.material-symbols-outlined,
[class*="material-symbols"],
[class*="material-icons"],
span[translate="no"],
div[data-testid="stDataFrame"] span[class*="material-symbols"],
[data-baseweb="popover"] span[class*="material-symbols"] {
    font-family: 'Material Symbols Rounded', 'Material Symbols Outlined', 'Material Icons' !important;
    font-style: normal !important;
    font-variant: normal !important;
    text-transform: none !important;
    line-height: 1 !important;
    letter-spacing: normal !important;
    word-wrap: normal !important;
    white-space: nowrap !important;
    direction: ltr !important;
    -webkit-font-smoothing: antialiased !important;
}

/* =============================================================================
   4. Sidebar & Public Navigation
   ============================================================================= */
section[data-testid="stSidebar"] {
    background-color: #12141C !important;
    border-right: 1px solid #252B3D !important;
}

section[data-testid="stSidebar"] .stRadio > label {
    display: none;
}

section[data-testid="stSidebar"] .stRadio > div {
    gap: 3px;
}

section[data-testid="stSidebar"] .stRadio > div > label {
    background-color: transparent !important;
    padding: 9px 14px !important;
    border-radius: 5px !important;
    border-left: 3px solid transparent !important;
    color: #9BA3B8 !important;
    font-size: 0.88rem !important;
    font-weight: 500 !important;
    transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease;
}

section[data-testid="stSidebar"] .stRadio > div > label:hover {
    background-color: rgba(30, 36, 54, 0.6) !important;
    color: #F0F3FA !important;
}

section[data-testid="stSidebar"] .stRadio > div > label[data-checked="true"],
section[data-testid="stSidebar"] .stRadio > div > label:has(input:checked) {
    background-color: #1E2436 !important;
    border-left: 3px solid #00E5A3 !important;
    color: #00E5A3 !important;
    font-weight: 600 !important;
}

/* Sidebar Brand Header */
.ig-sidebar-header {
    padding: 16px 8px 18px 8px;
    border-bottom: 1px solid #252B3D;
    margin-bottom: 16px;
}

.ig-sidebar-brand {
    display: flex;
    align-items: center;
    gap: 12px;
}

.ig-sidebar-logo-icon {
    width: 34px;
    height: 34px;
    flex-shrink: 0;
}

.ig-sidebar-title {
    font-size: 1.25rem;
    font-weight: 700;
    color: #F0F3FA;
    letter-spacing: -0.02em;
    line-height: 1.1;
}

.ig-brand-accent {
    color: #00E5A3;
}

.ig-sidebar-sub {
    font-size: 0.70rem;
    color: #656D84;
    font-weight: 600;
    margin-top: 6px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
}

/* =============================================================================
   5. Keyed Containers & Card Surfaces
   ============================================================================= */
[data-testid="stVerticalBlockBorderWrapper"] {
    border-color: #252B3D !important;
    background-color: #161922 !important;
    border-radius: 6px !important;
    margin-bottom: 16px !important;
}

[data-testid="stVerticalBlockBorderWrapper"] > div {
    background-color: #161922 !important;
}

.ig-card {
    background-color: #161922;
    border: 1px solid #252B3D;
    border-radius: 6px;
    padding: 18px 20px;
    margin-bottom: 16px;
}

.ig-card-secondary {
    background-color: #13161F;
    border: 1px solid #252B3D;
    border-radius: 6px;
    padding: 14px 16px;
    margin-bottom: 12px;
}

/* Metric Cards */
.ig-metric-card {
    background-color: #161922;
    border: 1px solid #252B3D;
    border-top: 2px solid #00E5A3;
    border-radius: 6px;
    padding: 14px 16px;
    height: 100%;
}

.ig-metric-title {
    font-size: 0.74rem;
    font-weight: 600;
    color: #9BA3B8;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 4px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.ig-metric-value {
    font-size: 1.65rem;
    font-weight: 700;
    color: #F0F3FA;
    line-height: 1.2;
    font-family: 'IBM Plex Mono', monospace;
}

.ig-metric-subtitle {
    font-size: 0.78rem;
    color: #656D84;
    margin-top: 4px;
}

/* =============================================================================
   6. Semantic Badges & Confidence Pills
   ============================================================================= */
.ig-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 3px;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    text-transform: uppercase;
    white-space: nowrap;
}

.ig-badge-domain { background-color: rgba(56, 189, 248, 0.12); color: #38BDF8; border: 1px solid rgba(56, 189, 248, 0.32); }
.ig-badge-ipv4 { background-color: rgba(0, 229, 163, 0.12); color: #00E5A3; border: 1px solid rgba(0, 229, 163, 0.32); }
.ig-badge-ipv6 { background-color: rgba(129, 140, 248, 0.12); color: #818CF8; border: 1px solid rgba(129, 140, 248, 0.32); }
.ig-badge-hash { background-color: rgba(229, 168, 59, 0.12); color: #E5A83B; border: 1px solid rgba(229, 168, 59, 0.32); }

.ig-badge-active { background-color: rgba(0, 229, 163, 0.12); color: #00E5A3; border: 1px solid rgba(0, 229, 163, 0.32); }
.ig-badge-aging { background-color: rgba(229, 168, 59, 0.12); color: #E5A83B; border: 1px solid rgba(229, 168, 59, 0.32); }
.ig-badge-stale { background-color: rgba(101, 109, 132, 0.16); color: #9BA3B8; border: 1px solid rgba(101, 109, 132, 0.32); }

.ig-conf-pill {
    font-family: 'IBM Plex Sans', sans-serif;
    font-size: 0.74rem;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 3px;
    display: inline-block;
}
.ig-conf-high { background-color: rgba(0, 229, 163, 0.14); color: #00E5A3; border: 1px solid rgba(0, 229, 163, 0.35); }
.ig-conf-med { background-color: rgba(229, 168, 59, 0.14); color: #E5A83B; border: 1px solid rgba(229, 168, 59, 0.35); }
.ig-conf-low { background-color: rgba(239, 68, 68, 0.14); color: #EF4444; border: 1px solid rgba(239, 68, 68, 0.35); }

/* Callout Notices */
.ig-callout {
    border-left: 3px solid #00E5A3;
    background-color: #13161F;
    border-top: 1px solid #252B3D;
    border-right: 1px solid #252B3D;
    border-bottom: 1px solid #252B3D;
    padding: 10px 14px;
    border-radius: 0 4px 4px 0;
    font-size: 0.84rem;
    color: #F0F3FA;
    margin: 10px 0;
}
.ig-callout-warning { border-left-color: #E5A83B; background-color: rgba(229, 168, 59, 0.08); }
.ig-callout-info { border-left-color: #38BDF8; background-color: rgba(56, 189, 248, 0.08); }

/* =============================================================================
   7. Form Controls, Inputs & Search Fields
   ============================================================================= */
input, textarea {
    background-color: #13161F !important;
    color: #F0F3FA !important;
    border-color: #252B3D !important;
    border-radius: 4px !important;
}

[data-baseweb="select"] {
    background-color: #13161F !important;
    border-color: #252B3D !important;
    border-radius: 4px !important;
}

[data-baseweb="select"] div {
    background-color: #13161F !important;
    color: #F0F3FA !important;
}

/* Accessible Keyboard Focus Ring */
button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, [tabindex]:focus-visible {
    outline: 2px solid #00E5A3 !important;
    outline-offset: 2px !important;
}

/* =============================================================================
   8. Floating UI: Popovers, Menus, Dialogs & Modals
   ============================================================================= */
[data-baseweb="popover"],
[data-baseweb="menu"],
div[role="listbox"],
[data-testid="stPopoverBody"] {
    z-index: 99999 !important;
    background-color: #1E2230 !important;
    border: 1px solid #252B3D !important;
    border-radius: 6px !important;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.5) !important;
    max-width: 90vw !important;
}

[data-baseweb="popover"] li,
div[role="option"] {
    color: #F0F3FA !important;
    background-color: transparent !important;
}

[data-baseweb="popover"] li:hover,
div[role="option"]:hover {
    background-color: #252B3D !important;
    color: #00E5A3 !important;
}

/* Dialog / Modal Container */
[data-testid="stModal"] > div {
    background-color: #161922 !important;
    border: 1px solid #252B3D !important;
    border-radius: 8px !important;
    box-shadow: 0 20px 48px rgba(0, 0, 0, 0.6) !important;
}

/* =============================================================================
   9. Buttons & Actions
   ============================================================================= */
.stButton > button {
    background-color: #161922 !important;
    border: 1px solid #252B3D !important;
    color: #F0F3FA !important;
    border-radius: 4px !important;
    font-size: 0.84rem !important;
    font-weight: 500 !important;
    padding: 7px 16px !important;
    transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease !important;
}

.stButton > button:hover {
    background-color: #1E2230 !important;
    border-color: #00E5A3 !important;
    color: #00E5A3 !important;
}

.stButton > button[kind="primary"] {
    background-color: #00E5A3 !important;
    border: 1px solid #00C78E !important;
    color: #0D0F14 !important;
    font-weight: 600 !important;
}

.stButton > button[kind="primary"]:hover {
    background-color: #00C78E !important;
    border-color: #00AB79 !important;
    color: #0D0F14 !important;
}

/* =============================================================================
   10. Tables & DataFrames
   ============================================================================= */
div[data-testid="stDataFrame"] {
    border: 1px solid #252B3D !important;
    border-radius: 4px !important;
    background-color: #161922 !important;
}

table {
    width: 100%;
    border-collapse: collapse;
    margin: 8px 0;
    font-size: 0.84rem;
    color: #F0F3FA;
}

table th {
    background-color: #1A1E2B !important;
    color: #9BA3B8 !important;
    font-size: 0.78rem !important;
    font-weight: 600 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.04em !important;
    border-bottom: 1px solid #252B3D !important;
    padding: 8px 12px !important;
    text-align: left;
}

table td {
    padding: 8px 12px !important;
    border-bottom: 1px solid #1D2230 !important;
    color: #F0F3FA !important;
}

table tr:hover td {
    background-color: rgba(30, 36, 54, 0.3) !important;
}

hr {
    border: 0;
    border-top: 1px solid #252B3D;
    margin: 16px 0;
}

/* Local QA Environment Banner */
.ig-qa-banner {
    display: flex;
    align-items: center;
    gap: 12px;
    background-color: rgba(229, 168, 59, 0.12);
    border: 1px solid #E5A83B;
    border-left: 4px solid #E5A83B;
    border-radius: 4px;
    padding: 10px 16px;
    margin-bottom: 20px;
}

.ig-qa-badge {
    background-color: #E5A83B;
    color: #0D0F14;
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    padding: 2px 8px;
    border-radius: 3px;
    white-space: nowrap;
}
</style>
"""
