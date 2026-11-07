"""
IntelGraph Design System - Theme Stylesheet.
Implements the intelligence research design language:
- Palette: Canvas #F2F3F8, Surface #FFFFFF, Secondary #E9EAF2, Sidebar #272C47.
- Accents: Brand #665F98 (hover #554F82), Review #A87935, Positive #48775E, Informational #526D98, Critical #A43E45.
- Typography: IBM Plex Sans for interface, IBM Plex Mono for technical identifiers.
- Principles: High analytical density, zero decorative glow, full copyability, disciplined evidence presentation.
"""

CUSTOM_CSS = """
<style>
/* Import IBM Plex Sans & IBM Plex Mono */
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@300;400;500;600;700&display=swap');

/* Root reset and base typography */
html, body, [class*="css"], .stMarkdown, .stText {
    font-family: 'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
    color: #282C3D !important;
}

/* Base Canvas */
.stApp {
    background-color: #F2F3F8 !important;
}

/* Monospace overrides for technical tokens and code */
code, pre, .ig-mono, span[data-testid="stCode"] {
    font-family: 'IBM Plex Mono', 'SFMono-Regular', Consolas, monospace !important;
    font-size: 0.84rem !important;
    letter-spacing: -0.01em;
}

code {
    background-color: #E9EAF2 !important;
    color: #282C3D !important;
    border: 1px solid #DCDDE7 !important;
    border-radius: 3px !important;
    padding: 2px 6px !important;
    user-select: all !important;
    word-break: break-all !important;
}

/* Sidebar Navigation */
section[data-testid="stSidebar"] {
    background-color: #272C47 !important;
    border-right: 1px solid #3B4162 !important;
}

section[data-testid="stSidebar"] * {
    color: #F2F3F8 !important;
}

section[data-testid="stSidebar"] .stRadio > label {
    display: none;
}

section[data-testid="stSidebar"] .stRadio > div {
    gap: 4px;
}

section[data-testid="stSidebar"] .stRadio > div > label {
    background-color: transparent !important;
    padding: 8px 12px !important;
    border-radius: 4px !important;
    border-left: 3px solid transparent !important;
    color: #DCDDE7 !important;
    font-size: 0.88rem !important;
    font-weight: 500 !important;
    transition: background-color 0.15s ease, color 0.15s ease;
}

section[data-testid="stSidebar"] .stRadio > div > label:hover {
    background-color: rgba(59, 65, 98, 0.45) !important;
    color: #FFFFFF !important;
}

section[data-testid="stSidebar"] .stRadio > div > label[data-checked="true"],
section[data-testid="stSidebar"] .stRadio > div > label:has(input:checked) {
    background-color: #3B4162 !important;
    border-left: 3px solid #665F98 !important;
    color: #FFFFFF !important;
    font-weight: 600 !important;
}

/* Sidebar Info Box */
.ig-sidebar-meta {
    background-color: #1E2338;
    border: 1px solid #3B4162;
    border-radius: 6px;
    padding: 12px 14px;
    margin-bottom: 14px;
}

.ig-sidebar-title {
    font-size: 0.72rem;
    font-weight: 600;
    color: #A6ABC0;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 4px;
}

.ig-sidebar-value {
    font-size: 1.15rem;
    font-weight: 700;
    color: #FFFFFF;
}

.ig-sidebar-sub {
    font-size: 0.74rem;
    color: #A6ABC0;
    margin-top: 2px;
}

/* Accessibility: Keyboard focus and caption contrast */
button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, [tabindex]:focus-visible {
    outline: 2px solid #665F98 !important;
    outline-offset: 2px !important;
}

.stCaption, [data-testid="stCaptionContainer"] {
    color: #666B7C !important;
    font-size: 0.82rem !important;
}

/* Intelligence Surface Cards */
.ig-card {
    background-color: #FFFFFF;
    border: 1px solid #DCDDE7;
    border-radius: 6px;
    padding: 18px 20px;
    margin-bottom: 18px;
    box-shadow: 0 1px 3px rgba(40, 44, 61, 0.04);
}

.ig-card-secondary {
    background-color: #E9EAF2;
    border: 1px solid #DCDDE7;
    border-radius: 6px;
    padding: 14px 16px;
    margin-bottom: 14px;
}

/* Metric Cards */
.ig-metric-card {
    background-color: #FFFFFF;
    border: 1px solid #DCDDE7;
    border-top: 3px solid #665F98;
    border-radius: 6px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(40, 44, 61, 0.03);
    height: 100%;
}

.ig-metric-title {
    font-size: 0.75rem;
    font-weight: 600;
    color: #666B7C;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin-bottom: 4px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.ig-metric-value {
    font-size: 1.6rem;
    font-weight: 700;
    color: #282C3D;
    line-height: 1.2;
    font-family: 'IBM Plex Mono', monospace;
}

.ig-metric-subtitle {
    font-size: 0.78rem;
    color: #898EA0;
    margin-top: 4px;
}

/* Semantic Badges */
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

/* Type Badges */
.ig-badge-domain { background-color: rgba(82, 109, 152, 0.12); color: #526D98; border: 1px solid rgba(82, 109, 152, 0.28); }
.ig-badge-ipv4 { background-color: rgba(102, 95, 152, 0.12); color: #665F98; border: 1px solid rgba(102, 95, 152, 0.28); }
.ig-badge-ipv6 { background-color: rgba(85, 79, 130, 0.12); color: #554F82; border: 1px solid rgba(85, 79, 130, 0.28); }
.ig-badge-hash { background-color: rgba(168, 121, 53, 0.12); color: #A87935; border: 1px solid rgba(168, 121, 53, 0.28); }

/* Lifecycle & Aging Badges */
.ig-badge-active { background-color: rgba(72, 119, 94, 0.12); color: #48775E; border: 1px solid rgba(72, 119, 94, 0.28); }
.ig-badge-aging { background-color: rgba(168, 121, 53, 0.12); color: #A87935; border: 1px solid rgba(168, 121, 53, 0.28); }
.ig-badge-stale { background-color: rgba(137, 142, 160, 0.14); color: #666B7C; border: 1px solid rgba(137, 142, 160, 0.3); }

/* Confidence Assessment Pills */
.ig-conf-pill {
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.76rem;
    font-weight: 600;
    padding: 2px 7px;
    border-radius: 3px;
    display: inline-block;
}
.ig-conf-high { background-color: rgba(72, 119, 94, 0.12); color: #48775E; border: 1px solid rgba(72, 119, 94, 0.28); }
.ig-conf-med { background-color: rgba(168, 121, 53, 0.12); color: #A87935; border: 1px solid rgba(168, 121, 53, 0.28); }
.ig-conf-low { background-color: rgba(183, 93, 76, 0.12); color: #B75D4C; border: 1px solid rgba(183, 93, 76, 0.28); }

/* Notice and Guardrail Callouts */
.ig-callout {
    border-left: 3px solid #665F98;
    background-color: #E9EAF2;
    padding: 10px 14px;
    border-radius: 0 4px 4px 0;
    font-size: 0.84rem;
    color: #282C3D;
    margin: 10px 0;
}

.ig-callout-warning,
.ig-callout-review {
    border-left-color: #A87935;
    background-color: rgba(168, 121, 53, 0.08);
}

.ig-callout-positive {
    border-left-color: #48775E;
    background-color: rgba(72, 119, 94, 0.08);
}

.ig-callout-info {
    border-left-color: #526D98;
    background-color: rgba(82, 109, 152, 0.08);
}

/* Streamlit Button Restyling */
.stButton > button {
    background-color: #FFFFFF !important;
    border: 1px solid #DCDDE7 !important;
    color: #282C3D !important;
    border-radius: 4px !important;
    font-size: 0.84rem !important;
    font-weight: 500 !important;
    padding: 6px 14px !important;
    box-shadow: 0 1px 2px rgba(40, 44, 61, 0.03) !important;
    transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease !important;
}

.stButton > button:hover {
    background-color: #E9EAF2 !important;
    border-color: #665F98 !important;
    color: #665F98 !important;
}

/* Primary Action Buttons */
.stButton > button[kind="primary"] {
    background-color: #665F98 !important;
    border: 1px solid #554F82 !important;
    color: #FFFFFF !important;
}

.stButton > button[kind="primary"]:hover {
    background-color: #554F82 !important;
    border-color: #433D6B !important;
    color: #FFFFFF !important;
}

/* Form Controls & Inputs */
input, textarea, select, [data-baseweb="select"] {
    background-color: #FFFFFF !important;
    color: #282C3D !important;
    border-color: #DCDDE7 !important;
    border-radius: 4px !important;
}

/* Streamlit DataFrames */
div[data-testid="stDataFrame"] {
    border: 1px solid #DCDDE7;
    border-radius: 4px;
    background-color: #FFFFFF;
}

/* Headers */
h1, h2, h3, h4 {
    color: #282C3D !important;
    font-weight: 600 !important;
    letter-spacing: -0.015em !important;
}

h2 {
    font-size: 1.35rem !important;
    margin-bottom: 4px !important;
}

h3 {
    font-size: 1.1rem !important;
}

/* Page subtitle */
.ig-page-subtitle {
    font-size: 0.88rem;
    color: #666B7C;
    margin-bottom: 18px;
}

/* Table header text styling */
th {
    background-color: #E9EAF2 !important;
    color: #282C3D !important;
    font-size: 0.78rem !important;
    text-transform: uppercase !important;
    letter-spacing: 0.04em !important;
}

/* Dividers */
hr {
    border: 0;
    border-top: 1px solid #DCDDE7;
    margin: 16px 0;
}
</style>
"""
