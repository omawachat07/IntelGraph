"""
Floating Dark Glassmorphism CSS Styles for IntelGraph.
Provides modern, accessible, responsive design with refined shadows,
translucent surfaces, and subtle threat intelligence color coding.
"""

CUSTOM_CSS = """
<style>
/* Global Dark Theme Overrides */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    color: #e2e8f0;
}

/* App Background */
.stApp {
    background: radial-gradient(circle at 15% 15%, #111827 0%, #0b0f19 50%, #030712 100%);
    background-attachment: fixed;
}

/* Floating Glassmorphic Container */
.ig-card {
    background: rgba(17, 24, 39, 0.70);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 14px;
    padding: 20px;
    margin-bottom: 20px;
    box-shadow: 0 10px 30px -5px rgba(0, 0, 0, 0.4), 0 0 1px 1px rgba(255, 255, 255, 0.05);
    transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
}

.ig-card:hover {
    border-color: rgba(56, 189, 248, 0.25);
    box-shadow: 0 14px 35px -5px rgba(0, 0, 0, 0.5), 0 0 15px rgba(56, 189, 248, 0.08);
}

/* Metric Floating Cards */
.ig-metric-card {
    background: linear-gradient(135deg, rgba(30, 41, 59, 0.6) 0%, rgba(15, 23, 42, 0.8) 100%);
    backdrop-filter: blur(12px);
    border: 1px solid rgba(255, 255, 255, 0.07);
    border-radius: 12px;
    padding: 16px 20px;
    position: relative;
    overflow: hidden;
}

.ig-metric-card::before {
    content: '';
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 3px;
    background: linear-gradient(90deg, #38bdf8, #818cf8);
}

.ig-metric-title {
    font-size: 0.82rem;
    font-weight: 500;
    color: #94a3b8;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 6px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.ig-metric-value {
    font-size: 1.85rem;
    font-weight: 700;
    color: #f8fafc;
    line-height: 1.2;
    margin-bottom: 4px;
}

.ig-metric-subtitle {
    font-size: 0.80rem;
    color: #64748b;
}

/* Status and Type Badges */
.ig-badge {
    display: inline-flex;
    align-items: center;
    padding: 3px 10px;
    border-radius: 9999px;
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.03em;
}

.ig-badge-domain { background: rgba(56, 189, 248, 0.15); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.3); }
.ig-badge-ipv4 { background: rgba(245, 158, 11, 0.15); color: #f59e0b; border: 1px solid rgba(245, 158, 11, 0.3); }
.ig-badge-ipv6 { background: rgba(236, 72, 153, 0.15); color: #ec4899; border: 1px solid rgba(236, 72, 153, 0.3); }
.ig-badge-hash { background: rgba(168, 85, 247, 0.15); color: #c084fc; border: 1px solid rgba(168, 85, 247, 0.3); }

/* Aging Badges */
.ig-aging-active { background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.3); }
.ig-aging-aging { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.3); }
.ig-aging-stale { background: rgba(148, 163, 184, 0.15); color: #94a3b8; border: 1px solid rgba(148, 163, 184, 0.3); }

/* Confidence Score Pills */
.ig-conf-pill {
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 0.8rem;
}
.ig-conf-high { background: rgba(16, 185, 129, 0.2); color: #10b981; }
.ig-conf-med { background: rgba(245, 158, 11, 0.2); color: #f59e0b; }
.ig-conf-low { background: rgba(239, 68, 68, 0.2); color: #ef4444; }

/* Custom Floating Header */
.ig-header {
    background: rgba(15, 23, 42, 0.85);
    backdrop-filter: blur(12px);
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
    padding: 16px 24px;
    margin: -1rem -1rem 1.5rem -1rem;
    border-radius: 0 0 16px 16px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

/* Sidebar Customization */
section[data-testid="stSidebar"] {
    background-color: #080d1a !important;
    border-right: 1px solid rgba(255, 255, 255, 0.08);
}

section[data-testid="stSidebar"] .stRadio > div {
    gap: 6px;
}

/* Refined Streamlit Buttons */
.stButton > button {
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.12);
    background: linear-gradient(180deg, rgba(30, 41, 59, 0.8) 0%, rgba(15, 23, 42, 0.9) 100%);
    color: #f8fafc;
    font-weight: 500;
    transition: all 0.2s ease;
}

.stButton > button:hover {
    border-color: #38bdf8;
    box-shadow: 0 0 12px rgba(56, 189, 248, 0.25);
    color: #38bdf8;
    transform: translateY(-1px);
}

/* Primary Action Buttons */
.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #0284c7 0%, #2563eb 100%) !important;
    border: 1px solid rgba(56, 189, 248, 0.4) !important;
    color: #ffffff !important;
    box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
}

.stButton > button[kind="primary"]:hover {
    box-shadow: 0 6px 20px rgba(37, 99, 235, 0.5);
    transform: translateY(-1px);
}

/* Custom Table / Dataframe styling */
div[data-testid="stDataFrame"] {
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 10px;
    overflow: hidden;
}

/* Notification & Callout boxes */
.ig-callout {
    border-left: 4px solid #38bdf8;
    background: rgba(15, 23, 42, 0.6);
    padding: 12px 16px;
    border-radius: 0 8px 8px 0;
    font-size: 0.88rem;
    margin: 12px 0;
}

.ig-callout-warning {
    border-left-color: #f59e0b;
    background: rgba(245, 158, 11, 0.07);
}
</style>
"""
