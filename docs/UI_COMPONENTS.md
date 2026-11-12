# IntelGraph — UI Component Catalog & Design System Reference

**Specification**: Dark Graphite Research Workbench  
**Master Source of Truth**: [`DESIGN.md`](../DESIGN.md)  
**Implementation Modules**: `app/components/styles.py`, `app/components/ui_cards.py`  
**Milestone**: M9.3 Public Product Edition  

---

## 1. Design Token Specifications

### 1.1 Color Tokens
| Token Name | Hex Code | Role & Usage |
| :--- | :--- | :--- |
| `COLOR_BG_PRIMARY` | `#0D0F14` | Deep obsidian workspace canvas background |
| `COLOR_BG_CARD` | `#161922` | Surface background for cards, containers, sidebar |
| `COLOR_BG_HOVER` | `#1E2230` | Hover state for interactive rows, cards, and buttons |
| `COLOR_BG_INPUT` | `#13161F` | Input field, selectbox, and text area backgrounds |
| `COLOR_BORDER` | `#252B3D` | Default structural border for dividers and cards |
| `COLOR_ACCENT_PRIMARY` | `#00E5A3` | Cyber mint primary brand accent, active state, CTAs |
| `COLOR_ACCENT_HOVER` | `#00C98E` | Cyber mint hover state |
| `COLOR_TEXT_PRIMARY` | `#F0F3FA` | Primary high-contrast reading text |
| `COLOR_TEXT_MUTED` | `#9BA3B8` | Secondary labels, descriptions, and metadata |
| `COLOR_TEXT_FAINT` | `#656D84` | Disabled text, timestamp qualifiers, subtle borders |
| `COLOR_STATUS_ACTIVE` | `#00E5A3` | Operational active state (0–30 days) |
| `COLOR_STATUS_AGING` | `#38BDF8` | Aging observation status (31–60 days) |
| `COLOR_STATUS_STALE` | `#F59E0B` | Stale observation status (61–90 days) |
| `COLOR_STATUS_HISTORIC`| `#656D84` | Historical archived indicator (90+ days) |
| `COLOR_STATUS_ERROR` | `#EF4444` | Rejection alerts and critical errors |

### 1.2 Typography System
- **Interface & Prose Font**: `Inter`, `-apple-system`, `BlinkMacSystemFont`, `Segoe UI`, `Roboto`, sans-serif.
  - Used for headers, cards, navigation labels, descriptions, and metric titles.
- **Monospace Observable Font**: `IBM Plex Mono`, `Cascadia Code`, `Fira Code`, `Consolas`, monospace.
  - Used for indicator values, IP addresses, hashes, domains, STIX patterns, and JSON payloads.
  - Strict font protection (`font-variant-ligatures: normal`) prevents icon font misinterpretation.

---

## 2. Reusable Component Catalog

### 2.1 Metric Card (`render_metric_card`)
- **Module**: `app/components/ui_cards.py`
- **Purpose**: Displays key operational metrics with optional semantic status pills and subtitle context.
- **Visual Spec**: Background `#161922`, border `1px solid #252B3D`, border-radius `8px`, transition `all 0.2s ease`.
```python
render_metric_card(
    label="Active Indicators",
    value="15",
    caption="Observed within last 30 days",
    badge_text="Active",
    badge_class="ig-badge-active",
)
```

### 2.2 Indicator Type Badges (`get_type_badge`)
- **Module**: `app/components/ui_cards.py`
- **Purpose**: Renders uppercase, color-coded badges for standardized observable types.
| Type | Badge CSS Class | Accent Color |
| :--- | :--- | :--- |
| `domain` | `ig-badge-domain` | Cyber Mint (`#00E5A3`) |
| `ipv4` | `ig-badge-ip` | Sky Blue (`#38BDF8`) |
| `ipv6` | `ig-badge-ip` | Sky Blue (`#38BDF8`) |
| `url` | `ig-badge-url` | Violet / Purple (`#A78BFA`) |
| `md5` / `sha1` / `sha256` | `ig-badge-hash` | Amber (`#F59E0B`) |

### 2.3 Confidence Score Pill (`get_confidence_pill`)
- **Module**: `app/components/ui_cards.py`
- **Purpose**: Displays the 4-pillar evidence confidence score with color tiers:
  - **High (&ge; 75%)**: `ig-pill-high` (`#00E5A3` on rgba green)
  - **Medium (50–74%)**: `ig-pill-med` (`#38BDF8` on rgba blue)
  - **Low (25–49%)**: `ig-pill-low` (`#F59E0B` on rgba amber)
  - **Minimal (< 25%)**: `ig-pill-min` (`#EF4444` on rgba red)

### 2.4 Observation Aging Badges (`get_aging_badge`)
- **Module**: `app/components/ui_cards.py`
- **Purpose**: Reflects recency decay status (`ACTIVE`, `AGING`, `STALE`, `HISTORICAL`) with appropriate CSS badge styling.

### 2.5 Purposeful Empty State (`render_empty_state`)
- **Module**: `app/components/ui_cards.py`
- **Purpose**: Standardized, clean first-use or empty-query container.
- **Features**: Centered typography, clear title, concise descriptive guidance, and an action button guiding analysts to Ingestion or Search.
```python
render_empty_state(
    title="No Intelligence Recorded",
    message="IntelGraph database is currently empty. Ingest threat feeds or search indicators.",
    action_label="Import Threat Feed",
    action_key="empty_goto_import",
    action_page="Import Intelligence",
)
```

### 2.6 Observation Provenance Inspector (`render_observation_provenance_card`)
- **Module**: `app/components/ui_cards.py`
- **Purpose**: Renders chronological forensic observations for a given observable, showing:
  - Source reporting identity.
  - Observation timestamp (with clear notice if unobserved/undated).
  - NATO/Admiralty reliability assessment badge (`A`–`F`).
  - Evidence description and source reference links.

---

## 3. Floating UI, Popovers & Boundary Constraints

### 3.1 Z-Index Layering
In compliance with Floating UI best practices:
- **Base Canvas**: `z-index: 1`
- **Sticky / Header Elements**: `z-index: 100`
- **Sidebar Drawer**: `z-index: 999`
- **Dropdown Menus & Popovers**: `z-index: 9999`
- **Modal Dialogs & Tooltips**: `z-index: 99999 !important`

### 3.2 Viewport Boundary Collision & Containment
All Streamlit popovers, selectboxes, and modal containers are constrained to prevent viewport clipping:
```css
[data-testid="stPopoverBody"],
[data-testid="stDialog"] {
    max-width: 90vw !important;
    max-height: 85vh !important;
    overflow-y: auto !important;
    overflow-x: hidden !important;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.65), 0 0 0 1px #252B3D !important;
    border-radius: 8px !important;
}
```

### 3.3 Keyboard Accessibility & Focus Rings
Every interactive control (buttons, text inputs, radio options, selectboxes) is provided with an explicit 2px accessible focus ring:
```css
button:focus-visible,
input:focus-visible,
select:focus-visible,
textarea:focus-visible,
[role="button"]:focus-visible,
[role="radio"]:focus-visible {
    outline: 2px solid #00E5A3 !important;
    outline-offset: 2px !important;
}
```

---

## 4. Typography & Icon Protection Standards

### Material Symbols Safeguard
To prevent icon font ligatures from rendering as raw text strings (e.g., `keyboard_arrow_down` or `expand_more` appearing on screen):
1. **Fallback Font Stack**: Material Symbols / Icons are mapped strictly with `font-family: 'Material Symbols Rounded', 'Material Symbols Outlined', 'Material Icons'`.
2. **Text Processing**: No raw ligature identifiers are emitted directly into HTML spans without explicit font family scoping.
3. **Monospace Isolation**: All indicator observable strings are isolated with `.ig-mono { font-family: 'IBM Plex Mono', monospace !important; }`.
