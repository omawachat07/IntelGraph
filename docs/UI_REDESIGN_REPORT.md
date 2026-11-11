# IntelGraph — UI/UX Redesign & Design System Report

## 1. Executive Summary

IntelGraph has undergone a complete, professional design system overhaul and functional user interface transformation. The previous prototype interface suffered from duplicate Streamlit sidebar navigation menus, inconsistent color schemes, empty visual container cards, and developer-oriented diagnostics that detracted from its identity as a threat intelligence workbench.

The application has been transformed into a sleek, high-discipline **Dark Graphite & Deep Charcoal** threat intelligence and OSINT investigation workbench. All developer diagnostics, synthetic seeding controls, internal SQLite labels, and redundant navigation elements have been eliminated from the primary user workflow. The interface now delivers an authoritative analyst experience adhering to UNSLOP principles, OpenDesign inspection clarity, and Floating UI layout precision.

---

## 2. Design System Specification

### 2.1 Color Palette & Tokens

The interface adopts a cohesive dark palette engineered specifically for prolonged security analysis under low-eyestrain conditions, punctuated by high-contrast semantic accents:

| Token Name | Hex Code | Visual Role |
| :--- | :--- | :--- |
| **Canvas Background** | `#0D0F14` | Base viewport background |
| **Surface Base** | `#161922` | Cards, panels, tables, and container surfaces |
| **Surface Elevated** | `#1E2230` | Hover states, active tabs, header rows, and elevated cards |
| **Border Subdued** | `#252B3D` | Crisp 1px borders, table dividers, card boundaries |
| **Accent Primary (Mint)** | `#00E5A3` | Primary brand accent, verified indicators, direct evidence edges |
| **Accent Cyan** | `#38BDF8` | Domain observables, DNS relationships, informative badges |
| **Accent Indigo** | `#818CF8` | IPv6 indicators, network observables |
| **Warning Amber** | `#E5A83B` | Analytical hypotheses, hashes, medium confidence, unassessed sources |
| **Danger Red** | `#F87171` | High-risk indicators, ingestion errors, critical alerts |
| **Text Primary** | `#F0F3FA` | Primary headings, table text, high-emphasis values |
| **Text Secondary** | `#9BA3B8` | Subheadings, card labels, metadata descriptors |
| **Text Muted** | `#656D84` | Inactive tabs, timestamps, helper text, footnote disclaimers |

### 2.2 Typography & Spacing

- **Primary Typeface**: `IBM Plex Sans`, `-apple-system`, `BlinkMacSystemFont`, `Segoe UI`, `Roboto`, `sans-serif`.
- **Monospace Typeface**: `IBM Plex Mono`, `JetBrains Mono`, `Consolas`, `monospace` (used for all IOC raw values, hash strings, IP addresses, and STIX IDs).
- **Border Radius**: 6px for cards and containers, 4px for badges and pills, 4px for buttons.
- **Elevation**: Flat surfaces with subtle 1px border contrast (`#252B3D`), eliminating garish drop-shadows.

---

## 3. Sidebar Navigation & Layout Cleanup

### 3.1 Elimination of Duplicate Navigation
Previously, Streamlit's default multi-page file scanner automatically injected a secondary page menu in the sidebar above the custom navigation, creating confusion and visual clutter.

**Resolution**:
- Configured `.streamlit/config.toml` with `[client] showSidebarNavigation = false`.
- Standardized navigation strictly on a single, custom `st.radio` control in `app/main.py`.
- Formatted sidebar header with a crisp IntelGraph brand wordmark (`IntelGraph.`), a subtitle (`Threat Intelligence Workbench`), and an active investigation status pill.
- Removed all developer controls (such as synthetic dataset reset buttons, database connection strings, and milestone version tags) from the user-facing sidebar.

```
+------------------------------------------+
|  IntelGraph.                             |
|  Threat Intelligence Workbench           |
|  [ * Workspace: Active Investigation ]   |
|                                          |
|  ( ) Overview                            |
|  ( ) Indicator Explorer                  |
|  ( ) Intelligence Graph                  |
|  ( ) Source & Evidence                   |
|  ( ) Intelligence Assessment             |
|  ( ) STIX Export                         |
|  ( ) Data Import                         |
+------------------------------------------+
```

---

## 4. Comprehensive View-by-View Redesign

### 4.1 Overview (`app/pages/overview.py`)
- **Empty Container Removal**: Eliminated the empty container divs and trailing spacers present in early builds.
- **Top Metrics Row**: 4 crisp dark graphite metric cards displaying Total Indicators, Network Domains, IP Observables, and File Hashes.
- **Observation Freshness Distribution**: Visual breakdown categorizing observables by recency (`< 24 Hours`, `1-7 Days`, `8-30 Days`, `> 30 Days`, `Undated / Unknown`).
- **Source Reliability Breakdown**: Live tally of registered feeds grouped by Admiralty System grades (A through F).
- **Recent Observations & Batch Audit Log**: Monospaced data tables showing recent ingestion events, timestamps, evidence snippets, and duplicate detection counters.
- **Empty-State Handling**: When initialized on an empty database, renders a clean callout ("No intelligence collected yet.") with a direct action button navigating to Data Import.

### 4.2 Indicator Explorer (`app/pages/explorer.py`)
- **Search & Filtering Toolbar**: Real-time filtering by IOC type (Domain, IPv4, IPv6, SHA-256, MD5), lifecycle state (Active, Deprecated, Expired), and confidence score range.
- **Indicator Record Table**: Monospaced IOC values with inline type badges and confidence progress indicators.
- **Deep Inspector Drawer**: Detailed panel displaying raw values, normalized forms, first seen / last seen timestamps, and complete observation provenance history.
- **On-Demand Passive Enrichment**: Integrated AlienVault OTX adapter providing bounded, analyst-initiated enrichment with strict rate-limiting and response caching.

### 4.3 Intelligence Graph (`app/pages/graph_view.py`)
- **Visual Styling**: Rendered via PyVis on a `#0D0F14` canvas matching the application theme.
- **Relationship Semantics**:
  - `DIRECT_EVIDENCE` (Solid `#00E5A3`): Confirmed source-backed direct observations.
  - `CORROBORATED` (Solid `#38BDF8`): Verified by multiple independent sources.
  - `ANALYTICAL_HYPOTHESIS` (Dashed `#E5A83B`): Analyst-inferred or hypothetical associations.
  - `LEGACY_UNVERIFIED` (Dotted `#656D84`): Historical or unvetted associations.
- **Safety & Disclaimers**: Explicit warning noting that shortest-path graph traversals indicate *recorded structural relationships* rather than proven adversary attack paths.
- **HTML Tooltips**: All tooltip metadata is strictly escaped via `html.escape()` to eliminate XSS injection risks from raw IOC inputs.

### 4.4 Source & Evidence (`app/pages/sources_view.py`)
- **Admiralty System Hierarchy**: Clearly presents the NATO/Admiralty Source Reliability scale (A: Completely Reliable through E: Unreliable, with Grade F explicitly designated as Unassessed/Unknown).
- **Analytical Governance**: Prominently highlights the core intelligence principle that **Source Reliability is evaluated independently from Information Credibility**.
- **Source Registry**: Detailed inventory of active intelligence feeds with their respective reliability scores, observation counts, and license/provenance descriptors.
- **Observation Stream**: Filterable log of individual observations with raw evidence payloads and timestamps.

### 4.5 Intelligence Assessment (`app/pages/assessment_view.py`)
- **Explainable Scoring Breakdown**: Interactive inspection of the 4-pillar confidence calculation:
  1. *Observation Volume & Corroboration* (Max 35 pts)
  2. *Source Reliability Grade* (Max 30 pts)
  3. *Temporal Freshness & Half-Life Decay* (Max 25 pts)
  4. *Corroboration Multiplier* (Max 10 pts)
- **Undated Observables**: Gracefully handles observables lacking timestamps without crashing or assigning arbitrary recency bonuses.
- **Analyst Advisory**: Prominently displays an analytical disclaimer warning that confidence scores represent evidence sufficiency, not automated blocking thresholds or adversary attribution.

### 4.6 STIX Export (`app/pages/stix_export_view.py`)
- **Schema-Compliant STIX 2.1**: Serializes indicators, infrastructure, and relationships into official OASIS STIX 2.1 JSON bundles.
- **Filtering Controls**: Filter export bundles by indicator type and relationship confidence threshold.
- **Live Preview & Validation**: Synthesizes the bundle on demand and displays formatted JSON alongside schema validation confirmation.
- **Verified Download**: Native download button serving authentic STIX 2.1 JSON with safe filenames and zero path traversal vulnerability.

### 4.7 Data Import (`app/pages/import_view.py`)
- **Pre-Ingestion Validation**: Multi-format parser (CSV and JSON) with real-time schema validation before database commit.
- **Validation Summary**: Pre-commit scorecard showing Total Ingested, Accepted Indicators, Duplicate Count, and Rejected Format Errors.
- **Synthetic Tagging Isolation**: Ingested feeds are strictly marked as genuine intelligence unless explicitly flagged as synthetic by the user.
- **Zero Auto-Seed on Launch**: Fresh application starts remain pristine until the analyst imports data or executes a manual fixture test.

---

## 5. Responsive Multi-Viewport Verification

All seven application views have been verified and screenshotted across three responsive device tiers:

1. **Desktop Tier (1400 × 900)**: Full widescreen analyst workspace with multi-column metric layouts, responsive dataframes, and expansive graph visualization.
2. **Tablet Tier (820 × 1080)**: Fluid two-column metric grid, responsive navigation, and touch-friendly controls.
3. **Mobile Tier (390 × 844)**: Stacked single-column card layouts, collapsed sidebar menu, horizontally scrollable data tables, and zero horizontal page overflow.

All 21 verification screenshots are permanently archived in `screenshots/qa_final/`:

- `desktop_01_overview.png`, `desktop_02_explorer.png`, `desktop_03_graph.png`, `desktop_04_sources.png`, `desktop_05_assessment.png`, `desktop_06_stix_export.png`, `desktop_07_import.png`
- `tablet_01_overview.png`, `tablet_02_explorer.png`, `tablet_03_graph.png`, `tablet_04_sources.png`, `tablet_05_assessment.png`, `tablet_06_stix_export.png`, `tablet_07_import.png`
- `mobile_01_overview.png`, `mobile_02_explorer.png`, `mobile_03_graph.png`, `mobile_04_sources.png`, `mobile_05_assessment.png`, `mobile_06_stix_export.png`, `mobile_07_import.png`
