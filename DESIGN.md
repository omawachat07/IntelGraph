# IntelGraph Design System & UI Specification (DESIGN.md)
**Product**: IntelGraph — Threat Intelligence & Infrastructure Explorer  
**Version**: 1.0.0 (Public Product Edition)  
**Status**: Authoritative Design System Reference  

---

## 1. Brand Identity & Visual Language

### Product Definition
IntelGraph is an independent, public-facing **Threat Intelligence & Infrastructure Explorer**. It empowers security researchers, IT administrators, developers, threat intelligence analysts, and cybersecurity learners to investigate indicators of compromise (IOCs), map adversary infrastructure, trace source provenance, and evaluate evidence-backed relationships.

### Brand Values
- **Forensic Precision**: Data is presented honestly. Confirmed telemetry is distinguished from analytical hypotheses.
- **Explainability**: Confidence scores and observation aging are backed by transparent mathematical factors, not black-box ratings.
- **Restraint**: Professional dark-graphite aesthetic without decorative clutter, garish cyber-neon effects, or fake live counters.
- **Usability**: First-class keyboard accessibility, responsive containment across devices, and clear first-use states.

### Brand Mark & Logo
The IntelGraph brand mark combines a structural pentagonal perimeter with an interconnected multi-node core, symbolizing multi-source intelligence correlation:
- **Vector Source**: `assets/branding/intelgraph-logo.svg`
- **Icon Mark**: `assets/branding/intelgraph-icon.svg`
- **Favicon**: `assets/branding/favicon.png` (32x32, 64x64, 128x128)
- **Wordmark Typography**: `Intel` in high-contrast crisp white (`#F0F3FA`) paired with `Graph` highlighted in primary mint accent (`#00E5A3`).

---

## 2. Color System & Design Tokens

IntelGraph uses a tailored **Dark Graphite Design System** calibrated for long-session analytical work, reducing visual fatigue while maintaining accessible contrast ratios (minimum 4.5:1 for normal text, 3:1 for large text per WCAG 2.1 AA).

### Core Surface & Canvas Tokens

| Token Name | Hex Code | Role & Usage |
| :--- | :---: | :--- |
| `color-canvas` | `#0D0F14` | Global application backdrop. Deep graphite black. |
| `color-surface` | `#161922` | Primary container, card, and sidebar background. |
| `color-surface-elevated` | `#1E2230` | Hover states, active selections, dropdowns, modal dialogs, popovers. |
| `color-surface-subtle` | `#13161F` | Nested code blocks, input fills, secondary cards, inactive containers. |
| `color-border` | `#252B3D` | Primary card outlines, panel separators, table borders. |
| `color-border-subtle` | `#1D2230` | Internal dividers, nested group separators. |

### Typography & Foreground Tokens

| Token Name | Hex Code | Role & Usage | Contrast Ratio |
| :--- | :---: | :--- | :---: |
| `color-text-primary` | `#F0F3FA` | Headings, primary observables, active values. | 14.8:1 on Canvas |
| `color-text-secondary` | `#9BA3B8` | Body copy, metric labels, provenance descriptions. | 8.2:1 on Canvas |
| `color-text-muted` | `#656D84` | Hashes, timestamps, metadata captions, inactive icons. | 4.6:1 on Canvas |

### Accent & Interaction Tokens

| Token Name | Hex Code | Role & Usage |
| :--- | :---: | :--- |
| `color-accent-primary` | `#00E5A3` | Primary brand accent, primary buttons, active route indicators, focus rings. |
| `color-accent-hover` | `#00C78E` | Primary button hover state. |
| `color-accent-active` | `#00AB79` | Button active / pressed state. |
| `color-accent-subtle` | `rgba(0, 229, 163, 0.12)` | Active pill fills, direct evidence badge background. |

### Semantic State Tokens

| Semantic Role | Hex Code | Background Tint | Border Tint | Usage Standard |
| :--- | :---: | :---: | :---: | :--- |
| **Direct Evidence / Verified** | `#00E5A3` | `rgba(0, 229, 163, 0.12)` | `rgba(0, 229, 163, 0.35)` | Direct observations, high confidence (&ge;75%), valid records. |
| **Corroborated / Info** | `#38BDF8` | `rgba(56, 189, 248, 0.12)` | `rgba(56, 189, 248, 0.35)` | Corroborated edges, informational notices, domain observables. |
| **Hypothesis / Aging** | `#E5A83B` | `rgba(229, 168, 59, 0.12)` | `rgba(229, 168, 59, 0.35)` | Analytical hypothesis edges, aging observables (15–60d), review flags. |
| **Critical / Error** | `#EF4444` | `rgba(239, 68, 68, 0.12)` | `rgba(239, 68, 68, 0.35)` | Stale observations (&gt;60d), low confidence, rejected ingestion lines. |

---

## 3. Typography Architecture

### Font Families
- **Interface & Prose**: `'IBM Plex Sans'`, `-apple-system`, `BlinkMacSystemFont`, `'Segoe UI'`, `Roboto`, sans-serif.
- **Technical Observables & Code**: `'IBM Plex Mono'`, `'SFMono-Regular'`, `Consolas`, monospace.
- **System Icons**: `'Material Symbols Rounded'`, `'Material Symbols Outlined'`, `'Material Icons'`.

### Strict Monospace Discipline
Monospace is applied strictly to technical data assets:
- Indicator values (e.g., `malware.example.com`, `192.0.2.45`).
- Cryptographic hashes (MD5, SHA-1, SHA-256).
- UUIDs and technical references.
- STIX pattern strings and JSON export blocks.
- Timestamp strings.

*Standard interface elements, buttons, titles, descriptions, and metric cards MUST use sans-serif typography.*

### Font Hierarchy

| Role | Font Family | Size | Weight | Line Height |
| :--- | :--- | :---: | :---: | :---: |
| **Page Title (H1)** | IBM Plex Sans | `1.45rem` (23px) | 700 (Bold) | 1.2 |
| **Section Heading (H2)** | IBM Plex Sans | `1.25rem` (20px) | 600 (Semi-bold) | 1.25 |
| **Card Title (H3)** | IBM Plex Sans | `1.05rem` (17px) | 600 (Semi-bold) | 1.3 |
| **Body Primary** | IBM Plex Sans | `0.92rem` (15px) | 400 (Regular) | 1.5 |
| **Body Secondary** | IBM Plex Sans | `0.84rem` (13.5px) | 400 (Regular) | 1.45 |
| **Metric Value** | IBM Plex Mono | `1.65rem` (26px) | 700 (Bold) | 1.15 |
| **Badge / Pill** | IBM Plex Sans | `0.72rem` (11.5px) | 600 (Semi-bold) | 1.0 |
| **Code / Hash** | IBM Plex Mono | `0.82rem` (13px) | 500 (Medium) | 1.4 |
| **Caption / Timestamp**| IBM Plex Sans | `0.78rem` (12.5px) | 400 (Regular) | 1.4 |

### Material Icon Preservation Rule
Under NO circumstances may generic `span`, `label`, or `div` CSS rules override the font-family of Streamlit's internal icon spans (`.material-symbols-rounded`, `[data-testid*="stIcon"]`). Broad font-family overrides that break icon ligatures into raw text (such as `arrow_upward` or `sort_ascending`) are strictly forbidden.

---

## 4. Spacing, Sizing & Layout Scale

IntelGraph adheres to an 8-point harmonic spacing grid (with 4-point micro-adjustments):

| Space Token | Value | Applied To |
| :--- | :---: | :--- |
| `space-2xs` | `2px` | Micro badge padding, hairline divider margins. |
| `space-xs` | `4px` | Pill padding, inline icon gaps, metric subtitle offsets. |
| `space-sm` | `8px` | Form field spacing, button horizontal padding, table cell vertical padding. |
| `space-md` | `12px` | Card internal gap, toolbar item separation, sidebar header padding. |
| `space-lg` | `16px` | Container margins, card padding, section gap. |
| `space-xl` | `24px` | Major section margins, modal padding. |
| `space-2xl` | `32px` | Page bottom padding, hero container padding. |

### Layout Breakpoints

| Viewport Name | Width Range | Layout Strategy |
| :--- | :---: | :--- |
| **Widescreen Desktop** | &ge; 1920px | 4-column metric cards, 2-column detail grids, expanded sidebar. |
| **Standard Desktop** | 1366px – 1440px | 4-column metric cards, responsive container width capped at 1400px. |
| **Small Desktop / Laptop** | 1024px – 1365px | 2-to-4 column responsive wrap, compact sidebar. |
| **Tablet Portrait** | 768px – 1023px | 2-column metrics, collapsible sidebar drawer, wrapped tables. |
| **Mobile Large** | 430px – 767px | Single-column stacked cards, full-width buttons, horizontal scroll for tables. |
| **Mobile Standard** | 360px – 429px | Streamlined navigation, compact monospace chips, truncated hashes with inspect modal. |

---

## 5. UI Component Catalog & Specifications

### 5.1 Primary Navigation
- **Location**: Pinned left sidebar (compact 260px desktop width).
- **Structure**:
  1. **Brand Header**: Vector mark + `IntelGraph` wordmark + `Threat Intelligence & Infrastructure Explorer` subtitle.
  2. **Navigation Group**: Exactly 7 primary product sections:
     - `Dashboard`
     - `Indicator Lookup`
     - `Relationship Graph`
     - `Sources & Evidence`
     - `Evidence Assessment`
     - `Import Intelligence`
     - `Export STIX`
  3. **Sidebar Controls**: Native collapse/expand control preserved at top edge.
- **States**:
  - *Default*: Transparent background, `#9BA3B8` text.
  - *Hover*: Background `#1E2436`, text `#F0F3FA`.
  - *Active*: Background `#1E2436`, text `#00E5A3`, solid 3px left border `#00E5A3`.

### 5.2 Metric Cards
- **Usage**: Quantitative repository and threat intelligence overview metrics.
- **Structure**:
  - Top title with optional semantic classification badge.
  - Large monospace value (`1.65rem`).
  - Contextual subtitle describing operational relevance (never empty).
  - 2px top accent line (`#00E5A3` or observable color).
- **Background**: `#161922`, border: `1px solid #252B3D`, radius: `6px`.

### 5.3 Prominent Search & Filter Toolbar
- **Usage**: Primary workflow on **Indicator Lookup** and **Relationship Graph**.
- **Input Styling**: Background `#13161F`, border `1px solid #252B3D`, text `#F0F3FA`, radius `4px`.
- **Focus Ring**: `2px solid #00E5A3` with `2px offset`.
- **Supported Query Formats**: Domains, IPv4, IPv6, URLs, MD5, SHA-1, SHA-256.

### 5.4 Semantic Badges & Pills
- **Type Badges**:
  - `Domain`: Sky Blue (`#38BDF8`), tint `rgba(56, 189, 248, 0.12)`.
  - `IPv4`: Mint (`#00E5A3`), tint `rgba(0, 229, 163, 0.12)`.
  - `IPv6`: Indigo (`#818CF8`), tint `rgba(129, 140, 248, 0.12)`.
  - `Hash`: Amber (`#E5A83B`), tint `rgba(229, 168, 59, 0.12)`.
- **Lifecycle Badges**:
  - `Active (&le;14d)`: Mint badge (`#00E5A3`).
  - `Aging (15–60d)`: Amber badge (`#E5A83B`).
  - `Stale (>60d)`: Slate badge (`#9BA3B8`).
- **Confidence Rating**:
  - `High (75–100)`: Mint pill.
  - `Moderate (50–74)`: Amber pill.
  - `Limited (0–49)`: Critical pill (`#EF4444`).

### 5.5 Action Buttons
- **Primary Action**: Solid `#00E5A3`, text `#0D0F14`, font-weight `600`, radius `4px`. Hover: `#00C78E`.
- **Secondary / Standard Button**: Background `#161922`, border `1px solid #252B3D`, text `#F0F3FA`. Hover: border `#00E5A3`, text `#00E5A3`.
- **Disabled State**: Opacity `0.4`, cursor `not-allowed`.

### 5.6 Floating UI Elements (Tooltips, Menus & Popovers)
Following Floating UI positioning standards:
- **Z-Index Layering**: Dropdowns, popovers, and tooltips assigned `z-index: 99999` to prevent clipping beneath adjacent containers.
- **Viewport Boundary Awareness**: Menus flip vertically or horizontally when approaching viewport margins.
- **Dismissal Behavior**: Pressing `Escape` or clicking outside dismisses popovers immediately.
- **Keyboard Navigation**: Focus moves logically into popovers and returns to the trigger button upon dismissal.

### 5.7 Empty States
- **Guidance Rule**: When an intelligence query or table returns zero records, never display a blank space or generic error.
- **Structure**:
  - Centered icon mark inside subtle ring.
  - Clear heading explaining the exact state (e.g., *"No indicators matching query"*).
  - Practical resolution guidance (e.g., *"Verify the observable syntax or import a threat feed to expand coverage"*).
  - Direct call-to-action button (e.g., *"Go to Import Intelligence"*).

---

## 6. Graph Visual Semantics (NetworkX & PyVis)

### Node Conventions
- **Domain**: Dot shape, `#38BDF8` (Sky Blue).
- **IPv4**: Diamond shape, `#00E5A3` (Electric Mint).
- **IPv6**: Triangle shape, `#818CF8` (Indigo).
- **File Hashes (MD5/SHA1/SHA256)**: Square shape, `#E5A83B` (Amber).

### Edge Semantics & Association Classes
Relationships are strictly typed to prevent misleading analysts:
1. **Direct Evidence (`DIRECT_EVIDENCE`)**:
   - *Visual*: Solid Mint line (`#00E5A3`), width `2.2px`.
   - *Meaning*: Directly observed forensic connection (e.g. DNS A-record lookup, payload hash extraction).
2. **Corroborated Relationship (`CORROBORATED`)**:
   - *Visual*: Solid Sky Blue line (`#38BDF8`), width `2.0px`.
   - *Meaning*: Independently verified connection reported by multiple distinct sources.
3. **Analytical Hypothesis (`ANALYTICAL_HYPOTHESIS`)**:
   - *Visual*: Dashed Amber line (`#E5A83B`, dash pattern `6,4`), width `1.6px`.
   - *Meaning*: Inferred or suspected correlation based on threat actor heuristics or campaign clustering.
4. **Legacy Unverified (`LEGACY_UNVERIFIED`)**:
   - *Visual*: Dotted Slate line (`#656D84`, dash pattern `2,4`), width `1.0px`.
   - *Meaning*: Historical or uncorroborated link lacking evidentiary metadata.

*Rule: An analytical hypothesis edge must NEVER be presented visually as confirmed fact.*

---

## 7. Public Presentation & Non-Disclosure Principles

The public interface must strictly exclude developer artifacts:
- ❌ No git commit SHAs, repository branch names, or project milestone codes (e.g., `M9.1`, `M9.2`).
- ❌ No Python module paths, traceback dumps, or database schema names.
- ❌ No developer diagnostics, test suite controls, or synthetic-data toggle switches.
- ❌ No banners claiming *"Sample Data Mode Active"* or *"Viewing Synthetic Test Dataset"*.
- ❌ No exposed internal filesystem paths (e.g., `C:\IntelGraph\data\exports`).
- ❌ No raw API keys or secret credential strings.

*All intelligence in the database is presented as authentic observable evidence with explicit source attribution and timestamp honesty.*
