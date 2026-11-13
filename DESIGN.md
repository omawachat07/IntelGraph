# IntelGraph Design System & UI Specification (DESIGN.md)

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Version**: 2.3.0 (Premium UI Redesign, Floating Interactions & Public Product Polish — M10.3)  
**Status**: Authoritative Design System Specification  
**Design References**:
- [Floating UI](https://github.com/floating-ui/floating-ui) (Anchor-Aware Positioning, Collision Detection, Flip & Shift, Accessible Dismissal)
- [Awesome Design.md](https://github.com/VoltAgent/awesome-design-md) (Rigorous Design System Architecture)
- [OpenDesign](https://github.com/nexu-io/open-design) (Iterative Design Verification Workflow)

---

## 1. Visual Atmosphere & Product Identity

IntelGraph is an independent, public-facing **Threat Intelligence & Infrastructure Explorer**. It empowers security researchers, IT administrators, developers, SOC analysts, and learners to search indicators of compromise (IOCs), explore evidence-backed infrastructure graphs, trace source provenance, and understand observation confidence.

### Visual Atmosphere
The visual atmosphere is **Dark Graphite & Electric Mint**:
- **Restrained & Intentional**: Professional cybersecurity research workstation aesthetic. Avoids frivolous neon glow, synthetic live-stream tickers, sci-fi tropes, or fake terminal interfaces.
- **Deep Slate Surfaces**: Tiered elevation using dark graphite surfaces (`#0D0F14` canvas, `#161922` primary surface, `#1E2230` elevated surface, `#13161F` subtle surface).
- **Precision Accents**: Electric Mint (`#00E5A3`) reserved for primary actions, active indicators, and verified direct evidence; Sky Blue (`#38BDF8`) for secondary accents, domain observables, and corroboration edges; Purple (`#C084FC`) for URL observables; Amber (`#E5A83B`) for aging observations and analytical hypotheses; Crimson (`#EF4444`) for errors and stale indicators.
- **Crisp Typography**: High-contrast, legible sans-serif for interface prose and headings (`IBM Plex Sans`), paired with strict monospace typography for technical data (`IBM Plex Mono`).

### Core Product Tenets
1. **Universal Public Access**: Any visitor can search domains, IPv4, IPv6, URLs, and hashes without creating an account. When OIDC is not configured (`INTELGRAPH_AUTH_ENABLED=False`), authentication UI is cleanly replaced with a non-interactive `Public Anonymous Access` status badge.
2. **Forensic Integrity & Provenance**: Sourced evidence is preserved honestly. Confirmed telemetry is visually and structurally distinguished from analytical hypotheses. Test fixtures and synthetic data are strictly quarantined from public views.
3. **Absence of Proof is Not Proof of Absence**: Finding no indexed intelligence for an indicator must never be described as "safe" or "benign". An explicit caveat banner is displayed on unindexed queries.
4. **Zero Internal Implementation Disclosures**: No database filenames (`.db`), database engine names (SQLite, PostgreSQL), connection strings, filesystem paths, Python files, module names, env vars, worker commands, or raw exceptions in rendered UI content.
5. **Floating Interaction Polish**: All floating elements (search suggestions, popovers, tooltips, dropdowns) follow Floating UI principles: anchor-aware positioning, collision detection, flip/shift within viewport boundaries, and accessible keyboard/outside-click dismissal.

---

## 2. Brand Identity & Vector Assets

The IntelGraph brand mark combines a structural pentagonal perimeter with an interconnected multi-node core, symbolizing multi-source intelligence correlation:

- **Vector Logo**: `assets/branding/intelgraph-logo.svg`
- **Icon Mark**: `assets/branding/intelgraph-icon.svg`
- **Favicon**: `assets/branding/favicon.png` (32×32, 64×64, 128×128)
- **Wordmark Typography**: `Intel` in high-contrast crisp white (`#F0F3FA`) paired with `Graph` highlighted in primary mint accent (`#00E5A3`).
- **Brand Subtitle**: `Public Threat Intelligence & Infrastructure Explorer` in secondary slate (`#9BA3B8`).

---

## 3. Color System & Semantic Tokens

Calibrated for long-duration analytical work, maintaining WCAG 2.1 AA accessible contrast ratios (minimum 4.5:1 for normal text, 3:1 for large text and graphical components).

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
| `color-accent-secondary`| `#38BDF8` | Cyan secondary accent for domain observables and corroboration links. |
| `color-accent-purple` | `#C084FC` | Purple accent for URL observables. |

### Semantic State Tokens
| Semantic Role | Hex Code | Background Tint | Border Tint | Usage Standard |
| :--- | :---: | :---: | :---: | :--- |
| **Direct Evidence / Verified** | `#00E5A3` | `rgba(0, 229, 163, 0.12)` | `rgba(0, 229, 163, 0.35)` | Direct observations, high confidence (&ge;75%), valid records. |
| **Corroborated / Info** | `#38BDF8` | `rgba(56, 189, 248, 0.12)` | `rgba(56, 189, 248, 0.35)` | Corroborated edges, informational notices, domain observables. |
| **URL Observable** | `#C084FC` | `rgba(192, 132, 252, 0.12)` | `rgba(192, 132, 252, 0.35)` | URL indicator tags and node badges. |
| **Hypothesis / Aging** | `#E5A83B` | `rgba(229, 168, 59, 0.12)` | `rgba(229, 168, 59, 0.35)` | Analytical hypothesis edges, aging observables (15–60d), review flags. |
| **Critical / Stale / Error** | `#EF4444` | `rgba(239, 68, 68, 0.12)` | `rgba(239, 68, 68, 0.35)` | Stale observations (&gt;60d), low confidence, rejected ingestion lines. |

---

## 4. Typography Architecture & Strict Monospace Discipline

### Font Families
- **Interface & Prose**: `'IBM Plex Sans'`, `-apple-system`, `BlinkMacSystemFont`, `'Segoe UI'`, `Roboto`, sans-serif.
- **Technical Observables & Code**: `'IBM Plex Mono'`, `'SFMono-Regular'`, `Consolas`, monospace.
- **System Icons**: `'Material Symbols Rounded'`, `'Material Symbols Outlined'`.

### Type Scale
| Level | Font Size | Line Height | Weight | Letter Spacing | Usage |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `display-1` | 2.10rem (33.6px) | 1.2 | 700 | -0.02em | Hero headline on Home |
| `h1` | 1.65rem (26.4px) | 1.25 | 700 | -0.015em | Page primary headings |
| `h2` | 1.35rem (21.6px) | 1.3 | 700 | -0.01em | Section titles |
| `h3` | 1.10rem (17.6px) | 1.35 | 600 | 0.0em | Card titles, subsections |
| `body-lg` | 1.00rem (16px) | 1.55 | 400 | 0.0em | Hero descriptions, intro paragraphs |
| `body-md` | 0.88rem (14px) | 1.5 | 400 | 0.0em | Default body copy, explanations |
| `body-sm` | 0.80rem (12.8px) | 1.45 | 400 | 0.01em | Captions, secondary metadata |
| `mono-val` | 0.95rem (15.2px) | 1.4 | 600 | -0.01em | Large observable values in cards |
| `mono-code` | 0.84rem (13.4px) | 1.4 | 500 | -0.01em | Inline observables, hashes, timestamps |
| `badge-label` | 0.72rem (11.5px) | 1.0 | 700 | 0.05em | Uppercase status and type badges |

### Strict Monospace Discipline
Monospace (`IBM Plex Mono`) is applied strictly to technical data assets:
- Indicator values (e.g. `c2-node.example.org`, `198.51.100.27`, `https://phish.example.org/login`).
- Cryptographic hashes (MD5, SHA-1, SHA-256).
- URLs and endpoint paths.
- STIX pattern strings and JSON export blocks.
- Observation timestamps (e.g. `2026-11-13T19:00:00Z`).

*Headings, descriptions, buttons, metric labels, and interface chrome MUST use sans-serif typography.*

---

## 5. Spacing Scale & Layout Grid

Adheres to an 8-point harmonic grid (with 4-point micro-adjustments):
- `space-2xs` (2px): Micro badge padding, hairline divider margins.
- `space-xs` (4px): Pill padding, inline icon gaps, metric subtitle offsets.
- `space-sm` (8px): Form field spacing, button horizontal padding, table cell padding.
- `space-md` (12px): Card internal gap, toolbar item separation.
- `space-lg` (16px): Container margins, card padding, section gap.
- `space-xl` (24px): Major section margins, modal padding.
- `space-2xl` (32px): Page bottom padding, hero container padding.

---

## 6. Responsive Breakpoints & Viewport Specifications

| Viewport | Dimensions | Layout Strategy |
| :--- | :---: | :--- |
| **Desktop** | 1440 × 900 | 4-column metric grids, 2-column detail panels, expanded sidebar. |
| **Laptop** | 1280 × 800 | 4-column metric grids, container max-width 1240px, compact sidebar. |
| **Tablet** | 768 × 1024 | 2-column metric grids, collapsible sidebar, wrapped tables, responsive charts. |
| **Mobile** | 390 × 844 | Single-column stacked cards, full-width inputs and buttons, horizontal scroll for tables. |

---

## 7. Navigation Architecture (Strictly Six Public Pages)

The public product navigation is fixed to six public views. The unrequested API Documentation feature is completely removed.

1. **Home**: Product identity, universal threat search, real-time feed status, supported formats, forensic methodology notice.
2. **Threat Lookup**: Multi-type indicator search, syntax validation, evidence rating, 4-pillar scoring breakdown, provenance timeline, connected infrastructure.
3. **Relationship Explorer**: Interactive PyVis infrastructure graph, node & relationship filters, relationship semantics legend, node inspector, structural path analysis.
4. **Threat Intelligence**: Real-time intelligence synthesis, active indicator distributions by observable type, temporal aging breakdown, searchable threat corpus.
5. **Sources & Feeds**: Authoritative provider registry (ThreatFox, URLhaus), public availability status, licensing compliance (CC0), source attribution, public documentation links.
6. **Export STIX**: Standards-based OASIS STIX 2.1 JSON bundle export, live validation reporting, in-memory artifact download, and synthetic fixture disclaimer in QA mode.

### Sidebar Design Standards
- Consistent logo and brand mark at top of sidebar.
- Navigation items styled as modern clickable pills with icons:
  - Home: `⌂ Home`
  - Threat Lookup: `⌕ Threat Lookup`
  - Relationship Explorer: `☍ Relationship Explorer`
  - Threat Intelligence: `▤ Threat Intelligence`
  - Sources & Feeds: `⇲ Sources & Feeds`
  - Export STIX: `⤓ Export STIX`
- Selected route is visually prominent: background `#1E2436`, left border `3px solid #00E5A3`, text `#00E5A3`.
- Subtle hover state: background `rgba(30, 36, 54, 0.6)`, text `#F0F3FA`.
- No default Streamlit circular radio button appearance.

---

## 8. Floating UI Specifications & Principles

IntelGraph incorporates Floating UI positioning and interaction principles across custom components and native controls.

### 1. Anchor-Aware Positioning
- Floating elements (search suggestion menus, quick copy tooltips, filter dropdowns) calculate their coordinates relative to their triggering anchor element.
- Default placement: `bottom-start` with an `offset(6)` (6px gap between anchor and floating element).

### 2. Viewport Boundary Awareness & Collision Detection
- **Flip**: When a floating element exceeds the bottom or top boundary of the viewport, it flips to the opposite side (`top-start` or `bottom-start`).
- **Shift**: When a floating element nears the left or right viewport edge (padding 8px), it shifts horizontally along the anchor axis to stay fully inside the visible viewport.

### 3. Accessible Dismissal
- **Keyboard Escape**: Pressing `Escape` closes any open floating panel and returns focus to the triggering anchor.
- **Outside Click**: Clicking anywhere outside the floating element and its trigger immediately dismisses the floating panel.
- **Scroll / Resize**: Position recalculates dynamically on window scroll or viewport resize.

### 4. Stack Order & Z-Index
- All floating menus, tooltips, popovers, and dialogs are elevated to `z-index: 99999` to prevent clipping beneath adjacent cards, data tables, or iframes.

---

## 9. Component Catalogue & Styling Rules

### Page Header & Hero
- Page title rendered in `display-1` or `h1` with crisp white `#F0F3FA`.
- Subtitle rendered in `body-md` with secondary slate `#9BA3B8`.
- No distracting anchor '#' icons on visible headings.

### Universal Search Card
- Centered prominent card with full-width text input.
- Dark fill `#13161F`, border `1px solid #252B3D`, focus ring `2px solid #00E5A3`.
- Enter-to-search interaction and primary action button.
- Floating suggestion panel anchored below input with sample public observables.
- Instant format detection badge (`Domain`, `IPv4`, `IPv6`, `URL`, `SHA-256`).

### Metric Cards
- Background `#161922`, border `1px solid #252B3D`, border-top `2px solid #00E5A3` (or semantic accent).
- Metric label in uppercase small text (`#9BA3B8`), value in bold monospace (`#F0F3FA`), subtitle in muted slate (`#656D84`).

### Data Tables
- Alternating dark rows (`#161922` and `#13161F`), header in `#1A1E2B` with uppercase `#9BA3B8`.
- Borders: `1px solid #252B3D`.
- Monospace formatting for indicator and hash columns.

### Graph Visualization (PyVis & NetworkX)
- Canvas height: `680px` centered with `#0D0F14` background.
- Physics: Bounded force-atlas model (`gravitationalConstant: -140`, `springLength: 200`, `centralGravity: 0.015`, `damping: 0.5`, `fit: true`).
- Node visual semantics:
  - **Domain**: Dot shape, Sky Blue (`#38BDF8`).
  - **IPv4**: Diamond shape, Electric Mint (`#00E5A3`).
  - **IPv6**: Triangle shape, Indigo (`#818CF8`).
  - **URL**: Triangle-down shape, Purple (`#C084FC`).
  - **Hashes (MD5, SHA-1, SHA-256)**: Square shape, Amber (`#E5A83B`).
- Edge association classes:
  - **Direct Evidence**: Solid Mint (`#00E5A3`), width `2.2px`.
  - **Corroborated**: Solid Sky Blue (`#38BDF8`), width `2.0px`.
  - **Analytical Hypothesis**: Dashed Amber (`#E5A83B`, dash `6,4`), width `1.6px`.
  - **Legacy Unverified**: Dotted Slate (`#656D84`, dash `2,4`), width `1.0px`.

### Empty States
- Purposeful card with centered icon, concise heading, explanation, and primary action button.
- Honest messaging:
  - Unindexed indicator: *"No public threat intelligence recorded for [query]. The absence of recorded intelligence does not guarantee an indicator is benign or safe."*
  - Empty corpus: *"No verified public indicators are currently indexed in the active database. Public intelligence synchronizes incrementally from authorized upstream feeds."*
  - Empty graph: *"No verified public infrastructure relationships currently indexed."*

---

## 10. QA Banner Specification

Whenever the application runs in manual QA mode (`INTELGRAPH_ENV=qa`):
- A prominent amber alert banner is rendered at the top of every page.
- **Required User-Facing Text**:
  - Badge: `LOCAL QA ENVIRONMENT`
  - Body: `Demonstration data is being displayed for testing. These records are synthetic and are not genuine threat intelligence.`
- **Strict Prohibition**: Never mention `.db` filenames (e.g. `intelgraph_qa.db`), SQLite, PostgreSQL, filesystem paths, or storage details.
- In normal public mode, this banner is completely absent.

---

## 11. Do and Don't Rules

| Do | Don't |
| :--- | :--- |
| **Do** use Electric Mint (`#00E5A3`) intentionally for verified evidence and primary triggers. | **Don't** paint entire pages in neon green or use random gradients. |
| **Do** apply monospace exclusively to observables, hashes, and timestamps. | **Don't** use monospace for interface titles, body text, or buttons. |
| **Do** separate evidence confidence from maliciousness probability. | **Don't** declare an unindexed indicator "safe" or "benign". |
| **Do** use Floating UI collision detection and flip/shift positioning for floating panels. | **Don't** let floating menus clip outside the viewport or get hidden beneath cards. |
| **Do** distinguish provider availability from successful synchronization. | **Don't** display conflicting badges like "Active Provider" + "Sync Failed". |
| **Do** ensure all text maintains WCAG 2.1 AA accessible contrast. | **Don't** use low-contrast grey text that strains readability. |
| **Do** keep the GitHub repository private and never deploy during this milestone. | **Don't** make the repository public or deploy to production. |
