# IntelGraph Design System & UI Specification (DESIGN.md)

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Version**: 2.2.0 (Public UI Surface Cleanup & Isolated QA Environment — M10.2)  
**Status**: Authoritative Design System Specification  
**Design References**:
- [Floating UI](https://github.com/floating-ui/floating-ui) (Positioning, Stacking & Interaction Engineering)
- [Awesome Design.md](https://github.com/VoltAgent/awesome-design-md) (Authoritative Design System Structure)
- [OpenDesign](https://github.com/nexu-io/open-design) (Design Verification Workflow)

---

## 1. Product Identity

IntelGraph is an independent, public-facing **Threat Intelligence & Infrastructure Explorer**. It empowers security researchers, IT administrators, developers, SOC analysts, and learners to search indicators of compromise (IOCs), explore evidence-backed infrastructure graphs, trace source provenance, and understand observation confidence.

### Core Product Tenets
1. **Universal Public Access**: Any visitor can search domains, IPv4, IPv6, URLs, and hashes without creating an account. When OIDC is not configured (`INTELGRAPH_AUTH_ENABLED=False`), all authentication UI is hidden and an informative `Public Anonymous Access` badge is displayed in the header.
2. **Forensic Integrity**: Sourced evidence is preserved honestly. Confirmed telemetry is visually and structurally distinguished from analytical hypotheses. Test fixtures and synthetic data are strictly quarantined from public views.
3. **Absence of Proof is Not Proof of Absence**: Finding no indexed intelligence for an indicator must never be described as "safe" or "benign". An explicit caveat banner is displayed on unindexed queries.
4. **Data Privacy Isolation**: Private user uploads and saved items are strictly separated from the public intelligence corpus. Per-session SQLite files are eliminated in hosted mode in favor of an authoritative shared PostgreSQL database failing closed (`DatabaseIsolationError`).
5. **No AI Sci-Fi Slop**: Restrained, dark graphite engineering aesthetic without glowing neon borders, fake live telemetry counters, or terminal clutter.

---

## 2. Brand Symbol & Logo Usage

The IntelGraph brand mark combines a structural pentagonal perimeter with an interconnected multi-node core, symbolizing multi-source intelligence correlation:

- **Vector Logo**: `assets/branding/intelgraph-logo.svg`
- **Icon Mark**: `assets/branding/intelgraph-icon.svg`
- **Favicon**: `assets/branding/favicon.png` (32×32, 64×64, 128×128)
- **Wordmark Typography**: `Intel` in high-contrast crisp white (`#F0F3FA`) paired with `Graph` highlighted in primary mint accent (`#00E5A3`).
- **Brand Subtitle**: `Threat Intelligence & Infrastructure Explorer` in secondary slate (`#9BA3B8`).

---

## 3. Color System & Design Tokens

Calibrated for long-duration analytical work, maintaining WCAG 2.1 AA accessible contrast ratios (minimum 4.5:1 for normal text, 3:1 for large text / graphical objects).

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

### Semantic State Tokens
| Semantic Role | Hex Code | Background Tint | Border Tint | Usage Standard |
| :--- | :---: | :---: | :---: | :--- |
| **Direct Evidence / Verified** | `#00E5A3` | `rgba(0, 229, 163, 0.12)` | `rgba(0, 229, 163, 0.35)` | Direct observations, high confidence (&ge;75%), valid records. |
| **Corroborated / Info** | `#38BDF8` | `rgba(56, 189, 248, 0.12)` | `rgba(56, 189, 248, 0.35)` | Corroborated edges, informational notices, domain observables. |
| **Hypothesis / Aging** | `#E5A83B` | `rgba(229, 168, 59, 0.12)` | `rgba(229, 168, 59, 0.35)` | Analytical hypothesis edges, aging observables (15–60d), review flags. |
| **Critical / Stale / Error** | `#EF4444` | `rgba(239, 68, 68, 0.12)` | `rgba(239, 68, 68, 0.35)` | Stale observations (&gt;60d), low confidence, rejected ingestion lines. |

---

## 4. Typography Architecture

### Font Families
- **Interface & Prose**: `'IBM Plex Sans'`, `-apple-system`, `BlinkMacSystemFont`, `'Segoe UI'`, `Roboto`, sans-serif.
- **Technical Observables & Code**: `'IBM Plex Mono'`, `'SFMono-Regular'`, `Consolas`, monospace.
- **System Icons**: `'Material Symbols Rounded'`, `'Material Symbols Outlined'`.

### Strict Monospace Discipline
Monospace is applied strictly to technical data assets:
- Indicator values (e.g. `c2-node.example.org`, `198.51.100.27`, `2001:db8::1`).
- Cryptographic hashes (MD5, SHA-1, SHA-256).
- URLs and endpoint paths.
- STIX pattern strings and JSON export blocks.
- Observation timestamps (e.g. `2026-11-12T18:20:00Z`).

*Standard interface elements, buttons, titles, descriptions, and metric cards MUST use sans-serif typography.*

### Material Icon Preservation Rule
Under NO circumstances may generic `span`, `label`, or `div` CSS rules override the font-family of Streamlit's internal icon spans (`.material-symbols-rounded`, `[data-testid*="stIcon"]`). Broad font-family overrides that break icon ligatures into raw text are strictly prohibited.

---

## 5. Spacing Scale

Adheres to an 8-point harmonic grid (with 4-point micro-adjustments):
- `space-2xs` (2px): Micro badge padding, hairline divider margins.
- `space-xs` (4px): Pill padding, inline icon gaps, metric subtitle offsets.
- `space-sm` (8px): Form field spacing, button horizontal padding, table cell padding.
- `space-md` (12px): Card internal gap, toolbar item separation.
- `space-lg` (16px): Container margins, card padding, section gap.
- `space-xl` (24px): Major section margins, modal padding.
- `space-2xl` (32px): Page bottom padding, hero container padding.

---

## 6. Page Layout & Grid System

- **Page Max Width**: 1400px centered on canvas `#0D0F14`.
- **Vertical Flow**:
  1. Universal Top Header / Brand Nav
  2. Page Title & Descriptive Subtitle
  3. Hero / Universal Search Toolbar (where applicable)
  4. Metric / High-Level Synthesis Grid
  5. Detailed Analysis / Graph / Table Panels
  6. Footer with Data Sources, Methodology, and Privacy Links

---

## 7. Responsive Breakpoints

| Breakpoint Name | Viewport Width | Layout Strategy |
| :--- | :---: | :--- |
| **Widescreen Desktop** | &ge; 1920px | 4-column metric cards, 2-column detail grids, expanded sidebar. |
| **Standard Desktop** | 1366px – 1440px | 4-column metrics, container max-width 1400px. |
| **Small Desktop / Laptop** | 1024px – 1365px | 2-to-4 column responsive wrap, compact sidebar. |
| **Tablet Portrait** | 768px – 1023px | 2-column metrics, collapsible drawer navigation, wrapped tables. |
| **Mobile Large** | 430px – 767px | Single-column stacked cards, full-width buttons, horizontal scroll for tables. |
| **Mobile Standard** | 360px – 429px | Streamlined navigation, compact monospace chips, truncated hashes with copy button. |

---

## 8. Navigation Architecture

### Public Navigation (Strictly Six Public Pages — No Sign-In Required)
1. **Home**: Product identity, universal indicator search, public feed availability, methodology overview.
2. **Threat Lookup**: Full indicator investigation engine, multi-source timeline, evidence breakdown, related infrastructure.
3. **Relationship Explorer**: Interactive PyVis infrastructure graph, node search, 4 relationship classes, structural path analysis.
4. **Threat Intelligence**: Real-time intelligence feed summary, active indicator distributions, observation aging.
5. **Sources & Feeds**: Official provider registry (ThreatFox, URLhaus), public availability status, licensing, attribution.
6. **Export STIX**: Standards-based OASIS STIX 2.1 JSON bundle export, live validation reporting, and in-memory artifact download.

### Authenticated Navigation (Signed-In Analysts)
7. **My Intelligence**: Private indicator repository, isolated from public searches.
8. **Saved Indicators**: Monitored watchlist for authenticated users.
9. **Private Imports**: Upload CSV/JSON to private workspace with preview, validation, and zero automatic publication.
10. **Account Settings**: API key management, workspace preferences, session controls.

### Isolated Local QA Environment Mode (`INTELGRAPH_ENV=qa`)
- Conspicuous amber top banner: `.ig-qa-banner` (border `#E5A83B`, background `rgba(229, 168, 59, 0.12)`).
- Distinct badge: `.ig-qa-badge` (`#E5A83B` fill, `#0D0F14` text).
- Sidebar status pill: `Local QA Environment Active`.
- All interactions execute against the dedicated, isolated `data/intelgraph_qa.db`.
- Strictly forbidden in hosted deployments.

---

## 9. Search Components

- **Universal Search Bar**:
  - Full-width input on Home and Threat Lookup.
  - Placeholder: `"Search suspicious domain, IPv4, IPv6, URL, or hash (MD5, SHA-1, SHA-256)..."`
  - Background `#13161F`, border `1px solid #252B3D`, focus ring `2px solid #00E5A3`.
  - Instant RFC format detection badge (`[DOMAIN]`, `[IPV4]`, `[SHA-256]`).
  - Search trigger on `Enter` or clicking `"Investigate"`.

---

## 10. Result Cards

- Background `#161922`, border `1px solid #252B3D`, border-radius `6px`.
- Structure:
  - Header: Indicator observable in monospace bold (`#F0F3FA`), accompanied by Type badge and Lifecycle badge.
  - Body: Heuristic evidence score pill, first seen/last seen dates, reporting source count.
  - Action row: Copy observable button, "Explore in Graph", "Export STIX".

---

## 11. Tables

- Background `#161922`, row hover `#1E2230`, header text `#9BA3B8` uppercase.
- Alternating subtle rows `#13161F`.
- Borders: `1px solid #252B3D`.
- Cells: Monospace for IP/domain/hash columns, badge components for status and reliability.

---

## 12. Evidence & Provenance Panels

- Multi-observation timeline showing exact source reporting:
  - Source name, source reference, observation timestamp, reliability rating, reporting context.
  - Explicit distinction between verified direct observation and source-reported claim.

---

## 13. Graph Components (NetworkX & PyVis)

### Visual Node Mapping
- **Domain**: Dot shape, Sky Blue (`#38BDF8`).
- **IPv4**: Diamond shape, Electric Mint (`#00E5A3`).
- **IPv6**: Triangle shape, Indigo (`#818CF8`).
- **URL**: Triangle-down shape, Purple (`#C084FC`).
- **Hashes**: Square shape, Amber (`#E5A83B`).

### Edge Association Classes
1. **Direct Evidence (`DIRECT_EVIDENCE`)**: Solid Mint (`#00E5A3`), width `2.2px`.
2. **Corroborated (`CORROBORATED`)**: Solid Sky Blue (`#38BDF8`), width `2.0px`.
3. **Analytical Hypothesis (`ANALYTICAL_HYPOTHESIS`)**: Dashed Amber (`#E5A83B`, dash `6,4`), width `1.6px`.
4. **Legacy Unverified (`LEGACY_UNVERIFIED`)**: Dotted Slate (`#656D84`, dash `2,4`), width `1.0px`.

### Canvas Geometry & Physics Stabilization (M10.1)
- **Canvas Height**: Fixed at `680px` for optimal vertical clearance above fold.
- **Physics Layout**: Bounded force-atlas model (`gravitationalConstant: -140`, `springLength: 200`, `centralGravity: 0.15`, `damping: 0.09`).
- **Viewport Auto-Fit**: PyVis calls `fit()` upon network stabilization.
- **Sanitization**: All node labels and tooltip attributes escaped via `html.escape()` preventing XSS.

---

## 14. Status & Aging Indicators

- **Active (&le;14d)**: Mint badge (`#00E5A3`), label `"Recently Observed"`.
- **Aging (15–60d)**: Amber badge (`#E5A83B`), label `"Aging Observation"`.
- **Stale (>60d)**: Slate badge (`#9BA3B8`), label `"Stale Observation"`.

---

## 15. Tooltips (Floating UI Principles)

- Positioned dynamically using flip and shift logic.
- Background `#1E2230`, border `1px solid #252B3D`, text `#F0F3FA`, font size `0.78rem`.
- `z-index: 99999` to prevent clipping beneath adjacent cards.
- Esc key and pointer leave dismiss.

---

## 16. Popovers & Context Menus

- Native Streamlit `st.popover` styled with `#1E2230` background.
- Boundary-aware positioning: flips above trigger when close to bottom edge.
- Outside-click and Escape key dismissal.

---

## 17. Dialogs & Modals

- Native `st.dialog` for confirmation actions (e.g., confirming private import persistence).
- Backdrop dimming `rgba(13, 15, 20, 0.75)`.
- Centered dialog box with accessible keyboard focus trap.

---

## 18. Loading States

- Skeleton placeholders for cards and metrics.
- Spinner with `#00E5A3` mint accent.
- Informative progress messages (e.g. `"Synchronizing ThreatFox feed incremental delta..."`).

---

## 19. Empty States

- Never display blank space or broken containers.
- Form: Centered icon, concise heading, explanation, and clear primary CTA button.
- **Honest Empty State Specifications (M10.1)**:
  - *Corpus Empty State*: When the public corpus has 0 verified records indexed, display: `"No verified public indicators indexed yet. Synchronization runs automatically via the background worker daemon."`
  - *Lookup Empty State*: When a query returns 0 records: `"No public threat intelligence recorded for [query]. The absence of recorded intelligence does not guarantee an indicator is benign or safe."`
  - *Relationship Graph Empty State*: When no graph relationships exist: `"No related infrastructure records found in the public corpus. Search an indicator above or inspect active feeds."`
  - *STIX Export Empty State*: When 0 indicators match export filter: `"No public indicators match the selected criteria for export."`

---

## 20. Error States

- Clearly explain failure cause:
  - *Invalid RFC Syntax*: Displays format requirement (e.g. "IPv4 octets must be 0–255").
  - *No Intelligence Found*: States clearly that the query is not currently recorded, with explicit reminder that this does not prove safety.
  - *Provider Timeout*: Explains retry with backoff.
- Zero raw Python tracebacks or database DDL errors in the user interface.

---

## 21. Accessibility & Compliance

- WCAG 2.1 AA compliant text contrast across all tokens.
- All interactive controls accessible via keyboard `Tab`, `Space`, `Enter`, `Esc`.
- Form inputs have associated `<label>` or `aria-label`.
- Monospace values include quick copy button for ease of analyst workflow.
