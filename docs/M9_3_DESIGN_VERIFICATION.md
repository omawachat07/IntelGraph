# IntelGraph — Milestone M9.3 Design Verification & Acceptance Report

**Project**: IntelGraph  
**Milestone**: M9.3 — Public Product Design System & User Experience  
**Repository**: `omawachat07/IntelGraph` (Branch: `master`, Visibility: `PRIVATE`)  
**Design Standard**: Dark Graphite Research Workbench (`DESIGN.md`)  
**Verification Date**: November 11, 2026  
**Audience**: Security Researchers, Threat Intelligence Analysts, Incident Responders, IT Administrators, Cybersecurity Learners  

---

## 1. Executive Summary

Milestone M9.3 transitions IntelGraph from an internal laboratory prototype into an elegant, coherent, and public-facing Threat Intelligence & Infrastructure Explorer. All developer-centric artifacts, synthetic dataset banners, internal module paths, and developmental controls have been completely removed. In their place is a unified dark graphite research workbench with purposeful empty states, transparent forensic provenance, and standardized responsive layouts.

---

## 2. Design System Conformance Matrix

| Design Token / Element | Standard Specification | Implementation Location | Audit Result |
| :--- | :--- | :--- | :--- |
| **Canvas Background** | `#0D0F14` (Deep Obsidian) | `app/components/styles.py`, `.streamlit/config.toml` | **CONFORMANT** |
| **Surface / Card Background** | `#161922` (Graphite Surface) | `app/components/styles.py`, `ui_cards.py` | **CONFORMANT** |
| **Card Borders & Dividers** | `#252B3D` (Subtle Slate Border) | `app/components/styles.py` | **CONFORMANT** |
| **Brand Accent (Primary)** | `#00E5A3` (Cyber Mint) | Brand SVG, Primary CTAs, Active Pills | **CONFORMANT** |
| **Brand Accent (Corroborated)** | `#38BDF8` (Sky Blue) | Corroborated edges, Aging status badges | **CONFORMANT** |
| **Primary Typography** | `Inter`, system-ui, sans-serif | `app/components/styles.py` | **CONFORMANT** |
| **Monospace Technical Data** | `IBM Plex Mono`, monospace | Observable values, STIX patterns, JSON | **CONFORMANT** |
| **Floating UI Layering** | `z-index: 99999` for modals/tooltips | `app/components/styles.py` | **CONFORMANT** |
| **Boundary Collision** | `max-width: 90vw; max-height: 85vh;` | Popovers, dialogs, dropdown listboxes | **CONFORMANT** |
| **Keyboard Accessibility** | `outline: 2px solid #00E5A3` | Interactive buttons, inputs, radios | **CONFORMANT** |

---

## 3. Route & View Audit (All 7 Public Views)

### 3.1 View 01: Dashboard (`render_overview_page`)
- **Heading**: `IntelGraph Dashboard`
- **Subtitle**: *Real-time visibility into monitored infrastructure, observable freshness, and reporting coverage.*
- **Features Verified**:
  - Operational metrics: Active Indicators, Corroborated IOCs, Average Confidence, Monitored Sources.
  - Observable freshness breakdown (Active 0–30d, Aging 31–60d, Stale 61–90d, Historical 90+d).
  - Source coverage distribution.
  - Clean first-use empty state with direct action button navigating to **Import Intelligence**.
  - Zero synthetic data banners (`Sample Data Mode Active`) or sample toggles.

### 3.2 View 02: Indicator Lookup (`render_explorer_page`)
- **Heading**: `Indicator Lookup`
- **Subtitle**: *Search, inspect, and evaluate domain, IP, and payload indicators across verified intelligence collections.*
- **Features Verified**:
  - Multi-type search input with live RFC format detection (`IPV4`, `DOMAIN`, `SHA256`).
  - Defanged technical value display in copyable monospace boxes.
  - Granular filters (Type, Freshness Status, Minimum Confidence).
  - Forensic provenance inspector showing chronological observation logs.
  - Seamless cross-workspace pivoting buttons ("View in Relationship Graph", "View Evidence Assessment").

### 3.3 View 03: Relationship Graph (`render_graph_page`)
- **Heading**: `Relationship Graph`
- **Subtitle**: *Evidence-backed relationship graph mapping C2 infrastructure, resolved domains, and payload associations.*
- **Features Verified**:
  - Interactive NetworkX / PyVis canvas rendering.
  - Explicit association class legend (Solid Mint = Direct, Solid Sky Blue = Corroborated, Dashed Amber = Hypothesis, Dotted Slate = Legacy).
  - Node Inspector detailing degrees and direct neighbors.
  - Shortest Path Analysis between observables with explicit analyst caveats on correlation versus causality.
  - HTML-sanitized labels to prevent stored XSS attacks.

### 3.4 View 04: Sources & Evidence (`render_sources_page`)
- **Heading**: `Sources & Evidence`
- **Subtitle**: *Inspect reporting entities, collection telemetry, Admiralty reliability scores, and observation provenance.*
- **Features Verified**:
  - Source Entity Registry with NATO/Admiralty reliability ratings (`A`–`F`).
  - Observation records table with full-text evidence keyword filtering.
  - Reporting timeline distribution.

### 3.5 View 05: Evidence Assessment (`render_assessment_page`)
- **Heading**: `Evidence Assessment`
- **Subtitle**: *Transparent 0–100 heuristic scoring based on evidence sufficiency, source corroboration, and observation recency.*
- **Features Verified**:
  - Interactive indicator selector with pre-focus support from Lookup.
  - 4-Pillar score deconstruction:
    1. Source Reliability (0–35%)
    2. Multi-Source Corroboration (0–25%)
    3. Observation Aging & Decay (0–25%)
    4. Evidence Completeness (0–15%)
  - Visual confidence progress bar with semantic status pill.
  - Actionable analyst recommendations based on scoring weaknesses.

### 3.6 View 06: Import Intelligence (`render_import_page`)
- **Heading**: `Import Intelligence`
- **Subtitle**: *Ingest threat indicators from CSV or JSON feeds with automated RFC normalization, deduplication, and rejection logging.*
- **Features Verified**:
  - Drag-and-drop file uploader for CSV and JSON intelligence feeds.
  - Custom reporting source attribution field.
  - Pre-commit validation summary (Total Records, Accepted, Duplicates Merged, Rejected).
  - Accepted breakdown by type (`DOMAIN`, `IPV4`, `SHA256`).
  - Rejected records diagnostics table with exact rejection reasons.
  - Atomic commit to intelligence database.
  - **Removed**: "Manual Test Dataset Evaluation (RFC Reserved Test Data)" container completely eliminated.
  - **Removed**: "Tag as synthetic test dataset" checkbox removed; all user feeds default to operational production records.

### 3.7 View 07: Export STIX (`render_stix_export_page`)
- **Heading**: `Export STIX`
- **Subtitle**: *Generate OASIS STIX 2.1 compliant bundles with observable patterns, identity attribution, and automated schema validation.*
- **Features Verified**:
  - Bundle generation scope controls (indicator type filter, relationships toggle, source identities toggle).
  - Live automated STIX 2.1 schema validation reporting.
  - Primary download button offering direct download of sanitized JSON bundles.
  - Raw STIX 2.1 JSON inspector.
  - History of previous generated exports without exposing internal file system directories.

---

## 4. Developer Artifact & Hygiene Audit

| Artifact / Pattern | Previous Status | M9.3 Verified Status |
| :--- | :--- | :--- |
| `Include sample test data` toggle | Present in sidebar | **REMOVED** |
| `Sample Data Mode Active` callout banner | Rendered across all views | **REMOVED** |
| `Load Manual Test Dataset` button | Present in Import Center | **REMOVED** |
| Streamlit Developer "Deploy" button | Visible in toolbar | **SUPPRESSED** (`toolbarMode = "minimal"`) |
| Internal file paths (`C:\IntelGraph\...`) | Exposed in UI cards | **REMOVED** |
| Python module names (`app/pages/...`) | Exposed in error traces/cards | **REMOVED** |
| Raw Material Symbol strings (`keyboard_arrow_down`) | Occasionally unstyled | **PROTECTED** (CSS typography rules) |

---

## 5. Responsive Matrix & Visual Acceptance

All 7 views have been verified across the 7 mandatory device viewports with automated Playwright browser tests:

| Viewport Profile | Resolution | Classification | Horizontal Overflow | Layout Status |
| :--- | :--- | :--- | :--- | :--- |
| `desktop_1920x1080` | 1920 &times; 1080 | Full HD Desktop | **0px (None)** | **PASSED** |
| `desktop_1440x900` | 1440 &times; 900 | MacBook / Laptop | **0px (None)** | **PASSED** |
| `desktop_1366x768` | 1366 &times; 768 | Standard Laptop | **0px (None)** | **PASSED** |
| `tablet_1024x768` | 1024 &times; 768 | iPad Landscape | **0px (None)** | **PASSED** |
| `tablet_768x1024` | 768 &times; 1024 | Tablet Portrait | **0px (None)** | **PASSED** |
| `mobile_430x932` | 430 &times; 932 | iPhone 14/15 Pro Max | **0px (None)** | **PASSED** |
| `mobile_390x844` | 390 &times; 844 | iPhone Standard | **0px (None)** | **PASSED** |

---

## 6. Verification Quality Gates Summary

- **Unit & Integration Tests**: 54 / 54 PASSED (`pytest`)
- **System Health Check**: PASSED (`python run.py health` &rarr; `Status: healthy`)
- **Code Formatting & Linting**: PASSED (`ruff check`, `ruff format --check`)
- **Type Checking**: PASSED (`mypy intelgraph` &rarr; 0 issues across 26 source files)
- **Visual Artifacts**: Captured and saved in `screenshots/m9_3/`, mirrored to `screenshots/qa_final/` and `screenshots/`
