<p align="center">
  <img src="assets/branding/intelgraph-logo.svg" alt="IntelGraph — Threat Intelligence Workbench" width="340">
</p>

# IntelGraph — Threat Intelligence, OSINT & Interactive Intelligence Graph

[![CI](https://github.com/omawachat07/IntelGraph/actions/workflows/ci.yml/badge.svg)](https://github.com/omawachat07/IntelGraph/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-red.svg)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Test Coverage](https://img.shields.io/badge/tests-136%20passed-brightgreen.svg)](https://github.com/omawachat07/IntelGraph)

**IntelGraph** is an individual cybersecurity project and threat intelligence workbench (in active beta development). It provides automated multi-type IOC ingestion, defanging, RFC-compliant normalization, evidence-backed relational graph correlation, explainable 4-pillar confidence scoring, temporal lifecycle aging, interactive PyVis network exploration, and OASIS STIX 2.1 intelligence exports.

Engineered with a human-crafted **dark graphite & deep charcoal aesthetic**: `#0D0F14` canvas background, `#161922` card surfaces, `#1E2230` elevated controls, restrained `#00E5A3` electric mint and `#38BDF8` cyan accents, IBM Plex typography with copy-friendly monospace observables, and strict adherence to UNSLOP principles eliminating sci-fi glow and AI clutter.

---

## Key Capabilities

1. **Universal Anonymous Public Access**: Instant threat indicator lookup across Domains, IPv4, IPv6, URLs, and file hashes (MD5, SHA-1, SHA-256) through strictly 6 public product views without mandatory user registration or fake login barriers.
2. **Honest Provenance & Timestamps**: Preserves undated observations without inventing arbitrary timestamps. Distinguishes verified observations, source-reported claims, and analytical hypotheses.
3. **Strict Synthetic & Test Fixture Quarantine**: Excludes documentation IP ranges (RFC 5737, RFC 3849), reserved domains (RFC 2606, RFC 6761), private subnets, and manual QA test fixtures from public visibility.
4. **Isolated Local QA Environment**: Safe, isolated QA testing environment (`INTELGRAPH_ENV=qa`, `data/intelgraph_qa.db`) with conspicuous top banners, deterministic test fixtures, and zero leakage to the production database. Refuses execution in hosted mode.
5. **Shared Database Architecture & Isolation**: Supports local SQLite and production-grade PostgreSQL via `DATABASE_URL` with fail-closed isolation (`DatabaseIsolationError`) in hosted mode, eliminating per-session split-brain databases.
6. **Independent Ingestion Worker Daemon**: Standalone background scheduler (`python run.py worker`) fetching from authorized upstream providers (abuse.ch ThreatFox, URLhaus) with checkpointing and backoff.
7. **Cryptographic OIDC Authentication**: Standard-compliant OpenID Connect Bearer token verification (PyJWT validating `iss`, `sub`, `aud`, `exp`, and JWKS) protecting private analyst workspaces while keeping public browsing unencumbered.
8. **Evidence-Backed Relationship Graph**: NetworkX graph engine categorizing relationships into Direct Evidence (`#00E5A3`), Corroborated (`#38BDF8`), Analytical Hypothesis (`#E5A83B`), and Legacy Unverified (`#656D84`), with XSS-safe tooltips, PyVis canvas height 680px, and structural path analysis.
9. **Transparent Confidence Scoring**: Explainable 0–100 heuristic scoring based on source reliability (35%), multi-source corroboration (25%), observation recency (25%), and evidence completeness (15%), with explicit Grade F unrated state handling.
10. **Indicator Aging Engine**: Automated lifecycle classification into `Active`, `Aging`, and `Stale` states based on configurable temporal thresholds without destructive deletion.
11. **STIX 2.1 Standards-Compliant Export**: Serializes indicators, observables, and relationships into OASIS STIX 2.1 bundles with directory traversal protection and bidirectional re-parse validation.
12. **Intelligence Research Design System**: Built on human-centered CTI principles documented in `DESIGN.md`, supporting Desktop (1440×900), Tablet (768×1024), and Mobile (390×844) viewports.

---

## Platform Visuals & Workbench Views (M10.3 Verified)

### 1. Public Intelligence Explorer Home
![IntelGraph Home](screenshots/m10_3/m10_3_01_desktop_home_ordinary.png)

### 2. Live Threat Indicator Lookup & Syntax Detection
- **Ordinary Mode (Initial Search State)**: `screenshots/m10_3/m10_3_02_desktop_threat_lookup_ordinary.png`
- **QA Mode (Corroborated Multi-Source Result & Floating Copy Tooltip)**: `screenshots/m10_3/m10_3_11_desktop_qa_lookup.png`

### 3. Interactive Relationship Explorer
- **Ordinary Mode (Honest Empty State)**: `screenshots/m10_3/m10_3_03_desktop_relationship_explorer_ordinary.png`
- **QA Mode (16 Nodes, 7 Edges with Path Analysis & Vis Physics)**: `screenshots/m10_3/m10_3_12_desktop_qa_graph.png`

### 4. Verified Threat Intelligence Synthesis
- **Ordinary Mode (Clean Empty State)**: `screenshots/m10_3/m10_3_04_desktop_threat_intel_ordinary.png`
- **QA Mode (16 Observables, Distribution Chart & Aging Breakdown)**: `screenshots/m10_3/m10_3_13_desktop_qa_threat_intel.png`

### 5. Threat Intelligence Sources & Honest Provider Availability
- **Ordinary Mode (Initial State)**: `screenshots/m10_3/m10_3_05_desktop_sources_feeds_ordinary.png`
- **QA Mode (Simulated Upstream Feeds & Observables Count)**: `screenshots/m10_3/m10_3_14_desktop_qa_sources_feeds.png`

### 6. Standards-Based OASIS STIX 2.1 Intelligence Export
- **Ordinary Mode (Honest Empty State)**: `screenshots/m10_3/m10_3_06_desktop_stix_export_ordinary.png`
- **QA Mode (Validated STIX 2.1 Bundle & QA Notice)**: `screenshots/m10_3/m10_3_15_desktop_qa_stix_export.png`

### 7. Isolated Local QA Environment Banner
![QA Environment Banner](screenshots/m10_3/m10_3_10_desktop_qa_home.png)

### 8. Responsive Laptop, Tablet & Mobile Workflows
- **Laptop (1280×800):** `screenshots/m10_3/m10_3_07_laptop_home.png`
- **Tablet (768×1024):** `screenshots/m10_3/m10_3_08_tablet_home.png`
- **Mobile (390×844):** `screenshots/m10_3/m10_3_09_mobile_home.png`
- **Mobile QA (390×844):** `screenshots/m10_3/m10_3_16_mobile_qa_home.png`

### 9. AlienVault OTX Community Enrichment & Exact IOC Correlation (M10.4 & M10.5 Verified)
- **Collection Boundary Distinction:** `screenshots/m10_5/01_collection_boundaries_distinction.png`
- **Publication Series Detection & Corroboration Warning:** `screenshots/m10_5/02_publication_series_detected.png`
- **Pulse Card Provenance & Telemetry Scope Distinction:** `screenshots/m10_5/03_pulse_card_provenance_and_telemetry_scope.png`
- **Exact IOC Match Found in OTX Pulse & Non-Maliciousness Disclaimer:** `screenshots/m10_5/04_exact_ioc_match_and_targeted_telemetry.png`
- **Bulk Observable Evidence Preview Grid (5-Metric Sampled Telemetry):** `screenshots/m10_5/05_bulk_preview_metrics_grid.png`
- **Responsive Tablet Viewport (768×1024):** `screenshots/m10_5/06_tablet_responsive_otx_view.png`
- **Responsive Mobile Viewport (390×844):** `screenshots/m10_5/07_mobile_responsive_otx_view.png`

---

## Architecture Overview

```text
IntelGraph/
│
├── app/                      # Streamlit Analyst Dashboard
│   ├── main.py               # Application entrypoint & navigation
│   ├── components/           # Intelligence styling & metric cards
│   └── pages/                # 7 dedicated investigation views
│
├── intelgraph/               # Core Threat Intelligence Engine
│   ├── ingestion/            # Parsers for CSV, JSON & feeds
│   ├── indicators/           # IOC models, validators & normalizers
│   ├── database/             # Parameterized SQLite storage & provenance
│   ├── correlation/          # NetworkX relationship graph & PyVis visualizer
│   ├── scoring/              # Explainable 4-pillar confidence scoring
│   ├── aging/                # Temporal lifecycle decay engine
│   ├── stix/                 # STIX 2.1 bundle exporter & validator
│   ├── config.py             # Pydantic configuration & environment settings
│   ├── logging_config.py     # Structured JSON & console logging
│   └── health.py             # System diagnostics & health check
│
├── data/
│   ├── samples/              # Realistic synthetic datasets (RFC documentation IPs/domains)
│   └── exports/              # STIX 2.1 exported JSON bundles
│
├── tests/                    # Comprehensive Pytest suite (33 tests)
│   ├── unit/                 # Unit tests per subsystem
│   ├── integration/          # End-to-end investigation workflow tests
│   └── conftest.py           # Test fixtures
│
├── docs/                     # Full technical & user documentation
├── screenshots/              # High-resolution platform captures
├── scripts/                  # Automated headless screenshot capture
├── DESIGN.md                 # Design system & intelligence workbench specification
├── run.py                    # Unified CLI entrypoint
└── pyproject.toml            # Project packaging specification
```

---

## Quick Start

### 1. Installation
```bash
git clone https://github.com/omawachat07/IntelGraph.git
cd IntelGraph

# Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

### 2. System Diagnostics Check
```bash
python run.py health
```

### 3. Launch Threat Intelligence Dashboard
```bash
python run.py dashboard
# Or directly via streamlit:
streamlit run app/main.py --server.port 8504
```
Open your browser at `http://localhost:8504`.

### 4. Run Ingestion Worker Daemon
```bash
python run.py worker --interval 60
```

### 5. Local Isolated Manual QA Environment
```bash
# 1. Seed deterministic QA fixtures (harmless RFC documentation indicators)
python scripts/seed_manual_qa.py

# 2. Start dashboard in local QA mode
# PowerShell:
$env:INTELGRAPH_ENV="qa"
python run.py dashboard --port 8504

# 3. Safely reset and delete the isolated QA database when done
python scripts/reset_manual_qa.py
```

---

## Automated Testing & Verification

IntelGraph includes 136 comprehensive unit, security, and integration tests covering normalization, persistence, graph correlation, scoring heuristics, OTX enrichment, OIDC security, feed collection, isolated QA boundaries, and STIX 2.1 validation:

```bash
# Run complete test suite (136 passed)
pytest

# Verify code formatting and linting
ruff check .
ruff format --check .

# Verify static typing
mypy intelgraph

# Run headless Playwright UI verification across Ordinary & QA modes
python scripts/verify_m10_2.py
```

---

## Documentation Index

- [Design System Specification (DESIGN.md)](DESIGN.md)
- [M10.2 Final Acceptance Report](docs/M10_2_FINAL_ACCEPTANCE_REPORT.md)
- [Manual QA Testing Guide](docs/MANUAL_QA_GUIDE.md)
- [Manual QA Expected Results Specification](docs/MANUAL_QA_EXPECTED_RESULTS.md)
- [Security Architecture & Threat Model](docs/SECURITY_MODEL.md)
- [Deployment & Operational Runbook](docs/DEPLOYMENT.md)
- [Data Source & Provenance Policy](docs/DATA_SOURCE_POLICY.md)
- [Daily Operations Guide](docs/OPERATIONS.md)
- [Architecture Specification](docs/ARCHITECTURE.md)
- [Architecture Decision Records (ADRs)](docs/ARCHITECTURE_DECISIONS.md)
- [Confidence Scoring Model](docs/SCORING_MODEL.md)
- [STIX 2.1 Export & Validation](docs/STIX_EXPORT.md)
- [Known Limitations & Roadmap](docs/KNOWN_LIMITATIONS.md)

---

## Security & Data Integrity

- **Universal Anonymous Access**: Public exploration requires zero credentials; no fake login popovers or misleading analyst simulation forms.
- **Fail-Closed Database Architecture**: In hosted mode, requires authoritative PostgreSQL via `DATABASE_URL` and fails closed (`DatabaseIsolationError`) to prevent per-session SQLite split-brain states.
- **Cryptographic OIDC Authentication**: Standard-compliant OpenID Connect validation via PyJWT (`iss`, `sub`, `aud`, `exp`, and JWKS). Arbitrary or length-based tokens are strictly rejected with HTTP 401.
- **Public Corpus Quarantine**: Documentation IPs (RFC 5737 TEST-NET-1/2/3, RFC 3849 IPv6), reserved domains (RFC 2606, RFC 6761), private subnets, and manual QA test fixtures are strictly quarantined (`is_public = 0`).
- **No Uncontrolled Outbound Requests**: Does not initiate unmonitored HTTP/DNS calls to live suspicious assets.
- **Zero Hardcoded Secrets**: Clean credential hygiene verified against secret scanning rules.
