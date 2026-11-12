<p align="center">
  <img src="assets/branding/intelgraph-logo.svg" alt="IntelGraph — Threat Intelligence Workbench" width="340">
</p>

# IntelGraph — Threat Intelligence, OSINT & Interactive Intelligence Graph

[![CI](https://github.com/omawachat07/IntelGraph/actions/workflows/ci.yml/badge.svg)](https://github.com/omawachat07/IntelGraph/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-red.svg)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Test Coverage](https://img.shields.io/badge/tests-84%20passed-brightgreen.svg)](https://github.com/omawachat07/IntelGraph)

**IntelGraph** is an individual cybersecurity project and threat intelligence workbench (in active beta development). It provides automated multi-type IOC ingestion, defanging, RFC-compliant normalization, evidence-backed relational graph correlation, explainable 4-pillar confidence scoring, temporal lifecycle aging, interactive PyVis network exploration, and OASIS STIX 2.1 intelligence exports.

Engineered with a human-crafted **dark graphite & deep charcoal aesthetic**: `#0D0F14` canvas background, `#161922` card surfaces, `#1E2230` elevated controls, restrained `#00E5A3` electric mint and `#38BDF8` cyan accents, IBM Plex typography with copy-friendly monospace observables, and strict adherence to UNSLOP principles eliminating sci-fi glow and AI clutter.

---

## Key Capabilities

1. **Universal Anonymous Public Access**: Instant threat indicator lookup across Domains, IPv4, IPv6, URLs, and file hashes (MD5, SHA-1, SHA-256) without mandatory user registration or fake login barriers.
2. **Honest Provenance & Timestamps**: Preserves undated observations without inventing arbitrary timestamps. Distinguishes verified observations, source-reported claims, and analytical hypotheses.
3. **Strict Synthetic & Test Fixture Quarantine**: Excludes documentation IP ranges (RFC 5737, RFC 3849), reserved domains (RFC 2606, RFC 6761), private subnets, and manual QA test fixtures from public visibility.
4. **Shared Database Architecture & Isolation**: Supports local SQLite and production-grade PostgreSQL via `DATABASE_URL` with fail-closed isolation (`DatabaseIsolationError`) in hosted mode, eliminating per-session split-brain databases.
5. **Independent Ingestion Worker Daemon**: Standalone background scheduler (`python run.py worker`) fetching from authorized upstream providers (abuse.ch ThreatFox, URLhaus) with checkpointing and backoff.
6. **Cryptographic OIDC Authentication**: Standard-compliant OpenID Connect Bearer token verification (PyJWT validating `iss`, `sub`, `aud`, `exp`, and JWKS) protecting private analyst workspaces while keeping public browsing unencumbered.
7. **Evidence-Backed Intelligence Graph**: NetworkX graph engine categorizing relationships into Direct Evidence (`#00E5A3`), Corroborated (`#38BDF8`), Analytical Hypothesis (`#E5A83B`), and Legacy Unverified (`#656D84`), with XSS-safe tooltips, PyVis canvas height 680px, and structural path analysis.
8. **Transparent Confidence Scoring**: Explainable 0–100 heuristic scoring based on source reliability (35%), multi-source corroboration (25%), observation recency (25%), and evidence completeness (15%), with explicit Grade F unrated state handling.
9. **Indicator Aging Engine**: Automated lifecycle classification into `Active`, `Aging`, and `Stale` states based on configurable temporal thresholds without destructive deletion.
10. **STIX 2.1 Standards-Compliant Export**: Serializes indicators, observables, and relationships into OASIS STIX 2.1 bundles with directory traversal protection and bidirectional re-parse validation.
11. **Intelligence Research Design System**: Built on human-centered CTI principles documented in `DESIGN.md`, supporting Desktop (1440×900), Tablet (768×1024), and Mobile (390×844) viewports.

---

## Platform Visuals & Workbench Views (M10.1 Verified)

### 1. Public Intelligence Explorer Home
![IntelGraph Home](screenshots/m10_1/01_desktop_home.png)

### 2. Live Threat Indicator Lookup & Syntax Detection
![Threat Lookup](screenshots/m10_1/02_desktop_threat_lookup_search_result.png)

### 3. Interactive Relationship & Infrastructure Graph
![Relationship Graph](screenshots/m10_1/05_desktop_relationship_graph.png)

### 4. Verified Threat Intelligence Feed & Public Corpus
![Threat Intel Corpus](screenshots/m10_1/06_desktop_threat_intel.png)

### 5. Threat Intelligence Sources & Live Ingestion Status
![Sources and Feeds](screenshots/m10_1/07_desktop_sources_feeds.png)

### 6. Public REST API Reference & OIDC Documentation
![API Reference](screenshots/m10_1/08_desktop_api_docs.png)

### 7. Standards-Based OASIS STIX 2.1 Intelligence Export
![STIX 2.1 Export](screenshots/m10_1/09_desktop_stix_export.png)

### 8. Responsive Tablet & Mobile Workflows
- **Tablet (768×1024):** Home (`screenshots/m10_1/10_tablet_home.png`), Sources & Feeds (`screenshots/m10_1/11_tablet_sources_feeds.png`)
- **Mobile (390×844):** Home (`screenshots/m10_1/12_mobile_home.png`), Threat Lookup (`screenshots/m10_1/13_mobile_threat_lookup.png`)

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

### 5. Launch Public REST API (FastAPI)
```bash
python run.py api --port 8000
```

---

## Automated Testing & Verification

IntelGraph includes 84 comprehensive unit, security, and integration tests covering normalization, persistence, graph correlation, scoring heuristics, OTX enrichment, OIDC security, feed collection, and STIX 2.1 validation:

```bash
# Run complete test suite
pytest

# Verify code formatting and linting
ruff check .
ruff format --check .

# Verify static typing
mypy intelgraph

# Run headless Playwright UI verification across 3 viewports
python scripts/verify_m10_1.py
```

---

## Documentation Index

- [Design System Specification (DESIGN.md)](DESIGN.md)
- [M10.1 Final Acceptance Report](docs/M10_1_FINAL_ACCEPTANCE_REPORT.md)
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
