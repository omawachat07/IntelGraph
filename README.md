<p align="center">
  <img src="assets/branding/intelgraph-logo.svg" alt="IntelGraph — Threat Intelligence Workbench" width="340">
</p>

# IntelGraph — Threat Intelligence, OSINT & Interactive Intelligence Graph

[![CI](https://github.com/omawachat07/IntelGraph/actions/workflows/ci.yml/badge.svg)](https://github.com/omawachat07/IntelGraph/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-red.svg)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![M11 Release](https://img.shields.io/badge/release-M11%20beta-00E5A3.svg)](https://github.com/omawachat07/IntelGraph)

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
11. **STIX 2.1 Standards-Compliant Export**: Exports the complete eligible corpus without a fixed 1,000-indicator cap; includes only relationships whose two endpoints are in the selected export scope, with matching UI counts, directory traversal protection, and bidirectional re-parse validation.
12. **OTX Community Pulse Enrichment**: Analyst-initiated, read-only, session-scoped pulse lookup with exact-observable matching and a pulse-centered context graph. OTX enrichment is not ingested into the public corpus and is excluded from STIX exports.
13. **Intelligence Research Design System**: Built on human-centered CTI principles documented in `DESIGN.md`, supporting Desktop (1440×900), Tablet (768×1024), and Mobile (390×844) viewports.

---

## Platform Visuals & Workbench Views (M11 Verified)

The current M11 release contains six public explorer pages. Screenshots below document the live-feed-backed product views and the separate, read-only OTX enrichment workflow.

### 1. Public Home & Feed Health
![IntelGraph Home](screenshots/m11/01_home_public.png)

### 2. Sources & Feeds
![Sources and Feeds](screenshots/m11/02_sources_feeds_public.png)

### 3. Threat Intelligence Synthesis
![Threat Intelligence](screenshots/m11/03_threat_intel_public.png)

### 4. Indexed Relationship Explorer
![Relationship Explorer](screenshots/m11/05_relationship_explorer_indexed.png)

### 5. Threat Lookup & OTX Community Enrichment
- Exact IOC lookup: `screenshots/m11/06_threat_lookup_mhsohan.png`
- OTX pulse details: `screenshots/m11/07_threat_lookup_pulse_expanded.png`
- Session-scoped pulse graph: `screenshots/m11/08_otx_pulse_graph_rendered.png`

### 6. STIX 2.1 Export
![STIX Export](screenshots/m11/04_stix_export_public.png)

## Architecture Overview

```text
IntelGraph/
│
├── app/                      # Streamlit Public Explorer (six public pages)
│   ├── main.py               # Application entrypoint & navigation
│   ├── components/           # Intelligence styling & metric cards
│   └── pages/                # Six public explorer pages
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
├── tests/                    # Unit, integration, and security regression tests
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
python run.py dashboard --port 8504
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

IntelGraph includes unit, security, and integration tests covering normalization, persistence, graph correlation, scoring heuristics, OTX enrichment, OIDC security, feed collection, isolated QA boundaries, and STIX 2.1 validation:

```bash
# Run complete test suite
pytest

# Verify code formatting and linting
ruff check .
ruff format --check .

# Verify static typing (when mypy is installed)
mypy intelgraph
```

For manual browser acceptance, launch the dashboard at `http://localhost:8504` and verify the six public pages against the current M11 screenshots and release checklist.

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
- [Portfolio Hosting & Production Deployment](docs/PORTFOLIO_HOSTING.md)
- [M11 Database Count Reconciliation](docs/M11_COUNT_RECONCILIATION_REPORT.md)
- [M11 Final GitHub Synchronization Report](docs/M11_FINAL_GITHUB_SYNC_REPORT.md)
- [M12 Full Project Audit & Verification Report](docs/M12_FULL_PROJECT_AUDIT_REPORT.md)
- [Known Limitations & Roadmap](docs/KNOWN_LIMITATIONS.md)
- [M12 Production Hardening Audit](docs/M12_PRODUCTION_HARDENING_AUDIT.md)

---

## Security & Data Integrity

- **Universal Anonymous Access**: Public exploration requires zero credentials; no fake login popovers or misleading analyst simulation forms.
- **Fail-Closed Database Architecture**: In hosted mode, requires authoritative PostgreSQL via `DATABASE_URL` and fails closed (`DatabaseIsolationError`) to prevent per-session SQLite split-brain states.
- **Cryptographic OIDC Authentication**: Standard-compliant OpenID Connect validation via PyJWT (`iss`, `sub`, `aud`, `exp`, and JWKS). Arbitrary or length-based tokens are strictly rejected with HTTP 401.
- **Public Corpus Quarantine**: Documentation IPs (RFC 5737 TEST-NET-1/2/3, RFC 3849 IPv6), reserved domains (RFC 2606, RFC 6761), private subnets, and manual QA test fixtures are strictly quarantined (`is_public = 0`).
- **No Uncontrolled Outbound Requests**: Does not initiate unmonitored HTTP/DNS calls to live suspicious assets.
- **Zero Hardcoded Secrets**: Clean credential hygiene verified against secret scanning rules.
