# IntelGraph — Threat Intelligence, OSINT & Interactive Intelligence Graph

[![CI](https://github.com/omawachat07/IntelGraph/actions/workflows/ci.yml/badge.svg)](https://github.com/omawachat07/IntelGraph/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-red.svg)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Test Coverage](https://img.shields.io/badge/tests-33%20passed-brightgreen.svg)](https://github.com/omawachat07/IntelGraph)

**IntelGraph** is an open-source intelligence (OSINT) and cyber threat intelligence correlation workbench. It provides automated multi-type IOC ingestion, defanging, RFC-compliant normalization, evidence-backed relational graph correlation, explainable 4-pillar confidence scoring, temporal lifecycle aging, interactive PyVis network exploration, and OASIS STIX 2.1 intelligence exports.

Engineered with a human-crafted **intelligence research aesthetic**: deep indigo navigation (`#272C47`), pale cool-neutral surfaces (`#F2F3F8`, `#FFFFFF`), restrained semantic tokens, IBM Plex typography with copy-friendly monospace observables, and strict adherence to UNSLOP principles eliminating sci-fi glow and AI clutter.

---

## Key Capabilities

1. **Multi-Type IOC Ingestion**: Ingests Domains, IPv4, IPv6, MD5, SHA-1, and SHA-256 with strict RFC validation, refanging (`[.]`, `hxxp://`), deduplication, and detailed rejection diagnostics.
2. **Strict Evidence Provenance**: Distinguishes verified observations, source-reported claims, and analytical hypotheses. Never assumes maliciousness purely by presence.
3. **Evidence-Backed Intelligence Graph**: NetworkX graph engine rendering relationships (DNS resolutions, payload drops, C2 communications) with light surface interactivity, Floating UI tooltips, and shortest-path analysis.
4. **Transparent Confidence Scoring**: Explainable 0–100 heuristic scoring based on source reliability (35%), multi-source corroboration (30%), observation recency (20%), and evidence completeness (15%).
5. **Indicator Aging Engine**: Automated lifecycle classification into `Active`, `Aging`, and `Stale` states based on configurable temporal thresholds without destructive deletion.
6. **STIX 2.1 Standards-Compliant Export**: Serializes indicators, observables, and relationships into OASIS STIX 2.1 bundles with bidirectional re-parse validation.
7. **Intelligence Research Design System**: Built on human-centered CTI principles documented in `DESIGN.md`, supporting Desktop (1400×900), Tablet (820×1080), and Mobile (390×844) viewports.

---

## Platform Visuals & Workbench Views

### 1. Executive Intelligence Overview
![IntelGraph Executive Overview](screenshots/overview_desktop.png)

### 2. Indicator Explorer & Forensic Provenance Inspector
![Indicator Explorer](screenshots/explorer_desktop.png)

### 3. Interactive Intelligence Correlation Graph
![Interactive Intelligence Graph](screenshots/graph_desktop.png)

### 4. Source Registry & Admiralty Reliability Ratings
![Source and Evidence Explorer](screenshots/sources_desktop.png)

### 5. Transparent Intelligence Assessment & Scoring Pillars
![Intelligence Assessment](screenshots/assessment_desktop.png)

### 6. Standards-Based STIX 2.1 Export & Live Validation
![STIX 2.1 Export Center](screenshots/stix_desktop.png)

### 7. Responsive Tablet & Mobile Workflows
- **Tablet (820×1080):** Overview (`screenshots/overview_tablet.png`), Explorer (`screenshots/explorer_tablet.png`), Graph (`screenshots/graph_tablet.png`)
- **Mobile (390×844):** Overview (`screenshots/overview_mobile.png`), Explorer (`screenshots/explorer_mobile.png`), Assessment (`screenshots/assessment_mobile.png`)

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

### 3. Launch Analyst Dashboard
```bash
python run.py dashboard
# Or directly via streamlit:
streamlit run app/main.py
```
Open your browser at `http://localhost:8501` (or fallback port `8506` if `8501` is occupied).

---

## Automated Testing

IntelGraph includes 33 comprehensive unit and integration tests covering normalization, persistence, graph correlation, scoring heuristics, and STIX 2.1 validation:

```bash
pytest
```

---

## Documentation Index

- [Design System Specification (DESIGN.md)](DESIGN.md)
- [Architecture Specification](docs/ARCHITECTURE.md)
- [Installation Guide](docs/INSTALLATION.md)
- [Analyst User Guide](docs/USER_GUIDE.md)
- [Data Ingestion Formats](docs/DATA_FORMAT.md)
- [Confidence Scoring Model](docs/SCORING_MODEL.md)
- [STIX 2.1 Export & Validation](docs/STIX_EXPORT.md)
- [Sample Campaign Walkthrough](docs/SAMPLE_ANALYSIS.md)
- [Architecture Decision Records (ADRs)](docs/ARCHITECTURE_DECISIONS.md)
- [Project Progress Tracker](docs/PROJECT_PROGRESS.md)
- [Known Limitations & Roadmap](docs/LIMITATIONS.md)

---

## Security & Data Integrity

- **Strict Synthetic Data**: Uses reserved documentation domains (RFC 2606/6761) and documentation-only IP ranges (RFC 5737 TEST-NET-1/2/3, RFC 3849 IPv6).
- **No Uncontrolled Outbound Requests**: Does not initiate unmonitored HTTP/DNS calls to live suspicious assets.
- **SQL Injection Prevention**: 100% parameterized queries using SQLite.
- **Zero Hardcoded Secrets**: Clean credential hygiene verified against secret scanning rules.
