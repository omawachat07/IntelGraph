<p align="center">
  <img src="assets/branding/intelgraph-logo.svg" alt="IntelGraph — Threat Intelligence Workbench" width="340">
</p>

# IntelGraph — Threat Intelligence, OSINT & Interactive Intelligence Graph

[![CI](https://github.com/omawachat07/IntelGraph/actions/workflows/ci.yml/badge.svg)](https://github.com/omawachat07/IntelGraph/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-red.svg)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![License: Proprietary](https://img.shields.io/badge/License-Proprietary-red.svg)](LICENSE)

**IntelGraph** is a cybersecurity threat intelligence workbench (in active beta development). It provides automated multi-type IOC ingestion, defanging, RFC-compliant normalization, evidence-backed relational graph correlation, explainable 4-pillar confidence scoring, temporal lifecycle aging, interactive PyVis network exploration, and OASIS STIX 2.1 intelligence exports.

---

## Key Capabilities

1. **Universal Anonymous Public Access**: Instant threat indicator lookup across Domains, IPv4, IPv6, URLs, and file hashes (MD5, SHA-1, SHA-256) through strictly 6 public product views without mandatory user registration or fake login barriers.
2. **Honest Provenance & Timestamps**: Preserves undated observations without inventing arbitrary timestamps. Distinguishes verified observations, source-reported claims, and analytical hypotheses.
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
│
├── docs/                     # Full technical & user documentation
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


---

## Documentation

- [Security Architecture & Threat Model](docs/SECURITY_MODEL.md)
- [Deployment & Operations](docs/DEPLOYMENT.md)
- [Data Source & Provenance Policy](docs/DATA_SOURCE_POLICY.md)
- [Architecture Specification](docs/ARCHITECTURE.md)
- [Confidence Scoring Model](docs/SCORING_MODEL.md)
- [STIX 2.1 Export & Validation](docs/STIX_EXPORT.md)
- [Portfolio Hosting & Production Hardening](docs/PORTFOLIO_HOSTING.md)
- [M12 Full Project Audit & Verification Report](docs/M12_FULL_PROJECT_AUDIT_REPORT.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md)

---

## Security & Data Integrity

- **Universal Anonymous Access**: Public exploration requires zero credentials; no fake login popovers or misleading analyst simulation forms.
- **Fail-Closed Database Architecture**: In hosted mode, requires authoritative PostgreSQL via `DATABASE_URL` and fails closed (`DatabaseIsolationError`) to prevent per-session SQLite split-brain states.
- **Cryptographic OIDC Authentication**: Standard-compliant OpenID Connect validation via PyJWT (`iss`, `sub`, `aud`, `exp`, and JWKS). Arbitrary or length-based tokens are strictly rejected with HTTP 401.
- **No Uncontrolled Outbound Requests**: Does not initiate unmonitored HTTP/DNS calls to live suspicious assets.
- **Zero Hardcoded Secrets**: Clean credential hygiene verified against secret scanning rules.

## License

This project is proprietary. All rights are reserved by Om Awachat. Copying, redistribution, modification, reuse, commercial use, and creating or publishing derivative projects require prior express written permission from the copyright owner. Third-party components remain subject to their own licenses. See [LICENSE](LICENSE) for details.
