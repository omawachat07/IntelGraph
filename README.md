# 🛡️ IntelGraph — Threat Intelligence, OSINT & Interactive Intelligence Graph

[![CI](https://github.com/omawachat07/IntelGraph/actions/workflows/ci.yml/badge.svg)](https://github.com/omawachat07/IntelGraph/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-red.svg)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

**IntelGraph** is an enterprise-grade Threat Intelligence and OSINT investigation platform. It provides automated ingestion, normalization, evidence-backed correlation, explainable confidence scoring, temporal aging, interactive graph exploration, and standard STIX 2.1 intelligence exports.

---

## 🌟 Key Capabilities

1. **Multi-Type IOC Ingestion**: Ingests Domains, IPv4, IPv6, MD5, SHA-1, and SHA-256 with strict RFC-compliant validation, normalization, and deduplication.
2. **Strict Evidence Provenance**: Distinguishes verified observations, source-reported claims, and analytical hypotheses. Never assumes maliciousness purely by presence.
3. **Evidence-Backed Intelligence Graph**: NetworkX graph engine rendering relationships (resolutions, file drops, shared infrastructure) with PyVis interactivity.
4. **Transparent Confidence Scoring**: 0–100 heuristic scoring based on source reliability, multi-source corroboration, recency, and evidence completeness with full explainability breakdowns.
5. **Indicator Aging Engine**: Automated lifecycle classification into `Active`, `Aging`, and `Stale` states based on configurable temporal thresholds.
6. **STIX 2.1 Standards-Compliant Export**: Serializes indicators, observables, and relationships into OASIS STIX 2.1 bundles with bidirectional re-parse validation.
7. **Humanized Dark Floating UI**: Modern threat intelligence analyst workbench featuring glassmorphism cards, contextual detail drawers, and natural language explanations.

---

## 🏗️ Architecture Overview

```text
IntelGraph/
│
├── app/                      # Streamlit Analyst Dashboard
│   ├── main.py               # Dashboard entrypoint & navigation
│   ├── components/           # Reusable floating UI cards & components
│   └── pages/                # Investigation & analytics views
│
├── intelgraph/               # Core Threat Intelligence Engine
│   ├── ingestion/            # Parsers for CSV, JSON & feeds
│   ├── indicators/           # IOC models, validators & normalizers
│   ├── database/             # SQLite parameterized storage & provenance
│   ├── correlation/          # NetworkX relationship graph engine
│   ├── scoring/              # Explainable confidence heuristic model
│   ├── aging/                # Temporal lifecycle & decay engine
│   ├── stix/                 # STIX 2.1 bundle generator & validator
│   ├── config.py             # Pydantic configuration & environment settings
│   ├── logging_config.py     # Structured JSON & console logging
│   └── health.py             # System diagnostics & health check
│
├── data/
│   ├── samples/              # Realistic synthetic datasets
│   └── exports/              # STIX 2.1 exported bundles
│
├── tests/                    # Comprehensive Pytest suite
│   ├── unit/                 # Unit tests per subsystem
│   ├── integration/          # End-to-end integration workflows
│   └── fixtures/             # Sample IOC feeds & mock datasets
│
├── docs/                     # Architectural, user & scoring documentation
├── screenshots/              # High-resolution platform captures
├── run.py                    # Unified CLI entrypoint
└── pyproject.toml            # Project packaging specification
```

---

## 🚀 Quick Start

### 1. Prerequisites
- Python 3.10+
- Git

### 2. Installation
```bash
git clone https://github.com/omawachat07/IntelGraph.git
cd IntelGraph

# Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Run System Health Checks
```bash
python run.py health
```

### 4. Launch Analyst Dashboard
```bash
python run.py dashboard
# Or directly via streamlit:
streamlit run app/main.py
```

---

## 🧪 Testing

Run the test suite with `pytest`:
```bash
pytest
```
