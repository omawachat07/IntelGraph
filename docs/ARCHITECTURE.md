# IntelGraph — Platform Architecture Specification

## 1. System Overview

IntelGraph is a modular Threat Intelligence and OSINT investigation platform architected to solve the core challenges of modern cyber defense:
- Multi-format IOC ingestion with defanging and normalization.
- Granular observation provenance attached to every sighting.
- Strict evidence-backed relational graph correlation (preventing false associations).
- Transparent, explainable 0–100 confidence scoring (separate from maliciousness).
- Temporal aging and operational lifecycle management.
- OASIS STIX 2.1 bidirectional export and validation.
- Modern dark glassmorphic analyst workbench.

```mermaid
graph TD
    A[Raw Threat Feeds: JSON / CSV / OSINT] --> B[Ingestion & Normalization Engine]
    B -->|Defanging, RFC Syntax Check| C{Valid IOC?}
    C -->|No| D[Rejection Audit Log]
    C -->|Yes| E[Deduplication & Provenance Aggregator]
    E --> F[(SQLite Intelligence Database)]
    F --> G[Explainable Confidence Scorer]
    F --> H[Temporal Aging Engine]
    F --> I[NetworkX Correlation Graph]
    I --> J[PyVis Interactive Visualizer]
    F --> K[STIX 2.1 Exporter & Validator]
    G --> L[Streamlit Floating Analyst Dashboard]
    H --> L
    J --> L
    K --> L
```

---

## 2. Component Architecture

### A. IOC Ingestion & Normalization (`intelgraph/ingestion`, `intelgraph/indicators`)
- **Domain Normalization**: Enforces RFC 1035/1123, defangs `[.]` and `hxxp://`, lowercases, strips trailing dots, verifies TLD and max length (253 chars).
- **IP Address Validation**: Validates IPv4 (RFC 791) and IPv6 (RFC 4291) using Python's native `ipaddress` library, refangs bracketed notations, strips port numbers.
- **Cryptographic Hashes**: Character-level hexadecimal verification for MD5 (32 hex), SHA-1 (40 hex), and SHA-256 (64 hex).
- **Batch Deduplication**: When duplicate indicators are observed across multiple feeds, the canonical record is updated with expanded temporal boundaries (`first_seen`, `last_seen`) while preserving each distinct `Observation` record in a 1-to-N relational table.

### B. Persistence & Relational Schema (`intelgraph/database`)
- **Engine**: SQLite 3 with Write-Ahead Logging (`PRAGMA journal_mode = WAL`) and strict foreign key integrity (`PRAGMA foreign_keys = ON`).
- **Core Entities**:
  - `indicators`: Primary registry of normalized observables.
  - `sources`: Threat intelligence organizations, telemetry feeds, and sensors.
  - `observations`: Individual sightings with timestamp, reliability rating, external references, and evidence context.
  - `relationships`: Directed edges between indicators carrying explicit evidence context, association class (`direct-evidence` vs `analytical-association`), and confidence rating.
  - `import_history`: Batch audit log tracking accepted, duplicate, and rejected metrics.

### C. Correlation Graph Engine (`intelgraph/correlation`)
- **Graph Framework**: Built on `networkx.MultiDiGraph`.
- **Node Semantics**: Visual styling color-coded by observable type (Domain = Cyan `#38bdf8`, IPv4 = Amber `#f59e0b`, IPv6 = Pink `#ec4899`, Hashes = Purple `#a855f7`).
- **Edge Semantics**: Only created when backed by documented evidence (e.g., DNS A record resolution, dropper download, binary config extraction). Direct evidence rendered as solid green lines; analytical hypotheses rendered as dashed lines.
- **Graph Algorithms**:
  - Connected component clustering (threat campaign infrastructure identification).
  - Breadth-First Shortest Path tracing between disparate indicators.
  - Subgraph filtering by observable type and relationship class.
- **Rendering Layer**: Custom PyVis engine producing responsive dark force-directed canvas graphs.

### D. Confidence Scoring & Indicator Aging (`intelgraph/scoring`, `intelgraph/aging`)
- **Explainable 4-Pillar Heuristic**:
  1. Source Reliability (35% weight)
  2. Independent Source Corroboration (25% weight)
  3. Observation Recency (25% weight)
  4. Evidence Completeness (15% weight)
- **Lifecycle Aging**:
  - `Active`: $\le 14$ days since last observation.
  - `Aging`: $15 - 60$ days since last observation.
  - `Stale`: $> 60$ days since last observation.
- **Guiding Principle**: Freshness does not prove current malicious operational state; confidence measures evidence sufficiency, not maliciousness.

### E. STIX 2.1 Serialization & Validation (`intelgraph/stix`)
- **Library**: OASIS `stix2` Python library.
- **Object Model**: Serializes `stix2.Indicator` with exact STIX pattern observable syntax (`[domain-name:value = '...']`, `[ipv4-addr:value = '...']`, `[file:hashes.'SHA-256' = '...']`), `stix2.Relationship`, and `stix2.Identity`.
- **Validator**: `STIXValidator` re-parses generated bundles to enforce JSON schema compliance, pattern validity, and referential integrity.
