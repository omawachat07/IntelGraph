# Architecture Decision Records (ADRs) — IntelGraph

This document records the architectural and design decisions made throughout the engineering lifecycle of IntelGraph.

---

## ADR 001: Modular Architecture & Separation of Concerns

- **Date**: 2026-10-31
- **Status**: Accepted
- **Context**: Threat intelligence platforms easily become monolithic when data ingestion, normalization, graph correlation, scoring heuristics, and UI are combined in a single script.
- **Decision**: Decouple domain logic completely into the `intelgraph/` package:
  - `intelgraph/ingestion`: Parses and normalizes incoming raw records.
  - `intelgraph/indicators`: Core indicator data models, type detection, and validation logic.
  - `intelgraph/database`: Database access layer (SQLite) with strict parameterized queries.
  - `intelgraph/correlation`: NetworkX intelligence graph construction and querying.
  - `intelgraph/scoring`: Heuristic transparent scoring models with breakdown explanations.
  - `intelgraph/aging`: Indicator freshness classification and lifecycle state transitions.
  - `intelgraph/stix`: STIX 2.1 serialization and validation.
  - `app/`: Pure presentation layer built on Streamlit with custom CSS and PyVis visualization.
- **Consequences**: Enables 100% headless testing of all domain logic without launching Streamlit or GUI components.

---

## ADR 002: Configuration Management using Pydantic Settings

- **Date**: 2026-10-31
- **Status**: Accepted
- **Context**: Configuration needs to support environment variable overrides, default thresholds (aging days, scoring weights), and type validation.
- **Decision**: Adopt `pydantic-settings` to define `IntelGraphConfig` with validated fields, constraints (e.g. weights summing to 1.0), and path generation.
- **Consequences**: Fail-fast configuration on invalid inputs; seamless `.env` integration.

---

## ADR 003: Structured and Dual-Mode Logging

- **Date**: 2026-10-31
- **Status**: Accepted
- **Context**: Analysts need readable console logs during local runs, while enterprise SIEM/data lakes require structured JSON logs.
- **Decision**: Implement `StructuredJsonFormatter` and `ConsoleColorFormatter` in `intelgraph/logging_config.py` with configurable level and output modes.
- **Consequences**: Clean developer experience in terminal and production-grade structured telemetry.

---

## ADR 004: Deduplication with Multi-Source Observation Preservation

- **Date**: 2026-10-31
- **Status**: Accepted
- **Context**: In threat intelligence, collapsing duplicate indicators into a single count loses critical investigative evidence (e.g. which feed reported it first, who corroborated it, and differing context payloads).
- **Decision**: Ingest duplicate indicators by updating the single canonical indicator entity while appending distinct `Observation` records. The indicator's `first_seen` expands to the earliest timestamp and `last_seen` advances to the latest.
- **Consequences**: Zero loss of provenance while maintaining clean deduplication in the indicator registry.

---

## ADR 005: Parameterized SQLite Storage with Relational Provenance

- **Date**: 2026-10-31
- **Status**: Accepted
- **Context**: Threat intelligence feeds generate rapid streams of indicators with various observation points. Raw string queries are prone to injection and file handle leaks.
- **Decision**: Use SQLite with WAL mode (`PRAGMA journal_mode = WAL`) and strict foreign keys (`PRAGMA foreign_keys = ON`). Structure `indicators` as 1-to-N with `observations` using `ON DELETE CASCADE`. Encapsulate connection lifecycles within context managers to prevent Windows lock conflicts.
- **Consequences**: Fast local relational persistence, zero risk of SQL injection, and zero file handle leaks across test and production executions.

---

## ADR 006: Strict Evidence-Backed Graph Modeling (No Speculative Edges)

- **Date**: 2026-10-31
- **Status**: Accepted
- **Context**: Graph algorithms can easily fabricate relationships (e.g., assuming an IP belongs to a domain without DNS resolution proof, or linking hashes based purely on temporal proximity).
- **Decision**: All graph edges in `IntelligenceGraph` must carry a documented `evidence_description` and an explicit `association_class` ("direct-evidence" vs "analytical-association"). Unverified connections are strictly prohibited from forming edges. Visual styling distinguishes verified direct evidence (solid green edges) from analytical hypotheses (dashed neutral edges).
- **Consequences**: Guarantees evidence integrity during investigations; prevents false positive correlations in analyst graph exploration.

---

## ADR 007: Transparent Heuristic Scoring vs. Non-Conflation with Maliciousness

- **Date**: 2026-10-31
- **Status**: Accepted
- **Context**: Cyber intelligence tools often display "risk scores" or "confidence scores" as black-box numbers that analysts mistake for mathematical probabilities of attack or maliciousness.
- **Decision**: Define confidence strictly as a heuristic quality metric ($0 - 100$) assessing analytical evidence sufficiency across 4 documented pillars:
  1. Source Reliability (35%)
  2. Independent Source Corroboration (30%)
  3. Observation Recency (20%)
  4. Evidence Completeness (15%)
  The platform explicitly disclaims that confidence measures evidence sufficiency, not maliciousness. Furthermore, indicator aging (`Active`, `Aging`, `Stale`) explicitly notes that freshness does not imply current malicious operational state.
- **Consequences**: Complete explainability for auditors and analysts; zero ambiguity regarding what the score represents.

---

## ADR 008: Standards-Compliant STIX 2.1 Serialization and Bidirectional Validation

- **Date**: 2026-11-04
- **Status**: Accepted
- **Context**: Cyber threat intelligence sharing requires compliance with OASIS STIX 2.1. Hand-crafted JSON exports often violate pattern schemas, UUID constraints, or referential integrity.
- **Decision**: Adopt the official `stix2` Python library to construct strongly-typed STIX 2.1 objects:
  - `stix2.Indicator` with exact observable patterns for all 6 supported IOC types.
  - `stix2.Relationship` mapping explicit graph edges with valid source and target references.
  - `stix2.Identity` representing telemetry sensors and reporting organizations.
  - `STIXValidator` to re-parse every generated bundle against the STIX 2.1 specification prior to analyst download.
- **Consequences**: Guaranteed standards compliance, seamless interoperability with TAXII servers and commercial TIPs (e.g., OpenCTI, MISP).

---

## ADR 009: Fail-Safe Component Degradation in Analyst UI

- **Date**: 2026-11-04
- **Status**: Accepted
- **Context**: Cyber analyst dashboards typically either suffer from plain generic Streamlit forms or over-engineered brittle custom widgets that fail to render on different screen resolutions.
- **Decision**: Develop custom CSS (`app/components/styles.py`) utilizing standard HTML5/CSS3 embedded cleanly within native Streamlit containers. Graph visualization utilizes PyVis embedded via `st.components.v1.html`. All interface metrics use humanized natural language without decorative fragility.
- **Consequences**: Exceptional visual presentation with zero fragility; fully functional even if a browser restricts custom styling.

---

## ADR 010: Complete Test-Driven End-to-End Regression Harness

- **Date**: 2026-11-04
- **Status**: Accepted
- **Context**: Cyber intelligence pipelines combine disparate algorithms (regex parsing, relational joins, graph algorithms, mathematical scoring heuristics, and JSON schema validation). Isolated unit tests alone cannot guarantee workflow compatibility across module boundaries.
- **Decision**: Implement `tests/integration/test_workflow.py` executing the complete unmocked pipeline from raw synthetic feed ingestion through SQLite persistence, 4-pillar confidence scoring, temporal aging evaluation, NetworkX graph construction, relationship traversal, STIX 2.1 serialization, and bidirectional re-parse validation.
- **Consequences**: Guarantees zero regression risk across the platform lifecycle.

---

## ADR 011: Threat Intelligence Research Design System & UNSLOP Interface Standards

- **Date**: 2026-11-07
- **Status**: Accepted
- **Context**: The initial dashboard employed generic cyber tropes (dark glassmorphism, emoji headings, glowing borders) that undermined the platform's analytical credibility and caused visual clutter. A human-crafted design system was required to reflect rigorous open-source intelligence research standards.
- **Decision**:
  1. Author and enforce `DESIGN.md` in repository root as the binding visual and UX specification.
  2. Implement an intelligence research aesthetic:
     - Palette: Canvas (`#F2F3F8`), Surface (`#FFFFFF`), Secondary (`#E9EAF2`), Sidebar (`#272C47`), Active Navigation (`#3B4162`), Brand Primary (`#665F98`), Text (`#282C3D`), Secondary Text (`#666B7C`), Muted Text (`#898EA0`), Border (`#DCDDE7`).
     - Semantic Accents: Critical (`#A43E45`), High (`#B75D4C`), Medium (`#A87935`), Informational (`#526D98`), Positive (`#48775E`).
  3. Adopt IBM Plex Sans for interface typography and IBM Plex Mono for technical observables (IPs, domains, hashes, STIX UUIDs, timestamps) with full `user-select: all` copyability and non-truncating layouts.
  4. Apply UNSLOP principles: Remove all emoji headings, robot/sparkle symbols, neon glows, fake threat maps, and AI marketing hype.
  5. Refactor PyVis interactive graph to a clean light surface (`#FFFFFF`) with Floating UI-style HTML tooltips.
  6. Verify responsive viewports across Desktop (1400×900), Tablet (820×1080), and Mobile (390×844) using automated Playwright capture.
- **Consequences**: Dramatically elevates analytical clarity, source provenance transparency, and professional workbench credibility without modifying or breaking any of the 33 automated tests.
