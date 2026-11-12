# IntelGraph M10 — Complete Product, Architecture & Security Audit

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Repository**: `omawachat07/IntelGraph` (PRIVATE)  
**Branch**: `master`  
**Baseline Commit**: `1f95f5174d9b25f8838e8bfa26a8818262e45b57`  
**Audit Date**: November 13, 2026  
**Auditor**: Antigravity Engineering (Google DeepMind)  

---

## 1. Executive Summary & Verification Matrix

This audit provides a factual, code-level assessment of the IntelGraph platform prior to Milestone M10. Every claim in the documentation and previous milestone reports was inspected against the actual Python code, SQLite schemas, Streamlit views, test suites, and project configurations.

### Summary Classification

| Component / Subsystem | Current Implementation Status | Security / Correctness Assessment |
| :--- | :--- | :--- |
| **Streamlit Routing (`app/main.py`)** | **Implemented** | Functional radio navigation. Single custom sidebar menu. Does not support public anonymous vs authenticated routing. |
| **Database Repository (`intelgraph/database/repository.py`)** | **Partially Defective** | Thread-safe SQLite connections. **CRITICAL DEFECT**: `get_active_db_manager()` broad exception handler falls back to global shared database when hosted session setup fails. |
| **Database Schema (`intelgraph/database/schema.py`)** | **Missing Separation** | Single SQLite schema (`indicators`, `observations`, `relationships`, `sources`, `import_history`). No `is_public`, `user_id`, or `owner_id` fields. |
| **Public vs Private Data Separation** | **Missing / Non-Existent** | All uploaded records are stored in one global database. No access control boundaries. Private records can contaminate public queries. |
| **Authentication & User Identity** | **Non-Existent** | No user models, no password hashing, no session tokens, no API keys, no RBAC. Streamlit session UUID was pseudo-identity. |
| **Indicator Models (`intelgraph/indicators/models.py`)** | **Implemented** | Pydantic v2 models for `IndicatorRecord`, `Observation`, and `IOCType`. Standard `asserted_confidence` added in M9.4.1. |
| **Ingestion Engine (`intelgraph/ingestion/parser.py`)** | **Implemented** | RFC-compliant normalization and validation for domains, IPv4, IPv6, MD5, SHA-1, SHA-256. Defanging supported. |
| **Source Provenance Tracking** | **Implemented** | Tracks `source_name`, `source_ref`, `source_reliability`, `observed_time`, `raw_observed_time`, `evidence_description`. |
| **Relationship Graph (`intelgraph/correlation/graph.py`)** | **Implemented** | NetworkX directional graph. 4 association classes (`DIRECT_EVIDENCE`, `CORROBORATED`, `ANALYTICAL_HYPOTHESIS`, `LEGACY_UNVERIFIED`). Shortest path analysis works. |
| **Graph Visualization (`intelgraph/correlation/visualizer.py`)** | **Implemented** | PyVis HTML generator embedded via Streamlit iframe. Clean palette. XSS escaping on node tooltips. |
| **Evidence Confidence Scoring (`intelgraph/scoring/model.py`)** | **Implemented** | Explainable 4-pillar heuristic scoring (Reliability 35%, Corroboration 25%, Recency 25%, Completeness 15%). Mapped to `x_intelgraph_evidence_score`. |
| **Indicator Observation Aging (`intelgraph/aging/lifecycle.py`)** | **Implemented** | Classifies into `Active`, `Aging`, and `Stale` states based on configurable thresholds. Non-destructive. |
| **STIX 2.1 Exporter (`intelgraph/stix/exporter.py`)** | **Implemented** | OASIS STIX 2.1 exporter with dynamic score mapping, omitted unasserted standard confidence, and synthetic flag preservation. |
| **STIX Validator (`intelgraph/stix/validator.py`)** | **Implemented** | Validates schema conformance and references using official `stix2` library. |
| **AlienVault OTX Enrichment (`intelgraph/enrichment/otx.py`)** | **Implemented (Optional)** | Read-only client with 5s timeout, 512KB payload bounds, in-memory TTL cache, zero secret logging. Requires API key for full pulses. |
| **Public Threat Feed Ingestion Service** | **Missing** | No background ingestion worker, no scheduled jobs, no provider registry, no ThreatFox/URLhaus/MISP collectors. |
| **Public Indicator Lookup** | **Partially Implemented** | Exists as an analyst lookup view, but relies on browsing all pre-indexed indicators rather than an unauthenticated public search engine with no-result guidance. |
| **Public REST API (FastAPI)** | **Missing** | No REST API endpoints exist. Only Streamlit UI is present. |
| **Database Migrations** | **Missing** | Raw SQLite DDL in `schema.py` (`CREATE TABLE IF NOT EXISTS`). No Alembic or versioned migration scripts. |
| **License & Claims Accuracy** | **Defective** | Repo lacks a `LICENSE` file. `pyproject.toml` claims Apache-2.0 and "Production/Stable". Repo is private, so "Open Source" claims are inaccurate. |

---

## 2. In-Depth Component Audits

### 2.1 Application Routing & UI (`app/main.py`, `app/components/`)
- **Status**: Implemented and visually compliant with `DESIGN.md`.
- **Navigation Options**: Currently exposes 7 monolithic views:
  1. Dashboard (`overview.py`)
  2. Indicator Lookup (`explorer.py`)
  3. Relationship Graph (`graph_view.py`)
  4. Sources & Evidence (`sources_view.py`)
  5. Evidence Assessment (`assessment_view.py`)
  6. Import Intelligence (`import_view.py`)
  7. Export STIX (`stix_export_view.py`)
- **Flaws Identified**:
  - The menu exposes "Import Intelligence" unconditionally to anonymous visitors, permitting direct database writes without authentication.
  - "Evidence Assessment" is treated as an internal analyst sub-page rather than an integrated component of Indicator Lookup.
  - No distinction between unauthenticated public visitors and authenticated analysts.

### 2.2 Database Layer & Critical Security Vulnerability (`intelgraph/database/repository.py`)
- **File & Lines**: [`intelgraph/database/repository.py:615-635`](file:///c:/IntelGraph/intelgraph/database/repository.py#L615-L635)
- **Defect Description**:
  ```python
  def get_active_db_manager() -> DatabaseManager:
      if config.app_mode == "hosted":
          try:
              import streamlit as st

              if "session_db_manager" not in st.session_state:
                  session_id = str(uuid.uuid4())[:12]
                  ...
                  mgr = DatabaseManager(db_path=sess_path)
                  mgr.init_db()
                  st.session_state["session_db_manager"] = mgr
              return st.session_state["session_db_manager"]
          except Exception:
              return db_manager  # <--- CRITICAL SECURITY VULNERABILITY
      return db_manager
  ```
- **Risk Severity**: **HIGH / CRITICAL**.
  If session directory creation fails, disk is full, or Streamlit session state is accessed outside a script context (e.g. background thread, API worker), the system silently falls back to `db_manager` (the primary shared database `data/intelgraph.db`). This causes silent cross-session contamination and shared data leakage.
- **Remediation**:
  Hosted session failure must **fail closed** by throwing an explicit, unhandled configuration exception, logging the failure without sensitive file paths, and returning a generic error to the client.

### 2.3 Public vs Private Data Separation
- **Status**: **MISSING**.
- **Evidence**:
  - `intelgraph/database/schema.py` defines tables with no ownership columns (`owner_id`, `is_public`, `tenant_id`).
  - `save_indicators_batch()` inserts records directly into the shared table.
  - Any user file upload in `app/pages/import_view.py` persists to the active database with no access control tags.
  - Any search query in `app/pages/explorer.py` searches all records in the active database.
- **Required Architecture for M10**:
  - Split schemas or explicit discriminator columns:
    - Public Intelligence: `is_public = 1`, `owner_id = NULL`, `provider_id = 'threatfox'`, etc.
    - Private User Intelligence: `is_public = 0`, `owner_id = '<user_uuid>'`.
  - Every query touching private data must enforce `WHERE owner_id = :authenticated_user_id`.
  - Public search queries must enforce `WHERE is_public = 1`.

### 2.4 Automated Threat Ingestion Worker & Provider Collectors
- **Status**: **MISSING**.
- **Audit Findings**:
  - Ingestion currently happens exclusively via synchronous file uploads in `app/pages/import_view.py`.
  - No background collector exists for ThreatFox, URLhaus, AlienVault OTX, or MISP feeds.
  - There is no scheduled cron or background daemon running to poll threat intelligence feeds.
  - The application lacks an official Provider Registry tracking license conditions, update frequencies, rate limits, and synchronization checkpoints.

### 2.5 Indicator Lookup Experience
- **Status**: **PARTIALLY IMPLEMENTED**.
- **Audit Findings**:
  - `app/pages/explorer.py` loads up to 1,000 indicators into memory on page load.
  - If the database is empty, it displays an empty state advising the user to import a file.
  - A public visitor who has not uploaded files sees a blank screen or sample data.
  - Public search does not offer standard threat lookup outcomes (e.g., "No intelligence found in current collections — this does not indicate safety").

### 2.6 Relationship Graph & Path Engine
- **Status**: **IMPLEMENTED & VERIFIED**.
- **Audit Findings**:
  - `intelgraph/correlation/graph.py` implements a directional `IntelligenceGraph` using NetworkX.
  - Supports 4 edge classes: `DIRECT_EVIDENCE`, `CORROBORATED`, `ANALYTICAL_HYPOTHESIS`, `LEGACY_UNVERIFIED`.
  - Shortest path analysis (`find_relationship_path`) handles 0-hop self-paths, 3-hop connected paths, disconnected nodes, and non-existent nodes cleanly.
  - Visualizer generates clean PyVis network with theme-appropriate nodes.

### 2.7 STIX 2.1 Export & Semantic Mapping
- **Status**: **IMPLEMENTED & VERIFIED (M9.4.1)**.
- **Audit Findings**:
  - `intelgraph/stix/exporter.py` dynamically evaluates evidence confidence via `ConfidenceScorer.calculate_score()`.
  - Calculated heuristic scores are exported under `x_intelgraph_evidence_score` and `x_intelgraph_rating_tier`.
  - Standard STIX 2.1 property `confidence` is omitted by default and only populated when `asserted_confidence` is explicitly set by an analyst.
  - Description explicitly disclaims maliciousness probability.
  - Validated by `STIXValidator` and official `stix2` library.

### 2.8 Public REST API (FastAPI)
- **Status**: **MISSING**.
- **Audit Findings**:
  - There are currently no REST API endpoints.
  - All communication is internal to Streamlit's WebSockets and session state.
  - The project lacks FastAPI routes for programmatic indicator queries, feed health status, or STIX bundle downloads.

### 2.9 Licensing & Open Source Claims
- **Status**: **DEFECTIVE / MISLABELED**.
- **Audit Findings**:
  - `LICENSE` file does not exist in the repository root.
  - `pyproject.toml` lists: `license = {text = "Apache-2.0"}` and classifier `Development Status :: 5 - Production/Stable`.
  - `README.md` states: `"IntelGraph is an open-source intelligence (OSINT) ... workbench"`.
  - Because the GitHub repository `omawachat07/IntelGraph` is PRIVATE, public "open-source" claims are legally and technically premature.
  - Classification should be `Development Status :: 4 - Beta` until public production launch.
  - A valid Apache-2.0 `LICENSE` file must be added to the repository root.

---

## 3. Remediation Roadmap for Milestone M10

Based on this comprehensive audit, the engineering tasks for Milestone M10 are prioritized as follows:

1. **M10.1 — Correct Public/Private Data Separation & Repository Hardening**:
   - Fix `get_active_db_manager()` to fail closed immediately on hosted errors.
   - Introduce database schema migration adding `is_public`, `owner_id`, and `provider_id` to indicators, observations, and relationships.
   - Enforce query isolation: public searches never return private user data; private queries strictly enforce ownership.
2. **M10.2 — Database & Authentication Architecture**:
   - Implement user model, password hashing (Argon2id/bcrypt), and JWT/session authentication service.
   - Support PostgreSQL as primary multi-user database backend while retaining SQLite for single-user/testing.
3. **M10.3 — Public Provider Integration**:
   - Create official Provider Registry (`intelgraph/providers/registry.py`) documenting ThreatFox, URLhaus, OTX, and MISP terms, rate limits, and redistribution permissions.
   - Implement connectors for abuse.ch ThreatFox and URLhaus with incremental checkpointing.
4. **M10.4 — Scheduled Ingestion Service**:
   - Build background worker (`intelgraph/ingestion/worker.py`) with cron/interval execution separate from Streamlit UI.
   - Persist ingestion metrics and feed health timestamps.
5. **M10.5 — Public Indicator Lookup**:
   - Build public-facing universal search bar (Domain, IPv4, IPv6, URL, MD5, SHA-1, SHA-256) accessible without authentication.
   - Implement clear outcomes with RFC syntax validation and disclaimer that absence of intelligence does not indicate safety.
6. **M10.6 — Public Relationship Exploration**:
   - Scope public graph queries strictly to the public intelligence dataset.
   - Provide node search, edge evidence inspector, and filter controls.
7. **M10.7 — UI Design System & Full Page Refinement**:
   - Author authoritative `DESIGN.md` following Floating UI, Awesome Design.md, and OpenDesign workflows.
   - Restructure public navigation: Home, Threat Lookup, Relationship Explorer, Threat Intelligence, Sources, API Docs.
   - Provide authenticated user section: My Intelligence, Saved Indicators, My Exports.
8. **M10.8 — Public REST API & STIX Integration**:
   - Build FastAPI service (`intelgraph/api/`) providing `/api/v1/indicators/...`, `/api/v1/sources`, `/api/v1/feeds/status`.
   - Implement rate limiting, OpenAPI docs, and STIX 2.1 endpoints.
9. **M10.9 — Security, Deployment & Acceptance Verification**:
   - Create `Dockerfile`, `docker-compose.yml`, `.env.example`, and operational documentation.
   - Add Apache-2.0 `LICENSE` file.
   - Run complete automated test suite and Playwright browser verification across desktop, tablet, and mobile viewports.
