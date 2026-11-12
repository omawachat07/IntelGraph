# IntelGraph M10 — Architecture Decision Records (ADRs)

**Project**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M10  
**Repository**: `omawachat07/IntelGraph`  
**Date**: November 13, 2026  

---

## ADR 01: Frontend Architecture — Retaining Streamlit with Floating UI Interaction Principles vs. React Frontend Rewrite

### Context
Milestone M10 requires an accessible, public-facing threat intelligence product. Section 2.A requires an explicit evaluation of whether the current Streamlit frontend can satisfy the product requirements or if a separate React/TypeScript frontend must replace it.

### Evaluation of Streamlit Capabilities
1. **Floating UI Positioning & Overlays**:
   - Streamlit 1.41+ (we are running Streamlit 1.66+) includes native `st.popover`, `st.dialog`, `st.expander`, and BaseWeb floating selectboxes.
   - BaseWeb (the foundation of Streamlit's UI) natively uses Popper.js / Floating UI principles for select dropdowns, popovers, and tooltips, including boundary-aware positioning, outside-click dismissal, and keyboard navigation.
   - With scoped CSS and native controls, Streamlit satisfies search suggestion dropdowns, node inspectors, confirmation dialogs, and evidence detail popovers without clipping or font corruption.
2. **Threat Intelligence Business Logic Co-location**:
   - IntelGraph's core business logic (IOC parsing, RFC validation, NetworkX relationship graph calculations, explainable 4-pillar evidence scoring, observation aging, and STIX 2.1 serialization) is written in Python.
   - A React rewrite would require rebuilding all state handling, network graphs, and export serialization, introducing risk of logic duplication and frontend desynchronization.
3. **Public Product UX**:
   - Streamlit can deliver a public product experience by restructuring navigation into universal search-first workflows, removing internal developer tooling, and providing clean empty and no-result states.

### Decision
**Retain Streamlit as the primary interactive UI frontend.**
- Do not perform a frontend rewrite into React.
- Use Streamlit's native `st.popover`, `st.dialog`, and accessible controls.
- Apply Floating UI principles (proper z-index stacking, flip/shift behavior, escape dismissal) via scoped CSS and native primitives.
- Expose a FastAPI REST API for external developers and automated integrations without duplicating logic.

### Consequences
- **Positive**: Zero logic duplication; immediate stability; rapid iteration; preserves existing PyVis and NetworkX integrations.
- **Negative**: Custom complex drag-and-drop interactions remain limited to PyVis canvas and Streamlit iframe bounds.

---

## ADR 02: Public vs. Private Data Separation & Fail-Closed Hosted Isolation

### Context
In `intelgraph/database/repository.py`, `get_active_db_manager()` contained a broad `except Exception:` clause that fell back to the global `db_manager` (the local shared SQLite database) when hosted session database initialization failed. This violates fail-closed security principles and risked exposing private user data to concurrent sessions. Furthermore, database tables lacked ownership discriminators.

### Decision
1. **Fail-Closed Repository Architecture**:
   - If `config.app_mode == "hosted"` and session initialization or authentication fails, the application must **raise an explicit `DatabaseIsolationError` and terminate the request**.
   - Under no circumstances will hosted requests fall back to the shared local database.
2. **Explicit Data Domain Segregation**:
   - Database tables (`indicators`, `observations`, `relationships`, `import_history`) will carry explicit ownership flags:
     - `is_public INTEGER NOT NULL DEFAULT 1`: Indicates whether the record belongs to the verified public intelligence corpus.
     - `owner_id TEXT DEFAULT NULL`: References the authenticated user UUID for private records (`NULL` for public intelligence).
     - `provider_id TEXT DEFAULT NULL`: Tracks the public feed provider (e.g. `threatfox`, `urlhaus`).
3. **Enforced Query Boundaries**:
   - All public search and graph queries will enforce `WHERE is_public = 1`.
   - Private user queries will strictly enforce `WHERE owner_id = :authenticated_user_id AND is_public = 0`.
   - Private uploads will never be automatically published or exposed in public search results.

---

## ADR 03: Multi-Database Engine Strategy (SQLite & PostgreSQL)

### Context
IntelGraph needs to operate in two distinct environments:
1. Single-analyst local workstation / test / CI environments (zero external dependencies).
2. Public multi-user production deployments with concurrent read/write scaling.

### Decision
- **Local & Testing**: SQLite with WAL mode, foreign keys enabled, and connection pooling.
- **Production Hosted Service**: PostgreSQL 16+ support via SQLAlchemy / psycopg / parameterized SQL adapters.
- Use a unified Repository abstraction (`DatabaseManager`) that handles SQLite and PostgreSQL dialect nuances, maintaining relational integrity, unique constraint deduplication, and atomic transactions.

---

## ADR 04: Scheduled Ingestion Worker Architecture

### Context
Public threat intelligence requires automated, scheduled ingestion from authorized public feeds (ThreatFox, URLhaus). Ingestion must not execute on user HTTP requests or Streamlit page reloads.

### Decision
- Build a dedicated background worker (`intelgraph/ingestion/worker.py`) that runs as an independent daemon or cron process.
- The worker executes at provider-specified intervals, tracks sync checkpoints, performs incremental fetches, normalizes indicators, and commits atomic batches.
- Streamlit and the public API read from the persisted database; they never initiate feed polling during visitor requests.

---

## ADR 05: Public REST API via FastAPI

### Context
A public threat intelligence platform must serve both browser visitors and security automation systems (SOAR, SIEM, CLI scripts).

### Decision
- Implement a FastAPI application in `intelgraph/api/` exposing standardized `/api/v1/` endpoints.
- Endpoints provide public read-only threat lookups, source health status, feed update summaries, and STIX 2.1 bundles.
- Authenticated endpoints handle private indicator imports and exports.
- Can be run standalone via `uvicorn intelgraph.api.main:app` or alongside the Streamlit UI.
