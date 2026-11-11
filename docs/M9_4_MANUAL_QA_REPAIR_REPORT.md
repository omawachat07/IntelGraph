# IntelGraph Milestone M9.4 — Manual QA Repair & Quality Assurance Report

**Project:** IntelGraph — Threat Intelligence & Infrastructure Explorer  
**Repository:** `omawachat07/IntelGraph`  
**Branch:** `master`  
**Milestone:** M9.4 — Manual Test Data and Functional Bug Fixes  
**Date:** November 12, 2026  
**Status:** COMPLETE & VERIFIED  

---

## Executive Summary

Milestone M9.4 resolves the functional defects identified during manual exploratory testing of the IntelGraph workbench, validates the synthetic manual test pack, enforces observation persistence idempotence, restores clean HTML rendering in UI metric cards, fixes source attribution overrides, and enhances OASIS STIX 2.1 export integrity.

All seven application sections were verified end-to-end via an automated Playwright suite on port `8502`, passing 56 unit and integration tests, static type checking (`mypy`), code style audits (`ruff`), and health diagnostics.

---

## 1. Defect Findings and Implemented Repairs

### 1.1 Relationship Path Analysis Method Mismatch & Robustness
- **Defect Discovered:** `app/pages/graph_view.py` attempted to invoke `intel_graph.find_path(s_id, e_id)`, while `IntelligenceGraph` implemented `find_relationship_path(source_id, target_id)`. Furthermore, passing raw observable strings or non-existent nodes triggered unhandled exceptions.
- **Root Cause:** Incomplete refactor between internal NetworkX graph representations (which key nodes by internal indicator UUIDs) and UI observable strings.
- **Repair Implemented:**
  1. Implemented alias `find_path = find_relationship_path` in `intelgraph/correlation/graph.py`.
  2. Implemented `_resolve_key` resolver to seamlessly accept either internal node UUIDs or normalized observable string values (e.g., `c2-node.example.org`).
  3. Added safe handling for self-referential paths (`source_id == target_id`), returning `[source_id]` (0 hops).
  4. Added graceful handling of disconnected nodes (`nx.NetworkXNoPath`) and missing nodes (`nx.NodeNotFound`), returning `None` and displaying clean, user-friendly informational alerts without Python tracebacks.
  5. Implemented `get_path_details` method to extract hop-by-hop metadata, relationship types, association classes, directionality arrows, and confidence ratings.
  6. Updated `app/pages/graph_view.py` to render step-by-step path sequences with direction arrows and association classes.

### 1.2 Metric Card Raw HTML Text Rendering Defect
- **Defect Discovered:** In the Pre-Ingestion Validation Summary on the Data Import page, metric cards visibly printed raw HTML code (e.g., `<div class="ig-metric-card">`) as literal text instead of rendering styled cards.
- **Root Cause:** In `app/components/ui_cards.py`, `render_metric_card` formatted the HTML inside an indented multiline string with 4 leading spaces. Markdown standard rules treat four leading spaces as a `<pre><code>` block, causing Streamlit to render the raw HTML markup.
- **Repair Implemented:**
  1. Replaced indented multiline HTML strings with `textwrap.dedent(card_html).strip()` across `render_metric_card`, `render_empty_state`, `render_observation_provenance_card`, and `render_indicator_lookup_card`.
  2. Verified in the browser and Playwright that metric cards render with proper dark-graphite styling, borders, and typography.

### 1.3 Ingestion Source Attribution Preservation
- **Defect Discovered:** Importing feeds with distinct reporting entities (e.g., Mandiant, CISA, ThreatConnect) caused all records to be attributed to `"Analyst Upload"`.
- **Root Cause:** In `app/pages/import_view.py`, the source override input field had a default value of `"Analyst Upload"`, which was passed to `ingest_csv` / `ingest_json` as `source_override="Analyst Upload"`. In `intelgraph/ingestion/parser.py`, `source_override` took precedence over per-record `source_name` fields.
- **Repair Implemented:**
  1. In `app/pages/import_view.py`, changed the text input default value to `""` with a clear placeholder: `"Leave blank to preserve feed source names (defaults to Analyst Upload if missing)"`.
  2. In `intelgraph/ingestion/parser.py`, normalized `clean_override = source_override.strip() if ... else None`. Per-record sources (`item.get("source_name")` or `item.get("source")`) are preserved when the override is blank, falling back to `default_source` only when individual records lack source attribution.

### 1.4 Observation Persistence Idempotence
- **Defect Discovered:** In previous versions, repeatedly importing the same threat feed caused observations to multiply linearly (e.g., 187 observations created from repeatedly importing 17 baseline rows).
- **Root Cause:** `DatabaseManager.save_indicator` blind-inserted all observations in `indicator.observations` without checking for identical existing entries, and incremented `observation_count` by `len(indicator.observations)` blindly.
- **Repair Implemented:**
  1. In `intelgraph/database/repository.py`, added NULL-safe check before inserting into `observations`:
     ```sql
     SELECT id FROM observations
     WHERE indicator_id = ?
       AND source_name = ?
       AND COALESCE(source_ref, '') = COALESCE(?, '')
       AND COALESCE(observed_time, '') = COALESCE(?, '')
       AND COALESCE(evidence_description, '') = COALESCE(?, '')
     ```
  2. If an identical observation exists, insertion is skipped.
  3. Dynamically recalculated `observation_count` and temporal bounds (`first_seen`, `last_seen`) from actual persisted observations in the database:
     ```sql
     SELECT MIN(observed_time), MAX(observed_time), COUNT(*)
     FROM observations WHERE indicator_id = ?
     ```
  4. Added integration unit test `test_idempotent_observation_persistence` verifying that repeated imports of identical observations maintain `observation_count` without duplication, while genuinely new observations with different sources, references, or timestamps are cleanly appended.

### 1.5 Graph Visualization & Physics Optimization
- **Defect Discovered:** Long cryptographic hash values (SHA-256, SHA-1, MD5) resulted in excessively wide node labels in the PyVis network canvas, creating visual clutter and label overlap.
- **Root Cause:** Full 64-character hash strings were directly assigned as node visual labels.
- **Repair Implemented:**
  1. In `intelgraph/correlation/graph.py` and `intelgraph/correlation/visualizer.py`, shortened visual labels for hashes or strings longer than 28 characters (e.g., `761f2339...0794c4`), while preserving the full unmodified value in the node's forensic attributes, tooltip, and node inspector.
  2. Configured PyVis physics options to enable `stabilization: { "enabled": true, "iterations": 150, "fit": true }` to ensure all nodes fit cleanly within the viewport bounds on initial load.

### 1.6 OASIS STIX 2.1 Export Enhancements
- **Defect Discovered:** STIX export bundles contained duplicate external references on indicators with multiple sightings from the same source, and lacked custom heuristic score properties.
- **Repair Implemented:**
  1. Deduplicated `ExternalReference` entries on indicators by `(source_name, source_ref)`.
  2. Mapped URLs starting with `http://` or `https://` to both `url` and `external_id`.
  3. Added transparent custom properties with `allow_custom=True`:
     - `x_intelgraph_evidence_score`: Precise local heuristic confidence float.
     - `x_intelgraph_observation_count`: Total verified sightings.
     - `x_intelgraph_synthetic`: Boolean test data flag.
     - `x_intelgraph_association_class`: Provenance category on STIX Relationships.
  4. Documented export-time validity in indicator descriptions.
  5. Verified referential integrity: 15 indicators, 7 relationships, and 9 identity objects validate with 0 broken references and 0 syntax errors against `stix2` and `stix2-patterns` 2.1.

---

## 2. Database Inspection & Online Backups

### 2.1 Online SQLite Backups
Prior to any modifications, online hot backups were performed using the official SQLite Online Backup API (`sqlite3.backup`):
- `data/backups/intelgraph_online_backup.db` (282,624 bytes) — Preserved daily development database containing 26 indicators, 199 observations, and 5 relationships.
- `data/backups/intelgraph_backup_pre_m9_2_online_backup.db` (114,688 bytes) — Preserved M9.2 baseline backup.
- Inspection audit metadata recorded in `data/database_inspection_summary.json`.

### 2.2 Clean Dedicated Manual-Test Database
A dedicated clean manual-test database was created and verified at `data/intelgraph_manual_test_clean.db`:
- **Loader:** `python data/samples/manual_test_v1/load_demo_database.py --db-path data/intelgraph_manual_test_clean.db --reset`
- **Total Unique Indicators:** 15 (6 Domains, 3 IPv4, 2 IPv6, 4 Hashes)
- **Total Observations:** 17 (15 base + 2 distinct multi-observation sightings for `c2-node.example.org` and `192.0.2.41`)
- **Total Explicit Relationships:** 7
- **Synthetic Flags:** 100% synthetic (`is_synthetic = 1`)
- **Daily Database Untouched:** `data/intelgraph.db` was not modified during loader execution.

---

## 3. Verification & Quality Gates

### 3.1 Test Suite Execution
- **Unit and Integration Tests:** 56 passing tests across `tests/unit/` and `tests/integration/` (`0.40s` - `6.59s`).
  - `test_graph.py`: 6 passed (node/edge creation, neighbor retrieval, path finding, subgraph filtering, PyVis rendering, database building).
  - `test_database.py`: 6 passed (initialization, persistence, filtering, cascade delete, audit logging, idempotent observation persistence).
  - `test_stix.py`: 4 passed (pattern generation, bundle export, malformed detection, reference deduplication & custom properties).
  - All other tests passed with 0 failures and 0 warnings.

### 3.2 System Health Check
- Command: `python run.py health`
- Result: **Status: healthy**
- Verified components: Python 3.14.8, SQLite storage writable, database connected, libraries (`networkx 3.7`, `stix2 3.0.2`, `streamlit 1.66.1`, `pyvis 0.3.2`, `pandas 3.1.0`).

### 3.3 Static Typing & Linting
- **Mypy:** `mypy intelgraph` — **Success: no issues found in 26 source files.**
- **Ruff Check:** `ruff check intelgraph app tests scripts run.py` — **All checks passed!**
- **Ruff Format:** `ruff format --check intelgraph app tests scripts run.py` — **65 files already formatted.**

### 3.4 Playwright Browser Automation Suite (`scripts/verify_m9_4.py`)
Executed full browser verification suite against live application running on `http://127.0.0.1:8502`:
1. **Dashboard:** Verified 15 Total Indicators, 6 Domains, 5 IP Addresses, 4 Hashes. No raw HTML markup rendered.
2. **Relationship Graph:** Loaded 15 nodes and 7 edges in dark canvas. Traced 3-hop path (`c2-node.example.org` -> `d746e64a018290f1a33ab8bdd6258584e3240244`) with step-by-step hops, direction arrows, and confidence. Verified 0-hop self-referential path and disconnected node alerts with 0 tracebacks.
3. **Data Import Center:** Uploaded `invalid_indicators.json`. Verified Pre-Ingestion Validation Summary metric cards render with clean styling and 0 raw HTML snippets.
4. **STIX Export:** Generated STIX 2.1 bundle containing 31 total objects (15 indicators, 7 relationships, 9 identities). Validation passed with 0 schema errors and 0 broken references.
5. **Sources & Evidence:** Verified display of `SAMPLE-*` reporting sources and reliability grades.
6. **Indicator Lookup:** Selected `c2-node.example.org`. Verified `2 Observation(s)` badge and individual observation provenance cards (`Observation #1: SAMPLE-CERT-Lab`, `Observation #2: SAMPLE-DNS-Sensor`).

---

## 4. Visual Evidence Artifacts

The following high-fidelity full-page screenshots were generated and archived in `screenshots/m9_4/` and mirrored to `screenshots/qa_final/`:
- `01_dashboard.png`: Verified metrics (15 total, 6 domains, 5 IPs, 4 hashes).
- `02_relationship_graph.png`: 15-node, 7-edge force-directed graph with shortened hash labels.
- `03_graph_path_connected.png`: Connected 3-hop path analysis result.
- `04_import_summary_cards.png`: Pre-ingestion validation summary cards without raw HTML.
- `05_stix_bundle_export.png`: STIX 2.1 bundle generation assessment banner (31 objects).
- `06_sources_evidence.png`: Reporting source inventory and reliability distribution.
- `07_indicator_lookup_provenance.png`: Multi-observation provenance inspection for `c2-node.example.org`.

---

## 5. Summary of Modified Files

| File Path | Nature of Changes |
|---|---|
| `intelgraph/correlation/graph.py` | Added `find_path` alias, observable string key resolution, safe self-referential & disconnected path handling, `get_path_details`, shortened visual labels. |
| `intelgraph/correlation/visualizer.py` | Added canvas auto-fit physics stabilization (`fit: true`), truncated hash visual labels. |
| `intelgraph/database/repository.py` | Implemented idempotent observation persistence with NULL-safe checks, dynamic observation count & bounds recalculation. |
| `intelgraph/ingestion/parser.py` | Normalized `source_override`, preserving per-record source attribution when override is empty. |
| `intelgraph/stix/exporter.py` | Deduplicated external references, added custom `x_intelgraph_*` properties, honest validity timing notes. |
| `app/components/ui_cards.py` | Removed 4-space markdown indentation on `render_metric_card` and other cards using `textwrap.dedent`. |
| `app/pages/graph_view.py` | Updated path analysis UI to display hop-by-hop relationships, directions, and classes without tracebacks. |
| `app/pages/explorer.py` | Added Observation count badge in indicator inspection header. |
| `app/pages/import_view.py` | Changed source attribution override default value to empty string with informative placeholder. |
| `tests/integration/test_database.py` | Added `test_idempotent_observation_persistence` verifying deduplication and count accuracy. |
| `tests/unit/test_graph.py` | Added unit tests for path finding, alias, same-node, disconnected, and path details. |
| `tests/unit/test_stix.py` | Added unit test verifying external reference deduplication and custom properties. |
| `scripts/verify_m9_4.py` | Automated Playwright verification suite for Milestone M9.4. |
| `data/intelgraph_manual_test_clean.db` | Dedicated clean synthetic manual test pack database. |
| `data/backups/intelgraph_online_backup.db` | Online non-destructive SQLite backup of daily database. |
