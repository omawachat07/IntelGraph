# M9 Product and Accuracy Audit — IntelGraph

**Audit Date:** 2026-11-11  
**Auditor:** Cybersecurity Engineering & Intelligence Architecture  
**Repository:** omawachat07/IntelGraph (Private)  
**Branch:** `master`  
**Base Commit:** `d36db38`  
**Baseline Test Status:** 33 / 33 Passed (100% pass rate)

---

## 1. Executive Summary

IntelGraph is an individual cybersecurity project built with Python, Streamlit, NetworkX, PyVis, SQLite, and OASIS STIX 2.1. Its objective is to serve as an indicator correlation, source provenance, explainable scoring, and STIX 2.1 intelligence exchange workbench for threat analysts and OSINT researchers.

While Milestones M1 through M8 established a modular architecture and implemented the required 7 views, this comprehensive M9 audit reveals critical areas where **data accuracy, epistemic honesty, data classification, and public security** require focused correction:

1. **Synthetic Data Contamination:** The application automatically seeded synthetic records into an empty database on Streamlit startup, contaminating fresh user workspaces. Furthermore, `is_synthetic` defaulted to `True` for all models and parsing logic.
2. **Observation Timestamp Fabrication:** `parse_timestamp()` silently substituted `utc_now()` whenever a timestamp was missing or malformed, inventing observation history and distorting recency decay.
3. **Invented Source Reliability:** Missing source reliability ratings were assigned an arbitrary positive baseline of `0.60` (Grade C) instead of an explicit `UNKNOWN` / `UNRATED` state (Admiralty Grade F).
4. **Relationship Classification Inflation:** Relationships hydrated from SQLite were indiscriminately labeled `direct-evidence`, collapsing analytical hypotheses into observed facts.
5. **Untrusted HTML Rendering / XSS Surface:** PyVis tooltip and label rendering injected unescaped user-supplied metadata (`evidence_description`, `source_ref`, tags) directly into client HTML.
6. **Missing Enrichment Adapter:** `intelgraph/enrichment/` was an empty package despite project scope calling for intelligence enrichment.
7. **Public Multi-User Hosting Vulnerability:** A single global SQLite file (`data/intelgraph.db`) shared state across all Streamlit browser sessions without tenant or session isolation.
8. **Marketing Hyperbole:** Documentation and UI copy made claims regarding "enterprise-grade" readiness, "real-time" intelligence, and "fully independent" corroboration without technical justification.

---

## 2. Existing Functionality & Verified Capabilities

The following capabilities have been tested and verified across unit and integration suites:

- **Modular Architecture:** Clear boundary separation between presentation (`app/`) and domain logic (`intelgraph/`).
- **Indicator Normalization & RFC Compliance:**
  - Domains: RFC 1035/1123 normalization, defanging `[.]` and `hxxp://`, lowercasing.
  - IPv4: RFC 791 / RFC 5737 syntax validation and octet normalization.
  - IPv6: RFC 4291 / RFC 3849 representation validation and expansion.
  - Hashes: MD5 (32 hex), SHA-1 (40 hex), SHA-256 (64 hex) validation and lowercasing.
- **Relational SQLite Persistence:**
  - Parameterized queries protecting against SQL injection.
  - Foreign key cascades (`indicators` 1-to-N `observations`, 1-to-N `relationships`).
  - Context-managed database connections preventing file handle leaks on Windows.
- **NetworkX Graph Engine & Traversal:**
  - MultiDiGraph modeling directional evidence edges.
  - Shortest-path discovery and connected components clustering.
  - Subgraph filtering by observable type, relationship type, and confidence threshold.
- **OASIS STIX 2.1 Serialization:**
  - Direct mapping of 6 observable types to valid STIX patterns using `stix2`.
  - Bidirectional re-parse schema validation via `STIXValidator`.
- **Responsive Analyst Interface:**
  - 7 distinct views: Overview, Indicator Explorer, Intelligence Graph, Source Registry, Intelligence Assessment, STIX Export Center, and Data Import Center.
  - Responsive layouts tested at Desktop (1400×900), Tablet (820×1080), and Mobile (390×844).

---

## 3. Discovered Defects & Accuracy Shortcomings

### Defect 3.1: Automatic Startup Seeding of Synthetic Data
- **Location:** `app/main.py:34-43`
- **Impact:** Any user launching a clean instance immediately had 15 synthetic indicators, fake observations, and 5 synthetic relationships inserted into their SQLite store.
- **Root Cause:** A startup hook executed `seed_synthetic_relationships(db_manager)` whenever `db_manager.count_indicators() == 0`.

### Defect 3.2: Timestamp Fabrication
- **Location:** `intelgraph/ingestion/parser.py:32-33, 58`
- **Impact:** Observations without an observation timestamp were assigned `utc_now()`. The platform treated legacy or timeless indicators as if they were sighted seconds ago, corrupting indicator aging (`Active`) and boosting recency scores.
- **Root Cause:** Fallback to `utc_now()` on missing or unparseable date strings instead of preserving `None` / `unavailable`.

### Defect 3.3: Defaulting User Data to Synthetic
- **Location:** `intelgraph/indicators/models.py:27, 42`, `intelgraph/ingestion/parser.py:163`, `intelgraph/database/schema.py:23, 46, 59`
- **Impact:** Real user imports (CSV/JSON) had `is_synthetic = True` written to SQLite because `item.get("is_synthetic", True)` defaulted to `True`.
- **Root Cause:** Synthetic flag was modeled as a default `True` attribute rather than being determined by the ingestion origin.

### Defect 3.4: Arbitrary Source Reliability Assignment
- **Location:** `intelgraph/ingestion/parser.py:66-93`, `intelgraph/scoring/model.py:75-76`
- **Impact:** Unrated sources were automatically credited with 60% reliability (Grade C). In the scoring model, missing observations defaulted to a neutral ratio of `0.50` without explaining that the source was unassessed.
- **Root Cause:** Absence of an explicit `UNKNOWN` (Admiralty Grade F) representation.

### Defect 3.5: False Claims of Independent Corroboration
- **Location:** `intelgraph/scoring/model.py:90-100`
- **Impact:** Indicators reported by two feeds under different names were declared "Corroborated by 2 distinct sources", even when both feeds aggregated the same upstream blog or commercial feed without independent sensor verification.
- **Root Cause:** Equating unique string values of `source_name` with proven analytical independence.

### Defect 3.6: Relationship Epistemic Flattening
- **Location:** `intelgraph/correlation/graph.py:120-130`, `intelgraph/database/schema.py:51-63`
- **Impact:** The `relationships` schema lacked an `association_class` column. When reconstructed from SQLite, edges lacked persistent provenance and were at risk of being treated as confirmed facts.
- **Root Cause:** Schema omitted explicit `association_class` storage (`DIRECT_EVIDENCE`, `ANALYTICAL_HYPOTHESIS`, `LEGACY_UNVERIFIED`).

### Defect 3.7: Untrusted HTML Injection in PyVis Tooltips
- **Location:** `intelgraph/correlation/graph.py:55-63, 103-110`
- **Impact:** Metadata fields (evidence description, source reference, indicator tags) were formatted into HTML strings using f-strings without HTML escaping. A maliciously crafted feed containing `<script>` or `<img>` onerror payloads could execute arbitrary JavaScript in the analyst's browser.
- **Root Cause:** Direct interpolation of untrusted strings into PyVis `title` HTML attributes.

### Defect 3.8: Missing Enrichment Package Implementation
- **Location:** `intelgraph/enrichment/__init__.py`
- **Impact:** The package existed as an empty stub with no provider adapter.
- **Root Cause:** Feature was planned but never implemented prior to M9.

---

## 4. Security & Public Hosting Audit

### 4.1 Cross-Session Data Exposure in Hosted Mode
- **Current State:** IntelGraph instantiates a singleton `db_manager = DatabaseManager(config.db_path)`. In a multi-user hosted environment (e.g. Streamlit Community Cloud), every browser tab connects to the exact same SQLite database file on disk.
- **Vulnerability:** User A uploading private or proprietary internal indicators allows User B in a different browser session to search, view, inspect, and export User A's indicators.
- **Required Mitigation:** Distinguish **Local Installation Mode** (persistent single-tenant SQLite database) from **Hosted Public Mode** (isolated in-memory or session-scoped temporary databases with automated cleanup).

### 4.2 Credentials & API Key Management
- Enrichment provider API keys must never be committed to Git, stored in SQLite, or logged.
- In hosted mode, shared server-side API keys must be disabled by default to prevent quota exhaustion or credential exfiltration.

---

## 5. Proposed Focused Corrections for M9

| Phase | Target Components | Specific Corrections |
|---|---|---|
| **Phase 2** | `app/main.py`, `app/pages/overview.py` | Remove automatic synthetic seeding; display clear empty-state guidance on first launch; simplify sidebar reset. |
| **Phase 3** | `parser.py`, `models.py`, `schema.py`, `repository.py` | Remove `utc_now()` fallback in `parse_timestamp()`; distinguish `observed_time` (optional), `ingested_at`, and `created_at`; apply non-destructive SQLite migration. |
| **Phase 4** | `models.py`, `parser.py`, `schema.py` | Make user imports default to `REAL_OR_USER_PROVIDED` (`is_synthetic=False`); enforce explicit `is_synthetic=True` only for test fixtures. |
| **Phase 5** | `parser.py`, `model.py`, `sources_view.py` | Implement explicit `UNKNOWN` reliability (Grade F / 0.0); clarify that distinct source names do not prove independent lineage; rename metric to "Evidence Confidence — Heuristic". |
| **Phase 6** | `schema.py`, `repository.py`, `graph.py`, `graph_view.py` | Add `association_class` to `relationships` table (`DIRECT_EVIDENCE`, `ANALYTICAL_HYPOTHESIS`, `LEGACY_UNVERIFIED`); render distinct strokes (solid, dashed, dotted); update shortest-path warnings. |
| **Phase 7** | `graph.py`, `visualizer.py` | Sanitize all user metadata using `html.escape()`; validate external references to allow only safe protocols (`https://`). |
| **Phase 8** | `exporter.py`, `validator.py` | Preserve `first_seen`/`last_seen` as observation data without conflating with `valid_from`; sanitize export file paths against path traversal; map confidence transparently. |
| **Phase 9** | `intelgraph/enrichment/otx.py` | Implement read-only AlienVault OTX adapter with explicit opt-in API key, timeouts, error handling, rate-limit resilience, and caching; zero automatic querying during ingestion. |
| **Phase 10** | `lifecycle.py`, `assessment_view.py` | Replace confusing "ACTIVE" terminology with "Recently observed" / "Aging observation" / "Stale observation"; verify threshold consistency. |
| **Phase 11** | `app/main.py`, `app/components/styles.py` | Clean UI copy; remove developer info; ensure honest product branding ("Threat Intelligence & IOC Relationship Workbench"). |
| **Phase 12** | `config.py`, `repository.py`, `app/main.py` | Implement session-aware storage mode for hosted deployments; document multi-tenant limitations. |
| **Phase 13** | `data/samples/manual_test/` | Provide dedicated manual testing samples (valid, malformed, defanged, duplicates, STIX bundles) using RFC documentation ranges. |
| **Phase 14** | `README.md`, `docs/*.md` | Remove hype, "enterprise-grade", and "commercial-grade" claims; accurately reflect single-analyst workbench capabilities. |
| **Phase 15** | `tests/` | Add comprehensive unit and integration tests for all M9 enhancements; verify 100% test pass rate with ruff and mypy. |
| **Phase 16** | `scripts/capture_qa_final.py` | Re-capture all 21 views across Desktop, Tablet, and Mobile with genuine clean state. |
| **Phase 17** | Git / GitHub | Verify working tree hygiene, commit changes, and push to `origin/master`. |
