# IntelGraph M9.4.1 — Final Functional Acceptance & Quality Gate Report

**Project**: IntelGraph — Threat Intelligence & Infrastructure Explorer  
**Milestone**: M9.4.1 (Final Functional Acceptance, Dynamic STIX Confidence & Full Test Pack Verification)  
**Repository**: `omawachat07/IntelGraph`  
**Branch**: `master`  
**Visibility**: PRIVATE  
**Target Environment**: Windows 11 / Python 3.14 / Dev Port 8502  
**Clean Test Database**: `data/intelgraph_manual_test_clean.db`  
**Daily Operations Database**: `data/intelgraph.db` (Preserved & Verified)  
**Date**: November 11–12, 2026  

---

## 1. Executive Summary

Milestone M9.4.1 establishes full, rigorous end-to-end verification of the IntelGraph workbench against the standardized manual-test data pack. All seven core user-facing views were verified in a live browser session using Playwright, including dynamic factor switching on the Evidence Assessment page, interactive 3-hop graph path tracing, and real-time STIX 2.1 bundle generation, browser download, parsing with the official OASIS `stix2` Python library, and validation.

Additionally, STIX 2.1 confidence handling has been reconciled with threat intelligence industry standards:
1. Dynamic heuristic confidence is computed on demand via `ConfidenceScorer.calculate_score(ind)`.
2. The calculated score is preserved as custom property `x_intelgraph_evidence_score` (and rating tier as `x_intelgraph_rating_tier`).
3. The standard STIX `confidence` property is omitted unless an explicit analyst assertion (`asserted_confidence`) is present.
4. Stored default values (50) are never exported as active assessments.
5. Ingestion engine RFC diagnostics, multi-observation tracking, and idempotent persistence were verified on an isolated disposable database.
6. The daily operations database (`data/intelgraph.db`) remained untouched and cryptographically intact.

All quality gates (`pytest`, `health`, `ruff check`, `ruff format`, `mypy`) passed with zero errors or warnings.

---

## 2. Seven-Page Functional Acceptance Results

All seven navigation sections were tested on clean manual-test database `data/intelgraph_manual_test_clean.db` (15 indicators, 17 observations, 7 relationships across 4 association classes):

| Section | UI Element / Interaction | Target Result | Observed Behavior | Status |
| :--- | :--- | :--- | :--- | :---: |
| **1. Dashboard** | Top metric cards & breakdown tables | Total: 15 (6 domains, 5 IPs, 4 hashes). No HTML leakage. | Rendered 15 indicators, 6 domains, 5 IPs, 4 hashes. Dark graphite cards formatted properly. | **PASS** |
| **2. Indicator Lookup** | Radio selection of `c2-node.example.org` | Shows multi-observation provenance (`SAMPLE-CERT-Lab` & `SAMPLE-DNS-Sensor`). | Rendered 2 distinct observation cards with timestamps, sources, and tags. | **PASS** |
| **3. Relationship Graph** | Interactive PyVis iframe & Path Analysis form | 15 nodes, 7 edges, 4 edge classes. Trace `c2-node` -> `d746...`. | Rendered graph; traced 3 hops (0: `c2-node`, 1: `198.51.100.27`, 2: `9157...`, 3: `d746...`). Zero tracebacks. | **PASS** |
| **4. Sources & Evidence** | Source provenance table & reliability ratings | Displays 9 `SAMPLE-*` sources with reliability ratings. | Table populated with all 9 sources; verified distinct source reporting. | **PASS** |
| **5. Evidence Assessment** | Indicator selector & dynamic heuristic breakdown | Initial state recalculates dynamically upon switching indicator. | Dynamic switch tested: `[IPV6]` (83/100, High) -> `c2-node.example.org` (90/100, Very High, 2 obs, 2 sources). | **PASS** |
| **6. Import Intelligence** | Ingestion forms & input controls | Source override input defaults to empty string. | Confirmed source override is blank by default, allowing raw record provenance retention. | **PASS** |
| **7. Export STIX** | STIX 2.1 generator & Playwright download | Generates bundle, triggers download, validates 31 objects. | Generated valid bundle, downloaded `intelgraph_stix21_20261111_204006.json` (37,088 bytes), 0 errors. | **PASS** |

---

## 3. Dynamic Evidence Assessment & Factor Switching

In previous iterations, the Evidence Assessment view was checked primarily for static headings. In M9.4.1, dynamic reactive recalculation was asserted via Playwright:

1. **Initial Selection (`[IPV6] 2001:db8:42::99`)**:
   - Evidence Confidence Rating: `83 / 100` (`High`)
   - Observations: 1 observation across 1 source (`SAMPLE-IPv6-Sensor`)
   - Summary: "Solid assessment with credible source reporting and good evidence coverage."
   - Scoring Pillars: Source Reliability (+33.2 / 35 pts), Corroboration (+15.0 / 25 pts), Recency (+25.0 / 25 pts), Completeness (+9.9 / 15 pts).
2. **Interactive Selector Switch**:
   - Playwright opened the floating selectbox dropdown and selected `[DOMAIN] c2-node.example.org`.
3. **Updated Selection (`[DOMAIN] c2-node.example.org`)**:
   - Evidence Confidence Rating: `90 / 100` (`Very High`)
   - Observations: 2 observations across 2 distinct sources (`SAMPLE-CERT-Lab` & `SAMPLE-DNS-Sensor`)
   - Summary: "Robust evidence backed by high-reliability source"
   - Corroboration Pillar: Awarded +22.5 / 25 pts with rationale "Corroborated across 2 distinct source labels".
   - Aging Status: `0d` (Recently observed).
   - Selectbox input value updated to `[DOMAIN] c2-node.example.org`.
   - Verified that page contents changed reactively without reload errors.

---

## 4. STIX 2.1 Confidence Semantics & Dynamic Scoring

### Semantic Mapping Architecture

In standard STIX 2.1 (OASIS specification), the top-level property `confidence` is defined as:
> *"The confidence that the creator has in the correctness of their data, evaluated on a scale from 0 to 100."*

In threat intelligence sharing, assigning an automated heuristic evidence score to the standard `confidence` property often causes downstream platforms (MISP, OpenCTI, ThreatConnect) to misinterpret evidence sufficiency as analyst certainty or maliciousness probability.

To reconcile this semantics mismatch:
1. **Dynamic Heuristic Scoring**:
   `STIXExporter.export_database_to_stix_bundle()` now evaluates indicators using `ConfidenceScorer.calculate_score(indicator)`. The dynamic result is exported as custom property `x_intelgraph_evidence_score` (and `x_intelgraph_rating_tier`).
2. **Unasserted Confidence Omission**:
   If an indicator has not been explicitly asserted by an analyst or source (`asserted_confidence is None`), the standard STIX 2.1 property `confidence` is **omitted**.
3. **Explicit Analyst Assertion**:
   When `asserted_confidence` is explicitly set (e.g. 90), it is mapped to the standard STIX 2.1 `confidence` property.
4. **Non-Maliciousness Clarification**:
   The exported indicator `description` explicitly notes:
   > *"IntelGraph heuristic evidence confidence: <score>/100 (Tier: <tier>). Evaluated from source credibility, multi-source corroboration, and observation recency. This score reflects evidentiary backing and does not represent probability of maliciousness."*
5. **No Stored 50 Default Leakage**:
   The stored default `confidence_score = 50.0` is ignored during export in favor of the real-time computed score.

### Unit Test Verification (`tests/unit/test_stix.py`)

A dedicated unit test `test_stix_confidence_semantics_and_dynamic_score_override` was added:
- Created an indicator with stored default `confidence_score = 50.0` and `asserted_confidence = None`.
- Dynamically evaluated score was `83.1`.
- Verified exported STIX object has `x_intelgraph_evidence_score = 83.1`.
- Verified standard STIX `confidence` property is absent.
- Created second indicator with `asserted_confidence = 90`.
- Verified exported STIX object has standard STIX `confidence = 90`.
- Verified description contains the non-maliciousness disclaimer.

---

## 5. Downloaded STIX 2.1 Bundle Validation

The STIX 2.1 export bundle was generated and downloaded through the browser using Playwright's `page.expect_download()` event handler:
- **Downloaded File**: `screenshots/qa_final/intelgraph_stix21_20261111_204006.json`
- **File Size**: 37,088 bytes
- **Parser**: `stix2.parse(bundle_text, allow_custom=True)`
- **Validator**: `intelgraph.stix.validator.STIXValidator`

### Object Breakdown & Validation Findings:
- **Total Objects**: 31
  - `indicator`: 15
  - `relationship`: 7
  - `identity`: 9
- **Validation Errors**: 0
- **Broken References**: 0 (`len(report.broken_references) == 0`)
- **Synthetic Flags**: Verified `x_intelgraph_synthetic is True` across indicators and relationships.
- **Pattern Validation**: All patterns follow valid STIX 2.1 syntax (e.g. `[domain-name:value = '...']`, `[ipv4-addr:value = '...']`, `[file:hashes.'SHA-256' = '...']`).
- **External References**: Verified unique `(source_name, external_id)` pairs without duplicate entries.

---

## 6. Ingestion Engine Lifecycle & RFC Diagnostics

Ingestion was independently validated against `data/fixtures/manual_qa/` using a temporary disposable database:

### A. Baseline Fixture (`manual_qa_baseline_indicators.json`)
- **Submitted Records**: 17
- **Indicators Accepted**: 15 (2 duplicate rows merged)
- **Rejected Records**: 0
- **Source Retention**: With blank source override, all individual sources were retained (`SAMPLE-CERT-Lab`, `SAMPLE-DNS-Sensor`, `SAMPLE-EDR-Lab`, `SAMPLE-Firewall-Lab`, `SAMPLE-IPv6-Sensor`, `SAMPLE-Network-Probe`, `SAMPLE-Phishing-Lab`, `SAMPLE-Sandbox-Lab`, `SAMPLE-Community-OSINT`).

### B. Idempotent Persistence Verification
- Re-importing the baseline JSON into the database resulted in 15 indicators and 17 observations. No duplicate indicator records or phantom observations were created.

### C. RFC Diagnostic Validation (`invalid_indicators.json`)
- **Submitted Records**: 5
- **Accepted**: 0
- **Rejected**: 5 (100% rejection with clear, user-facing diagnostic messages):
  1. Missing indicator field -> Rejected (`missing value/type`).
  2. RFC 1035 invalid domain (`bad..domain--name..com`) -> Rejected (`invalid domain syntax`).
  3. RFC 791 invalid IPv4 (`999.100.500.1`) -> Rejected (`invalid IPv4 address`).
  4. Invalid hash length (truncated SHA-256) -> Rejected (`invalid hash length: expected 64 hex characters`).
  5. RFC 4291 invalid IPv6 (`2001:db8:::1`) -> Rejected (`invalid IPv6 address`).

### D. Duplicate Observations Appending (`duplicate_observations.json`)
- Ingested 3 additional observation rows for existing indicators.
- **Result**: Indicator count remained 15; total observations grew from 17 to 20.
- `c2-node.example.org` now has 3 distinct observations from 3 separate reporting channels.

---

## 7. Relationship Graph & Path Analysis Verification

The correlation engine and UI path analysis were tested with clean data:
- **Node Count**: 15
- **Edge Count**: 7
- **Relationship Classes**:
  1. `DIRECT_EVIDENCE`: Direct network traffic observations.
  2. `CORROBORATED`: Multi-source verified links.
  3. `ANALYTICAL_HYPOTHESIS`: Correlated infrastructure hypothesis.
  4. `LEGACY_UNVERIFIED`: Imported historical relationships without full provenance.
- **Connected Path Traced (3 hops)**:
  - Origin: `c2-node.example.org` (Domain)
  - Hop 1: `198.51.100.27` (IPv4)
  - Hop 2: `9157f19e92e61f71015b6684593c6e4d` (MD5)
  - Hop 3: `d746e64a018290f1a33ab8bdd6258584e3240244` (SHA-1)
- **Self-Path (0 hops)**: Displays informative message (`Origin and destination are the same node: 0 hops`).
- **Disconnected & Missing Nodes**: Handled gracefully with warning messages; no Python stack traces or exceptions shown in UI.

---

## 8. Daily Database Preservation & Integrity

The daily operations database (`data/intelgraph.db`) was protected throughout all testing:
- **Daily Database File**: `data/intelgraph.db`
  - File size: 282,624 bytes
  - Indicators: 26
  - Observations: 199
  - Relationships: 5
  - SQLite Integrity: `PRAGMA integrity_check` -> `[('ok',)]`
- **Online Backup Database**: `data/backups/intelgraph_online_backup.db`
  - File size: 282,624 bytes
  - SQLite Integrity: `PRAGMA integrity_check` -> `[('ok',)]`

---

## 9. Quality Gates Summary

| Quality Gate | Tool / Command | Result | Details |
| :--- | :--- | :---: | :--- |
| **Unit & Integration Tests** | `pytest -q` | **PASS** | 57 passed in 4.80s (10 test modules) |
| **Runtime Health Check** | `python run.py health` | **PASS** | Status: healthy, all dependencies satisfied |
| **Static Code Analysis** | `ruff check intelgraph app tests scripts run.py` | **PASS** | All checks passed (zero linter errors) |
| **Code Formatting** | `ruff format --check intelgraph app tests scripts run.py` | **PASS** | 66 files checked and properly formatted |
| **Static Type Checking** | `mypy intelgraph` | **PASS** | Success: no issues found in 26 source files |
| **Browser Acceptance** | `python scripts/verify_m9_4_1.py` | **PASS** | All 7 pages, STIX download & validation passed |

---

## 10. Screenshot & Artifact Index

All screenshots captured during M9.4.1 verification have been mirrored into `screenshots/m9_4_1/` and `screenshots/qa_final/`:

| Screenshot Filename | Description |
| :--- | :--- |
| `01_dashboard.png` | IntelGraph Dashboard showing 15 indicators (6 domains, 5 IPs, 4 hashes). |
| `02_indicator_lookup_c2_node.png` | Indicator Lookup detail showing multi-observation provenance for `c2-node.example.org`. |
| `03_relationship_graph_15_nodes_7_edges.png` | PyVis interactive graph showing 15 nodes and 7 edges across 4 relationship classes. |
| `04_graph_path_connected_3_hops.png` | Graph path analysis successfully tracing connected 3-hop path without tracebacks. |
| `05_sources_evidence_provenance.png` | Sources & Evidence table showing all 9 `SAMPLE-*` sources with reliability ratings. |
| `06_evidence_assessment_indicator_1.png` | Evidence Assessment initial state showing 4-pillar breakdown and recency for Indicator #1. |
| `07_evidence_assessment_indicator_2_updated.png` | Evidence Assessment dynamic update upon switching to `c2-node.example.org` (90/100, Very High). |
| `08_import_pre_validation_metrics.png` | Import Intelligence UI confirming blank default source override input. |
| `09_stix_bundle_generated.png` | Export STIX UI displaying generated 31-object bundle statistics. |
| `10_stix_download_validated.png` | Export STIX UI showing successful browser download and OASIS STIX 2.1 validation. |

---

## 11. Known Operational Constraints

1. **Standalone SQLite Storage**:
   The application uses an embedded SQLite database optimized with WAL mode and foreign key constraints. Suitable for single-analyst workbenches and local research environments.
2. **External Enrichment (AlienVault OTX)**:
   Optional external enrichment requires an `OTX_API_KEY`. When unconfigured, the application operates in fully self-contained offline mode without degrading functionality.
3. **Synthetic Demonstration Fixtures**:
   All manual QA fixtures are explicitly flagged with `x_intelgraph_synthetic: True` in STIX exports to prevent accidental ingestion into production SIEM/SOAR platforms.
4. **Scope Lock**:
   Credential exposure intelligence and leak monitoring remain locked out of scope for Milestone M9, preserving the focus on threat intelligence and IOC provenance.
