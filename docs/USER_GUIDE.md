# IntelGraph — Threat Intelligence Analyst User Guide

Welcome to the **IntelGraph Analyst User Guide**. This document walks an investigator through investigating suspicious activity, exploring relational graphs, assessing confidence scores, and exporting intelligence.

---

## 1. Navigating the Analyst Workbench

The IntelGraph workspace features a floating dark glassmorphic navigation sidebar with 7 dedicated investigation views:

1. **📊 Overview**: Executive metrics, distribution of indicator types, freshness breakdown, source coverage, and recent batch imports.
2. **🔍 Indicator Explorer**: Multi-factor filtering and search with contextual slide-out drawers detailing forensic raw values, observation history, and connected infrastructure.
3. **🕸️ Intelligence Graph**: Interactive NetworkX/PyVis canvas mapping evidence-backed associations between Domains, IPs, and Hashes.
4. **📜 Source & Evidence**: Registry of reporting sources, Admiralty reliability ratings, and evidence context strings.
5. **🎯 Intelligence Assessment**: Deep-dive 4-pillar confidence scoring with exact mathematical factor breakdowns and operational guidance.
6. **📦 STIX Export Center**: Standard OASIS STIX 2.1 bundle generation with live pattern validation and JSON file downloads.
7. **📥 Data Import Center**: Drag-and-drop feed ingestion (CSV/JSON), pre-commit validation summaries, rejection diagnostics, and one-click synthetic data loading.

---

## 2. Ingesting Threat Intelligence Feeds

### Option A: Quick Demonstration Feed
1. Open the **Data Import Center** or click **🔄 Reset Synthetic Data** in the sidebar.
2. Click **📥 Load Synthetic Threat Dataset**.
3. 15 realistic synthetic records (RFC documentation domains and IPs, test hashes) are ingested, normalized, scored, and correlated immediately.

### Option B: Custom File Upload
1. Navigate to **Data Import Center**.
2. Drag and drop your `.csv` or `.json` threat feed into the uploader.
3. Review the **Pre-Ingestion Validation Summary**:
   - Total records
   - Accepted indicators
   - Duplicate indicators (merged with preserved provenance)
   - Rejected malformed records (with line numbers and explicit reasons)
4. Click **💾 Commit Accepted Indicators to Intelligence Database**.

---

## 3. Investigating an Indicator in Explorer

1. Navigate to **Indicator Explorer**.
2. Enter an indicator or tag in the **Global Search** bar.
3. Apply filters:
   - **IOC Type**: Domain, IPv4, IPv6, MD5, SHA-1, SHA-256.
   - **Freshness**: Active ($\le 14$ days), Aging ($15 - 60$ days), Stale ($> 60$ days).
   - **Min Confidence**: Slider from 0 to 100.
4. Select an indicator from the left list. The **Contextual Detail Drawer** displays:
   - Canonical normalized value and forensic raw input.
   - First-seen and last-seen observation boundaries.
   - Every individual observation card with source name, external reference, and Admiralty reliability grade.
   - Direct graph relationships linked to this indicator.

---

## 4. Exploring the Intelligence Relationship Graph

1. Navigate to **Intelligence Graph**.
2. The PyVis canvas renders connected threat infrastructure:
   - **Domains**: Sky Blue nodes
   - **IPv4**: Amber diamond nodes
   - **IPv6**: Pink triangle nodes
   - **File Hashes**: Purple square nodes
   - **Direct Evidence Edges**: Solid green arrows
   - **Analytical Hypotheses**: Dashed neutral arrows
3. **Filter Nodes**: Toggle observable types or relationship types to isolate specific infrastructure.
4. **Inspect Node**: Select an indicator in the **Node Evidence Inspector** to review incoming and outgoing evidence edges.
5. **Shortest Path Analysis**: Select an Origin Indicator and a Destination Indicator, then click **Trace Relationship Path** to uncover the chain of infrastructure linking them across hops.

---

## 5. Reviewing Explainable Confidence Assessments

1. Navigate to **Intelligence Assessment**.
2. Select any indicator.
3. Review the **4 Scoring Pillars**:
   - **Source Reliability** (35%): Evaluated from reporting entities' historical accuracy.
   - **Source Corroboration** (25%): Points awarded for independent corroboration across distinct sources.
   - **Observation Recency** (25%): Exponential/linear decay based on days elapsed since last sighting.
   - **Evidence Completeness** (15%): Presence of external references, forensic notes, and tags.
4. Read the **Operational Guidance**: Recommends appropriate action (e.g. perimeter blocklist vs. retrospective threat hunting) based on freshness.

---

## 6. Exporting Valid STIX 2.1 Intelligence

1. Navigate to **STIX Export Center**.
2. Select indicator types to export, or choose "All Types".
3. Check **Include Graph Relationships** and **Include Source Identities**.
4. Click **🚀 Generate & Validate STIX 2.1 Bundle**.
5. The platform generates the bundle and runs the automated `STIXValidator`.
6. Review the validation summary (verifying 100% valid STIX patterns and zero broken references).
7. Click **⬇️ Download [filename].json** to export the standardized bundle for ingestion into SIEMs, SOARs, or TIPs (OpenCTI, MISP).
