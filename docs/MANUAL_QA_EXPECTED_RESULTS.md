# IntelGraph — Manual QA Expected Results Specification (M10.2)

> **Document**: `docs/MANUAL_QA_EXPECTED_RESULTS.md`  
> **Status**: Authoritative Test Oracles for Local QA Mode (`INTELGRAPH_ENV=qa`)  

This document provides exact expected numerical, visual, and behavioral data for every page in IntelGraph during manual testing in the isolated QA environment.

---

## 1. Global Navigation & Layout Expectations

- **Sidebar Top**: IntelGraph pentagon vector icon with brand title `Intel` + `Graph` (mint accent).
- **Public Explorer Section**: Contains **strictly six** radio buttons:
  1. `Home`
  2. `Threat Lookup`
  3. `Relationship Explorer`
  4. `Threat Intelligence`
  5. `Sources & Feeds`
  6. `Export STIX`
- **Sidebar Footer**: Displays amber status card:
  - Header: `● Local QA Environment`
  - Caption: `Isolated synthetic test fixtures loaded. Changes never affect genuine public intelligence.`
- **Main Area Top Banner**:
  - Text: `LOCAL QA ENVIRONMENT: Displaying synthetic demonstration fixtures from isolated QA database (intelgraph_qa.db). NOT genuine threat intelligence.`
  - Style: Amber outline with gold background tint.

---

## 2. Page 1: Home View

### Metric Cards Expected Values
| Card Title | Value | Subtitle | Badge | Badge Class |
| :--- | :--- | :--- | :--- | :--- |
| **abuse.ch ThreatFox** | `10 observables` | `Last update: ...` | `Available` | Mint (`ig-badge-active`) |
| **abuse.ch URLhaus** | `6 observables` | `Last update: ...` | `Available` | Mint (`ig-badge-active`) |
| **Public Threat Corpus** | `16` | `Verified public observables` | `Available` | Mint (`ig-badge-active`) |

### Interactive Search Form
- Query `c2-node.example.org` typed in search box:
  - Shows syntax detection: `Detected format: DOMAIN c2-node.example.org`.
  - Clicking **Investigate** routes to `Threat Lookup` with query pre-filled and result rendered.

---

## 3. Page 2: Threat Lookup View

### Query: `c2-node.example.org` (Multi-Source Corroborated Indicator)
- **Indicator Header**: `DOMAIN` | `ACTIVE (Seen 2d ago)` | `PUBLIC CORPUS` | `c2-node.example.org`
- **Summary Metrics**:
  - Evidence Rating: `~92 / 100` (Tier: Very High)
  - Observations: `3` (Across 2 sources: ThreatFox, AlienVault OTX)
  - Freshness: `Active` (Observed 2d ago)
  - First Seen: `~6 days ago`
- **4-Pillar Transparent Scoring**:
  - Source Reliability: `+31.5 / 35.0 pts` (90% reliability)
  - Multi-Source Corroboration: `+25.0 / 25.0 pts` (Corroborated across 2 sources)
  - Recency Decay: `+25.0 / 25.0 pts` (Observed within last 7 days)
  - Completeness: `+11.2 / 15.0 pts` (Provenance details provided)
- **Source Provenance Section**: 3 distinct observation cards:
  1. `abuse.ch ThreatFox (QA Simulation)` (2d ago, TLP:CLEAR)
  2. `abuse.ch ThreatFox (QA Simulation)` (6d ago, TLP:CLEAR)
  3. `AlienVault OTX (QA Simulation)` (3d ago, TLP:CLEAR)
- **Connected Infrastructure Section**:
  - `resolves-to` -> `192.0.2.41` (IPV4, Direct Evidence)
  - `hosted-on` <- `http://c2-node.example.org/beacon` (URL, Direct Evidence)
  - `communicates-with` <- `payload-stage.example.net` (DOMAIN, Analytical Hypothesis)

### Query: `203.0.113.88` (Stale Disconnected Indicator)
- **Indicator Header**: `IPV4` | `STALE (Seen 75d ago)` | `203.0.113.88`
- **Freshness**: Stale Observation (75d ago)
- **Observations**: 1 record from ThreatFox
- **Connected Infrastructure**: None (standalone node)

### Query: `clean-query.example.com` (Unindexed Observable)
- Displays Sky Blue notice card:
  - Header: `No Intelligence Found in Currently Indexed Sources`
  - Caveat: `Important Security Caveat: The absence of intelligence in currently indexed sources does not guarantee that this observable is benign or safe.`

### Query: `999.100.500.1` (Invalid RFC Syntax)
- Displays Red error card:
  - Header: `Invalid Indicator Format (RFC Validation Failed)`
  - Rationale: Octet values out of 0–255 bounds.

---

## 4. Page 3: Relationship Explorer View

### Graph Canvas
- **Height**: Exactly `680px`.
- **Node Count**: 16 nodes.
  - Domains: Sky Blue dots (`#38BDF8`)
  - IPv4: Electric Mint diamonds (`#00E5A3`)
  - IPv6: Indigo triangles (`#818CF8`)
  - URLs: Purple inverted triangles (`#C084FC`)
  - Hashes: Amber squares (`#E5A83B`)
- **Edge Count**: 7 edges.
  - Solid Mint (`DIRECT_EVIDENCE`): 5 edges
  - Solid Sky Blue (`CORROBORATED`): 1 edge
  - Dashed Amber (`ANALYTICAL_HYPOTHESIS`): 1 edge

### Structural Path Analysis Test
- **Origin**: `https://payload-stage.example.net/drop/setup.bin`
- **Destination**: `192.0.2.41`
- **Action**: Click "Trace Relational Path"
- **Expected Path Output**:
  - `Hop 1: https://payload-stage.example.net/drop/setup.bin (URL)`
    - `-> hosted-on [Direct Evidence] (95% confidence)`
  - `Hop 2: payload-stage.example.net (DOMAIN)`
    - `-> communicates-with [Analytical Hypothesis] (65% confidence)`
  - `Hop 3: c2-node.example.org (DOMAIN)`
    - `-> resolves-to [Direct Evidence] (92% confidence)`
  - `Hop 4: 192.0.2.41 (IPV4)`

---

## 5. Page 4: Threat Intelligence Synthesis View

### Summary Cards
- Total Public Indicators: `16`
- Domains: `4` (25.0%)
- IP Addresses: `6` (37.5%)
- File Hashes: `3` (18.8%)
- Temporal Lifecycle Aging:
  - Recently Observed: `8`
  - Aging Observations: `5`
  - Stale Observations: `3`

### Indexed Observables Table
- Shows 16 rows with columns: Type, Observable Value, Observations, Sources, Last Seen, Rating.

---

## 6. Page 5: Sources & Feeds View

### Provider Cards
- **abuse.ch ThreatFox**:
  - Availability Status: `Available`
  - Description: Domain, IP, and hash indicators associated with malware and botnets.
  - Attribution: abuse.ch ThreatFox
  - Observables Ingested: `10`
  - License: CC0 Public Domain
- **abuse.ch URLhaus**:
  - Availability Status: `Available`
  - Description: Malicious URLs used for malware distribution.
  - Attribution: abuse.ch URLhaus
  - Observables Ingested: `6`
  - License: CC0 Public Domain

---

## 7. Page 6: Export STIX View

### Bundle Generation
- Scope: `16 indicator(s) and 7 relationship(s)`
- Action: Click **Generate & Validate STIX 2.1 Bundle**
- Validation Result: `STIX 2.1 Bundle validation passed. Bundle ID: bundle--...`
- Metrics:
  - Total Objects: `>= 23`
  - Indicators: `16`
  - Relationships: `7`
  - Valid Patterns: `16`
- Download: `Download stix_bundle_...json` button functions cleanly in-memory.
