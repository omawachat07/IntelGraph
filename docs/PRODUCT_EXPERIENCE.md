# IntelGraph — Product Experience & Investigative Workflows

**Product Name**: IntelGraph  
**Subtitle**: Threat Intelligence & Infrastructure Explorer  
**Audience**: Security Researchers, IT Administrators, Developers, Threat Intelligence Analysts, SOC Teams, Cybersecurity Learners  
**Design Standard**: Dark Graphite Research Workbench (`DESIGN.md`)  
**Status**: Milestone M9.3 Public Product Edition  

---

## 1. Product Mission & Philosophy

IntelGraph is an independent, forensic-grade Threat Intelligence & Infrastructure Explorer designed to analyze, corroborate, and visualize cyber threat indicators without the overhead, noise, or vendor-lock of massive enterprise SIEM/SOC platforms.

### Core Distinctions
- **Forensic Truth over Probability**: IntelGraph scores **evidence confidence** (source reliability, corroboration count, observation aging, and verification completeness)—not "malware risk score" or "probability of breach".
- **Transparent Provenance**: Every indicator is directly anchored to its underlying observations, source reporting organization, Admiralty evaluation rating, and raw ingestion artifacts.
- **Explainable Observation Aging**: Indicators degrade gracefully according to exponential recency decay, distinguishing actively observed threats from historic infrastructure.
- **Local-First & Air-Gapped Capable**: Operates with a robust, zero-telemetry local SQLite storage foundation (`data/intelgraph.db`) with zero unsolicited external callouts.

---

## 2. Target Personas & Use Cases

| Persona | Primary Goal in IntelGraph | Typical Workflow |
| :--- | :--- | :--- |
| **SOC Tier 1/2 Analyst** | Fast indicator triage during alert investigation. | Search observable via **Indicator Lookup**, check defanged copy values, verify first/last seen recency, and assess source corroboration. |
| **Threat Intelligence Analyst** | Pivot through infrastructure and discover campaign overlap. | Map campaign infrastructure in **Relationship Graph**, analyze shortest paths, and export standardized **STIX 2.1** bundles for sharing. |
| **Incident Responder** | Verify whether suspected infrastructure is known malicious or corroborated. | Inspect **Sources & Evidence**, evaluate source reliability codes (Admiralty A–F), and track multi-vendor reporting overlap. |
| **IT & Network Administrator** | Triage IP addresses and domains before firewall or DNS sinkhole blocklisting. | Review **Evidence Assessment** breakdown to avoid false-positive blocking of shared CDNs or multi-tenant IP spaces. |
| **Cybersecurity Learner / Student** | Understand the mechanics of OSINT, IOC normalization, and intelligence graph topology. | Ingest structured CSV/JSON feeds via **Import Intelligence**, explore graph topology, and inspect STIX 2.1 schema validation rules. |

---

## 3. End-to-End Investigative Workflows

### Workflow 1: Ingesting Threat Feeds (`Import Intelligence`)
1. **Drag-and-Drop Ingestion**: Analysts upload raw threat intelligence feeds in CSV format (requiring an `indicator` column) or JSON format (array of objects).
2. **Automated RFC Normalization**: The ingestion engine immediately normalizes values:
   - Lowercases domains and hashes.
   - Refangs obfuscated observables (e.g., `hxxp[://]bad[.]com` &rarr; `http://bad.com`).
   - Validates IPv4 (RFC 791), IPv6 (RFC 4291), Domains (RFC 1035), MD5, SHA-1, and SHA-256 formats.
3. **Pre-Commit Validation Diagnostics**: Before saving to the database, the analyst reviews a validation breakdown:
   - Total Records Ingested.
   - Accepted records (passed validation).
   - Duplicate records (merged into existing indicators while preserving new source observations).
   - Rejected records (detailed table with line number, raw input, and exact rejection rationale).
4. **Provenance Attachment**: Analysts assign reporting source attribution (e.g., *CISA Advisory*, *Internal Threat Intel Feed*), stamping every accepted indicator with an unalterable forensic observation.
5. **Commit**: With one click, valid records are persisted atomically into the local SQLite database.

### Workflow 2: Indicator Lookup & Normalization (`Indicator Lookup`)
1. **Multi-Type Search**: Analysts can query by full or partial observable, or filter specifically by indicator type (`domain`, `ipv4`, `ipv6`, `url`, `md5`, `sha1`, `sha256`).
2. **Defanged Presentation & One-Click Copy**: Live values are presented in crisp monospace fonts with quick-action copy buttons to prevent accidental execution or browser DNS prefetching.
3. **Forensic Provenance Inspector**: Expanding an indicator details:
   - Normalized value and RFC format class.
   - First seen and last seen timestamps (with clear unassessed notices if timestamps are missing).
   - Overall observation count.
   - Complete historical observation timeline showing source names, references, and observation dates.
4. **Seamless Workspace Pivoting**: Direct cross-navigation buttons allow analysts to immediately inspect the indicator in the **Relationship Graph** or review its detailed 4-pillar score in **Evidence Assessment**.

### Workflow 3: Evidence-Backed Infrastructure Graphs (`Relationship Graph`)
1. **Interactive Topology**: Powered by NetworkX and interactive PyVis Canvas, visualizing complex infrastructure linkages (DNS resolution, reverse IP lookups, file delivery).
2. **Explicit Association Semantics**:
   - **Solid Mint (`#00E5A3`)**: Direct Infrastructure Link (e.g., A Record, hosting IP).
   - **Solid Sky Blue (`#38BDF8`)**: Corroborated Evidence Link (multi-source verified).
   - **Dashed Amber (`#F59E0B`)**: Hypothesis / Uncorroborated Association (single source, pending verification).
   - **Dotted Slate (`#656D84`)**: Legacy Link (>90 days without fresh observation).
3. **Graph Diagnostics & Path Finding**:
   - Summary of total nodes, edges, connected clusters, and graph density.
   - Node Inspector detailing degrees and direct neighbors.
   - **Shortest Path Analysis**: Discovers infrastructure hops connecting two observables (e.g., showing how a phishing domain connects to an exfiltration IP through a shared hosting server), accompanied by analyst caveats on correlation versus causality.

### Workflow 4: Source Reliability & Observation Registry (`Sources & Evidence`)
1. **Admiralty System Assessment**: Source reporting entities are organized according to NATO/Admiralty System standards:
   - **A**: Completely Reliable
   - **B**: Usually Reliable
   - **C**: Fairly Reliable
   - **D**: Not Usually Reliable
   - **E**: Unreliable
   - **F**: Reliability Cannot Be Judged
2. **Evidence Context Filtering**: Search through raw evidence descriptions and source citations across the intelligence corpus to identify campaign reporting overlap.

### Workflow 5: Multi-Pillar Confidence Scoring & Aging (`Evidence Assessment`)
1. **Confidence Score Deconstruction (0–100%)**:
   - **Pillar 1: Source Reliability** (0–35%): Base weight derived from Admiralty rating of reporting sources.
   - **Pillar 2: Multi-Source Corroboration** (0–25%): Boost granted when independent sources report the same observable.
   - **Pillar 3: Recency & Observation Aging** (0–25%): Exponential half-life decay based on days since the most recent observation.
   - **Pillar 4: Evidence Completeness** (0–15%): Bonus for rich contextual data (timestamps, references, tags, infrastructure links).
2. **Aging Lifecycle States**:
   - **Active (0–30 days)**: Actively observed threat infrastructure (`#00E5A3`).
   - **Aging (31–60 days)**: Decreased confidence, monitor for reactivation (`#38BDF8`).
   - **Stale (61–90 days)**: Legacy indicator, low operational confidence (`#F59E0B`).
   - **Historical (90+ days)**: Archived indicator, significant decay applied (`#656D84`).

### Workflow 6: OASIS STIX 2.1 Bundle Generation (`Export STIX`)
1. **Standardized Sharing**: Export intelligence in OASIS STIX 2.1 format for ingestion into external TIPs, SIEMs, or sharing with ISAC communities.
2. **Granular Export Scope**:
   - Filter by indicator type.
   - Include or exclude relationship edges.
   - Include or exclude source identity objects (`identity` SDOs).
3. **Automated Schema & Pattern Validation**: Each generated bundle undergoes automated validation checking for valid STIX patterns (e.g., `[domain-name:value = 'bad.com']`), mandatory UUIDv4 identifiers, and ISO-8601 UTC timestamps.
4. **Direct Download**: One-click download of sanitized JSON bundles and instant raw JSON inspection.

---

## 4. Privacy, Security & Architectural Guarantees

- **100% Local Storage**: All intelligence data resides in a local SQLite file (`data/intelgraph.db`) with WAL mode enabled.
- **Sanitized Outputs**: All user-facing strings and graph node labels are HTML-escaped to eliminate stored XSS risks from untrusted feed descriptions.
- **Zero Telemetry**: IntelGraph performs no external analytics, license checks, or tracking.
- **Defanged Visuals**: All potential attack strings and IP addresses in UI listings are defanged or displayed in non-clickable code blocks to ensure analyst safety.
