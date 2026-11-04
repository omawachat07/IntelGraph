# IntelGraph — Walkthrough Analysis of Synthetic Campaign

This document presents a structured investigation walkthrough demonstrating how an analyst uses IntelGraph to dissect a simulated multi-stage intrusion campaign using the pre-packaged synthetic dataset.

---

## 1. Threat Scenario Overview

- **Campaign Codename**: Synthetic Cobalt-Strike Egress & Dropper Delivery
- **Primary C2 Endpoint**: `c2-listener.example.org`
- **Delivery Landing Page**: `malware-drop.example.com`
- **Dropped Payload**: `44d88612fea8a8f36de82e1278abb02f` (MD5) / `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` (SHA-256)
- **Resolved Egress IP**: `192.0.2.45` (TEST-NET-1)
- **Auxiliary Infrastructure**: `198.51.100.14` (TEST-NET-2)

---

## 2. Ingestion & Multi-Source Deduplication

When `data/samples/threat_intel_sample.json` is imported:
- The domain `c2-listener.example.org` appears twice in the feed:
  1. Observation 1: Reported by **CERT-National** (`INC-2026-8812`, Reliability A / 0.95) on `2026-10-28`.
  2. Observation 2: Reported by **OSINT-HoneyNet** (`FEED-HONEY-04`, Reliability B / 0.80) on `2026-10-30`.
- **Deduplication Result**: IntelGraph collapses this into a single canonical indicator record with `observation_count = 2`, `first_seen = 2026-10-28`, and `last_seen = 2026-10-30`. Neither source reference nor context string was lost.

---

## 3. Confidence Assessment & Explainability

Inspecting `c2-listener.example.org` in the **Intelligence Assessment** view:
- **Source Reliability (35% weight)**: Max reliability 0.95, Average 0.88 -> Points awarded: **+32.6 / 35.0**.
- **Source Corroboration (25% weight)**: Corroborated across 2 distinct sources (CERT-National and OSINT-HoneyNet) -> Points awarded: **+18.8 / 25.0**.
- **Observation Recency (25% weight)**: Observed within active operational window ($\le 7$ days) -> Points awarded: **+25.0 / 25.0**.
- **Evidence Completeness (15% weight)**: Valid references, forensic notes, and tags present -> Points awarded: **+15.0 / 15.0**.
- **Total Confidence Score**: **91.4 / 100 (Very High)**.
- **Aging Status**: **Active (1 day ago)**. Operational guidance: Priority candidate for perimeter blocking and telemetry hunting.

---

## 4. Graph Correlation & Path Discovery

Navigating to the **Intelligence Graph**:
1. `malware-drop.example.com` (Domain) has two outgoing `drops-file` edges to hashes `44d88612...` and `275a021b...` with direct evidence from honeypot capture.
2. The payload hash `44d88612...` has an outgoing `communicates-with` edge to `c2-listener.example.org` extracted from reverse-engineered binary configuration.
3. The C2 domain `c2-listener.example.org` has a `resolves-to` edge to IPv4 `192.0.2.45` observed via DNS resolution.
4. **Shortest Path Trace**: Tracing between `malware-drop.example.com` and `192.0.2.45` discovers the complete 3-hop attack lifecycle:
   ```text
   malware-drop.example.com ➔ [drops-file] ➔ 44d88612fea8a8f36de82e1278abb02f ➔ [communicates-with] ➔ c2-listener.example.org ➔ [resolves-to] ➔ 192.0.2.45
   ```

---

## 5. Standards-Compliant STIX 2.1 Export

In **STIX Export Center**:
- The entire campaign is bundled into an OASIS STIX 2.1 JSON file.
- Indicators are converted into valid observable pattern expressions (`[domain-name:value = 'c2-listener.example.org']`, `[ipv4-addr:value = '192.0.2.45']`, etc.).
- Explicit relationships connect the STIX objects.
- `STIXValidator` confirms: 100% valid patterns, zero broken references, complete provenance preserved.
