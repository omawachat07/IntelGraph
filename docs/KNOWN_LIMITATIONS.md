# IntelGraph — Known Limitations & Architectural Boundaries

Honest transparency regarding current architectural boundaries, operational constraints, and future planned enhancements for IntelGraph.

---

## 1. Architectural Boundaries & Operational Scope

1. **Analytical Research Workbench Scope**:
   - IntelGraph is intentionally built as an individual threat intelligence and OSINT investigation workbench. It is not an enterprise Security Operations Center (SOC) platform, Security Information and Event Management (SIEM) system, digital forensics evidence locker, or automated endpoint detection and response (EDR) agent.

2. **Storage Backend & Concurrency**:
   - IntelGraph utilizes local SQLite 3 with Write-Ahead Logging (`WAL`). SQLite provides exceptional query speeds, zero-configuration portability, and atomic transaction guarantees for desktop investigations up to hundreds of thousands of indicators. Multi-tenant public hosting utilizes session-scoped databases to prevent cross-analyst interference, but enterprise teams requiring concurrent write-heavy multi-user collaboration would require client-server databases such as PostgreSQL.

3. **Graph Rendering Boundaries**:
   - Vis.js interactive physics rendering is optimized for investigation clusters up to 1,500 active nodes. Graphs exceeding this scale should use the built-in observable type and association class filters to isolate specific infrastructure clusters and prevent client-side WebGL/DOM performance degradation.

4. **Graph Traversal vs. Attack Chains**:
   - The graph engine's shortest-path analysis traces *structural recorded associations* in the intelligence repository. A discovered path does not constitute a proven adversary attack chain or automated attribution unless verified by direct, chronological telemetry across every individual hop.

5. **Passive & External Lookups**:
   - In accordance with cybersecurity safety principles, IntelGraph never performs automated or unmonitored DNS/HTTP lookups against untrusted indicators during feed ingestion. The AlienVault OTX adapter is strictly analyst-initiated, read-only, bounded (512 KB ceiling, 5s timeout), rate-limit aware, and cached in memory.

6. **Heuristic Confidence vs. Attribution**:
   - The 0–100 Confidence Score is an explainable heuristic measure of evidence sufficiency, multi-source corroboration, source reliability (Admiralty A–F), and observation recency. It must never be used as an automated blocking threshold or conflated with formal adversary attribution.

7. **Observation Freshness vs. Maliciousness**:
   - Indicator observation recency reflects when an observable was reported by a sensor or feed. It does not measure whether adversary infrastructure remains active or benign. Dormant domains or long-lived C2 servers can remain active threats regardless of observation aging.

---

## 2. Technical Roadmap & Planned Enhancements

1. **TAXII 2.1 Server & Client Integration**:
   - Provide native TAXII 2.1 API endpoints for automated threat intelligence push/pull subscriptions.

2. **Distributed Graph Backend**:
   - Optional Cypher query interface for Neo4j backends to support sub-second traversal over billions of edges.

3. **Advanced MITRE ATT&CK Mapping**:
   - Direct STIX 2.1 mapping to ATT&CK Enterprise technique IDs and attack patterns.

4. **Traffic Light Protocol (TLP) Enforcement**:
   - TLP:RED, TLP:AMBER+STRICT, TLP:AMBER, TLP:GREEN, and TLP:CLEAR tagging with role-based export filtering.
