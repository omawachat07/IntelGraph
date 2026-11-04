# IntelGraph — Known Limitations & Future Roadmap

Honest transparency regarding current MVP architecture boundaries, technical constraints, and future planned enhancements.

---

## 1. Known MVP Limitations

1. **Storage Backend**:
   - IntelGraph currently utilizes local SQLite 3 with Write-Ahead Logging (`WAL`). While fast, highly portable, and zero-configuration for local analyst investigations (handling tens of thousands of indicators easily), enterprise deployments with millions of high-throughput streaming events will benefit from PostgreSQL or a dedicated graph database (Neo4j / Memgraph).
2. **Dynamic In-Browser Network Layouts**:
   - PyVis generates interactive Vis.js networks via client-side physics. Graphs with $> 2,000$ simultaneous active nodes may experience physics stabilization lag in older browsers. The UI includes subgraph filtering to mitigate this.
3. **Passive DNS & Sandbox Integrations**:
   - In accordance with cybersecurity safety guidelines, IntelGraph does NOT initiate live uncontrolled HTTP requests or DNS lookups against real malicious infrastructure. Graph correlations rely strictly on ingested evidence and explicit observations. Live enrichment sidecars (e.g. VirusTotal, Shodan, AlienVault OTX) require user API keys and sandboxed workers.
4. **Admiralty Scale Granularity**:
   - Source reliability currently supports Admiralty grades A through F mapped to numeric weights ($0.10 - 0.95$). While effective, it does not dynamically adjust based on individual feed historical false-positive rates over multi-year periods.

---

## 2. Future Architectural Roadmap

1. **TAXII 2.1 Server & Client Integration**:
   - Provide a native TAXII 2.1 API endpoint for automated threat intelligence push/pull subscriptions.
2. **Distributed Graph Backend**:
   - Optional Cypher query interface for Neo4j backends to support sub-second traversal over billions of edges.
3. **Automated Threat Actor / Campaign Attribution Engine**:
   - Advanced clustering models leveraging MITRE ATT&CK enterprise technique tags to group disparate indicators into cohesive threat actor profiles.
4. **Role-Based Access Control (RBAC) & TLP Markings**:
   - Traffic Light Protocol (TLP:RED, TLP:AMBER, TLP:GREEN, TLP:CLEAR) enforcement with analyst compartmentalization.
