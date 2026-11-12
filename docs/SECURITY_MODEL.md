# IntelGraph — Security Architecture & Threat Model (SECURITY_MODEL.md)

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M10  
**Status**: Authoritative Security Architecture Specification  

---

## 1. Security Architecture Principles

IntelGraph operates under strict security boundaries designed for public threat intelligence exploration and private user data isolation:

1. **Fail-Closed Isolation**: If hosted tenant or session isolation cannot be established, the system raises an explicit `DatabaseIsolationError` and terminates the request. It **never** falls back to the shared local database.
2. **Explicit Public/Private Data Domains**:
   - `Public Intelligence`: Sourced from CC0 public feeds (ThreatFox, URLhaus). Accessible anonymously without authentication. Stored with `is_public = 1, owner_id = NULL`.
   - `Private Intelligence`: User-uploaded indicators and saved watchlists. Stored with `is_public = 0, owner_id = '<user_uuid>'`. Inaccessible to anonymous search or other users.
3. **No Automatic Ingestion of Search Queries**: Queries typed into the search bar are evaluated read-only. Unauthenticated visitor queries are never persisted to the threat database or transmitted to third parties.
4. **Input Sanitization & RFC Enforcement**:
   - Indicator strings are normalized against RFC 1035 (domains), RFC 791 (IPv4), RFC 4291 (IPv6), and hexadecimal digests (MD5, SHA-1, SHA-256).
   - Graph tooltips and HTML labels are strictly escaped via `html.escape()` to prevent Cross-Site Scripting (XSS).
5. **Bounded Resource Utilization**:
   - File uploads capped at 10 MB per batch.
   - External enrichment calls bounded to 5-second timeouts and 512 KB response ceilings.
   - REST API endpoints enforce pagination limits (max 500 items per request).

---

## 2. Threat Modeling & Mitigation Matrix (STRIDE)

| Threat Category | Specific Attack Vector | IntelGraph Mitigation Standard | Verification Status |
| :--- | :--- | :--- | :---: |
| **Spoofing** | Attacker impersonates legitimate user to view private imports. | Bearer token authentication required on all `/api/v1/private/` routes. | **VERIFIED** |
| **Tampering** | Malformed CSV/JSON upload injects SQL or corrupts timestamps. | Parameterized SQLite queries exclusively; strict Pydantic v2 schema validation. | **VERIFIED** |
| **Repudiation** | Denying feed origin or falsifying independent corroboration. | Verbatim source provenance tracking; source reference and observation timestamps preserved. | **VERIFIED** |
| **Information Disclosure** | Public search reveals private user indicators or incident notes. | Database queries enforce `WHERE is_public = 1` for public lookups. Private indicators have `is_public = 0`. | **VERIFIED** |
| **Information Disclosure** | Hosted session error causes fallback to shared database. | `get_active_db_manager()` fails closed with `DatabaseIsolationError`. Broad fallback removed. | **VERIFIED** |
| **Denial of Service** | Oversized threat payload or infinite graph recursion. | 512 KB payload bounds on external APIs; NetworkX bounded path analysis with cycle detection. | **VERIFIED** |
| **Elevation of Privilege** | Unauthenticated visitor executes feed synchronization. | Administrative sync commands restricted to CLI worker or container scheduler. | **VERIFIED** |

---

## 3. Secret Management & Credential Safety

- **No Hardcoded Secrets**: Zero API keys or tokens are stored in the git repository.
- **Credential Storage**: External provider keys (e.g. `INTELGRAPH_OTX_API_KEY`) are read from environment variables or `.env`.
- **Zero Secret Logging**: API keys and tokens are stripped from all stdout/stderr logs and error diagnostics.
