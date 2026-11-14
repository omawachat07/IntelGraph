# IntelGraph — Security Architecture & Threat Model (SECURITY_MODEL.md)

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M11 — Public Threat Intelligence & Infrastructure Explorer  
**Status**: Authoritative Security Architecture Specification  

---

## 1. Security Architecture Principles

IntelGraph operates under strict security boundaries designed for public threat intelligence exploration and private analyst data isolation:

1. **Fail-Closed Shared Database Architecture**:
   - In `hosted` mode, an authoritative shared PostgreSQL database configured via `DATABASE_URL` is mandatory.
   - If `DATABASE_URL` is missing, unconfigured, or unreachable, `get_active_db_manager()` raises an immediate `DatabaseIsolationError` and fails closed.
   - Per-session SQLite database files (`session_*.db`) are strictly eliminated.
   - In `local` mode, local SQLite (`data/intelgraph.db`) or configured `DATABASE_URL` is supported.

2. **Cryptographic OIDC Authentication**:
   - Unauthenticated visitors browse public threat intelligence anonymously without accounts or login prompts.
   - When OIDC is not configured (`INTELGRAPH_AUTH_ENABLED=False`), all authentication UI (buttons, forms, popovers) is completely hidden.
   - When OIDC is enabled, tokens must be genuine cryptographically signed JWTs conforming to RFC 7519 with valid `iss`, `sub`, `aud`, and `exp` claims validated via PyJWT.
   - Length-based, mock, or arbitrary Bearer tokens (e.g. `len(token) > 10`) are strictly rejected with HTTP 401.

3. **Public Corpus Eligibility & Data Classification**:
   - The public intelligence corpus contains strictly verified, legally redistributable threat data from authorized upstream providers (abuse.ch ThreatFox, abuse.ch URLhaus).
   - Authoritative screening (`intelgraph/indicators/eligibility.py`) strictly excludes:
     - RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`) documentation IPs.
     - RFC 2606 and RFC 6761 reserved domain suffixes (`.example`, `.example.com`, `.invalid`, `.localhost`, `.test`, `.corp`, `.local`).
     - RFC 1918 private subnets and RFC 6598 carrier-grade NAT space.
     - Manual QA test packs, sample fixtures, and internal test tags.
   - All legacy test fixtures have been quarantined (`is_public = 0, is_synthetic = 1, revocation_status = 'quarantined:test_data'`).

4. **Corpus Write Protection (No Anonymous Contributions)**:
   - Anonymous visitors cannot commit records to the public database.
   - Web import UI and REST endpoints require authenticated analyst sessions with OIDC tokens, and only permit writing to private workspace scopes (`is_public = 0`).

5. **No Automatic Ingestion of Search Queries**:
   - Ordinary local corpus lookups are read-only and do not persist the search string.
   - Only when the visitor explicitly requests OTX community enrichment is the target observable sent to AlienVault OTX for an on-demand lookup.
   - OTX pulse results remain session-scoped, are not ingested into the public corpus, and are excluded from STIX exports.

6. **Input Sanitization & Output Encoding**:
   - Observable strings are normalized against RFC standards.
   - Graph tooltips and HTML labels are escaped via `html.escape()` to prevent Cross-Site Scripting (XSS).
   - Network visualizer enforces bounded force-atlas repulsion (`gravitationalConstant: -140`, `springLength: 200`) and canvas auto-fit.

---

## 2. Threat Modeling & Mitigation Matrix (STRIDE)

| Threat Category | Specific Attack Vector | IntelGraph M10.1 Mitigation Standard | Status |
| :--- | :--- | :--- | :---: |
| **Spoofing** | Attacker sends arbitrary Bearer token or username to access private data. | Real PyJWT cryptographic OIDC signature, issuer, audience, and expiration verification. Dummy tokens strictly rejected. | **VERIFIED** |
| **Tampering** | Visitor submits synthetic or malicious indicators to poison public corpus. | Anonymous writes strictly prohibited; public ingestion restricted to verified feed collectors; RFC eligibility screening. | **VERIFIED** |
| **Repudiation** | Denying feed provenance or altering observation timestamps. | Verbatim source timestamps, Admiralty reliability ratings, and immutable observation provenance retained. | **VERIFIED** |
| **Information Disclosure** | Public search exposes private incident notes or quarantined test fixtures. | SQL queries strictly enforce `is_public = 1 AND is_synthetic = 0 AND (revocation_status = 'active' OR revocation_status IS NULL)`. | **VERIFIED** |
| **Information Disclosure** | Hosted mode session collision or isolation bypass. | Elimination of per-session SQLite; shared PostgreSQL with fail-closed `DatabaseIsolationError`. | **VERIFIED** |
| **Denial of Service** | Upstream feed failure, rate limits (HTTP 429), or infinite graph cycles. | ThreatFox/URLhaus collectors handle 401, 429, timeouts, and JSON errors; daemon worker implements exponential backoff. | **VERIFIED** |
| **Elevation of Privilege** | Unauthenticated visitor executes background synchronization. | Feed sync restricted to dedicated background worker daemon (`python run.py worker`). | **VERIFIED** |

---

## 3. Secret Management & Credential Safety

- **No Hardcoded Secrets**: Zero credentials, tokens, or private keys exist in version control.
- **Provider API Keys**: One shared abuse.ch Auth-Key is configured via `INTELGRAPH_ABUSECH_API_KEY` for both ThreatFox and URLhaus. Legacy provider-specific aliases remain supported. OTX uses `INTELGRAPH_OTX_API_KEY` for explicit, read-only enrichment.
- **ThreatFox Header**: Configured with `Auth-Key: <key>` header (correct abuse.ch specification).
- **Zero Secret Exposure**: Passwords and API keys are masked in diagnostics and excluded from logs.
