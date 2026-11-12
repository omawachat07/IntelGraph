# IntelGraph M10 — Public Threat Intelligence Provider Review & Policy

**Project**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Document**: Provider Licensing, API Endpoints, Rate Limits & Redistribution Policy  
**Date**: November 13, 2026  

---

## 1. Provider Evaluation Summary

To build a truthful, legally compliant public threat intelligence service, all candidate threat data feeds were evaluated against their official documentation, API specifications, and licensing terms.

| Provider | Official Documentation | Authentication | Licensing Terms | Redistribution Permitted? | Recommended Status |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **ThreatFox (abuse.ch)** | `https://threatfox.abuse.ch/api/` | Free / Optional `Auth-Key` | CC0 1.0 Universal (Public Domain) | **YES** | **APPROVED** (Automated Ingestion) |
| **URLhaus (abuse.ch)** | `https://urlhaus.abuse.ch/api/` | Free / Optional `Auth-Key` | CC0 1.0 Universal (Public Domain) | **YES** | **APPROVED** (Automated Ingestion) |
| **AlienVault OTX** | `https://otx.alienvault.com/api` | API Key Required (`X-OTX-API-KEY`) | AT&T Cybersecurity Terms of Use | **NO** (Bulk redistribution restricted) | **APPROVED FOR AD-HOC ENRICHMENT ONLY** |
| **MISP OSINT Feeds** | `https://www.misp-project.org/feeds/` | Open HTTP / TLP:WHITE | Varies by feed (CC-BY, BSD, CC0) | **CONDITIONAL** (Per-feed license required) | **PLANNED FOR VERIFIED TLP:WHITE FEEDS** |

---

## 2. In-Depth Provider Specifications

### 2.1 ThreatFox (abuse.ch)
- **Provider ID**: `threatfox`
- **Name**: abuse.ch ThreatFox
- **Description**: Free, community-driven platform to share indicators of compromise (IOCs) associated with malware.
- **Official API Endpoint**: `https://threatfox-api.abuse.ch/api/v1/`
- **Supported Queries**:
  - `{"query": "get_iocs", "days": 1}`: Retrieves newly published IOCs within the last 24 hours.
  - `{"query": "search_ioc", "search_term": "<ioc>"}`: Exact indicator lookup.
- **Supported Observables**: Domain names, IPv4:port, IPv6:port, URLs, MD5, SHA-1, SHA-256.
- **Update Interval**: Hourly incremental collection (or 6-hour baseline poll).
- **Rate Limit**: Maximum 4 requests per second.
- **Licensing & Redistribution**:
  - Published under **Creative Commons CC0 1.0 Universal** (Public Domain).
  - Explicitly permits commercial and non-commercial redistribution and aggregation.
- **Attribution Policy**:
  - Attribution requested: *"Threat intelligence data provided by abuse.ch ThreatFox under CC0 1.0 Universal."*
- **Expiration & Revocation**:
  - Feeds provide confidence levels (0–100) and malware aliases. Indicators marked as false positives or expired by the community are removed or updated during synchronization.

### 2.2 URLhaus (abuse.ch)
- **Provider ID**: `urlhaus`
- **Name**: abuse.ch URLhaus
- **Description**: Dedicated database of malicious websites being used for malware distribution.
- **Official API Endpoint**: `https://urlhaus-api.abuse.ch/v1/`
- **Supported Endpoints**:
  - `https://urlhaus-api.abuse.ch/v1/urls/recent/`: URLs added within the last 3 days (JSON format).
  - `https://urlhaus-api.abuse.ch/v1/payloads/recent/`: Recent malware payload hashes.
- **Supported Observables**: URLs, Domains, SHA-256 hashes.
- **Update Interval**: Hourly incremental collection.
- **Rate Limit**: Up to 60 requests per minute.
- **Licensing & Redistribution**:
  - Published under **Creative Commons CC0 1.0 Universal**.
  - Redistribution permitted in public products and STIX exports.
- **Attribution Policy**:
  - Attribution requested: *"Malware distribution URLs sourced from abuse.ch URLhaus under CC0 1.0 Universal."*

### 2.3 AlienVault OTX (Open Threat Exchange)
- **Provider ID**: `alienvault_otx`
- **Name**: AT&T AlienVault OTX
- **Description**: Open threat information sharing platform with crowd-sourced pulses and threat indicators.
- **Official API Endpoint**: `https://otx.alienvault.com/api/v1/indicators/`
- **Licensing & Redistribution**:
  - While OTX API access is free with a registered account, bulk republication and redistribution of entire OTX threat streams to third parties is restricted under AT&T OTX Terms of Service.
- **Architectural Policy**:
  - **No automated bulk ingestion into the public database**.
  - Available solely as an analyst-initiated, on-demand read-only enrichment query.
  - Query responses are cached locally in memory for 1 hour with a 512 KB response ceiling and zero credential logging.

---

## 3. Provider Registry Architecture (`intelgraph/providers/`)

To guarantee transparency and maintain strict licensing compliance, IntelGraph enforces an explicit `ProviderRegistry` data structure in code:

```python
class ProviderMetadata(BaseModel):
    provider_id: str
    name: str
    description: str
    doc_url: str
    auth_type: Literal["none", "api_key", "bearer_token"]
    enabled: bool = False
    redistribution_permitted: bool = False
    commercial_permitted: bool = False
    update_interval_hours: int = 6
    rate_limit_per_min: int = 60
    attribution_text: str
    last_successful_sync: datetime | None = None
    next_scheduled_sync: datetime | None = None
    active_indicators_count: int = 0
```

### Mandatory Ingestion Rules
1. **No Phantom Sources**: No provider will be displayed as a live source in the UI unless it is actively enabled and has successfully synchronized at least one batch.
2. **Deterministic Checkpointing**: Every feed poll records a synchronization timestamp checkpoint (`last_sync_timestamp`). Subsequent requests fetch only delta updates.
3. **Graceful Failure**: If a provider is unreachable, times out, or returns HTTP 429/500, previously ingested valid records are preserved, the incident is logged with backoff, and no synthetic placeholder data is generated.
