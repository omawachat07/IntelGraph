# IntelGraph Manual Test Data Suite

This directory contains standalone, non-destructive test fixtures for evaluating IntelGraph's ingestion, normalization, relationship correlation, scoring explainability, and STIX 2.1 compliance.

All indicators strictly use reserved RFC test documentation ranges to ensure safe offline evaluation without contacting or referencing active external threat infrastructure.

---

## 1. Standards and Test Ranges Used

| Standard | Scope | Example Observables |
|---|---|---|
| **RFC 2606** | Reserved Top-Level & Second-Level Domains | `c2-beacon.example.com`, `phish-portal.example.org`, `exfil-drop.example.net` |
| **RFC 5737** | Reserved IPv4 Address Blocks for Documentation | `192.0.2.10` (TEST-NET-1), `198.51.100.25` (TEST-NET-2), `203.0.113.88` (TEST-NET-3) |
| **RFC 3849** | Reserved IPv6 Address Block for Documentation | `2001:db8::dead:beef`, `2001:db8:85a3::8a2e:370:7334` |
| **Standard Test Hashes** | Cryptographic Hashes with Synthetic Label | MD5 `44d88612fea8a8f36de82e1278abb02f`, SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` |

---

## 2. Fixture Manifest

| File | Format | Purpose | Key Verification Scenarios |
|---|---|---|---|
| `indicators.json` | JSON Array | Baseline multi-type indicator feed | Standard ingestion, RFC normalization, type auto-detection, tag extraction. |
| `indicators.csv` | CSV | Tabular threat feed ingestion | CSV column parsing, source attribution override, defanged indicator normalization. |
| `duplicate_indicators.json` | JSON Array | Cross-feed deduplication & corroboration | Multi-source observation merging, corroboration score boost, timeline preservation. |
| `malformed_indicators.json` | JSON Array | Syntax validation & error rejection | Invalid octets (999.999.999.999), invalid domain characters, truncated hashes. |
| `relationships.json` | JSON Array | Explicit graph relationships | Direct evidence vs. analytical hypothesis edges, shortest path traversal. |
| `stix_valid_bundle.json` | STIX 2.1 JSON | OASIS STIX 2.1 valid bundle fixture | Parser verification, pattern validation, referential integrity check. |
| `stix_invalid_bundle.json` | STIX 2.1 JSON | Malformed bundle fixture | Validator error reporting, pattern syntax rejection, broken reference detection. |

---

## 3. Manual Testing Walkthrough

### Test 1: Baseline Feed Ingestion
1. Start IntelGraph (`python run.py app`).
2. Navigate to **Data Import Center**.
3. Upload `indicators.json`.
4. Verify the **Pre-Ingestion Validation Summary**:
   - Total Records: 7
   - Accepted: 7
   - Rejected: 0
5. Click **Commit Accepted Indicators to Intelligence Database**.
6. Navigate to **Overview** and confirm active indicator count matches.

### Test 2: Deduplication and Corroboration
1. Upload `duplicate_indicators.json` in **Data Import Center**.
2. Verify that existing records for `c2-beacon.example.com` and `192.0.2.10` are recognized as duplicates.
3. Commit the records.
4. Open **Indicator Explorer**, select `c2-beacon.example.com`, and verify:
   - Observation count increased to 2.
   - Both sources (`Boundary-Sensor-A` and `Threat-Feed-East`) are listed under Observation Records.
   - Corroboration score factor in **Intelligence Assessment** increased.

### Test 3: Rejection Diagnostics
1. Upload `malformed_indicators.json` in **Data Import Center**.
2. Verify:
   - Rejected: 5 records.
   - Diagnostics table displays clear rejection reasons: invalid IPv4 format, invalid domain characters, invalid hash length.
   - No invalid records are committed to SQLite.

### Test 4: STIX 2.1 Export and Round-Trip Validation
1. Navigate to **STIX Export Center**.
2. Click **Generate & Validate STIX 2.1 Bundle**.
3. Confirm validation passes with zero broken references.
4. Download the JSON bundle and inspect the schema compliance.
