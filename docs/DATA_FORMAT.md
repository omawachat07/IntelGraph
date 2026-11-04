# IntelGraph — Data Formats & Ingestion Specification

IntelGraph supports importing threat intelligence through **CSV** and **JSON** formats. The ingestion engine automatically parses, defangs, normalizes, and validates incoming records.

---

## 1. Supported Indicator Types

| Type | Canonical Identifier | Validation Rule | Example |
|---|---|---|---|
| **Domain** | `domain` | RFC 1035/1123, max 253 chars, valid TLD, lowercase, stripped dots | `c2-listener.example.org` |
| **IPv4** | `ipv4` | RFC 791, 4 valid octets (0-255) via Python `ipaddress` | `192.0.2.45` |
| **IPv6** | `ipv6` | RFC 4291 valid 128-bit hex notation via `ipaddress` | `2001:db8:85a3::8a2e:370:7334` |
| **MD5** | `md5` | Exactly 32 hexadecimal characters (0-9, a-f) | `44d88612fea8a8f36de82e1278abb02f` |
| **SHA-1** | `sha1` | Exactly 40 hexadecimal characters (0-9, a-f) | `3395856ce81f2b7382dee72602f798b642f14140` |
| **SHA-256** | `sha256` | Exactly 64 hexadecimal characters (0-9, a-f) | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` |

---

## 2. JSON Ingestion Schema

The ingestion engine accepts either a root array of indicator objects or an envelope containing an `indicators`, `records`, or `items` key:

```json
{
  "feed_metadata": {
    "feed_name": "Commercial Threat Feed",
    "version": "1.0.0"
  },
  "indicators": [
    {
      "indicator": "c2-listener.example.org",
      "type": "domain",
      "source_name": "CERT-National",
      "source_ref": "INC-2026-8812",
      "source_reliability": "A",
      "observed_time": "2026-10-28T14:30:00Z",
      "evidence_description": "Verified C2 beacon endpoint observed during sandbox detonation",
      "tags": ["c2", "cobalt-strike"],
      "is_synthetic": true
    }
  ]
}
```

### JSON Field Reference:
- `indicator` (required): Raw string representation of the IOC. Defanged formats (`example[.]com`, `hxxp://`, `192[.]0[.]2[.]1`) are refanged automatically.
- `type` (optional): `domain`, `ipv4`, `ipv6`, `md5`, `sha1`, `sha256`. If omitted, the engine infers type automatically.
- `source_name` (optional): Originating entity (default: "Feed Ingestion").
- `source_ref` (optional): Ticket ID, CVE reference, or advisory URL.
- `source_reliability` (optional): Float (`0.0 - 1.0`), percentage (`0 - 100%`), or Admiralty Grade (`A` through `F`).
- `observed_time` (optional): ISO 8601 timestamp (default: current UTC).
- `evidence_description` (optional): Forensic context or observation note.
- `tags` (optional): Array of strings or comma-separated string.
- `is_synthetic` (optional): Boolean indicating synthetic documentation status.

---

## 3. CSV Ingestion Schema

CSV headers can use standard aliases (`indicator`, `ioc`, or `value`; `type` or `ioc_type`; `source` or `source_name`):

```csv
indicator,type,source_name,source_ref,source_reliability,observed_time,evidence_description,tags,is_synthetic
c2-listener.example.org,domain,CERT-National,INC-2026-8812,0.95,2026-10-28 14:30:00,Verified C2 beacon endpoint,c2;cobalt-strike,true
192.0.2.45,ipv4,Firewall-Telemetry,FW-LOG-9921,0.85,2026-10-29 18:22:00,Inbound egress connection destination,c2-ip;infrastructure,true
44d88612fea8a8f36de82e1278abb02f,md5,Sandbox-Automated,DETONATION-882,0.95,2026-10-27 10:15:00,MD5 checksum of secondary stage beacon loader,loader;malware-hash,true
```

---

## 4. Rejection Policy & Rejection Diagnostics

Records failing any of the following constraints are rejected safely without crashing the batch:
1. Empty or missing indicator string.
2. Malformed IP address (e.g. `999.999.999.999` or non-routable syntax).
3. Malformed domain (e.g. missing TLD, label $> 63$ characters, leading/trailing hyphens).
4. Malformed hash (lengths other than 32, 40, or 64 characters, or non-hexadecimal characters).
5. Mismatched type and observable value (e.g. type `md5` provided for a 64-character SHA-256 hash).

All rejected records are surfaced in the **Rejected Records Diagnostics** table with line numbers and explicit rejection rationales.
