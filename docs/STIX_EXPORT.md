# IntelGraph — STIX 2.1 Standards-Based Threat Intelligence Export

IntelGraph provides native export capabilities conforming strictly to the **OASIS STIX 2.1 Standard** (Structured Threat Information Expression) using the official `stix2` Python library.

---

## 1. Supported STIX 2.1 Mappings

IntelGraph indicators are mapped into standard STIX 2.1 Domain Objects (SDOs) using formal pattern expressions:

| IntelGraph Type | STIX 2.1 Pattern Expression | STIX Object Type |
|---|---|---|
| **Domain** | `[domain-name:value = 'example.com']` | `indicator` |
| **IPv4** | `[ipv4-addr:value = '192.0.2.1']` | `indicator` |
| **IPv6** | `[ipv6-addr:value = '2001:db8::1']` | `indicator` |
| **MD5** | `[file:hashes.'MD5' = '44d88612fea8a8f36de82e1278abb02f']` | `indicator` |
| **SHA-1** | `[file:hashes.'SHA-1' = '3395856ce81f2b7382dee72602f798b642f14140']` | `indicator` |
| **SHA-256** | `[file:hashes.'SHA-256' = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f']` | `indicator` |

---

## 2. STIX Indicator Properties

Each generated `indicator` object preserves:
- `id`: UUID formatted identifier `indicator--<uuid>`.
- `spec_version`: Explicitly set to `"2.1"`.
- `pattern`: Exact RFC-compliant observable pattern string.
- `pattern_type`: Set to `"stix"`.
- `pattern_version`: Set to `"2.1"`.
- `valid_from`: UTC timestamp matching the indicator's `first_seen`. If `first_seen` is undated, set to record ingestion creation time with explicit documentation in `description`.
- `confidence`: Heuristic score integer ($0 - 100$). The description explicitly documents: *"Confidence derived from IntelGraph heuristic assessment; represents evidence consistency and corroboration, not verified adversary attribution."*
- `labels`: Merged classification tags (e.g., `["c2", "rfc2606"]`).
- `external_references`: Links back to reporting tickets, CVEs, or advisories.
- `created_by_ref`: References the STIX `identity` object representing the reporting sensor (`system`) or organization (`organization`).

---

## 3. STIX Relationship Representation

Explicit relationships in the IntelGraph intelligence graph are exported as `relationship` SDOs:
- `source_ref`: Resolves to the source `indicator--<uuid>`.
- `target_ref`: Resolves to the target `indicator--<uuid>`.
- `relationship_type`: Mapped to standard STIX vocabularies (`resolves-to`, `drops`, `communicates-with`, `related-to`, `corroborates`).
- `description`: Contains the explicit forensic evidence string justifying the link.

---

## 4. Security & Export Safeguards

1. **Directory Traversal Protection**: Export filenames are strictly sanitized (`Path(name).name`, alphanumeric regex) and verified to resolve exclusively within the configured `data/exports/` directory.
2. **Automated Re-Parse Validation**:
   Prior to allowing analyst download or sharing, all generated bundles pass through the automated `STIXValidator`:
   - Re-parses JSON string via `stix2.parse(bundle_json, allow_custom=True)`.
   - Verifies top-level object is a valid `bundle` with spec version 2.1.
   - Checks every indicator pattern for proper syntax and bracket enclosure.
   - Validates referential integrity: ensures every `source_ref`, `target_ref`, and `created_by_ref` points to an existing object within the same bundle.
   - Reports total object count, breakdown by type, valid patterns, and broken references.
