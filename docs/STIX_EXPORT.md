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
| **URL** | `[url:value = 'https://example.invalid/path']` | `indicator` |

---

## 2. STIX Indicator Properties

Each generated `indicator` object preserves:
- `id`: UUID formatted identifier `indicator--<uuid>`.
- `spec_version`: Explicitly set to `"2.1"`.
- `pattern`: Exact RFC-compliant observable pattern string.
- `pattern_type`: Set to `"stix"`.
- `pattern_version`: Set to `"2.1"`.
- `valid_from`: UTC timestamp matching the indicator's `first_seen`. If `first_seen` is undated, set to record ingestion creation time with explicit documentation in `description`.
- `confidence`: Populated only when an analyst or creator explicitly asserted a confidence value; IntelGraph's calculated evidence score is not silently mapped to the standard STIX confidence field.
- `x_intelgraph_evidence_score`: Dynamic evidence corroboration score (0–100), distinct from probability of maliciousness or compromise.
- `x_intelgraph_rating_tier` and `x_intelgraph_observation_count`: Preserve the platform's evidence rating tier and observation count.
- `x_intelgraph_synthetic`: Explicitly identifies synthetic records; synthetic records are excluded from public exports.
- `labels`: Merged classification tags (e.g., `["c2", "rfc2606"]`).
- `external_references`: Links back to reporting tickets, CVEs, or advisories.
- `created_by_ref`: References the STIX `identity` object representing the reporting sensor (`system`) or organization (`organization`).

---

## 3. Export Scope & Relationship Inclusion

- Public exports load the complete currently eligible public indicator corpus using the database's scoped count rather than a fixed 1,000-indicator UI limit.
- Authenticated exports use the same count-and-list scope for the current user plus public records.
- When an indicator type filter is selected, a relationship is included only when both endpoint indicators are present in the selected export set. The displayed relationship scope uses this same rule, so it matches the relationships eligible for serialization.
- Public exports exclude private, synthetic, revoked, and ineligible records through the database's public-corpus query path.
- AlienVault OTX enrichment is session-scoped, read-only context. OTX pulse content is not added to the public database or exported into STIX bundles.

## 4. STIX Relationship Representation

Explicit relationships in the IntelGraph intelligence graph are exported as `relationship` SDOs:
- `source_ref`: Resolves to the source `indicator--<uuid>`.
- `target_ref`: Resolves to the target `indicator--<uuid>`.
- `relationship_type`: Mapped to STIX relationship vocabulary (`resolves-to`, `drops`, `communicates-with`, `related-to`, `corroborates`).
- `description`: Preserves the available relationship evidence and its limitations.
- URLhaus `URL-uses-hostname` links are mapped to `related-to` with `x_intelgraph_association_class=DERIVED_METADATA`; their description explains that hostname extraction from a URL string does not prove DNS resolution or hosting.

---

## 5. Security & Export Safeguards

1. **Directory Traversal Protection**: Export filenames are strictly sanitized (`Path(name).name`, alphanumeric regex) and verified to resolve exclusively within the configured `data/exports/` directory.
2. **Automated Re-Parse Validation**:
   Prior to allowing analyst download or sharing, all generated bundles pass through the automated `STIXValidator`:
   - Re-parses JSON string via `stix2.parse(bundle_json, allow_custom=True)`.
   - Verifies top-level object is a valid `bundle` with spec version 2.1.
   - Checks every indicator pattern for proper syntax and bracket enclosure.
   - Validates referential integrity: ensures every `source_ref`, `target_ref`, and `created_by_ref` points to an existing object within the same bundle.
   - Reports total object count, breakdown by type, valid patterns, and broken references.
