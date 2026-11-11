# Expected results — IntelGraph manual QA dataset

All records are synthetic. They are not real threat intelligence.

## Demo database loader

Run `load_demo_database.py --reset` against the dedicated test database.

Expected:
- 17 raw rows in the baseline JSON.
- 15 unique indicators after in-batch deduplication.
- 2 duplicate observations retained as provenance.
- 0 rejected baseline rows.
- 7 explicit graph relationships.
- All loaded indicators and relationships marked synthetic.
- `data/intelgraph.db` is not modified.

IOC mix: 6 domains, 3 IPv4, 2 IPv6, 4 hashes.

## Manual page checks

- Dashboard: 15 total indicators; domains 6; IP addresses 5; hashes 4.
- Indicator Lookup: `c2-node.example.org` has two observations.
- Relationship Graph: 15 nodes and 7 edges, including direct, corroborated-style, hypothesis, and legacy-unverified classes.
- Sources & Evidence: multiple `SAMPLE-*` reporting sources and reliability states A/B/D/F.
- Evidence Assessment: select recent, aging, stale, and unrated examples.
- STIX Export: generate and download a bundle from the loaded synthetic dataset.
- Import Intelligence: use the separate invalid, duplicate, and CSV fixtures in a disposable database.

Aging display uses the application's configured clock and thresholds. The fixture includes recent November 2026, aging October 2026, and stale August 2026 timestamps.

## Import fixtures

- `baseline_indicators.csv`: same 17 rows as the JSON smoke-test baseline.
- `duplicate_observations.json`: three rows that repeat known indicators.
- `invalid_indicators.json`: five intentionally malformed rows; expected 0 accepted and 5 rejected.

**Source attribution:** On the current import page, leave the Reporting Source Attribution field blank to preserve each row's `source_name`. A non-empty override applies to all imported rows.

The upload form currently uses the normal user-import path. Use the bundled loader for correctly classified synthetic data. For direct upload-form tests, use a throwaway database only; never upload fixtures into your daily database.

## Safe data conventions

- Domains use RFC documentation namespaces (`example.com`, `example.net`, `example.org`).
- IPv4 values use RFC 5737 TEST-NET ranges.
- IPv6 values use RFC 3849 `2001:db8::/32`.
- Hashes are generated from harmless placeholder strings, not malware samples.
- No credentials, personal data, live malicious infrastructure, or external URLs are included.
- Relationship descriptions explicitly identify themselves as synthetic.
