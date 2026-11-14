# M11 Public Corpus Count Reconciliation

**Snapshot date:** 2026-11-14  
**Scope:** Read-only reconciliation of the local public IntelGraph corpus  
**Database:** `data/intelgraph.db` (local path; no database file is committed)

## Verified public corpus counts

The reconciliation report supplied with the M11 verification recorded the following values from a single read-only database transaction snapshot:

| Measure | Count |
|---|---:|
| ThreatFox-attributed public indicators | 447 |
| URLhaus-attributed public indicators | 1,473 |
| Total unique public indicators | **1,920** |
| Synthetic QA fixtures excluded from public queries | 27 |
| Public indicators with missing/unexpected provider attribution | 0 |
| Revoked public indicators in the snapshot | 0 |

The provider-attributed counts reconcile to the public corpus: **447 + 1,473 = 1,920**. The report also identified three indicators with observations contributed by both feeds; those observations are aggregated under unified indicator entities rather than creating duplicate indicator records.

## Why the earlier ThreatFox dashboard showed 497

The former ThreatFox figure of 497 came from the historical `feed_sync_status.total_indicators_ingested` telemetry counter, not the current `indicators` table. The counter included a pre-existing checkpoint of 50 from an earlier mock ingestion and then accumulated 447 genuine new records:

`50 historical checkpoint + 447 current indexed records = 497 telemetry count`

The current provider cards use database-backed active indicator counts. Historical ingest telemetry remains separate and must not be presented as the current indexed corpus.

## Data integrity boundaries

- Public indicator queries require public, non-synthetic, active records and apply the public-corpus eligibility checks.
- The 27 synthetic QA fixtures remain quarantined and are excluded from the public corpus and public STIX exports.
- Provider attribution is present for the entire public corpus in the reported snapshot.
- Reconciliation was read-only: no indicators, observations, or relationships were modified, deleted, or re-ingested.

## Verification reported for this snapshot

The M11 local verification report supplied with the repository update recorded **187 pytest tests passed, 0 failed, 1 warning**, Ruff clean, and Playwright browser acceptance exit code 0 across the six public pages on `http://localhost:8504`.

These are snapshot-specific verification results, not a promise about future commits. GitHub Actions is configured to run the test suite on pushes and pull requests to `master` / `main`.
