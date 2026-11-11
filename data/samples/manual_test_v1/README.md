# IntelGraph Manual Test Pack v1

This pack populates a separate local test database so you can manually inspect results across IntelGraph. It contains synthetic-only data and must not be represented as genuine threat intelligence.

## Recommended: create an isolated test database

Run from your existing `C:\IntelGraph` project root. Extract this ZIP directly into the repository root; it creates a separate `data\samples\manual_test_v1\` folder and does not overwrite the existing `manual_test` fixtures.

```powershell
.\.venv\Scripts\python.exe data\samples\manual_test_v1\load_demo_database.py --reset
$env:INTELGRAPH_DB_PATH = "$PWD\data\intelgraph_manual_test.db"
.\.venv\Scripts\python.exe run.py dashboard --host 127.0.0.1 --port 8502
```

Open `http://localhost:8502`. The loader creates only `data\intelgraph_manual_test.db`; it does not modify `data\intelgraph.db`. It marks the baseline indicators and graph relationships synthetic and verifies the counts.

## Walkthrough

1. Dashboard — inspect the populated metrics, freshness, source coverage, and recent observations.
2. Indicator Lookup — search `c2-node.example.org`; inspect its two observations.
3. Relationship Graph — inspect the seven edges and all four association styles.
4. Sources & Evidence — inspect `SAMPLE-*` sources and reliability ratings.
5. Evidence Assessment — compare recent, aging, stale and unrated examples.
6. Import Intelligence — use invalid/duplicate/CSV files only with a separate disposable database.
7. Export STIX — generate and download a STIX bundle from the demo database.

## Upload-form fixtures

- `baseline_indicators.json` and `.csv`: valid mixed-type feed, 17 raw rows, 15 unique IOCs, 2 duplicate rows.
- `duplicate_observations.json`: three repeated indicators.
- `invalid_indicators.json`: five intentionally malformed values; expected 0 accepted and 5 rejected.

On the current Import Intelligence page, leave **Reporting Source Attribution** blank to preserve per-record `source_name`. A non-empty value overrides every row's source. The upload form currently uses its normal user-import path, not a synthetic-data import mode. Therefore, do not upload fixtures to your daily database.

## Return to your normal database

Stop IntelGraph with Ctrl+C, then run:

```powershell
Remove-Item Env:INTELGRAPH_DB_PATH -ErrorAction SilentlyContinue
```

Restart with your normal local command. The demo database remains separate.

See `EXPECTED_RESULTS.md` for expected counts and interpretation.
