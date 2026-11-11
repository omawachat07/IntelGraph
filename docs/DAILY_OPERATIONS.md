# IntelGraph — Daily Analyst Operations Guide

This operational manual documents standard daily procedures for analysts using **IntelGraph** as a threat intelligence and IOC relationship workbench.

---

## 1. Starting and Stopping the Workbench

### Starting IntelGraph Locally
To start IntelGraph on its standard port `8501`:

#### Via PowerShell Script:
```powershell
.\scripts\start_local.ps1
```

#### Via Command Line:
```bash
# Using virtual environment
.venv\Scripts\python run.py dashboard --port 8501

# Or with custom host/port:
.venv\Scripts\python run.py dashboard --host 127.0.0.1 --port 8501
```

Access the web interface at:
**`http://localhost:8501`**

### Verifying Service Health
To run pre-flight system diagnostics without starting the web UI:
```bash
.venv\Scripts\python run.py health
```
Expected output: `Status: healthy` across storage, database connectivity, and required forensic libraries (`networkx`, `stix2`, `streamlit`, `pyvis`, `pandas`).

### Stopping IntelGraph
To stop the application cleanly:

#### Via PowerShell Script:
```powershell
.\scripts\stop_local.ps1
```
*Note: The stop script specifically identifies IntelGraph processes and will never terminate unrelated processes or services running on other ports.*

#### Via Terminal:
Press `Ctrl+C` in the terminal where `run.py` was launched.

---

## 2. Intelligence Scope: Operational vs. Sample Test Data

IntelGraph maintains strict isolation between **Operational Intelligence** and **Synthetic Test Data** (RFC 5737 / RFC 2606 documentation fixtures):

- **Default Operational Mode**: On initial launch, the workbench defaults to showing verified operational intelligence only.
- **Scope Toggle**: Analysts can include sample test fixtures at any time by toggling **&ldquo;Include sample test data&rdquo;** in the sidebar.
- **Visual Callouts**: When sample data mode is active, an informative banner alerts the analyst:
  > *[Sample Data Mode Active] Displaying synthetic test fixtures (RFC 5737 / RFC 2606) for workbench demonstration.*

---

## 3. Daily Threat Intelligence Workflow

### Step 1: Ingesting Threat Intelligence Feeds
1. Navigate to **Data Import** via the sidebar.
2. Under **Ingest Threat Intelligence Feed**, upload a CSV or JSON file:
   - **CSV**: Must contain an `indicator` column. Optional columns: `type`, `source`, `source_ref`, `observed_time`, `description`.
   - **JSON**: An array of indicator objects or STIX 2.1 bundle.
3. Set the **Reporting Source Attribution** (e.g., `Internal CSIRT`, `CISA Advisory`, `AlienVault OTX`).
4. Review the **Pre-Ingestion Validation Summary**:
   - **Accepted**: Valid indicators passing RFC syntax rules.
   - **Duplicates**: Existing indicators updated with new observation provenance.
   - **Rejected**: Malformed strings (e.g. invalid IP ranges, private RFC 1918 IPs, invalid hashes).
5. Click **Commit Ingested Indicators** to persist records.

### Step 2: Dashboard Overview & Freshness Triage
1. Navigate to **Dashboard**.
2. Inspect top-level metrics:
   - Total indicators, domain infrastructure, IP routing assets, cryptographic payloads.
3. Review the **Observational Freshness Lifecycle**:
   - **Recently Observed (&le; 14 days)**: Active monitoring and hunting candidates.
   - **Aging Observation (15–60 days)**: Corroborate before operational blocking.
   - **Stale Observation (&gt; 60 days)**: Historical reference and retrospective correlation.
4. Review **Source Intelligence Coverage** to assess collection redundancy.

### Step 3: Indicator Exploration & Provenance Inspection
1. Navigate to **Indicator Explorer**.
2. Use the search bar to locate specific domains, IPs, or file hashes.
3. Filter by IOC Type (Domain, IPv4, IPv6, MD5, SHA1, SHA256) or Confidence Threshold.
4. Expand any indicator card to inspect:
   - Primary observable value with single-click clipboard copy.
   - Complete observation history with timestamp honesty.
   - Admiralty Source Reliability rating (`A` to `F`).
   - Corroborating sources and evidence descriptions.

### Step 4: Investigating Relationship Topologies
1. Navigate to **Intelligence Graph**.
2. The interactive graph renders nodes color-coded by observable type:
   - **Sky Blue**: Domain names.
   - **Electric Mint**: IPv4 addresses.
   - **Indigo-Violet**: IPv6 addresses.
   - **Amber**: Cryptographic payloads (MD5, SHA1, SHA256).
3. Edge semantics distinguish analytical certainty:
   - **Solid Mint Line**: Directly observed or source-backed evidence.
   - **Solid Sky Line**: Multi-source corroborated connection.
   - **Dashed Amber Line**: Analyst hypothesis or inferred correlation.
   - **Dotted Slate Line**: Legacy unverified connection.
4. Hover over any node or edge to display rich forensic tooltips.
5. Use sub-graph path tracing to find shortest connection paths between distinct observables.

### Step 5: Explainable Confidence Assessment
1. Navigate to **Intelligence Assessment**.
2. Select any indicator from the dropdown.
3. Review the 4-factor mathematical score breakdown (0–100):
   - **Source Reliability (35% weight)**: Based on reporting Admiralty rating.
   - **Source Corroboration (25% weight)**: Boosted by multiple distinct reporting entities.
   - **Temporal Recency (25% weight)**: Evaluated using half-life decay from observation time.
   - **Data Completeness (15% weight)**: Bonus for full temporal bounds and evidence payloads.

### Step 6: STIX 2.1 Export & Dissemination
1. Navigate to **STIX Export**.
2. Configure export options:
   - Bundle identity name (e.g., `IntelGraph Investigation Report`).
   - Scope: All indicators or filtered subset.
3. The platform validates generated STIX bundles against OASIS STIX 2.1 JSON schemas.
4. Download the validated bundle for sharing with downstream SIEM, TIP, or SOAR platforms.

---

## 4. Database Maintenance & Backups

IntelGraph stores all indicator records, observation provenance, and relationship linkages in a local SQLite database:
`c:\IntelGraph\data\intelgraph.db`

### Recommended Backup Procedure
Perform regular file-level snapshots of the database:
```powershell
# Create timestamped snapshot
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
Copy-Item "data\intelgraph.db" "data\backups\intelgraph_$Timestamp.db"
```

### Restoring from Backup
1. Stop IntelGraph (`.\scripts\stop_local.ps1`).
2. Copy the desired backup snapshot over `data\intelgraph.db`.
3. Start IntelGraph (`.\scripts\start_local.ps1`).
