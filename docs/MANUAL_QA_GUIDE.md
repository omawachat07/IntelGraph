# IntelGraph — Manual QA Testing Guide (M10.2)

> **Milestone**: M10.2 — Public UI Surface Cleanup, Internal Detail Removal & Isolated Manual QA Environment  
> **Environment Mode**: Local Isolated QA (`INTELGRAPH_ENV=qa`)  
> **Target Database**: `data/intelgraph_qa.db` (Isolated, Git-excluded)  
> **Production / Daily Database**: `data/intelgraph.db` (Protected, zero synthetic writes)  

---

## 1. Overview & Safety Guarantees

In ordinary production and local modes, IntelGraph's public corpus enforces strict RFC eligibility rules and contains zero synthetic indicators. To allow thorough manual validation of all product features—including search, multi-hop relationship graph exploration, observation aging, and STIX 2.1 bundle generation—IntelGraph provides an **isolated local QA environment**.

### Strict Safety Guarantees
1. **Database Separation**: QA data is written exclusively to `data/intelgraph_qa.db`. The production database (`data/intelgraph.db`) is never modified or read during QA mode.
2. **Hosted Deployment Guard**: QA mode is strictly forbidden in hosted deployments (`INTELGRAPH_APP_MODE=hosted`). The application refuses startup with a `DatabaseIsolationError` if QA mode is requested in a hosted environment.
3. **Synthetic Tagging**: All QA indicators are explicitly marked `is_synthetic = 1` with tags `["qa-fixture", "synthetic-test"]`.
4. **Harmless Observables**: Fixtures use exclusively RFC 2606/6761 reserved documentation domains (`.example.org`, `.example.net`), RFC 5737/3849 documentation IP addresses (`192.0.2.x`, `198.51.100.x`, `2001:db8::x`), harmless URLs, and hashes of harmless plain-text strings. No live malware infrastructure is ever used.
5. **Conspicuous QA Banner**: Whenever QA mode is active, every screen displays an amber top banner clearly identifying the environment as test-only.

---

## 2. Step-by-Step QA Workflow

Follow this verified sequence of commands to execute manual testing:

### Step 2.1: Seed the Isolated QA Database
Run the deterministic seeder script from your workspace root:

**On Windows (PowerShell):**
```powershell
.\.venv\Scripts\python scripts/seed_manual_qa.py
```

**On Linux / macOS (Bash):**
```bash
./.venv/bin/python scripts/seed_manual_qa.py
```

**Expected Seeder Output:**
```text
======================================================================
IntelGraph Isolated Manual QA Database Seeder (M10.2)
======================================================================
Target QA Database: C:\IntelGraph\data\intelgraph_qa.db
Preserved Production DB: C:\IntelGraph\data\intelgraph.db (TOUCH: 0 bytes)
✓ Previous QA database removed.
✓ Schema initialized on isolated QA database.
✓ Seeded realistic feed synchronization checkpoints.
✓ Registered simulated intelligence sources.
✓ Saved 16 unique QA indicators.
✓ Created 7 evidence-backed infrastructure relationships.
======================================================================
QA Seeding Completed Successfully!
```

---

### Step 2.2: Launch IntelGraph in Local QA Mode
Set the environment variable `INTELGRAPH_ENV=qa` and launch the Streamlit dashboard on your desired local port (e.g., 8504):

**On Windows (PowerShell):**
```powershell
$env:INTELGRAPH_ENV="qa"
.\.venv\Scripts\python -m streamlit run app/main.py --server.port 8504
```

**On Linux / macOS (Bash):**
```bash
export INTELGRAPH_ENV="qa"
./.venv/bin/python -m streamlit run app/main.py --server.port 8504
```

---

### Step 2.3: Open Application in Web Browser
Open your browser to:
```text
http://localhost:8504
```

Confirm that the prominent **amber banner** appears at the top:
> `LOCAL QA ENVIRONMENT: Displaying synthetic demonstration fixtures from isolated QA database (intelgraph_qa.db). NOT genuine threat intelligence.`

---

### Step 2.4: Execute Manual Test Checklist
Follow the test steps detailed in Section 3 of this document and compare against [MANUAL_QA_EXPECTED_RESULTS.md](MANUAL_QA_EXPECTED_RESULTS.md).

---

### Step 2.5: Reset & Clean Up QA Environment
Once manual testing is complete, terminate the Streamlit server (`Ctrl + C`) and run the safe reset utility:

**On Windows (PowerShell):**
```powershell
.\.venv\Scripts\python scripts/reset_manual_qa.py
$env:INTELGRAPH_ENV=""
```

**On Linux / macOS (Bash):**
```bash
./.venv/bin/python scripts/reset_manual_qa.py
unset INTELGRAPH_ENV
```

**Expected Reset Output:**
```text
======================================================================
IntelGraph Manual QA Database Reset Utility (M10.2)
======================================================================
Target QA Database: C:\IntelGraph\data\intelgraph_qa.db
✓ Deleted: intelgraph_qa.db
✓ Production database untouched: C:\IntelGraph\data\intelgraph.db
======================================================================
QA Reset Complete.
```

---

## 3. Practical Manual Test Checklist

| View | Test Action | Expected Manual Result | Pass / Fail |
| :--- | :--- | :--- | :---: |
| **Global** | Observe navigation sidebar | Exactly 6 items: Home, Threat Lookup, Relationship Explorer, Threat Intelligence, Sources & Feeds, Export STIX. No API Docs or fake login. | [ ] |
| **Global** | Observe top banner | Prominent amber QA banner displayed across all pages. | [ ] |
| **Home** | View headline metrics | Threat corpus shows 16 observables; feed cards show ThreatFox and URLhaus as "Available". | [ ] |
| **Home** | Enter `c2-node.example.org` in search bar and click Investigate | Seamlessly navigates to Threat Lookup with result populated. | [ ] |
| **Threat Lookup** | Search `c2-node.example.org` | Shows 3 observations, 92 evidence score, Active status (seen 2d ago), and connected infrastructure. | [ ] |
| **Threat Lookup** | Search `203.0.113.88` | Shows stale observation (seen 75d ago), Admiralty score, and 0 relationships (disconnected node). | [ ] |
| **Threat Lookup** | Search `clean-domain.example.com` | Displays "No Intelligence Found" with explicit caveat banner stating absence of intelligence != benign. | [ ] |
| **Threat Lookup** | Search `999.999.999.999` | Displays red format error box: "IPv4 octet must be 0–255". | [ ] |
| **Relationship Explorer** | Inspect graph canvas | PyVis canvas renders at 680px height; 16 nodes and 7 edges visible with force-atlas layout. | [ ] |
| **Relationship Explorer** | Select node in Inspector | Select `c2-node.example.org`: shows outgoing/incoming edges, neighbor details, and evidence provenance. | [ ] |
| **Relationship Explorer** | Trace Path Analysis | Origin: `https://payload-stage.example.net/drop/setup.bin`, Destination: `192.0.2.41`. Click "Trace Relational Path". Shows 3-hop sequence! | [ ] |
| **Threat Intelligence** | Review infrastructure distribution | Domains: 4, IP Addresses: 6, File Hashes: 3, URLs: 3. Total: 16 indicators. | [ ] |
| **Threat Intelligence** | Review aging distribution | Active: 8, Aging: 5, Stale: 3. Matches expected temporal thresholds. | [ ] |
| **Sources & Feeds** | Review provider cards | Shows ThreatFox and URLhaus as "Available" with exact ingested counts. Attribution and public doc links intact. | [ ] |
| **Export STIX** | Filter: "All Types", click Generate & Validate | Validates bundle, displays total objects (>= 23 objects), and enables in-memory download. | [ ] |
| **Export STIX** | Download & inspect JSON | Contains STIX 2.1 indicators with `x_intelgraph_synthetic: true` and valid patterns. | [ ] |
