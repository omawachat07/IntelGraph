# IntelGraph — Evidence Confidence Heuristic Scoring Model

## 1. Overview & Core Philosophy

In cyber threat intelligence, confidence scoring is frequently treated as an opaque black box, or worse, mistakenly conflated with active maliciousness. IntelGraph strictly enforces three foundational principles:

> [!IMPORTANT]
> **Principle 1**: Confidence measures **analytical evidence quality, multi-source corroboration, and reporting source reliability**, NOT the mathematical likelihood or active maliciousness of an asset.
> 
> **Principle 2**: The scoring model is **100% deterministic, explainable, and reproducible**. An analyst or auditor can inspect exactly how many points were awarded for each contributing factor.
> 
> **Principle 3**: Confidence scores must **never serve as automated perimeter blocking thresholds**. They provide analytical triage context, not automated attribution.

---

## 2. Mathematical Scoring Formula

The overall Evidence Confidence Score $C_{total} \in [0, 100]$ is computed as a weighted linear combination of four standardized scoring factors:

$$C_{total} = 100 \times \left( w_{rel} \cdot S_{rel} + w_{cor} \cdot S_{cor} + w_{rec} \cdot S_{rec} + w_{cmp} \cdot S_{cmp} \right)$$

Where the weights satisfy $\sum w_i = 1.0$:
- $w_{rel} = 0.35$ (Source Reliability)
- $w_{cor} = 0.25$ (Independent Source Corroboration)
- $w_{rec} = 0.25$ (Observation Recency)
- $w_{cmp} = 0.15$ (Evidence Completeness)

---

## 3. Component Factor Formulations

### Pillar 1: Source Reliability ($S_{rel} \in [0.0, 1.0]$)
Evaluates the reporting veracity and track record of the sources contributing observations for this indicator.
- Calculated from the maximum source reliability achieved ($R_{max}$) and the arithmetic mean across all observations ($R_{avg}$):
  $$S_{rel} = \min(1.0, 0.70 \cdot R_{max} + 0.30 \cdot R_{avg})$$
- Admiralty Source Reliability Mapping:
  - **Grade A** (Completely reliable): 0.95
  - **Grade B** (Usually reliable): 0.80
  - **Grade C** (Fairly reliable): 0.60
  - **Grade D** (Not usually reliable): 0.40
  - **Grade E** (Unreliable): 0.20
  - **Grade F** (Reliability cannot be judged / Unassessed): Neutral baseline (0.35) applied with explicit notation that the source has not yet been assessed.

### Pillar 2: Independent Source Corroboration ($S_{cor} \in [0.0, 1.0]$)
Evaluates whether distinct reporting entities have reported the observable:
- **1 unique source**: $S_{cor} = 0.40$ (Single source reporting; baseline points awarded: 10.0 / 25.0).
- **2 unique sources**: $S_{cor} = 0.75$ (Corroborated across 2 sources; points awarded: 18.75 / 25.0).
- **3+ unique sources**: $S_{cor} = 1.00$ (Corroborated across 3+ sources; points awarded: 25.0 / 25.0).
- *Analyst Note*: Distinct source labels detected; independence has not been cryptographically verified.

### Pillar 3: Observation Recency ($S_{rec} \in [0.0, 1.0]$)
Applies temporal decay based on the days elapsed ($\Delta d$) between reference time and the indicator's `last_seen` timestamp:
- **Active Window ($\Delta d \le 7$ days)**:
  $$S_{rec} = 1.00 \quad (25.0 \text{ pts})$$
- **Moderate Window ($7 < \Delta d \le 30$ days)**:
  $$S_{rec} = 1.00 - 0.40 \cdot \left(\frac{\Delta d - 7}{23}\right) \quad (15.0 - 25.0 \text{ pts})$$
- **Aging Window ($30 < \Delta d \le 90$ days)**:
  $$S_{rec} = 0.60 - 0.40 \cdot \left(\frac{\Delta d - 30}{60}\right) \quad (5.0 - 15.0 \text{ pts})$$
- **Historical Window ($\Delta d > 90$ days)**:
  $$S_{rec} = 0.15 \quad (3.75 \text{ pts})$$
- **Undated Observation (`last_seen is None`)**:
  $$S_{rec} = 0.40 \quad (10.0 \text{ pts})$$
  *Transparent rationale*: Original observation lacked an explicit timestamp; neutral baseline applied without fabricating current time.

### Pillar 4: Evidence Completeness ($S_{cmp} \in [0.0, 1.0]$)
Rewards rich contextual metadata:
- Verifiable external reference (`source_ref`, CVE, ticket): **+35%** (5.25 pts)
- Forensic context note (`evidence_description`): **+40%** (6.00 pts)
- Structured classification tags (`tags`): **+25%** (3.75 pts)

---

## 4. Assessment Tiers & Guidance

| Score Range | Tier | Interpretation | Recommended Operational Action |
|---|---|---|---|
| **85 – 100** | **Very High** | High-reliability sources, multi-source corroborated, active observations. | Candidate for automated SIEM correlation and high-priority triage. |
| **70 – 84** | **High** | Credible source reporting with strong evidence context. | Suitable for perimeter detection and security analyst review. |
| **50 – 69** | **Moderate** | Moderate evidence; single-source or aging observation. | Candidate for alert enrichment; verify prior to active blocking. |
| **30 – 49** | **Low** | Limited evidence or lower-reliability uncorroborated feed. | Threat hunting lead; monitor without alert generation. |
| **0 – 29** | **Minimal** | Historical or unverified claim with negligible context. | Retrospective analysis only; do not enforce active blocks. |
