# IntelGraph Design System & Intelligence Workbench Specification

**Version:** 2.0.0  
**Status:** Approved Architecture & Interface Standard  
**Domain:** Cyber Threat Intelligence (CTI), OSINT Correlation & Structured Intelligence  

---

## 1. Product Identity & Architectural Boundaries

IntelGraph is an open-source intelligence (OSINT) and cyber threat intelligence correlation workbench designed for security analysts, incident responders, and threat researchers. The application provides evidence-backed ingestion, normalization, correlation, transparent scoring, and OASIS STIX 2.1 export for technical indicators of compromise.

### 1.1 Core Mission & Scope
- **Threat Intelligence & OSINT:** Ingestion, syntactic validation, and RFC normalization of public and proprietary threat feeds.
- **Observable & Indicator Relationships:** Bidirectional graph representation linking command-and-control (C2) domains, IP resolution history, binary sample hashes, and infrastructure co-location.
- **Source Provenance:** Complete audit trail distinguishing between source-reported observations, verified infrastructure relationships, and analytical hypotheses.
- **Transparent Confidence Scoring:** Deterministic 4-pillar scoring (Source Reliability, Multi-Source Corroboration, Observation Recency, and Completeness) with explainable rationales.
- **Temporal Aging Lifecycle:** Explicit status transitions (Active, Aging, Stale) reflecting indicator volatility without destructive deletion.
- **STIX 2.1 Native Interoperability:** Validated OASIS STIX 2.1 bundle generation preserving standard observable patterns, SDOs, and SROs.

### 1.2 Out-of-Scope Capabilities (Explicit Boundaries)
To maintain analytical discipline, IntelGraph strictly excludes:
- **Digital Forensics Evidence Storage:** IntelGraph does not store raw disk images, memory captures, or PCAP dumps.
- **Endpoint Detection & Response (EDR) Telemetry:** IntelGraph is not an agent manager or real-time process monitoring tool.
- **Email Security Gateway:** IntelGraph does not intercept SMTP traffic or provide mailbox quarantine actions.
- **General-Purpose SIEM / Log Management:** IntelGraph does not ingest raw Syslog, Windows Event Logs, or terabyte-scale audit streams.

---

## 2. Design Philosophy: The Intelligence Research Aesthetic

IntelGraph rejects "cyber-dashboard tropes"—such as neon glowing borders, fake world attack maps, simulated live terminal feeds, decorative robot/sparkle emojis, and sci-fi gradients. In their place, it adopts an **intelligence research workbench** aesthetic characterized by:

1. **Analytical Discipline:** High visual density, quiet backgrounds, and clear typographic hierarchy prioritizing data over decoration.
2. **Explicit Provenance:** Every metric, node, and assessment displays who reported it, when it was observed, and the underlying evidence.
3. **Epistemic Clarity:** Strict separation between observed facts (sensor observations), reported claims (external feeds), and derived hypotheses (correlation edges).
4. **Copy-First Usability:** Monospace typography with one-click full selection for all technical indicators (IPs, hashes, domains, STIX IDs).
5. **Zero Artificial Hype:** Adherence to UNSLOP principles—clean, matter-of-fact analytical descriptions without marketing hyperbole.

---

## 3. Design Tokens & Color System

All colors are systematically defined as semantic tokens. Direct visual contrast against backgrounds strictly adheres to WCAG AA standards (minimum 4.5:1 for body text, 3:1 for large text and interactive components).

### 3.1 Core Palette Tokens

| Token | Hex Value | Usage & Application |
|---|---|---|
| **Canvas** | `#F2F3F8` | Main application background and workspace surface |
| **Surface** | `#FFFFFF` | Primary content cards, data tables, and modal dialogs |
| **Secondary Surface** | `#E9EAF2` | Supporting panels, metadata headers, and secondary cards |
| **Sidebar** | `#272C47` | Navigation sidebar background (deep indigo) |
| **Sidebar Active** | `#3B4162` | Selected navigation item background |
| **Brand Primary** | `#665F98` | Primary call-to-action buttons, key accents, and active indicators |
| **Brand Hover** | `#554F82` | Hover state for primary action buttons |
| **Main Text** | `#282C3D` | High-contrast primary text, table data, and headings |
| **Secondary Text** | `#666B7C` | Explanations, subtitles, and secondary analytical labels |
| **Muted Text** | `#898EA0` | Timestamps, sidebar footnotes, and passive metadata |
| **Border** | `#DCDDE7` | Card perimeters, table dividers, and structural boundaries |

### 3.2 Semantic & Intelligence State Tokens

| Token | Hex Value | Semantic Meaning |
|---|---|---|
| **Critical** | `#A43E45` | High-impact findings, validation failures, and syntax rejections |
| **High** | `#B75D4C` | High-risk indicators, elevated confidence tier |
| **Medium / Review** | `#A87935` | Needs analyst review, moderate confidence, aging indicators |
| **Informational** | `#526D98` | Intelligence context, domain observables, passive telemetry |
| **Positive / Valid** | `#48775E` | Confirmed positive validation, active lifecycle, high reliability |

---

## 4. Typography & Intelligence Identifiers

The interface uses **IBM Plex Sans** for UI controls, navigation, and narrative explanations, paired with **IBM Plex Mono** for technical observables and identifiers.

### 4.1 Type Scale

| Role | Font Family | Weight | Size | Line Height | Usage |
|---|---|---|---|---|---|
| **Page Title** | IBM Plex Sans | 700 (Bold) | 1.50rem (24px) | 1.25 | View headers |
| **Section Header** | IBM Plex Sans | 600 (SemiBold) | 1.15rem (18px) | 1.30 | Card subheaders |
| **Metric Value** | IBM Plex Mono | 700 (Bold) | 1.60rem (26px) | 1.20 | Key numeric metrics |
| **Body Primary** | IBM Plex Sans | 400 (Regular) | 0.90rem (14.4px) | 1.45 | Narrative, explanations |
| **Body Secondary** | IBM Plex Sans | 400 (Regular) | 0.82rem (13px) | 1.40 | Captions, footnotes |
| **Technical Value** | IBM Plex Mono | 500 / 600 | 0.84rem (13.5px) | 1.35 | IPs, hashes, domains, STIX IDs |
| **Badge Label** | IBM Plex Sans | 600 (SemiBold) | 0.72rem (11.5px) | 1.20 | Type and lifecycle pills |

### 4.2 Technical Identifier Presentation Rules
- **Selection:** All indicators wrapped in `<code class="ig-mono">` must have `user-select: all !important` to enable instantaneous copying without accidental whitespace capture.
- **Defanging:** Defanged indicators (`example[.]com`, `192[.]0[.]2[.]1`, `hxxp://...`) are normalized upon ingestion; UI displays normalized values with raw original input recorded in observation provenance.
- **No Silent Truncation:** Long hashes (SHA-256) and STIX 2.1 UUIDs wrap cleanly or provide horizontal overflow rather than truncating critical identification characters.

---

## 5. Indicator Types & Visual Semantics

| Indicator Type | Format Example | Badge Background | Badge Text Color | Edge/Node Accent |
|---|---|---|---|---|
| **Domain** | `c2.example.com` | `rgba(82, 109, 152, 0.12)` | `#526D98` | `#526D98` |
| **IPv4** | `198.51.100.24` | `rgba(102, 95, 152, 0.12)` | `#665F98` | `#665F98` |
| **IPv6** | `2001:db8::10` | `rgba(85, 79, 130, 0.12)` | `#554F82` | `#554F82` |
| **MD5** | `44d88612fea8a8f36de82e1278abb02f` | `rgba(168, 121, 53, 0.12)` | `#A87935` | `#A87935` |
| **SHA-1** | `3395856ce81f2b7382dee72602f798b642f14140` | `rgba(168, 121, 53, 0.12)` | `#A87935` | `#A87935` |
| **SHA-256** | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | `rgba(168, 121, 53, 0.12)` | `#A87935` | `#A87935` |

---

## 6. Graph Conventions & Floating UI Inspector

The interactive intelligence graph represents evidence-backed relationships using a clean, light surface matching the primary canvas.

```
+-----------------------------------------------------------------------------------+
| GRAPH CONTROLS: [Filter Node Types] [Filter Relationship Types] [Auto-Seed]       |
+-----------------------------------------------------------------------------------+
|                                                                                   |
|    (Domain: c2.example.com)                                                       |
|             |                                                                     |
|             | resolves-to [Direct Observation / #48775E]                          |
|             v                                                                     |
|    (IPv4: 198.51.100.24) <------- communicates-with [Analytical / #898EA0]        |
|             ^                                           |                         |
|             | downloads                                 |                         |
|             |                                           v                         |
|    (SHA-256: 275a021b...)                     (Domain: exfil.example.org)         |
|                                                                                   |
+-----------------------------------------------------------------------------------+
| INSPECTOR PANEL: Monospace Details | Direct Evidence Connections | Shortest Path  |
+-----------------------------------------------------------------------------------+
```

### 6.1 Node Semantics
- **Shapes:** Clean, solid geometric forms (Dots/Boxes) sized proportionally to observation degree.
- **Color Mapping:** Observable class determines base node color (`#526D98` domain, `#665F98` IPv4, `#554F82` IPv6, `#A87935` hashes).
- **Labels:** Rendered in `IBM Plex Mono` with high contrast against the `#FFFFFF` canvas.

### 6.2 Edge Semantics
- **Solid Direct Edge (`#48775E`):** Represents verified direct telemetry (e.g., DNS resolution, file hash download).
- **Dashed Analytical Edge (`#898EA0`):** Represents analytical hypothesis, infrastructure co-location, or third-party correlation.
- **Labels:** Explicit relationship verbs (`resolves-to`, `downloads`, `communicates-with`, `hosted-on`).

### 6.3 Tooltip Architecture (Floating UI Principles)
- Rendered on a clean white surface with a `#DCDDE7` border and subtle elevation shadow.
- Structured with observable type header, monospace value, confidence score, observation count, and first/last seen timestamps.
- Zero clutter: No emoji decorations, flashing animations, or unformatted raw blobs.

---

## 7. Confidence Scoring & Provenance Architecture

IntelGraph enforces a strict distinction between **Confidence** (the reliability and corroboration of the intelligence) and **Maliciousness** (whether the observable is benign or hostile).

### 7.1 4-Pillar Scoring Formulation
The total confidence score is a deterministic sum totaling 100 points:
1. **Source Reliability (35%):** Weighted average of Admiralty reliability ratings (A through E) from all reporting sources.
2. **Multi-Source Corroboration (30%):** Logarithmic scale rewarding independent validation across distinct reporting entities.
3. **Observation Recency (20%):** Half-life exponential decay based on days elapsed since the latest observation.
4. **Information Completeness (15%):** Penalties/rewards for supporting technical context (first seen, last seen, external references, descriptions).

### 7.2 Admiralty Scale Translation

| Admiralty Grade | Qualitative Meaning | Numeric Factor | Scoring Tier |
|---|---|---|---|
| **A** | Completely reliable | 0.90 – 1.00 | High Evidence |
| **B** | Usually reliable | 0.75 – 0.89 | Moderate Evidence |
| **C** | Fairly reliable | 0.55 – 0.74 | Plausible Evidence |
| **D** | Not usually reliable | 0.35 – 0.54 | Limited Evidence |
| **E / F** | Unreliable / Untested | < 0.35 | Suspicious / Unverified |

---

## 8. STIX 2.1 Mapping & Interoperability

All indicators, relationships, and source attributions map directly to OASIS STIX 2.1 standards:

| IntelGraph Entity | STIX 2.1 SDO / SCO / SRO | STIX Pattern Syntax |
|---|---|---|
| Domain Indicator | `indicator` | `[domain-name:value = 'example.com']` |
| IPv4 Indicator | `indicator` | `[ipv4-addr:value = '198.51.100.24']` |
| IPv6 Indicator | `indicator` | `[ipv6-addr:value = '2001:db8::10']` |
| File Hash Indicator | `indicator` | `[file:hashes.'SHA-256' = '...']` |
| Source Entity | `identity` | `identity_class = 'organization' \| 'sensor'` |
| Graph Relationship | `relationship` | `relationship_type = 'resolves-to' \| 'downloads'` |

The STIX Export Center performs live bidirectional validation using the official `stix2` library, presenting object counts, pattern validity, and downloadable compliant JSON artifacts.

---

## 9. Responsive Layout & Viewport Specifications

The interface is engineered and tested across three primary viewport tiers:

### 9.1 Desktop Viewport (1400 × 900)
- Full expanded sidebar navigation with live repository metadata and system diagnostics.
- Multi-column metric summaries (4-column metric layouts).
- Side-by-side graph inspection and shortest path analysis panels.

### 9.2 Tablet Viewport (820 × 1080)
- Responsive metric grids adapting to 2-column stacked layouts.
- Interactive graph scales with auto-fill container width.
- Tables support horizontal scrolling with sticky primary indicator columns.

### 9.3 Mobile Viewport (390 × 844)
- Streamlit hamburger sidebar collapse.
- 1-column vertically stacked metric cards.
- Search input controls stack above filter select boxes.
- Monospace indicators wrap cleanly with touch-friendly tap targets.

---

## 10. Prohibited Patterns (UNSLOP Rulebook)

To maintain long-term visual and analytical integrity, the following patterns are strictly banned:

1. **No Emoji Headings:** Never use emojis (`🛡️`, `🌐`, `📦`, `🚀`, `⚡`, `🔍`, etc.) in titles, tabs, subheaders, or button labels.
2. **No Neon Sci-Fi Aesthetics:** No dark glassmorphism, glowing purple box-shadows, cyan laser lines, or dark canvas containers.
3. **No Fake Data / Simulated Feeds:** Never render fake live-ticking telemetry feeds, artificial counter increments, or animated radar sweeps.
4. **No Decorative Graphs:** Relationship graphs must only render actual database records; never render fictional dense meshes for visual drama.
5. **No AI Marketing Slogans:** Eliminate phrases like "Next-Gen AI-Powered Threat Hunter", "Deep Neural Matrix", or "Magic Correlation Engine".
6. **No Silent Data Truncation:** Never truncate cryptographic hashes or IP addresses with an ellipsis (`...`) in primary analytical tables. Provide clean wrapping or horizontal scrolling.
