# IntelGraph — Threat Intelligence Data Sourcing & Attribution Policy

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M10.1 — Public Product Cleanup, UI Repair & Architecture Hardening  
**Effective Date**: November 2026  

---

## 1. Principles of Honest Sourcing

IntelGraph strictly adheres to ethical threat intelligence collection standards:

1. **No Scraping or Copyright Infringement**: IntelGraph does not scrape private or proprietary websites. All public intelligence is ingested from documented, official API endpoints and open data initiatives.
2. **Licensing Respect**: IntelGraph respects the licensing and redistribution terms of every upstream intelligence provider:
   - **abuse.ch ThreatFox**: Shared under Creative Commons CC0 1.0 Universal (Public Domain). Redistribution and integration into public STIX exports permitted with attribution. Connected via `Auth-Key` authentication header.
   - **abuse.ch URLhaus**: Shared under Creative Commons CC0 1.0 Universal (Public Domain). Redistribution and integration permitted with attribution. Preserves both the malicious URL observable and its associated hosting domain/IP with `hosted-on` relational telemetry.
   - **AlienVault OTX**: Governed by AT&T Cybersecurity Terms of Use. Bulk redistribution prohibited. Integrated solely as an on-demand, read-only analyst lookup.
   - **MISP Feeds**: Only TLP:WHITE open-source feeds with verified open licensing (CC-BY, CC0) are eligible for ingestion.
3. **Attribution Guarantee**: Every public indicator observation records and exposes the exact reporting source name, external reference link, and verbatim collection timestamp.
4. **No Artificial Corroboration**: Multiple reports originating from a single primary provider feed are never misrepresented as independent multi-source corroboration.
5. **Corpus Quarantine Policy**: Synthetic fixtures, manual QA samples, and RFC documentation ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `2001:db8::x`, `example.org`) are strictly quarantined and never presented to public visitors as verified threat intelligence.

---

## 2. Evidence Scoring Transparency

IntelGraph computes a transparent, explainable **0–100 Evidence Confidence Score** based on four mathematical pillars:

1. **Source Reliability (Weight: 35%)**: Historical credibility and verification rigor of the reporting organization.
2. **Source Corroboration (Weight: 25%)**: Verification across distinct, independent reporting feeds.
3. **Observation Recency (Weight: 25%)**: Freshness penalty applied as observations age past 14 days and 60 days.
4. **Evidence Completeness (Weight: 15%)**: Completeness of forensic metadata, timestamps, and context.

### Critical Semantic Disclaimer
**IntelGraph Evidence Confidence evaluates evidentiary backing, not the probability of maliciousness.** An indicator with a 90/100 score indicates that the observation is corroborated by reliable sources and recently active; it does not claim to predict future threat actor behavior or replace human analyst review.
