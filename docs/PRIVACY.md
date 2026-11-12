# IntelGraph — Public Privacy Policy & Acceptable Use (PRIVACY.md)

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M10  
**Effective Date**: November 2026  

---

## 1. Public Visitor Privacy

IntelGraph is committed to protecting the privacy of cybersecurity researchers, students, developers, and administrators:

1. **Anonymous Threat Lookup**:
   - Visitors can search suspicious domains, IP addresses, URLs, and file hashes without registering an account.
   - We do **not** log, persist, or profile the indicator values entered into the public search box.
   - Searches are performed read-only against pre-indexed public threat intelligence feeds.
2. **No Third-Party Query Tracking**:
   - IntelGraph does not submit your search queries to third-party search engines, commercial ad networks, or cloud providers during standard indicator lookups.
   - Community enrichment lookups (e.g. AlienVault OTX) are executed only when the user explicitly triggers them.
3. **Cookies & Tracking**:
   - IntelGraph does not utilize third-party advertising cookies, cross-site trackers, or telemetry beacons.
   - Temporary browser session state is maintained locally in the user's browser exclusively for interface navigation.

---

## 2. Private User Workspaces

For authenticated users who utilize private workspaces:

1. **Data Segregation**:
   - Indicators and threat feeds uploaded to your private workspace are marked `is_public = False` and tagged with your unique user identifier.
   - Private records are excluded from public search queries, public graph visualizations, and public STIX exports.
2. **Data Retention & Deletion**:
   - Users retain complete ownership of their private indicators and watchlists.
   - Deleting an indicator from a private workspace permanently cascades to associated observations and relationships.
3. **No Automatic Publication**:
   - IntelGraph will never publish or share private user intelligence with public feeds without intentional, explicit analyst confirmation.

---

## 3. Acceptable Use Policy

IntelGraph is designed exclusively for authorized cybersecurity defense, threat detection, forensic research, and educational analysis.

### Prohibited Activities:
- Automated scraping or mass denial-of-service against the IntelGraph public web interface.
- Submitting classified, proprietary, or unauthorized customer telemetry without proper consent.
- Using IntelGraph intelligence to facilitate unauthorized intrusion, malicious exploitation, or harassment.
