# IntelGraph M10 — Security Review & Threat Mitigation Audit

**Product**: IntelGraph — Public Threat Intelligence & Infrastructure Explorer  
**Milestone**: M10  
**Repository**: `omawachat07/IntelGraph` (PRIVATE)  
**Date**: November 13, 2026  

---

## 1. Security Scope & Assessment Objectives

Milestone M10 introduces public access to threat intelligence searches while establishing private authenticated workspaces. This review audits the system against OWASP Top 10, STRIDE threat categories, and multi-tenant isolation standards.

---

## 2. Key Security Findings & Remediations

### 2.1 Critical Finding Remediation: Hosted Session Fallback (VULN-M10-01)
- **Previous State**: In `intelgraph/database/repository.py`, `get_active_db_manager()` had a broad `except Exception:` block that fell back to the global `db_manager` (the local shared SQLite database) when hosted session database setup failed.
- **Remediation**:
  - Implemented `DatabaseIsolationError(RuntimeError)`.
  - Replaced fallback with immediate fail-closed behavior:
    ```python
    except Exception as e:
        logger.error("Failed to initialize isolated hosted database session; failing closed.", exc_info=True)
        raise DatabaseIsolationError("Secure isolated database session unavailable. Access denied.") from e
    ```
- **Verification**: Verified with automated unit test `test_hosted_mode_fail_closed_on_session_error` in `tests/unit/test_m10_isolation.py`.

### 2.2 Public / Private Cross-Contamination (VULN-M10-02)
- **Previous State**: All indicators resided in a single unpartitioned table without ownership metadata. User file uploads automatically became part of the global corpus.
- **Remediation**:
  - Added `is_public INTEGER NOT NULL DEFAULT 1`, `owner_id TEXT DEFAULT NULL`, and `provider_id TEXT DEFAULT NULL` across `indicators`, `observations`, and `relationships`.
  - Enforced `WHERE is_public = 1` on all public search and graph queries.
  - Enforced `WHERE owner_id = :authenticated_user_id AND is_public = 0` on private queries.
- **Verification**: Verified with `test_public_vs_private_indicator_isolation`, proving User A's private indicators are completely invisible to anonymous visitors and User B.

### 2.3 Injection & Input Sanitization
- **SQL Injection**: Prevented via parameterized SQLite queries exclusively. Zero string formatting into SQL queries.
- **Cross-Site Scripting (XSS)**: All observable values and tooltips rendered in PyVis or Streamlit markdown are escaped via `html.escape()`.
- **Path Traversal**: File exports are confined to `config.exports_dir` using `Path.resolve()` without user-supplied directory components.
- **Decompression Bombs**: External enrichment response bodies bounded to 512 KB (`config.otx_max_response_bytes`).

### 2.4 Authentication & Authorization
- Public endpoints (/api/v1/health, /api/v1/indicators/..., /api/v1/sources) allow anonymous read-only access.
- Private endpoints (/api/v1/private/...) strictly require valid `Authorization: Bearer <token>` credentials.

---

## 3. Residual Risks & Security Constraints

1. **Standalone SQLite vs Distributed PostgreSQL**:
   - For single-workstation local use and testing, SQLite is safe and performant.
   - For public multi-user production deployments under high concurrent write load, PostgreSQL must be deployed (as supported in ADR 03 and docker-compose).
2. **External Feed Integrity**:
   - Intelligence ingested from ThreatFox and URLhaus reflects third-party community observations. IntelGraph accurately reflects provider attribution and confidence heuristics without claiming independent verification.
