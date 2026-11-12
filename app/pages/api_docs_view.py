"""
Public API Documentation Page - IntelGraph Threat Intelligence & Infrastructure Explorer.
Provides clear technical documentation for the IntelGraph REST API and OASIS STIX 2.1 integration.
Documents actual endpoints, curl examples, authentication headers, and error formats.
"""

import streamlit as st


def render_api_docs_page():
    st.markdown(
        """
    <div>
        <h2>Public REST API Documentation</h2>
        <div class="ig-page-subtitle">
            Integrate IntelGraph threat intelligence into SIEM, SOAR, and custom forensic automation pipelines.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="ig-card" style="padding: 18px 22px; margin-bottom: 24px;">
            <div style="font-weight: 600; color: #F0F3FA; font-size: 0.95rem; margin-bottom: 6px;">
                API Base Specification
            </div>
            <div style="font-size: 0.88rem; color: #9BA3B8; line-height: 1.6;">
                The IntelGraph REST API serves OpenAPI 3.1 compliant endpoints returning standard JSON payloads. All timestamps are RFC 3339 / ISO 8601 UTC. Public endpoints support anonymous read-only access without authentication. Private endpoints require a Bearer token.
            </div>
            <div style="margin-top: 10px; font-size: 0.84rem;">
                <span style="color: #9BA3B8;">Interactive Swagger UI:</span> <code style="color: #00E5A3;">/api/v1/docs</code> |
                <span style="color: #9BA3B8;">OpenAPI JSON Spec:</span> <code style="color: #00E5A3;">/api/v1/openapi.json</code>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Endpoint Catalog
    st.markdown(
        "<h3 style='margin-bottom: 12px; font-size: 1.10rem; color: #F0F3FA;'>Public Read-Only Endpoints</h3>",
        unsafe_allow_html=True,
    )

    # 1. System Health
    with st.expander("GET /api/v1/health — Pre-Flight System Health"):
        st.markdown("**Description:** Verify database connectivity, service availability, and versioning.")
        st.markdown("**Example Request:**")
        st.code("curl -X GET http://localhost:8000/api/v1/health", language="bash")
        st.markdown("**Response (HTTP 200 OK):**")
        st.code(
            """{
  "status": "healthy",
  "app_version": "1.0.0",
  "environment": "development",
  "database_connected": true,
  "checked_at": "2026-11-13T00:30:00Z"
}""",
            language="json",
        )

    # 2. Universal Threat Lookup
    with st.expander("GET /api/v1/indicators/{type}/{value} — Universal Indicator Search"):
        st.markdown(
            "**Description:** Search and evaluate a threat indicator across indexed public feeds. Supports `domain`, `ipv4`, `ipv6`, `url`, `md5`, `sha1`, `sha256`, or `auto`."
        )
        st.markdown("**Example Request:**")
        st.code("curl -X GET http://localhost:8000/api/v1/indicators/domain/c2-node.example.org", language="bash")
        st.markdown("**Response (HTTP 200 OK):**")
        st.code(
            """{
  "id": "ind-c2-uuid-1234",
  "raw_value": "c2-node.example.org",
  "normalized_value": "c2-node.example.org",
  "type": "domain",
  "first_seen": "2026-11-10T14:00:00Z",
  "last_seen": "2026-11-12T18:00:00Z",
  "observation_count": 2,
  "evidence_score": 90.0,
  "evidence_tier": "Very High",
  "tags": ["c2", "cobalt-strike"],
  "is_public": true,
  "notice": "Evidence confidence reflects corroboration and does not represent probability of maliciousness."
}""",
            language="json",
        )
        st.markdown("**No Result Response (HTTP 404 Not Found):**")
        st.code(
            """{
  "detail": {
    "message": "No intelligence found matching 'clean.example.com' in indexed public feeds.",
    "caveat": "Absence of intelligence in currently indexed sources does not guarantee the indicator is safe or benign."
  }
}""",
            language="json",
        )

    # 3. Source Provenance
    with st.expander("GET /api/v1/indicators/{type}/{value}/sources — Source Provenance"):
        st.markdown(
            "**Description:** Retrieve all observation records, Admiralty reliability ratings, and feed context."
        )
        st.markdown("**Example Request:**")
        st.code(
            "curl -X GET http://localhost:8000/api/v1/indicators/domain/c2-node.example.org/sources", language="bash"
        )

    # 4. Connected Relationships
    with st.expander("GET /api/v1/indicators/{type}/{value}/relationships — Connected Infrastructure"):
        st.markdown("**Description:** Retrieve infrastructure associations, IP-to-domain resolutions, and hash links.")
        st.markdown("**Example Request:**")
        st.code(
            "curl -X GET http://localhost:8000/api/v1/indicators/domain/c2-node.example.org/relationships",
            language="bash",
        )

    # 5. Public Sources Registry
    with st.expander("GET /api/v1/sources — Provider Specifications & Sync Checkpoints"):
        st.markdown("**Description:** Retrieve catalog of active threat intelligence providers and update schedules.")
        st.code("curl -X GET http://localhost:8000/api/v1/sources", language="bash")

    # 6. STIX 2.1 Export
    with st.expander("GET /api/v1/stix/export — OASIS STIX 2.1 Bundle"):
        st.markdown(
            "**Description:** Export public threat indicators and relationships serialized into RFC-compliant STIX 2.1."
        )
        st.code(
            "curl -X GET 'http://localhost:8000/api/v1/stix/export?limit=100' -o intelgraph_bundle.json",
            language="bash",
        )

    # Authenticated Endpoints Section
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.10rem; color: #F0F3FA;'>Authenticated Private Endpoints</h3>",
        unsafe_allow_html=True,
    )

    with st.expander("GET /api/v1/private/watchlist — User Saved Indicators"):
        st.markdown(
            "**Description:** Retrieve indicators saved to the authenticated analyst's private watchlist. Requires an OIDC Bearer token issued by an authorized corporate identity provider. Arbitrary or length-based tokens are strictly rejected."
        )
        st.code(
            'curl -X GET http://localhost:8000/api/v1/private/watchlist -H "Authorization: Bearer <oidc_jwt_token>"',
            language="bash",
        )
