"""
IntelGraph Public Threat Intelligence Eligibility & Data Classification Policy.
Authoritative RFC & IANA special-purpose address, domain, and data provenance rules.
Ensures synthetic, demonstration, documentation, private, and quarantined records
are strictly excluded from the public intelligence corpus.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlparse

from intelgraph.indicators.types import IOCType

# RFC 2606 and RFC 6761 Special-Use / Documentation Domain Suffixes
RESERVED_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".example",
    ".example.com",
    ".example.net",
    ".example.org",
    ".invalid",
    ".localhost",
    ".test",
    ".internal",
    ".corp",
    ".local",
    ".lan",
    ".home.arpa",
)

RESERVED_DOMAIN_EXACT: frozenset[str] = frozenset(
    [
        "example.com",
        "example.net",
        "example.org",
        "example",
        "localhost",
        "invalid",
        "test",
    ]
)

# Test/Demonstration/Internal Source Names strictly prohibited from public intelligence
PROHIBITED_SOURCE_NAMES: frozenset[str] = frozenset(
    [
        "sample-manual-qa",
        "manual qa",
        "analyst upload",
        "test fixture",
        "synthetic test",
        "demo feed",
        "baseline fixture",
        "test-only",
        "proprietary alpha soc sensor",
    ]
)

# RFC 5737 and RFC 3849 Documentation & Special-Purpose Networks
SPECIAL_PURPOSE_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.ip_network("192.0.2.0/24"),  # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),  # RFC 3849 IPv6 Documentation
    ipaddress.ip_network("10.0.0.0/8"),  # RFC 1918 Private
    ipaddress.ip_network("172.16.0.0/12"),  # RFC 1918 Private
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918 Private
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 Shared Carrier NAT
    ipaddress.ip_network("127.0.0.0/8"),  # RFC 1122 Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # RFC 3927 Link-Local
    ipaddress.ip_network("0.0.0.0/8"),  # Current network
    ipaddress.ip_network("fc00::/7"),  # RFC 4193 Unique Local IPv6
    ipaddress.ip_network("fe80::/10"),  # RFC 4291 Link-Local IPv6
    ipaddress.ip_network("::1/128"),  # IPv6 Loopback
    ipaddress.ip_network("::/128"),  # Unspecified
]


def is_special_purpose_ip(ip_str: str) -> bool:
    """
    Check if an IPv4 or IPv6 string falls into IANA/RFC documentation,
    loopback, link-local, multicast, or private ranges.
    """
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return True
        for net in SPECIAL_PURPOSE_NETWORKS:
            if ip in net:
                return True
        return False
    except ValueError:
        return False


def is_special_purpose_domain(domain_str: str) -> bool:
    """
    Check if a domain matches RFC 2606 or RFC 6761 reserved documentation
    or internal-use top-level domains.
    """
    d = domain_str.strip().lower().rstrip(".")
    if not d or "." not in d:
        return True
    if d in RESERVED_DOMAIN_EXACT:
        return True
    for suffix in RESERVED_DOMAIN_SUFFIXES:
        if d.endswith(suffix):
            return True
    return False


def is_special_purpose_url(url_str: str) -> bool:
    """Check if a URL targets a documentation, reserved, or private host."""
    try:
        parsed = urlparse(url_str.strip())
        host = (parsed.hostname or "").lower().strip()
        if not host:
            return True
        if is_special_purpose_domain(host):
            return True
        if is_special_purpose_ip(host):
            return True
        return False
    except Exception:
        return True


def is_indicator_eligible_for_public_corpus(
    indicator: Any,
) -> tuple[bool, str | None]:
    """
    Authoritative public intelligence eligibility evaluation.
    Enforces that public visitors only access verified, non-synthetic,
    legally redistributable, and forensically attributed threat intelligence.

    Returns:
        (is_eligible: bool, disqualification_reason: str | None)
    """
    # 1. Ownership & Public Visibility Flag
    is_public = getattr(indicator, "is_public", None)
    if is_public is None and isinstance(indicator, dict):
        is_public = indicator.get("is_public")
    if not is_public:
        return False, "Record is marked private"

    # 2. Synthetic & Demonstration Flag
    is_synthetic = getattr(indicator, "is_synthetic", None)
    if is_synthetic is None and isinstance(indicator, dict):
        is_synthetic = indicator.get("is_synthetic")
    if is_synthetic:
        return False, "Record is marked synthetic / demonstration data"

    # 3. Revocation & Quarantine Status
    revocation_status = getattr(indicator, "revocation_status", None)
    if revocation_status is None and isinstance(indicator, dict):
        revocation_status = indicator.get("revocation_status")
    if revocation_status and str(revocation_status).lower() not in ("active", ""):
        return False, f"Record revocation status: {revocation_status}"

    # 4. Indicator Type and Observable Value Inspection
    raw_val = getattr(indicator, "normalized_value", None)
    if raw_val is None and isinstance(indicator, dict):
        raw_val = indicator.get("normalized_value") or indicator.get("raw_value")

    raw_type = getattr(indicator, "type", None)
    if raw_type is None and isinstance(indicator, dict):
        raw_type = indicator.get("type")

    val_str = str(raw_val or "").strip()
    if raw_type is not None and hasattr(raw_type, "value"):
        type_str = str(getattr(raw_type, "value"))
    else:
        type_str = str(raw_type or "").lower()

    if not val_str:
        return False, "Empty indicator observable value"

    # RFC Special-Purpose Observable Screening
    if type_str in ("ipv4", "ipv6", IOCType.IPV4.value, IOCType.IPV6.value):
        if is_special_purpose_ip(val_str):
            return False, f"IP address '{val_str}' belongs to RFC documentation or reserved address space"
    elif type_str in ("domain", IOCType.DOMAIN.value):
        if is_special_purpose_domain(val_str):
            return False, f"Domain '{val_str}' belongs to RFC 2606/6761 documentation or internal namespaces"
    elif type_str in ("url", IOCType.URL.value):
        if is_special_purpose_url(val_str):
            return False, f"URL '{val_str}' references documentation or private infrastructure"

    # 5. Provenance & Source Screening
    observations = getattr(indicator, "observations", None)
    if observations is None and isinstance(indicator, dict):
        observations = indicator.get("observations")

    if observations:
        valid_obs_count = 0
        for obs in observations:
            source_name = getattr(obs, "source_name", None)
            if source_name is None and isinstance(obs, dict):
                source_name = obs.get("source_name")
            obs_synthetic = getattr(obs, "is_synthetic", False)
            if obs_synthetic is None and isinstance(obs, dict):
                obs_synthetic = obs.get("is_synthetic", False)

            if obs_synthetic:
                continue
            if source_name and str(source_name).strip().lower() in PROHIBITED_SOURCE_NAMES:
                continue
            valid_obs_count += 1

        if valid_obs_count == 0:
            return False, "All attached observations derive from test fixtures or prohibited sources"

    # 6. Tags Inspection
    tags = getattr(indicator, "tags", None)
    if tags is None and isinstance(indicator, dict):
        tags = indicator.get("tags")
    if tags:
        for t in tags:
            tl = str(t).strip().lower()
            if tl in ("synthetic", "test", "demo", "sample", "quarantined", "quarantined:test_data"):
                return False, f"Record contains prohibited test tag: '{t}'"

    return True, None
