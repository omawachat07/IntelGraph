"""
Unit tests for Milestone 2 - IOC Ingestion Engine.
Covers indicator classification, normalization, defanging, deduplication, and rejection tracking.
"""

from pathlib import Path

from intelgraph.indicators.types import (
    IOCType,
    detect_and_normalize_ioc,
    refang,
    validate_and_normalize_domain,
    validate_and_normalize_hash,
    validate_and_normalize_ipv4,
    validate_and_normalize_ipv6,
)
from intelgraph.ingestion.parser import IngestionEngine, parse_reliability


def test_refang_utilities():
    """Verify defanged formats are safely restored."""
    assert refang("example[.]com") == "example.com"
    assert refang("hxxps://malware[.]example[.]org/path") == "malware.example.org"
    assert refang("192[.]0[.]2[.]1") == "192.0.2.1"
    assert refang("user[@]test[.]com") == "user@test.com"


def test_domain_validation():
    """Verify domain normalization and syntax constraints."""
    # Valid domains
    ok, norm, err = validate_and_normalize_domain("EXAMPLE.COM.")
    assert ok is True
    assert norm == "example.com"
    assert err is None

    ok, norm, _ = validate_and_normalize_domain("sub-domain.internal-threat.example.net")
    assert ok is True
    assert norm == "sub-domain.internal-threat.example.net"

    # Defanged
    ok, norm, _ = validate_and_normalize_domain("c2-server[.]example[.]org")
    assert ok is True
    assert norm == "c2-server.example.org"

    # Invalid domains
    assert validate_and_normalize_domain("")[0] is False
    assert validate_and_normalize_domain("nodots")[0] is False
    assert validate_and_normalize_domain("-leadinghyphen.com")[0] is False
    assert validate_and_normalize_domain("192.0.2.1")[0] is False  # IP should not pass as domain


def test_ipv4_validation():
    """Verify IPv4 validation via ipaddress."""
    # Valid
    ok, norm, err = validate_and_normalize_ipv4("192.0.2.45")
    assert ok is True
    assert norm == "192.0.2.45"
    assert err is None

    # With port or defanging
    ok, norm, _ = validate_and_normalize_ipv4("198.51.100.14:8443")
    assert ok is True
    assert norm == "198.51.100.14"

    ok, norm, _ = validate_and_normalize_ipv4("203[.]0[.]113[.]88")
    assert ok is True
    assert norm == "203.0.113.88"

    # Invalid
    ok, _, err = validate_and_normalize_ipv4("999.999.999.999")
    assert ok is False
    assert "Invalid IPv4" in err


def test_ipv6_validation():
    """Verify IPv6 validation via ipaddress."""
    ok, norm, err = validate_and_normalize_ipv6("2001:db8:85a3::8a2e:370:7334")
    assert ok is True
    assert norm == "2001:db8:85a3::8a2e:370:7334"
    assert err is None

    # Bracketed
    ok, norm, _ = validate_and_normalize_ipv6("[2001:db8::1]")
    assert ok is True
    assert norm == "2001:db8::1"

    # Invalid
    ok, _, err = validate_and_normalize_ipv6("2001:zzzz::1")
    assert ok is False
    assert "Invalid IPv6" in err


def test_hash_validation():
    """Verify MD5, SHA-1, and SHA-256 validation."""
    md5_val = "44d88612fea8a8f36de82e1278abb02f"
    sha1_val = "3395856ce81f2b7382dee72602f798b642f14140"
    sha256_val = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    # MD5
    ok, norm, detected, _ = validate_and_normalize_hash(md5_val.upper())
    assert ok is True
    assert norm == md5_val
    assert detected == IOCType.MD5

    # SHA-1
    ok, norm, detected, _ = validate_and_normalize_hash(sha1_val)
    assert ok is True
    assert detected == IOCType.SHA1

    # SHA-256
    ok, norm, detected, _ = validate_and_normalize_hash(sha256_val)
    assert ok is True
    assert detected == IOCType.SHA256

    # Invalid length
    ok, _, _, err = validate_and_normalize_hash("abcdef12345")
    assert ok is False
    assert "Invalid hash length" in err

    # Non-hex characters
    ok, _, _, err = validate_and_normalize_hash("44d88612fea8a8f36de82e1278abb02z")
    assert ok is False
    assert "hexadecimal" in err


def test_auto_detection():
    """Verify auto-detection of IOC types."""
    assert detect_and_normalize_ioc("192.0.2.1")[2] == IOCType.IPV4
    assert detect_and_normalize_ioc("2001:db8::1")[2] == IOCType.IPV6
    assert detect_and_normalize_ioc("threat.example.com")[2] == IOCType.DOMAIN
    assert detect_and_normalize_ioc("44d88612fea8a8f36de82e1278abb02f")[2] == IOCType.MD5
    assert detect_and_normalize_ioc("3395856ce81f2b7382dee72602f798b642f14140")[2] == IOCType.SHA1
    assert (
        detect_and_normalize_ioc("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")[2]
        == IOCType.SHA256
    )


def test_reliability_parser():
    """Verify Admiralty scale and numerical reliability parsing."""
    assert parse_reliability("A") == 0.95
    assert parse_reliability("B") == 0.80
    assert parse_reliability("E") == 0.20
    assert parse_reliability("85%") == 0.85
    assert parse_reliability(0.9) == 0.9
    assert parse_reliability(100) == 1.0


def test_synthetic_json_ingestion():
    """Verify ingesting the synthetic JSON dataset."""
    sample_file = Path("data/samples/threat_intel_sample.json")
    assert sample_file.exists(), "Sample JSON file missing"

    engine = IngestionEngine()
    indicators, summary = engine.ingest_json(sample_file)

    assert summary.total_records == 15
    assert summary.accepted_records == 11
    assert summary.duplicate_records == 1  # c2-listener.example.org reported twice
    assert summary.rejected_records == 3  # 999.999..., bad_hex..., invalid_domain...

    # Verify deduplication preserved observations
    c2_record = next(r for r in indicators if r.normalized_value == "c2-listener.example.org")
    assert c2_record.observation_count == 2
    assert len(c2_record.observations) == 2
    sources = {obs.source_name for obs in c2_record.observations}
    assert "CERT-National" in sources
    assert "OSINT-HoneyNet" in sources


def test_synthetic_csv_ingestion():
    """Verify ingesting the synthetic CSV dataset."""
    sample_file = Path("data/samples/threat_intel_sample.csv")
    assert sample_file.exists(), "Sample CSV file missing"

    engine = IngestionEngine()
    indicators, summary = engine.ingest_csv(sample_file)

    assert summary.total_records == 15
    assert summary.accepted_records == 11
    assert summary.duplicate_records == 1
    assert summary.rejected_records == 3
    assert len(summary.rejections) == 3
