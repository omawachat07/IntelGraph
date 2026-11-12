"""
Indicator of Compromise (IOC) Types and Validation Logic.
Supports Domain, IPv4, IPv6, MD5, SHA-1, SHA-256 with defanging and normalization.
"""

import ipaddress
import re
from enum import Enum


class IOCType(str, Enum):
    """Supported Indicator Types."""

    DOMAIN = "domain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


# Regex definitions
HEX_REGEX = re.compile(r"^[0-9a-fA-F]+$")
# RFC 1035 / RFC 1123 compliant domain regex
DOMAIN_REGEX = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def refang(value: str) -> str:
    """
    Remove common security defanging artifacts.
    e.g. hxxp:// -> http://, [.] -> ., [:] -> :, me[@]domain -> me@domain
    """
    cleaned = value.strip()
    # Strip URL schemes if present
    cleaned = re.sub(r"^hxxps?://", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE)
    # Strip paths or port if it was formatted as a URL
    cleaned = cleaned.split("/")[0].split("?")[0].split("#")[0]
    # Defanged brackets
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    cleaned = cleaned.replace("[:]", ":").replace("(:)", ":")
    cleaned = cleaned.replace("[at]", "@").replace("[@]", "@")
    return cleaned.strip()


def validate_and_normalize_ipv4(value: str) -> tuple[bool, str, str | None]:
    """
    Validate and normalize IPv4 address using Python's ipaddress library.
    Returns: (is_valid, normalized_value, error_message)
    """
    cleaned = refang(value)
    # Remove port if present (e.g. 192.0.2.1:8080)
    if ":" in cleaned and not cleaned.startswith("["):
        parts = cleaned.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            cleaned = parts[0]

    try:
        ip_obj = ipaddress.IPv4Address(cleaned)
        return True, str(ip_obj), None
    except ipaddress.AddressValueError as e:
        return False, value, f"Invalid IPv4 address: {e}"


def validate_and_normalize_ipv6(value: str) -> tuple[bool, str, str | None]:
    """
    Validate and normalize IPv6 address using Python's ipaddress library.
    Returns: (is_valid, normalized_value, error_message)
    """
    cleaned = refang(value)
    # Strip enclosing brackets e.g. [2001:db8::1]
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned.split("]")[0].lstrip("[")

    try:
        ip_obj = ipaddress.IPv6Address(cleaned)
        return True, str(ip_obj), None
    except ipaddress.AddressValueError as e:
        return False, value, f"Invalid IPv6 address: {e}"


def validate_and_normalize_domain(value: str) -> tuple[bool, str, str | None]:
    """
    Validate and normalize Domain name safely.
    Removes trailing dots, lowercases, verifies label lengths and RFC syntax.
    Returns: (is_valid, normalized_value, error_message)
    """
    cleaned = refang(value).lower().rstrip(".")
    if not cleaned:
        return False, value, "Domain cannot be empty"

    if len(cleaned) > 253:
        return False, value, f"Domain exceeds maximum length of 253 chars (len={len(cleaned)})"

    # Avoid classifying IP addresses as domains
    try:
        ipaddress.ip_address(cleaned)
        return False, value, "Value is an IP address, not a domain"
    except ValueError:
        pass

    labels = cleaned.split(".")
    if len(labels) < 2:
        return False, value, "Domain must contain at least one dot separating name and TLD"

    for label in labels:
        if not label:
            return False, value, "Domain contains empty label"
        if len(label) > 63:
            return False, value, f"Domain label '{label}' exceeds 63 characters"
        if label.startswith("-") or label.endswith("-"):
            return False, value, f"Domain label '{label}' cannot start or end with a hyphen"

    if not DOMAIN_REGEX.match(cleaned):
        return False, value, "Domain contains invalid characters or does not meet RFC syntax"

    return True, cleaned, None


def validate_and_normalize_url(value: str) -> tuple[bool, str, str | None]:
    """
    Validate and normalize HTTP/HTTPS URL according to RFC 3986.
    Refangs hxxp/brackets and validates scheme and host.
    Returns: (is_valid, normalized_url, error_message)
    """
    from urllib.parse import urlparse, urlunparse

    cleaned = value.strip()
    # Refang scheme
    cleaned = re.sub(
        r"^hxxps?://", lambda m: "https://" if "s" in m.group(0).lower() else "http://", cleaned, flags=re.IGNORECASE
    )
    # Refang host dots/brackets
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")

    if not cleaned.lower().startswith(("http://", "https://")):
        cleaned = "http://" + cleaned

    try:
        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return False, value, f"Unsupported URL scheme '{scheme}'. Only http and https are supported."

        netloc = parsed.netloc.lower()
        if not netloc:
            return False, value, "URL missing valid host component"

        # Validate host component (domain or IP)
        host = parsed.hostname or ""
        if not host:
            return False, value, "URL host is invalid"

        # Recompose normalized URL
        norm_url = urlunparse(
            (
                scheme,
                netloc,
                parsed.path or "/",
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )
        return True, norm_url, None
    except Exception as e:
        return False, value, f"URL normalization failed: {e}"


def validate_and_normalize_hash(
    value: str, expected_type: IOCType | None = None
) -> tuple[bool, str, IOCType | None, str | None]:
    """
    Validate and normalize MD5, SHA-1, or SHA-256 hash.
    Preserves exact hex characters in lower-case canonical form.
    Returns: (is_valid, normalized_value, detected_type, error_message)
    """
    cleaned = value.strip().lower()
    if not HEX_REGEX.match(cleaned):
        return False, value, None, "Hash must contain only hexadecimal characters (0-9, a-f)"

    length_map = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}

    detected_type = length_map.get(len(cleaned))
    if not detected_type:
        return (
            False,
            value,
            None,
            f"Invalid hash length ({len(cleaned)} chars). Expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256)",
        )

    if expected_type and detected_type != expected_type:
        return (
            False,
            value,
            detected_type,
            f"Provided type '{expected_type.value}' does not match hash length for {detected_type.value}",
        )

    return True, cleaned, detected_type, None


def detect_and_normalize_ioc(
    value: str, suggested_type: str | None = None
) -> tuple[bool, str, IOCType | None, str | None]:
    """
    Detect indicator type and normalize value.
    If suggested_type is provided, validates strictly against it;
    otherwise, infers the type automatically.
    Returns: (is_valid, normalized_value, ioc_type, error_message)
    """
    raw_clean = value.strip()
    if not raw_clean:
        return False, value, None, "Indicator value is empty"

    # Normalize suggested_type string
    target_type: IOCType | None = None
    if suggested_type:
        st = suggested_type.strip().lower().replace("-", "")
        for t in IOCType:
            if t.value.replace("-", "") == st:
                target_type = t
                break
        if not target_type:
            return False, value, None, f"Unsupported indicator type: '{suggested_type}'"

    # If target type is specified, execute dedicated validator
    if target_type == IOCType.IPV4:
        valid, norm, err = validate_and_normalize_ipv4(raw_clean)
        return valid, norm, IOCType.IPV4 if valid else None, err

    if target_type == IOCType.IPV6:
        valid, norm, err = validate_and_normalize_ipv6(raw_clean)
        return valid, norm, IOCType.IPV6 if valid else None, err

    if target_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
        valid, norm, detected, err = validate_and_normalize_hash(raw_clean, expected_type=target_type)
        return valid, norm, detected if valid else None, err

    if target_type == IOCType.DOMAIN:
        valid, norm, err = validate_and_normalize_domain(raw_clean)
        return valid, norm, IOCType.DOMAIN if valid else None, err

    if target_type == IOCType.URL:
        valid, norm, err = validate_and_normalize_url(raw_clean)
        return valid, norm, IOCType.URL if valid else None, err

    # Automatic inference if no suggested type:
    # Check for explicit URL scheme or path structure
    if "://" in raw_clean or raw_clean.lower().startswith(("hxxp", "http", "https")):
        valid_u, norm_u, err_u = validate_and_normalize_url(raw_clean)
        if valid_u:
            return True, norm_u, IOCType.URL, None

    cleaned = refang(raw_clean)

    # 1. Check IP addresses first
    try:
        ip = ipaddress.ip_address(cleaned)
        if isinstance(ip, ipaddress.IPv4Address):
            return True, str(ip), IOCType.IPV4, None
        elif isinstance(ip, ipaddress.IPv6Address):
            return True, str(ip), IOCType.IPV6, None
    except ValueError:
        pass

    # 2. Check hashes (only if purely hex)
    if HEX_REGEX.match(cleaned):
        valid_h, norm_h, detected_h, err_h = validate_and_normalize_hash(cleaned)
        if valid_h and detected_h:
            return True, norm_h, detected_h, None

    # 3. Check domain
    valid_d, norm_d, err_d = validate_and_normalize_domain(cleaned)
    if valid_d:
        return True, norm_d, IOCType.DOMAIN, None

    return False, raw_clean, None, f"Could not determine valid IOC type: {err_d or 'format not recognized'}"
