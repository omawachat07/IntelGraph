"""
AlienVault OTX (Open Threat Exchange) Read-Only Enrichment Adapter.
Provides on-demand, analyst-initiated query capabilities for domains, IPs, and file hashes.
Enforces strict security boundaries: read-only queries, 5s timeout, 512KB payload bounds,
in-memory TTL caching, and zero secret logging.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

import requests
from pydantic import BaseModel, Field

from intelgraph.config import config
from intelgraph.indicators.types import IOCType
from intelgraph.logging_config import logger


def is_valid_pulse_id(pulse_id: str | None) -> bool:
    """
    Validate that pulse_id is a safe, valid AlienVault OTX pulse identifier.
    Must be a 24-character hexadecimal MongoDB ObjectId or safe alphanumeric slug (16-64 chars).
    Rejects paths, slashes, query parameters, spaces, or script injections.
    """
    if not pulse_id or not isinstance(pulse_id, str):
        return False
    pid = pulse_id.strip()
    return bool(re.fullmatch(r"^[a-fA-F0-9]{24}$", pid)) or bool(re.fullmatch(r"^[a-zA-Z0-9_-]{16,64}$", pid))


def get_otx_pulse_web_url(pulse_id: str | None) -> str | None:
    """
    Return the official web URL for an AlienVault OTX pulse if valid, else None.
    Never constructs links from untrusted input or invalid identifiers.
    """
    if is_valid_pulse_id(pulse_id):
        assert pulse_id is not None
        return f"https://otx.alienvault.com/pulse/{pulse_id.strip()}"
    return None


class OTXPulseObservable(BaseModel):
    """Observable/IOC associated with a threat pulse report."""

    indicator: str
    type: str = "unknown"
    description: str | None = None


class OTXPulse(BaseModel):
    """Detailed threat pulse report metadata from AlienVault OTX."""

    id: str | None = None
    name: str = "Untitled Threat Pulse"
    description: str | None = None
    author_name: str | None = None
    created: str | None = None
    modified: str | None = None
    tags: list[str] = Field(default_factory=list)
    adversary: str | None = None
    malware_families: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    indicators: list[OTXPulseObservable] = Field(default_factory=list)
    indicator_count: int = 0

    @property
    def web_url(self) -> str | None:
        """Official AlienVault OTX web link for this pulse."""
        return get_otx_pulse_web_url(self.id)


class OTXPulseDetailResult(BaseModel):
    """Result of querying the official OTX pulse detail endpoint."""

    pulse_id: str
    success: bool
    pulse: OTXPulse | None = None
    cached: bool = False
    error_message: str | None = None


class OTXEnrichmentResult(BaseModel):
    """Normalized threat context retrieved from AlienVault OTX."""

    indicator_value: str
    indicator_type: str
    success: bool
    pulse_count: int = 0
    pulse_names: list[str] = Field(default_factory=list)
    pulses: list[OTXPulse] = Field(default_factory=list)
    threat_names: list[str] = Field(default_factory=list)
    malware_families: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    country_name: str | None = None
    asn: str | None = None
    cached: bool = False
    queried_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    error_message: str | None = None


class AlienVaultOTXClient:
    """
    Read-only client for querying AlienVault OTX REST API endpoints.
    Never transmits user indicator data beyond standard REST path lookup.
    """

    INDICATORS_BASE_URL = "https://otx.alienvault.com/api/v1/indicators"
    PULSES_BASE_URL = "https://otx.alienvault.com/api/v1/pulses"

    def __init__(self, cache_ttl_seconds: int = 3600):
        self.cache_ttl = cache_ttl_seconds
        # In-memory cache for indicator queries: (ioc_type, value) -> (timestamp, OTXEnrichmentResult)
        self._cache: dict[tuple[str, str], tuple[float, OTXEnrichmentResult]] = {}
        # In-memory cache for pulse details: pulse_id -> (timestamp, OTXPulseDetailResult)
        self._pulse_cache: dict[str, tuple[float, OTXPulseDetailResult]] = {}

    def get_endpoint_url(self, ioc_type: IOCType, value: str) -> str | None:
        """Map IOC type to official AlienVault OTX general indicator endpoint."""
        val = value.strip()
        if ioc_type == IOCType.DOMAIN:
            return f"{self.INDICATORS_BASE_URL}/domain/{val}/general"
        elif ioc_type == IOCType.IPV4:
            return f"{self.INDICATORS_BASE_URL}/IPv4/{val}/general"
        elif ioc_type == IOCType.IPV6:
            return f"{self.INDICATORS_BASE_URL}/IPv6/{val}/general"
        elif ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
            return f"{self.INDICATORS_BASE_URL}/file/{val}/general"
        return None

    def get_pulse_detail_endpoint_url(self, pulse_id: str | None) -> str | None:
        """Map pulse ID to official AlienVault OTX pulse detail endpoint."""
        if is_valid_pulse_id(pulse_id):
            assert pulse_id is not None
            return f"{self.PULSES_BASE_URL}/{pulse_id.strip()}"
        return None

    def query_indicator(
        self,
        ioc_type: IOCType,
        value: str,
        api_key: str | None = None,
    ) -> OTXEnrichmentResult:
        """
        Query AlienVault OTX for indicator threat intelligence context.
        Operates only on analyst request; never auto-invoked during ingestion.
        """
        clean_val = value.strip()
        type_str = ioc_type.value

        # Check in-memory cache
        cache_key = (type_str, clean_val)
        now = time.time()
        if cache_key in self._cache:
            cached_time, cached_result = self._cache[cache_key]
            if now - cached_time < self.cache_ttl:
                copy_dict = cached_result.model_dump()
                copy_dict["cached"] = True
                return OTXEnrichmentResult(**copy_dict)

        url = self.get_endpoint_url(ioc_type, clean_val)
        if not url:
            return OTXEnrichmentResult(
                indicator_value=clean_val,
                indicator_type=type_str,
                success=False,
                error_message=f"Enrichment endpoint not supported for IOC type '{type_str}'",
            )

        # Determine effective API key (configured env/setting takes precedence or passed parameter)
        effective_key = api_key or config.otx_api_key

        headers = {
            "Accept": "application/json",
            "User-Agent": f"IntelGraph-Workbench/{config.app_version} (Threat Intel Pair Program)",
        }
        if effective_key and effective_key.strip():
            headers["X-OTX-API-KEY"] = effective_key.strip()

        try:
            logger.info(f"Querying AlienVault OTX for {type_str} indicator: {clean_val}")
            response = requests.get(
                url,
                headers=headers,
                timeout=config.otx_timeout_seconds,
                stream=True,
            )

            # Handle rate limiting
            if response.status_code == 429:
                return OTXEnrichmentResult(
                    indicator_value=clean_val,
                    indicator_type=type_str,
                    success=False,
                    error_message="AlienVault OTX rate limit exceeded (HTTP 429). Please wait before requesting additional lookups.",
                )

            # Handle auth failure
            if response.status_code in (401, 403):
                return OTXEnrichmentResult(
                    indicator_value=clean_val,
                    indicator_type=type_str,
                    success=False,
                    error_message="AlienVault OTX request unauthorized (HTTP 403). An API key may be required for this query.",
                )

            # Handle unknown indicator (404 in OTX means no pulses recorded)
            if response.status_code == 404:
                result = OTXEnrichmentResult(
                    indicator_value=clean_val,
                    indicator_type=type_str,
                    success=True,
                    pulse_count=0,
                    error_message=None,
                )
                self._cache[cache_key] = (now, result)
                return result

            # Fail on other HTTP errors
            if response.status_code != 200:
                return OTXEnrichmentResult(
                    indicator_value=clean_val,
                    indicator_type=type_str,
                    success=False,
                    error_message=f"OTX API error: HTTP status {response.status_code}",
                )

            # Enforce 512 KB payload size ceiling to prevent memory exhaustion
            raw_bytes = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                raw_bytes.extend(chunk)
                if len(raw_bytes) > config.otx_max_response_bytes:
                    return OTXEnrichmentResult(
                        indicator_value=clean_val,
                        indicator_type=type_str,
                        success=False,
                        error_message=f"Response payload exceeded safe ceiling of {config.otx_max_response_bytes} bytes",
                    )

            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))

            # Extract intelligence attributes
            pulse_info = data.get("pulse_info", {})
            pulses_raw = pulse_info.get("pulses", [])
            pulse_count = pulse_info.get("count", len(pulses_raw))

            pulse_objects: list[OTXPulse] = []
            tags_set = set()
            malware_set = set()
            adversary_set = set()

            for p in pulses_raw:
                if not isinstance(p, dict):
                    continue

                raw_id = p.get("id")
                valid_id = (
                    str(raw_id).strip() if is_valid_pulse_id(str(raw_id) if raw_id is not None else None) else None
                )
                name = (p.get("name") or "").strip() or "Untitled Threat Pulse"
                desc = p.get("description")
                author = p.get("author_name")
                created = p.get("created")
                modified = p.get("modified")

                p_tags = [str(t).strip() for t in p.get("tags", []) if t]
                for tag in p_tags:
                    tags_set.add(tag)

                p_malware: list[str] = []
                for mal in p.get("malware_families", []):
                    if isinstance(mal, dict):
                        m_name = mal.get("display_name") or mal.get("name", "")
                        if m_name:
                            p_malware.append(str(m_name).strip())
                            malware_set.add(str(m_name).strip())
                    elif isinstance(mal, str) and mal.strip():
                        p_malware.append(mal.strip())
                        malware_set.add(mal.strip())

                adv = p.get("adversary")
                if adv and str(adv).strip():
                    adversary_set.add(str(adv).strip())

                p_refs = [str(r).strip() for r in p.get("references", []) if r]

                # Parse observables if included in pulse payload
                p_obs: list[OTXPulseObservable] = []
                raw_indicators = p.get("indicators", [])
                if isinstance(raw_indicators, list):
                    for ind_item in raw_indicators[:50]:  # limit to 50 for safety
                        if isinstance(ind_item, dict):
                            val = ind_item.get("indicator") or ind_item.get("value") or ""
                            if val:
                                p_obs.append(
                                    OTXPulseObservable(
                                        indicator=str(val),
                                        type=str(ind_item.get("type", "unknown")),
                                        description=ind_item.get("description") or ind_item.get("title"),
                                    )
                                )
                        elif isinstance(ind_item, str) and ind_item.strip():
                            p_obs.append(OTXPulseObservable(indicator=ind_item.strip(), type="unknown"))

                ind_cnt = p.get("indicator_count") or len(p_obs)

                pulse_obj = OTXPulse(
                    id=valid_id,
                    name=name,
                    description=str(desc).strip() if desc else None,
                    author_name=str(author).strip() if author else None,
                    created=str(created).strip() if created else None,
                    modified=str(modified).strip() if modified else None,
                    tags=p_tags,
                    adversary=str(adv).strip() if adv else None,
                    malware_families=p_malware,
                    references=p_refs,
                    indicators=p_obs,
                    indicator_count=int(ind_cnt),
                )
                pulse_objects.append(pulse_obj)

            pulse_names = [p.name for p in pulse_objects][:15]

            # Geolocation / ASN metadata if available
            country_name = data.get("country_name") or data.get("country_code")
            asn = data.get("asn")

            result = OTXEnrichmentResult(
                indicator_value=clean_val,
                indicator_type=type_str,
                success=True,
                pulse_count=pulse_count,
                pulse_names=pulse_names,
                pulses=pulse_objects,
                threat_names=sorted(list(adversary_set)),
                malware_families=sorted(list(malware_set)),
                tags=sorted(list(tags_set))[:20],
                country_name=country_name,
                asn=asn,
                error_message=None,
            )

            # Cache the successful result
            self._cache[cache_key] = (now, result)
            return result

        except requests.exceptions.Timeout:
            return OTXEnrichmentResult(
                indicator_value=clean_val,
                indicator_type=type_str,
                success=False,
                error_message=f"Request timed out after {config.otx_timeout_seconds}s connecting to AlienVault OTX",
            )
        except requests.exceptions.ConnectionError:
            return OTXEnrichmentResult(
                indicator_value=clean_val,
                indicator_type=type_str,
                success=False,
                error_message="Network connection error connecting to AlienVault OTX endpoint (check internet connectivity)",
            )
        except Exception as e:
            logger.error(f"Error querying OTX for {clean_val}: {e}")
            return OTXEnrichmentResult(
                indicator_value=clean_val,
                indicator_type=type_str,
                success=False,
                error_message=f"Unexpected enrichment error: {type(e).__name__}",
            )

    def get_pulse_details(
        self,
        pulse_id: str | None,
        api_key: str | None = None,
    ) -> OTXPulseDetailResult:
        """
        Query the official AlienVault OTX pulse-detail endpoint.
        Returns full report metadata and associated observables.
        """
        if not is_valid_pulse_id(pulse_id):
            return OTXPulseDetailResult(
                pulse_id=pulse_id or "",
                success=False,
                error_message="Invalid or missing pulse ID format. Must be a valid 24-hex or alphanumeric identifier.",
            )

        assert pulse_id is not None
        clean_id = pulse_id.strip()

        # Check in-memory cache
        now = time.time()
        if clean_id in self._pulse_cache:
            cached_time, cached_result = self._pulse_cache[clean_id]
            if now - cached_time < self.cache_ttl:
                copy_dict = cached_result.model_dump()
                copy_dict["cached"] = True
                return OTXPulseDetailResult(**copy_dict)

        url = self.get_pulse_detail_endpoint_url(clean_id)
        if not url:
            return OTXPulseDetailResult(
                pulse_id=clean_id,
                success=False,
                error_message=f"Invalid endpoint for pulse ID: '{clean_id}'",
            )

        effective_key = api_key or config.otx_api_key
        headers = {
            "Accept": "application/json",
            "User-Agent": f"IntelGraph-Workbench/{config.app_version} (Threat Intel Pair Program)",
        }
        if effective_key and effective_key.strip():
            headers["X-OTX-API-KEY"] = effective_key.strip()

        try:
            logger.info(f"Querying AlienVault OTX pulse detail for: {clean_id}")
            response = requests.get(
                url,
                headers=headers,
                timeout=config.otx_timeout_seconds,
                stream=True,
            )

            if response.status_code == 429:
                return OTXPulseDetailResult(
                    pulse_id=clean_id,
                    success=False,
                    error_message="AlienVault OTX rate limit exceeded (HTTP 429).",
                )

            if response.status_code in (401, 403):
                return OTXPulseDetailResult(
                    pulse_id=clean_id,
                    success=False,
                    error_message="AlienVault OTX request unauthorized (HTTP 403).",
                )

            if response.status_code == 404:
                result = OTXPulseDetailResult(
                    pulse_id=clean_id,
                    success=False,
                    error_message="Pulse not found on AlienVault OTX (HTTP 404).",
                )
                self._pulse_cache[clean_id] = (now, result)
                return result

            if response.status_code != 200:
                return OTXPulseDetailResult(
                    pulse_id=clean_id,
                    success=False,
                    error_message=f"OTX API error: HTTP status {response.status_code}",
                )

            raw_bytes = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                raw_bytes.extend(chunk)
                if len(raw_bytes) > config.otx_max_response_bytes:
                    return OTXPulseDetailResult(
                        pulse_id=clean_id,
                        success=False,
                        error_message=f"Response payload exceeded safe ceiling of {config.otx_max_response_bytes} bytes",
                    )

            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            if not isinstance(data, dict):
                return OTXPulseDetailResult(
                    pulse_id=clean_id,
                    success=False,
                    error_message="Malformed JSON response from OTX pulse detail endpoint.",
                )

            # Parse observables
            p_obs: list[OTXPulseObservable] = []
            raw_indicators = data.get("indicators", [])
            if isinstance(raw_indicators, list):
                for ind_item in raw_indicators[:100]:  # Cap at 100
                    if isinstance(ind_item, dict):
                        val = ind_item.get("indicator") or ind_item.get("value") or ""
                        if val:
                            p_obs.append(
                                OTXPulseObservable(
                                    indicator=str(val),
                                    type=str(ind_item.get("type", "unknown")),
                                    description=ind_item.get("description") or ind_item.get("title"),
                                )
                            )
                    elif isinstance(ind_item, str) and ind_item.strip():
                        p_obs.append(OTXPulseObservable(indicator=ind_item.strip(), type="unknown"))

            p_malware: list[str] = []
            for mal in data.get("malware_families", []):
                if isinstance(mal, dict):
                    m_name = mal.get("display_name") or mal.get("name", "")
                    if m_name:
                        p_malware.append(str(m_name).strip())
                elif isinstance(mal, str) and mal.strip():
                    p_malware.append(mal.strip())

            desc = data.get("description")
            author = data.get("author_name")
            created = data.get("created")
            modified = data.get("modified")
            adv = data.get("adversary")

            pulse = OTXPulse(
                id=clean_id,
                name=(data.get("name") or "Untitled Threat Pulse").strip(),
                description=str(desc).strip() if desc else None,
                author_name=str(author).strip() if author else None,
                created=str(created).strip() if created else None,
                modified=str(modified).strip() if modified else None,
                tags=[str(t).strip() for t in data.get("tags", []) if t],
                adversary=str(adv).strip() if adv else None,
                malware_families=p_malware,
                references=[str(r).strip() for r in data.get("references", []) if r],
                indicators=p_obs,
                indicator_count=int(data.get("indicator_count") or len(p_obs)),
            )

            result = OTXPulseDetailResult(
                pulse_id=clean_id,
                success=True,
                pulse=pulse,
                cached=False,
            )
            self._pulse_cache[clean_id] = (now, result)
            return result

        except requests.exceptions.Timeout:
            return OTXPulseDetailResult(
                pulse_id=clean_id,
                success=False,
                error_message=f"Request timed out after {config.otx_timeout_seconds}s connecting to AlienVault OTX",
            )
        except requests.exceptions.ConnectionError:
            return OTXPulseDetailResult(
                pulse_id=clean_id,
                success=False,
                error_message="Network connection error connecting to AlienVault OTX",
            )
        except Exception as e:
            logger.error(f"Error querying OTX pulse detail for {clean_id}: {e}")
            return OTXPulseDetailResult(
                pulse_id=clean_id,
                success=False,
                error_message=f"Unexpected error: {type(e).__name__}",
            )

    def clear_cache(self) -> None:
        """Clear client in-memory cache for both indicators and pulse details."""
        self._cache.clear()
        self._pulse_cache.clear()


# Module singleton
otx_client = AlienVaultOTXClient()
