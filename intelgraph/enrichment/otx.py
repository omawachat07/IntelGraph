"""
AlienVault OTX (Open Threat Exchange) Read-Only Enrichment Adapter.
Provides on-demand, analyst-initiated query capabilities for domains, IPs, and file hashes.
Enforces strict security boundaries: read-only queries, 5s timeout, 512KB payload bounds,
in-memory TTL caching, and zero secret logging.
"""

import json
import time
from datetime import datetime, timezone

import requests
from pydantic import BaseModel, Field

from intelgraph.config import config
from intelgraph.indicators.types import IOCType
from intelgraph.logging_config import logger


class OTXEnrichmentResult(BaseModel):
    """Normalized threat context retrieved from AlienVault OTX."""

    indicator_value: str
    indicator_type: str
    success: bool
    pulse_count: int = 0
    pulse_names: list[str] = Field(default_factory=list)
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

    BASE_URL = "https://otx.alienvault.com/api/v1/indicators"

    def __init__(self, cache_ttl_seconds: int = 3600):
        self.cache_ttl = cache_ttl_seconds
        # In-memory cache: (ioc_type, value) -> (timestamp, OTXEnrichmentResult)
        self._cache: dict[tuple[str, str], tuple[float, OTXEnrichmentResult]] = {}

    def get_endpoint_url(self, ioc_type: IOCType, value: str) -> str | None:
        """Map IOC type to official AlienVault OTX general indicator endpoint."""
        val = value.strip()
        if ioc_type == IOCType.DOMAIN:
            return f"{self.BASE_URL}/domain/{val}/general"
        elif ioc_type == IOCType.IPV4:
            return f"{self.BASE_URL}/IPv4/{val}/general"
        elif ioc_type == IOCType.IPV6:
            return f"{self.BASE_URL}/IPv6/{val}/general"
        elif ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
            return f"{self.BASE_URL}/file/{val}/general"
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
                # Return cached copy marked as cached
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
            pulses = pulse_info.get("pulses", [])
            pulse_count = pulse_info.get("count", len(pulses))

            pulse_names = [p.get("name") for p in pulses if p.get("name")][:15]

            # Tags & adversary references
            tags_set = set()
            malware_set = set()
            adversary_set = set()

            for p in pulses:
                for tag in p.get("tags", []):
                    tags_set.add(tag)
                for mal in p.get("malware_families", []):
                    if isinstance(mal, dict):
                        malware_set.add(mal.get("display_name") or mal.get("name", ""))
                    elif isinstance(mal, str):
                        malware_set.add(mal)
                adv = p.get("adversary")
                if adv:
                    adversary_set.add(adv)

            # Geolocation / ASN metadata if available
            country_name = data.get("country_name") or data.get("country_code")
            asn = data.get("asn")

            result = OTXEnrichmentResult(
                indicator_value=clean_val,
                indicator_type=type_str,
                success=True,
                pulse_count=pulse_count,
                pulse_names=pulse_names,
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

    def clear_cache(self) -> None:
        """Clear client in-memory cache."""
        self._cache.clear()


# Module singleton
otx_client = AlienVaultOTXClient()
