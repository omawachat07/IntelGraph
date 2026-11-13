"""
AlienVault OTX (Open Threat Exchange) Read-Only Enrichment Adapter.
Provides on-demand, analyst-initiated query capabilities for domains, IPs, and file hashes.
Enforces strict security boundaries: read-only queries, 5s timeout, 512KB per-page payload bounds,
in-memory TTL caching, safe pagination URL validation, and zero secret logging.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from datetime import datetime, timezone
from enum import Enum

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


def is_safe_otx_pagination_url(url: str | None, pulse_id: str) -> bool:
    """
    Validate that an OTX pagination URL strictly targets the official OTX pulse indicators endpoint.
    Prevents SSRF, scheme tampering, host redirection, or path traversal.
    """
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme != "https":
            return False
        if parsed.netloc.lower() not in ("otx.alienvault.com",):
            return False
        expected_path = f"/api/v1/pulses/{pulse_id.strip()}/indicators"
        if parsed.path.rstrip("/") != expected_path:
            return False
        return True
    except Exception:
        return False


def extract_pulse_series_identifier(name: str | None) -> str | None:
    """
    Extract publication series title or automated feed prefix from a pulse report name.
    Detects recurring patterns such as 'SeriesName | Date | Part' or 'SeriesName: Date'.
    """
    if not name or not isinstance(name, str):
        return None
    name_clean = name.strip()
    if "|" in name_clean:
        prefix = name_clean.split("|")[0].strip()
        if len(prefix) >= 3:
            return prefix
    if ":" in name_clean:
        prefix = name_clean.split(":")[0].strip()
        if len(prefix) >= 3:
            return prefix
    m = re.match(
        r"^([A-Za-z0-9_\s]{4,})\s*-\s*(?:20\d\d|[0-9]|Part|Vol|Daily|Issue)",
        name_clean,
        re.IGNORECASE,
    )
    if m:
        return m.group(1).strip()
    return None


def detect_publication_series(pulses: list[OTXPulse]) -> dict[str, list[OTXPulse]]:
    """
    Detect recurring publication series, automated feeds, or author groupings across pulse reports.
    Returns a mapping of series_identifier -> list of OTXPulse objects (only for series with >= 2 pulses).
    Used to inform analysts that repeated pulses from the same series do not represent independent corroboration.
    """
    series_groups: dict[str, list[OTXPulse]] = {}
    title_groups: dict[str, list[OTXPulse]] = {}

    for pulse in pulses:
        series_name = extract_pulse_series_identifier(pulse.name)
        if series_name:
            title_groups.setdefault(series_name, []).append(pulse)

    for series_name, grouped_pulses in title_groups.items():
        if len(grouped_pulses) >= 2:
            series_groups[series_name] = grouped_pulses

    author_groups: dict[str, list[OTXPulse]] = {}
    for pulse in pulses:
        if pulse.author_name and pulse.author_name.strip():
            author_groups.setdefault(pulse.author_name.strip(), []).append(pulse)

    for author_name, grouped_pulses in author_groups.items():
        if len(grouped_pulses) >= 2:
            series_key = f"Author: {author_name}"
            if not any(
                set(p.id for p in grouped_pulses).issubset(set(p.id for p in existing))
                for existing in series_groups.values()
            ):
                series_groups[series_key] = grouped_pulses

    return series_groups


class OTXPulseSearchOutcome(str, Enum):
    """Outcome classification for targeted pulse observable searches."""

    EXACT_MATCH_FOUND = "exact_match_found"
    NOT_FOUND_EXHAUSTIVE = "not_found_exhaustive"
    INCOMPLETE_BUDGET = "incomplete_budget"
    INCOMPLETE_ERROR = "incomplete_error"
    INCOMPLETE_RATE_LIMITED = "incomplete_rate_limited"
    INCOMPLETE_TIMEOUT = "incomplete_timeout"


class OTXPulseObservable(BaseModel):
    """Observable/IOC associated with a threat pulse report."""

    indicator: str
    type: str = "unknown"
    description: str | None = None
    created: str | None = None
    title: str | None = None
    role: str | None = None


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


class OTXPulseIndicatorsPage(BaseModel):
    """Single paginated page of observables from /api/v1/pulses/{pulse_id}/indicators."""

    pulse_id: str
    page_number: int
    success: bool
    total_count: int = 0
    observables: list[OTXPulseObservable] = Field(default_factory=list)
    has_next: bool = False
    next_url: str | None = None
    cached: bool = False
    error_message: str | None = None


class OTXPulseSearchResult(BaseModel):
    """Result of searching for a specific indicator inside an OTX pulse."""

    pulse_id: str
    searched_indicator: str
    outcome: OTXPulseSearchOutcome
    matched_observable: OTXPulseObservable | None = None
    total_reported_count: int = 0
    observables_retrieved: int = 0
    pages_checked: int = 0
    is_complete: bool = False
    pulse_name: str | None = None
    author_name: str | None = None
    error_message: str | None = None


class OTXPulseObservablesResult(BaseModel):
    """Result of retrieving observables page-by-page from /api/v1/pulses/{pulse_id}/indicators."""

    pulse_id: str
    success: bool
    total_reported_count: int = 0
    observables: list[OTXPulseObservable] = Field(default_factory=list)
    pages_checked: int = 0
    is_complete: bool = False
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
        # In-memory cache for paginated indicators pages: (pulse_id, page, limit) -> (timestamp, OTXPulseIndicatorsPage)
        self._page_cache: dict[tuple[str, int, int], tuple[float, OTXPulseIndicatorsPage]] = {}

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

    def get_pulse_indicators_endpoint_url(self, pulse_id: str | None, page: int = 1, limit: int = 100) -> str | None:
        """Map pulse ID to official AlienVault OTX paginated indicators endpoint."""
        if is_valid_pulse_id(pulse_id):
            assert pulse_id is not None
            return f"{self.PULSES_BASE_URL}/{pulse_id.strip()}/indicators?limit={limit}&page={page}"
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

        effective_key = api_key if api_key is not None else config.otx_api_key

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
            if response.status_code == 401:
                return OTXEnrichmentResult(
                    indicator_value=clean_val,
                    indicator_type=type_str,
                    success=False,
                    error_message="AlienVault OTX authentication failed (HTTP 401): Invalid or rejected API key.",
                )

            if response.status_code == 403:
                if not (effective_key and effective_key.strip()):
                    msg = "AlienVault OTX request unauthorized (HTTP 403): API key is missing. Please configure INTELGRAPH_OTX_API_KEY."
                else:
                    msg = "AlienVault OTX request unauthorized (HTTP 403): The configured API key was rejected by AlienVault OTX."
                return OTXEnrichmentResult(
                    indicator_value=clean_val,
                    indicator_type=type_str,
                    success=False,
                    error_message=msg,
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

            # Enforce 512 KB payload size ceiling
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
                    for ind_item in raw_indicators[:50]:
                        if isinstance(ind_item, dict):
                            val = ind_item.get("indicator") or ind_item.get("value") or ""
                            if val:
                                p_obs.append(
                                    OTXPulseObservable(
                                        indicator=str(val),
                                        type=str(ind_item.get("type", "unknown")),
                                        description=ind_item.get("description") or ind_item.get("title"),
                                        created=ind_item.get("created"),
                                        title=ind_item.get("title"),
                                        role=ind_item.get("role"),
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

        effective_key = api_key if api_key is not None else config.otx_api_key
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

            if response.status_code == 401:
                return OTXPulseDetailResult(
                    pulse_id=clean_id,
                    success=False,
                    error_message="AlienVault OTX authentication failed (HTTP 401): Invalid or rejected API key.",
                )

            if response.status_code == 403:
                if not (effective_key and effective_key.strip()):
                    msg = "AlienVault OTX request unauthorized (HTTP 403): API key is missing. Please configure INTELGRAPH_OTX_API_KEY."
                else:
                    msg = "AlienVault OTX request unauthorized (HTTP 403): The configured API key was rejected by AlienVault OTX."
                return OTXPulseDetailResult(
                    pulse_id=clean_id,
                    success=False,
                    error_message=msg,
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

            p_obs: list[OTXPulseObservable] = []
            raw_indicators = data.get("indicators", [])
            if isinstance(raw_indicators, list):
                for ind_item in raw_indicators[:100]:
                    if isinstance(ind_item, dict):
                        val = ind_item.get("indicator") or ind_item.get("value") or ""
                        if val:
                            p_obs.append(
                                OTXPulseObservable(
                                    indicator=str(val),
                                    type=str(ind_item.get("type", "unknown")),
                                    description=ind_item.get("description") or ind_item.get("title"),
                                    created=ind_item.get("created"),
                                    title=ind_item.get("title"),
                                    role=ind_item.get("role"),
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

    def get_pulse_indicators_page(
        self,
        pulse_id: str | None,
        page: int = 1,
        limit: int = 100,
        api_key: str | None = None,
        direct_url: str | None = None,
    ) -> OTXPulseIndicatorsPage:
        """
        Retrieve a single paginated page of pulse indicators from
        GET /api/v1/pulses/{pulse_id}/indicators.
        Supports page/limit parameters or validated direct 'next' URLs.
        Enforces per-page 512KB payload bounds and in-memory caching.
        """
        if not is_valid_pulse_id(pulse_id):
            return OTXPulseIndicatorsPage(
                pulse_id=pulse_id or "",
                page_number=page,
                success=False,
                error_message="Invalid or missing pulse ID format.",
            )

        assert pulse_id is not None
        clean_id = pulse_id.strip()

        # Check in-memory page cache
        cache_key = (clean_id, page, limit)
        now = time.time()
        if cache_key in self._page_cache:
            cached_time, cached_page = self._page_cache[cache_key]
            if now - cached_time < self.cache_ttl:
                copy_dict = cached_page.model_dump()
                copy_dict["cached"] = True
                return OTXPulseIndicatorsPage(**copy_dict)

        # Resolve URL
        if direct_url:
            if not is_safe_otx_pagination_url(direct_url, clean_id):
                return OTXPulseIndicatorsPage(
                    pulse_id=clean_id,
                    page_number=page,
                    success=False,
                    error_message=f"Untrusted or invalid pagination URL rejected: {direct_url}",
                )
            url = direct_url
        else:
            url = self.get_pulse_indicators_endpoint_url(clean_id, page=page, limit=limit)

        if not url:
            return OTXPulseIndicatorsPage(
                pulse_id=clean_id,
                page_number=page,
                success=False,
                error_message="Could not construct valid indicators endpoint URL.",
            )

        effective_key = api_key if api_key is not None else config.otx_api_key
        headers = {
            "Accept": "application/json",
            "User-Agent": f"IntelGraph-Workbench/{config.app_version} (Threat Intel Pair Program)",
        }
        if effective_key and effective_key.strip():
            headers["X-OTX-API-KEY"] = effective_key.strip()

        try:
            logger.info(f"Querying OTX pulse indicators page {page} for: {clean_id}")
            response = requests.get(
                url,
                headers=headers,
                timeout=config.otx_timeout_seconds,
                stream=True,
            )

            if response.status_code == 429:
                return OTXPulseIndicatorsPage(
                    pulse_id=clean_id,
                    page_number=page,
                    success=False,
                    error_message="AlienVault OTX rate limit exceeded (HTTP 429).",
                )

            if response.status_code == 401:
                return OTXPulseIndicatorsPage(
                    pulse_id=clean_id,
                    page_number=page,
                    success=False,
                    error_message="AlienVault OTX authentication failed (HTTP 401): Invalid or rejected API key.",
                )

            if response.status_code == 403:
                if not (effective_key and effective_key.strip()):
                    msg = "AlienVault OTX request unauthorized (HTTP 403): API key is missing. The pulse indicators endpoint requires authentication (configure INTELGRAPH_OTX_API_KEY)."
                else:
                    msg = "AlienVault OTX request unauthorized (HTTP 403): The configured API key was rejected by AlienVault OTX."
                return OTXPulseIndicatorsPage(
                    pulse_id=clean_id,
                    page_number=page,
                    success=False,
                    error_message=msg,
                )

            if response.status_code == 404:
                return OTXPulseIndicatorsPage(
                    pulse_id=clean_id,
                    page_number=page,
                    success=False,
                    error_message="Pulse indicators not found (HTTP 404).",
                )

            if response.status_code != 200:
                return OTXPulseIndicatorsPage(
                    pulse_id=clean_id,
                    page_number=page,
                    success=False,
                    error_message=f"OTX API error: HTTP status {response.status_code}",
                )

            # Enforce 512KB payload ceiling for this page
            raw_bytes = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                raw_bytes.extend(chunk)
                if len(raw_bytes) > config.otx_max_response_bytes:
                    return OTXPulseIndicatorsPage(
                        pulse_id=clean_id,
                        page_number=page,
                        success=False,
                        error_message=f"Page response payload exceeded safe ceiling of {config.otx_max_response_bytes} bytes",
                    )

            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            if not isinstance(data, dict):
                return OTXPulseIndicatorsPage(
                    pulse_id=clean_id,
                    page_number=page,
                    success=False,
                    error_message="Malformed JSON response from OTX pulse indicators endpoint.",
                )

            total_count = int(data.get("count", 0))
            next_url_raw = data.get("next")
            next_url = str(next_url_raw).strip() if next_url_raw else None
            has_next = bool(next_url)

            raw_results = data.get("results") or data.get("indicators") or []
            if not isinstance(raw_results, list):
                raw_results = []

            observables: list[OTXPulseObservable] = []
            for item in raw_results:
                if isinstance(item, dict):
                    ind_val = item.get("indicator") or item.get("value") or ""
                    if ind_val:
                        observables.append(
                            OTXPulseObservable(
                                indicator=str(ind_val).strip(),
                                type=str(item.get("type", "unknown")).strip(),
                                description=item.get("description") or item.get("title"),
                                created=item.get("created"),
                                title=item.get("title"),
                                role=item.get("role"),
                            )
                        )
                elif isinstance(item, str) and item.strip():
                    observables.append(OTXPulseObservable(indicator=item.strip(), type="unknown"))

            page_result = OTXPulseIndicatorsPage(
                pulse_id=clean_id,
                page_number=page,
                success=True,
                total_count=total_count or len(observables),
                observables=observables,
                has_next=has_next,
                next_url=next_url,
                cached=False,
            )

            self._page_cache[cache_key] = (now, page_result)
            return page_result

        except requests.exceptions.Timeout:
            return OTXPulseIndicatorsPage(
                pulse_id=clean_id,
                page_number=page,
                success=False,
                error_message=f"Request timed out after {config.otx_timeout_seconds}s connecting to AlienVault OTX",
            )
        except requests.exceptions.ConnectionError:
            return OTXPulseIndicatorsPage(
                pulse_id=clean_id,
                page_number=page,
                success=False,
                error_message="Network connection error connecting to AlienVault OTX",
            )
        except Exception as e:
            logger.error(f"Error querying OTX pulse indicators page {page} for {clean_id}: {e}")
            return OTXPulseIndicatorsPage(
                pulse_id=clean_id,
                page_number=page,
                success=False,
                error_message=f"Unexpected error: {type(e).__name__}",
            )

    def find_indicator_in_pulse(
        self,
        pulse_id: str | None,
        target_indicator: str,
        max_pages: int = 10,
        page_size: int = 100,
        api_key: str | None = None,
        pulse_name: str | None = None,
        author_name: str | None = None,
    ) -> OTXPulseSearchResult:
        """
        Targeted observable matching inside an AlienVault OTX pulse.
        Retrieves observable pages incrementally, evaluates exact normalized match,
        and stops immediately once an exact match is found.
        Never declares a negative result when only partial pages were checked.
        """
        if not is_valid_pulse_id(pulse_id):
            return OTXPulseSearchResult(
                pulse_id=pulse_id or "",
                searched_indicator=target_indicator,
                outcome=OTXPulseSearchOutcome.INCOMPLETE_ERROR,
                error_message="Invalid or missing pulse ID format.",
            )

        assert pulse_id is not None
        clean_id = pulse_id.strip()
        norm_target = target_indicator.strip().lower()

        visited_urls: set[str] = set()
        pages_checked = 0
        observables_retrieved = 0
        total_reported = 0
        next_page_url: str | None = None

        for page_idx in range(1, max_pages + 1):
            page_res = self.get_pulse_indicators_page(
                clean_id,
                page=page_idx,
                limit=page_size,
                api_key=api_key,
                direct_url=next_page_url,
            )

            if not page_res.success:
                err_lower = (page_res.error_message or "").lower()
                if "rate limit" in err_lower or "429" in err_lower:
                    outcome = OTXPulseSearchOutcome.INCOMPLETE_RATE_LIMITED
                elif "timed out" in err_lower or "timeout" in err_lower:
                    outcome = OTXPulseSearchOutcome.INCOMPLETE_TIMEOUT
                else:
                    outcome = OTXPulseSearchOutcome.INCOMPLETE_ERROR

                return OTXPulseSearchResult(
                    pulse_id=clean_id,
                    searched_indicator=target_indicator,
                    outcome=outcome,
                    total_reported_count=total_reported,
                    observables_retrieved=observables_retrieved,
                    pages_checked=pages_checked,
                    is_complete=False,
                    pulse_name=pulse_name,
                    author_name=author_name,
                    error_message=page_res.error_message,
                )

            pages_checked += 1
            observables_retrieved += len(page_res.observables)
            total_reported = page_res.total_count

            # Cycle detection for pagination URLs
            if page_res.next_url:
                if page_res.next_url in visited_urls:
                    logger.warning(f"Repeated pagination URL cycle detected for pulse {clean_id}: {page_res.next_url}")
                    return OTXPulseSearchResult(
                        pulse_id=clean_id,
                        searched_indicator=target_indicator,
                        outcome=OTXPulseSearchOutcome.INCOMPLETE_ERROR,
                        total_reported_count=total_reported,
                        observables_retrieved=observables_retrieved,
                        pages_checked=pages_checked,
                        is_complete=False,
                        pulse_name=pulse_name,
                        author_name=author_name,
                        error_message="Pagination cycle detected from provider.",
                    )
                visited_urls.add(page_res.next_url)

            next_page_url = page_res.next_url

            # Evaluate exact matching on each observable
            for obs in page_res.observables:
                obs_norm = obs.indicator.strip().lower()
                if obs_norm == norm_target:
                    # STOP IMMEDIATELY UPON EXACT MATCH!
                    return OTXPulseSearchResult(
                        pulse_id=clean_id,
                        searched_indicator=target_indicator,
                        outcome=OTXPulseSearchOutcome.EXACT_MATCH_FOUND,
                        matched_observable=obs,
                        total_reported_count=total_reported,
                        observables_retrieved=observables_retrieved,
                        pages_checked=pages_checked,
                        is_complete=not page_res.has_next,
                        pulse_name=pulse_name,
                        author_name=author_name,
                    )

            # Only return NOT_FOUND_EXHAUSTIVE when OTX confirms there is no next page
            if not page_res.has_next:
                return OTXPulseSearchResult(
                    pulse_id=clean_id,
                    searched_indicator=target_indicator,
                    outcome=OTXPulseSearchOutcome.NOT_FOUND_EXHAUSTIVE,
                    total_reported_count=total_reported,
                    observables_retrieved=observables_retrieved,
                    pages_checked=pages_checked,
                    is_complete=True,
                    pulse_name=pulse_name,
                    author_name=author_name,
                )

        # Reached safety budget with additional pages remaining
        return OTXPulseSearchResult(
            pulse_id=clean_id,
            searched_indicator=target_indicator,
            outcome=OTXPulseSearchOutcome.INCOMPLETE_BUDGET,
            total_reported_count=total_reported,
            observables_retrieved=observables_retrieved,
            pages_checked=pages_checked,
            is_complete=False,
            pulse_name=pulse_name,
            author_name=author_name,
            error_message=(
                f"Page budget reached ({max_pages} pages, {observables_retrieved} observables evaluated of "
                f"{total_reported} reported). Additional pages remain on OTX; search is incomplete."
            ),
        )

    def get_all_pulse_indicators(
        self,
        pulse_id: str | None,
        max_pages: int = 10,
        limit: int = 100,
        api_key: str | None = None,
    ) -> OTXPulseObservablesResult:
        """
        Retrieve pulse observables page-by-page from /api/v1/pulses/{pulse_id}/indicators
        up to the specified page safety budget.
        """
        if not is_valid_pulse_id(pulse_id):
            return OTXPulseObservablesResult(
                pulse_id=pulse_id or "",
                success=False,
                error_message="Invalid or missing pulse ID format.",
            )

        assert pulse_id is not None
        clean_id = pulse_id.strip()

        aggregated: list[OTXPulseObservable] = []
        pages_checked = 0
        total_reported = 0
        has_more = False
        next_url: str | None = None
        visited_urls: set[str] = set()

        for page_idx in range(1, max_pages + 1):
            page_res = self.get_pulse_indicators_page(
                clean_id,
                page=page_idx,
                limit=limit,
                api_key=api_key,
                direct_url=next_url,
            )

            if not page_res.success:
                if pages_checked == 0:
                    return OTXPulseObservablesResult(
                        pulse_id=clean_id,
                        success=False,
                        error_message=page_res.error_message,
                    )
                # If subsequent page failed, return what we have with notice
                return OTXPulseObservablesResult(
                    pulse_id=clean_id,
                    success=True,
                    total_reported_count=total_reported,
                    observables=aggregated,
                    pages_checked=pages_checked,
                    is_complete=False,
                    error_message=f"Retrieval halted at page {page_idx}: {page_res.error_message}",
                )

            pages_checked += 1
            aggregated.extend(page_res.observables)
            total_reported = page_res.total_count

            if page_res.next_url:
                if page_res.next_url in visited_urls:
                    logger.warning(f"Repeated pagination URL cycle detected for pulse {clean_id}: {page_res.next_url}")
                    return OTXPulseObservablesResult(
                        pulse_id=clean_id,
                        success=True,
                        total_reported_count=total_reported,
                        observables=aggregated,
                        pages_checked=pages_checked,
                        is_complete=False,
                        error_message="Pagination cycle detected from provider.",
                    )
                visited_urls.add(page_res.next_url)

            next_url = page_res.next_url
            has_more = page_res.has_next

            if not has_more:
                break

        return OTXPulseObservablesResult(
            pulse_id=clean_id,
            success=True,
            total_reported_count=total_reported or len(aggregated),
            observables=aggregated,
            pages_checked=pages_checked,
            is_complete=not has_more,
            cached=False,
        )

    def clear_cache(self) -> None:
        """Clear client in-memory cache for indicators, pulse details, and paginated pages."""
        self._cache.clear()
        self._pulse_cache.clear()
        self._page_cache.clear()


# Module singleton
otx_client = AlienVaultOTXClient()
