"""
URLhaus (abuse.ch) Threat Intelligence Provider Connector.
Collects, normalizes, and ingests active malware distribution URLs under CC0 1.0 Universal terms.
"""

import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

from intelgraph.config import config
from intelgraph.indicators.models import IndicatorRecord, Observation, utc_now
from intelgraph.indicators.types import detect_and_normalize_ioc
from intelgraph.logging_config import logger


class URLhausCollector:
    """Collector for abuse.ch URLhaus API."""

    API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
    PROVIDER_ID = "urlhaus"
    SOURCE_NAME = "abuse.ch URLhaus"

    def __init__(self, api_key: str | None = None, timeout: float = 10.0):
        self.api_key = (api_key or config.get_urlhaus_api_key() or "").strip() or None
        self.timeout = timeout

    def fetch_recent_urls(self, mock_payload: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """
        Fetch recently submitted malware distribution URLs.
        Supports mock_payload for deterministic offline testing.
        """
        if mock_payload is not None:
            return mock_payload.get("urls", [])

        headers = {
            "Accept": "application/json",
            "User-Agent": f"IntelGraph-URL-Collector/{config.app_version}",
        }
        eff_key = (self.api_key or config.get_urlhaus_api_key() or "").strip() or None
        if eff_key:
            headers["Auth-Key"] = eff_key

        try:
            logger.info("Querying URLhaus API for recent malware URLs...")
            response = requests.get(
                self.API_URL,
                headers=headers,
                timeout=self.timeout,
            )
            if response.status_code == 200:
                try:
                    data = response.json()
                except Exception as je:
                    msg = f"Malformed JSON response from URLhaus: {je}"
                    logger.error(msg)
                    raise ValueError(msg) from je

                if not isinstance(data, dict):
                    msg = "URLhaus response schema error: expected JSON object"
                    logger.error(msg)
                    raise ValueError(msg)

                query_status = data.get("query_status")
                if query_status == "ok":
                    if "urls" not in data or data["urls"] is None:
                        msg = (
                            "URLhaus response schema error: required 'urls' field is missing when query_status is 'ok'"
                        )
                        logger.error(msg)
                        raise ValueError(msg)
                    raw_urls = data["urls"]
                    if not isinstance(raw_urls, list):
                        msg = (
                            f"URLhaus response schema error: 'urls' field must be a list, got {type(raw_urls).__name__}"
                        )
                        logger.error(msg)
                        raise ValueError(msg)
                    return raw_urls
                elif query_status == "no_results":
                    logger.info("URLhaus returned valid no_results status (0 active URLs in queried window).")
                    return []
                else:
                    msg = f"URLhaus returned unexpected query status '{query_status}': {data}"
                    logger.warning(msg)
                    raise RuntimeError(msg)
            elif response.status_code == 429:
                logger.warning("URLhaus API rate limit exceeded (HTTP 429).")
                raise RuntimeError("URLhaus API rate limit exceeded (HTTP 429). Please back off before retrying.")
            elif response.status_code == 401:
                logger.error(
                    "URLhaus authentication key required (HTTP 401). Register a free Auth-Key at https://auth.abuse.ch/ and configure INTELGRAPH_URLHAUS_API_KEY in .env"
                )
                raise RuntimeError(
                    "URLhaus authentication key required (HTTP 401). Register a free Auth-Key at https://auth.abuse.ch/ and configure INTELGRAPH_URLHAUS_API_KEY (or shared INTELGRAPH_ABUSECH_API_KEY) in .env"
                )
            elif response.status_code == 403:
                logger.error("URLhaus access forbidden (HTTP 403).")
                raise RuntimeError(
                    "URLhaus access forbidden (HTTP 403). Verify account permissions at https://auth.abuse.ch/"
                )
            elif 500 <= response.status_code < 600:
                msg = f"URLhaus upstream server error (HTTP {response.status_code}). Server temporarily unavailable."
                logger.error(msg)
                raise RuntimeError(msg)
            else:
                msg = f"URLhaus API returned unexpected HTTP status {response.status_code}"
                logger.error(msg)
                raise RuntimeError(msg)
        except Exception as e:
            logger.error(f"URLhaus collection request failed: {e}")
            raise

    def parse_records(self, raw_items: list[dict[str, Any]]) -> list[IndicatorRecord]:
        """
        Normalize URLhaus items into verified IntelGraph IndicatorRecord entities.
        Extracts both the malicious URL observable and its extracted hostname (domain or IP).
        """
        indicators, _ = self.parse_records_with_relationships(raw_items)
        return indicators

    def parse_records_with_relationships(
        self, raw_items: list[dict[str, Any]]
    ) -> tuple[list[IndicatorRecord], list[dict[str, Any]]]:
        """
        Extract both URL observables and parsed hostname observables,
        generating 'URL-uses-hostname' relationship specifications.
        Hostname is derived purely from URL string parsing, not DNS resolution or verified hosting.
        """
        indicators: list[IndicatorRecord] = []
        relationships: list[dict[str, Any]] = []

        for item in raw_items:
            raw_url = item.get("url", "")
            if not raw_url:
                continue

            parsed = urlparse(raw_url)
            host = parsed.hostname
            if not host:
                continue

            is_valid_host, normalized_host, host_type, _ = detect_and_normalize_ioc(host)
            if not is_valid_host or not normalized_host or not host_type:
                continue

            date_str = item.get("date_added")
            obs_time = None
            if date_str:
                try:
                    obs_time = datetime.fromisoformat(date_str.replace(" ", "T")).replace(tzinfo=timezone.utc)
                except Exception:
                    pass

            threat_type = item.get("threat") or "malware_download"
            url_status = item.get("url_status", "unknown")
            tags = [threat_type.lower().replace(" ", "-"), f"status-{url_status.lower()}"]
            if item.get("tags"):
                raw_tags = item["tags"]
                if isinstance(raw_tags, list):
                    tags.extend([t.lower().strip() for t in raw_tags if isinstance(t, str)])

            obs_host = Observation(
                source_name=self.SOURCE_NAME,
                source_ref=f"URLhaus ID: {item.get('id', 'N/A')}",
                source_reliability=0.80,
                observed_time=obs_time,
                raw_observed_time=date_str,
                ingested_at=utc_now(),
                evidence_description=f"Hostname extracted from URLhaus-reported URL: {raw_url} (Threat: {threat_type}, Sensor status: {url_status})",
                raw_payload=json.dumps(item),
                is_synthetic=False,
                is_public=True,
                provider_id=self.PROVIDER_ID,
                data_classification="TLP:CLEAR",
            )

            host_ind = IndicatorRecord(
                raw_value=host,
                normalized_value=normalized_host,
                type=host_type,
                first_seen=obs_time,
                last_seen=obs_time,
                confidence_score=75.0,
                tags=list(set(tags)),
                is_synthetic=False,
                is_public=True,
                provider_id=self.PROVIDER_ID,
                observations=[obs_host],
            )
            indicators.append(host_ind)

            # Ingest URL observable
            is_valid_url, normalized_url, url_type, _ = detect_and_normalize_ioc(raw_url)
            if is_valid_url and normalized_url and url_type:
                obs_url = Observation(
                    source_name=self.SOURCE_NAME,
                    source_ref=f"URLhaus ID: {item.get('id', 'N/A')}",
                    source_reliability=0.80,
                    observed_time=obs_time,
                    raw_observed_time=date_str,
                    ingested_at=utc_now(),
                    evidence_description=f"Active malware delivery URL (Threat: {threat_type}, Status: {url_status})",
                    raw_payload=json.dumps(item),
                    is_synthetic=False,
                    is_public=True,
                    provider_id=self.PROVIDER_ID,
                    data_classification="TLP:CLEAR",
                )

                url_ind = IndicatorRecord(
                    raw_value=raw_url,
                    normalized_value=normalized_url,
                    type=url_type,
                    first_seen=obs_time,
                    last_seen=obs_time,
                    confidence_score=75.0,
                    tags=list(set(tags)),
                    is_synthetic=False,
                    is_public=True,
                    provider_id=self.PROVIDER_ID,
                    observations=[obs_url],
                )
                indicators.append(url_ind)

                relationships.append(
                    {
                        "source_value": normalized_url,
                        "source_type": url_type.value,
                        "target_value": normalized_host,
                        "target_type": host_type.value,
                        "relationship_type": "URL-uses-hostname",
                        "association_class": "DERIVED_METADATA",
                        "description": f"URL structure references hostname {normalized_host} (derived from URL string parsing; does not establish verified operational DNS resolution or infrastructure hosting)",
                        "confidence": 75.0,
                        "source_ref": f"URLhaus ID: {item.get('id', 'N/A')}",
                    }
                )

        return indicators, relationships
