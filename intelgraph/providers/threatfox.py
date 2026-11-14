"""
ThreatFox (abuse.ch) Threat Intelligence Provider Connector.
Collects, normalizes, and ingests malware indicators under CC0 1.0 Universal terms.
"""

import json
from datetime import datetime, timezone
from typing import Any

import requests

from intelgraph.config import config
from intelgraph.indicators.models import IndicatorRecord, Observation, utc_now
from intelgraph.indicators.types import detect_and_normalize_ioc
from intelgraph.logging_config import logger


class ThreatFoxCollector:
    """Collector for abuse.ch ThreatFox API."""

    API_URL = "https://threatfox-api.abuse.ch/api/v1/"
    PROVIDER_ID = "threatfox"
    SOURCE_NAME = "abuse.ch ThreatFox"

    def __init__(self, api_key: str | None = None, timeout: float = 10.0):
        self.api_key = (api_key or config.get_threatfox_api_key() or "").strip() or None
        self.timeout = timeout

    def fetch_recent_iocs(self, days: int = 1, mock_payload: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """
        Fetch newly published IOCs within the specified day window.
        Supports mock_payload for deterministic offline testing.
        """
        if mock_payload is not None:
            return mock_payload.get("data", [])

        headers = {
            "Accept": "application/json",
            "User-Agent": f"IntelGraph-Threat-Collector/{config.app_version}",
        }
        eff_key = (self.api_key or config.get_threatfox_api_key() or "").strip() or None
        if eff_key:
            headers["Auth-Key"] = eff_key

        payload: dict[str, Any] = {"query": "get_iocs", "days": max(1, min(days, 7))}

        try:
            logger.info(f"Querying ThreatFox API for indicators added in the last {days} day(s)...")
            response = requests.post(
                self.API_URL,
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )
            if response.status_code == 200:
                try:
                    data = response.json()
                except Exception as je:
                    msg = f"Malformed JSON response from ThreatFox: {je}"
                    logger.error(msg)
                    raise ValueError(msg) from je

                if not isinstance(data, dict):
                    msg = "ThreatFox response schema error: expected JSON object"
                    logger.error(msg)
                    raise ValueError(msg)

                query_status = data.get("query_status")
                if query_status == "ok":
                    if "data" not in data or data["data"] is None:
                        msg = "ThreatFox response schema error: required 'data' field is missing when query_status is 'ok'"
                        logger.error(msg)
                        raise ValueError(msg)
                    raw_data = data["data"]
                    if not isinstance(raw_data, list):
                        msg = f"ThreatFox response schema error: 'data' field must be a list, got {type(raw_data).__name__}"
                        logger.error(msg)
                        raise ValueError(msg)
                    return raw_data
                elif query_status == "no_result":
                    logger.info("ThreatFox returned valid no_result status (0 indicators in queried window).")
                    return []
                else:
                    msg = f"ThreatFox returned unexpected query status '{query_status}': {data.get('data') or data}"
                    logger.warning(msg)
                    raise RuntimeError(msg)
            elif response.status_code == 429:
                logger.warning("ThreatFox API rate limit exceeded (HTTP 429). Backing off.")
                raise RuntimeError("ThreatFox API rate limit exceeded (HTTP 429). Please back off before retrying.")
            elif response.status_code == 401:
                logger.error(
                    "ThreatFox authentication key required (HTTP 401). Register a free Auth-Key at https://auth.abuse.ch/ and configure INTELGRAPH_THREATFOX_API_KEY in .env"
                )
                raise RuntimeError(
                    "ThreatFox authentication key required (HTTP 401). Register a free Auth-Key at https://auth.abuse.ch/ and configure INTELGRAPH_THREATFOX_API_KEY (or shared INTELGRAPH_ABUSECH_API_KEY) in .env"
                )
            elif response.status_code == 403:
                logger.error("ThreatFox access forbidden (HTTP 403).")
                raise RuntimeError(
                    "ThreatFox access forbidden (HTTP 403). Verify account permissions at https://auth.abuse.ch/"
                )
            elif 500 <= response.status_code < 600:
                msg = f"ThreatFox upstream server error (HTTP {response.status_code}). Server temporarily unavailable."
                logger.error(msg)
                raise RuntimeError(msg)
            else:
                msg = f"ThreatFox API returned unexpected HTTP status {response.status_code}"
                logger.error(msg)
                raise RuntimeError(msg)
        except Exception as e:
            logger.error(f"ThreatFox collection request failed: {e}")
            raise

    def parse_records(self, raw_items: list[dict[str, Any]]) -> list[IndicatorRecord]:
        """
        Normalize ThreatFox IOC items into verified IntelGraph IndicatorRecord entities.
        """
        indicators: list[IndicatorRecord] = []

        for item in raw_items:
            raw_ioc = item.get("ioc", "")
            if not raw_ioc:
                continue

            # Handle ip:port format from ThreatFox
            clean_val = raw_ioc.strip()
            if ":" in clean_val and not clean_val.startswith("[") and not clean_val.count(":") > 1:
                clean_val = clean_val.split(":")[0]

            is_valid, normalized, ioc_type, _ = detect_and_normalize_ioc(clean_val)
            if not is_valid or not normalized or not ioc_type:
                continue

            # Extract timestamps
            first_seen_str = item.get("first_seen_utc") or item.get("date_added")
            obs_time = None
            if first_seen_str:
                try:
                    obs_time = datetime.fromisoformat(first_seen_str.replace(" ", "T")).replace(tzinfo=timezone.utc)
                except Exception:
                    pass

            # Threat context
            malware = item.get("malware_printable") or item.get("threat_type_desc")
            tags = []
            if malware:
                tags.append(malware.lower().replace(" ", "-"))
            if item.get("tags"):
                raw_tags = item["tags"]
                if isinstance(raw_tags, list):
                    tags.extend([t.lower().strip() for t in raw_tags if isinstance(t, str)])
                elif isinstance(raw_tags, str):
                    tags.extend([t.lower().strip() for t in raw_tags.split(",") if t.strip()])

            # Map confidence: ThreatFox provides 0-100 confidence
            tf_conf = item.get("confidence_level", 75)
            reliability = float(tf_conf) / 100.0 if isinstance(tf_conf, (int, float)) else 0.75

            desc_parts = []
            if malware:
                desc_parts.append(f"Associated malware: {malware}")
            if item.get("threat_type_desc"):
                desc_parts.append(f"Threat role: {item.get('threat_type_desc')}")
            evidence_desc = " | ".join(desc_parts) if desc_parts else "Malware IOC reported by ThreatFox community"

            obs = Observation(
                source_name=self.SOURCE_NAME,
                source_ref=f"ThreatFox ID: {item.get('id', 'N/A')}",
                source_reliability=reliability,
                observed_time=obs_time,
                raw_observed_time=first_seen_str,
                ingested_at=utc_now(),
                evidence_description=evidence_desc,
                raw_payload=json.dumps(item),
                is_synthetic=False,
                is_public=True,
                provider_id=self.PROVIDER_ID,
                data_classification="TLP:CLEAR",
            )

            ind = IndicatorRecord(
                raw_value=raw_ioc,
                normalized_value=normalized,
                type=ioc_type,
                first_seen=obs_time,
                last_seen=obs_time,
                confidence_score=float(tf_conf) if isinstance(tf_conf, (int, float)) else 75.0,
                tags=list(set(tags)),
                is_synthetic=False,
                is_public=True,
                provider_id=self.PROVIDER_ID,
                observations=[obs],
            )
            indicators.append(ind)

        return indicators
