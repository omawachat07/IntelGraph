"""
IOC Ingestion and Normalization Engine.
Parses CSV and JSON data sources, performs RFC-compliant validation,
deduplicates observations while maintaining complete source provenance,
and produces comprehensive ingestion metrics and rejection logs.
"""

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple, Union, Optional
from pathlib import Path

from intelgraph.indicators.types import detect_and_normalize_ioc, IOCType
from intelgraph.indicators.models import (
    IndicatorRecord,
    Observation,
    RejectedRecord,
    IngestionSummary,
    utc_now,
)
from intelgraph.logging_config import logger


def parse_timestamp(value: Any) -> datetime:
    """Robust timestamp parser supporting ISO formats and common feed representations."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

    if not value or not str(value).strip():
        return utc_now()

    cleaned = str(value).strip().replace("Z", "+00:00")
    # Try standard ISO
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    # Try common formats
    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    return utc_now()


def parse_reliability(value: Any) -> float:
    """
    Parse source reliability value.
    Accepts float (0.0-1.0), percentage (0-100), or Admiralty System rating (A-F).
    """
    if value is None:
        return 0.6

    if isinstance(value, (int, float)):
        num = float(value)
        if num > 1.0 and num <= 100.0:
            return round(num / 100.0, 2)
        return round(max(0.0, min(1.0, num)), 2)

    val_str = str(value).strip().upper()
    admiralty_map = {
        "A": 0.95,  # Completely reliable
        "B": 0.80,  # Usually reliable
        "C": 0.60,  # Fairly reliable
        "D": 0.40,  # Not usually reliable
        "E": 0.20,  # Unreliable
        "F": 0.10,  # Reliability cannot be judged
    }
    if val_str in admiralty_map:
        return admiralty_map[val_str]

    try:
        num = float(val_str.rstrip("%"))
        if num > 1.0 and num <= 100.0:
            return round(num / 100.0, 2)
        return round(max(0.0, min(1.0, num)), 2)
    except ValueError:
        return 0.6


class IngestionEngine:
    """Core IOC Ingestion, Normalization, and Batch Deduplication Engine."""

    def __init__(self, default_source: str = "Feed Ingestion"):
        self.default_source = default_source

    def ingest_records(
        self,
        raw_records: List[Dict[str, Any]],
        source_override: Optional[str] = None
    ) -> Tuple[List[IndicatorRecord], IngestionSummary]:
        """
        Ingest, validate, normalize, and deduplicate a list of raw dictionaries.
        """
        summary = IngestionSummary(total_records=len(raw_records))
        indicators_by_key: Dict[Tuple[str, IOCType], IndicatorRecord] = {}

        for idx, item in enumerate(raw_records, start=1):
            # Extract indicator string
            raw_val = (
                item.get("indicator")
                or item.get("ioc")
                or item.get("value")
                or item.get("raw_value")
                or ""
            )
            raw_val = str(raw_val).strip()

            if not raw_val:
                summary.rejected_records += 1
                summary.rejections.append(
                    RejectedRecord(
                        raw_value="",
                        provided_type=item.get("type"),
                        reason="Missing or empty indicator value",
                        source_name=source_override or item.get("source") or item.get("source_name"),
                        line_number=idx,
                    )
                )
                continue

            suggested_type = item.get("type") or item.get("ioc_type")
            is_valid, norm_val, ioc_type, err = detect_and_normalize_ioc(raw_val, suggested_type)

            if not is_valid or not ioc_type:
                summary.rejected_records += 1
                summary.rejections.append(
                    RejectedRecord(
                        raw_value=raw_val,
                        provided_type=suggested_type,
                        reason=err or "Validation failed",
                        source_name=source_override or item.get("source") or item.get("source_name"),
                        line_number=idx,
                    )
                )
                continue

            # Extract metadata and timestamps
            source_name = (
                source_override
                or item.get("source_name")
                or item.get("source")
                or self.default_source
            )
            source_ref = item.get("source_ref") or item.get("reference") or item.get("url")
            reliability = parse_reliability(item.get("source_reliability") or item.get("reliability"))
            evidence = item.get("evidence_description") or item.get("evidence") or item.get("description")
            is_synthetic = bool(item.get("is_synthetic", True))

            obs_time = parse_timestamp(
                item.get("observed_time")
                or item.get("timestamp")
                or item.get("last_seen")
                or item.get("first_seen")
            )

            # Parse tags
            raw_tags = item.get("tags", [])
            if isinstance(raw_tags, str):
                tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
            elif isinstance(raw_tags, list):
                tags = [str(t).strip() for t in raw_tags if str(t).strip()]
            else:
                tags = []

            # Create observation object
            obs = Observation(
                id=str(uuid.uuid4()),
                source_name=source_name,
                source_ref=source_ref,
                source_reliability=reliability,
                observed_time=obs_time,
                evidence_description=evidence,
                raw_payload=json.dumps(item) if not isinstance(item, str) else item,
                is_synthetic=is_synthetic,
            )

            record_key = (norm_val, ioc_type)

            if record_key in indicators_by_key:
                # Deduplication logic: preserve multi-source observation and expand temporal boundary
                existing = indicators_by_key[record_key]
                summary.duplicate_records += 1
                existing.observation_count += 1
                if obs_time < existing.first_seen:
                    existing.first_seen = obs_time
                if obs_time > existing.last_seen:
                    existing.last_seen = obs_time
                for tag in tags:
                    if tag not in existing.tags:
                        existing.tags.append(tag)
                existing.observations.append(obs)
            else:
                # New indicator record
                record_id = str(uuid.uuid4())
                obs.indicator_id = record_id
                indicator_record = IndicatorRecord(
                    id=record_id,
                    raw_value=raw_val,
                    normalized_value=norm_val,
                    type=ioc_type,
                    first_seen=obs_time,
                    last_seen=obs_time,
                    created_at=utc_now(),
                    observation_count=1,
                    tags=tags,
                    is_synthetic=is_synthetic,
                    observations=[obs],
                )
                indicators_by_key[record_key] = indicator_record
                type_name = ioc_type.value
                summary.accepted_by_type[type_name] = summary.accepted_by_type.get(type_name, 0) + 1

        summary.accepted_records = len(indicators_by_key)
        return list(indicators_by_key.values()), summary

    def ingest_csv(
        self,
        file_content_or_path: Union[str, Path, io.StringIO, io.BytesIO],
        source_override: Optional[str] = None
    ) -> Tuple[List[IndicatorRecord], IngestionSummary]:
        """Ingest indicators from CSV file path, string, or stream."""
        if isinstance(file_content_or_path, (str, Path)) and Path(file_content_or_path).is_file():
            with open(file_content_or_path, mode="r", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                rows = list(reader)
        elif isinstance(file_content_or_path, str):
            reader = csv.DictReader(io.StringIO(file_content_or_path))
            rows = list(reader)
        elif isinstance(file_content_or_path, io.BytesIO):
            text = file_content_or_path.getvalue().decode("utf-8-sig", errors="replace")
            reader = csv.DictReader(io.StringIO(text))
            rows = list(reader)
        elif hasattr(file_content_or_path, "read"):
            content = file_content_or_path.read()
            if isinstance(content, bytes):
                content = content.decode("utf-8-sig", errors="replace")
            reader = csv.DictReader(io.StringIO(content))
            rows = list(reader)
        else:
            raise ValueError("Unsupported CSV input type")

        return self.ingest_records(rows, source_override=source_override)

    def ingest_json(
        self,
        file_content_or_path: Union[str, Path, io.StringIO, io.BytesIO, bytes],
        source_override: Optional[str] = None
    ) -> Tuple[List[IndicatorRecord], IngestionSummary]:
        """Ingest indicators from JSON file path, string, bytes, or stream."""
        if isinstance(file_content_or_path, (str, Path)) and Path(file_content_or_path).is_file():
            with open(file_content_or_path, mode="r", encoding="utf-8") as f:
                data = json.load(f)
        elif isinstance(file_content_or_path, (bytes, io.BytesIO)):
            raw_bytes = file_content_or_path if isinstance(file_content_or_path, bytes) else file_content_or_path.getvalue()
            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        elif isinstance(file_content_or_path, str):
            data = json.loads(file_content_or_path)
        elif hasattr(file_content_or_path, "read"):
            content = file_content_or_path.read()
            if isinstance(content, bytes):
                content = content.decode("utf-8", errors="replace")
            data = json.loads(content)
        else:
            raise ValueError("Unsupported JSON input type")

        # Unwrap list of indicators
        if isinstance(data, list):
            records = data
        elif isinstance(data, dict):
            records = (
                data.get("indicators")
                or data.get("records")
                or data.get("items")
                or data.get("iocs")
                or [data]
            )
        else:
            raise ValueError("JSON data must be a dictionary or list")

        return self.ingest_records(records, source_override=source_override)
