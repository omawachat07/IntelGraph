"""
IOC Ingestion and Normalization Engine.
Parses CSV and JSON data sources, performs RFC-compliant validation,
deduplicates observations while maintaining complete source provenance,
and produces comprehensive ingestion metrics, warnings, and rejection logs.
"""

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from intelgraph.indicators.models import (
    IndicatorRecord,
    IngestionSummary,
    Observation,
    RejectedRecord,
    utc_now,
)
from intelgraph.indicators.types import IOCType, detect_and_normalize_ioc


def parse_timestamp(value: Any) -> tuple[datetime | None, str | None, str | None]:
    """
    Parse an observation timestamp into UTC datetime.

    Returns:
        (parsed_utc_dt, raw_string, error_message)
        - If missing or empty: (None, None, None) -> Marked as unavailable.
        - If valid: (normalized_utc_datetime, raw_string, None) -> Normalized to UTC.
        - If malformed: (None, raw_string, error_message) -> Marked as invalid without inventing data.

    IMPORTANT: Never substitutes the current ingestion time for an observation time.
    """
    if value is None:
        return None, None, None

    if isinstance(value, datetime):
        if value.tzinfo is not None:
            utc_dt = value.astimezone(timezone.utc)
        else:
            utc_dt = value.replace(tzinfo=timezone.utc)
        return utc_dt, value.isoformat(), None

    raw_str = str(value).strip()
    if not raw_str or raw_str.lower() in ("none", "null", "unavailable", "unknown", "n/a", "-"):
        return None, None, None

    # Replace trailing 'Z' with explicit '+00:00' for ISO parsing
    cleaned = raw_str.replace("Z", "+00:00")

    # 1. Standard ISO 8601 parsing
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is not None:
            utc_dt = dt.astimezone(timezone.utc)
        else:
            utc_dt = dt.replace(tzinfo=timezone.utc)
        return utc_dt, raw_str, None
    except ValueError:
        pass

    # 2. Common feed formats
    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%z",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(raw_str, fmt)
            if dt.tzinfo is not None:
                utc_dt = dt.astimezone(timezone.utc)
            else:
                utc_dt = dt.replace(tzinfo=timezone.utc)
            return utc_dt, raw_str, None
        except ValueError:
            continue

    # Unparseable timestamp: record as invalid without inventing current time
    return None, raw_str, f"Malformed observation timestamp: '{raw_str}'"


def parse_reliability(value: Any) -> float | None:
    """
    Parse source reliability value according to the Admiralty scale.

    Returns:
        float between 0.0 and 1.0 if assessed, or None if unknown/unassessed (Admiralty Grade F).
    """
    if value is None:
        return None

    if isinstance(value, (int, float)):
        num = float(value)
        if num > 1.0 and num <= 100.0:
            return round(num / 100.0, 2)
        return round(max(0.0, min(1.0, num)), 2)

    val_str = str(value).strip().upper()
    if not val_str or val_str in ("UNKNOWN", "UNRATED", "UNASSESSED", "NONE", "NULL", "F"):
        return None

    admiralty_map = {
        "A": 0.95,  # Completely reliable
        "B": 0.80,  # Usually reliable
        "C": 0.60,  # Fairly reliable
        "D": 0.40,  # Not usually reliable
        "E": 0.20,  # Confirmed unreliable
    }
    if val_str in admiralty_map:
        return admiralty_map[val_str]

    try:
        num = float(val_str.rstrip("%"))
        if num > 1.0 and num <= 100.0:
            return round(num / 100.0, 2)
        return round(max(0.0, min(1.0, num)), 2)
    except ValueError:
        return None


class IngestionEngine:
    """Core IOC Ingestion, Normalization, and Batch Deduplication Engine."""

    def __init__(self, default_source: str = "Feed Ingestion", is_synthetic: bool = False):
        self.default_source = default_source
        self.is_synthetic = is_synthetic

    def ingest_records(
        self,
        raw_records: list[dict[str, Any]],
        source_override: str | None = None,
        is_synthetic: bool | None = None,
    ) -> tuple[list[IndicatorRecord], IngestionSummary]:
        """
        Ingest, validate, normalize, and deduplicate a list of raw dictionaries.
        Enforces workflow-controlled synthetic classification and honest timestamp handling.
        """
        effective_synthetic = self.is_synthetic if is_synthetic is None else is_synthetic
        summary = IngestionSummary(total_records=len(raw_records))
        indicators_by_key: dict[tuple[str, IOCType], IndicatorRecord] = {}
        clean_override = (
            source_override.strip()
            if (source_override and isinstance(source_override, str) and source_override.strip())
            else None
        )

        for idx, item in enumerate(raw_records, start=1):
            # Extract indicator string
            raw_val = item.get("indicator") or item.get("ioc") or item.get("value") or item.get("raw_value") or ""
            raw_val = str(raw_val).strip()

            if not raw_val:
                summary.rejected_records += 1
                summary.rejections.append(
                    RejectedRecord(
                        raw_value="",
                        provided_type=item.get("type"),
                        reason="Missing or empty indicator value",
                        source_name=clean_override
                        or item.get("source_name")
                        or item.get("source")
                        or self.default_source,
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
                        source_name=clean_override
                        or item.get("source_name")
                        or item.get("source")
                        or self.default_source,
                        line_number=idx,
                    )
                )
                continue

            # Extract source and provenance metadata
            source_name = clean_override or item.get("source_name") or item.get("source") or self.default_source
            source_ref = item.get("source_ref") or item.get("reference") or item.get("url")
            reliability = parse_reliability(item.get("source_reliability") or item.get("reliability"))
            evidence = item.get("evidence_description") or item.get("evidence") or item.get("description")

            # Timestamp parsing without fabrication
            raw_ts = (
                item.get("observed_time") or item.get("timestamp") or item.get("last_seen") or item.get("first_seen")
            )
            obs_time, raw_ts_str, ts_err = parse_timestamp(raw_ts)

            if ts_err:
                summary.warnings.append(f"Record {idx} ({raw_val}): {ts_err}; timestamp marked as unavailable.")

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
                raw_observed_time=raw_ts_str,
                ingested_at=utc_now(),
                evidence_description=evidence,
                raw_payload=json.dumps(item) if not isinstance(item, str) else item,
                is_synthetic=effective_synthetic,
            )

            record_key = (norm_val, ioc_type)

            if record_key in indicators_by_key:
                # Deduplication logic: append observation and expand temporal boundary only if observation has a timestamp
                existing = indicators_by_key[record_key]
                summary.duplicate_records += 1
                existing.observation_count += 1

                if obs_time:
                    if existing.first_seen is None or obs_time < existing.first_seen:
                        existing.first_seen = obs_time
                    if existing.last_seen is None or obs_time > existing.last_seen:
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
                    is_synthetic=effective_synthetic,
                    observations=[obs],
                )
                indicators_by_key[record_key] = indicator_record
                type_name = ioc_type.value
                summary.accepted_by_type[type_name] = summary.accepted_by_type.get(type_name, 0) + 1

        summary.accepted_records = len(indicators_by_key)
        return list(indicators_by_key.values()), summary

    def ingest_csv(
        self,
        file_content_or_path: str | Path | io.StringIO | io.BytesIO,
        source_override: str | None = None,
        is_synthetic: bool | None = None,
    ) -> tuple[list[IndicatorRecord], IngestionSummary]:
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

        return self.ingest_records(rows, source_override=source_override, is_synthetic=is_synthetic)

    def ingest_json(
        self,
        file_content_or_path: str | Path | io.StringIO | io.BytesIO | bytes,
        source_override: str | None = None,
        is_synthetic: bool | None = None,
    ) -> tuple[list[IndicatorRecord], IngestionSummary]:
        """Ingest indicators from JSON file path, string, bytes, or stream."""
        if isinstance(file_content_or_path, (str, Path)) and Path(file_content_or_path).is_file():
            with open(file_content_or_path, mode="r", encoding="utf-8") as f:
                data = json.load(f)
        elif isinstance(file_content_or_path, (bytes, io.BytesIO)):
            raw_bytes = (
                file_content_or_path if isinstance(file_content_or_path, bytes) else file_content_or_path.getvalue()
            )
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
            records = data.get("indicators") or data.get("records") or data.get("items") or data.get("iocs") or [data]
        else:
            raise ValueError("JSON data must be a dictionary or list")

        return self.ingest_records(records, source_override=source_override, is_synthetic=is_synthetic)
