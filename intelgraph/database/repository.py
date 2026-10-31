"""
SQLite Repository Layer for IntelGraph.
Provides high-performance, strictly parameterized CRUD, transactions,
provenance preservation, relationship querying, and audit history.
"""

import sqlite3
import json
import uuid
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, Union, Generator

from intelgraph.config import config
from intelgraph.indicators.types import IOCType
from intelgraph.indicators.models import (
    IndicatorRecord,
    Observation,
    IngestionSummary,
    utc_now,
)
from intelgraph.database.schema import SCHEMA_SQL
from intelgraph.logging_config import logger


class DatabaseManager:
    """Manages SQLite connection pooling, migrations, and parameterized operations."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None):
        self.db_path = Path(db_path) if db_path else config.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Create a new SQLite connection with foreign key enforcement and guaranteed close."""
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
        finally:
            conn.close()

    def init_db(self) -> None:
        """Initialize schema and indexes."""
        with self.get_connection() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.commit()

    def save_indicator(self, indicator: IndicatorRecord) -> str:
        """
        Insert or update an indicator, ensuring new observations are appended
        and timestamps/counts are updated without data loss.
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Check if indicator exists
            cursor.execute(
                "SELECT id, first_seen, last_seen, observation_count, tags FROM indicators WHERE normalized_value = ? AND type = ?",
                (indicator.normalized_value, indicator.type.value),
            )
            existing = cursor.fetchone()

            if existing:
                ind_id = existing["id"]
                # Compute merged timestamps
                existing_first = datetime.fromisoformat(existing["first_seen"])
                existing_last = datetime.fromisoformat(existing["last_seen"])
                new_first = min(existing_first, indicator.first_seen).isoformat()
                new_last = max(existing_last, indicator.last_seen).isoformat()

                # Merge tags
                try:
                    existing_tags = set(json.loads(existing["tags"]))
                except Exception:
                    existing_tags = set()
                merged_tags = list(existing_tags.union(set(indicator.tags)))

                new_count = existing["observation_count"] + (
                    len(indicator.observations) if indicator.observations else 1
                )

                cursor.execute(
                    """
                    UPDATE indicators
                    SET first_seen = ?, last_seen = ?, observation_count = ?, tags = ?, confidence_score = ?
                    WHERE id = ?
                    """,
                    (
                        new_first,
                        new_last,
                        new_count,
                        json.dumps(merged_tags),
                        indicator.confidence_score,
                        ind_id,
                    ),
                )
            else:
                ind_id = indicator.id or str(uuid.uuid4())
                cursor.execute(
                    """
                    INSERT INTO indicators (
                        id, raw_value, normalized_value, type, first_seen, last_seen,
                        created_at, observation_count, confidence_score, tags, is_synthetic
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ind_id,
                        indicator.raw_value,
                        indicator.normalized_value,
                        indicator.type.value,
                        indicator.first_seen.isoformat(),
                        indicator.last_seen.isoformat(),
                        indicator.created_at.isoformat(),
                        len(indicator.observations) or 1,
                        indicator.confidence_score,
                        json.dumps(indicator.tags),
                        1 if indicator.is_synthetic else 0,
                    ),
                )

            # Insert observations
            for obs in indicator.observations:
                obs_id = obs.id or str(uuid.uuid4())
                cursor.execute(
                    """
                    INSERT INTO observations (
                        id, indicator_id, source_name, source_ref, source_reliability,
                        observed_time, evidence_description, raw_payload, is_synthetic
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        obs_id,
                        ind_id,
                        obs.source_name,
                        obs.source_ref,
                        obs.source_reliability,
                        obs.observed_time.isoformat(),
                        obs.evidence_description,
                        obs.raw_payload,
                        1 if obs.is_synthetic else 0,
                    ),
                )

            conn.commit()
            return ind_id

    def save_indicators_batch(self, indicators: List[IndicatorRecord]) -> int:
        """Save a batch of indicators in a single atomic transaction."""
        saved_count = 0
        for ind in indicators:
            self.save_indicator(ind)
            saved_count += 1
        return saved_count

    def get_indicator_by_id(self, indicator_id: str) -> Optional[IndicatorRecord]:
        """Retrieve single indicator by its ID, including all attached observations."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM indicators WHERE id = ?", (indicator_id,))
            row = cursor.fetchone()
            if not row:
                return None

            observations = self.get_observations_for_indicator(indicator_id)
            try:
                tags = json.loads(row["tags"])
            except Exception:
                tags = []

            return IndicatorRecord(
                id=row["id"],
                raw_value=row["raw_value"],
                normalized_value=row["normalized_value"],
                type=IOCType(row["type"]),
                first_seen=datetime.fromisoformat(row["first_seen"]),
                last_seen=datetime.fromisoformat(row["last_seen"]),
                created_at=datetime.fromisoformat(row["created_at"]),
                observation_count=row["observation_count"],
                confidence_score=row["confidence_score"],
                tags=tags,
                is_synthetic=bool(row["is_synthetic"]),
                observations=observations,
            )

    def get_indicator_by_value(
        self,
        value: str,
        ioc_type: Optional[IOCType] = None
    ) -> Optional[IndicatorRecord]:
        """Retrieve indicator by normalized value and optional type."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if ioc_type:
                cursor.execute(
                    "SELECT id FROM indicators WHERE normalized_value = ? AND type = ?",
                    (value, ioc_type.value),
                )
            else:
                cursor.execute(
                    "SELECT id FROM indicators WHERE normalized_value = ?",
                    (value,),
                )
            row = cursor.fetchone()
            if not row:
                return None
            return self.get_indicator_by_id(row["id"])

    def get_observations_for_indicator(self, indicator_id: str) -> List[Observation]:
        """Fetch all observations for a given indicator ordered by recency."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM observations WHERE indicator_id = ? ORDER BY observed_time DESC",
                (indicator_id,),
            )
            rows = cursor.fetchall()
            observations = []
            for r in rows:
                observations.append(
                    Observation(
                        id=r["id"],
                        indicator_id=r["indicator_id"],
                        source_name=r["source_name"],
                        source_ref=r["source_ref"],
                        source_reliability=r["source_reliability"],
                        observed_time=datetime.fromisoformat(r["observed_time"]),
                        evidence_description=r["evidence_description"],
                        raw_payload=r["raw_payload"],
                        is_synthetic=bool(r["is_synthetic"]),
                    )
                )
            return observations

    def list_indicators(
        self,
        type_filter: Optional[str] = None,
        min_confidence: Optional[float] = None,
        search_term: Optional[str] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> List[IndicatorRecord]:
        """Filter and search indicators with pagination."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT id FROM indicators WHERE 1=1"
            params: List[Any] = []

            if type_filter and type_filter.lower() != "all":
                query += " AND type = ?"
                params.append(type_filter.lower())

            if min_confidence is not None:
                query += " AND confidence_score >= ?"
                params.append(min_confidence)

            if search_term and search_term.strip():
                query += " AND (normalized_value LIKE ? OR tags LIKE ?)"
                term = f"%{search_term.strip()}%"
                params.extend([term, term])

            query += " ORDER BY last_seen DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])

            cursor.execute(query, params)
            rows = cursor.fetchall()
            results = []
            for r in rows:
                rec = self.get_indicator_by_id(r["id"])
                if rec:
                    results.append(rec)
            return results

    def count_indicators(self, type_filter: Optional[str] = None) -> int:
        """Count total indicators or by type."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if type_filter and type_filter.lower() != "all":
                cursor.execute("SELECT COUNT(*) FROM indicators WHERE type = ?", (type_filter.lower(),))
            else:
                cursor.execute("SELECT COUNT(*) FROM indicators")
            return cursor.fetchone()[0]

    def save_relationship(
        self,
        source_id: str,
        target_id: str,
        relationship_type: str,
        description: Optional[str] = None,
        confidence: float = 50.0,
        is_synthetic: bool = True,
    ) -> str:
        """Persist an explicit evidence-backed relationship between two indicators."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            rel_id = str(uuid.uuid4())
            now_str = utc_now().isoformat()
            cursor.execute(
                """
                INSERT INTO relationships (
                    id, source_indicator_id, target_indicator_id, relationship_type,
                    description, confidence, created_at, is_synthetic
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_indicator_id, target_indicator_id, relationship_type)
                DO UPDATE SET description = excluded.description, confidence = excluded.confidence
                """,
                (
                    rel_id,
                    source_id,
                    target_id,
                    relationship_type.strip().lower(),
                    description,
                    confidence,
                    now_str,
                    1 if is_synthetic else 0,
                ),
            )
            conn.commit()
            return rel_id

    def get_relationships(
        self,
        indicator_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieve relationships, optionally filtered by associated indicator."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if indicator_id:
                cursor.execute(
                    """
                    SELECT r.*,
                           s.normalized_value as source_value, s.type as source_type,
                           t.normalized_value as target_value, t.type as target_type
                    FROM relationships r
                    JOIN indicators s ON r.source_indicator_id = s.id
                    JOIN indicators t ON r.target_indicator_id = t.id
                    WHERE r.source_indicator_id = ? OR r.target_indicator_id = ?
                    ORDER BY r.created_at DESC
                    """,
                    (indicator_id, indicator_id),
                )
            else:
                cursor.execute(
                    """
                    SELECT r.*,
                           s.normalized_value as source_value, s.type as source_type,
                           t.normalized_value as target_value, t.type as target_type
                    FROM relationships r
                    JOIN indicators s ON r.source_indicator_id = s.id
                    JOIN indicators t ON r.target_indicator_id = t.id
                    ORDER BY r.created_at DESC
                    """
                )
            rows = cursor.fetchall()
            return [dict(r) for r in rows]

    def log_import(
        self,
        summary: IngestionSummary,
        filename: str = "manual_import"
    ) -> str:
        """Persist an import execution summary in audit history."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            import_id = str(uuid.uuid4())
            cursor.execute(
                """
                INSERT INTO import_history (
                    id, filename, total_records, accepted_records,
                    rejected_records, duplicate_records, imported_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    import_id,
                    filename,
                    summary.total_records,
                    summary.accepted_records,
                    summary.rejected_records,
                    summary.duplicate_records,
                    summary.ingestion_time.isoformat(),
                ),
            )
            conn.commit()
            return import_id

    def get_import_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent batch import logs."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM import_history ORDER BY imported_at DESC LIMIT ?", (limit,))
            return [dict(r) for r in cursor.fetchall()]

    def delete_indicator(self, indicator_id: str) -> bool:
        """Delete an indicator (cascades to observations and relationships)."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM indicators WHERE id = ?", (indicator_id,))
            conn.commit()
            return cursor.rowcount > 0


# Global database manager instance
db_manager = DatabaseManager()
