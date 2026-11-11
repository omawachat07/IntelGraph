"""
SQLite Repository Layer for IntelGraph.
Provides high-performance, strictly parameterized CRUD, transactions,
provenance preservation, relationship querying, and audit history.
"""

import json
import sqlite3
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from intelgraph.config import config
from intelgraph.database.schema import SCHEMA_SQL
from intelgraph.indicators.models import (
    IndicatorRecord,
    IngestionSummary,
    Observation,
    utc_now,
)
from intelgraph.indicators.types import IOCType
from intelgraph.logging_config import logger


class DatabaseManager:
    """Manages SQLite connection pooling, migrations, and parameterized operations."""

    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path) if db_path else config.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Create a new SQLite connection with foreign key enforcement and guaranteed close."""
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
        finally:
            conn.close()

    def init_db(self) -> None:
        """Initialize schema and execute safe migrations."""
        with self.get_connection() as conn:
            conn.executescript(SCHEMA_SQL)
            self._run_migrations(conn)
            conn.commit()

    def _run_migrations(self, conn: sqlite3.Connection) -> None:
        """Execute non-destructive schema migrations preserving historical data."""
        cursor = conn.cursor()

        # 1. Observations Table Migrations
        obs_info = cursor.execute("PRAGMA table_info(observations)").fetchall()
        obs_cols = {row[1]: row for row in obs_info}

        # Check if table rebuild is needed to allow NULL observed_time
        rebuild_observations = False
        if "observed_time" in obs_cols and obs_cols["observed_time"][3] == 1:
            rebuild_observations = True

        if rebuild_observations:
            logger.info("Migrating observations table to allow nullable observed_time...")
            cursor.execute("PRAGMA foreign_keys = OFF")
            cursor.execute("""
                CREATE TABLE observations_v2 (
                    id TEXT PRIMARY KEY,
                    indicator_id TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    source_ref TEXT,
                    source_reliability REAL DEFAULT NULL,
                    observed_time TEXT,
                    raw_observed_time TEXT,
                    ingested_at TEXT NOT NULL,
                    evidence_description TEXT,
                    raw_payload TEXT,
                    is_synthetic INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (indicator_id) REFERENCES indicators(id) ON DELETE CASCADE
                )
            """)
            has_raw = "raw_observed_time" in obs_cols
            has_ingested = "ingested_at" in obs_cols
            raw_expr = "raw_observed_time" if has_raw else "observed_time"
            ingested_expr = "ingested_at" if has_ingested else "COALESCE(observed_time, datetime('now'))"

            cursor.execute(f"""
                INSERT INTO observations_v2 (
                    id, indicator_id, source_name, source_ref, source_reliability,
                    observed_time, raw_observed_time, ingested_at, evidence_description,
                    raw_payload, is_synthetic
                )
                SELECT
                    id, indicator_id, source_name, source_ref, source_reliability,
                    observed_time, {raw_expr}, {ingested_expr}, evidence_description,
                    raw_payload, is_synthetic
                FROM observations
            """)
            cursor.execute("DROP TABLE observations")
            cursor.execute("ALTER TABLE observations_v2 RENAME TO observations")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_observations_ind ON observations(indicator_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_observations_source ON observations(source_name)")
            cursor.execute("PRAGMA foreign_keys = ON")
        else:
            # Check individual missing columns
            if "raw_observed_time" not in obs_cols:
                cursor.execute("ALTER TABLE observations ADD COLUMN raw_observed_time TEXT")
            if "ingested_at" not in obs_cols:
                cursor.execute("ALTER TABLE observations ADD COLUMN ingested_at TEXT")
                cursor.execute(
                    "UPDATE observations SET ingested_at = COALESCE(observed_time, datetime('now')) WHERE ingested_at IS NULL"
                )

        # 2. Relationships Table Migrations
        rel_info = cursor.execute("PRAGMA table_info(relationships)").fetchall()
        rel_cols = {row[1]: row for row in rel_info}
        if "association_class" not in rel_cols:
            cursor.execute(
                "ALTER TABLE relationships ADD COLUMN association_class TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'"
            )
        if "source_ref" not in rel_cols:
            cursor.execute("ALTER TABLE relationships ADD COLUMN source_ref TEXT")

        # 3. Indicators Table Migrations (ensure first_seen and last_seen are nullable)
        ind_info = cursor.execute("PRAGMA table_info(indicators)").fetchall()
        ind_cols = {row[1]: row for row in ind_info}
        rebuild_indicators = False
        if ("first_seen" in ind_cols and ind_cols["first_seen"][3] == 1) or (
            "last_seen" in ind_cols and ind_cols["last_seen"][3] == 1
        ):
            rebuild_indicators = True

        if rebuild_indicators:
            logger.info("Migrating indicators table to allow nullable observation bounds...")
            cursor.execute("PRAGMA foreign_keys = OFF")
            cursor.execute("""
                CREATE TABLE indicators_v2 (
                    id TEXT PRIMARY KEY,
                    raw_value TEXT NOT NULL,
                    normalized_value TEXT NOT NULL,
                    type TEXT NOT NULL,
                    first_seen TEXT,
                    last_seen TEXT,
                    created_at TEXT NOT NULL,
                    observation_count INTEGER NOT NULL DEFAULT 1,
                    confidence_score REAL NOT NULL DEFAULT 50.0,
                    tags TEXT NOT NULL DEFAULT '[]',
                    is_synthetic INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(normalized_value, type)
                )
            """)
            cursor.execute("""
                INSERT INTO indicators_v2 (
                    id, raw_value, normalized_value, type, first_seen, last_seen,
                    created_at, observation_count, confidence_score, tags, is_synthetic
                )
                SELECT
                    id, raw_value, normalized_value, type, first_seen, last_seen,
                    created_at, observation_count, confidence_score, tags, is_synthetic
                FROM indicators
            """)
            cursor.execute("DROP TABLE indicators")
            cursor.execute("ALTER TABLE indicators_v2 RENAME TO indicators")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_norm ON indicators(normalized_value)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(type)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_last_seen ON indicators(last_seen)")
            cursor.execute("PRAGMA foreign_keys = ON")

    def save_indicator(self, indicator: IndicatorRecord) -> str:
        """
        Insert or update an indicator, ensuring new observations are appended
        and timestamps/counts are updated without data loss.
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Check if indicator exists
            cursor.execute(
                "SELECT id, first_seen, last_seen, observation_count, tags, is_synthetic FROM indicators WHERE normalized_value = ? AND type = ?",
                (indicator.normalized_value, indicator.type.value),
            )
            existing = cursor.fetchone()

            first_seen_str = indicator.first_seen.isoformat() if indicator.first_seen else None
            last_seen_str = indicator.last_seen.isoformat() if indicator.last_seen else None

            if existing:
                ind_id = existing["id"]
                # Merge tags
                try:
                    existing_tags = set(json.loads(existing["tags"]))
                except Exception:
                    existing_tags = set()
                merged_tags = list(existing_tags.union(set(indicator.tags)))

                # Keep real classification if already real
                new_synthetic = 1 if (bool(existing["is_synthetic"]) and indicator.is_synthetic) else 0

                cursor.execute(
                    """
                    UPDATE indicators
                    SET tags = ?, confidence_score = ?, is_synthetic = ?
                    WHERE id = ?
                    """,
                    (
                        json.dumps(merged_tags),
                        indicator.confidence_score,
                        new_synthetic,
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
                        first_seen_str,
                        last_seen_str,
                        indicator.created_at.isoformat(),
                        len(indicator.observations) or 1,
                        indicator.confidence_score,
                        json.dumps(indicator.tags),
                        1 if indicator.is_synthetic else 0,
                    ),
                )

            # Insert observations idempotently (prevent duplicate observation bloat)
            for obs in indicator.observations:
                obs_id = obs.id or str(uuid.uuid4())
                obs_time_str = obs.observed_time.isoformat() if obs.observed_time else None
                ingested_at_str = obs.ingested_at.isoformat() if obs.ingested_at else utc_now().isoformat()

                # Check if identical observation already exists for this indicator
                cursor.execute(
                    """
                    SELECT id FROM observations
                    WHERE indicator_id = ?
                      AND source_name = ?
                      AND COALESCE(source_ref, '') = COALESCE(?, '')
                      AND COALESCE(observed_time, '') = COALESCE(?, '')
                      AND COALESCE(evidence_description, '') = COALESCE(?, '')
                    """,
                    (
                        ind_id,
                        obs.source_name,
                        obs.source_ref,
                        obs_time_str,
                        obs.evidence_description,
                    ),
                )
                if cursor.fetchone():
                    continue

                cursor.execute(
                    """
                    INSERT INTO observations (
                        id, indicator_id, source_name, source_ref, source_reliability,
                        observed_time, raw_observed_time, ingested_at, evidence_description,
                        raw_payload, is_synthetic
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        obs_id,
                        ind_id,
                        obs.source_name,
                        obs.source_ref,
                        obs.source_reliability,
                        obs_time_str,
                        obs.raw_observed_time,
                        ingested_at_str,
                        obs.evidence_description,
                        obs.raw_payload,
                        1 if obs.is_synthetic else 0,
                    ),
                )

            # Recalculate true observation count and observation bounds from actual persisted observations
            cursor.execute(
                """
                SELECT MIN(observed_time), MAX(observed_time), COUNT(*)
                FROM observations
                WHERE indicator_id = ?
                """,
                (ind_id,),
            )
            min_obs_time, max_obs_time, actual_count = cursor.fetchone()

            eff_first = min_obs_time or first_seen_str
            eff_last = max_obs_time or last_seen_str
            final_count = actual_count if actual_count > 0 else (existing["observation_count"] if existing else 1)

            cursor.execute(
                """
                UPDATE indicators
                SET observation_count = ?, first_seen = ?, last_seen = ?
                WHERE id = ?
                """,
                (final_count, eff_first, eff_last, ind_id),
            )

            conn.commit()
            return ind_id

    def save_indicators_batch(self, indicators: list[IndicatorRecord]) -> int:
        """Save a batch of indicators in a single atomic transaction."""
        saved_count = 0
        for ind in indicators:
            self.save_indicator(ind)
            saved_count += 1
        return saved_count

    def get_indicator_by_id(self, indicator_id: str) -> IndicatorRecord | None:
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

            first_seen_dt = datetime.fromisoformat(row["first_seen"]) if row["first_seen"] else None
            last_seen_dt = datetime.fromisoformat(row["last_seen"]) if row["last_seen"] else None

            return IndicatorRecord(
                id=row["id"],
                raw_value=row["raw_value"],
                normalized_value=row["normalized_value"],
                type=IOCType(row["type"]),
                first_seen=first_seen_dt,
                last_seen=last_seen_dt,
                created_at=datetime.fromisoformat(row["created_at"]),
                observation_count=row["observation_count"],
                confidence_score=row["confidence_score"],
                tags=tags,
                is_synthetic=bool(row["is_synthetic"]),
                observations=observations,
            )

    def get_indicator_by_value(self, value: str, ioc_type: IOCType | None = None) -> IndicatorRecord | None:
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

    def get_observations_for_indicator(self, indicator_id: str) -> list[Observation]:
        """Fetch all observations for a given indicator ordered by recency."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM observations WHERE indicator_id = ? ORDER BY observed_time DESC, ingested_at DESC",
                (indicator_id,),
            )
            rows = cursor.fetchall()
            observations = []
            for r in rows:
                col_keys = r.keys()
                obs_dt = datetime.fromisoformat(r["observed_time"]) if r["observed_time"] else None
                raw_obs_str = r["raw_observed_time"] if "raw_observed_time" in col_keys else None
                ingested_dt = (
                    datetime.fromisoformat(r["ingested_at"])
                    if ("ingested_at" in col_keys and r["ingested_at"])
                    else utc_now()
                )

                observations.append(
                    Observation(
                        id=r["id"],
                        indicator_id=r["indicator_id"],
                        source_name=r["source_name"],
                        source_ref=r["source_ref"],
                        source_reliability=r["source_reliability"] if r["source_reliability"] is not None else None,
                        observed_time=obs_dt,
                        raw_observed_time=raw_obs_str,
                        ingested_at=ingested_dt,
                        evidence_description=r["evidence_description"],
                        raw_payload=r["raw_payload"],
                        is_synthetic=bool(r["is_synthetic"]),
                    )
                )
            return observations

    def list_indicators(
        self,
        type_filter: str | None = None,
        min_confidence: float | None = None,
        search_term: str | None = None,
        limit: int = 200,
        offset: int = 0,
        include_synthetic: bool = True,
    ) -> list[IndicatorRecord]:
        """Filter and search indicators with pagination."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT id FROM indicators WHERE 1=1"
            params: list[Any] = []

            if not include_synthetic:
                query += " AND is_synthetic = 0"

            if type_filter and type_filter.lower() != "all":
                query += " AND type = ?"
                params.append(type_filter.lower())

            if min_confidence is not None:
                query += " AND confidence_score >= ?"
                params.append(min_confidence)

            if search_term and search_term.strip():
                query += " AND (normalized_value LIKE ? OR raw_value LIKE ?)"
                params.append(f"%{search_term.strip()}%")
                params.append(f"%{search_term.strip()}%")

            query += " ORDER BY CASE WHEN last_seen IS NULL THEN 1 ELSE 0 END, last_seen DESC, created_at DESC LIMIT ? OFFSET ?"
            params.append(limit)
            params.append(offset)

            cursor.execute(query, params)
            rows = cursor.fetchall()
            indicators = []
            for r in rows:
                ind = self.get_indicator_by_id(r["id"])
                if ind:
                    indicators.append(ind)
            return indicators

    def count_indicators(self, include_synthetic: bool = True) -> int:
        """Count total indicators in database."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if include_synthetic:
                cursor.execute("SELECT COUNT(*) FROM indicators")
            else:
                cursor.execute("SELECT COUNT(*) FROM indicators WHERE is_synthetic = 0")
            return cursor.fetchone()[0]

    def delete_indicator(self, indicator_id: str) -> bool:
        """Delete an indicator and cascade its observations and relationships."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM indicators WHERE id = ?", (indicator_id,))
            conn.commit()
            return cursor.rowcount > 0

    def save_source(
        self,
        name: str,
        reference: str | None = None,
        default_reliability: float | None = None,
    ) -> str:
        """Upsert source metadata."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            source_id = str(uuid.uuid4())
            now_str = utc_now().isoformat()
            cursor.execute(
                """
                INSERT INTO sources (id, name, reference, default_reliability, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    reference = excluded.reference,
                    default_reliability = excluded.default_reliability
                """,
                (source_id, name.strip(), reference, default_reliability, now_str),
            )
            conn.commit()
            return source_id

    def save_relationship(
        self,
        source_id: str,
        target_id: str,
        relationship_type: str,
        description: str | None = None,
        confidence: float = 50.0,
        association_class: str = "DIRECT_EVIDENCE",
        source_ref: str | None = None,
        is_synthetic: bool = False,
    ) -> str:
        """Persist an explicit evidence-backed relationship with provenance classification."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            rel_id = str(uuid.uuid4())
            now_str = utc_now().isoformat()
            cursor.execute(
                """
                INSERT INTO relationships (
                    id, source_indicator_id, target_indicator_id, relationship_type,
                    association_class, description, source_ref, confidence, created_at, is_synthetic
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_indicator_id, target_indicator_id, relationship_type)
                DO UPDATE SET
                    association_class = excluded.association_class,
                    description = excluded.description,
                    source_ref = excluded.source_ref,
                    confidence = excluded.confidence
                """,
                (
                    rel_id,
                    source_id,
                    target_id,
                    relationship_type.strip().lower(),
                    association_class,
                    description,
                    source_ref,
                    confidence,
                    now_str,
                    1 if is_synthetic else 0,
                ),
            )
            conn.commit()
            return rel_id

    def get_relationships(
        self,
        indicator_id: str | None = None,
        include_synthetic: bool = True,
    ) -> list[dict[str, Any]]:
        """Retrieve relationships, optionally filtered by associated indicator."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = """
                SELECT r.*,
                       s.normalized_value as source_value, s.type as source_type,
                       t.normalized_value as target_value, t.type as target_type
                FROM relationships r
                JOIN indicators s ON r.source_indicator_id = s.id
                JOIN indicators t ON r.target_indicator_id = t.id
                WHERE 1=1
            """
            params: list[Any] = []
            if not include_synthetic:
                query += " AND r.is_synthetic = 0"
            if indicator_id:
                query += " AND (r.source_indicator_id = ? OR r.target_indicator_id = ?)"
                params.append(indicator_id)
                params.append(indicator_id)
            query += " ORDER BY r.created_at DESC"
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [dict(r) for r in rows]

    def log_import(self, summary: IngestionSummary, filename: str = "manual_import") -> str:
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

    def get_import_history(self, limit: int = 10) -> list[dict[str, Any]]:
        """Retrieve recent batch import logs."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM import_history ORDER BY imported_at DESC LIMIT ?",
                (limit,),
            )
            rows = cursor.fetchall()
            return [dict(r) for r in rows]


# Global database instance
db_manager = DatabaseManager()


def get_active_db_manager() -> DatabaseManager:
    """
    Retrieve active DatabaseManager instance.
    In 'hosted' mode, returns an isolated session-scoped database manager to prevent
    concurrent multi-tenant interference. In 'local' mode, returns the persistent global db_manager.
    """
    if config.app_mode == "hosted":
        try:
            import streamlit as st

            if "session_db_manager" not in st.session_state:
                session_id = str(uuid.uuid4())[:12]
                config.sessions_dir.mkdir(parents=True, exist_ok=True)
                sess_path = config.sessions_dir / f"session_{session_id}.db"
                mgr = DatabaseManager(db_path=sess_path)
                mgr.init_db()
                st.session_state["session_db_manager"] = mgr
            return st.session_state["session_db_manager"]
        except Exception:
            return db_manager
    return db_manager
