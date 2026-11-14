"""
SQLite & PostgreSQL Repository Layer for IntelGraph.
Provides high-performance, strictly parameterized CRUD, transactions,
provenance preservation, public/private domain segregation, and audit history.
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
from intelgraph.database.migrations import apply_schema_migrations
from intelgraph.database.schema import SCHEMA_SQL
from intelgraph.indicators.eligibility import is_indicator_eligible_for_public_corpus
from intelgraph.indicators.models import (
    IndicatorRecord,
    IngestionSummary,
    Observation,
    UserRecord,
    utc_now,
)
from intelgraph.indicators.types import IOCType
from intelgraph.logging_config import logger


class DatabaseIsolationError(RuntimeError):
    """Raised when hosted tenant or session database isolation cannot be established."""

    pass


class DBRow:
    """Universal row wrapper providing both column name and numeric index access."""

    def __init__(self, cols: list[str], vals: tuple[Any, ...]):
        self._d = dict(zip(cols, vals))
        self._t = tuple(vals)

    def __getitem__(self, item: Any) -> Any:
        if isinstance(item, int):
            return self._t[item]
        return self._d[item]

    def keys(self) -> Any:
        return self._d.keys()

    def get(self, key: str, default: Any = None) -> Any:
        return self._d.get(key, default)

    def __iter__(self) -> Any:
        return iter(self._t)

    def __len__(self) -> int:
        return len(self._t)


class PostgresCursorWrapper:
    """Translates '?' parameter syntax to '%s' and wraps rows in DBRow."""

    def __init__(self, cursor: Any):
        self._cursor = cursor

    def execute(self, sql: str, params: Any = None) -> Any:
        pg_sql = sql.replace("?", "%s")
        if params is not None:
            return self._cursor.execute(pg_sql, params)
        return self._cursor.execute(pg_sql)

    def executescript(self, script: str) -> None:
        self._cursor.execute(script)

    def fetchone(self) -> Any:
        row = self._cursor.fetchone()
        if row is None:
            return None
        if self._cursor.description:
            cols = [desc[0] for desc in self._cursor.description]
            return DBRow(cols, row)
        return row

    def fetchall(self) -> list[Any]:
        rows = self._cursor.fetchall()
        if not rows:
            return []
        if self._cursor.description:
            cols = [desc[0] for desc in self._cursor.description]
            return [DBRow(cols, r) for r in rows]
        return rows

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount


class PostgresConnectionWrapper:
    """Wraps DBAPI connection from SQLAlchemy to provide standard cursor and commit interface."""

    def __init__(self, raw_conn: Any):
        self._conn = raw_conn

    def cursor(self) -> PostgresCursorWrapper:
        return PostgresCursorWrapper(self._conn.cursor())

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


class DatabaseManager:
    """Manages SQLite & PostgreSQL connection pooling, migrations, and parameterized operations."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        database_url: str | None = None,
        is_qa: bool = False,
    ):
        self.is_qa = is_qa
        self.engine: Any = None
        self.database_url = database_url or (config.database_url if config.app_mode == "hosted" else None)
        if config.app_mode == "hosted" and not self.database_url and not self.is_qa:
            raise ValueError(
                "Hosted deployment mode ('INTELGRAPH_APP_MODE=hosted') requires a shared PostgreSQL database URL "
                "('INTELGRAPH_DATABASE_URL' or 'DATABASE_URL'). Refusing silent fallback to local SQLite in multi-container deployment."
            )
        if self.database_url and (
            self.database_url.startswith("postgresql") or self.database_url.startswith("postgres")
        ):
            self.is_postgres = True
            db_url = self.database_url
            if db_url.startswith("postgres://"):
                db_url = "postgresql+psycopg://" + db_url[len("postgres://") :]
            elif db_url.startswith("postgresql://") and not db_url.startswith("postgresql+"):
                db_url = "postgresql+psycopg://" + db_url[len("postgresql://") :]

            # Ensure safe URL structure when environment credentials are present
            import os

            if os.environ.get("POSTGRES_PASSWORD"):
                from sqlalchemy.engine import URL

                pg_user = os.environ.get("POSTGRES_USER", "intelgraph_user")
                pg_pass = os.environ.get("POSTGRES_PASSWORD")
                pg_host = os.environ.get("POSTGRES_HOST", "postgres")
                try:
                    pg_port = int(os.environ.get("POSTGRES_PORT", "5432"))
                except ValueError:
                    pg_port = 5432
                pg_db = os.environ.get("POSTGRES_DB", "intelgraph_db")
                db_url = URL.create(
                    "postgresql+psycopg",
                    username=pg_user,
                    password=pg_pass,
                    host=pg_host,
                    port=pg_port,
                    database=pg_db,
                ).render_as_string(hide_password=False)

            import sqlalchemy

            self.engine = sqlalchemy.create_engine(
                db_url,
                pool_pre_ping=True,
                pool_size=5,
                max_overflow=10,
                connect_args={"connect_timeout": 3},
            )
            self.db_path = None
        else:
            self.is_postgres = False
            if db_path:
                self.db_path = Path(db_path)
            elif self.database_url and self.database_url.startswith("sqlite:///"):
                self.db_path = Path(self.database_url[len("sqlite:///") :])
            elif is_qa:
                self.db_path = config.qa_db_path
            else:
                self.db_path = config.db_path
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.init_db()

    @contextmanager
    def get_connection(self) -> Generator[Any, None, None]:
        """Create database connection with foreign key enforcement and guaranteed close."""
        if self.is_postgres:
            raw_conn = self.engine.raw_connection()
            wrapper = PostgresConnectionWrapper(raw_conn)
            try:
                yield wrapper
            finally:
                wrapper.close()
        else:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            try:
                yield conn
            finally:
                conn.close()

    def ping(self) -> bool:
        """Verify database connectivity."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1")
            return bool(cursor.fetchone())

    def init_db(self) -> None:
        """Initialize schema and execute safe migrations."""
        if self.is_postgres:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                statements = [stmt.strip() for stmt in SCHEMA_SQL.split(";") if stmt.strip()]
                for stmt in statements:
                    if stmt.upper().startswith("PRAGMA"):
                        continue
                    cursor.execute(stmt)
                conn.commit()
        else:
            with self.get_connection() as conn:
                conn.executescript(SCHEMA_SQL)
                self._run_migrations(conn)
                apply_schema_migrations(conn)
                conn.commit()

    def _run_migrations(self, conn: sqlite3.Connection) -> None:
        """Execute non-destructive schema migrations preserving historical data."""
        cursor = conn.cursor()

        # Observations Table Migrations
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
            if "raw_observed_time" not in obs_cols:
                cursor.execute("ALTER TABLE observations ADD COLUMN raw_observed_time TEXT")
            if "ingested_at" not in obs_cols:
                cursor.execute("ALTER TABLE observations ADD COLUMN ingested_at TEXT")
                cursor.execute(
                    "UPDATE observations SET ingested_at = COALESCE(observed_time, datetime('now')) WHERE ingested_at IS NULL"
                )

        # Relationships Table Migrations
        rel_info = cursor.execute("PRAGMA table_info(relationships)").fetchall()
        rel_cols = {row[1]: row for row in rel_info}
        if "association_class" not in rel_cols:
            cursor.execute(
                "ALTER TABLE relationships ADD COLUMN association_class TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'"
            )
        if "source_ref" not in rel_cols:
            cursor.execute("ALTER TABLE relationships ADD COLUMN source_ref TEXT")

        # Indicators Table Migrations (ensure first_seen and last_seen are nullable)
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

    def save_indicator(
        self,
        indicator: IndicatorRecord,
        is_public: bool | None = None,
        owner_id: str | None = None,
        provider_id: str | None = None,
    ) -> str:
        """
        Insert or update an indicator, ensuring new observations are appended
        and timestamps/counts are updated without data loss.
        """
        eff_public = is_public if is_public is not None else indicator.is_public
        eff_owner = owner_id or indicator.owner_id
        eff_provider = provider_id or indicator.provider_id

        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Check if indicator exists (scoped to public vs private owner)
            if eff_public:
                cursor.execute(
                    "SELECT id, first_seen, last_seen, observation_count, tags, is_synthetic FROM indicators WHERE normalized_value = ? AND type = ? AND is_public = 1",
                    (indicator.normalized_value, indicator.type.value),
                )
            else:
                cursor.execute(
                    "SELECT id, first_seen, last_seen, observation_count, tags, is_synthetic FROM indicators WHERE normalized_value = ? AND type = ? AND owner_id = ?",
                    (indicator.normalized_value, indicator.type.value, eff_owner),
                )
            existing = cursor.fetchone()

            first_seen_str = indicator.first_seen.isoformat() if indicator.first_seen else None
            last_seen_str = indicator.last_seen.isoformat() if indicator.last_seen else None
            exp_date_str = indicator.expiration_date.isoformat() if indicator.expiration_date else None

            if existing:
                ind_id = existing["id"]
                try:
                    existing_tags = set(json.loads(existing["tags"]))
                except Exception:
                    existing_tags = set()
                merged_tags = list(existing_tags.union(set(indicator.tags)))
                new_synthetic = 1 if (bool(existing["is_synthetic"]) and indicator.is_synthetic) else 0

                cursor.execute(
                    """
                    UPDATE indicators
                    SET tags = ?, confidence_score = ?, is_synthetic = ?,
                        provider_id = COALESCE(provider_id, ?),
                        expiration_date = COALESCE(?, expiration_date),
                        revocation_status = ?
                    WHERE id = ?
                    """,
                    (
                        json.dumps(merged_tags),
                        indicator.confidence_score,
                        new_synthetic,
                        eff_provider,
                        exp_date_str,
                        indicator.revocation_status,
                        ind_id,
                    ),
                )
            else:
                ind_id = indicator.id or str(uuid.uuid4())
                cursor.execute(
                    """
                    INSERT INTO indicators (
                        id, raw_value, normalized_value, type, first_seen, last_seen,
                        created_at, observation_count, confidence_score, tags, is_synthetic,
                        is_public, owner_id, provider_id, expiration_date, revocation_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        1 if eff_public else 0,
                        eff_owner,
                        eff_provider,
                        exp_date_str,
                        indicator.revocation_status,
                    ),
                )

            # Insert observations idempotently (prevent duplicate observation bloat)
            for obs in indicator.observations:
                obs_id = obs.id or str(uuid.uuid4())
                obs_time_str = obs.observed_time.isoformat() if obs.observed_time else None
                ingested_at_str = obs.ingested_at.isoformat() if obs.ingested_at else utc_now().isoformat()
                obs_exp_str = obs.expiration_time.isoformat() if obs.expiration_time else None
                obs_public = eff_public if is_public is not None else obs.is_public
                obs_owner = eff_owner or obs.owner_id
                obs_provider = eff_provider or obs.provider_id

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
                        raw_payload, is_synthetic, is_public, owner_id, provider_id,
                        data_classification, expiration_time, is_revoked
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        1 if obs_public else 0,
                        obs_owner,
                        obs_provider,
                        obs.data_classification,
                        obs_exp_str,
                        1 if obs.is_revoked else 0,
                    ),
                )

            # Recalculate true observation count and bounds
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

    def save_indicators_batch(
        self,
        indicators: list[IndicatorRecord],
        is_public: bool | None = None,
        owner_id: str | None = None,
        provider_id: str | None = None,
    ) -> int:
        """Save a batch of indicators in a single atomic transaction."""
        inserted, _ = self.save_indicators_batch_with_stats(
            indicators, is_public=is_public, owner_id=owner_id, provider_id=provider_id
        )
        return inserted

    def save_indicators_batch_with_stats(
        self,
        indicators: list[IndicatorRecord],
        is_public: bool | None = None,
        owner_id: str | None = None,
        provider_id: str | None = None,
    ) -> tuple[int, int]:
        """Save a batch of indicators, returning (inserted_count, updated_duplicate_count)."""
        inserted_count = 0
        duplicate_count = 0
        eff_public = is_public if is_public is not None else True
        eff_owner = owner_id
        with self.get_connection() as conn:
            cursor = conn.cursor()
            for ind in indicators:
                if eff_public:
                    cursor.execute(
                        "SELECT id FROM indicators WHERE normalized_value = ? AND type = ? AND is_public = 1",
                        (ind.normalized_value, ind.type.value),
                    )
                else:
                    cursor.execute(
                        "SELECT id FROM indicators WHERE normalized_value = ? AND type = ? AND owner_id = ?",
                        (ind.normalized_value, ind.type.value, eff_owner),
                    )
                if cursor.fetchone():
                    duplicate_count += 1
                else:
                    inserted_count += 1
                self.save_indicator(ind, is_public=is_public, owner_id=owner_id, provider_id=provider_id)
        return inserted_count, duplicate_count

    def get_indicator_by_id(self, indicator_id: str) -> IndicatorRecord | None:
        """Retrieve single indicator by its ID, including all attached observations."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM indicators WHERE id = ?", (indicator_id,))
            row = cursor.fetchone()
            if not row:
                return None

            col_keys = set(row.keys())
            observations = self.get_observations_for_indicator(indicator_id)
            try:
                tags = json.loads(row["tags"])
            except Exception:
                tags = []

            first_seen_dt = datetime.fromisoformat(row["first_seen"]) if row["first_seen"] else None
            last_seen_dt = datetime.fromisoformat(row["last_seen"]) if row["last_seen"] else None
            exp_date_dt = (
                datetime.fromisoformat(row["expiration_date"])
                if ("expiration_date" in col_keys and row["expiration_date"])
                else None
            )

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
                is_public=bool(row["is_public"]) if "is_public" in col_keys else True,
                owner_id=row["owner_id"] if "owner_id" in col_keys else None,
                provider_id=row["provider_id"] if "provider_id" in col_keys else None,
                expiration_date=exp_date_dt,
                revocation_status=row["revocation_status"] if "revocation_status" in col_keys else "active",
                observations=observations,
            )

    def get_indicator_by_value(
        self,
        value: str,
        ioc_type: IOCType | None = None,
        public_only: bool = False,
        owner_id: str | None = None,
    ) -> IndicatorRecord | None:
        """Retrieve indicator by normalized value, with optional public/private security scoping."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT id FROM indicators WHERE normalized_value = ?"
            params: list[Any] = [value]

            if ioc_type:
                query += " AND type = ?"
                params.append(ioc_type.value)

            if public_only:
                if self.is_qa:
                    query += " AND is_public = 1 AND (revocation_status = 'active' OR revocation_status IS NULL)"
                else:
                    query += " AND is_public = 1 AND is_synthetic = 0 AND (revocation_status = 'active' OR revocation_status IS NULL)"
            elif owner_id:
                query += " AND (owner_id = ? OR is_public = 1)"
                params.append(owner_id)

            cursor.execute(query, params)
            row = cursor.fetchone()
            if not row:
                return None
            ind = self.get_indicator_by_id(row["id"])
            if ind and public_only:
                if not self.is_qa:
                    is_eligible, _ = is_indicator_eligible_for_public_corpus(ind)
                    if not is_eligible:
                        return None
                    ind.observations = [obs for obs in ind.observations if obs.is_public and not obs.is_synthetic]
                else:
                    ind.observations = [obs for obs in ind.observations if obs.is_public]
            return ind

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
                col_keys = set(r.keys())
                obs_dt = datetime.fromisoformat(r["observed_time"]) if r["observed_time"] else None
                raw_obs_str = r["raw_observed_time"] if "raw_observed_time" in col_keys else None
                ingested_dt = (
                    datetime.fromisoformat(r["ingested_at"])
                    if ("ingested_at" in col_keys and r["ingested_at"])
                    else utc_now()
                )
                exp_dt = (
                    datetime.fromisoformat(r["expiration_time"])
                    if ("expiration_time" in col_keys and r["expiration_time"])
                    else None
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
                        is_public=bool(r["is_public"]) if "is_public" in col_keys else True,
                        owner_id=r["owner_id"] if "owner_id" in col_keys else None,
                        provider_id=r["provider_id"] if "provider_id" in col_keys else None,
                        data_classification=r["data_classification"]
                        if "data_classification" in col_keys
                        else "TLP:CLEAR",
                        expiration_time=exp_dt,
                        is_revoked=bool(r["is_revoked"]) if "is_revoked" in col_keys else False,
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
        public_only: bool = False,
        owner_id: str | None = None,
    ) -> list[IndicatorRecord]:
        """Filter and search indicators with pagination and public/private domain boundaries."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT id FROM indicators WHERE 1=1"
            params: list[Any] = []

            if not self.is_qa and (not include_synthetic or public_only):
                query += " AND is_synthetic = 0"

            if public_only:
                query += " AND is_public = 1 AND (revocation_status = 'active' OR revocation_status IS NULL)"
            elif owner_id:
                query += " AND (owner_id = ? OR is_public = 1)"
                params.append(owner_id)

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
                    if public_only:
                        if not self.is_qa:
                            is_eligible, _ = is_indicator_eligible_for_public_corpus(ind)
                            if not is_eligible:
                                continue
                            ind.observations = [
                                obs for obs in ind.observations if obs.is_public and not obs.is_synthetic
                            ]
                        else:
                            ind.observations = [obs for obs in ind.observations if obs.is_public]
                    indicators.append(ind)
            return indicators

    def count_indicators(
        self,
        include_synthetic: bool = True,
        public_only: bool = False,
        owner_id: str | None = None,
    ) -> int:
        """Count total indicators in database satisfying scope."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT COUNT(*) FROM indicators WHERE 1=1"
            params: list[Any] = []
            if not self.is_qa and (not include_synthetic or public_only):
                query += " AND is_synthetic = 0"
            if public_only:
                query += " AND is_public = 1 AND (revocation_status = 'active' OR revocation_status IS NULL)"
            elif owner_id:
                query += " AND (owner_id = ? OR is_public = 1)"
                params.append(owner_id)
            cursor.execute(query, params)
            row = cursor.fetchone()
            if row is None:
                return 0
            return row[0]

    def count_indicators_by_provider(
        self,
        provider_id: str,
        public_only: bool = True,
    ) -> int:
        """Count indicators currently in database attributed to a specific provider."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT COUNT(*) FROM indicators WHERE provider_id = ?"
            params: list[Any] = [provider_id]
            if not self.is_qa and public_only:
                query += " AND is_synthetic = 0"
            if public_only:
                query += " AND is_public = 1 AND (revocation_status = 'active' OR revocation_status IS NULL)"
            cursor.execute(query, params)
            row = cursor.fetchone()
            return row[0] if row else 0

    def delete_indicator(self, indicator_id: str, owner_id: str | None = None) -> bool:
        """Delete an indicator and cascade its observations and relationships (enforces ownership if specified)."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if owner_id:
                cursor.execute("DELETE FROM indicators WHERE id = ? AND owner_id = ?", (indicator_id, owner_id))
            else:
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

    def list_sources(self) -> list[dict[str, Any]]:
        """List all registered intelligence sources."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM sources ORDER BY name ASC")
            return [dict(r) for r in cursor.fetchall()]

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
        is_public: bool = True,
        owner_id: str | None = None,
        provider_id: str | None = None,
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
                    association_class, description, source_ref, confidence, created_at,
                    is_synthetic, is_public, owner_id, provider_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    1 if is_public else 0,
                    owner_id,
                    provider_id,
                ),
            )
            conn.commit()
            return rel_id

    def get_relationships(
        self,
        indicator_id: str | None = None,
        include_synthetic: bool = True,
        public_only: bool = False,
        owner_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve relationships, optionally filtered by indicator and public/private domain."""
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
            if not self.is_qa and (not include_synthetic or public_only):
                query += " AND r.is_synthetic = 0"
            if public_only:
                if not self.is_qa:
                    query += """
                        AND r.is_public = 1
                        AND s.is_public = 1 AND s.is_synthetic = 0
                        AND t.is_public = 1 AND t.is_synthetic = 0
                        AND (s.revocation_status = 'active' OR s.revocation_status IS NULL)
                        AND (t.revocation_status = 'active' OR t.revocation_status IS NULL)
                    """
                else:
                    query += """
                        AND r.is_public = 1
                        AND s.is_public = 1
                        AND t.is_public = 1
                        AND (s.revocation_status = 'active' OR s.revocation_status IS NULL)
                        AND (t.revocation_status = 'active' OR t.revocation_status IS NULL)
                    """
            elif owner_id:
                query += " AND (r.owner_id = ? OR r.is_public = 1)"
                params.append(owner_id)

            if indicator_id:
                query += " AND (r.source_indicator_id = ? OR r.target_indicator_id = ?)"
                params.append(indicator_id)
                params.append(indicator_id)

            query += " ORDER BY r.created_at DESC"
            cursor.execute(query, params)
            rows = cursor.fetchall()
            results = [dict(r) for r in rows]

            if public_only and not self.is_qa:
                from intelgraph.indicators.eligibility import (
                    is_special_purpose_domain,
                    is_special_purpose_ip,
                    is_special_purpose_url,
                )

                filtered: list[dict[str, Any]] = []
                for rel in results:
                    s_val = rel.get("source_value", "")
                    s_type = rel.get("source_type", "")
                    t_val = rel.get("target_value", "")
                    t_type = rel.get("target_type", "")

                    disqualified = False
                    for val, typ in [(s_val, s_type), (t_val, t_type)]:
                        if typ in ("ipv4", "ipv6") and is_special_purpose_ip(val):
                            disqualified = True
                            break
                        if typ == "domain" and is_special_purpose_domain(val):
                            disqualified = True
                            break
                        if typ == "url" and is_special_purpose_url(val):
                            disqualified = True
                            break
                    if not disqualified:
                        filtered.append(rel)
                return filtered

            return results

    # --- User Management & Private Watchlists ---

    def save_user(self, username: str, email: str, password_hash: str, role: str = "analyst") -> UserRecord:
        """Create or update an authenticated platform user."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            user_id = str(uuid.uuid4())
            now = utc_now()
            cursor.execute(
                """
                INSERT INTO users (id, username, email, password_hash, role, created_at, is_active)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (user_id, username.strip().lower(), email.strip().lower(), password_hash, role, now.isoformat()),
            )
            conn.commit()
            return UserRecord(
                id=user_id,
                username=username.strip().lower(),
                email=email.strip().lower(),
                password_hash=password_hash,
                role=role,
                created_at=now,
                is_active=True,
            )

    def get_user_by_username(self, username: str) -> UserRecord | None:
        """Fetch user by username."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),))
            row = cursor.fetchone()
            if not row:
                return None
            return UserRecord(
                id=row["id"],
                username=row["username"],
                email=row["email"],
                password_hash=row["password_hash"],
                role=row["role"],
                created_at=datetime.fromisoformat(row["created_at"]),
                is_active=bool(row["is_active"]),
            )

    def save_indicator_to_watchlist(self, user_id: str, indicator_id: str, notes: str | None = None) -> str:
        """Add an indicator to a user's private watchlist."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            saved_id = str(uuid.uuid4())
            cursor.execute(
                """
                INSERT INTO saved_indicators (id, user_id, indicator_id, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id, indicator_id) DO UPDATE SET notes = excluded.notes
                """,
                (saved_id, user_id, indicator_id, notes, utc_now().isoformat()),
            )
            conn.commit()
            return saved_id

    def get_saved_indicators(self, user_id: str) -> list[dict[str, Any]]:
        """Retrieve all indicators saved to a user's private watchlist."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT si.id as watchlist_id, si.indicator_id, si.notes, si.created_at as saved_at,
                       i.raw_value, i.normalized_value, i.type, i.first_seen, i.last_seen,
                       i.confidence_score, i.is_public, i.is_synthetic
                FROM saved_indicators si
                JOIN indicators i ON si.indicator_id = i.id
                WHERE si.user_id = ?
                ORDER BY si.created_at DESC
                """,
                (user_id,),
            )
            return [dict(r) for r in cursor.fetchall()]

    def remove_saved_indicator(self, user_id: str, indicator_id: str) -> bool:
        """Remove an indicator from a user's private watchlist."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "DELETE FROM saved_indicators WHERE user_id = ? AND indicator_id = ?",
                (user_id, indicator_id),
            )
            conn.commit()
            return cursor.rowcount > 0

    # --- Feed Sync Checkpoints & Audit History ---

    def update_feed_sync_status(
        self,
        provider_id: str,
        provider_name: str,
        status: str,
        indicators_added: int = 0,
        error_message: str | None = None,
        next_run: datetime | None = None,
        api_reachable: bool = False,
        auth_successful: bool = False,
        records_received: int = 0,
        records_parsed: int = 0,
        records_eligible: int = 0,
        records_duplicates: int = 0,
        records_inserted: int = 0,
        records_rejected: int = 0,
        sync_telemetry: dict[str, Any] | None = None,
    ) -> None:
        """Update or record synchronization checkpoint for an authorized threat provider."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            now_str = utc_now().isoformat()
            next_str = next_run.isoformat() if next_run else None
            is_success = status.lower() in ("success", "completed", "ok")
            last_success_str = now_str if is_success else None
            telemetry_str = json.dumps(sync_telemetry) if sync_telemetry else None

            cursor.execute(
                """
                INSERT INTO feed_sync_status (
                    provider_id, provider_name, last_sync_timestamp, last_successful_sync_timestamp,
                    last_sync_status, last_attempt_timestamp, last_attempt_status,
                    last_error_message, total_indicators_ingested, last_batch_count,
                    next_scheduled_run, api_reachable, auth_successful, records_received,
                    records_parsed, records_eligible, records_duplicates, records_inserted,
                    records_rejected, sync_telemetry, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider_id) DO UPDATE SET
                    last_sync_timestamp = excluded.last_sync_timestamp,
                    last_successful_sync_timestamp = COALESCE(excluded.last_successful_sync_timestamp, feed_sync_status.last_successful_sync_timestamp),
                    last_sync_status = excluded.last_sync_status,
                    last_attempt_timestamp = excluded.last_attempt_timestamp,
                    last_attempt_status = excluded.last_attempt_status,
                    last_error_message = excluded.last_error_message,
                    total_indicators_ingested = feed_sync_status.total_indicators_ingested + excluded.records_inserted,
                    last_batch_count = excluded.last_batch_count,
                    next_scheduled_run = excluded.next_scheduled_run,
                    api_reachable = excluded.api_reachable,
                    auth_successful = excluded.auth_successful,
                    records_received = excluded.records_received,
                    records_parsed = excluded.records_parsed,
                    records_eligible = excluded.records_eligible,
                    records_duplicates = excluded.records_duplicates,
                    records_inserted = excluded.records_inserted,
                    records_rejected = excluded.records_rejected,
                    sync_telemetry = excluded.sync_telemetry,
                    updated_at = excluded.updated_at
                """,
                (
                    provider_id,
                    provider_name,
                    now_str,
                    last_success_str,
                    status,
                    now_str,
                    status,
                    error_message,
                    records_inserted or indicators_added,
                    records_inserted or indicators_added,
                    next_str,
                    1 if api_reachable else 0,
                    1 if auth_successful else 0,
                    records_received,
                    records_parsed,
                    records_eligible,
                    records_duplicates,
                    records_inserted or indicators_added,
                    records_rejected,
                    telemetry_str,
                    now_str,
                ),
            )
            conn.commit()

    def get_feed_sync_status(self, provider_id: str) -> dict[str, Any] | None:
        """Fetch synchronization record for a specific threat feed provider."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM feed_sync_status WHERE provider_id = ?", (provider_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def list_all_feed_statuses(self) -> list[dict[str, Any]]:
        """List all provider synchronization checkpoints."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM feed_sync_status ORDER BY updated_at DESC")
            return [dict(r) for r in cursor.fetchall()]

    def log_import(
        self,
        summary: IngestionSummary,
        filename: str = "manual_import",
        owner_id: str | None = None,
        is_public: bool = True,
    ) -> str:
        """Persist an import execution summary in audit history."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            import_id = str(uuid.uuid4())
            cursor.execute(
                """
                INSERT INTO import_history (
                    id, filename, total_records, accepted_records,
                    rejected_records, duplicate_records, imported_at, owner_id, is_public
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    import_id,
                    filename,
                    summary.total_records,
                    summary.accepted_records,
                    summary.rejected_records,
                    summary.duplicate_records,
                    summary.ingestion_time.isoformat(),
                    owner_id,
                    1 if is_public else 0,
                ),
            )
            conn.commit()
            return import_id

    def get_import_history(self, limit: int = 10, owner_id: str | None = None) -> list[dict[str, Any]]:
        """Retrieve recent batch import logs, optionally scoped to owner."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if owner_id:
                cursor.execute(
                    "SELECT * FROM import_history WHERE owner_id = ? ORDER BY imported_at DESC LIMIT ?",
                    (owner_id, limit),
                )
            else:
                cursor.execute(
                    "SELECT * FROM import_history ORDER BY imported_at DESC LIMIT ?",
                    (limit,),
                )
            rows = cursor.fetchall()
            return [dict(r) for r in rows]


# Global database instances
db_manager = DatabaseManager()
_hosted_db_manager: DatabaseManager | None = None
_qa_db_manager: DatabaseManager | None = None


def get_active_db_manager() -> DatabaseManager:
    """
    Retrieve active DatabaseManager instance.
    In 'hosted' mode, requires an authoritative shared PostgreSQL database via DATABASE_URL
    and FAILS CLOSED (raises DatabaseIsolationError) if DATABASE_URL is missing or unreachable.
    Per-session SQLite databases are strictly eliminated.
    In 'qa' mode (INTELGRAPH_ENV=qa), returns the isolated QA database manager (data/intelgraph_qa.db).
    Refuses startup if QA mode is requested in hosted mode.
    In 'local' mode, returns the persistent db_manager (local SQLite or configured DATABASE_URL).
    """
    if config.env == "qa":
        if config.app_mode == "hosted":
            logger.error("QA mode ('INTELGRAPH_ENV=qa') is strictly prohibited in hosted mode; failing closed.")
            raise DatabaseIsolationError("QA mode is strictly forbidden in hosted mode.")
        global _qa_db_manager
        if _qa_db_manager is None:
            _qa_db_manager = DatabaseManager(db_path=config.qa_db_path, is_qa=True)
        return _qa_db_manager

    if config.app_mode == "hosted":
        if not config.database_url or not (
            config.database_url.startswith("postgresql") or config.database_url.startswith("postgres")
        ):
            logger.error("Hosted mode requires PostgreSQL DATABASE_URL. Failing closed.")
            raise DatabaseIsolationError(
                "Hosted mode requires a configured shared PostgreSQL database via DATABASE_URL. "
                "Per-session SQLite databases are strictly prohibited."
            )
        try:
            global _hosted_db_manager
            if _hosted_db_manager is None:
                _hosted_db_manager = DatabaseManager(database_url=config.database_url)
            _hosted_db_manager.ping()
            return _hosted_db_manager
        except Exception as e:
            logger.error("Failed to connect to hosted shared PostgreSQL database; failing closed.", exc_info=True)
            raise DatabaseIsolationError("Shared hosted database unreachable. Access denied.") from e

    return db_manager
