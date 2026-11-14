"""
Database Migration Framework for IntelGraph.
Provides idempotent schema evolution, column additions, table provisioning,
and index management across SQLite and PostgreSQL backends.
"""

import sqlite3

from intelgraph.logging_config import logger


def get_existing_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    """Retrieve existing column names for a SQLite table."""
    cursor = conn.cursor()
    cursor.execute(f"PRAGMA table_info({table_name})")
    rows = cursor.fetchall()
    return {row[1] for row in rows}


def apply_schema_migrations(conn: sqlite3.Connection) -> None:
    """
    Apply all pending schema migrations idempotently.
    Adds public/private data separation columns, user management,
    saved indicators, and provider synchronization checkpoints.
    """
    cursor = conn.cursor()

    # 1. Update 'indicators' table
    if "indicators" in [r[0] for r in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]:
        ind_cols = get_existing_columns(conn, "indicators")
        if "is_public" not in ind_cols:
            cursor.execute("ALTER TABLE indicators ADD COLUMN is_public INTEGER NOT NULL DEFAULT 1")
            logger.info("Migrated indicators: added column 'is_public'")
        if "owner_id" not in ind_cols:
            cursor.execute("ALTER TABLE indicators ADD COLUMN owner_id TEXT DEFAULT NULL")
            logger.info("Migrated indicators: added column 'owner_id'")
        if "provider_id" not in ind_cols:
            cursor.execute("ALTER TABLE indicators ADD COLUMN provider_id TEXT DEFAULT NULL")
            logger.info("Migrated indicators: added column 'provider_id'")
        if "expiration_date" not in ind_cols:
            cursor.execute("ALTER TABLE indicators ADD COLUMN expiration_date TEXT DEFAULT NULL")
            logger.info("Migrated indicators: added column 'expiration_date'")
        if "revocation_status" not in ind_cols:
            cursor.execute("ALTER TABLE indicators ADD COLUMN revocation_status TEXT NOT NULL DEFAULT 'active'")
            logger.info("Migrated indicators: added column 'revocation_status'")

    # 2. Update 'observations' table
    if "observations" in [r[0] for r in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]:
        obs_cols = get_existing_columns(conn, "observations")
        if "is_public" not in obs_cols:
            cursor.execute("ALTER TABLE observations ADD COLUMN is_public INTEGER NOT NULL DEFAULT 1")
            logger.info("Migrated observations: added column 'is_public'")
        if "owner_id" not in obs_cols:
            cursor.execute("ALTER TABLE observations ADD COLUMN owner_id TEXT DEFAULT NULL")
            logger.info("Migrated observations: added column 'owner_id'")
        if "provider_id" not in obs_cols:
            cursor.execute("ALTER TABLE observations ADD COLUMN provider_id TEXT DEFAULT NULL")
            logger.info("Migrated observations: added column 'provider_id'")
        if "data_classification" not in obs_cols:
            cursor.execute("ALTER TABLE observations ADD COLUMN data_classification TEXT NOT NULL DEFAULT 'TLP:CLEAR'")
            logger.info("Migrated observations: added column 'data_classification'")
        if "expiration_time" not in obs_cols:
            cursor.execute("ALTER TABLE observations ADD COLUMN expiration_time TEXT DEFAULT NULL")
            logger.info("Migrated observations: added column 'expiration_time'")
        if "is_revoked" not in obs_cols:
            cursor.execute("ALTER TABLE observations ADD COLUMN is_revoked INTEGER NOT NULL DEFAULT 0")
            logger.info("Migrated observations: added column 'is_revoked'")

    # 3. Update 'relationships' table
    if "relationships" in [
        r[0] for r in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    ]:
        rel_cols = get_existing_columns(conn, "relationships")
        if "is_public" not in rel_cols:
            cursor.execute("ALTER TABLE relationships ADD COLUMN is_public INTEGER NOT NULL DEFAULT 1")
            logger.info("Migrated relationships: added column 'is_public'")
        if "owner_id" not in rel_cols:
            cursor.execute("ALTER TABLE relationships ADD COLUMN owner_id TEXT DEFAULT NULL")
            logger.info("Migrated relationships: added column 'owner_id'")
        if "provider_id" not in rel_cols:
            cursor.execute("ALTER TABLE relationships ADD COLUMN provider_id TEXT DEFAULT NULL")
            logger.info("Migrated relationships: added column 'provider_id'")

    # 4. Provision 'users' table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'analyst',
            created_at TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        )
        """
    )

    # 5. Provision 'saved_indicators' table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS saved_indicators (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            indicator_id TEXT NOT NULL,
            notes TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (indicator_id) REFERENCES indicators(id) ON DELETE CASCADE,
            UNIQUE(user_id, indicator_id)
        )
        """
    )

    # 6. Provision and update 'feed_sync_status' table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS feed_sync_status (
            provider_id TEXT PRIMARY KEY,
            provider_name TEXT NOT NULL,
            last_sync_timestamp TEXT,
            last_successful_sync_timestamp TEXT,
            last_sync_status TEXT NOT NULL DEFAULT 'never_run',
            last_attempt_timestamp TEXT,
            last_attempt_status TEXT,
            last_error_message TEXT,
            total_indicators_ingested INTEGER NOT NULL DEFAULT 0,
            last_batch_count INTEGER NOT NULL DEFAULT 0,
            next_scheduled_run TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )
    feed_cols = get_existing_columns(conn, "feed_sync_status")
    new_cols = [
        ("last_successful_sync_timestamp", "TEXT"),
        ("last_attempt_timestamp", "TEXT"),
        ("last_attempt_status", "TEXT"),
        ("api_reachable", "INTEGER DEFAULT 0"),
        ("auth_successful", "INTEGER DEFAULT 0"),
        ("records_received", "INTEGER DEFAULT 0"),
        ("records_parsed", "INTEGER DEFAULT 0"),
        ("records_eligible", "INTEGER DEFAULT 0"),
        ("records_duplicates", "INTEGER DEFAULT 0"),
        ("records_inserted", "INTEGER DEFAULT 0"),
        ("records_rejected", "INTEGER DEFAULT 0"),
        ("sync_telemetry", "TEXT"),
    ]
    for col_name, col_type in new_cols:
        if col_name not in feed_cols:
            cursor.execute(f"ALTER TABLE feed_sync_status ADD COLUMN {col_name} {col_type}")

    # 7. Create performance & security isolation indices
    indices = [
        "CREATE INDEX IF NOT EXISTS idx_indicators_public_norm ON indicators(is_public, normalized_value)",
        "CREATE INDEX IF NOT EXISTS idx_indicators_owner ON indicators(owner_id)",
        "CREATE INDEX IF NOT EXISTS idx_observations_public ON observations(is_public)",
        "CREATE INDEX IF NOT EXISTS idx_observations_owner ON observations(owner_id)",
        "CREATE INDEX IF NOT EXISTS idx_relationships_public ON relationships(is_public)",
        "CREATE INDEX IF NOT EXISTS idx_relationships_owner ON relationships(owner_id)",
        "CREATE INDEX IF NOT EXISTS idx_saved_indicators_user ON saved_indicators(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)",
        "CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)",
    ]
    for idx_sql in indices:
        cursor.execute(idx_sql)

    conn.commit()
    logger.debug("Database migrations verified and committed successfully.")
