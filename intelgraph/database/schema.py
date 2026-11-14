"""
Database Schema Definitions for IntelGraph.
Provides SQLite DDL with relational integrity, foreign key cascades,
public/private data segregation, user identity, and provenance indices.
"""

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- Indicators table
CREATE TABLE IF NOT EXISTS indicators (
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
    is_public INTEGER NOT NULL DEFAULT 1,
    owner_id TEXT DEFAULT NULL,
    provider_id TEXT DEFAULT NULL,
    expiration_date TEXT DEFAULT NULL,
    revocation_status TEXT NOT NULL DEFAULT 'active',
    UNIQUE(normalized_value, type)
);

-- Sources table
CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    reference TEXT,
    default_reliability REAL DEFAULT NULL,
    created_at TEXT NOT NULL
);

-- Observations (Provenance tracking)
CREATE TABLE IF NOT EXISTS observations (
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
    is_public INTEGER NOT NULL DEFAULT 1,
    owner_id TEXT DEFAULT NULL,
    provider_id TEXT DEFAULT NULL,
    data_classification TEXT NOT NULL DEFAULT 'TLP:CLEAR',
    expiration_time TEXT DEFAULT NULL,
    is_revoked INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (indicator_id) REFERENCES indicators(id) ON DELETE CASCADE
);

-- Explicit Relationships between Indicators
CREATE TABLE IF NOT EXISTS relationships (
    id TEXT PRIMARY KEY,
    source_indicator_id TEXT NOT NULL,
    target_indicator_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    association_class TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED',
    description TEXT,
    source_ref TEXT,
    confidence REAL NOT NULL DEFAULT 50.0,
    created_at TEXT NOT NULL,
    is_synthetic INTEGER NOT NULL DEFAULT 0,
    is_public INTEGER NOT NULL DEFAULT 1,
    owner_id TEXT DEFAULT NULL,
    provider_id TEXT DEFAULT NULL,
    FOREIGN KEY (source_indicator_id) REFERENCES indicators(id) ON DELETE CASCADE,
    FOREIGN KEY (target_indicator_id) REFERENCES indicators(id) ON DELETE CASCADE,
    UNIQUE(source_indicator_id, target_indicator_id, relationship_type)
);

-- Batch Import Audit History
CREATE TABLE IF NOT EXISTS import_history (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    total_records INTEGER NOT NULL,
    accepted_records INTEGER NOT NULL,
    rejected_records INTEGER NOT NULL,
    duplicate_records INTEGER NOT NULL,
    imported_at TEXT NOT NULL,
    owner_id TEXT DEFAULT NULL,
    is_public INTEGER NOT NULL DEFAULT 1
);

-- Users (Authentication & Identity)
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
);

-- Saved Indicators (Watchlist)
CREATE TABLE IF NOT EXISTS saved_indicators (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    indicator_id TEXT NOT NULL,
    notes TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (indicator_id) REFERENCES indicators(id) ON DELETE CASCADE,
    UNIQUE(user_id, indicator_id)
);

-- Feed Synchronization Checkpoints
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
    api_reachable INTEGER DEFAULT 0,
    auth_successful INTEGER DEFAULT 0,
    records_received INTEGER DEFAULT 0,
    records_parsed INTEGER DEFAULT 0,
    records_eligible INTEGER DEFAULT 0,
    records_duplicates INTEGER DEFAULT 0,
    records_inserted INTEGER DEFAULT 0,
    records_rejected INTEGER DEFAULT 0,
    sync_telemetry TEXT,
    updated_at TEXT NOT NULL
);

-- Performance and Query Indices
CREATE INDEX IF NOT EXISTS idx_indicators_norm ON indicators(normalized_value);
CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(type);
CREATE INDEX IF NOT EXISTS idx_indicators_last_seen ON indicators(last_seen);
CREATE INDEX IF NOT EXISTS idx_observations_ind ON observations(indicator_id);
CREATE INDEX IF NOT EXISTS idx_observations_source ON observations(source_name);
CREATE INDEX IF NOT EXISTS idx_relationships_src ON relationships(source_indicator_id);
CREATE INDEX IF NOT EXISTS idx_relationships_tgt ON relationships(target_indicator_id);
"""
