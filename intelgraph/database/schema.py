"""
Database Schema Definitions for IntelGraph.
Provides SQLite DDL with relational integrity, foreign key cascades,
provenance indices, and audit logging.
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
    imported_at TEXT NOT NULL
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
