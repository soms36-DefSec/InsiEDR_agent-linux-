//! SQLite WAL schema for observations, cursors, windows, and frozen batches.

pub const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;

CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uuid TEXT NOT NULL UNIQUE,
    collector_id TEXT NOT NULL,
    priority TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    batch_id TEXT
);

CREATE TABLE IF NOT EXISTS source_cursors (
    collector_id TEXT PRIMARY KEY,
    cursor_value TEXT NOT NULL,
    updated_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS frozen_batches (
    batch_id TEXT PRIMARY KEY,
    sequence_start INTEGER NOT NULL,
    sequence_end INTEGER NOT NULL,
    event_count INTEGER NOT NULL,
    priority TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at_ns INTEGER NOT NULL,
    acked_at_ns INTEGER
);

CREATE TABLE IF NOT EXISTS window_state (
    window_start INTEGER PRIMARY KEY,
    window_end INTEGER NOT NULL,
    status TEXT NOT NULL
);
"#;
