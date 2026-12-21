//! SQLite WAL spool manager.
//!
//! Provides durable observation insertion, duplicate suppression via `UNIQUE(event_uuid)`,
//! atomic batch freezing, acknowledgement tracking, restart recovery, and cursor persistence.

use crate::collectors::traits::NormalizedEvent;
use crate::spool::batch::FrozenBatch;
use crate::spool::schema::SCHEMA_SQL;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct PendingObservation {
    pub id: i64,
    pub event_uuid: String,
    pub collector_id: String,
    pub priority: String,
    pub window_start: i64,
    pub timestamp_ns: i64,
    pub payload_json: String,
}

#[derive(Debug, Clone, Default)]
pub struct PersistStats {
    pub inserted: u64,
    pub duplicates_ignored: u64,
    pub failed: u64,
}

pub struct SqliteSpool {
    conn: Connection,
}

impl SqliteSpool {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self { conn })
    }

    pub fn queue_depth(&self) -> rusqlite::Result<u64> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM observations WHERE batch_id IS NULL",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)
    }

    /// Insert a single normalized event durably.
    /// Returns `Ok(true)` if inserted, `Ok(false)` if suppressed as duplicate (`event_uuid`).
    pub fn insert_event(
        &self,
        event: &NormalizedEvent,
        window_start: i64,
    ) -> rusqlite::Result<bool> {
        let event_uuid = event
            .payload_json
            .get("event_id")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                format!(
                    "{}:{}:{}:{}",
                    event.source,
                    event.event_type,
                    event.event_action,
                    event.timestamp_ns
                )
            });

        let payload_json = serde_json::to_string(event)
            .unwrap_or_else(|_| event.payload_json.to_string());

        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO observations
             (event_uuid, collector_id, priority, window_start, timestamp_ns, payload_json, batch_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![
                event_uuid,
                event.source,
                event.priority,
                window_start,
                event.timestamp_ns as i64,
                payload_json,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Insert a batch of normalized events inside a single SQLite transaction.
    pub fn insert_events(
        &mut self,
        events: &[NormalizedEvent],
        window_start: i64,
    ) -> rusqlite::Result<PersistStats> {
        let tx = self.conn.transaction()?;
        let mut stats = PersistStats::default();

        for event in events {
            let event_uuid = event
                .payload_json
                .get("event_id")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    format!(
                        "{}:{}:{}:{}",
                        event.source,
                        event.event_type,
                        event.event_action,
                        event.timestamp_ns
                    )
                });
            let payload_json = serde_json::to_string(event)
                .unwrap_or_else(|_| event.payload_json.to_string());

            match tx.execute(
                "INSERT OR IGNORE INTO observations
                 (event_uuid, collector_id, priority, window_start, timestamp_ns, payload_json, batch_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                params![
                    event_uuid,
                    event.source,
                    event.priority,
                    window_start,
                    event.timestamp_ns as i64,
                    payload_json,
                ],
            ) {
                Ok(changed) if changed > 0 => stats.inserted += 1,
                Ok(_) => stats.duplicates_ignored += 1,
                Err(_) => stats.failed += 1,
            }
        }

        tx.commit()?;
        Ok(stats)
    }

    /// Atomically freeze up to `max_events` unbatched observations into a `frozen_batches` record.
    pub fn freeze_batch(
        &mut self,
        max_events: usize,
        priority: &str,
        created_at_ns: i64,
    ) -> rusqlite::Result<Option<FrozenBatch>> {
        let tx = self.conn.transaction()?;
        let mut stmt = tx.prepare(
            "SELECT id FROM observations
             WHERE batch_id IS NULL
             ORDER BY id ASC
             LIMIT ?1",
        )?;
        let ids: Vec<i64> = stmt
            .query_map(params![max_events as i64], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);

        if ids.is_empty() {
            return Ok(None);
        }

        let seq_start = *ids.first().unwrap();
        let seq_end = *ids.last().unwrap();
        let batch_id = Uuid::new_v4().to_string();

        tx.execute(
            "INSERT INTO frozen_batches
             (batch_id, sequence_start, sequence_end, event_count, priority, status, created_at_ns, acked_at_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, NULL)",
            params![
                batch_id,
                seq_start,
                seq_end,
                ids.len() as i64,
                priority,
                created_at_ns,
            ],
        )?;

        for id in &ids {
            tx.execute(
                "UPDATE observations SET batch_id = ?1 WHERE id = ?2",
                params![batch_id, id],
            )?;
        }

        tx.commit()?;
        Ok(Some(FrozenBatch {
            batch_id,
            sequence_start: seq_start as u64,
            sequence_end: seq_end as u64,
            event_count: ids.len() as u32,
        }))
    }

    /// Mark a frozen batch as acknowledged so it will not be resent.
    pub fn ack_batch(&self, batch_id: &str, acked_at_ns: i64) -> rusqlite::Result<bool> {
        let changed = self.conn.execute(
            "UPDATE frozen_batches
             SET status = 'acked', acked_at_ns = ?2
             WHERE batch_id = ?1 AND status != 'acked'",
            params![batch_id, acked_at_ns],
        )?;
        Ok(changed > 0)
    }

    /// List all unacknowledged batches ordered by creation sequence.
    pub fn pending_batches(&self) -> rusqlite::Result<Vec<FrozenBatch>> {
        let mut stmt = self.conn.prepare(
            "SELECT batch_id, sequence_start, sequence_end, event_count
             FROM frozen_batches
             WHERE status != 'acked'
             ORDER BY sequence_start ASC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(FrozenBatch {
                    batch_id: row.get(0)?,
                    sequence_start: row.get::<_, i64>(1)? as u64,
                    sequence_end: row.get::<_, i64>(2)? as u64,
                    event_count: row.get::<_, i64>(3)? as u32,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Fetch observations belonging to a specific batch.
    pub fn batch_observations(&self, batch_id: &str) -> rusqlite::Result<Vec<PendingObservation>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, event_uuid, collector_id, priority, window_start, timestamp_ns, payload_json
             FROM observations
             WHERE batch_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map(params![batch_id], |row| {
                Ok(PendingObservation {
                    id: row.get(0)?,
                    event_uuid: row.get(1)?,
                    collector_id: row.get(2)?,
                    priority: row.get(3)?,
                    window_start: row.get(4)?,
                    timestamp_ns: row.get(5)?,
                    payload_json: row.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Persist a collector cursor durably.
    pub fn set_cursor(
        &self,
        collector_id: &str,
        cursor_value: &str,
        updated_at_ns: i64,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO source_cursors (collector_id, cursor_value, updated_at_ns)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(collector_id) DO UPDATE SET
               cursor_value = excluded.cursor_value,
               updated_at_ns = excluded.updated_at_ns",
            params![collector_id, cursor_value, updated_at_ns],
        )?;
        Ok(())
    }

    /// Load a previously persisted collector cursor.
    pub fn get_cursor(&self, collector_id: &str) -> rusqlite::Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT cursor_value FROM source_cursors WHERE collector_id = ?1",
                params![collector_id],
                |row| row.get(0),
            )
            .optional()
    }

    /// Run SQLite integrity check.
    pub fn integrity_check(&self) -> rusqlite::Result<String> {
        self.conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
    }
}
