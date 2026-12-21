//! Integration tests verifying durable `EventPipeline` -> `SqliteSpool` delivery,
//! atomic batch freezing, ACK semantics, duplicate suppression, cursor persistence,
//! and restart recovery.

use insiedr_linux::collectors::traits::NormalizedEvent;
use insiedr_linux::core::event_pipeline::EventPipeline;
use insiedr_linux::spool::sqlite_spool::SqliteSpool;
use serde_json::json;
use tempfile::tempdir;

fn make_event(event_id: &str, source: &str, action: &str, ts_ns: u64) -> NormalizedEvent {
    NormalizedEvent {
        event_type: "process".to_string(),
        event_action: action.to_string(),
        priority: "normal".to_string(),
        source: source.to_string(),
        timestamp_ns: ts_ns,
        payload_json: json!({
            "event_id": event_id,
            "pid": 1234,
            "comm": "test_proc"
        }),
    }
}

#[test]
fn pipeline_persists_deduplicates_freezes_and_acks() {
    let mut pipeline = EventPipeline::new(64);
    let mut spool = SqliteSpool::open_in_memory().expect("open in-memory spool");

    let ev1 = make_event("evt-1", "process_watcher", "exec", 1_000_000);
    let ev1_dup = make_event("evt-1", "process_watcher", "exec", 1_000_000);
    let ev2 = make_event("evt-2", "file_activity", "create", 2_000_000);

    pipeline.publish_batch(vec![ev1, ev1_dup, ev2]);
    let stats = pipeline
        .drain_and_persist(&mut spool, 100, 1_000)
        .expect("drain and persist");

    assert_eq!(stats.inserted, 2);
    assert_eq!(pipeline.metrics.events_deduplicated, 1);
    assert_eq!(pipeline.metrics.events_persisted, 2);
    assert_eq!(spool.queue_depth().unwrap(), 2);

    let batch = spool
        .freeze_batch(10, "normal", 3_000_000)
        .expect("freeze batch")
        .expect("batch created");
    assert_eq!(batch.event_count, 2);
    assert_eq!(spool.queue_depth().unwrap(), 0);
    assert_eq!(spool.pending_batches().unwrap().len(), 1);

    let obs = spool.batch_observations(&batch.batch_id).unwrap();
    assert_eq!(obs.len(), 2);

    assert!(spool.ack_batch(&batch.batch_id, 4_000_000).unwrap());
    assert!(!spool.ack_batch(&batch.batch_id, 5_000_000).unwrap());
    assert!(spool.pending_batches().unwrap().is_empty());
    assert_eq!(spool.integrity_check().unwrap(), "ok");
}

#[test]
fn sqlite_spool_recovers_unacked_batches_and_cursors_across_restart() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("spool.db");

    let batch_id = {
        let mut spool = SqliteSpool::open(&db_path).expect("open spool");
        let ev = make_event("evt-restart-1", "logon", "login_success", 10_000_000);
        assert!(spool.insert_event(&ev, 10).unwrap());
        // Duplicate insert ignored durably across SQLite UNIQUE(event_uuid)
        assert!(!spool.insert_event(&ev, 10).unwrap());
        spool.set_cursor("logon", "journal:cursor-42", 10_500_000).unwrap();
        let batch = spool
            .freeze_batch(10, "normal", 11_000_000)
            .unwrap()
            .expect("batch");
        batch.batch_id
    };

    // Reopen to simulate process restart
    let spool = SqliteSpool::open(&db_path).expect("reopen spool");
    let pending = spool.pending_batches().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].batch_id, batch_id);
    assert_eq!(
        spool.get_cursor("logon").unwrap().as_deref(),
        Some("journal:cursor-42")
    );
    assert_eq!(spool.integrity_check().unwrap(), "ok");
}
