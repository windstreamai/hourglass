use hourglass_run_lifecycle::{AttemptStatus, Balance, Coordinator, Error, Settlement};
use opendal::{services::Fs, Operator};
use rusqlite::Connection;
use std::{
    sync::{Arc, Barrier},
    thread,
};
use tempfile::TempDir;

fn local(dir: &TempDir) -> Coordinator {
    open_at(dir.path())
}

fn open_at(root: &std::path::Path) -> Coordinator {
    let builder = Fs::default().root(root.join("objects").to_str().unwrap());
    Coordinator::open(&root.join("run.db"), Operator::new(builder).unwrap()).unwrap()
}

const REVIEW: &[u8] = b"Score draft review: Keep the opening claim.\n";

#[test]
fn concurrent_admission_cannot_overbook() {
    let dir = TempDir::new().unwrap();
    let db = local(&dir);
    let run = db.create(500).unwrap();
    let gate = Arc::new(Barrier::new(3));
    let handles = ["clarity", "evidence", "voice"].map(|role| {
        let (gate, db, run) = (gate.clone(), db.clone(), run.clone());
        thread::spawn(move || {
            gate.wait();
            db.admit(&run, role, role, role, 200, 120)
        })
    });
    let outcomes = handles.map(|h| h.join().unwrap());
    assert_eq!(outcomes.iter().filter(|v| v.is_ok()).count(), 2);
    assert_eq!(
        outcomes
            .iter()
            .filter(|v| matches!(v, Err(Error::Budget)))
            .count(),
        1
    );
    assert_eq!(
        db.balance(&run).unwrap(),
        Balance {
            available: 100,
            reserved: 400,
            spent: 0
        }
    );
}

#[tokio::test]
async fn restart_replacement_and_late_settlement() {
    let dir = TempDir::new().unwrap();
    let db = local(&dir);
    let run = db.create(500).unwrap();
    let a = db
        .admit(&run, "voice", "guest-a", "voice-1", 200, 120)
        .unwrap()
        .id;
    let other = db
        .admit(&run, "evidence", "peer", "evidence-1", 200, 120)
        .unwrap()
        .id;
    let saved = db.checkpoint(&a, "guest-a", REVIEW.into()).await.unwrap();
    assert_eq!(
        db.checkpoint(&a, "guest-a", REVIEW.into()).await.unwrap(),
        saved
    );
    assert!(matches!(
        db.checkpoint(&a, "guest-a", b"replace".to_vec()).await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        db.admit(&run, "voice", "guest-b", "voice-2", 100, 120),
        Err(Error::Conflict)
    ));
    db.revoke(&a).unwrap();
    drop(db);

    let db = local(&dir);
    assert!(matches!(
        db.admit(&run, "voice", "guest-b", "voice-2", 101, 120),
        Err(Error::Budget)
    ));
    let b = db
        .admit(&run, "voice", "guest-b", "voice-2", 100, 120)
        .unwrap()
        .id;
    assert!(matches!(
        db.checkpoint(&a, "guest-a", REVIEW.into()).await,
        Err(Error::Denied)
    ));
    assert!(matches!(db.resume(&a, "guest-a").await, Err(Error::Denied)));
    assert_eq!(db.resume(&b, "guest-b").await.unwrap(), REVIEW);
    assert!(matches!(
        db.settle("unknown-attempt", 1),
        Err(Error::Denied)
    ));
    db.settle(&a, 60).unwrap();
    db.settle(&a, 60).unwrap();
    assert!(matches!(db.settle(&a, 1), Err(Error::Conflict)));
    assert_eq!(
        db.balance(&run).unwrap(),
        Balance {
            available: 140,
            reserved: 300,
            spent: 60
        }
    );
    assert_eq!(db.resume(&b, "guest-b").await.unwrap(), REVIEW);
    db.close(&run).unwrap();
    assert!(matches!(
        db.admit(&run, "copy", "third", "copy-1", 1, 120),
        Err(Error::Denied)
    ));
    assert!(matches!(db.resume(&b, "guest-b").await, Err(Error::Denied)));
    assert!(matches!(
        db.checkpoint(&other, "peer", vec![0]).await,
        Err(Error::Denied)
    ));
    db.settle(&b, 75).unwrap();
    db.settle(&other, 125).unwrap();
    assert_eq!(
        db.balance(&run).unwrap(),
        Balance {
            available: 240,
            reserved: 0,
            spent: 260
        }
    );
}

#[tokio::test]
async fn scope_and_integrity_survive_a_fresh_connection() {
    let dir = TempDir::new().unwrap();
    let db = local(&dir);
    let run = db.create(500).unwrap();
    let other_run = db.create(500).unwrap();
    let id = db.admit(&run, "voice", "a", "k1", 1, 120).unwrap().id;
    let peer = db.admit(&run, "facts", "a", "k2", 1, 120).unwrap().id;
    let unrelated = db.admit(&other_run, "voice", "a", "k1", 1, 120).unwrap().id;
    assert!(matches!(
        db.checkpoint(&id, "b", vec![1]).await,
        Err(Error::Denied)
    ));
    let receipt = db.checkpoint(&id, "a", REVIEW.into()).await.unwrap();
    assert!(matches!(db.resume(&id, "b").await, Err(Error::Denied)));
    for attempt in [peer, unrelated] {
        assert!(matches!(
            db.resume(&attempt, "a").await,
            Err(Error::Missing)
        ));
    }
    let path = dir.path().join("objects").join(receipt.key);
    std::fs::write(path, vec![b'!'; REVIEW.len()]).unwrap();
    assert!(matches!(
        local(&dir).resume(&id, "a").await,
        Err(Error::Integrity)
    ));
}

#[tokio::test]
async fn expiry_is_a_fence_and_never_a_refund() {
    let dir = TempDir::new().unwrap();
    let db = local(&dir);
    let run = db.create(100).unwrap();
    let a = db.admit(&run, "voice", "a", "voice-1", 70, 120).unwrap().id;
    // Advance directly to the deadline without a sleep or a guest-supplied clock.
    Connection::open(dir.path().join("run.db"))
        .unwrap()
        .execute("UPDATE attempts SET expires=unixepoch() WHERE id=?1", [&a])
        .unwrap();
    assert!(matches!(
        db.checkpoint(&a, "a", REVIEW.into()).await,
        Err(Error::Denied)
    ));
    assert!(matches!(db.resume(&a, "a").await, Err(Error::Denied)));
    assert!(matches!(
        db.admit(&run, "voice", "b", "voice-2", 31, 120),
        Err(Error::Budget)
    ));
    db.admit(&run, "voice", "b", "voice-2", 30, 120).unwrap();
    assert_eq!(
        db.balance(&run).unwrap(),
        Balance {
            available: 0,
            reserved: 100,
            spent: 0
        }
    );
}

#[tokio::test]
async fn late_overrun_is_visible_and_stops_the_run() {
    let dir = TempDir::new().unwrap();
    let db = local(&dir);
    let run = db.create(100).unwrap();
    let a = db.admit(&run, "voice", "a", "voice-1", 40, 120).unwrap().id;
    let b = db.admit(&run, "facts", "b", "facts-1", 60, 120).unwrap().id;
    db.revoke(&a).unwrap();
    assert_eq!(db.settle(&a, 75).unwrap(), Settlement::Overrun);
    assert_eq!(
        db.balance(&run).unwrap(),
        Balance {
            spent: 75,
            reserved: 60,
            available: -35
        }
    );
    assert!(matches!(db.resume(&b, "b").await, Err(Error::Denied)));
    db.settle(&b, 5).unwrap();
    assert_eq!(db.balance(&run).unwrap().available, 20);
    assert!(matches!(
        db.admit(&run, "new", "c", "new-1", 1, 120),
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn acknowledged_review_survives_writer_process_exit() {
    use std::{env, process};
    // Run the writer in a separate process, exiting without running destructors.
    if let Some(root) = env::var_os("HOURGLASS_TEST_WRITER_ROOT") {
        let db = open_at(std::path::Path::new(&root));
        let a = env::var("HOURGLASS_TEST_WRITER_ID").unwrap();
        db.checkpoint(&a, "writer", REVIEW.into()).await.unwrap();
        process::exit(42);
    }

    let dir = TempDir::new().unwrap();
    let db = local(&dir);
    let run = db.create(100).unwrap();
    let a = db
        .admit(&run, "score", "writer", "score-1", 60, 120)
        .unwrap()
        .id;
    drop(db);
    let status = process::Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "acknowledged_review_survives_writer_process_exit",
        ])
        .env("HOURGLASS_TEST_WRITER_ROOT", dir.path())
        .env("HOURGLASS_TEST_WRITER_ID", &a)
        .output()
        .unwrap();
    assert_eq!(
        status.status.code(),
        Some(42),
        "{}",
        String::from_utf8_lossy(&status.stdout)
    );
    let db = local(&dir);
    db.revoke(&a).unwrap();
    let next = db
        .admit(&run, "score", "reader", "score-2", 40, 120)
        .unwrap()
        .id;
    assert_eq!(db.resume(&next, "reader").await.unwrap(), REVIEW);
    assert_eq!(db.balance(&run).unwrap().reserved, 100);
}

#[tokio::test]
async fn failed_publication_leaves_an_unreachable_object() {
    let dir = TempDir::new().unwrap();
    let db = local(&dir);
    let run = db.create(100).unwrap();
    let a = db
        .admit(&run, "score", "writer", "score-1", 60, 120)
        .unwrap()
        .id;
    Connection::open(dir.path().join("run.db"))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail BEFORE INSERT ON checkpoints
                        BEGIN SELECT RAISE(ABORT, 'disk fault'); END;",
        )
        .unwrap();
    assert!(matches!(
        db.checkpoint(&a, "writer", REVIEW.into()).await,
        Err(Error::Ledger(_))
    ));
    drop(db);
    let objects = dir.path().join("objects/runs").join(&run);
    assert_eq!(std::fs::read_dir(objects).unwrap().count(), 1);
    let db = local(&dir);
    db.revoke(&a).unwrap();
    let next = db
        .admit(&run, "score", "reader", "score-2", 40, 120)
        .unwrap()
        .id;
    assert!(matches!(
        db.resume(&next, "reader").await,
        Err(Error::Missing)
    ));
    assert_eq!(db.balance(&run).unwrap().reserved, 100);
}

#[tokio::test]
async fn admission_retry_is_idempotent_across_restart_expiry_and_close() {
    let dir = TempDir::new().unwrap();
    let db = local(&dir);
    let full_run = db.create(200).unwrap();
    let first = db
        .admit(&full_run, "voice", "guest-a", "req-1", 200, 120)
        .unwrap();
    assert_eq!(first.status, AttemptStatus::Active);
    drop(db);

    // Repeating with the same key returns the original attempt even when available budget is 0.
    let db = local(&dir);
    let retry = db
        .admit(&full_run, "voice", "guest-a", "req-1", 200, 120)
        .unwrap();
    assert_eq!(retry, first);
    assert!(matches!(
        db.admit(&full_run, "voice", "guest-a", "req-1", 200, 60),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        db.admit(&full_run, "voice", "guest-b", "req-1", 200, 120),
        Err(Error::Conflict)
    ));

    // After closure, retrying the original key still reports Closed instead of Denied.
    db.close(&full_run).unwrap();
    let after_close = db
        .admit(&full_run, "voice", "guest-a", "req-1", 200, 120)
        .unwrap();
    assert_eq!(after_close.id, first.id);
    assert_eq!(after_close.status, AttemptStatus::Closed);

    // After expiry in a run with spare budget, retrying the original key must not double-reserve.
    let run = db.create(500).unwrap();
    let a = db
        .admit(&run, "voice", "guest-a", "req-1", 200, 120)
        .unwrap();
    Connection::open(dir.path().join("run.db"))
        .unwrap()
        .execute(
            "UPDATE attempts SET expires=unixepoch() WHERE id=?1",
            [&a.id],
        )
        .unwrap();
    let after_expiry = db
        .admit(&run, "voice", "guest-a", "req-1", 200, 120)
        .unwrap();
    assert_eq!(after_expiry.id, a.id);
    assert_eq!(after_expiry.status, AttemptStatus::Expired);
    assert!(matches!(
        db.resume(&a.id, "guest-a").await,
        Err(Error::Denied)
    ));
    assert_eq!(
        db.balance(&run).unwrap(),
        Balance {
            available: 300,
            reserved: 200,
            spent: 0
        }
    );

    // A deliberate replacement uses a fresh key and keeps the original reservation encumbered.
    let b = db
        .admit(&run, "voice", "guest-b", "req-2", 200, 120)
        .unwrap();
    assert_ne!(b.id, a.id);
    assert_eq!(b.status, AttemptStatus::Active);
    assert_eq!(
        db.balance(&run).unwrap(),
        Balance {
            available: 100,
            reserved: 400,
            spent: 0
        }
    );
    assert_eq!(
        db.admit(&run, "voice", "guest-a", "req-1", 200, 120)
            .unwrap()
            .status,
        AttemptStatus::Retired
    );
    db.settle(&a.id, 60).unwrap();
    assert_eq!(
        db.admit(&run, "voice", "guest-a", "req-1", 200, 120)
            .unwrap()
            .status,
        AttemptStatus::Settled(60)
    );
}
