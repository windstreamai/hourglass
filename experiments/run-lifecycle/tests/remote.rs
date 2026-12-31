#[path = "support/s3.rs"]
mod s3;
use hourglass_run_lifecycle::{Coordinator, Error};
use rusqlite::Connection;
use tempfile::TempDir;

const REVIEW: &[u8] = b"Checkpoint: verify the release claim.\n";

fn attempt(db: &Coordinator) -> (String, String) {
    let run = db.create(100).unwrap();
    let a = db
        .admit(&run, "review", "a", "review-1", 40, 120)
        .unwrap()
        .id;
    (run, a)
}

#[tokio::test]
async fn s3_acknowledged_bytes_can_be_read_by_replacement() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger.db");
    let (server, remote) = s3::setup(false, |_| {}).await;
    let db = Coordinator::open(&path, remote.clone()).unwrap();
    let (run, a) = attempt(&db);
    let receipt = db.checkpoint(&a, "a", REVIEW.into()).await.unwrap();
    db.revoke(&a).unwrap();
    drop(db);
    let db = Coordinator::open(&path, remote).unwrap();
    let b = db
        .admit(&run, "review", "b", "review-2", 60, 120)
        .unwrap()
        .id;
    assert_eq!(db.resume(&b, "b").await.unwrap(), REVIEW);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for r in requests {
        assert_eq!(r.url.path(), format!("/test-bucket/{}", receipt.key));
    }
}

// No payload or success record in local storage, even when the backend got the bytes.
fn unpublished(dir: &TempDir) {
    let path = dir.path().join("ledger.db");
    let count: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT count(*) FROM checkpoints", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);
    assert!(!std::fs::read(path)
        .unwrap()
        .windows(REVIEW.len())
        .any(|w| w == REVIEW));
}

#[tokio::test]
async fn outage_fails_closed_without_local_fallback() {
    let dir = TempDir::new().unwrap();
    let (_server, remote) = s3::setup(true, |_| {}).await;
    let db = Coordinator::open(&dir.path().join("ledger.db"), remote).unwrap();
    let (_, a) = attempt(&db);
    assert!(matches!(
        db.checkpoint(&a, "a", REVIEW.into()).await,
        Err(Error::Storage(_))
    ));
    assert!(matches!(db.resume(&a, "a").await, Err(Error::Missing)));
    unpublished(&dir);
}

#[tokio::test]
async fn revoke_while_put_is_in_flight_prevents_publication() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger.db");
    let revoke_path = path.clone();
    let (_server, remote) = s3::setup(false, move |method| {
        assert_eq!(method, "PUT");
        // Another coordinator fences the writer after the store accepts the bytes,
        // before the HTTP acknowledgement reaches the publisher.
        let other = Connection::open(&revoke_path).unwrap();
        assert_eq!(
            other
                .execute("UPDATE attempts SET retired=1 WHERE principal='a'", [])
                .unwrap(),
            1
        );
    })
    .await;
    let db = Coordinator::open(&path, remote).unwrap();
    let (run, a) = attempt(&db);
    assert!(matches!(
        db.checkpoint(&a, "a", REVIEW.into()).await,
        Err(Error::Denied)
    ));
    let b = db
        .admit(&run, "review", "b", "review-2", 60, 120)
        .unwrap()
        .id;
    assert!(matches!(db.resume(&b, "b").await, Err(Error::Missing)));
    unpublished(&dir);
}

#[tokio::test]
async fn close_during_get_withholds_downloaded_bytes() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger.db");
    let close_path = path.clone();
    let (_server, remote) = s3::setup(false, move |method| {
        if method == "GET" {
            let other = Connection::open(&close_path).unwrap();
            assert_eq!(other.execute("UPDATE runs SET closed=1", []).unwrap(), 1);
        }
    })
    .await;
    let db = Coordinator::open(&path, remote).unwrap();
    let (_, a) = attempt(&db);
    db.checkpoint(&a, "a", REVIEW.into()).await.unwrap();
    assert!(matches!(db.resume(&a, "a").await, Err(Error::Denied)));
}

#[test]
fn remote_ledger_rejects_local_storage_on_recovery() {
    use opendal::{
        services::{Fs, S3},
        Operator,
    };
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ledger.db");
    // No request is expected. The remote store is deliberately unreachable.
    let s3 = S3::default()
        .bucket("reviews")
        .region("auto")
        .endpoint("http://127.0.0.1:1")
        .disable_config_load()
        .disable_ec2_metadata();
    let db = Coordinator::open(&path, Operator::new(s3).unwrap()).unwrap();
    attempt(&db);
    drop(db);
    let local = Fs::default().root(dir.path().to_str().unwrap());
    assert!(matches!(
        Coordinator::open(&path, Operator::new(local).unwrap()),
        Err(Error::StoreMismatch)
    ));
    unpublished(&dir);
}
