//! Executable design for a trusted run coordinator. There is no guest-facing API.
//! Only checkpoint and resume model calls from an authenticated workload.
use opendal::Operator;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid request")]
    Invalid,
    #[error("unknown, closed, expired or unauthorized")]
    Denied,
    #[error("slot already active or conflicting replay")]
    Conflict,
    #[error("insufficient uncommitted budget")]
    Budget,
    #[error("no published checkpoint")]
    Missing,
    #[error("checkpoint does not match receipt")]
    Integrity,
    #[error("artifact store changed during recovery")]
    StoreMismatch,
    #[error("store failed")]
    Storage(#[from] opendal::Error),
    #[error("ledger failed")]
    Ledger(#[from] rusqlite::Error),
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, PartialEq, Eq)]
pub struct Balance {
    /// Signed so a provider overrun remains visible.
    pub available: i64,
    pub reserved: u32,
    pub spent: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Settlement {
    WithinReservation,
    Overrun,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    pub writer: String,
    pub key: String,
    pub size: u32,
    pub digest: String,
}

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

fn balance(db: &Connection, run: &str) -> Result<Balance> {
    db.query_row(
        "SELECT budget - coalesce(sum(coalesce(charge,ceiling)),0),
                coalesce(sum(ceiling) FILTER (WHERE charge IS NULL),0), coalesce(sum(charge),0)
         FROM runs r LEFT JOIN attempts a ON r.id=a.run WHERE r.id=?1 GROUP BY r.id",
        [run],
        |r| {
            Ok(Balance {
                available: r.get(0)?,
                reserved: r.get(1)?,
                spent: r.get(2)?,
            })
        },
    )
    .optional()?
    .ok_or(Error::Denied)
}

fn receipt(row: &rusqlite::Row<'_>) -> rusqlite::Result<Receipt> {
    Ok(Receipt {
        writer: row.get(0)?,
        key: row.get(1)?,
        size: row.get(2)?,
        digest: row.get(3)?,
    })
}

/// One coordinator can restart or be opened by multiple local processes.
/// Object storage must be explicitly supplied on every open, including recovery.
#[derive(Clone)]
pub struct Coordinator {
    path: PathBuf,
    objects: Operator,
}

impl Coordinator {
    pub fn open(path: &Path, objects: Operator) -> Result<Self> {
        let this = Self {
            path: path.to_owned(),
            objects,
        };
        let info = this.objects.info();
        this.atomic(|db| {
            db.execute_batch(include_str!("schema.sql"))?;
            db.execute(
                "INSERT INTO store_binding VALUES(1,?1,?2,?3) ON CONFLICT(singleton) DO NOTHING",
                params![info.scheme(), info.name(), info.root()],
            )?;
            let matches: bool = db.query_row(
                "SELECT scheme=?1 AND name=?2 AND root=?3 FROM store_binding WHERE singleton=1",
                params![info.scheme(), info.name(), info.root()],
                |r| r.get(0),
            )?;
            if !matches {
                return Err(Error::StoreMismatch);
            }
            Ok(())
        })?;
        Ok(this)
    }

    fn connect(&self) -> Result<Connection> {
        let db = Connection::open(&self.path)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
        Ok(db)
    }

    // Acquire the write lock before testing authority or the remaining balance.
    // Never hold it across a storage operation.
    fn atomic<T>(&self, op: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = op(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    pub fn create(&self, budget: u32) -> Result<String> {
        if budget == 0 {
            return Err(Error::Invalid);
        }
        let run = new_id();
        self.connect()?.execute(
            "INSERT INTO runs(id,budget) VALUES(?1,?2)",
            params![run, budget],
        )?;
        Ok(run)
    }

    pub fn balance(&self, run: &str) -> Result<Balance> {
        balance(&self.connect()?, run)
    }

    /// Trusted scheduler only. A slot names a review within a run and scopes its checkpoints.
    pub fn admit(
        &self,
        run: &str,
        slot: &str,
        principal: &str,
        ceiling: u32,
        ttl_seconds: u32,
    ) -> Result<String> {
        if slot.is_empty() || principal.is_empty() || ceiling == 0 || ttl_seconds == 0 {
            return Err(Error::Invalid);
        }
        self.atomic(|db| {
            let open: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM runs WHERE id=?1 AND closed=0)",
                [run],
                |r| r.get(0),
            )?;
            if !open {
                return Err(Error::Denied);
            }
            db.execute(
                "UPDATE attempts SET retired=1
                 WHERE run=?1 AND slot=?2 AND retired=0 AND expires<=unixepoch()",
                params![run, slot],
            )?;
            if balance(db, run)?.available < i64::from(ceiling) {
                return Err(Error::Budget);
            }
            let id = new_id();
            let inserted = db.execute(
                "INSERT INTO attempts(id,run,slot,principal,expires,ceiling)
                 VALUES(?1,?2,?3,?4,unixepoch()+?5,?6)
                 ON CONFLICT(run,slot) WHERE retired=0 DO NOTHING",
                params![id, run, slot, principal, ttl_seconds, ceiling],
            )?;
            if inserted == 0 {
                return Err(Error::Conflict);
            }
            Ok(id)
        })
    }

    // Fencing is irreversible. Losing a sandbox says nothing about the final bill.
    pub fn revoke(&self, attempt: &str) -> Result<()> {
        let n = self
            .connect()?
            .execute("UPDATE attempts SET retired=1 WHERE id=?1", [attempt])?;
        if n == 0 {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub fn close(&self, run: &str) -> Result<()> {
        let n = self
            .connect()?
            .execute("UPDATE runs SET closed=1 WHERE id=?1", [run])?;
        if n == 0 {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Called by the trusted meter, including for late reports after revoke or close.
    pub fn settle(&self, attempt: &str, actual: u32) -> Result<Settlement> {
        self.atomic(|db| {
            let (run, ceiling): (String, u32) = db
                .query_row(
                    "UPDATE attempts SET retired=1,charge=?2
                 WHERE id=?1 AND (charge IS NULL OR charge=?2)
                 RETURNING run, ceiling",
                    params![attempt, actual],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
                .ok_or(Error::Conflict)?;
            // A trusted final charge is evidence. Preserve an overrun even
            // when it exceeds the run's total, and stop all further work.
            if actual > ceiling {
                db.execute("UPDATE runs SET closed=1 WHERE id=?1", [run])?;
                return Ok(Settlement::Overrun);
            }
            Ok(Settlement::WithinReservation)
        })
    }

    /// Caller identity must come from the authenticated channel, never the guest payload.
    fn authorize(db: &Connection, attempt: &str, caller: &str) -> Result<(String, String)> {
        db.query_row(
            "SELECT run,slot FROM attempts a JOIN runs r ON r.id=a.run
             WHERE a.id=?1 AND principal=?2 AND retired=0 AND expires>unixepoch() AND closed=0",
            params![attempt, caller],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Error::Denied)
    }

    /// At most one immutable checkpoint per attempt. Repeating the same request
    /// returns the committed receipt even if the first response was lost.
    pub async fn checkpoint(&self, attempt: &str, caller: &str, data: Vec<u8>) -> Result<Receipt> {
        let size = u32::try_from(data.len()).map_err(|_| Error::Invalid)?;
        let digest = format!("{:x}", Sha256::digest(&data));
        let existing = |db: &Connection| -> Result<Option<Receipt>> {
            let found = db
                .query_row(
                    "SELECT writer,object_key,size,digest FROM checkpoints WHERE writer=?1",
                    [attempt],
                    receipt,
                )
                .optional()?;
            if found
                .as_ref()
                .is_some_and(|r| r.digest != digest || r.size != size)
            {
                return Err(Error::Conflict);
            }
            Ok(found)
        };
        let (run, prior) = self.atomic(|db| {
            let (run, _) = Self::authorize(db, attempt, caller)?;
            Ok((run, existing(db)?))
        })?;
        if let Some(published) = prior {
            return Ok(published);
        }
        let key = format!("runs/{run}/{}", new_id());
        self.objects.write(&key, data).await?;
        // A crash, cancellation or competing publish may orphan the new object.
        // Only a committed receipt makes it discoverable to another attempt.
        self.atomic(|db| {
            Self::authorize(db, attempt, caller)?;
            if let Some(published) = existing(db)? {
                return Ok(published);
            }
            db.execute(
                "INSERT INTO checkpoints(writer,object_key,size,digest) VALUES(?1,?2,?3,?4)",
                params![attempt, key, size, digest],
            )?;
            Ok(Receipt {
                writer: attempt.into(),
                key,
                size,
                digest: digest.clone(),
            })
        })
    }

    pub async fn resume(&self, attempt: &str, caller: &str) -> Result<Vec<u8>> {
        let (run, slot) = Self::authorize(&self.connect()?, attempt, caller)?;
        let published = self.connect()?.query_row(
            "SELECT writer,object_key,size,digest FROM checkpoints c JOIN attempts a ON a.id=c.writer
             WHERE run=?1 AND slot=?2 ORDER BY seq DESC LIMIT 1",
            params![run, slot],
            receipt,
        ).optional()?.ok_or(Error::Missing)?;
        let data = self.objects.read(&published.key).await?.to_vec();
        if data.len() != published.size as usize
            || format!("{:x}", Sha256::digest(&data)) != published.digest
        {
            return Err(Error::Integrity);
        }
        Self::authorize(&self.connect()?, attempt, caller)?;
        Ok(data)
    }
}
