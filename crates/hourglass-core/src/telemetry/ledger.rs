//! Local receipt ledger (`LocalLedgerSink` backed by bundled SQLite in WAL mode + optional
//! append-only `JsonlLedgerSink`) and benchmark percentile/cost aggregation.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use rusqlite::{params, params_from_iter, types::Value as SqlValue, Connection};
use serde::{Deserialize, Serialize};

use crate::error::{FailureCode, HourglassError};
use crate::telemetry::cost::compute_cost_drift;
use crate::telemetry::scrub::scrub_and_validate_receipt;
use crate::traits::ReceiptSink;
use crate::types::{MeasurementVantage, Receipt, SandboxOperation, WorkloadMode};

const LEDGER_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL,
    sandbox_id TEXT,
    provider TEXT NOT NULL,
    mode TEXT NOT NULL,
    operation TEXT NOT NULL,
    measurement_vantage TEXT NOT NULL,
    cold_start INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    failure_code TEXT,
    diagnostic_step TEXT,
    provision_ms INTEGER,
    exec_ms INTEGER,
    file_io_ms INTEGER,
    active_duration_ms INTEGER,
    drain_ms INTEGER,
    teardown_ms INTEGER,
    vcpu_seconds REAL NOT NULL,
    memory_gb_seconds REAL NOT NULL,
    peak_memory_mb INTEGER,
    gpu_model TEXT,
    gpu_count INTEGER,
    gpu_seconds REAL,
    catalog_estimated_cost_usd REAL NOT NULL,
    provider_reported_cost_usd REAL,
    timestamp_rfc3339 TEXT NOT NULL,
    receipt_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_receipts_provider_mode_vantage
    ON receipts (provider, mode, measurement_vantage);
CREATE INDEX IF NOT EXISTS idx_receipts_operation
    ON receipts (operation);
CREATE INDEX IF NOT EXISTS idx_receipts_sandbox_id
    ON receipts (sandbox_id);
CREATE INDEX IF NOT EXISTS idx_receipts_timestamp
    ON receipts (timestamp_rfc3339);
"#;

fn mode_as_str(mode: WorkloadMode) -> &'static str {
    match mode {
        WorkloadMode::Command => "command",
        WorkloadMode::Worker => "worker",
    }
}

fn mode_sort_rank(mode: WorkloadMode) -> u8 {
    match mode {
        WorkloadMode::Command => 0,
        WorkloadMode::Worker => 1,
    }
}

fn vantage_as_str(vantage: MeasurementVantage) -> &'static str {
    match vantage {
        MeasurementVantage::InPath => "in_path",
        MeasurementVantage::OutOfBand => "out_of_band",
    }
}

fn vantage_sort_rank(vantage: MeasurementVantage) -> u8 {
    match vantage {
        MeasurementVantage::InPath => 0,
        MeasurementVantage::OutOfBand => 1,
    }
}

fn operation_as_str(op: SandboxOperation) -> &'static str {
    match op {
        SandboxOperation::Create => "create",
        SandboxOperation::SpawnWorker => "spawn_worker",
        SandboxOperation::Exec => "exec",
        SandboxOperation::WriteFile => "write_file",
        SandboxOperation::ReadFile => "read_file",
        SandboxOperation::Status => "status",
        SandboxOperation::Drain => "drain",
        SandboxOperation::Destroy => "destroy",
        SandboxOperation::RouteGate => "route_gate",
    }
}

/// Query filter for listing or summarizing receipts in [`LocalLedgerSink`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<WorkloadMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement_vantage: Option<MeasurementVantage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<SandboxOperation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
}

impl ReceiptFilter {
    /// Creates an unfiltered [`ReceiptFilter`] matching all stored receipts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Filters receipts to a specific `provider` ID.
    pub fn with_provider(mut self, provider: impl Into<String>) -> Self {
        self.provider = Some(provider.into());
        self
    }

    /// Filters receipts to a specific [`WorkloadMode`].
    pub fn with_mode(mut self, mode: WorkloadMode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Filters receipts to a specific [`MeasurementVantage`].
    pub fn with_measurement_vantage(mut self, vantage: MeasurementVantage) -> Self {
        self.measurement_vantage = Some(vantage);
        self
    }

    /// Filters receipts to a specific [`SandboxOperation`].
    pub fn with_operation(mut self, operation: SandboxOperation) -> Self {
        self.operation = Some(operation);
        self
    }

    /// Filters receipts to a specific `sandbox_id`.
    pub fn with_sandbox_id(mut self, sandbox_id: impl Into<String>) -> Self {
        self.sandbox_id = Some(sandbox_id.into());
        self
    }
}

/// Nearest-rank latency percentiles (`p50`, `p95`) and arithmetic mean in milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub count: usize,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub mean_ms: Option<f64>,
}

impl LatencyStats {
    /// Computes `count`, nearest-rank `p50_ms` & `p95_ms`, and `mean_ms` over millisecond samples.
    pub fn from_samples(mut samples: Vec<u64>) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        samples.sort_unstable();
        let n = samples.len();
        let sum: f64 = samples.iter().map(|&v| v as f64).sum();
        Self {
            count: n,
            p50_ms: Some(nearest_rank_percentile(&samples, 0.50)),
            p95_ms: Some(nearest_rank_percentile(&samples, 0.95)),
            mean_ms: Some(sum / (n as f64)),
        }
    }
}

fn nearest_rank_percentile(sorted: &[u64], quantile: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    let rank = (quantile * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx] as f64
}

/// Aggregated latency, reliability, resource, and dual-cost benchmark summary for a single
/// `(provider, mode, measurement_vantage)` cohort.
///
/// Grouping strictly by `(provider, mode, measurement_vantage)` ensures `InPath` imperative
/// latencies and `OutOfBand` worker lifecycle observations are never mixed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderBenchmarkSummary {
    pub provider: String,
    pub mode: WorkloadMode,
    pub measurement_vantage: MeasurementVantage,
    pub total_ops: usize,
    pub succeeded_ops: usize,
    pub failed_ops: usize,
    /// Fraction of operations with `outcome.ok == true` in `[0.0, 1.0]`.
    pub success_rate: f64,
    /// Failure counts keyed by closed [`FailureCode`].
    pub failure_counts: HashMap<FailureCode, usize>,
    /// `provision_ms` distribution for `cold_start == true` receipts.
    pub cold_provision_ms: LatencyStats,
    /// `provision_ms` distribution for `cold_start == false` receipts.
    pub warm_provision_ms: LatencyStats,
    /// `exec_ms` distribution (`p50`, `p95`, `mean`).
    pub exec_ms: LatencyStats,
    /// `file_io_ms` distribution (`p50`, `p95`, `mean`).
    pub file_io_ms: LatencyStats,
    /// `drain_ms` distribution (`p50`, `p95`, `mean`).
    pub drain_ms: LatencyStats,
    /// `teardown_ms` distribution (`p50`, `p95`, `mean`).
    pub teardown_ms: LatencyStats,
    pub total_vcpu_seconds: f64,
    pub total_memory_gb_seconds: f64,
    /// Sum of metered `receipt.resources.gpu_seconds` across GPU receipts in this cohort (`None` if none reported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_gpu_seconds: Option<f64>,
    /// Maximum observed `receipt.resources.peak_memory_mb` across receipts in this cohort (`None` if none reported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_peak_memory_mb: Option<u64>,
    pub total_catalog_estimated_cost_usd: f64,
    /// Sum of `provider_reported_cost_usd` across receipts that populated provider billing (`None` if none did).
    pub total_provider_reported_cost_usd: Option<f64>,
    /// Number of receipts in this cohort that included `provider_reported_cost_usd`.
    pub reported_cost_receipt_count: usize,
    /// Paired sum of `(provider_reported_cost_usd - catalog_estimated_cost_usd)` across receipts
    /// where `provider_reported_cost_usd` is present (`None` if no receipts reported provider cost).
    pub observed_cost_drift_usd: Option<f64>,
}

impl ProviderBenchmarkSummary {
    /// Returns the recorded failure count for `code` (`0` if never observed).
    pub fn failure_count(&self, code: FailureCode) -> usize {
        self.failure_counts.get(&code).copied().unwrap_or(0)
    }
}

/// Pure aggregation helper grouping `receipts` by `(provider, mode, measurement_vantage)` so
/// `InPath` and `OutOfBand` timings are never combined.
pub fn summarize_receipts(receipts: &[Receipt]) -> Vec<ProviderBenchmarkSummary> {
    #[derive(Default)]
    struct CohortAccumulator {
        total_ops: usize,
        succeeded_ops: usize,
        failed_ops: usize,
        failure_counts: HashMap<FailureCode, usize>,
        cold_provision: Vec<u64>,
        warm_provision: Vec<u64>,
        exec: Vec<u64>,
        file_io: Vec<u64>,
        drain: Vec<u64>,
        teardown: Vec<u64>,
        total_vcpu_seconds: f64,
        total_memory_gb_seconds: f64,
        total_gpu_seconds: f64,
        gpu_receipt_count: usize,
        max_peak_memory_mb: Option<u64>,
        total_catalog_cost: f64,
        total_reported_cost: f64,
        reported_cost_count: usize,
        paired_drift_sum: f64,
    }

    let mut groups: BTreeMap<
        (String, u8, u8),
        (WorkloadMode, MeasurementVantage, CohortAccumulator),
    > = BTreeMap::new();

    for rcpt in receipts {
        let key = (
            rcpt.provider.clone(),
            mode_sort_rank(rcpt.mode),
            vantage_sort_rank(rcpt.measurement_vantage),
        );
        let (_, _, acc) = groups.entry(key).or_insert_with(|| {
            (
                rcpt.mode,
                rcpt.measurement_vantage,
                CohortAccumulator::default(),
            )
        });

        acc.total_ops += 1;
        if rcpt.outcome.ok {
            acc.succeeded_ops += 1;
        } else {
            acc.failed_ops += 1;
            if let Some(code) = rcpt.outcome.failure_code {
                *acc.failure_counts.entry(code).or_insert(0) += 1;
            }
        }

        if let Some(ms) = rcpt.timings.provision_ms {
            if rcpt.cold_start {
                acc.cold_provision.push(ms);
            } else {
                acc.warm_provision.push(ms);
            }
        }
        if let Some(ms) = rcpt.timings.exec_ms {
            acc.exec.push(ms);
        }
        if let Some(ms) = rcpt.timings.file_io_ms {
            acc.file_io.push(ms);
        }
        if let Some(ms) = rcpt.timings.drain_ms {
            acc.drain.push(ms);
        }
        if let Some(ms) = rcpt.timings.teardown_ms {
            acc.teardown.push(ms);
        }

        acc.total_vcpu_seconds += rcpt.resources.vcpu_seconds;
        acc.total_memory_gb_seconds += rcpt.resources.memory_gb_seconds;
        if let Some(gpu_secs) = rcpt.resources.gpu_seconds {
            acc.total_gpu_seconds += gpu_secs;
            acc.gpu_receipt_count += 1;
        }
        if let Some(peak_mb) = rcpt.resources.peak_memory_mb {
            acc.max_peak_memory_mb = Some(
                acc.max_peak_memory_mb
                    .map_or(peak_mb, |cur| cur.max(peak_mb)),
            );
        }
        acc.total_catalog_cost += rcpt.cost.catalog_estimated_cost_usd;

        if let Some(drift) = compute_cost_drift(&rcpt.cost) {
            acc.total_reported_cost += drift.provider_reported_cost_usd;
            acc.reported_cost_count += 1;
            acc.paired_drift_sum += drift.drift_usd;
        }
    }

    groups
        .into_iter()
        .map(|((provider, _, _), (mode, measurement_vantage, acc))| {
            let success_rate = if acc.total_ops > 0 {
                (acc.succeeded_ops as f64) / (acc.total_ops as f64)
            } else {
                0.0
            };
            let (total_provider_reported_cost_usd, observed_cost_drift_usd) =
                if acc.reported_cost_count > 0 {
                    (Some(acc.total_reported_cost), Some(acc.paired_drift_sum))
                } else {
                    (None, None)
                };

            ProviderBenchmarkSummary {
                provider,
                mode,
                measurement_vantage,
                total_ops: acc.total_ops,
                succeeded_ops: acc.succeeded_ops,
                failed_ops: acc.failed_ops,
                success_rate,
                failure_counts: acc.failure_counts,
                cold_provision_ms: LatencyStats::from_samples(acc.cold_provision),
                warm_provision_ms: LatencyStats::from_samples(acc.warm_provision),
                exec_ms: LatencyStats::from_samples(acc.exec),
                file_io_ms: LatencyStats::from_samples(acc.file_io),
                drain_ms: LatencyStats::from_samples(acc.drain),
                teardown_ms: LatencyStats::from_samples(acc.teardown),
                total_vcpu_seconds: acc.total_vcpu_seconds,
                total_memory_gb_seconds: acc.total_memory_gb_seconds,
                total_gpu_seconds: (acc.gpu_receipt_count > 0).then_some(acc.total_gpu_seconds),
                max_peak_memory_mb: acc.max_peak_memory_mb,
                total_catalog_estimated_cost_usd: acc.total_catalog_cost,
                total_provider_reported_cost_usd,
                reported_cost_receipt_count: acc.reported_cost_count,
                observed_cost_drift_usd,
            }
        })
        .collect()
}

/// Append-only local JSONL receipt file sink.
pub struct JsonlLedgerSink {
    path: PathBuf,
    file: Mutex<File>,
}

impl std::fmt::Debug for JsonlLedgerSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonlLedgerSink")
            .field("path", &self.path)
            .finish()
    }
}

impl JsonlLedgerSink {
    /// Opens or creates an append-only JSONL receipt file, auto-creating parent directories.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, HourglassError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path_buf)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        Ok(Self {
            path: path_buf,
            file: Mutex::new(file),
        })
    }

    /// Filesystem path of the JSONL receipt log.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Synchronously appends a single scrubbed [`Receipt`] line to the JSONL log.
    pub fn append_receipt(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        let scrubbed = scrub_and_validate_receipt(receipt)?;
        let line = serde_json::to_string(&scrubbed)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        if line.contains('\n') || line.contains('\r') {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
        let mut guard = self
            .file
            .lock()
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        guard
            .write_all(line.as_bytes())
            .and_then(|()| guard.write_all(b"\n"))
            .and_then(|()| guard.flush())
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))
    }

    /// Reads and validates all receipts currently persisted in the JSONL file.
    pub fn read_receipts(&self) -> Result<Vec<Receipt>, HourglassError> {
        let file = File::open(&self.path)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        let reader = BufReader::new(file);
        let mut out = Vec::new();
        for line_res in reader.lines() {
            let line =
                line_res.map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: Receipt = serde_json::from_str(trimmed)
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            out.push(scrub_and_validate_receipt(&parsed)?);
        }
        Ok(out)
    }
}

#[async_trait]
impl ReceiptSink for JsonlLedgerSink {
    async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        self.append_receipt(receipt)
    }
}

/// Default OSS [`ReceiptSink`] backed by bundled SQLite (WAL mode) with optional dual-write
/// to an append-only [`JsonlLedgerSink`].
pub struct LocalLedgerSink {
    sqlite_path: Option<PathBuf>,
    conn: Mutex<Connection>,
    jsonl_sink: Option<JsonlLedgerSink>,
}

impl std::fmt::Debug for LocalLedgerSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalLedgerSink")
            .field("sqlite_path", &self.sqlite_path)
            .field("has_jsonl_sink", &self.jsonl_sink.is_some())
            .finish()
    }
}

impl LocalLedgerSink {
    /// Opens or creates a SQLite receipt ledger at `path` in WAL mode, auto-creating parent dirs.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, HourglassError> {
        Self::open_with_jsonl(path, None::<&Path>)
    }

    /// Opens or creates a SQLite receipt ledger at `sqlite_path` and optionally mirrors every
    /// emitted receipt to an append-only JSONL file at `jsonl_path`.
    pub fn open_with_jsonl(
        sqlite_path: impl AsRef<Path>,
        jsonl_path: Option<impl AsRef<Path>>,
    ) -> Result<Self, HourglassError> {
        let path_ref = sqlite_path.as_ref();
        if path_ref == Path::new(":memory:") {
            let mut sink = Self::in_memory()?;
            if let Some(jp) = jsonl_path {
                sink.jsonl_sink = Some(JsonlLedgerSink::open(jp)?);
            }
            return Ok(sink);
        }

        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            }
        }

        let conn = Connection::open(path_ref)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        Self::init_connection(&conn, true)?;

        let jsonl_sink = match jsonl_path {
            Some(jp) => Some(JsonlLedgerSink::open(jp)?),
            None => None,
        };

        Ok(Self {
            sqlite_path: Some(path_ref.to_path_buf()),
            conn: Mutex::new(conn),
            jsonl_sink,
        })
    }

    /// Creates a fast, ephemeral in-memory SQLite ledger (`:memory:`) for deterministic unit tests.
    pub fn in_memory() -> Result<Self, HourglassError> {
        let conn = Connection::open_in_memory()
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        Self::init_connection(&conn, false)?;
        Ok(Self {
            sqlite_path: None,
            conn: Mutex::new(conn),
            jsonl_sink: None,
        })
    }

    fn init_connection(conn: &Connection, enable_wal: bool) -> Result<(), HourglassError> {
        conn.busy_timeout(std::time::Duration::from_millis(5_000))
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        if enable_wal {
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        }
        conn.execute_batch(LEDGER_SCHEMA_SQL)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        Self::ensure_migrated_columns(conn)?;
        Ok(())
    }

    fn existing_receipt_columns(
        conn: &Connection,
    ) -> Result<std::collections::HashSet<String>, HourglassError> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(receipts)")
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        let cols = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        let mut set = std::collections::HashSet::new();
        for col in cols {
            set.insert(col.map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?);
        }
        Ok(set)
    }

    fn ensure_migrated_columns(conn: &Connection) -> Result<(), HourglassError> {
        const REQUIRED_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
            ("peak_memory_mb", "INTEGER"),
            ("gpu_model", "TEXT"),
            ("gpu_count", "INTEGER"),
            ("gpu_seconds", "REAL"),
        ];
        let present = Self::existing_receipt_columns(conn)?;
        if REQUIRED_ADDITIVE_COLUMNS
            .iter()
            .all(|(col, _)| present.contains(*col))
        {
            return Ok(());
        }
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        let migrate_res = (|| -> Result<(), HourglassError> {
            let mut now_present = Self::existing_receipt_columns(conn)?;
            for (col, sql_type) in REQUIRED_ADDITIVE_COLUMNS {
                if !now_present.contains(*col) {
                    let alter = format!("ALTER TABLE receipts ADD COLUMN {col} {sql_type};");
                    if conn.execute_batch(&alter).is_err() {
                        now_present = Self::existing_receipt_columns(conn)?;
                        if !now_present.contains(*col) {
                            return Err(HourglassError::telemetry(FailureCode::InternalError));
                        }
                    } else {
                        now_present.insert((*col).to_string());
                    }
                }
            }
            Ok(())
        })();
        match migrate_res {
            Ok(()) => conn
                .execute_batch("COMMIT;")
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError)),
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    /// Returns the filesystem path of the SQLite database (`None` for `:memory:`).
    pub fn sqlite_path(&self) -> Option<&Path> {
        self.sqlite_path.as_deref()
    }

    /// Borrows the attached [`JsonlLedgerSink`], if configured.
    pub fn jsonl_sink(&self) -> Option<&JsonlLedgerSink> {
        self.jsonl_sink.as_ref()
    }

    /// Synchronously validates and records a [`Receipt`] into SQLite (and optional JSONL).
    pub fn record_receipt(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        let scrubbed = scrub_and_validate_receipt(receipt)?;
        let receipt_json = serde_json::to_string(&scrubbed)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;

        let mode_str = mode_as_str(scrubbed.mode);
        let op_str = operation_as_str(scrubbed.operation);
        let vantage_str = vantage_as_str(scrubbed.measurement_vantage);
        let failure_code = scrubbed
            .outcome
            .failure_code
            .map(|c| c.as_str().to_string());
        let diagnostic_step = scrubbed
            .outcome
            .diagnostic_step
            .map(|s| s.as_str().to_string());
        let ts = scrubbed.timestamp.to_rfc3339();

        {
            let conn = self
                .conn
                .lock()
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            conn.execute(
                r#"
                INSERT OR REPLACE INTO receipts (
                    receipt_id,
                    sandbox_id,
                    provider,
                    mode,
                    operation,
                    measurement_vantage,
                    cold_start,
                    ok,
                    failure_code,
                    diagnostic_step,
                    provision_ms,
                    exec_ms,
                    file_io_ms,
                    active_duration_ms,
                    drain_ms,
                    teardown_ms,
                    vcpu_seconds,
                    memory_gb_seconds,
                    peak_memory_mb,
                    gpu_model,
                    gpu_count,
                    gpu_seconds,
                    catalog_estimated_cost_usd,
                    provider_reported_cost_usd,
                    timestamp_rfc3339,
                    receipt_json
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
                    ?21, ?22, ?23, ?24, ?25, ?26
                )
                "#,
                params![
                    scrubbed.receipt_id,
                    scrubbed.sandbox_id,
                    scrubbed.provider,
                    mode_str,
                    op_str,
                    vantage_str,
                    i32::from(scrubbed.cold_start),
                    i32::from(scrubbed.outcome.ok),
                    failure_code,
                    diagnostic_step,
                    scrubbed.timings.provision_ms.map(|v| v as i64),
                    scrubbed.timings.exec_ms.map(|v| v as i64),
                    scrubbed.timings.file_io_ms.map(|v| v as i64),
                    scrubbed.timings.active_duration_ms.map(|v| v as i64),
                    scrubbed.timings.drain_ms.map(|v| v as i64),
                    scrubbed.timings.teardown_ms.map(|v| v as i64),
                    scrubbed.resources.vcpu_seconds,
                    scrubbed.resources.memory_gb_seconds,
                    scrubbed
                        .resources
                        .peak_memory_mb
                        .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                    scrubbed.resources.gpu_model,
                    scrubbed.resources.gpu_count.map(i64::from),
                    scrubbed.resources.gpu_seconds,
                    scrubbed.cost.catalog_estimated_cost_usd,
                    scrubbed.cost.provider_reported_cost_usd,
                    ts,
                    receipt_json,
                ],
            )
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        }

        if let Some(jsonl) = &self.jsonl_sink {
            jsonl.append_receipt(&scrubbed)?;
        }

        Ok(())
    }

    /// Queries persisted receipts matching `filter`, ordered chronologically.
    pub fn list_receipts(&self, filter: &ReceiptFilter) -> Result<Vec<Receipt>, HourglassError> {
        let mut clauses: Vec<&'static str> = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();

        if let Some(provider) = &filter.provider {
            clauses.push("provider = ?");
            values.push(SqlValue::Text(provider.clone()));
        }
        if let Some(mode) = filter.mode {
            clauses.push("mode = ?");
            values.push(SqlValue::Text(mode_as_str(mode).to_string()));
        }
        if let Some(vantage) = filter.measurement_vantage {
            clauses.push("measurement_vantage = ?");
            values.push(SqlValue::Text(vantage_as_str(vantage).to_string()));
        }
        if let Some(op) = filter.operation {
            clauses.push("operation = ?");
            values.push(SqlValue::Text(operation_as_str(op).to_string()));
        }
        if let Some(sandbox_id) = &filter.sandbox_id {
            clauses.push("sandbox_id = ?");
            values.push(SqlValue::Text(sandbox_id.clone()));
        }

        let mut sql = String::from("SELECT receipt_json FROM receipts");
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY timestamp_rfc3339 ASC, rowid ASC");

        let raw_rows: Vec<String> = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            let mapped = stmt
                .query_map(params_from_iter(values.iter()), |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;

            let mut collected = Vec::new();
            for item in mapped {
                collected
                    .push(item.map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?);
            }
            collected
        };

        let mut receipts = Vec::with_capacity(raw_rows.len());
        for json_str in raw_rows {
            let parsed: Receipt = serde_json::from_str(&json_str)
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            receipts.push(scrub_and_validate_receipt(&parsed)?);
        }
        Ok(receipts)
    }

    /// Aggregates stored receipts matching `filter` into [`ProviderBenchmarkSummary`] rows
    /// grouped strictly by `(provider, mode, measurement_vantage)` so `InPath` and `OutOfBand`
    /// timings are never combined.
    pub fn summarize_by_provider(
        &self,
        filter: &ReceiptFilter,
    ) -> Result<Vec<ProviderBenchmarkSummary>, HourglassError> {
        let matching = self.list_receipts(filter)?;
        Ok(summarize_receipts(&matching))
    }
}

#[async_trait]
impl ReceiptSink for LocalLedgerSink {
    async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        self.record_receipt(receipt)
    }
}
