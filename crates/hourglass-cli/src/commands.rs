//! Configuration loading, provider wiring, `hourglass providers`, `hourglass serve` args,
//! and imperative `hourglass sandbox <create|exec|write-file|read-file|status|drain|destroy>`
//! commands (including stateless cross-invocation CLI execution).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use clap::{Args, Subcommand, ValueEnum};
use hourglass_core::adapters::blaxel::BlaxelProvider;
use hourglass_core::adapters::boat::BoatProvider;
use hourglass_core::adapters::cloudflare::CloudflareProvider;
use hourglass_core::adapters::daytona::DaytonaProvider;
use hourglass_core::adapters::daytona_windows::DaytonaWindowsProvider;
use hourglass_core::adapters::docker::{
    CliDockerRuntime, DockerCommandFailure, DockerExecSpec, DockerProvider, DockerRuntime,
    PROVIDER_ID as DOCKER_PROVIDER_ID,
};
use hourglass_core::adapters::e2b::E2bProvider;
use hourglass_core::adapters::fly::FlyProvider;
use hourglass_core::adapters::modal::ModalProvider;
use hourglass_core::adapters::namespace::NamespaceProvider;
use hourglass_core::adapters::namespace_windows::NamespaceWindowsProvider;
use hourglass_core::adapters::smolmachines::SmolMachinesProvider;
use hourglass_core::adapters::tensorlake::TensorlakeProvider;
use hourglass_core::router::SandboxRouter;
use hourglass_core::telemetry::{
    is_safe_receipt_identifier, sink_from_config, LocalLedgerSink, MultiReceiptSink,
};
use hourglass_core::{
    canonicalize_gpu_model, BillingModel, CapabilityDescriptor, ConfigErrorKind,
    CreateSandboxRequest, CredentialSource, DiagnosticStep, DockerProviderConfig, EgressPolicy,
    EnvConfigCredentialSource, ExecOutput, ExecRequest, FailureCode, FileReadResponse,
    FileWriteRequest, GpuRuntimeStateSnapshot, GpuSpec, HourglassConfig, HourglassError,
    IsolationTier, OsEnvironment, OutcomeEnvelope, PricingCatalog, ProviderCredentials,
    ProviderRateCard, Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptSigner,
    ReceiptSink, ReceiptTimings, RequestAuthContext, ResourceSpec, RoutingStrategySpec,
    SandboxHandle, SandboxOperation, SandboxProvider, SandboxState, SandboxStatus, SecretEnvMap,
    TelemetrySinkKind, WorkloadMode, DEFAULT_PRICING_CATALOG_VERSION,
};
use serde::{Deserialize, Serialize};

use crate::format::{
    format_outcome_envelope, format_providers_report, CliWorkloadMode, EnvelopeOutputFormat,
    ProviderRosterEntry, ProvidersReportJson, TableOutputFormat,
};

/// Default runtime configuration path checked in the working directory when `--config` is omitted.
pub const DEFAULT_CONFIG_PATH: &str = "hourglass.toml";

/// Canonical built-in provider IDs in display order.
pub const CANONICAL_PROVIDER_IDS: [&str; 14] = [
    "docker",
    "fly",
    "e2b",
    "cloudflare",
    "modal",
    "daytona",
    "blaxel",
    "tensorlake",
    "boat",
    "namespace",
    "smolmachines",
    "namespace_windows",
    "daytona_windows",
    "modal_windows",
];

const CLI_SANDBOX_STATE_FILENAME: &str = "cli_sandboxes.json";
const DEFAULT_DOCKER_EXEC_TIMEOUT_MS: u64 = 60_000;
const DEFAULT_DOCKER_FILE_IO_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_DOCKER_INSPECT_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_DOCKER_TEARDOWN_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_DOCKER_DRAIN_GRACE_SECS: u64 = 10;

/// Arguments for `hourglass serve` (ready for Wave 3b `hourglass_server::serve` integration).
#[derive(Debug, Clone, Args, Default, PartialEq, Eq)]
pub struct ServeCommandArgs {
    /// Override HTTP/SSE gateway bind address (defaults to `[server].bind` in `hourglass.toml`).
    #[arg(long, value_name = "ADDR")]
    pub bind: Option<String>,
}

/// Arguments for `hourglass providers`.
#[derive(Debug, Clone, Args, Default, PartialEq, Eq)]
pub struct ProvidersCommandArgs {
    /// Output format (`markdown` table or `json`).
    #[arg(long, value_enum, default_value_t = TableOutputFormat::Markdown)]
    pub format: TableOutputFormat,
}

/// Outbound network posture selector for `hourglass sandbox create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliEgressMode {
    #[default]
    None,
    Full,
}

/// Minimum isolation tier selector for `hourglass sandbox create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CliIsolationTier {
    Process,
    V8Isolate,
    Container,
    Gvisor,
    MicroVm,
}

impl From<CliIsolationTier> for IsolationTier {
    fn from(value: CliIsolationTier) -> Self {
        match value {
            CliIsolationTier::Process => Self::Process,
            CliIsolationTier::V8Isolate => Self::V8Isolate,
            CliIsolationTier::Container => Self::Container,
            CliIsolationTier::Gvisor => Self::GVisor,
            CliIsolationTier::MicroVm => Self::MicroVm,
        }
    }
}

/// Guest OS environment selector for `hourglass sandbox create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CliOsEnvironment {
    Linux,
    Macos,
    Windows,
    IsolateRuntime,
}

impl From<CliOsEnvironment> for OsEnvironment {
    fn from(value: CliOsEnvironment) -> Self {
        match value {
            CliOsEnvironment::Linux => Self::Linux,
            CliOsEnvironment::Macos => Self::Macos,
            CliOsEnvironment::Windows => Self::Windows,
            CliOsEnvironment::IsolateRuntime => Self::IsolateRuntime,
        }
    }
}

/// Arguments for `hourglass sandbox <subcommand>`.
#[derive(Debug, Clone, Args, PartialEq)]
pub struct SandboxCommandArgs {
    /// Output format (`pretty` indented JSON or compact single-line `json`).
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = EnvelopeOutputFormat::Pretty
    )]
    pub format: EnvelopeOutputFormat,

    /// Optional SQLite ledger path override (or `:memory:`) for recording operation receipts.
    #[arg(long, global = true, value_name = "PATH")]
    pub ledger: Option<String>,

    #[command(subcommand)]
    pub action: SandboxSubcommand,
}

/// Imperative sandbox lifecycle subcommands routed via [`SandboxRouter`].
#[derive(Debug, Clone, Subcommand, PartialEq)]
pub enum SandboxSubcommand {
    /// Provision a new `Command` or `Worker` sandbox.
    Create(SandboxCreateArgs),
    /// Execute an in-path command inside a running `Command`-mode sandbox.
    Exec(SandboxExecArgs),
    /// Write a binary-safe file inside `/workspace` in a running `Command`-mode sandbox.
    WriteFile(SandboxWriteFileArgs),
    /// Read a binary-safe file from `/workspace` in a running `Command`-mode sandbox.
    ReadFile(SandboxReadFileArgs),
    /// Query current sandbox lifecycle status.
    Status(SandboxTargetArgs),
    /// Initiate graceful `SIGTERM` drain on a `Worker`-mode sandbox.
    Drain(SandboxTargetArgs),
    /// Tear down and destroy a sandbox instance.
    Destroy(SandboxTargetArgs),
}

/// Arguments for `hourglass sandbox create`.
#[derive(Debug, Clone, Args, PartialEq)]
pub struct SandboxCreateArgs {
    /// Explicit target provider ID (`docker`, `fly`, `e2b`, `cloudflare`).
    #[arg(long, value_name = "ID")]
    pub provider: Option<String>,

    /// Sandbox workload topology (`command` or `worker`).
    #[arg(long, value_enum, default_value_t = CliWorkloadMode::Command)]
    pub mode: CliWorkloadMode,

    /// Container OCI image or microVM template identifier.
    #[arg(
        long,
        default_value = "alpine:3.20",
        default_value_if("provider", "modal_windows", ""),
        default_value_if("os", "windows", ""),
        value_name = "IMAGE"
    )]
    pub image: String,

    /// Custom entrypoint tokens (required when `--mode worker`).
    #[arg(long, value_name = "ARG")]
    pub entrypoint: Vec<String>,

    /// Write-only guest environment variables (`KEY=VALUE`); never echoed in responses or receipts.
    #[arg(long = "env", value_name = "KEY=VALUE")]
    pub env_vars: Vec<String>,

    /// Outbound network posture (`none` or `full`).
    #[arg(long, value_enum, default_value_t = CliEgressMode::None)]
    pub egress: CliEgressMode,

    /// Optional comma-separated egress domain allowlist (overrides `--egress` when non-empty).
    #[arg(long, value_delimiter = ',', value_name = "DOMAINS")]
    pub egress_allowlist: Vec<String>,

    /// Requested virtual CPU allocation.
    #[arg(long, default_value_t = 1.0, value_name = "VCPU")]
    pub vcpu: f64,

    /// Requested memory in MiB.
    #[arg(long, default_value_t = 512, value_name = "MIB")]
    pub memory_mb: u64,

    /// Sandbox time-to-live in seconds.
    #[arg(long, default_value_t = 300, value_name = "SECS")]
    pub ttl_secs: u64,

    /// Optional graceful drain deadline in seconds for `Worker` mode.
    #[arg(long, value_name = "SECS")]
    pub drain_grace_secs: Option<u64>,

    /// Optional minimum isolation tier required by the Capability Gate.
    #[arg(long, value_enum, value_name = "TIER")]
    pub min_isolation: Option<CliIsolationTier>,

    /// Optional guest OS environment required by the Capability Gate (`linux`, `macos`, `windows`, `isolate-runtime`).
    #[arg(long, value_enum, value_name = "OS")]
    pub os: Option<CliOsEnvironment>,

    /// Optional GPU accelerator request (`<MODEL>`, `<MODEL>:<COUNT>`, `:<COUNT>`, `any:<COUNT>`, or `<COUNT>`, e.g. `H100`, `A10G:2`).
    #[arg(long, value_name = "SPEC")]
    pub gpu: Option<String>,

    /// Optional per-GPU minimum VRAM floor in GiB (implies 1 GPU when `--gpu` is omitted).
    #[arg(long, value_name = "GIB")]
    pub min_vram_gb: Option<u64>,
}

/// Arguments for `hourglass sandbox exec`.
#[derive(Debug, Clone, Args, PartialEq, Eq)]
pub struct SandboxExecArgs {
    /// Target sandbox ID (or provider container ID when paired with `--provider docker`).
    #[arg(value_name = "SANDBOX_ID")]
    pub sandbox_id: String,

    /// Explicit owning provider ID for stateless cross-invocation execution (`docker`, `cloudflare`, etc.).
    #[arg(long, value_name = "ID")]
    pub provider: Option<String>,

    /// Working directory inside the sandbox (defaults to `/workspace`).
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<String>,

    /// Write-only per-command environment variables (`KEY=VALUE`).
    #[arg(long = "env", value_name = "KEY=VALUE")]
    pub env_vars: Vec<String>,

    /// Optional execution timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// Command and arguments to execute inside the sandbox (e.g. `-- sh -lc "echo ok"`).
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true, value_name = "ARGV")]
    pub argv: Vec<String>,
}

/// Arguments for `hourglass sandbox write-file`.
#[derive(Debug, Clone, Args, PartialEq, Eq)]
pub struct SandboxWriteFileArgs {
    /// Target sandbox ID.
    #[arg(value_name = "SANDBOX_ID")]
    pub sandbox_id: String,

    /// Explicit owning provider ID for stateless cross-invocation file I/O.
    #[arg(long, value_name = "ID")]
    pub provider: Option<String>,

    /// Destination path inside `/workspace` (e.g. `/workspace/input.txt`).
    #[arg(long, value_name = "GUEST_PATH")]
    pub path: String,

    /// Inline UTF-8 string contents to write.
    #[arg(long, conflicts_with = "input", value_name = "TEXT")]
    pub contents: Option<String>,

    /// Host file path whose raw bytes should be written into `--path`.
    #[arg(long, conflicts_with = "contents", value_name = "HOST_FILE")]
    pub input: Option<PathBuf>,
}

/// Arguments for `hourglass sandbox read-file`.
#[derive(Debug, Clone, Args, PartialEq, Eq)]
pub struct SandboxReadFileArgs {
    /// Target sandbox ID.
    #[arg(value_name = "SANDBOX_ID")]
    pub sandbox_id: String,

    /// Explicit owning provider ID for stateless cross-invocation file I/O.
    #[arg(long, value_name = "ID")]
    pub provider: Option<String>,

    /// Source path inside `/workspace` (e.g. `/workspace/output.txt`).
    #[arg(long, value_name = "GUEST_PATH")]
    pub path: String,

    /// Optional host file path where the raw bytes will also be written.
    #[arg(long, value_name = "HOST_FILE")]
    pub output: Option<PathBuf>,
}

/// Arguments for `hourglass sandbox status`, `drain`, and `destroy`.
#[derive(Debug, Clone, Args, PartialEq, Eq)]
pub struct SandboxTargetArgs {
    /// Target sandbox ID.
    #[arg(value_name = "SANDBOX_ID")]
    pub sandbox_id: String,

    /// Explicit owning provider ID for stateless cross-invocation lifecycle operations.
    #[arg(long, value_name = "ID")]
    pub provider: Option<String>,
}

/// Structured CLI `exec` payload combining UTF-8 text views and lossless base64 streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliExecOutputData {
    pub exit_code: i32,
    pub stdout_utf8: String,
    pub stderr_utf8: String,
    pub stdout_b64: String,
    pub stderr_b64: String,
}

impl From<ExecOutput> for CliExecOutputData {
    fn from(out: ExecOutput) -> Self {
        Self {
            exit_code: out.exit_code,
            stdout_utf8: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr_utf8: String::from_utf8_lossy(&out.stderr).into_owned(),
            stdout_b64: BASE64_STANDARD.encode(&out.stdout),
            stderr_b64: BASE64_STANDARD.encode(&out.stderr),
        }
    }
}

/// Structured CLI `write-file` acknowledgment payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliFileWriteAck {
    pub path: String,
    pub bytes_written: usize,
}

/// Structured CLI `read-file` payload with lossless base64 and optional UTF-8 decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliFileReadData {
    pub path: String,
    pub bytes_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contents_utf8: Option<String>,
    pub contents_b64: String,
}

impl From<FileReadResponse> for CliFileReadData {
    fn from(resp: FileReadResponse) -> Self {
        let bytes_len = resp.contents.len();
        let contents_utf8 = String::from_utf8(resp.contents.clone()).ok();
        let contents_b64 = BASE64_STANDARD.encode(&resp.contents);
        Self {
            path: resp.path,
            bytes_len,
            contents_utf8,
            contents_b64,
        }
    }
}

/// Structured CLI `destroy` acknowledgment payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliDestroyAck {
    pub sandbox_id: String,
    pub destroyed: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Non-secret metadata persisted locally so stateless CLI invocations (`create` -> `exec` -> `destroy`)
/// resolve `sandbox_id -> (provider_id, provider_instance_id, mode, resources)` across processes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedSandboxRecord {
    pub sandbox_id: String,
    pub provider_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fly_target: Option<hourglass_core::adapters::fly::FlyPersistedTarget>,
    pub mode: WorkloadMode,
    pub resources: ResourceSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_grace_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_runtime: Option<GpuRuntimeStateSnapshot>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cleanup_only: bool,
}

/// Advisory OS file lock guard serializing concurrent CLI sandbox state / GPU-cursor updates.
#[derive(Debug)]
pub struct SandboxFileLockGuard {
    _file: fs::File,
    _secondary: Option<fs::File>,
}

/// Canonical destination identity for durable outbox entries so multiple ledgers sharing a parent
/// directory (e.g. `.hourglass/a.db` vs `.hourglass/b.db`) never cross-deliver or cross-acknowledge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OutboxDestination {
    ledger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jsonl: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingOutboxEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    destination: Option<OutboxDestination>,
    receipt: Receipt,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum PendingOutboxEntryWire {
    Scoped(PendingOutboxEntry),
    Legacy(Receipt),
}

impl From<PendingOutboxEntryWire> for PendingOutboxEntry {
    fn from(wire: PendingOutboxEntryWire) -> Self {
        match wire {
            PendingOutboxEntryWire::Scoped(entry) => entry,
            PendingOutboxEntryWire::Legacy(receipt) => Self {
                destination: None,
                receipt,
            },
        }
    }
}

/// Local non-secret metadata store for cross-invocation CLI sandbox lookup.
#[derive(Debug, Clone)]
pub struct CliSandboxStateStore {
    path: PathBuf,
    destination: Option<OutboxDestination>,
}

#[derive(Debug, Default, Clone)]
struct PersistedStoreData {
    sandboxes: BTreeMap<String, PersistedSandboxRecord>,
    pending_receipts: Vec<PendingOutboxEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PersistedStoreWireIn {
    WithOutbox {
        sandboxes: BTreeMap<String, PersistedSandboxRecord>,
        pending_receipts: Vec<PendingOutboxEntryWire>,
    },
    SandboxesOnly(BTreeMap<String, PersistedSandboxRecord>),
}

#[derive(Serialize)]
struct PersistedStoreOutboxOut<'a> {
    sandboxes: &'a BTreeMap<String, PersistedSandboxRecord>,
    pending_receipts: &'a [PendingOutboxEntry],
}

enum StoreMutation {
    None,
    Upsert(Box<PersistedSandboxRecord>),
    UpsertMany(Vec<PersistedSandboxRecord>),
    Remove(String),
}

fn canonical_path_identity(path: &Path) -> String {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon.to_string_lossy().into_owned();
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    // Resolve dangling leaf symlinks so pre-creation and post-creation identities match.
    for _ in 0..8 {
        let Ok(link_target) = fs::read_link(&normalized) else {
            break;
        };
        let joined = if link_target.is_absolute() {
            link_target
        } else {
            normalized
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join(link_target)
        };
        let mut cleaned = PathBuf::new();
        for comp in joined.components() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    let _ = cleaned.pop();
                }
                other => cleaned.push(other.as_os_str()),
            }
        }
        normalized = cleaned;
        if let Ok(canon) = fs::canonicalize(&normalized) {
            return canon.to_string_lossy().into_owned();
        }
    }

    let mut cur = normalized.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !cur.as_os_str().is_empty() {
        if let Ok(canon_prefix) = fs::canonicalize(cur) {
            let mut joined = canon_prefix;
            for part in tail.iter().rev() {
                joined.push(part);
            }
            return joined.to_string_lossy().into_owned();
        }
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }

    normalized.to_string_lossy().into_owned()
}

impl CliSandboxStateStore {
    /// Creates a [`CliSandboxStateStore`] backed by `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            destination: None,
        }
    }

    /// Derives a sibling `cli_sandboxes.json` path next to a file-backed SQLite ledger.
    ///
    /// Returns `None` when `ledger_path == ":memory:"` or when local disk persistence is disabled.
    pub fn from_ledger_path(ledger_path: &Path) -> Option<Self> {
        Self::from_ledger_and_jsonl_path(ledger_path, None)
    }

    /// Derives a sibling `cli_sandboxes.json` path scoped to the canonical `(ledger_path, jsonl_path)`
    /// destination so sibling ledgers in one directory never cross-deliver outbox receipts.
    pub fn from_ledger_and_jsonl_path(
        ledger_path: &Path,
        jsonl_path: Option<&Path>,
    ) -> Option<Self> {
        if ledger_path == Path::new(":memory:") {
            return None;
        }
        let parent = ledger_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".hourglass"));
        Some(Self {
            path: parent.join(CLI_SANDBOX_STATE_FILENAME),
            destination: Some(OutboxDestination {
                ledger: canonical_path_identity(ledger_path),
                jsonl: jsonl_path.map(canonical_path_identity),
            }),
        })
    }

    /// Loads all persisted non-secret sandbox handles (`empty` if the file does not yet exist).
    pub fn load_all(&self) -> BTreeMap<String, PersistedSandboxRecord> {
        self.load_all_checked().unwrap_or_default()
    }

    /// Coordinated, error-checked variant of [`Self::load_all`] that distinguishes corrupt/partial
    /// JSON or I/O failures from an absent file.
    pub fn load_all_checked(
        &self,
    ) -> Result<BTreeMap<String, PersistedSandboxRecord>, HourglassError> {
        let _guard = self.acquire_store_lock_blocking()?;
        Ok(self.load_unlocked_checked()?.sandboxes)
    }

    /// Looks up a persisted sandbox record by `sandbox_id`.
    pub fn get(&self, sandbox_id: &str) -> Option<PersistedSandboxRecord> {
        self.get_checked(sandbox_id).ok().flatten()
    }

    /// Coordinated, error-checked variant of [`Self::get`] that never mistakes an unreadable or
    /// corrupt state file for an absent/destroyed sandbox.
    pub fn get_checked(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<PersistedSandboxRecord>, HourglassError> {
        let _guard = self.acquire_store_lock_blocking()?;
        Ok(self.load_unlocked_checked()?.sandboxes.remove(sandbox_id))
    }

    /// Returns any durable unacknowledged outbox receipts awaiting delivery for this store's
    /// configured destination.
    pub fn pending_receipts_checked(&self) -> Result<Vec<Receipt>, HourglassError> {
        let _guard = self.acquire_store_lock_blocking()?;
        Ok(self
            .load_unlocked_checked()?
            .pending_receipts
            .into_iter()
            .filter(|entry| entry.destination == self.destination)
            .map(|entry| entry.receipt)
            .collect())
    }

    /// Synchronously replays any durable outbox receipts matching `ledger` (used by `hourglass stats`).
    pub fn replay_pending_receipts_into_ledger(
        &self,
        ledger: &LocalLedgerSink,
    ) -> Result<(), HourglassError> {
        let has_any = {
            let _guard = self.acquire_store_lock_blocking()?;
            !self.load_unlocked_checked()?.pending_receipts.is_empty()
        };
        if !has_any {
            return Ok(());
        }
        let _delivery_lock = self.acquire_outbox_lock_blocking()?;
        let all_pending = {
            let _guard = self.acquire_store_lock_blocking()?;
            self.load_unlocked_checked()?.pending_receipts
        };
        if all_pending.is_empty() {
            return Ok(());
        }
        let mut flushed_ids = Vec::new();
        let mut first_err: Option<HourglassError> = None;
        for entry in &all_pending {
            let exact_match = entry.destination == self.destination;
            let sqlite_only_view_of_dual_sink = match (&entry.destination, &self.destination) {
                (Some(ent_dest), Some(target_dest)) => {
                    ent_dest.ledger == target_dest.ledger
                        && ent_dest.jsonl.is_some()
                        && target_dest.jsonl.is_none()
                }
                _ => false,
            };
            if !exact_match && !sqlite_only_view_of_dual_sink {
                continue;
            }
            match ledger.record_receipt(&entry.receipt) {
                Ok(()) => {
                    if exact_match {
                        flushed_ids.push(entry.receipt.receipt_id.clone());
                    }
                }
                Err(err) => {
                    first_err = Some(err);
                    break;
                }
            }
        }
        if !flushed_ids.is_empty() {
            self.ack_flushed_receipts(&flushed_ids)?;
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Acquires an exclusive cross-process OS advisory lock for `sandbox_id` so overlapping CLI
    /// invocations serialize snapshot loading, GPU delta settlement, receipt emission, and save.
    pub async fn lock_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<SandboxFileLockGuard>, HourglassError> {
        if !is_safe_receipt_identifier(sandbox_id, false) {
            return Ok(None);
        }
        let digest = sha256_hex(sandbox_id.as_bytes());
        let lock_path = self.locks_dir().join(format!("sbx_{digest}.lock"));
        self.acquire_lock_file(&lock_path).await.map(Some)
    }

    fn outbox_lock_paths(&self) -> (PathBuf, Option<PathBuf>) {
        let key = self
            .destination
            .as_ref()
            .map(|d| d.ledger.as_bytes())
            .unwrap_or(b"__default__");
        let digest = sha256_hex(key);
        let ledger_lock = self.locks_dir().join(format!("outbox_{digest}.lock"));
        let jsonl_lock = self
            .destination
            .as_ref()
            .and_then(|d| d.jsonl.as_deref())
            .map(|jp| {
                let j_digest = sha256_hex(jp.as_bytes());
                self.locks_dir().join(format!("jsonl_{j_digest}.lock"))
            });
        (ledger_lock, jsonl_lock)
    }

    async fn lock_outbox_delivery(&self) -> Result<SandboxFileLockGuard, HourglassError> {
        let (ledger_lock, jsonl_lock) = self.outbox_lock_paths();
        let primary = self.acquire_lock_file(&ledger_lock).await?;
        let secondary = match jsonl_lock {
            Some(jp_lock) => Some(self.acquire_lock_file(&jp_lock).await?._file),
            None => None,
        };
        Ok(SandboxFileLockGuard {
            _file: primary._file,
            _secondary: secondary,
        })
    }

    fn acquire_outbox_lock_blocking(&self) -> Result<SandboxFileLockGuard, HourglassError> {
        let (ledger_lock, jsonl_lock) = self.outbox_lock_paths();
        let primary = Self::open_and_lock_blocking(&ledger_lock)?;
        let secondary = match jsonl_lock {
            Some(jp_lock) => Some(Self::open_and_lock_blocking(&jp_lock)?),
            None => None,
        };
        Ok(SandboxFileLockGuard {
            _file: primary,
            _secondary: secondary,
        })
    }

    fn open_and_lock_blocking(lock_path: &Path) -> Result<fs::File, HourglassError> {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            }
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        file.lock()
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        Ok(file)
    }

    fn locks_dir(&self) -> PathBuf {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".hourglass"))
            .join("locks")
    }

    async fn acquire_lock_file(
        &self,
        lock_path: &Path,
    ) -> Result<SandboxFileLockGuard, HourglassError> {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            }
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        loop {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(SandboxFileLockGuard {
                        _file: file,
                        _secondary: None,
                    })
                }
                Err(fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(fs::TryLockError::Error(_)) => {
                    return Err(HourglassError::telemetry(FailureCode::InternalError));
                }
            }
        }
    }

    fn acquire_store_lock_blocking(&self) -> Result<SandboxFileLockGuard, HourglassError> {
        let lock_path = self.locks_dir().join("_store.lock");
        let file = Self::open_and_lock_blocking(&lock_path)?;
        Ok(SandboxFileLockGuard {
            _file: file,
            _secondary: None,
        })
    }

    fn validate_record(record: &PersistedSandboxRecord) -> Result<(), HourglassError> {
        if !is_safe_receipt_identifier(&record.sandbox_id, false)
            || !is_safe_receipt_identifier(&record.provider_id, false)
        {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
        if let Some(instance_id) = &record.provider_instance_id {
            if !is_safe_receipt_identifier(instance_id, false) {
                return Err(HourglassError::telemetry(FailureCode::InternalError));
            }
        }
        Ok(())
    }

    /// Saves or updates a non-secret [`PersistedSandboxRecord`].
    pub fn upsert(&self, record: PersistedSandboxRecord) -> Result<(), HourglassError> {
        self.upsert_many(vec![record])
    }

    fn upsert_many(&self, records: Vec<PersistedSandboxRecord>) -> Result<(), HourglassError> {
        if records.is_empty() {
            return Ok(());
        }
        for rec in &records {
            Self::validate_record(rec)?;
        }
        let _guard = self.acquire_store_lock_blocking()?;
        let mut data = self.load_unlocked_checked()?;
        for rec in records {
            data.sandboxes.insert(rec.sandbox_id.clone(), rec);
        }
        self.write_unlocked(&data)
    }

    /// Removes `sandbox_id` from the local state index upon `destroy`.
    pub fn remove(&self, sandbox_id: &str) {
        let _ = self.remove_checked(sandbox_id);
    }

    fn remove_checked(&self, sandbox_id: &str) -> Result<(), HourglassError> {
        let _guard = self.acquire_store_lock_blocking()?;
        let mut data = self.load_unlocked_checked()?;
        if data.sandboxes.remove(sandbox_id).is_some() {
            self.write_unlocked(&data)?;
        }
        Ok(())
    }

    /// Atomically applies `mutation` AND stages `new_receipts` into the durable outbox in a single
    /// `fs::rename`, returning the pending outbox queue scoped to `self.destination`.
    fn commit_mutation_and_stage_receipts(
        &self,
        mutation: StoreMutation,
        new_receipts: &[Receipt],
    ) -> Result<Vec<Receipt>, HourglassError> {
        match &mutation {
            StoreMutation::Upsert(rec) => Self::validate_record(rec)?,
            StoreMutation::UpsertMany(recs) => {
                for rec in recs {
                    Self::validate_record(rec)?;
                }
            }
            StoreMutation::None | StoreMutation::Remove(_) => {}
        }
        let _guard = self.acquire_store_lock_blocking()?;
        let mut data = self.load_unlocked_checked()?;
        let mut dirty = false;
        match mutation {
            StoreMutation::None => {}
            StoreMutation::Upsert(rec) => {
                let rec = *rec;
                data.sandboxes.insert(rec.sandbox_id.clone(), rec);
                dirty = true;
            }
            StoreMutation::UpsertMany(recs) => {
                for rec in recs {
                    data.sandboxes.insert(rec.sandbox_id.clone(), rec);
                    dirty = true;
                }
            }
            StoreMutation::Remove(id) => {
                if data.sandboxes.remove(&id).is_some() {
                    dirty = true;
                }
            }
        }
        for rcpt in new_receipts {
            if !data.pending_receipts.iter().any(|existing| {
                existing.destination == self.destination
                    && existing.receipt.receipt_id == rcpt.receipt_id
            }) {
                data.pending_receipts.push(PendingOutboxEntry {
                    destination: self.destination.clone(),
                    receipt: rcpt.clone(),
                });
                dirty = true;
            }
        }
        if dirty {
            self.write_unlocked(&data)?;
        }
        Ok(data
            .pending_receipts
            .into_iter()
            .filter(|entry| entry.destination == self.destination)
            .map(|entry| entry.receipt)
            .collect())
    }

    fn ack_flushed_receipts(&self, flushed_ids: &[String]) -> Result<(), HourglassError> {
        if flushed_ids.is_empty() {
            return Ok(());
        }
        let _guard = self.acquire_store_lock_blocking()?;
        let mut data = self.load_unlocked_checked()?;
        let before = data.pending_receipts.len();
        data.pending_receipts.retain(|entry| {
            entry.destination != self.destination
                || !flushed_ids.iter().any(|id| id == &entry.receipt.receipt_id)
        });
        if data.pending_receipts.len() != before {
            self.write_unlocked(&data)?;
        }
        Ok(())
    }

    fn load_unlocked_checked(&self) -> Result<PersistedStoreData, HourglassError> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PersistedStoreData::default());
            }
            Err(_) => return Err(HourglassError::telemetry(FailureCode::InternalError)),
        };
        if raw.trim().is_empty() {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
        let parsed = serde_json::from_str::<PersistedStoreWireIn>(&raw)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        match parsed {
            PersistedStoreWireIn::WithOutbox {
                sandboxes,
                pending_receipts,
            } => Ok(PersistedStoreData {
                sandboxes,
                pending_receipts: pending_receipts
                    .into_iter()
                    .map(PendingOutboxEntry::from)
                    .collect(),
            }),
            PersistedStoreWireIn::SandboxesOnly(sandboxes) => Ok(PersistedStoreData {
                sandboxes,
                pending_receipts: Vec::new(),
            }),
        }
    }

    fn write_unlocked(&self, data: &PersistedStoreData) -> Result<(), HourglassError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            }
        }
        let serialized = if data.pending_receipts.is_empty() {
            serde_json::to_string_pretty(&data.sandboxes)
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?
        } else {
            serde_json::to_string_pretty(&PersistedStoreOutboxOut {
                sandboxes: &data.sandboxes,
                pending_receipts: &data.pending_receipts,
            })
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?
        };
        let tmp_path = self
            .path
            .with_extension(format!("json.tmp.{}", std::process::id()));
        {
            use std::io::Write;
            let mut tmp_file = fs::File::create(&tmp_path)
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            tmp_file
                .write_all(serialized.as_bytes())
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            tmp_file
                .flush()
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        }
        fs::rename(&tmp_path, &self.path).map_err(|_| {
            let _ = fs::remove_file(&tmp_path);
            HourglassError::telemetry(FailureCode::InternalError)
        })
    }
}

fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() + 8) % 64 != 0 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..64 {
            let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    format!(
        "{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
    )
}

/// Loads `HourglassConfig` from an explicit `--config` path, `./hourglass.toml` if present,
/// or `HourglassConfig::default()`.
pub fn load_runtime_config(
    explicit_path: Option<&Path>,
) -> Result<HourglassConfig, HourglassError> {
    if let Some(path) = explicit_path {
        return HourglassConfig::from_path(path);
    }
    let default_path = Path::new(DEFAULT_CONFIG_PATH);
    if default_path.exists() {
        return HourglassConfig::from_path(default_path);
    }
    let cfg = HourglassConfig::default();
    cfg.validate()?;
    Ok(cfg)
}

/// Parses `KEY=VALUE` CLI flags into a write-only [`SecretEnvMap`].
pub fn parse_secret_env_pairs(pairs: &[String]) -> Result<SecretEnvMap, HourglassError> {
    let mut map = SecretEnvMap::new();
    for raw in pairs {
        let (key, value) = raw.split_once('=').ok_or_else(|| {
            HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Config)
        })?;
        let trimmed_key = key.trim();
        if trimmed_key.is_empty()
            || trimmed_key.contains('\0')
            || value.contains('\0')
            || value.contains('\n')
            || value.contains('\r')
        {
            return Err(HourglassError::routing(
                FailureCode::InternalError,
                DiagnosticStep::Config,
            ));
        }
        map.insert(trimmed_key, value);
    }
    Ok(map)
}

/// Parses `--gpu <SPEC>` and `--min-vram-gb <GIB>` CLI flags into a validated [`GpuSpec`].
///
/// Supported `--gpu` forms:
/// - `H100` -> `GpuSpec { model: Some("H100"), count: 1, min_vram_gb }`
/// - `H100:2` -> `GpuSpec { model: Some("H100"), count: 2, min_vram_gb }`
/// - `:2`, `any:2`, or `2` -> `GpuSpec { model: None, count: 2, min_vram_gb }`
/// - `any` -> `GpuSpec { model: None, count: 1, min_vram_gb }`
///
/// Passing `--min-vram-gb 80` without `--gpu` requests 1 GPU of any SKU with `>= 80` GiB VRAM.
pub fn parse_cli_gpu_flags(
    gpu: Option<&str>,
    min_vram_gb: Option<u64>,
) -> Result<Option<GpuSpec>, HourglassError> {
    if min_vram_gb == Some(0) {
        return Err(HourglassError::routing(
            FailureCode::CapabilityUnsatisfied,
            DiagnosticStep::CapabilityGate,
        ));
    }

    let spec = match gpu {
        None => match min_vram_gb {
            Some(vram) => GpuSpec::any(1).with_min_vram_gb(vram),
            None => return Ok(None),
        },
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(HourglassError::routing(
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::CapabilityGate,
                ));
            }
            let (model, count) = if let Some((left, right)) = trimmed.split_once(':') {
                if right.is_empty() || right.contains(':') {
                    return Err(HourglassError::routing(
                        FailureCode::CapabilityUnsatisfied,
                        DiagnosticStep::CapabilityGate,
                    ));
                }
                let count = right.parse::<u32>().map_err(|_| {
                    HourglassError::routing(
                        FailureCode::CapabilityUnsatisfied,
                        DiagnosticStep::CapabilityGate,
                    )
                })?;
                let model = if left.is_empty() || left.eq_ignore_ascii_case("any") {
                    None
                } else {
                    Some(left.to_string())
                };
                (model, count)
            } else if trimmed.eq_ignore_ascii_case("any") {
                (None, 1)
            } else if trimmed.bytes().all(|b| b.is_ascii_digit()) {
                let count = trimmed.parse::<u32>().map_err(|_| {
                    HourglassError::routing(
                        FailureCode::CapabilityUnsatisfied,
                        DiagnosticStep::CapabilityGate,
                    )
                })?;
                (None, count)
            } else {
                (Some(trimmed.to_string()), 1)
            };

            let candidate = GpuSpec {
                model,
                count,
                min_vram_gb,
            };
            if !candidate.is_valid() {
                return Err(HourglassError::routing(
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::CapabilityGate,
                ));
            }
            GpuSpec {
                model: candidate.model.as_deref().map(canonicalize_gpu_model),
                count: candidate.count,
                min_vram_gb: candidate.min_vram_gb,
            }
        }
    };

    if !spec.is_valid() {
        return Err(HourglassError::routing(
            FailureCode::CapabilityUnsatisfied,
            DiagnosticStep::CapabilityGate,
        ));
    }

    Ok(Some(spec))
}

/// Builds the full provider roster report for `hourglass providers`.
///
/// Optional `env_overrides` allows deterministic unit tests without mutating process env vars.
pub fn build_providers_report(
    config: &HourglassConfig,
    catalog: &PricingCatalog,
    env_overrides: Option<BTreeMap<String, String>>,
) -> Result<ProvidersReportJson, HourglassError> {
    config.validate()?;

    // Build a probe config with all 4 providers enabled solely to check whether server-side
    // credentials resolve cleanly, without ever exposing or storing secret values.
    let mut probe_cfg = config.clone();
    probe_cfg.providers.docker.enabled = true;
    probe_cfg.providers.fly.enabled = true;
    probe_cfg.providers.e2b.enabled = true;
    probe_cfg.providers.cloudflare.enabled = true;
    probe_cfg.providers.modal.enabled = true;
    probe_cfg.providers.modal_windows.enabled = true;
    probe_cfg.providers.daytona.enabled = true;
    probe_cfg.providers.blaxel.enabled = true;
    probe_cfg.providers.tensorlake.enabled = true;
    probe_cfg.providers.boat.enabled = true;
    probe_cfg.providers.namespace.enabled = true;
    probe_cfg.providers.smolmachines.enabled = true;
    probe_cfg.providers.namespace_windows.enabled = true;
    probe_cfg.providers.daytona_windows.enabled = true;

    let probe_creds = match env_overrides {
        Some(map) => EnvConfigCredentialSource::with_env_map(probe_cfg, map)?,
        None => EnvConfigCredentialSource::from_config(probe_cfg)?,
    };

    let docker_caps = DockerProvider::new(Arc::new(EnvConfigCredentialSource::from_config(
        HourglassConfig::default(),
    )?))
    .with_docker_config(&config.providers.docker)
    .capabilities()
    .clone();
    let fly_caps = if config.providers.fly.enable_gpu {
        FlyProvider::gpu_capabilities()
    } else {
        FlyProvider::default_capabilities()
    };

    let descriptors = [
        docker_caps,
        fly_caps,
        E2bProvider::default_capabilities(),
        CloudflareProvider::default_capabilities(),
        ModalProvider::default_capabilities(),
        DaytonaProvider::default_capabilities(),
        BlaxelProvider::default_capabilities(),
        TensorlakeProvider::default_capabilities(),
        BoatProvider::default_capabilities(),
        NamespaceProvider::default_capabilities(),
        SmolMachinesProvider::default_capabilities(),
        NamespaceWindowsProvider::default_capabilities(),
        DaytonaWindowsProvider::default_capabilities(),
        ModalProvider::windows_capabilities(),
    ];

    let ctx = RequestAuthContext::default();
    let mut entries = Vec::with_capacity(descriptors.len());

    for caps in descriptors {
        let id = caps.provider_id.clone();
        let enabled = config.is_provider_enabled(&id);
        let configured = probe_creds.resolve(&id, &ctx).is_ok();
        let rate_card = catalog
            .providers
            .get(&id)
            .cloned()
            .unwrap_or(ProviderRateCard {
                display_name: Some(id.clone()),
                billing_model: BillingModel::Local,
                vcpu_per_second_usd: 0.0,
                memory_gb_per_second_usd: 0.0,
                disk_gb_per_second_usd: 0.0,
                gpu_per_second_usd: 0.0,
                gpu_rates: BTreeMap::new(),
                base_invocation_usd: 0.0,
            });
        let display_name = rate_card.display_name.clone().unwrap_or_else(|| id.clone());
        let billing_model = rate_card.billing_model;

        entries.push(ProviderRosterEntry {
            provider_id: id,
            display_name,
            enabled,
            configured,
            capabilities: caps,
            billing_model,
            rate_card,
        });
    }

    Ok(ProvidersReportJson {
        pricing_catalog_version: catalog.pricing_catalog_version.clone(),
        providers: entries,
    })
}

/// Runs `hourglass providers [--format markdown|json]`.
pub fn run_providers(
    args: &ProvidersCommandArgs,
    config: &HourglassConfig,
    catalog: &PricingCatalog,
) -> Result<String, HourglassError> {
    let report = build_providers_report(config, catalog, None)?;
    format_providers_report(&report, args.format)
}

/// Stateless CLI-capable Docker [`SandboxProvider`] wrapper.
///
/// Delegates in-process calls directly to [`DockerProvider`], and seamlessly falls back to
/// [`DockerRuntime`] (using either the persisted `cli_sandboxes.json` container mapping or a direct
/// container ID passed with `--provider docker`) when invoked across separate CLI processes.
pub struct StatelessCliDockerProvider {
    inner: DockerProvider,
    runtime: Arc<dyn DockerRuntime>,
    credential_source: Arc<dyn CredentialSource>,
    catalog: Option<PricingCatalog>,
    state_store: Option<CliSandboxStateStore>,
}

impl StatelessCliDockerProvider {
    /// Creates a [`StatelessCliDockerProvider`] backed by [`CliDockerRuntime`].
    pub fn new(
        credential_source: Arc<dyn CredentialSource>,
        catalog: Option<PricingCatalog>,
        state_store: Option<CliSandboxStateStore>,
    ) -> Self {
        let runtime: Arc<dyn DockerRuntime> = Arc::new(CliDockerRuntime::new());
        Self::with_runtime(credential_source, runtime, catalog, state_store)
    }

    /// Creates a [`StatelessCliDockerProvider`] with a custom [`DockerRuntime`] (used in deterministic tests).
    pub fn with_runtime(
        credential_source: Arc<dyn CredentialSource>,
        runtime: Arc<dyn DockerRuntime>,
        catalog: Option<PricingCatalog>,
        state_store: Option<CliSandboxStateStore>,
    ) -> Self {
        let inner = DockerProvider::with_runtime_and_catalog(
            Arc::clone(&credential_source),
            Arc::clone(&runtime),
            catalog.clone(),
        );
        Self {
            inner,
            runtime,
            credential_source,
            catalog,
            state_store,
        }
    }

    /// Applies opt-in `[providers.docker]` GPU settings (`enable_gpu`, `gpu_models`, `max_gpus`, `gpu_vram_gb`).
    pub fn with_docker_config(mut self, config: &DockerProviderConfig) -> Self {
        self.inner = self.inner.with_docker_config(config);
        self
    }

    fn resolve_docker_host(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources: &ResourceSpec,
    ) -> Result<Option<String>, HourglassError> {
        let creds = self
            .credential_source
            .resolve(DOCKER_PROVIDER_ID, &RequestAuthContext::default())
            .map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    sandbox_id.clone(),
                    mode,
                    operation,
                    resources,
                    ReceiptTimings::default(),
                )
            })?;
        match creds {
            ProviderCredentials::Docker { docker_host } => Ok(docker_host),
            ProviderCredentials::Custom { endpoint_url, .. } => Ok(endpoint_url),
            _ => {
                let err = HourglassError::provider(
                    DOCKER_PROVIDER_ID,
                    FailureCode::AuthFailed,
                    DiagnosticStep::Auth,
                );
                Err(self.attach_failure_receipt(
                    err,
                    sandbox_id,
                    mode,
                    operation,
                    resources,
                    ReceiptTimings::default(),
                ))
            }
        }
    }

    fn resolve_stateless_target(
        &self,
        sandbox_id: &str,
        fallback_mode: WorkloadMode,
    ) -> (
        String,
        WorkloadMode,
        ResourceSpec,
        Option<ResourceSpec>,
        u64,
    ) {
        if let Some(store) = &self.state_store {
            if let Some(rec) = store.get(sandbox_id) {
                let cid = rec
                    .provider_instance_id
                    .unwrap_or_else(|| sandbox_id.to_string());
                let grace = rec
                    .drain_grace_secs
                    .unwrap_or(DEFAULT_DOCKER_DRAIN_GRACE_SECS);
                let known = Some(rec.resources.clone());
                return (cid, rec.mode, rec.resources, known, grace);
            }
        }
        (
            sandbox_id.to_string(),
            fallback_mode,
            ResourceSpec::default(),
            None,
            DEFAULT_DOCKER_DRAIN_GRACE_SECS,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
        metered_ms: u64,
        peak_memory_mb: Option<u64>,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        let resources = ReceiptResources::from_spec_and_duration_ms(resources_spec, metered_ms)
            .with_peak_memory_mb(peak_memory_mb);
        let cost = self
            .catalog
            .as_ref()
            .and_then(|cat| {
                cat.build_receipt_cost(DOCKER_PROVIDER_ID, &resources, None)
                    .ok()
            })
            .unwrap_or(ReceiptCost {
                billing_model: BillingModel::Local,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            });
        Receipt::new(
            sandbox_id.filter(|id| is_safe_receipt_identifier(id, false)),
            DOCKER_PROVIDER_ID,
            mode,
            operation,
            false,
            timings,
            resources,
            cost,
            outcome,
        )
    }

    fn attach_failure_receipt(
        &self,
        err: HourglassError,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
        timings: ReceiptTimings,
    ) -> HourglassError {
        if err.receipt().is_some() {
            return err;
        }
        let metered_ms = timings
            .exec_ms
            .or(timings.file_io_ms)
            .or(timings.drain_ms)
            .or(timings.teardown_ms)
            .unwrap_or(0);
        let rcpt = self.make_receipt(
            sandbox_id,
            mode,
            operation,
            resources_spec,
            metered_ms,
            None,
            timings,
            err.to_receipt_outcome(),
        );
        err.with_receipt(rcpt)
    }
}

fn is_sandbox_not_found(err: &HourglassError) -> bool {
    matches!(
        err.config_error,
        Some(ConfigErrorKind::SandboxNotFound { .. })
    )
}

fn validate_cli_workspace_path(raw_path: &str) -> Result<String, HourglassError> {
    if raw_path.is_empty() || raw_path.contains('\0') || raw_path.ends_with('/') {
        return Err(HourglassError::provider(
            DOCKER_PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        ));
    }
    let relative = if raw_path.starts_with('/') {
        raw_path.strip_prefix("/workspace/").ok_or_else(|| {
            HourglassError::provider(
                DOCKER_PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            )
        })?
    } else {
        raw_path
    };
    let mut segments = Vec::new();
    for seg in relative.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(HourglassError::provider(
                DOCKER_PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            ));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(HourglassError::provider(
            DOCKER_PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        ));
    }
    Ok(format!("/workspace/{}", segments.join("/")))
}

fn map_stateless_docker_failure(
    _failure: &DockerCommandFailure,
    step: DiagnosticStep,
) -> HourglassError {
    let code = match step {
        DiagnosticStep::FileIo => FailureCode::FileIoError,
        _ => FailureCode::InternalError,
    };
    HourglassError::provider(DOCKER_PROVIDER_ID, code, step)
}

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl SandboxProvider for StatelessCliDockerProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        self.inner.capabilities()
    }

    fn seed_known_sandbox(
        &self,
        _sandbox_id: &str,
        _mode: WorkloadMode,
        _resources: &ResourceSpec,
    ) -> bool {
        true
    }

    fn gpu_vram_hint_gb(&self) -> Option<u64> {
        self.inner.gpu_vram_hint_gb()
    }

    fn supports_request(&self, req: &CreateSandboxRequest) -> bool {
        self.inner.supports_request(req)
    }

    fn create<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 CreateSandboxRequest,
    ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxHandle>, HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.inner.create(req).await })
    }

    fn spawn_worker<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 CreateSandboxRequest,
    ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxHandle>, HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.inner.spawn_worker(req).await })
    }

    fn exec<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        sandbox_id: &'life1 str,
        req: &'life2 ExecRequest,
    ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<ExecOutput>, HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            match self.inner.exec(sandbox_id, req).await {
                Ok(env) => return Ok(env),
                Err(err) if !is_sandbox_not_found(&err) => return Err(err),
                Err(_) => {}
            }

            let (container_id, mode, resources, _, _) =
                self.resolve_stateless_target(sandbox_id, WorkloadMode::Command);
            if mode != WorkloadMode::Command {
                let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                    provider_id: DOCKER_PROVIDER_ID.to_string(),
                    mode: WorkloadMode::Command,
                });
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Exec,
                    &resources,
                    ReceiptTimings::default(),
                ));
            }

            let docker_host = self.resolve_docker_host(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources,
            )?;
            let timeout =
                Duration::from_millis(req.timeout_ms.unwrap_or(DEFAULT_DOCKER_EXEC_TIMEOUT_MS));
            let spec = DockerExecSpec {
                docker_host: docker_host.clone(),
                container_id: container_id.clone(),
                argv: req.argv.clone(),
                cwd: req.cwd.clone(),
                env: req.env.clone(),
                stdin: req.stdin.clone(),
                timeout,
            };

            let start = Instant::now();
            match self.runtime.exec_container(&spec).await {
                Ok(res) => {
                    let exec_ms = (start.elapsed().as_millis() as u64).max(res.elapsed_ms);
                    let peak_memory_mb = self
                        .runtime
                        .read_peak_memory_mb(
                            &docker_host,
                            &container_id,
                            Duration::from_millis(DEFAULT_DOCKER_INSPECT_TIMEOUT_MS),
                        )
                        .await;
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::Exec,
                        &resources,
                        exec_ms.max(1),
                        peak_memory_mb,
                        ReceiptTimings {
                            exec_ms: Some(exec_ms),
                            ..ReceiptTimings::default()
                        },
                        ReceiptOutcome::success(),
                    );
                    Ok(OutcomeEnvelope::new(res.output, receipt))
                }
                Err(failure) => {
                    let exec_ms = (start.elapsed().as_millis() as u64).max(1);
                    let err = map_stateless_docker_failure(&failure, DiagnosticStep::Exec);
                    Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::Exec,
                        &resources,
                        ReceiptTimings {
                            exec_ms: Some(exec_ms),
                            ..ReceiptTimings::default()
                        },
                    ))
                }
            }
        })
    }

    fn write_file<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        sandbox_id: &'life1 str,
        req: &'life2 FileWriteRequest,
    ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<()>, HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            match self.inner.write_file(sandbox_id, req).await {
                Ok(env) => return Ok(env),
                Err(err) if !is_sandbox_not_found(&err) => return Err(err),
                Err(_) => {}
            }

            let (container_id, mode, resources, _, _) =
                self.resolve_stateless_target(sandbox_id, WorkloadMode::Command);
            if mode != WorkloadMode::Command {
                let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                    provider_id: DOCKER_PROVIDER_ID.to_string(),
                    mode: WorkloadMode::Command,
                });
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::WriteFile,
                    &resources,
                    ReceiptTimings::default(),
                ));
            }

            let validated_path = validate_cli_workspace_path(&req.path).map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &resources,
                    ReceiptTimings::default(),
                )
            })?;
            let docker_host = self.resolve_docker_host(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources,
            )?;

            let start = Instant::now();
            match self
                .runtime
                .write_file(
                    &docker_host,
                    &container_id,
                    &validated_path,
                    &req.contents,
                    Duration::from_millis(DEFAULT_DOCKER_FILE_IO_TIMEOUT_MS),
                )
                .await
            {
                Ok(rt_ms) => {
                    let file_io_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::WriteFile,
                        &resources,
                        file_io_ms.max(1),
                        None,
                        ReceiptTimings {
                            file_io_ms: Some(file_io_ms),
                            ..ReceiptTimings::default()
                        },
                        ReceiptOutcome::success(),
                    );
                    Ok(OutcomeEnvelope::new((), receipt))
                }
                Err(failure) => {
                    let file_io_ms = (start.elapsed().as_millis() as u64).max(1);
                    let err = map_stateless_docker_failure(&failure, DiagnosticStep::FileIo);
                    Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::WriteFile,
                        &resources,
                        ReceiptTimings {
                            file_io_ms: Some(file_io_ms),
                            ..ReceiptTimings::default()
                        },
                    ))
                }
            }
        })
    }

    fn read_file<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        sandbox_id: &'life1 str,
        path: &'life2 str,
    ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<FileReadResponse>, HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            match self.inner.read_file(sandbox_id, path).await {
                Ok(env) => return Ok(env),
                Err(err) if !is_sandbox_not_found(&err) => return Err(err),
                Err(_) => {}
            }

            let (container_id, mode, resources, _, _) =
                self.resolve_stateless_target(sandbox_id, WorkloadMode::Command);
            if mode != WorkloadMode::Command {
                let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                    provider_id: DOCKER_PROVIDER_ID.to_string(),
                    mode: WorkloadMode::Command,
                });
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::ReadFile,
                    &resources,
                    ReceiptTimings::default(),
                ));
            }

            let validated_path = validate_cli_workspace_path(path).map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources,
                    ReceiptTimings::default(),
                )
            })?;
            let docker_host = self.resolve_docker_host(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &resources,
            )?;

            let start = Instant::now();
            match self
                .runtime
                .read_file(
                    &docker_host,
                    &container_id,
                    &validated_path,
                    Duration::from_millis(DEFAULT_DOCKER_FILE_IO_TIMEOUT_MS),
                )
                .await
            {
                Ok((contents, rt_ms)) => {
                    let file_io_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::ReadFile,
                        &resources,
                        file_io_ms.max(1),
                        None,
                        ReceiptTimings {
                            file_io_ms: Some(file_io_ms),
                            ..ReceiptTimings::default()
                        },
                        ReceiptOutcome::success(),
                    );
                    Ok(OutcomeEnvelope::new(
                        FileReadResponse {
                            path: validated_path,
                            contents,
                        },
                        receipt,
                    ))
                }
                Err(failure) => {
                    let file_io_ms = (start.elapsed().as_millis() as u64).max(1);
                    let err = map_stateless_docker_failure(&failure, DiagnosticStep::FileIo);
                    Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::ReadFile,
                        &resources,
                        ReceiptTimings {
                            file_io_ms: Some(file_io_ms),
                            ..ReceiptTimings::default()
                        },
                    ))
                }
            }
        })
    }

    fn status<'life0, 'life1, 'async_trait>(
        &'life0 self,
        sandbox_id: &'life1 str,
    ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxStatus>, HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            match self.inner.status(sandbox_id).await {
                Ok(env) => return Ok(env),
                Err(err) if !is_sandbox_not_found(&err) => return Err(err),
                Err(_) => {}
            }

            let (container_id, mode, resources, known_resources, _) =
                self.resolve_stateless_target(sandbox_id, WorkloadMode::Command);
            let docker_host = self.resolve_docker_host(
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Status,
                &resources,
            )?;

            match self
                .runtime
                .inspect_container(
                    &docker_host,
                    &container_id,
                    Duration::from_millis(DEFAULT_DOCKER_INSPECT_TIMEOUT_MS),
                )
                .await
            {
                Ok(inspected) => {
                    let state = if inspected.oom_killed || inspected.dead {
                        SandboxState::Failed
                    } else if inspected.running {
                        SandboxState::Running
                    } else if inspected.status == "created" {
                        SandboxState::Pending
                    } else {
                        SandboxState::Stopped
                    };
                    let failure_code = inspected.oom_killed.then_some(FailureCode::OomKilled);
                    let exit_code = (!inspected.running).then_some(inspected.exit_code);
                    let peak_memory_mb = self
                        .runtime
                        .read_peak_memory_mb(
                            &docker_host,
                            &container_id,
                            Duration::from_millis(DEFAULT_DOCKER_INSPECT_TIMEOUT_MS),
                        )
                        .await;

                    let status_out = SandboxStatus {
                        sandbox_id: sandbox_id.to_string(),
                        provider_id: DOCKER_PROVIDER_ID.to_string(),
                        mode,
                        state,
                        exit_code,
                        active_duration_ms: inspected.active_duration_ms,
                        failure_code,
                        resources: known_resources,
                        peak_memory_mb,
                    };
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        mode,
                        SandboxOperation::Status,
                        &resources,
                        0,
                        peak_memory_mb,
                        ReceiptTimings {
                            active_duration_ms: inspected.active_duration_ms,
                            ..ReceiptTimings::default()
                        },
                        ReceiptOutcome::success(),
                    );
                    Ok(OutcomeEnvelope::new(status_out, receipt))
                }
                Err(failure) => {
                    let err = map_stateless_docker_failure(&failure, DiagnosticStep::Status);
                    Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        mode,
                        SandboxOperation::Status,
                        &resources,
                        ReceiptTimings::default(),
                    ))
                }
            }
        })
    }

    fn drain<'life0, 'life1, 'async_trait>(
        &'life0 self,
        sandbox_id: &'life1 str,
    ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxStatus>, HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            match self.inner.drain(sandbox_id).await {
                Ok(env) => return Ok(env),
                Err(err) if !is_sandbox_not_found(&err) => return Err(err),
                Err(_) => {}
            }

            let (container_id, mode, resources, known_resources, drain_grace_secs) =
                self.resolve_stateless_target(sandbox_id, WorkloadMode::Worker);
            if mode != WorkloadMode::Worker {
                let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                    provider_id: DOCKER_PROVIDER_ID.to_string(),
                    mode: WorkloadMode::Worker,
                });
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Drain,
                    &resources,
                    ReceiptTimings::default(),
                ));
            }

            let docker_host = self.resolve_docker_host(
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources,
            )?;
            let peak_memory_mb = self
                .runtime
                .read_peak_memory_mb(
                    &docker_host,
                    &container_id,
                    Duration::from_millis(DEFAULT_DOCKER_INSPECT_TIMEOUT_MS),
                )
                .await;
            let timeout = Duration::from_secs(drain_grace_secs.saturating_add(10));
            let start = Instant::now();
            match self
                .runtime
                .stop_container(&docker_host, &container_id, drain_grace_secs, timeout)
                .await
            {
                Ok((state, rt_ms)) => {
                    let drain_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
                    let status_out = SandboxStatus {
                        sandbox_id: sandbox_id.to_string(),
                        provider_id: DOCKER_PROVIDER_ID.to_string(),
                        mode: WorkloadMode::Worker,
                        state,
                        exit_code: None,
                        active_duration_ms: None,
                        failure_code: None,
                        resources: known_resources,
                        peak_memory_mb,
                    };
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Worker,
                        SandboxOperation::Drain,
                        &resources,
                        drain_ms.max(1),
                        peak_memory_mb,
                        ReceiptTimings {
                            drain_ms: Some(drain_ms),
                            ..ReceiptTimings::default()
                        },
                        ReceiptOutcome::success(),
                    );
                    Ok(OutcomeEnvelope::new(status_out, receipt))
                }
                Err(failure) => {
                    let drain_ms = (start.elapsed().as_millis() as u64).max(1);
                    let err = map_stateless_docker_failure(&failure, DiagnosticStep::Drain);
                    Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Worker,
                        SandboxOperation::Drain,
                        &resources,
                        ReceiptTimings {
                            drain_ms: Some(drain_ms),
                            ..ReceiptTimings::default()
                        },
                    ))
                }
            }
        })
    }

    fn destroy<'life0, 'life1, 'async_trait>(
        &'life0 self,
        sandbox_id: &'life1 str,
    ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<()>, HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            match self.inner.destroy(sandbox_id).await {
                Ok(env) => return Ok(env),
                Err(err) if !is_sandbox_not_found(&err) => return Err(err),
                Err(_) => {}
            }

            let (container_id, mode, resources, _, _) =
                self.resolve_stateless_target(sandbox_id, WorkloadMode::Command);
            let docker_host = self.resolve_docker_host(
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                &resources,
            )?;
            let peak_memory_mb = self
                .runtime
                .read_peak_memory_mb(
                    &docker_host,
                    &container_id,
                    Duration::from_millis(DEFAULT_DOCKER_INSPECT_TIMEOUT_MS),
                )
                .await;
            let start = Instant::now();
            match self
                .runtime
                .remove_container(
                    &docker_host,
                    &container_id,
                    Duration::from_millis(DEFAULT_DOCKER_TEARDOWN_TIMEOUT_MS),
                )
                .await
            {
                Ok(rt_ms) => {
                    let teardown_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        mode,
                        SandboxOperation::Destroy,
                        &resources,
                        teardown_ms.max(1),
                        peak_memory_mb,
                        ReceiptTimings {
                            teardown_ms: Some(teardown_ms),
                            ..ReceiptTimings::default()
                        },
                        ReceiptOutcome::success(),
                    );
                    Ok(OutcomeEnvelope::new((), receipt))
                }
                Err(failure) => {
                    let teardown_ms = (start.elapsed().as_millis() as u64).max(1);
                    let err = map_stateless_docker_failure(&failure, DiagnosticStep::Teardown);
                    Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        mode,
                        SandboxOperation::Destroy,
                        &resources,
                        ReceiptTimings {
                            teardown_ms: Some(teardown_ms),
                            ..ReceiptTimings::default()
                        },
                    ))
                }
            }
        })
    }
}

/// Builds enabled + explicitly requested providers from `HourglassConfig` and `PricingCatalog`.
pub fn build_cli_providers(
    config: &HourglassConfig,
    catalog: &PricingCatalog,
    explicit_provider_ids: &[String],
    state_store: Option<CliSandboxStateStore>,
) -> Result<Vec<Arc<dyn SandboxProvider>>, HourglassError> {
    config.validate()?;

    let mut effective_cfg = config.clone();
    for id in explicit_provider_ids {
        match id.as_str() {
            "docker" => effective_cfg.providers.docker.enabled = true,
            "fly" => effective_cfg.providers.fly.enabled = true,
            "e2b" => effective_cfg.providers.e2b.enabled = true,
            "cloudflare" => effective_cfg.providers.cloudflare.enabled = true,
            "modal" => effective_cfg.providers.modal.enabled = true,
            "modal_windows" => effective_cfg.providers.modal_windows.enabled = true,
            "daytona" => effective_cfg.providers.daytona.enabled = true,
            "blaxel" => effective_cfg.providers.blaxel.enabled = true,
            "tensorlake" => effective_cfg.providers.tensorlake.enabled = true,
            "boat" => effective_cfg.providers.boat.enabled = true,
            "namespace" => effective_cfg.providers.namespace.enabled = true,
            "smolmachines" => effective_cfg.providers.smolmachines.enabled = true,
            "namespace_windows" => effective_cfg.providers.namespace_windows.enabled = true,
            "daytona_windows" => effective_cfg.providers.daytona_windows.enabled = true,
            other => {
                return Err(HourglassError::config(ConfigErrorKind::UnknownProvider {
                    provider_id: other.to_string(),
                }));
            }
        }
    }

    let creds: Arc<dyn CredentialSource> = Arc::new(EnvConfigCredentialSource::from_config(
        effective_cfg.clone(),
    )?);
    let mut providers: Vec<Arc<dyn SandboxProvider>> = Vec::new();

    if effective_cfg.providers.docker.enabled {
        providers.push(Arc::new(
            StatelessCliDockerProvider::new(Arc::clone(&creds), Some(catalog.clone()), state_store)
                .with_docker_config(&effective_cfg.providers.docker),
        ));
    }
    if effective_cfg.providers.fly.enabled {
        providers.push(Arc::new(
            FlyProvider::new(Arc::clone(&creds), effective_cfg.providers.fly.clone())
                .with_pricing_catalog(catalog.clone()),
        ));
    }
    if effective_cfg.providers.e2b.enabled {
        providers.push(Arc::new(E2bProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.e2b.clone(),
            Some(catalog.clone()),
        )));
    }
    if effective_cfg.providers.cloudflare.enabled {
        providers.push(Arc::new(
            CloudflareProvider::new(Arc::clone(&creds)).with_pricing_catalog(catalog.clone()),
        ));
    }
    if effective_cfg.providers.modal.enabled {
        providers.push(Arc::new(
            ModalProvider::new(Arc::clone(&creds)).with_pricing_catalog(catalog.clone()),
        ));
    }
    if effective_cfg.providers.modal_windows.enabled {
        providers.push(Arc::new(
            ModalProvider::new_windows(Arc::clone(&creds)).with_pricing_catalog(catalog.clone()),
        ));
    }
    if effective_cfg.providers.daytona.enabled {
        providers.push(Arc::new(DaytonaProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.daytona.clone(),
            Some(catalog.clone()),
        )));
    }
    if effective_cfg.providers.blaxel.enabled {
        providers.push(Arc::new(BlaxelProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.blaxel.clone(),
            Some(catalog.clone()),
        )));
    }
    if effective_cfg.providers.tensorlake.enabled {
        providers.push(Arc::new(TensorlakeProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.tensorlake.clone(),
            Some(catalog.clone()),
        )));
    }
    if effective_cfg.providers.boat.enabled {
        providers.push(Arc::new(BoatProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.boat.clone(),
            Some(catalog.clone()),
        )));
    }
    if effective_cfg.providers.namespace.enabled {
        providers.push(Arc::new(NamespaceProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.namespace.clone(),
            Some(catalog.clone()),
        )));
    }
    if effective_cfg.providers.smolmachines.enabled {
        providers.push(Arc::new(SmolMachinesProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.smolmachines.clone(),
            Some(catalog.clone()),
        )));
    }
    if effective_cfg.providers.namespace_windows.enabled {
        providers.push(Arc::new(NamespaceWindowsProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.namespace_windows.clone(),
            Some(catalog.clone()),
        )));
    }
    if effective_cfg.providers.daytona_windows.enabled {
        providers.push(Arc::new(DaytonaWindowsProvider::with_config(
            Arc::clone(&creds),
            effective_cfg.providers.daytona_windows.clone(),
            Some(catalog.clone()),
        )));
    }

    Ok(providers)
}

fn is_cleanup_action(action: &SandboxSubcommand) -> bool {
    matches!(
        action,
        SandboxSubcommand::Destroy(_) | SandboxSubcommand::Drain(_)
    )
}

struct DeferredInitErrorSink {
    err: HourglassError,
}

impl ReceiptSink for DeferredInitErrorSink {
    fn emit<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _receipt: &'life1 Receipt,
    ) -> BoxFut<'async_trait, Result<(), HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let err = self.err.clone();
        Box::pin(async move { Err(err) })
    }
}

/// Resolves the [`ReceiptSink`] and optional [`CliSandboxStateStore`] for an imperative CLI call.
pub fn build_cli_sink_and_state_store(
    config: &HourglassConfig,
    ledger_override: Option<&str>,
) -> Result<(Arc<dyn ReceiptSink>, Option<CliSandboxStateStore>), HourglassError> {
    build_cli_sink_and_state_store_for_action(config, ledger_override, false)
}

fn build_cli_sink_and_state_store_for_action(
    config: &HourglassConfig,
    ledger_override: Option<&str>,
    defer_sink_open_errors: bool,
) -> Result<(Arc<dyn ReceiptSink>, Option<CliSandboxStateStore>), HourglassError> {
    if let Some(ledger_str) = ledger_override {
        let ledger_path = Path::new(ledger_str);
        let store = CliSandboxStateStore::from_ledger_and_jsonl_path(ledger_path, None);
        let sink: Arc<dyn ReceiptSink> = match LocalLedgerSink::open(ledger_path) {
            Ok(ledger) => Arc::new(ledger),
            Err(err) if defer_sink_open_errors => Arc::new(DeferredInitErrorSink { err }),
            Err(err) => return Err(err),
        };
        return Ok((sink, store));
    }

    let store = if config.telemetry.sink == TelemetrySinkKind::LocalLedger {
        CliSandboxStateStore::from_ledger_and_jsonl_path(
            &config.telemetry.ledger_path,
            config.telemetry.jsonl_path.as_deref(),
        )
    } else {
        None
    };
    let configured_sink: Arc<dyn ReceiptSink> = match sink_from_config(&config.telemetry) {
        Ok(sink) => sink,
        Err(err) if defer_sink_open_errors => Arc::new(DeferredInitErrorSink { err }),
        Err(err) => return Err(err),
    };
    Ok((configured_sink, store))
}

#[derive(Default)]
struct DeferredCliReceiptSink {
    inner: std::sync::Mutex<(Vec<Receipt>, bool)>,
}

impl DeferredCliReceiptSink {
    fn seal_and_take_all(&self) -> Vec<Receipt> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = true;
        std::mem::take(&mut guard.0)
    }

    fn reopen_for_rollback(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = false;
    }
}

impl ReceiptSink for DeferredCliReceiptSink {
    fn emit<'life0, 'life1, 'async_trait>(
        &'life0 self,
        receipt: &'life1 Receipt,
    ) -> BoxFut<'async_trait, Result<(), HourglassError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let cloned = receipt.clone();
        Box::pin(async move {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.1 {
                return Err(HourglassError::telemetry(FailureCode::InternalError));
            }
            guard.0.push(cloned);
            Ok(())
        })
    }
}

/// Executes an imperative `hourglass sandbox <subcommand>` against production providers.
pub async fn run_sandbox_command(
    args: &SandboxCommandArgs,
    config: &HourglassConfig,
    catalog: &PricingCatalog,
) -> Result<String, HourglassError> {
    let is_cleanup = is_cleanup_action(&args.action);
    let explicit_provider = explicit_provider_from_action(&args.action);
    let (real_sink, state_store) =
        build_cli_sink_and_state_store_for_action(config, args.ledger.as_deref(), is_cleanup)?;
    let mut explicit_slice: Vec<String> = explicit_provider.into_iter().collect();
    if let (Some(store), Some(target_id)) =
        (&state_store, target_sandbox_id_from_action(&args.action))
    {
        match store.get_checked(target_id) {
            Ok(Some(persisted)) => {
                if !explicit_slice.contains(&persisted.provider_id) {
                    explicit_slice.push(persisted.provider_id);
                }
            }
            Ok(None) => {}
            Err(err) if !is_cleanup => return Err(err),
            Err(_) => {}
        }
    }
    let providers = build_cli_providers(config, catalog, &explicit_slice, state_store.clone())?;
    let deferred_sink = Arc::new(DeferredCliReceiptSink::default());
    let router_sink: Arc<dyn ReceiptSink> = Arc::clone(&deferred_sink) as Arc<dyn ReceiptSink>;
    let signer = ReceiptSigner::from_telemetry_config(&config.telemetry)?.map(Arc::new);

    let router = SandboxRouter::builder()
        .providers(providers)
        .receipt_sink(router_sink)
        .optional_receipt_signer(signer)
        .pricing_catalog(catalog.clone())
        .default_strategy(config.default_strategy.clone())
        .build();

    run_sandbox_with_router_inner(
        args,
        &router,
        state_store.as_ref(),
        Some((&deferred_sink, &real_sink)),
    )
    .await
}

/// Converts CLI `hourglass sandbox create` flags into a core [`CreateSandboxRequest`].
pub fn build_create_sandbox_request_from_args(
    create_args: &SandboxCreateArgs,
) -> Result<CreateSandboxRequest, HourglassError> {
    let mode = WorkloadMode::from(create_args.mode);
    let mut req = match mode {
        WorkloadMode::Command => CreateSandboxRequest::command(&create_args.image),
        WorkloadMode::Worker => {
            CreateSandboxRequest::worker(&create_args.image, create_args.entrypoint.clone())
        }
    };
    if mode == WorkloadMode::Command && !create_args.entrypoint.is_empty() {
        req.entrypoint = create_args.entrypoint.clone();
    }
    req.env = parse_secret_env_pairs(&create_args.env_vars)?;
    req.egress = if !create_args.egress_allowlist.is_empty() {
        EgressPolicy::Allowlist(create_args.egress_allowlist.clone())
    } else {
        match create_args.egress {
            CliEgressMode::None => EgressPolicy::None,
            CliEgressMode::Full => EgressPolicy::Full,
        }
    };
    let requested_gpu = parse_cli_gpu_flags(create_args.gpu.as_deref(), create_args.min_vram_gb)?;
    req.resources = ResourceSpec {
        vcpu: create_args.vcpu,
        memory_mb: create_args.memory_mb,
        disk_mb: None,
        gpu: requested_gpu,
    };
    req.ttl_secs = create_args.ttl_secs;
    if let Some(grace) = create_args.drain_grace_secs {
        req.drain_grace_secs = Some(grace);
    }
    req.capabilities.min_isolation_tier = create_args.min_isolation.map(Into::into);
    req.capabilities.os_environment = create_args.os.map(Into::into);
    Ok(req)
}

/// Parses `--env KEY=VALUE` pairs into a write-only [`SecretEnvMap`].
pub fn parse_cli_secret_env_pairs(pairs: &[String]) -> Result<SecretEnvMap, HourglassError> {
    parse_secret_env_pairs(pairs)
}

/// Executes an imperative `hourglass sandbox <subcommand>` against an assembled [`SandboxRouter`].
pub async fn run_sandbox_with_router(
    args: &SandboxCommandArgs,
    router: &SandboxRouter,
    state_store: Option<&CliSandboxStateStore>,
) -> Result<String, HourglassError> {
    run_sandbox_with_router_inner(args, router, state_store, None).await
}

async fn run_sandbox_with_router_inner(
    args: &SandboxCommandArgs,
    router: &SandboxRouter,
    state_store: Option<&CliSandboxStateStore>,
    deferred_sink: Option<(&DeferredCliReceiptSink, &Arc<dyn ReceiptSink>)>,
) -> Result<String, HourglassError> {
    // Phase 1: Acquire per-sandbox lock ONLY to load and hydrate state, then release immediately
    // before awaiting network operations so a long-running `exec` never blocks `destroy`/`status`.
    // Cleanup operations (`destroy`, `drain`) never gate provider teardown on pending outbox
    // delivery or local state-store read failures so GPU sandboxes are never left accruing charges.
    let is_cleanup = is_cleanup_action(&args.action);
    let mut preflight_cleanup_store_err: Option<HourglassError> = None;
    let target_id_opt = target_sandbox_id_from_action(&args.action).map(str::to_string);
    let baseline_record = if let Some(store) = state_store {
        if !is_cleanup {
            if let Some((_, real_sink)) = deferred_sink {
                if !store.pending_receipts_checked()?.is_empty() {
                    flush_store_outbox(store, real_sink).await?;
                }
            }
        }
        let load_res = async {
            let _load_lock = match target_id_opt.as_deref() {
                Some(target_id) => store.lock_sandbox(target_id).await?,
                None => None,
            };
            store.load_all_checked()
        }
        .await;
        match load_res {
            Ok(all) => {
                let allow_cleanup_only = matches!(
                    args.action,
                    SandboxSubcommand::Destroy(_)
                        | SandboxSubcommand::Drain(_)
                        | SandboxSubcommand::Status(_)
                );
                let baseline = target_id_opt.as_deref().and_then(|id| all.get(id)).cloned();
                for rec in all.into_values() {
                    if rec.cleanup_only && !allow_cleanup_only {
                        continue;
                    }
                    if rec.provider_id == "fly" {
                        if let Some(ref fly_target) = rec.fly_target {
                            hourglass_core::adapters::fly::stage_fly_hydration_target(
                                &rec.sandbox_id,
                                fly_target.clone(),
                                rec.drain_grace_secs,
                                rec.cleanup_only,
                            );
                        }
                    }
                    let sid = rec.sandbox_id.clone();
                    let gpu_rt = rec.gpu_runtime;
                    router.register_sandbox_with_resources(
                        rec.sandbox_id,
                        rec.provider_id,
                        rec.mode,
                        rec.resources,
                    );
                    if let Some(state) = gpu_rt {
                        router.seed_sandbox_gpu_runtime_state(&sid, state);
                    }
                }
                baseline
            }
            Err(err) if is_cleanup => {
                preflight_cleanup_store_err = Some(err);
                None
            }
            Err(err) => return Err(err),
        }
    } else {
        None
    };

    let fallback_explicit = match router.default_strategy() {
        RoutingStrategySpec::Explicit { provider } => Some(provider.clone()),
        _ => None,
    };

    match &args.action {
        SandboxSubcommand::Create(create_args) => {
            let mode = WorkloadMode::from(create_args.mode);
            let mut req = match mode {
                WorkloadMode::Command => CreateSandboxRequest::command(&create_args.image),
                WorkloadMode::Worker => {
                    CreateSandboxRequest::worker(&create_args.image, create_args.entrypoint.clone())
                }
            };
            if mode == WorkloadMode::Command && !create_args.entrypoint.is_empty() {
                req.entrypoint = create_args.entrypoint.clone();
            }
            req.env = parse_secret_env_pairs(&create_args.env_vars)?;
            req.egress = if !create_args.egress_allowlist.is_empty() {
                EgressPolicy::Allowlist(create_args.egress_allowlist.clone())
            } else {
                match create_args.egress {
                    CliEgressMode::None => EgressPolicy::None,
                    CliEgressMode::Full => EgressPolicy::Full,
                }
            };
            let requested_gpu =
                parse_cli_gpu_flags(create_args.gpu.as_deref(), create_args.min_vram_gb)?;
            req.resources = ResourceSpec {
                vcpu: create_args.vcpu,
                memory_mb: create_args.memory_mb,
                disk_mb: None,
                gpu: requested_gpu,
            };
            req.ttl_secs = create_args.ttl_secs;
            if let Some(grace) = create_args.drain_grace_secs {
                req.drain_grace_secs = Some(grace);
            }
            req.capabilities.min_isolation_tier = create_args.min_isolation.map(Into::into);
            req.capabilities.os_environment = create_args.os.map(Into::into);

            let strategy_override =
                create_args
                    .provider
                    .as_ref()
                    .map(|p| RoutingStrategySpec::Explicit {
                        provider: p.trim().to_string(),
                    });

            let envelope_res = match mode {
                WorkloadMode::Command => router.create(&req, strategy_override.as_ref()).await,
                WorkloadMode::Worker => router.spawn_worker(&req, strategy_override.as_ref()).await,
            };
            let envelope = match envelope_res {
                Ok(env) => env,
                Err(mut err) => {
                    if let Err(rec_err) = persist_create_records_and_flush(
                        state_store,
                        router,
                        &req,
                        None,
                        Some(&err),
                        deferred_sink,
                    )
                    .await
                    {
                        if err
                            .receipt()
                            .and_then(|r| r.sandbox_id.as_deref())
                            .is_none()
                        {
                            if let Some(rec_rcpt) = rec_err.receipt().cloned() {
                                if rec_rcpt.sandbox_id.is_some() {
                                    err.provider_id = rec_err.provider_id.or(err.provider_id);
                                    err = err.with_receipt(rec_rcpt);
                                }
                            }
                        }
                    }
                    return Err(err);
                }
            };

            persist_create_records_and_flush(
                state_store,
                router,
                &req,
                Some(&envelope),
                None,
                deferred_sink,
            )
            .await?;

            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Exec(exec_args) => {
            let mut req = ExecRequest::new(exec_args.argv.clone());
            req.cwd = exec_args.cwd.clone();
            req.env = parse_secret_env_pairs(&exec_args.env_vars)?;
            req.timeout_ms = exec_args.timeout_ms;

            let target_provider = if baseline_record.as_ref().is_some_and(|r| r.cleanup_only) {
                None
            } else {
                resolve_target_provider(
                    router,
                    &exec_args.sandbox_id,
                    exec_args.provider.as_deref(),
                    fallback_explicit.as_deref(),
                    false,
                )
            };
            let mut envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .exec_on(&provider_id, &exec_args.sandbox_id, &req)
                        .await
                }
                None => router.exec(&exec_args.sandbox_id, &req).await,
            };
            let reconcile_res = reconcile_and_persist_cli_op(
                state_store,
                router,
                &exec_args.sandbox_id,
                baseline_record.as_ref(),
                false,
                false,
                false,
                reconcile_target(&mut envelope),
                deferred_sink,
            )
            .await;
            let envelope = envelope?;
            reconcile_res?;
            let cli_env = envelope.map(CliExecOutputData::from);
            format_outcome_envelope(&cli_env, args.format)
        }
        SandboxSubcommand::WriteFile(write_args) => {
            let contents = match (&write_args.contents, &write_args.input) {
                (Some(text), None) => text.as_bytes().to_vec(),
                (None, Some(path)) => fs::read(path)
                    .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?,
                (None, None) => Vec::new(),
                (Some(_), Some(_)) => {
                    return Err(HourglassError::routing(
                        FailureCode::InternalError,
                        DiagnosticStep::Config,
                    ));
                }
            };
            let bytes_written = contents.len();
            let req = FileWriteRequest {
                path: write_args.path.clone(),
                contents,
            };

            let target_provider = if baseline_record.as_ref().is_some_and(|r| r.cleanup_only) {
                None
            } else {
                resolve_target_provider(
                    router,
                    &write_args.sandbox_id,
                    write_args.provider.as_deref(),
                    fallback_explicit.as_deref(),
                    false,
                )
            };
            let mut envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .write_file_on(&provider_id, &write_args.sandbox_id, &req)
                        .await
                }
                None => router.write_file(&write_args.sandbox_id, &req).await,
            };
            let reconcile_res = reconcile_and_persist_cli_op(
                state_store,
                router,
                &write_args.sandbox_id,
                baseline_record.as_ref(),
                false,
                false,
                false,
                reconcile_target(&mut envelope),
                deferred_sink,
            )
            .await;
            let envelope = envelope?;
            reconcile_res?;
            let cli_env = envelope.map(|()| CliFileWriteAck {
                path: write_args.path.clone(),
                bytes_written,
            });
            format_outcome_envelope(&cli_env, args.format)
        }
        SandboxSubcommand::ReadFile(read_args) => {
            let target_provider = if baseline_record.as_ref().is_some_and(|r| r.cleanup_only) {
                None
            } else {
                resolve_target_provider(
                    router,
                    &read_args.sandbox_id,
                    read_args.provider.as_deref(),
                    fallback_explicit.as_deref(),
                    false,
                )
            };
            let mut envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .read_file_on(&provider_id, &read_args.sandbox_id, &read_args.path)
                        .await
                }
                None => {
                    router
                        .read_file(&read_args.sandbox_id, &read_args.path)
                        .await
                }
            };
            let reconcile_res = reconcile_and_persist_cli_op(
                state_store,
                router,
                &read_args.sandbox_id,
                baseline_record.as_ref(),
                false,
                false,
                false,
                reconcile_target(&mut envelope),
                deferred_sink,
            )
            .await;
            let envelope = envelope?;
            reconcile_res?;
            if let Some(host_out) = &read_args.output {
                if let Some(parent) = host_out.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)
                            .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?;
                    }
                }
                fs::write(host_out, &envelope.data.contents)
                    .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?;
            }
            let cli_env = envelope.map(CliFileReadData::from);
            format_outcome_envelope(&cli_env, args.format)
        }
        SandboxSubcommand::Status(target_args) => {
            let target_provider = resolve_target_provider(
                router,
                &target_args.sandbox_id,
                target_args.provider.as_deref(),
                fallback_explicit.as_deref(),
                true,
            );
            let mut envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .status_on(&provider_id, &target_args.sandbox_id)
                        .await
                }
                None => router.status(&target_args.sandbox_id).await,
            };
            let observed_running = envelope
                .as_ref()
                .is_ok_and(|env| env.data.state == SandboxState::Running);
            let reconcile_res = reconcile_and_persist_cli_op(
                state_store,
                router,
                &target_args.sandbox_id,
                baseline_record.as_ref(),
                false,
                true,
                observed_running,
                reconcile_target(&mut envelope),
                deferred_sink,
            )
            .await;
            let envelope = envelope?;
            reconcile_res?;
            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Drain(target_args) => {
            let target_provider = resolve_target_provider(
                router,
                &target_args.sandbox_id,
                target_args.provider.as_deref(),
                fallback_explicit.as_deref(),
                true,
            );
            let mut envelope = match target_provider {
                Some(provider_id) => router.drain_on(&provider_id, &target_args.sandbox_id).await,
                None => router.drain(&target_args.sandbox_id).await,
            };
            let reconcile_res = reconcile_and_persist_cli_op(
                state_store,
                router,
                &target_args.sandbox_id,
                baseline_record.as_ref(),
                false,
                true,
                false,
                reconcile_target(&mut envelope),
                deferred_sink,
            )
            .await;
            if let (Err(op_err), Some(store_err)) = (&envelope, &preflight_cleanup_store_err) {
                if op_err.diagnostic_step() == DiagnosticStep::RouteSelect {
                    return Err(store_err.clone());
                }
            }
            let envelope = envelope?;
            reconcile_res?;
            if let Some(store_err) = preflight_cleanup_store_err {
                return Err(store_err);
            }
            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Destroy(target_args) => {
            let target_provider = resolve_target_provider(
                router,
                &target_args.sandbox_id,
                target_args.provider.as_deref(),
                fallback_explicit.as_deref(),
                true,
            );
            let mut envelope = match target_provider {
                Some(provider_id) => {
                    if baseline_record.is_none() && provider_id == "fly" {
                        if let Some(provider) = router.provider(&provider_id) {
                            let _ = provider.seed_known_sandbox(
                                &target_args.sandbox_id,
                                WorkloadMode::Command,
                                &ResourceSpec::default(),
                            );
                        }
                    }
                    router
                        .destroy_on(&provider_id, &target_args.sandbox_id)
                        .await
                }
                None => router.destroy(&target_args.sandbox_id).await,
            };
            let destroy_ok = envelope.is_ok();
            let reconcile_res = reconcile_and_persist_cli_op(
                state_store,
                router,
                &target_args.sandbox_id,
                baseline_record.as_ref(),
                destroy_ok,
                false,
                false,
                reconcile_target(&mut envelope),
                deferred_sink,
            )
            .await;
            if let (Err(op_err), Some(store_err)) = (&envelope, &preflight_cleanup_store_err) {
                if op_err.diagnostic_step() == DiagnosticStep::RouteSelect {
                    return Err(store_err.clone());
                }
            }
            let envelope = envelope?;
            reconcile_res?;
            if let Some(store_err) = preflight_cleanup_store_err {
                return Err(store_err);
            }
            let cli_env = envelope.map(|()| CliDestroyAck {
                sandbox_id: target_args.sandbox_id.clone(),
                destroyed: true,
            });
            format_outcome_envelope(&cli_env, args.format)
        }
    }
}

enum ReconcileReceiptTarget<'a> {
    Ok(&'a mut Receipt),
    Err(&'a mut HourglassError),
}

impl ReconcileReceiptTarget<'_> {
    fn apply(
        &mut self,
        catalog: Option<&PricingCatalog>,
        spec_override: Option<&ResourceSpec>,
        duration_us: u64,
    ) {
        match self {
            Self::Ok(rcpt) => {
                apply_reconciled_duration_us(rcpt, catalog, spec_override, duration_us);
            }
            Self::Err(err) => {
                if let Some(mut rcpt) = err.receipt().cloned() {
                    apply_reconciled_duration_us(&mut rcpt, catalog, spec_override, duration_us);
                    **err = err.clone().with_receipt(rcpt);
                }
            }
        }
    }

    fn subtract_prefix(
        &mut self,
        catalog: Option<&PricingCatalog>,
        prior_spec: &ResourceSpec,
        post_spec: Option<&ResourceSpec>,
        overlap_us: u64,
        remaining_us: u64,
    ) {
        match self {
            Self::Ok(rcpt) => {
                subtract_settled_prefix_us(
                    rcpt,
                    catalog,
                    prior_spec,
                    post_spec,
                    overlap_us,
                    remaining_us,
                );
            }
            Self::Err(err) => {
                if let Some(mut rcpt) = err.receipt().cloned() {
                    subtract_settled_prefix_us(
                        &mut rcpt,
                        catalog,
                        prior_spec,
                        post_spec,
                        overlap_us,
                        remaining_us,
                    );
                    **err = err.clone().with_receipt(rcpt);
                }
            }
        }
    }
}

fn reconcile_target<T>(
    envelope: &mut Result<OutcomeEnvelope<T>, HourglassError>,
) -> ReconcileReceiptTarget<'_> {
    match envelope {
        Ok(env) => ReconcileReceiptTarget::Ok(&mut env.receipt),
        Err(err) => ReconcileReceiptTarget::Err(err),
    }
}

async fn flush_outbox_slice(
    store: Option<&CliSandboxStateStore>,
    real_sink: &Arc<dyn ReceiptSink>,
    receipts: &[Receipt],
) -> Result<(), HourglassError> {
    if receipts.is_empty() {
        return Ok(());
    }
    let mut flushed_ids = Vec::with_capacity(receipts.len());
    let mut first_err: Option<HourglassError> = None;
    for rcpt in receipts {
        match real_sink.emit(rcpt).await {
            Ok(()) => {
                flushed_ids.push(rcpt.receipt_id.clone());
            }
            Err(err) => {
                first_err = Some(err);
                break;
            }
        }
    }
    if let Some(st) = store {
        if !flushed_ids.is_empty() {
            st.ack_flushed_receipts(&flushed_ids)?;
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn flush_store_outbox(
    store: &CliSandboxStateStore,
    real_sink: &Arc<dyn ReceiptSink>,
) -> Result<(), HourglassError> {
    let _delivery_lock = store.lock_outbox_delivery().await?;
    let pending = store.pending_receipts_checked()?;
    if pending.is_empty() {
        return Ok(());
    }
    flush_outbox_slice(Some(store), real_sink, &pending).await
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_and_persist_cli_op(
    state_store: Option<&CliSandboxStateStore>,
    router: &SandboxRouter,
    sandbox_id: &str,
    baseline: Option<&PersistedSandboxRecord>,
    is_destroy_success: bool,
    authoritative_status_or_drain: bool,
    observed_running_status: bool,
    mut outcome_receipt: ReconcileReceiptTarget<'_>,
    deferred_sink: Option<(&DeferredCliReceiptSink, &Arc<dyn ReceiptSink>)>,
) -> Result<(), HourglassError> {
    let mut deferred_receipts = deferred_sink
        .as_ref()
        .map(|(d, _)| d.seal_and_take_all())
        .unwrap_or_default();
    let direct_telemetry_failed = matches!(
        &outcome_receipt,
        ReconcileReceiptTarget::Err(e) if e.diagnostic_step() == DiagnosticStep::Telemetry
    );

    if let Some(store) = state_store {
        let store_res: Result<Vec<Receipt>, HourglassError> = async {
            let _reconcile_lock = store.lock_sandbox(sandbox_id).await?;
            let live = store.get_checked(sandbox_id)?;
            let local_res = router.sandbox_resources(sandbox_id);
            let local_rt = router.sandbox_gpu_runtime_state(sandbox_id).or_else(|| {
                let pid = baseline
                    .map(|b| b.provider_id.as_str())
                    .or_else(|| live.as_ref().map(|l| l.provider_id.as_str()))?;
                router.provider(pid)?.current_gpu_runtime_state(sandbox_id)
            });
            let mut mutation = StoreMutation::None;

            if live.as_ref() == baseline {
                // Uncontended path: no concurrent CLI invocation mutated `sandbox_id`.
                if is_destroy_success {
                    mutation = StoreMutation::Remove(sandbox_id.to_string());
                } else if let Some(mut rec) = live {
                    let mut dirty = false;
                    if let Some(latest) = local_res {
                        if rec.resources != latest {
                            rec.resources = latest;
                            dirty = true;
                        }
                    }
                    if let Some(latest_rt) = local_rt {
                        if rec.gpu_runtime != Some(latest_rt) {
                            rec.gpu_runtime = Some(latest_rt);
                            dirty = true;
                        }
                    }
                    if rec.provider_id == "fly" {
                        if let Some(latest_ft) =
                            hourglass_core::adapters::fly::lookup_fly_persisted_target(sandbox_id)
                        {
                            let machine_cleared = rec.provider_instance_id.is_some()
                                && latest_ft.machine_id.is_none();
                            if rec.fly_target.as_ref() != Some(&latest_ft) {
                                rec.fly_target = Some(latest_ft);
                                dirty = true;
                            }
                            if machine_cleared {
                                rec.provider_instance_id = None;
                                rec.cleanup_only = true;
                                dirty = true;
                            }
                        }
                    }
                    if dirty {
                        mutation = StoreMutation::Upsert(Box::new(rec));
                    }
                }
            } else if baseline.is_some() && live.is_none() {
                // Concurrent `destroy` completed while this operation was in flight: suppress post-destroy
                // runtime charges and leave `cli_sandboxes.json` deleted.
                outcome_receipt.apply(router.pricing_catalog(), None, 0);
                for rcpt in &mut deferred_receipts {
                    if rcpt.sandbox_id.as_deref() == Some(sandbox_id) {
                        apply_reconciled_duration_us(rcpt, router.pricing_catalog(), None, 0);
                    }
                }
            } else if let Some(mut live_rec) = live {
                let base_rt = baseline.and_then(|b| b.gpu_runtime);
                match (base_rt, live_rec.gpu_runtime, local_rt) {
                    (Some(b_rt), Some(lv_rt), Some(loc_rt)) => {
                        if !lv_rt.active || lv_rt.destroyed || lv_rt.generation != b_rt.generation {
                            let settled_carry = if !lv_rt.active
                                && !lv_rt.destroyed
                                && lv_rt.generation == b_rt.generation
                                && lv_rt.unbilled_carry_us > 0
                            {
                                loc_rt
                                    .settled_runtime_us
                                    .saturating_sub(lv_rt.settled_runtime_us)
                                    .min(lv_rt.unbilled_carry_us)
                            } else {
                                0
                            };
                            outcome_receipt.apply(
                                router.pricing_catalog(),
                                Some(&live_rec.resources),
                                settled_carry,
                            );
                            for rcpt in &mut deferred_receipts {
                                if rcpt.sandbox_id.as_deref() == Some(sandbox_id) {
                                    apply_reconciled_duration_us(
                                        rcpt,
                                        router.pricing_catalog(),
                                        Some(&live_rec.resources),
                                        settled_carry,
                                    );
                                }
                            }
                            if is_destroy_success {
                                mutation = StoreMutation::Remove(sandbox_id.to_string());
                            } else if observed_running_status
                                && !lv_rt.destroyed
                                && lv_rt.generation == b_rt.generation
                                && loc_rt.active
                            {
                                live_rec.gpu_runtime = Some(GpuRuntimeStateSnapshot {
                                    created_at_epoch_us: loc_rt.created_at_epoch_us,
                                    settled_runtime_us: lv_rt
                                        .settled_runtime_us
                                        .saturating_add(settled_carry),
                                    unbilled_carry_us: 0,
                                    ttl_secs: lv_rt.ttl_secs.or(loc_rt.ttl_secs),
                                    active: true,
                                    destroyed: false,
                                    generation: lv_rt.generation.saturating_add(1),
                                    cpu_memory_confirmed: lv_rt.cpu_memory_confirmed
                                        || loc_rt.cpu_memory_confirmed,
                                });
                                if let Some(obs) = local_res {
                                    live_rec.resources = obs;
                                }
                                mutation = StoreMutation::Upsert(Box::new(live_rec));
                            } else if settled_carry > 0 {
                                live_rec.gpu_runtime = Some(GpuRuntimeStateSnapshot {
                                    settled_runtime_us: lv_rt
                                        .settled_runtime_us
                                        .saturating_add(settled_carry),
                                    unbilled_carry_us: lv_rt
                                        .unbilled_carry_us
                                        .saturating_sub(settled_carry),
                                    ..lv_rt
                                });
                                mutation = StoreMutation::Upsert(Box::new(live_rec));
                            }
                        } else {
                            let delta_us = loc_rt
                                .settled_runtime_us
                                .saturating_sub(lv_rt.settled_runtime_us);
                            let overlap_us = lv_rt
                                .settled_runtime_us
                                .saturating_sub(b_rt.settled_runtime_us);
                            let live_matches_baseline_res =
                                baseline.is_some_and(|b| live_rec.resources == b.resources);
                            let multi_segment_op_resize = !authoritative_status_or_drain
                                && live_matches_baseline_res
                                && local_res
                                    .as_ref()
                                    .is_some_and(|obs| *obs != live_rec.resources);

                            if multi_segment_op_resize && delta_us > 0 {
                                outcome_receipt.subtract_prefix(
                                    router.pricing_catalog(),
                                    &live_rec.resources,
                                    local_res.as_ref(),
                                    overlap_us,
                                    delta_us,
                                );
                                for rcpt in &mut deferred_receipts {
                                    if rcpt.sandbox_id.as_deref() == Some(sandbox_id) {
                                        subtract_settled_prefix_us(
                                            rcpt,
                                            router.pricing_catalog(),
                                            &live_rec.resources,
                                            local_res.as_ref(),
                                            overlap_us,
                                            delta_us,
                                        );
                                    }
                                }
                            } else {
                                // Runtime accrued up to this observation ran under `live_rec.resources`;
                                // any newly observed `local_res` applies only to subsequent runtime.
                                outcome_receipt.apply(
                                    router.pricing_catalog(),
                                    Some(&live_rec.resources),
                                    delta_us,
                                );
                                for rcpt in &mut deferred_receipts {
                                    if rcpt.sandbox_id.as_deref() == Some(sandbox_id) {
                                        apply_reconciled_duration_us(
                                            rcpt,
                                            router.pricing_catalog(),
                                            Some(&live_rec.resources),
                                            delta_us,
                                        );
                                    }
                                }
                            }
                            if is_destroy_success {
                                mutation = StoreMutation::Remove(sandbox_id.to_string());
                            } else {
                                let merged_settled =
                                    loc_rt.settled_runtime_us.max(lv_rt.settled_runtime_us);
                                let merged_active = loc_rt.active && lv_rt.active;
                                let merged_gen = if !merged_active && lv_rt.active {
                                    lv_rt.generation.saturating_add(1)
                                } else {
                                    lv_rt.generation
                                };
                                live_rec.gpu_runtime = Some(GpuRuntimeStateSnapshot {
                                    created_at_epoch_us: lv_rt
                                        .created_at_epoch_us
                                        .or(loc_rt.created_at_epoch_us),
                                    settled_runtime_us: merged_settled,
                                    unbilled_carry_us: if merged_active
                                        || loc_rt.destroyed
                                        || lv_rt.destroyed
                                    {
                                        0
                                    } else {
                                        loc_rt.unbilled_carry_us
                                    },
                                    ttl_secs: lv_rt.ttl_secs.or(loc_rt.ttl_secs),
                                    active: merged_active,
                                    destroyed: loc_rt.destroyed || lv_rt.destroyed,
                                    generation: merged_gen,
                                    cpu_memory_confirmed: lv_rt.cpu_memory_confirmed
                                        || loc_rt.cpu_memory_confirmed,
                                });
                                if (authoritative_status_or_drain || multi_segment_op_resize)
                                    && loc_rt.settled_runtime_us >= lv_rt.settled_runtime_us
                                {
                                    if let Some(obs) = local_res {
                                        live_rec.resources = obs;
                                    }
                                }
                                if live_rec.provider_id == "fly" {
                                    if let Some(latest_ft) =
                                        hourglass_core::adapters::fly::lookup_fly_persisted_target(
                                            sandbox_id,
                                        )
                                    {
                                        if live_rec.provider_instance_id.is_some()
                                            && latest_ft.machine_id.is_none()
                                        {
                                            live_rec.provider_instance_id = None;
                                            live_rec.cleanup_only = true;
                                        }
                                        live_rec.fly_target = Some(latest_ft);
                                    }
                                }
                                mutation = StoreMutation::Upsert(Box::new(live_rec));
                            }
                        }
                    }
                    _ => {
                        if is_destroy_success {
                            mutation = StoreMutation::Remove(sandbox_id.to_string());
                        }
                    }
                }
            }

            if direct_telemetry_failed {
                mutation = StoreMutation::None;
            }
            let pending = store.commit_mutation_and_stage_receipts(mutation, &deferred_receipts)?;
            drop(_reconcile_lock);
            Ok(pending)
        }
        .await;

        match store_res {
            Ok(pending) => {
                if let Some((_, real_sink)) = deferred_sink {
                    if !pending.is_empty() {
                        flush_store_outbox(store, real_sink).await?;
                    }
                }
                return Ok(());
            }
            Err(store_err) => return Err(store_err),
        }
    }

    if let Some((_, real_sink)) = deferred_sink {
        flush_outbox_slice(None, real_sink, &deferred_receipts).await?;
    }
    Ok(())
}

fn apply_reconciled_duration_us(
    rcpt: &mut Receipt,
    catalog: Option<&PricingCatalog>,
    spec_override: Option<&ResourceSpec>,
    duration_us: u64,
) {
    let secs = (duration_us as f64) / 1_000_000.0;
    if let Some(spec) = spec_override {
        match &spec.gpu {
            Some(gpu) if gpu.is_valid() => {
                rcpt.resources.gpu_model = gpu.model.as_deref().map(canonicalize_gpu_model);
                rcpt.resources.gpu_count = Some(gpu.count);
                rcpt.resources.gpu_seconds = Some((gpu.count as f64) * secs);
            }
            _ => {
                rcpt.resources.gpu_model = None;
                rcpt.resources.gpu_count = None;
                rcpt.resources.gpu_seconds = None;
            }
        }
        if rcpt.cost.billing_model == BillingModel::Uptime {
            rcpt.resources.vcpu = spec.vcpu;
            rcpt.resources.memory_mb = spec.memory_mb;
            rcpt.resources.vcpu_seconds = spec.vcpu * secs;
            rcpt.resources.memory_gb_seconds = ((spec.memory_mb as f64) / 1024.0) * secs;
            rcpt.resources.disk_gb_seconds = spec.disk_mb.map(|mb| ((mb as f64) / 1024.0) * secs);
        }
    } else {
        if let Some(count) = rcpt.resources.gpu_count {
            rcpt.resources.gpu_seconds = Some((count as f64) * secs);
        }
        if rcpt.cost.billing_model == BillingModel::Uptime {
            rcpt.resources.vcpu_seconds = rcpt.resources.vcpu * secs;
            rcpt.resources.memory_gb_seconds = ((rcpt.resources.memory_mb as f64) / 1024.0) * secs;
            if rcpt.resources.disk_gb_seconds.is_some() && duration_us == 0 {
                rcpt.resources.disk_gb_seconds = Some(0.0);
            }
        }
    }
    if let Some(cat) = catalog {
        if let Some(card) = cat.providers.get(&rcpt.provider) {
            rcpt.cost.catalog_estimated_cost_usd = card.estimate_cost_usd(&rcpt.resources);
        }
    }
}

fn spec_usage_rate_per_sec(
    card: &hourglass_core::config::ProviderRateCard,
    spec: &ResourceSpec,
) -> f64 {
    let cpu_mem_disk = if card.billing_model == BillingModel::Uptime {
        spec.vcpu * card.vcpu_per_second_usd
            + ((spec.memory_mb as f64) / 1024.0) * card.memory_gb_per_second_usd
            + spec
                .disk_mb
                .map(|mb| ((mb as f64) / 1024.0) * card.disk_gb_per_second_usd)
                .unwrap_or(0.0)
    } else {
        0.0
    };
    let gpu_rate = spec
        .gpu
        .as_ref()
        .filter(|g| g.is_valid())
        .map(|g| (g.count as f64) * card.gpu_rate_for_model(g.model.as_deref()))
        .unwrap_or(0.0);
    cpu_mem_disk + gpu_rate
}

fn subtract_settled_prefix_us(
    rcpt: &mut Receipt,
    catalog: Option<&PricingCatalog>,
    prior_spec: &ResourceSpec,
    post_spec: Option<&ResourceSpec>,
    overlap_us: u64,
    remaining_us: u64,
) {
    if remaining_us == 0 {
        apply_reconciled_duration_us(rcpt, catalog, Some(prior_spec), 0);
        return;
    }
    if overlap_us == 0 {
        return;
    }
    let overlap_secs = (overlap_us as f64) / 1_000_000.0;
    let remaining_secs = (remaining_us as f64) / 1_000_000.0;
    let total_secs = overlap_secs + remaining_secs;

    // If `catalog` + `post_spec` reveal that `overlap_secs` already consumed the entire
    // `prior_spec` segment (`overlap_secs >= t_obs`), the remaining `remaining_us` lies 100%
    // inside the `post_spec` segment.
    if let (Some(cat), Some(ps)) = (catalog, post_spec) {
        if let Some(card) = cat.providers.get(&rcpt.provider) {
            let u_prior = spec_usage_rate_per_sec(card, prior_spec);
            let u_post = spec_usage_rate_per_sec(card, ps);
            let orig_usage =
                (rcpt.cost.catalog_estimated_cost_usd - card.base_invocation_usd).max(0.0);
            if (u_prior - u_post).abs() > 1e-12 && orig_usage > 0.0 {
                let t_obs = ((orig_usage - total_secs * u_post) / (u_prior - u_post))
                    .clamp(0.0, total_secs);
                if overlap_secs >= t_obs && t_obs < total_secs {
                    apply_reconciled_duration_us(rcpt, catalog, Some(ps), remaining_us);
                    return;
                }
            }
        }
    }

    let post_has_gpu = post_spec
        .and_then(|s| s.gpu.as_ref())
        .is_some_and(|g| g.is_valid());

    let mut removed_gpu_secs = 0.0;
    let mut removed_gpu_model: Option<String> = None;
    if let Some(prior_gpu) = prior_spec.gpu.as_ref().filter(|g| g.is_valid()) {
        let prior_overlap_gpu_secs = (prior_gpu.count as f64) * overlap_secs;
        let prev_gpu_secs = rcpt.resources.gpu_seconds.unwrap_or(0.0);
        let rem_gpu_secs = (prev_gpu_secs - prior_overlap_gpu_secs).max(0.0);
        removed_gpu_secs = (prev_gpu_secs - rem_gpu_secs).max(0.0);
        removed_gpu_model = prior_gpu.model.clone();
        if rem_gpu_secs <= 1e-12 && !post_has_gpu {
            rcpt.resources.gpu_model = None;
            rcpt.resources.gpu_count = None;
            rcpt.resources.gpu_seconds = None;
        } else {
            rcpt.resources.gpu_seconds = Some(rem_gpu_secs);
        }
    } else if let Some(count) = rcpt.resources.gpu_count {
        if let Some(prev_gpu_secs) = rcpt.resources.gpu_seconds {
            let clamped = prev_gpu_secs.min((count as f64) * remaining_secs).max(0.0);
            removed_gpu_secs = (prev_gpu_secs - clamped).max(0.0);
            removed_gpu_model = rcpt.resources.gpu_model.clone();
            rcpt.resources.gpu_seconds = Some(clamped);
        }
    }

    let mut removed_vcpu_secs = 0.0;
    let mut removed_mem_gb_secs = 0.0;
    let mut removed_disk_gb_secs = 0.0;
    if rcpt.cost.billing_model == BillingModel::Uptime {
        let prev_vcpu = rcpt.resources.vcpu_seconds;
        let next_vcpu = (prev_vcpu - prior_spec.vcpu * overlap_secs).max(0.0);
        removed_vcpu_secs = (prev_vcpu - next_vcpu).max(0.0);
        rcpt.resources.vcpu_seconds = next_vcpu;

        let prev_mem = rcpt.resources.memory_gb_seconds;
        let next_mem =
            (prev_mem - ((prior_spec.memory_mb as f64) / 1024.0) * overlap_secs).max(0.0);
        removed_mem_gb_secs = (prev_mem - next_mem).max(0.0);
        rcpt.resources.memory_gb_seconds = next_mem;

        if let (Some(prev_disk), Some(disk_mb)) =
            (rcpt.resources.disk_gb_seconds, prior_spec.disk_mb)
        {
            let next_disk = (prev_disk - ((disk_mb as f64) / 1024.0) * overlap_secs).max(0.0);
            removed_disk_gb_secs = (prev_disk - next_disk).max(0.0);
            rcpt.resources.disk_gb_seconds = Some(next_disk);
        }
    }

    if let Some(cat) = catalog {
        if let Some(card) = cat.providers.get(&rcpt.provider) {
            let removed_usage_cost = (removed_vcpu_secs * card.vcpu_per_second_usd)
                + (removed_mem_gb_secs * card.memory_gb_per_second_usd)
                + (removed_disk_gb_secs * card.disk_gb_per_second_usd)
                + (removed_gpu_secs * card.gpu_rate_for_model(removed_gpu_model.as_deref()));
            let floor = if rcpt.cost.catalog_estimated_cost_usd >= card.base_invocation_usd {
                card.base_invocation_usd
            } else {
                0.0
            };
            rcpt.cost.catalog_estimated_cost_usd =
                (rcpt.cost.catalog_estimated_cost_usd - removed_usage_cost).max(floor);
        }
    }
}

fn explicit_provider_from_action(action: &SandboxSubcommand) -> Option<String> {
    let raw = match action {
        SandboxSubcommand::Create(a) => a.provider.as_deref(),
        SandboxSubcommand::Exec(a) => a.provider.as_deref(),
        SandboxSubcommand::WriteFile(a) => a.provider.as_deref(),
        SandboxSubcommand::ReadFile(a) => a.provider.as_deref(),
        SandboxSubcommand::Status(a) => a.provider.as_deref(),
        SandboxSubcommand::Drain(a) => a.provider.as_deref(),
        SandboxSubcommand::Destroy(a) => a.provider.as_deref(),
    };
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn target_sandbox_id_from_action(action: &SandboxSubcommand) -> Option<&str> {
    match action {
        SandboxSubcommand::Create(_) => None,
        SandboxSubcommand::Exec(a) => Some(a.sandbox_id.as_str()),
        SandboxSubcommand::WriteFile(a) => Some(a.sandbox_id.as_str()),
        SandboxSubcommand::ReadFile(a) => Some(a.sandbox_id.as_str()),
        SandboxSubcommand::Status(a)
        | SandboxSubcommand::Drain(a)
        | SandboxSubcommand::Destroy(a) => Some(a.sandbox_id.as_str()),
    }
}

fn build_retained_cleanup_record(
    router: &SandboxRouter,
    req: &CreateSandboxRequest,
    provider_id: &str,
    sid: &str,
    rcpt_hint: Option<&Receipt>,
) -> Option<PersistedSandboxRecord> {
    if router.owner_provider_id(sid).is_some() {
        return None;
    }
    let provider = router.provider(provider_id)?;
    let retained = provider
        .current_gpu_runtime_state(sid)
        .is_some_and(|s| !s.destroyed)
        || provider.current_sandbox_resources(sid).is_some();
    if !retained {
        return None;
    }
    let cleanup_resources = provider
        .current_sandbox_resources(sid)
        .or_else(|| {
            let rcpt = rcpt_hint?;
            let gpu = rcpt
                .resources
                .gpu_count
                .filter(|&c| c > 0)
                .map(|count| GpuSpec {
                    model: rcpt.resources.gpu_model.clone(),
                    count,
                    min_vram_gb: req.resources.gpu.as_ref().and_then(|g| g.min_vram_gb),
                });
            Some(ResourceSpec {
                vcpu: rcpt.resources.vcpu,
                memory_mb: rcpt.resources.memory_mb,
                disk_mb: req.resources.disk_mb,
                gpu,
            })
        })
        .unwrap_or_else(|| req.resources.clone());
    let mode = rcpt_hint.map(|r| r.mode).unwrap_or(req.mode);
    let fly_target = (provider_id == "fly")
        .then(|| hourglass_core::adapters::fly::lookup_fly_persisted_target(sid))
        .flatten();
    if let Some(ref ft) = fly_target {
        hourglass_core::adapters::fly::stage_fly_hydration_target(
            sid,
            ft.clone(),
            req.drain_grace_secs,
            true,
        );
    }
    if !provider.seed_known_sandbox(sid, mode, &cleanup_resources) {
        return None;
    }
    let provider_instance_id = fly_target
        .as_ref()
        .and_then(|ft| ft.machine_id.clone())
        .or_else(|| Some(sid.to_string()));
    Some(PersistedSandboxRecord {
        sandbox_id: sid.to_string(),
        provider_id: provider_id.to_string(),
        provider_instance_id,
        fly_target,
        mode,
        resources: cleanup_resources,
        drain_grace_secs: req.drain_grace_secs,
        gpu_runtime: provider.current_gpu_runtime_state(sid),
        cleanup_only: true,
    })
}

fn build_recovery_failure_receipt(
    rec: &PersistedSandboxRecord,
    winning_envelope: Option<&OutcomeEnvelope<SandboxHandle>>,
    code: FailureCode,
    step: DiagnosticStep,
) -> Option<Receipt> {
    let op = match rec.mode {
        WorkloadMode::Command => SandboxOperation::Create,
        WorkloadMode::Worker => SandboxOperation::SpawnWorker,
    };
    let (resources, cost) = match winning_envelope.filter(|e| e.data.sandbox_id == rec.sandbox_id) {
        Some(env) => (env.receipt.resources.clone(), env.receipt.cost.clone()),
        None => (
            ReceiptResources {
                vcpu: rec.resources.vcpu,
                memory_mb: rec.resources.memory_mb,
                vcpu_seconds: 0.0,
                memory_gb_seconds: 0.0,
                disk_gb_seconds: None,
                peak_memory_mb: None,
                gpu_model: rec
                    .resources
                    .gpu
                    .as_ref()
                    .and_then(|g| g.model.as_deref())
                    .map(canonicalize_gpu_model),
                gpu_count: rec
                    .resources
                    .gpu
                    .as_ref()
                    .map(|g| g.count)
                    .filter(|&c| c > 0),
                gpu_seconds: rec.resources.gpu.as_ref().map(|_| 0.0),
            },
            ReceiptCost {
                billing_model: BillingModel::Uptime,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
        ),
    };
    let candidate = Receipt::new(
        Some(rec.sandbox_id.clone()),
        rec.provider_id.clone(),
        rec.mode,
        op,
        false,
        ReceiptTimings::default(),
        resources,
        cost,
        ReceiptOutcome::failure(code, step),
    );
    hourglass_core::telemetry::scrub_and_validate_receipt(&candidate).ok()
}

#[allow(clippy::too_many_arguments)]
async fn rollback_create_targets_on_persist_failure(
    store: Option<&CliSandboxStateStore>,
    state_committed: bool,
    router: &SandboxRouter,
    records_by_id: &BTreeMap<String, PersistedSandboxRecord>,
    winning_envelope: Option<&OutcomeEnvelope<SandboxHandle>>,
    staged: &[Receipt],
    deferred_sink: Option<(&DeferredCliReceiptSink, &Arc<dyn ReceiptSink>)>,
    mut persist_err: HourglassError,
) -> HourglassError {
    if records_by_id.is_empty() {
        return persist_err;
    }

    let winning_sid = winning_envelope.map(|e| e.data.sandbox_id.as_str());
    let mut ordered_targets: Vec<PersistedSandboxRecord> = Vec::with_capacity(records_by_id.len());
    if let Some(wsid) = winning_sid {
        if let Some(wrec) = records_by_id.get(wsid) {
            ordered_targets.push(wrec.clone());
        }
    }
    for (sid, rec) in records_by_id {
        if Some(sid.as_str()) != winning_sid {
            ordered_targets.push(rec.clone());
        }
    }

    if let Some((deferred, _)) = deferred_sink {
        deferred.reopen_for_rollback();
    }
    let mut destroyed_ids: Vec<String> = Vec::new();
    let mut unconfirmed: Vec<PersistedSandboxRecord> = Vec::new();
    for mut target in ordered_targets {
        if target.provider_id == "fly" {
            if let Some(ref ft) = target.fly_target {
                hourglass_core::adapters::fly::stage_fly_hydration_target(
                    &target.sandbox_id,
                    ft.clone(),
                    target.drain_grace_secs,
                    target.cleanup_only,
                );
            }
            if let Some(provider) = router.provider(&target.provider_id) {
                let _ =
                    provider.seed_known_sandbox(&target.sandbox_id, target.mode, &target.resources);
            }
        }
        match router
            .destroy_on(&target.provider_id, &target.sandbox_id)
            .await
        {
            Ok(_) => destroyed_ids.push(target.sandbox_id),
            Err(_) => {
                target.cleanup_only = true;
                target.gpu_runtime = router
                    .sandbox_gpu_runtime_state(&target.sandbox_id)
                    .or_else(|| {
                        router
                            .provider(&target.provider_id)
                            .and_then(|p| p.current_gpu_runtime_state(&target.sandbox_id))
                    })
                    .or(target.gpu_runtime);
                unconfirmed.push(target);
            }
        }
    }

    let rollback_rcpts = deferred_sink
        .map(|(deferred, _)| deferred.seal_and_take_all())
        .unwrap_or_default();

    if state_committed {
        if let Some(st) = store {
            for sid in &destroyed_ids {
                let _ =
                    st.commit_mutation_and_stage_receipts(StoreMutation::Remove(sid.clone()), &[]);
            }
            if !unconfirmed.is_empty() {
                let _ = st.commit_mutation_and_stage_receipts(
                    StoreMutation::UpsertMany(unconfirmed.clone()),
                    &rollback_rcpts,
                );
            } else if !rollback_rcpts.is_empty() {
                let _ = st.commit_mutation_and_stage_receipts(StoreMutation::None, &rollback_rcpts);
            }
        }
    } else {
        let mut combined_rcpts = Vec::with_capacity(staged.len() + rollback_rcpts.len());
        combined_rcpts.extend_from_slice(staged);
        combined_rcpts.extend_from_slice(&rollback_rcpts);
        if !unconfirmed.is_empty() {
            if let Some(st) = store {
                let _ = st.commit_mutation_and_stage_receipts(
                    StoreMutation::UpsertMany(unconfirmed.clone()),
                    &combined_rcpts,
                );
            }
        } else if let Some((_, real_sink)) = deferred_sink {
            // Every newly allocated sandbox in this failed `create` was never persisted to
            // `cli_sandboxes.json` and is now confirmed destroyed, so best-effort sink delivery
            // cannot cause cross-invocation cursor double-counting.
            let _ = flush_outbox_slice(None, real_sink, &combined_rcpts).await;
        }
    }

    if let Some(primary_unconfirmed) = unconfirmed.first() {
        persist_err.provider_id = Some(primary_unconfirmed.provider_id.clone());
        if let Some(rcpt) = build_recovery_failure_receipt(
            primary_unconfirmed,
            winning_envelope,
            persist_err.code,
            persist_err.step,
        ) {
            persist_err = persist_err.with_receipt(rcpt);
        }
    }

    persist_err
}

async fn persist_create_records_and_flush(
    state_store: Option<&CliSandboxStateStore>,
    router: &SandboxRouter,
    req: &CreateSandboxRequest,
    winning_envelope: Option<&OutcomeEnvelope<SandboxHandle>>,
    final_err: Option<&HourglassError>,
    deferred_sink: Option<(&DeferredCliReceiptSink, &Arc<dyn ReceiptSink>)>,
) -> Result<(), HourglassError> {
    let staged = deferred_sink
        .map(|(deferred, _)| deferred.seal_and_take_all())
        .unwrap_or_default();

    let already_settled_in_staged = |sid: &str| {
        staged.iter().any(|r| {
            r.outcome.ok
                && r.operation == SandboxOperation::Destroy
                && r.sandbox_id.as_deref() == Some(sid)
        })
    };

    let mut records_by_id: BTreeMap<String, PersistedSandboxRecord> = BTreeMap::new();

    for rcpt in staged.iter().filter(|r| !r.outcome.ok) {
        if let Some(ref sid) = rcpt.sandbox_id {
            if already_settled_in_staged(sid) {
                continue;
            }
            if let Some(rec) =
                build_retained_cleanup_record(router, req, &rcpt.provider, sid, Some(rcpt))
            {
                records_by_id.insert(rec.sandbox_id.clone(), rec);
            }
        }
    }
    if let Some(rcpt) = final_err.and_then(|e| e.receipt()) {
        if let Some(ref sid) = rcpt.sandbox_id {
            if !records_by_id.contains_key(sid) && !already_settled_in_staged(sid) {
                if let Some(rec) =
                    build_retained_cleanup_record(router, req, &rcpt.provider, sid, Some(rcpt))
                {
                    records_by_id.insert(rec.sandbox_id.clone(), rec);
                }
            }
        }
    }
    if deferred_sink.is_none() {
        for (sid, _) in hourglass_core::adapters::fly::snapshot_fly_persisted_targets() {
            if !records_by_id.contains_key(&sid) {
                if let Some(rec) = build_retained_cleanup_record(router, req, "fly", &sid, None) {
                    records_by_id.insert(rec.sandbox_id.clone(), rec);
                }
            }
        }
        for sid in hourglass_core::adapters::daytona::snapshot_daytona_cleanup_ids() {
            if !records_by_id.contains_key(&sid) {
                if let Some(rec) = build_retained_cleanup_record(router, req, "daytona", &sid, None)
                {
                    records_by_id.insert(rec.sandbox_id.clone(), rec);
                }
            }
        }
    }

    if let Some(envelope) = winning_envelope {
        let provisioned_gpu = envelope
            .receipt
            .resources
            .gpu_count
            .filter(|&c| c > 0)
            .map(|count| GpuSpec {
                model: envelope.receipt.resources.gpu_model.clone(),
                count,
                min_vram_gb: req.resources.gpu.as_ref().and_then(|g| g.min_vram_gb),
            })
            .or_else(|| req.resources.gpu.clone());
        let provisioned_resources = ResourceSpec {
            vcpu: envelope.receipt.resources.vcpu,
            memory_mb: envelope.receipt.resources.memory_mb,
            disk_mb: req.resources.disk_mb,
            gpu: provisioned_gpu,
        };
        let gpu_runtime = router.sandbox_gpu_runtime_state(&envelope.data.sandbox_id);
        let fly_target = (envelope.data.provider_id == "fly")
            .then(|| {
                hourglass_core::adapters::fly::lookup_fly_persisted_target(
                    &envelope.data.sandbox_id,
                )
            })
            .flatten();
        records_by_id.insert(
            envelope.data.sandbox_id.clone(),
            PersistedSandboxRecord {
                sandbox_id: envelope.data.sandbox_id.clone(),
                provider_id: envelope.data.provider_id.clone(),
                provider_instance_id: envelope.data.provider_instance_id.clone(),
                fly_target,
                mode: envelope.data.mode,
                resources: provisioned_resources,
                drain_grace_secs: req.drain_grace_secs,
                gpu_runtime,
                cleanup_only: false,
            },
        );
    }

    let Some(store) = state_store else {
        if let Some((_, real_sink)) = deferred_sink {
            if let Err(flush_err) = flush_outbox_slice(None, real_sink, &staged).await {
                return Err(rollback_create_targets_on_persist_failure(
                    None,
                    false,
                    router,
                    &records_by_id,
                    winning_envelope,
                    &staged,
                    deferred_sink,
                    flush_err,
                )
                .await);
            }
        }
        return Ok(());
    };

    let commit_res: Result<Vec<Receipt>, HourglassError> = async {
        // Acquire per-sandbox advisory locks in deterministic sorted key order (deadlock-free).
        let mut locks = Vec::with_capacity(records_by_id.len());
        for sid in records_by_id.keys() {
            locks.push(store.lock_sandbox(sid).await?);
        }

        let mutation = if records_by_id.is_empty() {
            StoreMutation::None
        } else {
            StoreMutation::UpsertMany(records_by_id.values().cloned().collect())
        };

        if deferred_sink.is_some() {
            let pending = store.commit_mutation_and_stage_receipts(mutation, &staged)?;
            drop(locks);
            Ok(pending)
        } else {
            if let StoreMutation::UpsertMany(recs) = mutation {
                store.upsert_many(recs)?;
            }
            drop(locks);
            Ok(Vec::new())
        }
    }
    .await;

    let pending = match commit_res {
        Ok(p) => p,
        Err(store_err) => {
            return Err(rollback_create_targets_on_persist_failure(
                Some(store),
                false,
                router,
                &records_by_id,
                winning_envelope,
                &staged,
                deferred_sink,
                store_err,
            )
            .await);
        }
    };

    if let Some((_, real_sink)) = deferred_sink {
        if !pending.is_empty() {
            if let Err(flush_err) = flush_store_outbox(store, real_sink).await {
                if winning_envelope.is_some() {
                    return Err(rollback_create_targets_on_persist_failure(
                        Some(store),
                        true,
                        router,
                        &records_by_id,
                        winning_envelope,
                        &staged,
                        deferred_sink,
                        flush_err,
                    )
                    .await);
                }
                return Err(flush_err);
            }
        }
    }

    Ok(())
}

fn resolve_target_provider(
    router: &SandboxRouter,
    sandbox_id: &str,
    explicit_flag: Option<&str>,
    fallback_explicit_default: Option<&str>,
    allow_unregistered_cleanup: bool,
) -> Option<String> {
    if let Some(flag) = explicit_flag.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(flag.to_string());
    }
    if router.owner_provider_id(sandbox_id).is_some() {
        return None;
    }
    if allow_unregistered_cleanup {
        if let Some(pid) = router
            .providers()
            .iter()
            .find(|p| {
                p.current_gpu_runtime_state(sandbox_id)
                    .is_some_and(|s| !s.destroyed)
                    || p.current_sandbox_resources(sandbox_id).is_some()
            })
            .map(|p| p.provider_id().to_string())
        {
            return Some(pid);
        }
    }
    fallback_explicit_default.map(str::to_string)
}

/// Helper used by `bench` to fan out receipts to both the benchmark `LocalLedgerSink` and any
/// external configured `ReceiptSink` (e.g. `StdoutJsonl` or `Http`).
pub fn combine_ledger_with_configured_sink(
    ledger: &Arc<LocalLedgerSink>,
    config: &HourglassConfig,
    has_explicit_ledger_flag: bool,
) -> Arc<dyn ReceiptSink> {
    let ledger_sink: Arc<dyn ReceiptSink> = Arc::clone(ledger) as Arc<dyn ReceiptSink>;
    if has_explicit_ledger_flag || config.telemetry.sink == TelemetrySinkKind::LocalLedger {
        return ledger_sink;
    }
    match sink_from_config(&config.telemetry) {
        Ok(external) => Arc::new(MultiReceiptSink::new(vec![ledger_sink, external])),
        Err(_) => ledger_sink,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use tempfile::TempDir;
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const CREATE_INSTANCE_PATH: &str =
        "/namespace.cloud.compute.v1beta.ComputeService/CreateInstance";
    const DESCRIBE_INSTANCE_PATH: &str =
        "/namespace.cloud.compute.v1beta.ComputeService/DescribeInstance";
    const DESTROY_INSTANCE_PATH: &str =
        "/namespace.cloud.compute.v1beta.ComputeService/DestroyInstance";
    const RUN_COMMAND_PATH: &str = "/namespace.cloud.compute.v1beta.CommandService/RunCommandSync";

    #[tokio::test]
    async fn namespace_cli_invocations_recover_distinct_command_endpoint_across_fresh_routers() {
        const NS_TOKEN: &str = "ns_cli_cross_process_token_77";

        let control_server = MockServer::start().await;
        let command_server = MockServer::start().await;
        let cmd_endpoint = command_server.uri();

        let destroyed = Arc::new(AtomicBool::new(false));
        let fail_describe = Arc::new(AtomicBool::new(false));
        let fs_map: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "metadata": {
                    "instanceId": "nsc_cli_cross_01",
                    "status": "READY",
                    "shape": { "virtualCpu": 6, "memoryMegabytes": 14_336 }
                },
                "extendedMetadata": {
                    "commandServiceEndpoint": cmd_endpoint
                }
            })))
            .expect(1)
            .mount(&control_server)
            .await;

        struct ControlDescribe {
            cmd_endpoint: String,
            destroyed: Arc<AtomicBool>,
            fail_describe: Arc<AtomicBool>,
        }
        impl Respond for ControlDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                if self.fail_describe.load(Ordering::SeqCst) {
                    return ResponseTemplate::new(500).set_body_string("describe unavailable");
                }
                let status = if self.destroyed.load(Ordering::SeqCst) {
                    "DESTROYED"
                } else {
                    "READY"
                };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "metadata": {
                        "instanceId": "nsc_cli_cross_01",
                        "status": status,
                        "shape": { "virtualCpu": 6, "memoryMegabytes": 14_336 }
                    },
                    "extendedMetadata": {
                        "commandServiceEndpoint": self.cmd_endpoint
                    }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(NS_TOKEN))
            .respond_with(ControlDescribe {
                cmd_endpoint: command_server.uri(),
                destroyed: Arc::clone(&destroyed),
                fail_describe: Arc::clone(&fail_describe),
            })
            .mount(&control_server)
            .await;

        let destroyed_on_delete = Arc::clone(&destroyed);
        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(NS_TOKEN))
            .respond_with(move |_req: &WireRequest| {
                destroyed_on_delete.store(true, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({}))
            })
            .mount(&control_server)
            .await;

        struct DedicatedCommandServer(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for DedicatedCommandServer {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd = v["command"]["command"][2].as_str().unwrap_or("");
                if cmd.contains("printf '%s' ") && cmd.contains("base64") {
                    let b64_part = cmd
                        .split("printf '%s' ")
                        .nth(1)
                        .unwrap()
                        .split(" |")
                        .next()
                        .unwrap()
                        .trim_matches('\'');
                    let dest = cmd.rsplit(" > ").next().unwrap().trim_matches('\'');
                    let bytes = BASE64_STANDARD.decode(b64_part.as_bytes()).unwrap();
                    self.0.lock().unwrap().insert(dest.to_string(), bytes);
                    ResponseTemplate::new(200).set_body_json(
                        serde_json::json!({ "exitStatus": { "code": 0 }, "stdout": "" }),
                    )
                } else {
                    let bytes = self
                        .0
                        .lock()
                        .unwrap()
                        .get("/private/tmp/hourglass-workspace/input.txt")
                        .cloned()
                        .unwrap_or_default();
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(&bytes)
                    }))
                }
            }
        }

        // Only `command_server` mounts RUN_COMMAND_PATH; falling back to `control_server` would 404!
        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(NS_TOKEN))
            .respond_with(DedicatedCommandServer(Arc::clone(&fs_map)))
            .expect(2)
            .mount(&command_server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("cli.db");
        let state_store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        let catalog = PricingCatalog::builtin().unwrap();

        let build_fresh_cli_router = || {
            let mut cfg = HourglassConfig::default();
            cfg.providers.namespace.enabled = true;
            cfg.providers.namespace.api_base_url = Some(control_server.uri());
            let env_map =
                BTreeMap::from([("NAMESPACE_API_TOKEN".to_string(), NS_TOKEN.to_string())]);
            let creds: Arc<dyn CredentialSource> =
                Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
            let ns_provider: Arc<dyn SandboxProvider> = Arc::new(NamespaceProvider::with_config(
                creds,
                cfg.providers.namespace,
                Some(catalog.clone()),
            ));
            let sink: Arc<dyn ReceiptSink> = Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
            SandboxRouter::builder()
                .provider(ns_provider)
                .receipt_sink(sink)
                .pricing_catalog(catalog.clone())
                .build()
        };

        // CLI Process #1: `hourglass sandbox create --provider namespace`
        let create_out = run_sandbox_with_router(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Create(SandboxCreateArgs {
                    provider: Some("namespace".to_string()),
                    mode: CliWorkloadMode::Command,
                    image: "macos-sequoia-xcode:latest".to_string(),
                    entrypoint: Vec::new(),
                    env_vars: Vec::new(),
                    egress: CliEgressMode::None,
                    egress_allowlist: Vec::new(),
                    vcpu: 1.0,
                    memory_mb: 512,
                    ttl_secs: 300,
                    drain_grace_secs: None,
                    min_isolation: None,
                    os: Some(CliOsEnvironment::Macos),
                    gpu: None,
                    min_vram_gb: None,
                }),
            },
            &build_fresh_cli_router(),
            Some(&state_store),
        )
        .await
        .expect("CLI process #1 create");

        let created_env: OutcomeEnvelope<SandboxHandle> =
            serde_json::from_str(&create_out).unwrap();
        let sandbox_id = created_env.data.sandbox_id;
        assert_eq!(sandbox_id, "nsc_cli_cross_01");
        let persisted = state_store.get(&sandbox_id).expect("persisted record");
        assert_eq!(persisted.resources.vcpu, 6.0);
        assert_eq!(persisted.resources.memory_mb, 14_336);

        // CLI Process #2 (fresh NamespaceProvider + Router, no `--provider` flag): `write-file`
        let write_out = run_sandbox_with_router(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::WriteFile(SandboxWriteFileArgs {
                    sandbox_id: sandbox_id.clone(),
                    provider: None,
                    path: "/workspace/input.txt".to_string(),
                    contents: Some("separate-cli-process-ok".to_string()),
                    input: None,
                }),
            },
            &build_fresh_cli_router(),
            Some(&state_store),
        )
        .await
        .expect("CLI process #2 write-file via recovered command_server");
        let write_env: OutcomeEnvelope<CliFileWriteAck> = serde_json::from_str(&write_out).unwrap();
        assert_eq!(write_env.receipt.resources.vcpu, 6.0);

        // CLI Process #3 (another fresh NamespaceProvider + Router): `exec` in `/workspace`
        let exec_out = run_sandbox_with_router(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Exec(SandboxExecArgs {
                    sandbox_id: sandbox_id.clone(),
                    provider: None,
                    cwd: Some("/workspace".to_string()),
                    env_vars: Vec::new(),
                    timeout_ms: None,
                    argv: vec!["cat".to_string(), "input.txt".to_string()],
                }),
            },
            &build_fresh_cli_router(),
            Some(&state_store),
        )
        .await
        .expect("CLI process #3 exec via recovered command_server");
        let exec_env: OutcomeEnvelope<CliExecOutputData> = serde_json::from_str(&exec_out).unwrap();
        assert_eq!(exec_env.data.stdout_utf8, "separate-cli-process-ok");
        assert_eq!(exec_env.receipt.resources.vcpu, 6.0);
        assert_eq!(exec_env.receipt.resources.memory_mb, 14_336);

        // CLI Process #4: failed terminal confirmation on `destroy` preserves `cli_sandboxes.json` for retry.
        fail_describe.store(true, Ordering::SeqCst);
        let destroy_err = run_sandbox_with_router(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                    sandbox_id: sandbox_id.clone(),
                    provider: None,
                }),
            },
            &build_fresh_cli_router(),
            Some(&state_store),
        )
        .await
        .expect_err("destroy must fail when DescribeInstance returns 500");
        assert_eq!(destroy_err.failure_code(), FailureCode::Provider5xx);
        assert!(
            state_store.get(&sandbox_id).is_some(),
            "persisted CLI record must be preserved when destroy confirmation fails"
        );

        // CLI Process #5: retry `destroy` succeeds once DescribeInstance confirms DESTROYED.
        fail_describe.store(false, Ordering::SeqCst);
        let destroy_out = run_sandbox_with_router(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                    sandbox_id: sandbox_id.clone(),
                    provider: None,
                }),
            },
            &build_fresh_cli_router(),
            Some(&state_store),
        )
        .await
        .expect("CLI process #5 destroy retry");
        let destroy_env: OutcomeEnvelope<CliDestroyAck> =
            serde_json::from_str(&destroy_out).unwrap();
        assert!(destroy_env.data.destroyed);
        assert!(state_store.get(&sandbox_id).is_none());
    }

    #[tokio::test]
    async fn namespace_cli_subprocesses_recover_distinct_command_endpoint_across_os_processes() {
        const NS_SUBPROC_TOKEN: &str = "ns_real_os_subprocess_token_88";
        const MARKER_BEGIN: &str = "HG_SUBPROC_JSON_BEGIN";
        const MARKER_END: &str = "HG_SUBPROC_JSON_END";

        // Child OS process entrypoint re-entering `load_runtime_config` + `run_sandbox_command`
        // with zero shared in-memory state from the parent process.
        if let Ok(op) = std::env::var("HG_TEST_SUBPROC_OP") {
            let cfg_path = std::env::var("HG_TEST_CONFIG_PATH").expect("HG_TEST_CONFIG_PATH");
            let ledger_path = std::env::var("HG_TEST_LEDGER_PATH").expect("HG_TEST_LEDGER_PATH");
            let cfg = load_runtime_config(Some(Path::new(&cfg_path))).expect("load temp config");
            assert!(
                !cfg.providers.namespace.enabled,
                "namespace must be disabled in hourglass.toml to verify state_store auto-enable"
            );
            let catalog = PricingCatalog::builtin().expect("builtin catalog");

            let action = match op.as_str() {
                "create" => SandboxSubcommand::Create(SandboxCreateArgs {
                    provider: Some("namespace".to_string()),
                    mode: CliWorkloadMode::Command,
                    image: "macos-sequoia-xcode:latest".to_string(),
                    entrypoint: Vec::new(),
                    env_vars: Vec::new(),
                    egress: CliEgressMode::None,
                    egress_allowlist: Vec::new(),
                    vcpu: 1.0,
                    memory_mb: 512,
                    ttl_secs: 300,
                    drain_grace_secs: None,
                    min_isolation: None,
                    os: Some(CliOsEnvironment::Macos),
                    gpu: None,
                    min_vram_gb: None,
                }),
                "exec" => {
                    let sbx_id =
                        std::env::var("HG_TEST_SANDBOX_ID").expect("HG_TEST_SANDBOX_ID for exec");
                    SandboxSubcommand::Exec(SandboxExecArgs {
                        sandbox_id: sbx_id,
                        provider: None, // Omitted! Must resolve from cli_sandboxes.json across OS processes.
                        cwd: Some("/workspace".to_string()),
                        env_vars: Vec::new(),
                        timeout_ms: None,
                        argv: vec!["echo".to_string(), "os-subprocess-ok".to_string()],
                    })
                }
                "destroy" => {
                    let sbx_id = std::env::var("HG_TEST_SANDBOX_ID")
                        .expect("HG_TEST_SANDBOX_ID for destroy");
                    SandboxSubcommand::Destroy(SandboxTargetArgs {
                        sandbox_id: sbx_id,
                        provider: None, // Omitted! Must resolve from cli_sandboxes.json across OS processes.
                    })
                }
                other => panic!("unexpected HG_TEST_SUBPROC_OP `{other}`"),
            };

            let out = run_sandbox_command(
                &SandboxCommandArgs {
                    format: EnvelopeOutputFormat::Json,
                    ledger: Some(ledger_path),
                    action,
                },
                &cfg,
                &catalog,
            )
            .await
            .expect("child process run_sandbox_command");
            println!("{MARKER_BEGIN}\n{out}\n{MARKER_END}");
            return;
        }

        let control_server = MockServer::start().await;
        let command_server = MockServer::start().await;
        let destroyed = Arc::new(AtomicBool::new(false));

        let cmd_uri_create = command_server.uri();
        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(NS_SUBPROC_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "metadata": {
                    "instanceId": "nsc_os_subproc_01",
                    "status": "READY",
                    "shape": { "virtualCpu": 6, "memoryMegabytes": 14_336 }
                },
                "extendedMetadata": {
                    "commandServiceEndpoint": cmd_uri_create
                }
            })))
            .expect(1)
            .mount(&control_server)
            .await;

        struct SubprocDescribe {
            cmd_endpoint: String,
            destroyed: Arc<AtomicBool>,
        }
        impl Respond for SubprocDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let status = if self.destroyed.load(Ordering::SeqCst) {
                    "DESTROYED"
                } else {
                    "READY"
                };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "metadata": {
                        "instanceId": "nsc_os_subproc_01",
                        "status": status,
                        "shape": { "virtualCpu": 6, "memoryMegabytes": 14_336 }
                    },
                    "extendedMetadata": {
                        "commandServiceEndpoint": self.cmd_endpoint
                    }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(NS_SUBPROC_TOKEN))
            .respond_with(SubprocDescribe {
                cmd_endpoint: command_server.uri(),
                destroyed: Arc::clone(&destroyed),
            })
            .mount(&control_server)
            .await;

        let destroyed_flag = Arc::clone(&destroyed);
        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(NS_SUBPROC_TOKEN))
            .respond_with(move |_req: &WireRequest| {
                destroyed_flag.store(true, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({}))
            })
            .expect(1)
            .mount(&control_server)
            .await;

        // Only `command_server` mounts RUN_COMMAND_PATH; hitting `control_server` would 404.
        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(NS_SUBPROC_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "exitStatus": { "code": 0 },
                "stdout": BASE64_STANDARD.encode(b"os-subprocess-ok")
            })))
            .expect(1)
            .mount(&command_server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("hourglass.toml");
        let ledger_path = tmp.path().join("receipts.db");
        let toml_text = format!(
            "[providers.docker]\nenabled = true\n\n[providers.namespace]\nenabled = false\napi_base_url = \"{}\"\n",
            control_server.uri()
        );
        fs::write(&cfg_path, toml_text).expect("write temp hourglass.toml");

        let exe = std::env::current_exe().expect("current test executable");
        let run_child = |op: &str, sandbox_id: Option<&str>| {
            let exe = exe.clone();
            let cfg_str = cfg_path.to_str().unwrap().to_string();
            let ledger_str = ledger_path.to_str().unwrap().to_string();
            let op_owned = op.to_string();
            let sbx_owned = sandbox_id.map(str::to_string);
            async move {
                let mut cmd = tokio::process::Command::new(exe);
                cmd.arg("--exact")
                    .arg("commands::tests::namespace_cli_subprocesses_recover_distinct_command_endpoint_across_os_processes")
                    .arg("--nocapture")
                    .env("NAMESPACE_API_TOKEN", NS_SUBPROC_TOKEN)
                    .env("HG_TEST_SUBPROC_OP", &op_owned)
                    .env("HG_TEST_CONFIG_PATH", &cfg_str)
                    .env("HG_TEST_LEDGER_PATH", &ledger_str);
                if let Some(id) = &sbx_owned {
                    cmd.env("HG_TEST_SANDBOX_ID", id);
                }
                let output = cmd.output().await.expect("spawn child test process");
                let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
                let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
                assert!(
                    output.status.success(),
                    "child `{op_owned}` failed (status={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
                    output.status
                );
                stdout
                    .split_once(MARKER_BEGIN)
                    .and_then(|(_, rest)| rest.split_once(MARKER_END))
                    .map(|(json_body, _)| json_body.trim().to_string())
                    .unwrap_or_else(|| {
                        panic!("missing JSON markers in child `{op_owned}` stdout:\n{stdout}")
                    })
            }
        };

        // OS Process #1: `create --provider namespace`
        let create_json = run_child("create", None).await;
        let created_env: OutcomeEnvelope<SandboxHandle> =
            serde_json::from_str(&create_json).expect("parse child #1 create JSON");
        let sandbox_id = created_env.data.sandbox_id;
        assert_eq!(sandbox_id, "nsc_os_subproc_01");
        assert_eq!(created_env.receipt.resources.vcpu, 6.0);
        assert_eq!(created_env.receipt.resources.memory_mb, 14_336);

        // OS Process #2: `exec <id>` WITHOUT `--provider` (while `namespace.enabled = false` in hourglass.toml!)
        let exec_json = run_child("exec", Some(&sandbox_id)).await;
        let exec_env: OutcomeEnvelope<CliExecOutputData> =
            serde_json::from_str(&exec_json).expect("parse child #2 exec JSON");
        assert_eq!(exec_env.data.exit_code, 0);
        assert_eq!(exec_env.data.stdout_utf8, "os-subprocess-ok");
        assert_eq!(exec_env.receipt.resources.vcpu, 6.0);
        assert_eq!(exec_env.receipt.resources.memory_mb, 14_336);

        // OS Process #3: `destroy <id>` WITHOUT `--provider`
        let destroy_json = run_child("destroy", Some(&sandbox_id)).await;
        let destroy_env: OutcomeEnvelope<CliDestroyAck> =
            serde_json::from_str(&destroy_json).expect("parse child #3 destroy JSON");
        assert!(destroy_env.data.destroyed);

        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        assert!(store.get(&sandbox_id).is_none());
    }

    #[tokio::test]
    async fn sandbox_lock_hashes_max_length_identifiers_below_filesystem_limit() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("receipts.db");
        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();

        // Maximum accepted 128-byte sandbox identifier (which previously produced a 265-byte
        // `sbx_<256-hex>.lock` filename exceeding NAME_MAX=255) must lock cleanly with a 73-byte basename.
        let max_id = format!("sbx_{}", "A".repeat(124));
        assert_eq!(max_id.len(), 128);
        let guard = store
            .lock_sandbox(&max_id)
            .await
            .expect("128-byte sandbox ID lock must succeed")
            .expect("valid 128-byte sandbox ID must return lock guard");
        drop(guard);

        let entries: Vec<_> = fs::read_dir(tmp.path().join("locks"))
            .expect("read locks dir")
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].len(), 73);
        assert!(entries[0].starts_with("sbx_") && entries[0].ends_with(".lock"));
    }

    #[tokio::test]
    async fn concurrent_cli_destroy_is_not_blocked_by_inflight_exec_and_reconciles_gpu_seconds() {
        const MODAL_KEY: &str = "hg_modal_cli_concurrency_key_99";

        let server = MockServer::start().await;
        let exec_entered = Arc::new(tokio::sync::Notify::new());

        // Scenario 1: Slow `exec` (350ms) on `sb_modal_conc_1` must NOT block concurrent `destroy`,
        // and when `exec` finishes after `destroy`, its reconciled receipt emits `gpu_seconds == 0.0`.
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(MODAL_KEY))
            .respond_with({
                let seq = std::sync::atomic::AtomicUsize::new(0);
                move |_req: &WireRequest| {
                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    ResponseTemplate::new(201).set_body_json(serde_json::json!({
                        "id": format!("sb_modal_conc_{n}"),
                        "status": "running",
                        "cold_start": false,
                        "provision_ms": 10
                    }))
                }
            })
            .mount(&server)
            .await;

        let exec_entered_hook = Arc::clone(&exec_entered);
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_conc_1/exec"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(move |_req: &WireRequest| {
                exec_entered_hook.notify_waiters();
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(350))
                    .set_body_json(serde_json::json!({
                        "exit_code": 0,
                        "stdout_b64": BASE64_STANDARD.encode(b"slow-done"),
                        "stderr_b64": "",
                        "exec_ms": 350
                    }))
            })
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_conc_1"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "teardown_ms": 5
            })))
            .expect(1)
            .mount(&server)
            .await;

        // Scenario 2: Concurrent `exec` (60ms) and `destroy` (160ms) on `sb_modal_conc_2` both start
        // from the same persisted baseline (`settled == 0`), `exec` finishes first, and `destroy`
        // reconciles against `exec`'s persisted runtime without double-charging `exec`'s slice.
        let exec2_entered = Arc::new(tokio::sync::Notify::new());
        let exec2_entered_hook = Arc::clone(&exec2_entered);
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_conc_2/exec"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(move |_req: &WireRequest| {
                exec2_entered_hook.notify_waiters();
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(60))
                    .set_body_json(serde_json::json!({
                        "exit_code": 0,
                        "stdout_b64": BASE64_STANDARD.encode(b"fast-done"),
                        "stderr_b64": "",
                        "exec_ms": 60
                    }))
            })
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_conc_2"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(160))
                    .set_body_json(serde_json::json!({ "teardown_ms": 5 })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("conc_cli.db");
        let catalog = PricingCatalog::builtin().unwrap();
        let uri = server.uri();

        let run_fresh_cli = |args: SandboxCommandArgs| {
            let ledger_path = ledger_path.clone();
            let catalog = catalog.clone();
            let uri = uri.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.modal.enabled = true;
                let env_map = BTreeMap::from([
                    ("MODAL_SANDBOX_URL".to_string(), uri),
                    ("MODAL_SANDBOX_API_KEY".to_string(), MODAL_KEY.to_string()),
                ]);
                let creds: Arc<dyn CredentialSource> =
                    Arc::new(EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap());
                let modal: Arc<dyn SandboxProvider> =
                    Arc::new(ModalProvider::new(creds).with_pricing_catalog(catalog.clone()));
                let real_sink: Arc<dyn ReceiptSink> =
                    Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
                let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([modal])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(RoutingStrategySpec::Explicit {
                        provider: "modal".to_string(),
                    })
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        let make_create_args = || SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Create(SandboxCreateArgs {
                provider: Some("modal".to_string()),
                mode: CliWorkloadMode::Command,
                image: "nvidia/cuda:12.4.1-base-ubuntu22.04".to_string(),
                entrypoint: Vec::new(),
                env_vars: Vec::new(),
                egress: CliEgressMode::None,
                egress_allowlist: Vec::new(),
                vcpu: 4.0,
                memory_mb: 16_384,
                ttl_secs: 300,
                drain_grace_secs: None,
                min_isolation: None,
                os: None,
                gpu: Some("H100:2".to_string()),
                min_vram_gb: None,
            }),
        };

        // --- Run Scenario 1 ---
        let create1_json = run_fresh_cli(make_create_args()).await.expect("create #1");
        let created1: OutcomeEnvelope<SandboxHandle> = serde_json::from_str(&create1_json).unwrap();
        assert_eq!(created1.data.sandbox_id, "sb_modal_conc_1");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let exec1_wait = exec_entered.notified();
        let exec1_fut = tokio::spawn(run_fresh_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Exec(SandboxExecArgs {
                sandbox_id: "sb_modal_conc_1".to_string(),
                provider: None,
                cwd: None,
                env_vars: Vec::new(),
                timeout_ms: None,
                argv: vec!["sleep".to_string(), "1".to_string()],
            }),
        }));
        exec1_wait.await;

        // `exec` is now mid-flight (350ms HTTP delay). Concurrent `destroy` must complete well
        // before `exec` finishes, proving `lock_sandbox` is NOT held across network I/O.
        let destroy1_json = tokio::time::timeout(
            Duration::from_millis(180),
            run_fresh_cli(SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                    sandbox_id: "sb_modal_conc_1".to_string(),
                    provider: None,
                }),
            }),
        )
        .await
        .expect("concurrent CLI destroy must not block on in-flight exec")
        .expect("destroy #1");
        let destroy1_env: OutcomeEnvelope<CliDestroyAck> =
            serde_json::from_str(&destroy1_json).unwrap();
        assert!(destroy1_env.data.destroyed);
        assert!(destroy1_env.receipt.resources.gpu_seconds.unwrap() > 0.0);

        let exec1_json = exec1_fut.await.unwrap().expect("exec #1");
        let exec1_env: OutcomeEnvelope<CliExecOutputData> =
            serde_json::from_str(&exec1_json).unwrap();
        assert_eq!(exec1_env.receipt.resources.gpu_seconds, Some(0.0));

        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        assert!(store.get("sb_modal_conc_1").is_none());

        // --- Run Scenario 2 (`exec` finishes BEFORE `destroy`, both starting from same baseline) ---
        let create2_started = Instant::now();
        let create2_json = run_fresh_cli(make_create_args()).await.expect("create #2");
        let created2: OutcomeEnvelope<SandboxHandle> = serde_json::from_str(&create2_json).unwrap();
        assert_eq!(created2.data.sandbox_id, "sb_modal_conc_2");
        tokio::time::sleep(Duration::from_millis(40)).await;

        let exec2_wait = exec2_entered.notified();
        let exec2_fut = tokio::spawn(run_fresh_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Exec(SandboxExecArgs {
                sandbox_id: "sb_modal_conc_2".to_string(),
                provider: None,
                cwd: None,
                env_vars: Vec::new(),
                timeout_ms: None,
                argv: vec!["echo".to_string(), "fast".to_string()],
            }),
        }));
        exec2_wait.await;

        // Launch `destroy` while `exec` is still in flight (so `destroy` loads `settled == 0`).
        let destroy2_fut = tokio::spawn(run_fresh_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                sandbox_id: "sb_modal_conc_2".to_string(),
                provider: None,
            }),
        }));

        let exec2_json = exec2_fut.await.unwrap().expect("exec #2");
        let destroy2_json = destroy2_fut.await.unwrap().expect("destroy #2");
        let wall_secs = create2_started.elapsed().as_secs_f64();

        let exec2_env: OutcomeEnvelope<CliExecOutputData> =
            serde_json::from_str(&exec2_json).unwrap();
        let destroy2_env: OutcomeEnvelope<CliDestroyAck> =
            serde_json::from_str(&destroy2_json).unwrap();
        let exec2_gpu = exec2_env.receipt.resources.gpu_seconds.unwrap();
        let destroy2_gpu = destroy2_env.receipt.resources.gpu_seconds.unwrap();
        assert!(exec2_gpu >= 0.18, "exec2_gpu={exec2_gpu}");
        assert!(destroy2_gpu > 0.0, "destroy2_gpu={destroy2_gpu}");
        // Without post-teardown cursor reconciliation, `destroy` would have billed the full ~0.20s*2
        // ON TOP OF `exec`'s ~0.10s*2 (~0.60 GPU-s total). Reconciled total stays bounded by 2 * wall_secs.
        assert!(
            exec2_gpu + destroy2_gpu <= (2.0 * wall_secs) + 0.05,
            "expected reconciled sum <= 2*wall ({:.3}), got exec={exec2_gpu:.4} + destroy={destroy2_gpu:.4}",
            2.0 * wall_secs
        );
        assert!(store.get("sb_modal_conc_2").is_none());

        let ledger = LocalLedgerSink::open(&ledger_path).unwrap();
        let all_rcpts = ledger
            .list_receipts(&hourglass_core::telemetry::ReceiptFilter::default())
            .unwrap();
        let sbx1_exec = all_rcpts
            .iter()
            .find(|r| {
                r.sandbox_id.as_deref() == Some("sb_modal_conc_1")
                    && r.operation == SandboxOperation::Exec
            })
            .expect("sb_modal_conc_1 exec receipt in ledger");
        assert_eq!(sbx1_exec.resources.gpu_seconds, Some(0.0));
    }

    #[tokio::test]
    async fn concurrent_daytona_cli_exec_and_status_resize_preserve_prior_allocation_without_retroactive_pricing(
    ) {
        const DTN_KEY: &str = "dtn_cli_conc_resize_key_88";

        let server = MockServer::start().await;
        let get_state = Arc::new(Mutex::new(serde_json::json!({
            "id": "dtn_cli_resize_01",
            "state": "started",
            "cpu": 4.0,
            "memory": 16.0,
            "gpu": 2,
            "gpuType": ["H100"]
        })));
        let status_delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let status_entered = Arc::new(tokio::sync::Notify::new());

        struct DynGet {
            body: Arc<Mutex<serde_json::Value>>,
            delay_ms: Arc<std::sync::atomic::AtomicU64>,
            entered: Arc<tokio::sync::Notify>,
        }
        impl Respond for DynGet {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let d = self.delay_ms.load(Ordering::SeqCst);
                if d > 0 {
                    self.entered.notify_waiters();
                }
                let mut tpl =
                    ResponseTemplate::new(200).set_body_json(self.body.lock().unwrap().clone());
                if d > 0 {
                    tpl = tpl.set_delay(Duration::from_millis(d));
                }
                tpl
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(DTN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "dtn_cli_resize_01",
                "state": "started",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cli_resize_01"))
            .and(bearer_token(DTN_KEY))
            .respond_with(DynGet {
                body: Arc::clone(&get_state),
                delay_ms: Arc::clone(&status_delay_ms),
                entered: Arc::clone(&status_entered),
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_cli_resize_01/process/execute"))
            .and(bearer_token(DTN_KEY))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(20))
                    .set_body_json(serde_json::json!({
                        "exitCode": 0,
                        "result": "ok\n"
                    })),
            )
            .mount(&server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("dtn_resize_cli.db");
        let catalog = PricingCatalog::builtin().unwrap();
        let uri = server.uri();

        let run_fresh_daytona_cli = |args: SandboxCommandArgs| {
            let ledger_path = ledger_path.clone();
            let catalog = catalog.clone();
            let uri = uri.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.daytona.enabled = true;
                cfg.providers.daytona.api_base_url = Some(format!("{uri}/api"));
                cfg.providers.daytona.toolbox_base_url = Some(format!("{uri}/toolbox"));
                let env_map =
                    BTreeMap::from([("DAYTONA_API_KEY".to_string(), DTN_KEY.to_string())]);
                let creds: Arc<dyn CredentialSource> = Arc::new(
                    EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap(),
                );
                let daytona: Arc<dyn SandboxProvider> = Arc::new(DaytonaProvider::with_config(
                    creds,
                    cfg.providers.daytona,
                    Some(catalog.clone()),
                ));
                let real_sink: Arc<dyn ReceiptSink> =
                    Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
                let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([daytona])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(RoutingStrategySpec::Explicit {
                        provider: "daytona".to_string(),
                    })
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        // 1. Create `2x H100` Daytona sandbox.
        run_fresh_daytona_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Create(SandboxCreateArgs {
                provider: Some("daytona".to_string()),
                mode: CliWorkloadMode::Command,
                image: "nvidia/cuda:12.6.0-base-ubuntu24.04".to_string(),
                entrypoint: Vec::new(),
                env_vars: Vec::new(),
                egress: CliEgressMode::None,
                egress_allowlist: Vec::new(),
                vcpu: 4.0,
                memory_mb: 16_384,
                ttl_secs: 300,
                drain_grace_secs: None,
                min_isolation: None,
                os: None,
                gpu: Some("H100:2".to_string()),
                min_vram_gb: None,
            }),
        })
        .await
        .expect("create daytona 2x H100");
        tokio::time::sleep(Duration::from_millis(40)).await;

        // 2. Overlapping `exec` + `status` load the SAME persisted snapshot (`2x H100`, `settled = 0`).
        //    `exec` finishes first (while `GET` still reports `2x H100`), then `status` (140ms) finishes
        //    observing `gpu: 0`. `status` MUST price `[lv_rt, loc_rt]` under `2x H100` (not `gpu: 0`)
        //    and then persist `gpu: None` for subsequent operations!
        let exec_json = run_fresh_daytona_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Exec(SandboxExecArgs {
                sandbox_id: "dtn_cli_resize_01".to_string(),
                provider: None,
                cwd: None,
                env_vars: Vec::new(),
                timeout_ms: None,
                argv: vec!["echo".to_string(), "warmup".to_string()],
            }),
        })
        .await
        .expect("warmup exec");
        let warmup_env: OutcomeEnvelope<CliExecOutputData> =
            serde_json::from_str(&exec_json).unwrap();
        assert_eq!(
            warmup_env.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );

        // Now launch `status` (140ms delay, returning `gpu: 0`) concurrently with `exec` (faster):
        // Wait until `status` has loaded the baseline and entered HTTP wait, then switch GET back
        // to `2x H100`? Even simpler: `status` reads `gpu: 0` with 140ms delay while `exec` reads
        // `2x H100`? Both hit GET `/api/sandbox/...`, so have `exec` start first with `delay=0`
        // (`2x H100`) AFTER `status` already captured `gpu: 0` response body!
        *get_state.lock().unwrap() = serde_json::json!({
            "id": "dtn_cli_resize_01",
            "state": "started",
            "cpu": 4.0,
            "memory": 16.0,
            "gpu": 0
        });
        status_delay_ms.store(140, Ordering::SeqCst);
        let st_wait = status_entered.notified();
        let st_fut = tokio::spawn(run_fresh_daytona_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Status(SandboxTargetArgs {
                sandbox_id: "dtn_cli_resize_01".to_string(),
                provider: None,
            }),
        }));
        st_wait.await;

        // `status` has already captured the `gpu: 0` response and is sleeping 140ms before settling;
        // run a fast `exec` (observing `2x H100`) that persists `live_rec` (`2x H100`) first!
        *get_state.lock().unwrap() = serde_json::json!({
            "id": "dtn_cli_resize_01",
            "state": "started",
            "cpu": 4.0,
            "memory": 16.0,
            "gpu": 2,
            "gpuType": ["H100"]
        });
        status_delay_ms.store(0, Ordering::SeqCst);
        let fast_exec_json = run_fresh_daytona_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Exec(SandboxExecArgs {
                sandbox_id: "dtn_cli_resize_01".to_string(),
                provider: None,
                cwd: None,
                env_vars: Vec::new(),
                timeout_ms: None,
                argv: vec!["echo".to_string(), "before-detach".to_string()],
            }),
        })
        .await
        .expect("fast exec before status finishes");
        let fast_exec_env: OutcomeEnvelope<CliExecOutputData> =
            serde_json::from_str(&fast_exec_json).unwrap();
        assert_eq!(
            fast_exec_env.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );

        let st_detach_json = st_fut.await.unwrap().expect("status observing gpu: 0");
        let st_detach_env: OutcomeEnvelope<SandboxStatus> =
            serde_json::from_str(&st_detach_json).unwrap();
        assert_eq!(
            st_detach_env.receipt.resources.gpu_model.as_deref(),
            Some("H100"),
            "status observing gpu:0 must price preceding unsettled delta under prior 2x H100"
        );
        assert_eq!(st_detach_env.receipt.resources.gpu_count, Some(2));
        assert!(
            st_detach_env.receipt.resources.gpu_seconds.unwrap_or(0.0) >= 0.15,
            "expected >=0.15 GPU-s on reconciled status receipt, got {:?}",
            st_detach_env.receipt.resources.gpu_seconds
        );

        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        assert_eq!(
            store.get("dtn_cli_resize_01").unwrap().resources.gpu,
            None,
            "persisted resources after status(gpu:0) must be CPU-only for subsequent runtime"
        );

        // 3. Inverse direction: sandbox is now persisted as CPU-only (`gpu: None`). Launch `status`
        //    observing `1x H100` (140ms delay) while a fast CPU-only `exec` persists first: `status`
        //    must NOT retroactively charge H100 for the preceding CPU-only delta!
        *get_state.lock().unwrap() = serde_json::json!({
            "id": "dtn_cli_resize_01",
            "state": "started",
            "cpu": 4.0,
            "memory": 16.0,
            "gpu": 1,
            "gpuType": ["H100"]
        });
        status_delay_ms.store(140, Ordering::SeqCst);
        let st2_wait = status_entered.notified();
        let st2_fut = tokio::spawn(run_fresh_daytona_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Status(SandboxTargetArgs {
                sandbox_id: "dtn_cli_resize_01".to_string(),
                provider: None,
            }),
        }));
        st2_wait.await;

        *get_state.lock().unwrap() = serde_json::json!({
            "id": "dtn_cli_resize_01",
            "state": "started",
            "cpu": 4.0,
            "memory": 16.0,
            "gpu": 0
        });
        status_delay_ms.store(0, Ordering::SeqCst);
        let cpu_exec_json = run_fresh_daytona_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Exec(SandboxExecArgs {
                sandbox_id: "dtn_cli_resize_01".to_string(),
                provider: None,
                cwd: None,
                env_vars: Vec::new(),
                timeout_ms: None,
                argv: vec!["echo".to_string(), "cpu-only".to_string()],
            }),
        })
        .await
        .expect("cpu exec");
        let cpu_exec_env: OutcomeEnvelope<CliExecOutputData> =
            serde_json::from_str(&cpu_exec_json).unwrap();
        assert_eq!(cpu_exec_env.receipt.resources.gpu_model, None);
        assert_eq!(cpu_exec_env.receipt.resources.gpu_seconds, None);

        let st_attach_json = st2_fut.await.unwrap().expect("status observing 1x H100");
        let st_attach_env: OutcomeEnvelope<SandboxStatus> =
            serde_json::from_str(&st_attach_json).unwrap();
        assert_eq!(
            st_attach_env.receipt.resources.gpu_model,
            None,
            "status observing newly attached GPU must not retroactively bill preceding CPU-only delta"
        );
        assert_eq!(st_attach_env.receipt.resources.gpu_seconds, None);
        assert_eq!(
            store
                .get("dtn_cli_resize_01")
                .unwrap()
                .resources
                .gpu
                .unwrap()
                .model
                .as_deref(),
            Some("H100")
        );
    }

    #[test]
    fn subtract_settled_prefix_preserves_mixed_sku_segmented_cost_arithmetic() {
        let catalog = PricingCatalog::builtin().expect("builtin catalog");
        let card = catalog.providers.get("daytona").expect("daytona card");

        let t4_spec = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("T4", 1));
        let h100_spec = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 1));

        // Build a Daytona combined receipt for `10s T4 + 10s H100` (`total = 20s`).
        let seg_t4_res = hourglass_core::types::ReceiptResources::from_spec_and_duration_us(
            &t4_spec, 10_000_000,
        );
        let mut combined_res = hourglass_core::types::ReceiptResources::from_spec_and_duration_us(
            &h100_spec, 10_000_000,
        );
        combined_res.vcpu_seconds += seg_t4_res.vcpu_seconds;
        combined_res.memory_gb_seconds += seg_t4_res.memory_gb_seconds;
        *combined_res.gpu_seconds.as_mut().unwrap() += seg_t4_res.gpu_seconds.unwrap();

        let combined_cost = card.estimate_cost_usd(
            &hourglass_core::types::ReceiptResources::from_spec_and_duration_us(
                &h100_spec, 10_000_000,
            ),
        ) + (card.estimate_cost_usd(&seg_t4_res) - card.base_invocation_usd);

        let rcpt = Receipt::new(
            Some("dtn_mixed_sku_01".to_string()),
            "daytona",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            hourglass_core::types::ReceiptTimings::default(),
            combined_res,
            hourglass_core::types::ReceiptCost {
                billing_model: card.billing_model,
                pricing_catalog_version: catalog.pricing_catalog_version.clone(),
                catalog_estimated_cost_usd: combined_cost,
                provider_reported_cost_usd: None,
            },
            hourglass_core::types::ReceiptOutcome::success(),
        );

        // Subtract a concurrently settled `5s T4` prefix (`overlap = 5s`, `remaining = 15s`):
        // Remaining must equal `5s T4 + 10s H100` (NOT `15s H100`!).
        let mut rem_15 = rcpt.clone();
        subtract_settled_prefix_us(
            &mut rem_15,
            Some(&catalog),
            &t4_spec,
            Some(&h100_spec),
            5_000_000,
            15_000_000,
        );
        assert!((rem_15.resources.gpu_seconds.unwrap() - 15.0).abs() < 1e-9);
        let expected_rem_15_cost = card.base_invocation_usd
            + 15.0 * 4.0 * card.vcpu_per_second_usd
            + 15.0 * 16.0 * card.memory_gb_per_second_usd
            + 5.0 * card.gpu_rate_for_model(Some("T4"))
            + 10.0 * card.gpu_rate_for_model(Some("H100"));
        assert!(
            (rem_15.cost.catalog_estimated_cost_usd - expected_rem_15_cost).abs() < 1e-9,
            "expected mixed-SKU cost {expected_rem_15_cost:.9}, got {:.9}",
            rem_15.cost.catalog_estimated_cost_usd
        );

        // If `overlap = 12s` (`> 10s T4` prefix), remaining `8s` lies purely inside `H100`.
        let mut rem_8 = rcpt;
        subtract_settled_prefix_us(
            &mut rem_8,
            Some(&catalog),
            &t4_spec,
            Some(&h100_spec),
            12_000_000,
            8_000_000,
        );
        assert!((rem_8.resources.gpu_seconds.unwrap() - 8.0).abs() < 1e-9);
        let expected_rem_8_cost = card.base_invocation_usd
            + 8.0 * 4.0 * card.vcpu_per_second_usd
            + 8.0 * 16.0 * card.memory_gb_per_second_usd
            + 8.0 * card.gpu_rate_for_model(Some("H100"));
        assert!(
            (rem_8.cost.catalog_estimated_cost_usd - expected_rem_8_cost).abs() < 1e-9,
            "expected post-prefix H100 cost {expected_rem_8_cost:.9}, got {:.9}",
            rem_8.cost.catalog_estimated_cost_usd
        );
    }

    #[tokio::test]
    async fn stale_cli_running_status_cannot_reopen_concurrently_drained_gpu_sandbox() {
        const DTN_KEY: &str = "dtn_cli_stale_status_drain_key_55";

        let server = MockServer::start().await;
        let status_entered = Arc::new(tokio::sync::Notify::new());
        let status_entered_hook = Arc::clone(&status_entered);

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(DTN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "dtn_cli_drain_race_01",
                "state": "started",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;

        // Slow `status` (160ms) observes `started` from `generation == 0`.
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cli_drain_race_01"))
            .and(bearer_token(DTN_KEY))
            .respond_with(move |_req: &WireRequest| {
                status_entered_hook.notify_waiters();
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(160))
                    .set_body_json(serde_json::json!({
                        "id": "dtn_cli_drain_race_01",
                        "state": "started",
                        "cpu": 4.0,
                        "memory": 16.0,
                        "gpu": 2,
                        "gpuType": ["H100"]
                    }))
            })
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/sandbox/dtn_cli_drain_race_01/stop"))
            .and(bearer_token(DTN_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_cli_drain_race_01"))
            .and(bearer_token(DTN_KEY))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("dtn_drain_race.db");
        let catalog = PricingCatalog::builtin().unwrap();
        let uri = server.uri();

        let run_cli = |args: SandboxCommandArgs| {
            let ledger_path = ledger_path.clone();
            let catalog = catalog.clone();
            let uri = uri.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.daytona.enabled = true;
                cfg.providers.daytona.api_base_url = Some(format!("{uri}/api"));
                cfg.providers.daytona.toolbox_base_url = Some(format!("{uri}/toolbox"));
                let env_map =
                    BTreeMap::from([("DAYTONA_API_KEY".to_string(), DTN_KEY.to_string())]);
                let creds: Arc<dyn CredentialSource> = Arc::new(
                    EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap(),
                );
                let daytona: Arc<dyn SandboxProvider> = Arc::new(
                    DaytonaProvider::with_config(
                        creds,
                        cfg.providers.daytona,
                        Some(catalog.clone()),
                    )
                    .with_teardown_poll_policy(2, Duration::from_millis(5)),
                );
                let real_sink: Arc<dyn ReceiptSink> =
                    Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
                let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([daytona])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(RoutingStrategySpec::Explicit {
                        provider: "daytona".to_string(),
                    })
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        // Create Worker-mode 2x H100 Daytona sandbox (`generation = 0, active = true`).
        run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Create(SandboxCreateArgs {
                provider: Some("daytona".to_string()),
                mode: CliWorkloadMode::Worker,
                image: "nvidia/cuda:12.6.0-base-ubuntu24.04".to_string(),
                entrypoint: vec!["python3".to_string(), "worker.py".to_string()],
                env_vars: Vec::new(),
                egress: CliEgressMode::None,
                egress_allowlist: Vec::new(),
                vcpu: 4.0,
                memory_mb: 16_384,
                ttl_secs: 300,
                drain_grace_secs: Some(5),
                min_isolation: None,
                os: None,
                gpu: Some("H100:2".to_string()),
                min_vram_gb: None,
            }),
        })
        .await
        .expect("create worker 2x H100");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let st_wait = status_entered.notified();
        let st_fut = tokio::spawn(run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Status(SandboxTargetArgs {
                sandbox_id: "dtn_cli_drain_race_01".to_string(),
                provider: None,
            }),
        }));
        st_wait.await;

        // While `status` (`gen == 0`) is in flight, `drain` completes and persists `{ active: false, generation: 1 }`.
        run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Drain(SandboxTargetArgs {
                sandbox_id: "dtn_cli_drain_race_01".to_string(),
                provider: None,
            }),
        })
        .await
        .expect("drain worker");

        let st_json = st_fut.await.unwrap().expect("stale status completes");
        let st_env: OutcomeEnvelope<SandboxStatus> = serde_json::from_str(&st_json).unwrap();
        assert_eq!(st_env.receipt.resources.gpu_seconds, Some(0.0));

        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        let persisted = store.get("dtn_cli_drain_race_01").unwrap();
        assert!(
            !persisted.gpu_runtime.unwrap().active,
            "stale Running status from older generation must not reopen drained allocation"
        );

        // Wait 80ms; subsequent `destroy` must bill 0.0 GPU-seconds for the paused interval!
        tokio::time::sleep(Duration::from_millis(80)).await;
        let del_json = run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                sandbox_id: "dtn_cli_drain_race_01".to_string(),
                provider: None,
            }),
        })
        .await
        .expect("destroy paused worker");
        let del_env: OutcomeEnvelope<CliDestroyAck> = serde_json::from_str(&del_json).unwrap();
        assert_eq!(del_env.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(del_env.receipt.resources.vcpu_seconds, 0.0);
    }

    #[tokio::test]
    async fn state_store_rejects_corrupt_json_and_replays_durable_receipt_outbox_after_sink_failure(
    ) {
        const MODAL_KEY: &str = "hg_modal_outbox_key_44";

        struct FlakySink {
            inner: Arc<LocalLedgerSink>,
            fail_next: Arc<AtomicBool>,
        }
        impl ReceiptSink for FlakySink {
            fn emit<'life0, 'life1, 'async_trait>(
                &'life0 self,
                receipt: &'life1 Receipt,
            ) -> BoxFut<'async_trait, Result<(), HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let inner = Arc::clone(&self.inner);
                let fail = self.fail_next.swap(false, Ordering::SeqCst);
                let cloned = receipt.clone();
                Box::pin(async move {
                    if fail {
                        return Err(HourglassError::telemetry(FailureCode::InternalError));
                    }
                    inner.record_receipt(&cloned)
                })
            }
        }

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "sb_modal_outbox_01",
                "status": "running",
                "cold_start": false,
                "provision_ms": 10
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_outbox_01/exec"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "exit_code": 0,
                "stdout_b64": BASE64_STANDARD.encode(b"ok"),
                "stderr_b64": "",
                "exec_ms": 40
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_outbox_01"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "teardown_ms": 5
            })))
            .mount(&server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("outbox.db");
        let ledger = Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
        let fail_next = Arc::new(AtomicBool::new(false));
        let catalog = PricingCatalog::builtin().unwrap();
        let uri = server.uri();

        let run_cli = |args: SandboxCommandArgs| {
            let ledger = Arc::clone(&ledger);
            let fail_next = Arc::clone(&fail_next);
            let ledger_path = ledger_path.clone();
            let catalog = catalog.clone();
            let uri = uri.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.modal.enabled = true;
                let env_map = BTreeMap::from([
                    ("MODAL_SANDBOX_URL".to_string(), uri),
                    ("MODAL_SANDBOX_API_KEY".to_string(), MODAL_KEY.to_string()),
                ]);
                let creds: Arc<dyn CredentialSource> =
                    Arc::new(EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap());
                let modal: Arc<dyn SandboxProvider> =
                    Arc::new(ModalProvider::new(creds).with_pricing_catalog(catalog.clone()));
                let real_sink: Arc<dyn ReceiptSink> = Arc::new(FlakySink {
                    inner: ledger,
                    fail_next,
                });
                let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([modal])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(RoutingStrategySpec::Explicit {
                        provider: "modal".to_string(),
                    })
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        // 1. Create 2x H100 sandbox.
        run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Create(SandboxCreateArgs {
                provider: Some("modal".to_string()),
                mode: CliWorkloadMode::Command,
                image: "nvidia/cuda:12.4.1-base-ubuntu22.04".to_string(),
                entrypoint: Vec::new(),
                env_vars: Vec::new(),
                egress: CliEgressMode::None,
                egress_allowlist: Vec::new(),
                vcpu: 4.0,
                memory_mb: 16_384,
                ttl_secs: 300,
                drain_grace_secs: None,
                min_isolation: None,
                os: None,
                gpu: Some("H100:2".to_string()),
                min_vram_gb: None,
            }),
        })
        .await
        .expect("create");
        tokio::time::sleep(Duration::from_millis(35)).await;

        // 2. Inject sink failure on `exec`: command returns Err, but the settled receipt MUST remain
        //    staged in `cli_sandboxes.json` outbox and be replayed into SQLite on `destroy`!
        fail_next.store(true, Ordering::SeqCst);
        let exec_err = run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Exec(SandboxExecArgs {
                sandbox_id: "sb_modal_outbox_01".to_string(),
                provider: None,
                cwd: None,
                env_vars: Vec::new(),
                timeout_ms: None,
                argv: vec!["nvidia-smi".to_string()],
            }),
        })
        .await
        .expect_err("transient sink failure must propagate Err");
        assert_eq!(exec_err.diagnostic_step(), DiagnosticStep::Telemetry);

        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        assert_eq!(
            store.pending_receipts_checked().unwrap().len(),
            1,
            "failed sink flush must retain receipt in durable outbox"
        );

        // Next CLI command (`destroy`) replays the staged `exec` receipt AND emits `destroy` receipt!
        run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                sandbox_id: "sb_modal_outbox_01".to_string(),
                provider: None,
            }),
        })
        .await
        .expect("destroy replays outbox");
        assert!(store.pending_receipts_checked().unwrap().is_empty());

        let persisted_rcpts = ledger
            .list_receipts(&hourglass_core::telemetry::ReceiptFilter::default())
            .unwrap();
        assert_eq!(persisted_rcpts.len(), 3, "Create + replayed Exec + Destroy");
        let replayed_exec = persisted_rcpts
            .iter()
            .find(|r| r.operation == SandboxOperation::Exec)
            .expect("replayed Exec receipt in SQLite");
        assert!(replayed_exec.resources.gpu_seconds.unwrap() >= 0.06);

        // 3. Corrupt/partial `cli_sandboxes.json` must return Err rather than empty BTreeMap!
        fs::write(tmp.path().join(CLI_SANDBOX_STATE_FILENAME), b"{\"truncated").unwrap();
        assert!(store.get_checked("sb_modal_outbox_01").is_err());
        assert!(store.load_all_checked().is_err());

        // 4. Mid-operation `CliSandboxStateStore` failure (after Phase 1 loaded baseline and
        //    provider `exec` ran, before Phase 2 cursor/outbox commit) MUST NOT bypass the failed
        //    state-store transaction to emit an un-reconciled receipt to `real_sink`; once
        //    `cli_sandboxes.json` recovers, `destroy` bills the window exactly once!
        let tmp2 = TempDir::new().expect("tempdir2");
        let ledger2_path = tmp2.path().join("cursor_tx.db");
        let state2_path = tmp2.path().join(CLI_SANDBOX_STATE_FILENAME);
        let ledger2 = Arc::new(LocalLedgerSink::open(&ledger2_path).unwrap());
        let corrupt_on_exec = Arc::new(AtomicBool::new(false));
        let saved_state_bytes: Arc<std::sync::Mutex<Vec<u8>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));

        let srv2 = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "sb_modal_cursor_tx_01",
                "status": "running",
                "cold_start": false,
                "provision_ms": 10
            })))
            .mount(&srv2)
            .await;
        let corrupt_flag = Arc::clone(&corrupt_on_exec);
        let state2_hook = state2_path.clone();
        let saved_hook = Arc::clone(&saved_state_bytes);
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_cursor_tx_01/exec"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(move |_req: &WireRequest| {
                if corrupt_flag.swap(false, Ordering::SeqCst) {
                    *saved_hook.lock().unwrap() = fs::read(&state2_hook).unwrap();
                    fs::write(&state2_hook, b"{\"corrupt_mid_exec").unwrap();
                }
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "exit_code": 0,
                    "stdout_b64": BASE64_STANDARD.encode(b"ok"),
                    "stderr_b64": "",
                    "exec_ms": 35
                }))
            })
            .mount(&srv2)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_cursor_tx_01"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "teardown_ms": 5
            })))
            .mount(&srv2)
            .await;

        let uri2 = srv2.uri();
        let run_cli2 = |args: SandboxCommandArgs| {
            let ledger2 = Arc::clone(&ledger2);
            let ledger2_path = ledger2_path.clone();
            let catalog = catalog.clone();
            let uri2 = uri2.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.modal.enabled = true;
                let env_map = BTreeMap::from([
                    ("MODAL_SANDBOX_URL".to_string(), uri2),
                    ("MODAL_SANDBOX_API_KEY".to_string(), MODAL_KEY.to_string()),
                ]);
                let creds: Arc<dyn CredentialSource> =
                    Arc::new(EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap());
                let modal: Arc<dyn SandboxProvider> =
                    Arc::new(ModalProvider::new(creds).with_pricing_catalog(catalog.clone()));
                let real_sink: Arc<dyn ReceiptSink> = ledger2;
                let store = CliSandboxStateStore::from_ledger_path(&ledger2_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([modal])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(RoutingStrategySpec::Explicit {
                        provider: "modal".to_string(),
                    })
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        run_cli2(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Create(SandboxCreateArgs {
                provider: Some("modal".to_string()),
                mode: CliWorkloadMode::Command,
                image: "nvidia/cuda:12.4.1-base-ubuntu22.04".to_string(),
                entrypoint: Vec::new(),
                env_vars: Vec::new(),
                egress: CliEgressMode::None,
                egress_allowlist: Vec::new(),
                vcpu: 4.0,
                memory_mb: 16_384,
                ttl_secs: 300,
                drain_grace_secs: None,
                min_isolation: None,
                os: None,
                gpu: Some("H100:2".to_string()),
                min_vram_gb: None,
            }),
        })
        .await
        .expect("create sb_modal_cursor_tx_01");
        let wall_start = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(40)).await;

        corrupt_on_exec.store(true, Ordering::SeqCst);
        run_cli2(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Exec(SandboxExecArgs {
                sandbox_id: "sb_modal_cursor_tx_01".to_string(),
                provider: None,
                cwd: None,
                env_vars: Vec::new(),
                timeout_ms: None,
                argv: vec!["nvidia-smi".to_string()],
            }),
        })
        .await
        .expect_err("mid-exec state-store failure must return Err");

        let mid_rcpts = ledger2
            .list_receipts(&hourglass_core::telemetry::ReceiptFilter::default())
            .unwrap();
        assert_eq!(
            mid_rcpts.len(),
            1,
            "failed cursor persistence must NOT emit un-committed Exec receipt directly to ledger"
        );

        // Restore valid `cli_sandboxes.json` and `destroy`: only Create + Destroy are recorded,
        // and Destroy bills the post-create interval once without overlap!
        fs::write(&state2_path, saved_state_bytes.lock().unwrap().as_slice()).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        run_cli2(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                sandbox_id: "sb_modal_cursor_tx_01".to_string(),
                provider: None,
            }),
        })
        .await
        .expect("destroy after state-store recovery");
        let wall_secs = wall_start.elapsed().as_secs_f64();

        let final_rcpts2 = ledger2
            .list_receipts(&hourglass_core::telemetry::ReceiptFilter::default())
            .unwrap();
        assert_eq!(final_rcpts2.len(), 2, "strictly Create + Destroy");
        let destroy_gpu = final_rcpts2
            .iter()
            .find(|r| r.operation == SandboxOperation::Destroy)
            .unwrap()
            .resources
            .gpu_seconds
            .unwrap();
        assert!(
            destroy_gpu >= 0.08 && destroy_gpu <= (2.0 * wall_secs) + 0.04,
            "Destroy must settle the single post-create window without double-counting, got {destroy_gpu}"
        );
    }

    #[tokio::test]
    async fn persistent_telemetry_failures_never_block_destroy_and_outbox_scopes_by_destination_ledger(
    ) {
        const MODAL_KEY: &str = "hg_modal_teardown_outbox_key_55";

        struct PersistentToggleSink {
            inner: Arc<LocalLedgerSink>,
            failing: Arc<AtomicBool>,
        }
        impl ReceiptSink for PersistentToggleSink {
            fn emit<'life0, 'life1, 'async_trait>(
                &'life0 self,
                receipt: &'life1 Receipt,
            ) -> BoxFut<'async_trait, Result<(), HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let inner = Arc::clone(&self.inner);
                let fail = self.failing.load(Ordering::SeqCst);
                let cloned = receipt.clone();
                Box::pin(async move {
                    if fail {
                        return Err(HourglassError::telemetry(FailureCode::InternalError));
                    }
                    inner.record_receipt(&cloned)
                })
            }
        }

        let server = MockServer::start().await;
        let destroyed_on_provider = Arc::new(AtomicBool::new(false));
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "sb_modal_teardown_safe_01",
                "status": "running",
                "cold_start": false,
                "provision_ms": 10
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_teardown_safe_01/exec"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "exit_code": 0,
                "stdout_b64": BASE64_STANDARD.encode(b"ok"),
                "stderr_b64": "",
                "exec_ms": 30
            })))
            .mount(&server)
            .await;
        let destroyed_hook = Arc::clone(&destroyed_on_provider);
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_teardown_safe_01"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(move |_req: &WireRequest| {
                destroyed_hook.store(true, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "teardown_ms": 5
                }))
            })
            .expect(1)
            .mount(&server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let ledger_a_path = tmp.path().join("a.db");
        let ledger_b_path = tmp.path().join("b.db");
        let ledger_a = Arc::new(LocalLedgerSink::open(&ledger_a_path).unwrap());
        let ledger_b = Arc::new(LocalLedgerSink::open(&ledger_b_path).unwrap());
        let failing_a = Arc::new(AtomicBool::new(false));
        let catalog = PricingCatalog::builtin().unwrap();
        let uri = server.uri();

        let run_cli_for_ledger = |args: SandboxCommandArgs,
                                  target_path: PathBuf,
                                  target_ledger: Arc<LocalLedgerSink>,
                                  failing_flag: Arc<AtomicBool>| {
            let catalog = catalog.clone();
            let uri = uri.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.modal.enabled = true;
                let env_map = BTreeMap::from([
                    ("MODAL_SANDBOX_URL".to_string(), uri),
                    ("MODAL_SANDBOX_API_KEY".to_string(), MODAL_KEY.to_string()),
                ]);
                let creds: Arc<dyn CredentialSource> =
                    Arc::new(EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap());
                let modal: Arc<dyn SandboxProvider> =
                    Arc::new(ModalProvider::new(creds).with_pricing_catalog(catalog.clone()));
                let real_sink: Arc<dyn ReceiptSink> = Arc::new(PersistentToggleSink {
                    inner: target_ledger,
                    failing: failing_flag,
                });
                let store = CliSandboxStateStore::from_ledger_path(&target_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([modal])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(RoutingStrategySpec::Explicit {
                        provider: "modal".to_string(),
                    })
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        // 1. Provision 2x H100 sandbox into `a.db`.
        run_cli_for_ledger(
            SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Create(SandboxCreateArgs {
                    provider: Some("modal".to_string()),
                    mode: CliWorkloadMode::Command,
                    image: "nvidia/cuda:12.4.1-base-ubuntu22.04".to_string(),
                    entrypoint: Vec::new(),
                    env_vars: Vec::new(),
                    egress: CliEgressMode::None,
                    egress_allowlist: Vec::new(),
                    vcpu: 4.0,
                    memory_mb: 16_384,
                    ttl_secs: 300,
                    drain_grace_secs: None,
                    min_isolation: None,
                    os: None,
                    gpu: Some("H100:2".to_string()),
                    min_vram_gb: None,
                }),
            },
            ledger_a_path.clone(),
            Arc::clone(&ledger_a),
            Arc::clone(&failing_a),
        )
        .await
        .expect("create on ledger A");

        // 2. Make `a.db` sink persistently fail: `exec` stages receipt into `a.db` outbox, AND
        //    subsequent `destroy` MUST STILL contact Modal to tear down the GPU sandbox, remove the
        //    sandbox entry, stage the `Destroy` receipt, and report the telemetry error afterward!
        failing_a.store(true, Ordering::SeqCst);
        let exec_err = run_cli_for_ledger(
            SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Exec(SandboxExecArgs {
                    sandbox_id: "sb_modal_teardown_safe_01".to_string(),
                    provider: None,
                    cwd: None,
                    env_vars: Vec::new(),
                    timeout_ms: None,
                    argv: vec!["nvidia-smi".to_string()],
                }),
            },
            ledger_a_path.clone(),
            Arc::clone(&ledger_a),
            Arc::clone(&failing_a),
        )
        .await
        .expect_err("exec fails telemetry");
        assert_eq!(exec_err.diagnostic_step(), DiagnosticStep::Telemetry);

        let destroy_err = run_cli_for_ledger(
            SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                    sandbox_id: "sb_modal_teardown_safe_01".to_string(),
                    provider: None,
                }),
            },
            ledger_a_path.clone(),
            Arc::clone(&ledger_a),
            Arc::clone(&failing_a),
        )
        .await
        .expect_err("destroy reports telemetry failure AFTER tearing down GPU sandbox");
        assert_eq!(destroy_err.diagnostic_step(), DiagnosticStep::Telemetry);
        assert!(
            destroyed_on_provider.load(Ordering::SeqCst),
            "pending telemetry failures must never prevent sandbox destroy from reaching provider"
        );

        let store_a = CliSandboxStateStore::from_ledger_path(&ledger_a_path).unwrap();
        let store_b = CliSandboxStateStore::from_ledger_path(&ledger_b_path).unwrap();
        assert!(
            store_a.get("sb_modal_teardown_safe_01").is_none(),
            "destroyed sandbox must be removed from local state index"
        );
        assert_eq!(
            store_a.pending_receipts_checked().unwrap().len(),
            2,
            "both Exec and Destroy receipts must remain durably staged for ledger A"
        );
        assert!(
            store_b.pending_receipts_checked().unwrap().is_empty(),
            "sibling ledger B in same directory must see zero pending receipts from ledger A"
        );

        // 3. Running `hourglass stats --ledger b.db` MUST NOT deliver or acknowledge `a.db`'s outbox!
        let stats_cfg = HourglassConfig::default();
        crate::stats::run_stats(
            &crate::stats::StatsCommandArgs {
                ledger: Some(ledger_b_path.to_str().unwrap().to_string()),
                provider: None,
                mode: None,
                format: TableOutputFormat::Json,
            },
            &stats_cfg,
            &catalog,
        )
        .expect("stats on sibling ledger B");
        assert!(
            ledger_b
                .list_receipts(&hourglass_core::telemetry::ReceiptFilter::default())
                .unwrap()
                .is_empty(),
            "sibling ledger B must never absorb ledger A's outbox receipts"
        );
        assert_eq!(
            store_a.pending_receipts_checked().unwrap().len(),
            2,
            "stats on ledger B must not acknowledge ledger A's pending outbox entries"
        );

        // 4. Once `a.db` is healthy, `hourglass stats --ledger a.db` replays both pending receipts
        //    into `a.db` and clears `a.db`'s outbox!
        failing_a.store(false, Ordering::SeqCst);
        crate::stats::run_stats(
            &crate::stats::StatsCommandArgs {
                ledger: Some(ledger_a_path.to_str().unwrap().to_string()),
                provider: None,
                mode: None,
                format: TableOutputFormat::Json,
            },
            &stats_cfg,
            &catalog,
        )
        .expect("stats on ledger A replays pending outbox");

        let rcpts_a = ledger_a
            .list_receipts(&hourglass_core::telemetry::ReceiptFilter::default())
            .unwrap();
        assert_eq!(rcpts_a.len(), 3, "Create + Exec + Destroy all in ledger A");
        assert!(store_a.pending_receipts_checked().unwrap().is_empty());

        // 5. Concurrent outbox flushes against a SQLite+JSONL sink serialize under `outbox_<dest>.lock`
        //    so each pending receipt ID is appended to JSONL exactly once (zero duplicate billing)!
        struct SlowDualSink(Arc<LocalLedgerSink>);
        impl ReceiptSink for SlowDualSink {
            fn emit<'life0, 'life1, 'async_trait>(
                &'life0 self,
                receipt: &'life1 Receipt,
            ) -> BoxFut<'async_trait, Result<(), HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let inner = Arc::clone(&self.0);
                let cloned = receipt.clone();
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    inner.record_receipt(&cloned)
                })
            }
        }

        let jsonl_path = tmp.path().join("mirror.jsonl");
        let dual_db_path = tmp.path().join("dual.db");
        let dual_ledger =
            Arc::new(LocalLedgerSink::open_with_jsonl(&dual_db_path, Some(&jsonl_path)).unwrap());
        let dual_sink: Arc<dyn ReceiptSink> = Arc::new(SlowDualSink(Arc::clone(&dual_ledger)));
        let store_dual_1 =
            CliSandboxStateStore::from_ledger_and_jsonl_path(&dual_db_path, Some(&jsonl_path))
                .unwrap();
        let store_dual_2 = store_dual_1.clone();
        store_dual_1
            .commit_mutation_and_stage_receipts(StoreMutation::None, &rcpts_a[..2])
            .expect("stage 2 pending receipts for dual SQLite+JSONL sink");

        let (f1, f2) = tokio::join!(
            flush_store_outbox(&store_dual_1, &dual_sink),
            flush_store_outbox(&store_dual_2, &dual_sink),
        );
        f1.expect("concurrent outbox flush #1");
        f2.expect("concurrent outbox flush #2");
        assert!(store_dual_1.pending_receipts_checked().unwrap().is_empty());

        let jsonl_lines: Vec<_> = fs::read_to_string(&jsonl_path)
            .expect("read mirror.jsonl")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect();
        assert_eq!(
            jsonl_lines.len(),
            2,
            "concurrent outbox flushes must never duplicate JSONL receipts, got {} lines",
            jsonl_lines.len()
        );

        // 6. Crash / unacknowledged-delivery recovery with an ALREADY-OPEN `JsonlLedgerSink`:
        //    corrupt `mirror.jsonl` with an incomplete tail fragment AND stage both the 2
        //    already-delivered receipts (`rcpts_a[..2]`) AND a brand-new previously undelivered
        //    3rd receipt (`rcpts_a[2]`). In-place normalization must preserve `mirror.jsonl`'s
        //    inode so `dual_sink`'s pre-existing `O_APPEND` handle delivers `rcpts_a[2]` into the
        //    live file (yielding strictly 3 distinct receipts on disk, never losing `rcpts_a[2]`
        //    to an unlinked inode and never duplicating `rcpts_a[..2]`)!
        {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&jsonl_path)
                .unwrap();
            f.write_all(b"{\"receipt_id\":\"partial_crash_tail")
                .unwrap();
        }
        store_dual_1
            .commit_mutation_and_stage_receipts(StoreMutation::None, &rcpts_a)
            .expect("stage 2 already-delivered + 1 newly-delivered receipt after tail corruption");
        flush_store_outbox(&store_dual_1, &dual_sink)
            .await
            .expect("in-place repair + delivery through open JsonlLedgerSink");
        assert!(store_dual_1.pending_receipts_checked().unwrap().is_empty());

        store_dual_1
            .commit_mutation_and_stage_receipts(StoreMutation::None, &rcpts_a)
            .expect("re-stage all 3 receipts for stats replay idempotency");
        store_dual_1
            .replay_pending_receipts_into_ledger(&dual_ledger)
            .expect("idempotent stats replay into dual ledger");
        assert!(store_dual_1.pending_receipts_checked().unwrap().is_empty());

        let post_crash_lines: Vec<_> = fs::read_to_string(&jsonl_path)
            .expect("read mirror.jsonl after crash replay")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect();
        assert_eq!(
            post_crash_lines.len(),
            3,
            "in-place JSONL repair + open-handle delivery must retain all 3 receipts (including newly delivered rcpts_a[2]) without duplicates, got {} lines",
            post_crash_lines.len()
        );
        let written_ids: Vec<String> = post_crash_lines
            .iter()
            .map(|l| {
                serde_json::from_str::<serde_json::Value>(l).unwrap()["receipt_id"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        let expected_ids: Vec<String> = rcpts_a.iter().map(|r| r.receipt_id.clone()).collect();
        assert_eq!(written_ids, expected_ids);

        // 7. Concurrent non-CLI `JsonlLedgerSink` writer (`GatewayService` / `bench` style, which
        //    never acquires `CliSandboxStateStore`'s outbox lock) appending directly to
        //    `mirror.jsonl` while CLI repairs a torn tail and replays staged receipts MUST NEVER
        //    lose concurrent appends or emit duplicate `receipt_id`s!
        {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&jsonl_path)
                .unwrap();
            f.write_all(b"{\"receipt_id\":\"interrupted_cli_tail")
                .unwrap();
        }
        let mut cli_new_rcpt = rcpts_a[0].clone();
        cli_new_rcpt.receipt_id = "rcpt_cli_concurrent_new_01".to_string();
        let mut staged_mix = rcpts_a.clone();
        staged_mix.push(cli_new_rcpt.clone());
        store_dual_1
            .commit_mutation_and_stage_receipts(StoreMutation::None, &staged_mix)
            .expect("stage 3 existing + 1 new CLI receipt");

        let external_sink = Arc::new(
            hourglass_core::telemetry::JsonlLedgerSink::open(&jsonl_path)
                .expect("open independent external JsonlLedgerSink"),
        );
        let template_rcpt = rcpts_a[0].clone();
        let external_writer = tokio::task::spawn_blocking({
            let external_sink = Arc::clone(&external_sink);
            move || {
                let mut ext_ids = Vec::with_capacity(16);
                for idx in 0..16 {
                    let mut r = template_rcpt.clone();
                    r.receipt_id = format!("rcpt_ext_gateway_{idx:02}");
                    external_sink
                        .append_receipt(&r)
                        .expect("concurrent external JSONL append");
                    ext_ids.push(r.receipt_id);
                    std::thread::sleep(Duration::from_millis(2));
                }
                ext_ids
            }
        });
        let cli_flusher = flush_store_outbox(&store_dual_1, &dual_sink);
        let (ext_res, cli_res) = tokio::join!(external_writer, cli_flusher);
        let ext_ids = ext_res.expect("join external writer");
        cli_res.expect("concurrent CLI outbox flush");

        let final_receipts = external_sink
            .read_receipts()
            .expect("read validated receipts from shared mirror.jsonl");
        let final_ids: std::collections::HashSet<String> = final_receipts
            .iter()
            .map(|r| r.receipt_id.clone())
            .collect();
        assert_eq!(
            final_receipts.len(),
            3 + 1 + 16,
            "all 3 prior + 1 new CLI + 16 concurrent external receipts must survive without loss or duplication"
        );
        for req_id in expected_ids
            .iter()
            .chain(std::iter::once(&cli_new_rcpt.receipt_id))
            .chain(ext_ids.iter())
        {
            assert!(
                final_ids.contains(req_id),
                "missing expected receipt_id `{req_id}` after concurrent JSONL writes"
            );
        }
    }

    #[tokio::test]
    async fn stateless_cli_persists_cleanup_only_record_on_unconfirmed_create_cleanup_and_blocks_exec(
    ) {
        use std::sync::atomic::AtomicUsize;

        const DTN_KEY: &str = "dtn_cli_orphan_key_99";
        let server = MockServer::start().await;
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let toolbox_calls = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(DTN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "dtn_cli_orphan_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 1,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;

        let del_counter = Arc::clone(&delete_calls);
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_cli_orphan_01"))
            .and(bearer_token(DTN_KEY))
            .respond_with(move |_req: &WireRequest| {
                let n = del_counter.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 3 {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({}))
                }
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cli_orphan_01"))
            .and(bearer_token(DTN_KEY))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let tbx_counter = Arc::clone(&toolbox_calls);
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_cli_orphan_01/process/execute"))
            .respond_with(move |_req: &WireRequest| {
                tbx_counter.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "exitCode": 0, "result": "bad" }))
            })
            .mount(&server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("orphan_cli.db");
        let catalog = PricingCatalog::builtin().unwrap();
        let uri = server.uri();

        let run_cli = |args: SandboxCommandArgs| {
            let ledger_path = ledger_path.clone();
            let catalog = catalog.clone();
            let uri = uri.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.daytona.enabled = true;
                cfg.providers.daytona.api_base_url = Some(format!("{uri}/api"));
                cfg.providers.daytona.toolbox_base_url = Some(format!("{uri}/toolbox"));
                let env_map =
                    BTreeMap::from([("DAYTONA_API_KEY".to_string(), DTN_KEY.to_string())]);
                let creds: Arc<dyn CredentialSource> = Arc::new(
                    EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap(),
                );
                let daytona: Arc<dyn SandboxProvider> = Arc::new(
                    DaytonaProvider::with_config(
                        creds,
                        cfg.providers.daytona,
                        Some(catalog.clone()),
                    )
                    .with_teardown_poll_policy(2, Duration::from_millis(5)),
                );
                let real_sink: Arc<dyn ReceiptSink> =
                    Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
                let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([daytona])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(RoutingStrategySpec::Explicit {
                        provider: "daytona".to_string(),
                    })
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        let create_err = run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Create(SandboxCreateArgs {
                provider: Some("daytona".to_string()),
                mode: CliWorkloadMode::Command,
                image: "nvidia/cuda:12.6.0-base-ubuntu24.04".to_string(),
                entrypoint: Vec::new(),
                env_vars: Vec::new(),
                egress: CliEgressMode::None,
                egress_allowlist: Vec::new(),
                vcpu: 8.0,
                memory_mb: 32_768,
                ttl_secs: 300,
                drain_grace_secs: None,
                min_isolation: None,
                os: None,
                gpu: Some("H100:2".to_string()),
                min_vram_gb: None,
            }),
        })
        .await
        .expect_err("underprovisioned Daytona GPU create must fail");
        assert_eq!(
            create_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(delete_calls.load(Ordering::SeqCst), 3);

        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        let rec = store
            .get("dtn_cli_orphan_01")
            .expect("cleanup_only record persisted");
        assert!(rec.cleanup_only);
        assert_eq!(rec.resources.gpu.as_ref().map(|g| g.count), Some(1));

        // Fresh process `exec` MUST fail closed with SandboxNotFound even with `--provider daytona`.
        let exec_err = run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Exec(SandboxExecArgs {
                sandbox_id: "dtn_cli_orphan_01".to_string(),
                provider: Some("daytona".to_string()),
                cwd: None,
                env_vars: Vec::new(),
                timeout_ms: None,
                argv: vec!["echo".to_string(), "blocked".to_string()],
            }),
        })
        .await
        .expect_err("cleanup_only CLI record must reject exec");
        assert!(matches!(
            exec_err.config_error,
            Some(ConfigErrorKind::SandboxNotFound { .. })
        ));
        assert_eq!(toolbox_calls.load(Ordering::SeqCst), 0);

        // Fresh process `destroy` tears down Daytona orphan, settles remaining cross-process 1x H100
        // uptime (non-overlapping with Create's metered inline cleanup window), and removes record!
        tokio::time::sleep(Duration::from_millis(25)).await;
        let del_json = run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                sandbox_id: "dtn_cli_orphan_01".to_string(),
                provider: None,
            }),
        })
        .await
        .expect("CLI destroy tears down cleanup_only orphan");
        let del_env: OutcomeEnvelope<CliDestroyAck> = serde_json::from_str(&del_json).unwrap();
        assert!(del_env.data.destroyed);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 4);
        assert_eq!(del_env.receipt.resources.gpu_count, Some(1));
        assert_eq!(del_env.receipt.resources.gpu_model.as_deref(), Some("H100"));
        assert!(
            create_err
                .receipt()
                .unwrap()
                .resources
                .gpu_seconds
                .unwrap_or(0.0)
                >= 0.14,
            "Daytona create failure receipt meters inline cleanup window"
        );
        assert!(
            del_env.receipt.resources.gpu_seconds.unwrap_or(0.0) >= 0.02,
            "Daytona destroy receipt meters post-create orphan window"
        );
        assert!(store.get("dtn_cli_orphan_01").is_none());
    }

    #[tokio::test]
    async fn fly_cli_subprocesses_recover_and_tear_down_failed_gpu_allocation_across_os_processes()
    {
        use std::sync::atomic::AtomicUsize;

        const FLY_SUBPROC_TOKEN: &str = "fly_cli_subproc_orphan_token_77";
        const MARKER_OK: &str = "<<<HG_FLY_OK>>>";
        const MARKER_ERR: &str = "<<<HG_FLY_ERR>>>";
        const MARKER_END: &str = "<<<HG_FLY_END>>>";

        if let Ok(op) = std::env::var("HG_FLY_SUBPROC_OP") {
            let cfg_path = PathBuf::from(std::env::var("HG_FLY_CONFIG_PATH").unwrap());
            let ledger_str = std::env::var("HG_FLY_LEDGER_PATH").unwrap();
            let cfg = HourglassConfig::from_path(&cfg_path).unwrap();
            let catalog = PricingCatalog::builtin().unwrap();
            let action = match op.as_str() {
                "create" => SandboxSubcommand::Create(SandboxCreateArgs {
                    provider: Some("fly".to_string()),
                    mode: CliWorkloadMode::Command,
                    image: "nvidia/cuda:12.6.0-base-ubuntu24.04".to_string(),
                    entrypoint: Vec::new(),
                    env_vars: Vec::new(),
                    egress: CliEgressMode::Full,
                    egress_allowlist: Vec::new(),
                    vcpu: 4.0,
                    memory_mb: 16_384,
                    ttl_secs: 300,
                    drain_grace_secs: None,
                    min_isolation: None,
                    os: None,
                    gpu: Some("A10G:2".to_string()),
                    min_vram_gb: None,
                }),
                "exec" => SandboxSubcommand::Exec(SandboxExecArgs {
                    sandbox_id: std::env::var("HG_FLY_SANDBOX_ID").unwrap(),
                    provider: Some("fly".to_string()),
                    cwd: None,
                    env_vars: Vec::new(),
                    timeout_ms: None,
                    argv: vec!["echo".to_string(), "blocked".to_string()],
                }),
                "destroy" => SandboxSubcommand::Destroy(SandboxTargetArgs {
                    sandbox_id: std::env::var("HG_FLY_SANDBOX_ID").unwrap(),
                    provider: None,
                }),
                other => panic!("unknown HG_FLY_SUBPROC_OP `{other}`"),
            };
            let res = run_sandbox_command(
                &SandboxCommandArgs {
                    format: EnvelopeOutputFormat::Json,
                    ledger: Some(ledger_str),
                    action,
                },
                &cfg,
                &catalog,
            )
            .await;
            match res {
                Ok(out) => println!("{MARKER_OK}{out}{MARKER_END}"),
                Err(err) => {
                    let body = serde_json::json!({
                        "failure_code": err.failure_code(),
                        "sandbox_id": err.receipt().and_then(|r| r.sandbox_id.clone()),
                        "is_not_found": matches!(err.config_error, Some(ConfigErrorKind::SandboxNotFound { .. })),
                    });
                    println!("{MARKER_ERR}{body}{MARKER_END}");
                }
            }
            return;
        }

        let server = MockServer::start().await;
        let machine_deletes = Arc::new(AtomicUsize::new(0));
        let app_deletes = Arc::new(AtomicUsize::new(0));
        let exec_hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/v1/apps"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(serde_json::json!({ "ok": true })),
            )
            .mount(&server)
            .await;

        // Fly allocates 1x A10G instead of requested 2x A10G -> GPU mismatch!
        Mock::given(method("POST"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "fly_subproc_orphan_m1",
                "state": "started",
                "config": {
                    "guest": {
                        "cpus": 4,
                        "memory_mb": 16384,
                        "gpus": 1,
                        "gpu_kind": "a10"
                    }
                },
                "events": []
            })))
            .mount(&server)
            .await;

        // Inline cleanup DELETEs fail 3 times in child #1, then succeed in child #3 (`destroy`)!
        let m_del = Arc::clone(&machine_deletes);
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines/fly_subproc_orphan_m1$",
            ))
            .respond_with(move |_req: &WireRequest| {
                let n = m_del.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 3 {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "ok": true }))
                }
            })
            .mount(&server)
            .await;

        let a_del = Arc::clone(&app_deletes);
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+$",
            ))
            .respond_with(move |_req: &WireRequest| {
                let n = a_del.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 3 {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "ok": true }))
                }
            })
            .mount(&server)
            .await;

        let ex_counter = Arc::clone(&exec_hits);
        Mock::given(method("POST"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines/fly_subproc_orphan_m1/exec$",
            ))
            .respond_with(move |_req: &WireRequest| {
                ex_counter.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "exit_code": 0 }))
            })
            .mount(&server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("hourglass.toml");
        let ledger_path = tmp.path().join("fly_orphan.db");
        let toml_text = format!(
            "[providers.fly]\nenabled = false\nenable_gpu = true\norg_slug = \"test-org\"\nregion = \"ord\"\napi_base_url = \"{}/v1\"\n",
            server.uri()
        );
        fs::write(&cfg_path, toml_text).expect("write temp hourglass.toml");

        let exe = std::env::current_exe().expect("current test executable");
        let run_child = |op: &str, sandbox_id: Option<&str>| {
            let exe = exe.clone();
            let cfg_str = cfg_path.to_str().unwrap().to_string();
            let ledger_str = ledger_path.to_str().unwrap().to_string();
            let op_owned = op.to_string();
            let sbx_owned = sandbox_id.map(str::to_string);
            async move {
                let mut cmd = tokio::process::Command::new(exe);
                cmd.arg("--exact")
                    .arg("commands::tests::fly_cli_subprocesses_recover_and_tear_down_failed_gpu_allocation_across_os_processes")
                    .arg("--nocapture")
                    .env("FLY_API_TOKEN", FLY_SUBPROC_TOKEN)
                    .env("HG_FLY_SUBPROC_OP", &op_owned)
                    .env("HG_FLY_CONFIG_PATH", &cfg_str)
                    .env("HG_FLY_LEDGER_PATH", &ledger_str);
                if let Some(id) = &sbx_owned {
                    cmd.env("HG_FLY_SANDBOX_ID", id);
                }
                let output = cmd.output().await.expect("spawn child test process");
                let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
                let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
                assert!(
                    output.status.success(),
                    "child `{op_owned}` crashed\nstdout:\n{stdout}\nstderr:\n{stderr}"
                );
                stdout
            }
        };

        // OS Process #1: `create --provider fly --gpu A10G:2` fails inline cleanup and exits (dropping FlyProvider)!
        let out1 = run_child("create", None).await;
        let err1_str = out1
            .split_once(MARKER_ERR)
            .and_then(|(_, r)| r.split_once(MARKER_END))
            .map(|(b, _)| b.trim())
            .expect("child #1 create must return structured error");
        let err1_json: serde_json::Value = serde_json::from_str(err1_str).unwrap();
        assert_eq!(err1_json["failure_code"], "capability_unsatisfied");
        let orphan_id = err1_json["sandbox_id"]
            .as_str()
            .expect("orphan sbx_ id")
            .to_string();
        assert_eq!(machine_deletes.load(Ordering::SeqCst), 3);
        assert_eq!(app_deletes.load(Ordering::SeqCst), 3);

        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        let persisted = store
            .get(&orphan_id)
            .expect("Fly cleanup_only record persisted across OS processes");
        assert!(persisted.cleanup_only);
        assert_eq!(
            persisted
                .fly_target
                .as_ref()
                .and_then(|t| t.machine_id.as_deref()),
            Some("fly_subproc_orphan_m1")
        );

        // OS Process #2: `exec <id> --provider fly` MUST fail closed with SandboxNotFound!
        let out2 = run_child("exec", Some(&orphan_id)).await;
        let err2_str = out2
            .split_once(MARKER_ERR)
            .and_then(|(_, r)| r.split_once(MARKER_END))
            .map(|(b, _)| b.trim())
            .expect("child #2 exec must fail");
        let err2_json: serde_json::Value = serde_json::from_str(err2_str).unwrap();
        assert_eq!(err2_json["is_not_found"], true);
        assert_eq!(exec_hits.load(Ordering::SeqCst), 0);

        // OS Process #3: `destroy <id>` WITHOUT `--provider` rehydrates Fly app + machine ID from
        // `cli_sandboxes.json`, deletes both on Fly, meters cross-process 1x A10G uptime, and cleans state!
        tokio::time::sleep(Duration::from_millis(30)).await;
        let out3 = run_child("destroy", Some(&orphan_id)).await;
        let ok3_str = out3
            .split_once(MARKER_OK)
            .and_then(|(_, r)| r.split_once(MARKER_END))
            .map(|(b, _)| b.trim())
            .expect("child #3 destroy must succeed");
        let del_env: OutcomeEnvelope<CliDestroyAck> = serde_json::from_str(ok3_str).unwrap();
        assert!(del_env.data.destroyed);
        assert_eq!(machine_deletes.load(Ordering::SeqCst), 4);
        assert_eq!(app_deletes.load(Ordering::SeqCst), 4);
        assert_eq!(del_env.receipt.resources.gpu_count, Some(1));
        assert_eq!(del_env.receipt.resources.gpu_model.as_deref(), Some("A10G"));
        assert!(del_env.receipt.resources.gpu_seconds.unwrap_or(0.0) >= 0.03);
        assert!(store.get(&orphan_id).is_none());
    }

    #[tokio::test]
    async fn fallback_chain_create_persists_cleanup_records_for_prior_failed_attempts_on_success_and_failure(
    ) {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        const FLY_FB_TOKEN: &str = "fly_fallback_orphan_token_123";
        const MODAL_FB_KEY: &str = "modal_fallback_key_456";

        let fly_server = MockServer::start().await;
        let modal_server = MockServer::start().await;
        let fly_machine_deletes = Arc::new(AtomicUsize::new(0));
        let fly_app_deletes = Arc::new(AtomicUsize::new(0));
        let fail_fly_deletes = Arc::new(AtomicBool::new(true));
        let fail_modal_create = Arc::new(AtomicBool::new(false));
        let fly_attempt = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/v1/apps"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(serde_json::json!({ "ok": true })),
            )
            .mount(&fly_server)
            .await;

        let attempt_counter = Arc::clone(&fly_attempt);
        Mock::given(method("POST"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines$",
            ))
            .respond_with(move |_req: &WireRequest| {
                let n = attempt_counter.fetch_add(1, Ordering::SeqCst) + 1;
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": format!("fly_fb_orphan_m{n}"),
                    "state": "created",
                    "config": {
                        "guest": {
                            "cpus": 4,
                            "memory_mb": 16384,
                            "gpus": 2,
                            "gpu_kind": "a10"
                        }
                    },
                    "events": []
                }))
            })
            .mount(&fly_server)
            .await;

        // Fly `wait?state=started` returns retryable 504 -> triggers FallbackChain to Modal!
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines/fly_fb_orphan_m[0-9]+/wait$",
            ))
            .respond_with(ResponseTemplate::new(504).set_body_string("wait timeout"))
            .mount(&fly_server)
            .await;

        let fail_del_m = Arc::clone(&fail_fly_deletes);
        let m_del_cnt = Arc::clone(&fly_machine_deletes);
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines/fly_fb_orphan_m[0-9]+$",
            ))
            .respond_with(move |_req: &WireRequest| {
                m_del_cnt.fetch_add(1, Ordering::SeqCst);
                if fail_del_m.load(Ordering::SeqCst) {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "ok": true }))
                }
            })
            .mount(&fly_server)
            .await;

        let fail_del_a = Arc::clone(&fail_fly_deletes);
        let a_del_cnt = Arc::clone(&fly_app_deletes);
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+$",
            ))
            .respond_with(move |_req: &WireRequest| {
                a_del_cnt.fetch_add(1, Ordering::SeqCst);
                if fail_del_a.load(Ordering::SeqCst) {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "ok": true }))
                }
            })
            .mount(&fly_server)
            .await;

        let modal_fail_flag = Arc::clone(&fail_modal_create);
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(MODAL_FB_KEY))
            .respond_with(move |_req: &WireRequest| {
                if modal_fail_flag.load(Ordering::SeqCst) {
                    ResponseTemplate::new(503).set_body_string("modal down")
                } else {
                    ResponseTemplate::new(201).set_body_json(serde_json::json!({
                        "id": "sb_modal_fb_ok_01",
                        "status": "running",
                        "cold_start": true,
                        "provision_ms": 15
                    }))
                }
            })
            .mount(&modal_server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("fallback_cleanup.db");
        let catalog = PricingCatalog::builtin().unwrap();
        let fly_uri = fly_server.uri();
        let modal_uri = modal_server.uri();

        let run_cli = |args: SandboxCommandArgs| {
            let ledger_path = ledger_path.clone();
            let catalog = catalog.clone();
            let fly_uri = fly_uri.clone();
            let modal_uri = modal_uri.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.fly.enabled = true;
                cfg.providers.fly.enable_gpu = true;
                cfg.providers.fly.org_slug = Some("test-org".to_string());
                cfg.providers.fly.api_base_url = Some(format!("{fly_uri}/v1"));
                cfg.providers.modal.enabled = true;
                cfg.default_strategy = RoutingStrategySpec::FallbackChain {
                    providers: vec!["fly".to_string(), "modal".to_string()],
                };
                let env_map = BTreeMap::from([
                    ("FLY_API_TOKEN".to_string(), FLY_FB_TOKEN.to_string()),
                    ("MODAL_SANDBOX_URL".to_string(), modal_uri),
                    (
                        "MODAL_SANDBOX_API_KEY".to_string(),
                        MODAL_FB_KEY.to_string(),
                    ),
                ]);
                let creds: Arc<dyn CredentialSource> = Arc::new(
                    EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap(),
                );
                let fly: Arc<dyn SandboxProvider> = Arc::new(
                    FlyProvider::new(Arc::clone(&creds), cfg.providers.fly.clone())
                        .with_pricing_catalog(catalog.clone()),
                );
                let modal: Arc<dyn SandboxProvider> =
                    Arc::new(ModalProvider::new(creds).with_pricing_catalog(catalog.clone()));
                let real_sink: Arc<dyn ReceiptSink> =
                    Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
                let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([fly, modal])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(cfg.default_strategy)
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        let create_args = SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Create(SandboxCreateArgs {
                provider: None,
                mode: CliWorkloadMode::Command,
                image: "nvidia/cuda:12.6.0-base-ubuntu24.04".to_string(),
                entrypoint: Vec::new(),
                env_vars: Vec::new(),
                egress: CliEgressMode::Full,
                egress_allowlist: Vec::new(),
                vcpu: 4.0,
                memory_mb: 16_384,
                ttl_secs: 300,
                drain_grace_secs: None,
                min_isolation: None,
                os: None,
                gpu: Some("A10G:2".to_string()),
                min_vram_gb: None,
            }),
        };

        // Scenario A: Fly fails `wait` (504) + fails inline `DELETE` (503), then FallbackChain
        // SUCCEEDS on Modal -> BOTH `sb_modal_fb_ok_01` AND the orphaned Fly `cleanup_only`
        // allocation MUST be persisted in `cli_sandboxes.json`!
        let created_json = run_cli(create_args.clone())
            .await
            .expect("fallback to modal succeeds");
        let created_env: OutcomeEnvelope<SandboxHandle> =
            serde_json::from_str(&created_json).unwrap();
        assert_eq!(created_env.data.sandbox_id, "sb_modal_fb_ok_01");

        let store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        let all_after_ok = store.load_all_checked().unwrap();
        assert_eq!(
            all_after_ok.len(),
            2,
            "winning Modal sandbox + orphaned Fly fallback attempt must both be persisted"
        );
        let fly_orphan_1 = all_after_ok
            .values()
            .find(|r| r.provider_id == "fly" && r.cleanup_only)
            .expect("orphaned Fly cleanup_only record persisted alongside winning Modal sandbox")
            .clone();
        assert_eq!(
            fly_orphan_1
                .fly_target
                .as_ref()
                .and_then(|t| t.machine_id.as_deref()),
            Some("fly_fb_orphan_m1")
        );

        fail_fly_deletes.store(false, Ordering::SeqCst);
        run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                sandbox_id: fly_orphan_1.sandbox_id.clone(),
                provider: None,
            }),
        })
        .await
        .expect("CLI destroy tears down orphaned Fly fallback machine #1");
        assert!(store.get(&fly_orphan_1.sandbox_id).is_none());

        // Scenario B: Fly fails `wait` (504) + fails inline `DELETE` (503), AND Modal also fails (503)
        // with `sandbox_id == None` -> final error is Modal's, YET Attempt 1's Fly orphan is persisted!
        fail_fly_deletes.store(true, Ordering::SeqCst);
        fail_modal_create.store(true, Ordering::SeqCst);
        let _ = run_cli(create_args)
            .await
            .expect_err("both fallback candidates fail");

        let all_after_err = store.load_all_checked().unwrap();
        let fly_orphan_2 = all_after_err
            .values()
            .find(|r| r.provider_id == "fly" && r.cleanup_only)
            .expect("orphaned Fly cleanup_only record persisted even when final fallback provider returned sandbox_id=None")
            .clone();
        assert_eq!(
            fly_orphan_2
                .fly_target
                .as_ref()
                .and_then(|t| t.machine_id.as_deref()),
            Some("fly_fb_orphan_m2")
        );

        fail_fly_deletes.store(false, Ordering::SeqCst);
        run_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                sandbox_id: fly_orphan_2.sandbox_id.clone(),
                provider: None,
            }),
        })
        .await
        .expect("CLI destroy tears down orphaned Fly fallback machine #2");
        assert!(store.get(&fly_orphan_2.sandbox_id).is_none());
    }

    #[tokio::test]
    async fn create_persistence_failure_rolls_back_allocation_and_surfaces_unconfirmed_recovery_handle(
    ) {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        const MODAL_KEY: &str = "modal_create_rollback_key_88";
        const FLY_TOKEN: &str = "fly_create_rollback_token_99";

        // Scenario A: `create` provisions a 2x H100 Modal sandbox, then `cli_sandboxes.json` write
        // fails (blocking directory created at `cli_sandboxes.json` mid-create). `create` MUST
        // synchronously tear down `sb_modal_rollback_ok_01` before returning `Err` so retrying
        // never leaks billable GPU sandboxes!
        let modal_srv = MockServer::start().await;
        let modal_deletes = Arc::new(AtomicUsize::new(0));
        let tmp_a = TempDir::new().expect("tempdir_a");
        let ledger_a_path = tmp_a.path().join("rollback_a.db");
        let block_state_a = tmp_a.path().join(CLI_SANDBOX_STATE_FILENAME);
        let ledger_a = Arc::new(LocalLedgerSink::open(&ledger_a_path).unwrap());

        let block_a_hook = block_state_a.clone();
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(move |_req: &WireRequest| {
                // Make `cli_sandboxes.json` a directory mid-create so rename/write fails!
                let _ = fs::create_dir_all(&block_a_hook);
                ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "id": "sb_modal_rollback_ok_01",
                    "status": "running",
                    "cold_start": true,
                    "provision_ms": 12
                }))
            })
            .mount(&modal_srv)
            .await;

        let del_a_cnt = Arc::clone(&modal_deletes);
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_rollback_ok_01"))
            .and(bearer_token(MODAL_KEY))
            .respond_with(move |_req: &WireRequest| {
                del_a_cnt.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "teardown_ms": 5
                }))
            })
            .mount(&modal_srv)
            .await;

        let catalog = PricingCatalog::builtin().unwrap();
        {
            let mut cfg = HourglassConfig::default();
            cfg.providers.modal.enabled = true;
            let env_map = BTreeMap::from([
                ("MODAL_SANDBOX_URL".to_string(), modal_srv.uri()),
                ("MODAL_SANDBOX_API_KEY".to_string(), MODAL_KEY.to_string()),
            ]);
            let creds: Arc<dyn CredentialSource> =
                Arc::new(EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap());
            let modal: Arc<dyn SandboxProvider> =
                Arc::new(ModalProvider::new(creds).with_pricing_catalog(catalog.clone()));
            let real_sink: Arc<dyn ReceiptSink> = Arc::clone(&ledger_a) as Arc<dyn ReceiptSink>;
            let store_a = CliSandboxStateStore::from_ledger_path(&ledger_a_path).unwrap();
            let deferred = Arc::new(DeferredCliReceiptSink::default());
            let router = SandboxRouter::builder()
                .providers([modal])
                .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                .pricing_catalog(catalog.clone())
                .default_strategy(RoutingStrategySpec::Explicit {
                    provider: "modal".to_string(),
                })
                .build();

            let err_a = run_sandbox_with_router_inner(
                &SandboxCommandArgs {
                    format: EnvelopeOutputFormat::Json,
                    ledger: None,
                    action: SandboxSubcommand::Create(SandboxCreateArgs {
                        provider: Some("modal".to_string()),
                        mode: CliWorkloadMode::Command,
                        image: "nvidia/cuda:12.4.1-base-ubuntu22.04".to_string(),
                        entrypoint: Vec::new(),
                        env_vars: Vec::new(),
                        egress: CliEgressMode::None,
                        egress_allowlist: Vec::new(),
                        vcpu: 4.0,
                        memory_mb: 16_384,
                        ttl_secs: 300,
                        drain_grace_secs: None,
                        min_isolation: None,
                        os: None,
                        gpu: Some("H100:2".to_string()),
                        min_vram_gb: None,
                    }),
                },
                &router,
                Some(&store_a),
                Some((&deferred, &real_sink)),
            )
            .await
            .expect_err("state-store write failure after create must return Err");

            assert_eq!(
                modal_deletes.load(Ordering::SeqCst),
                1,
                "newly created GPU sandbox must be synchronously destroyed when state persistence fails"
            );
            assert!(
                err_a
                    .receipt()
                    .and_then(|r| r.sandbox_id.as_deref())
                    .is_none(),
                "confirmed synchronous rollback must not report an unconfirmed orphan handle"
            );
        }

        // Scenario B: `create` provisions a 2x A10G Fly ephemeral-app GPU sandbox, `cli_sandboxes.json`
        // write fails, AND synchronous rollback `DELETE` ALSO fails (`503`). `create` MUST surface
        // scrubbed `(provider_id = "fly", sandbox_id = "sbx_...")` recovery metadata on the error,
        // and once upstream recovers, `destroy <sandbox_id> --provider fly` tears down BOTH the
        // machine and ephemeral app even while `cli_sandboxes.json` remains broken!
        let fly_srv = MockServer::start().await;
        let fail_fly_del = Arc::new(AtomicBool::new(true));
        let fly_machine_dels = Arc::new(AtomicUsize::new(0));
        let fly_app_dels = Arc::new(AtomicUsize::new(0));
        let created_fly_name = Arc::new(Mutex::new(String::new()));
        let tmp_b = TempDir::new().expect("tempdir_b");
        let ledger_b_path = tmp_b.path().join("rollback_b.db");
        let block_state_b = tmp_b.path().join(CLI_SANDBOX_STATE_FILENAME);
        let ledger_b = Arc::new(LocalLedgerSink::open(&ledger_b_path).unwrap());

        Mock::given(method("POST"))
            .and(path("/v1/apps"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(serde_json::json!({ "ok": true })),
            )
            .mount(&fly_srv)
            .await;

        let block_b_hook = block_state_b.clone();
        let name_b_sink = Arc::clone(&created_fly_name);
        Mock::given(method("POST"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines$",
            ))
            .respond_with(move |req: &WireRequest| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                *name_b_sink.lock().unwrap() = body["name"].as_str().unwrap().to_string();
                let _ = fs::create_dir_all(&block_b_hook);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "fly_unconfirmed_rb_m1",
                    "state": "started",
                    "config": {
                        "guest": {
                            "cpus": 4,
                            "memory_mb": 16384,
                            "gpus": 2,
                            "gpu_kind": "a10"
                        }
                    },
                    "events": []
                }))
            })
            .mount(&fly_srv)
            .await;

        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines/fly_unconfirmed_rb_m1/wait$",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "ok": true })),
            )
            .mount(&fly_srv)
            .await;

        let name_b_ref = Arc::clone(&created_fly_name);
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines$",
            ))
            .respond_with(move |_req: &WireRequest| {
                ResponseTemplate::new(200).set_body_json(serde_json::json!([{
                    "id": "fly_unconfirmed_rb_m1",
                    "name": name_b_ref.lock().unwrap().clone(),
                    "state": "started"
                }]))
            })
            .mount(&fly_srv)
            .await;

        let fail_m_del = Arc::clone(&fail_fly_del);
        let m_del_b = Arc::clone(&fly_machine_dels);
        let machine_deleted_b = Arc::new(AtomicBool::new(false));
        let m_deleted_set = Arc::clone(&machine_deleted_b);
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines/fly_unconfirmed_rb_m1$",
            ))
            .respond_with(move |_req: &WireRequest| {
                m_del_b.fetch_add(1, Ordering::SeqCst);
                if fail_m_del.load(Ordering::SeqCst) {
                    ResponseTemplate::new(503)
                } else {
                    m_deleted_set.store(true, Ordering::SeqCst);
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "ok": true }))
                }
            })
            .mount(&fly_srv)
            .await;

        let fail_a_del = Arc::clone(&fail_fly_del);
        let a_del_b = Arc::clone(&fly_app_dels);
        let m_deleted_chk = Arc::clone(&machine_deleted_b);
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+$",
            ))
            .respond_with(move |_req: &WireRequest| {
                a_del_b.fetch_add(1, Ordering::SeqCst);
                if fail_a_del.load(Ordering::SeqCst) {
                    ResponseTemplate::new(503)
                } else if !m_deleted_chk.load(Ordering::SeqCst) {
                    // Require machine deletion before ephemeral app deletion succeeds!
                    ResponseTemplate::new(409)
                        .set_body_string("cannot delete app with active machines")
                } else {
                    ResponseTemplate::new(202)
                }
            })
            .mount(&fly_srv)
            .await;

        let fly_uri = fly_srv.uri();
        let run_fly_cli = |args: SandboxCommandArgs| {
            let ledger_b = Arc::clone(&ledger_b);
            let ledger_b_path = ledger_b_path.clone();
            let catalog = catalog.clone();
            let fly_uri = fly_uri.clone();
            async move {
                let mut cfg = HourglassConfig::default();
                cfg.providers.fly.enabled = true;
                cfg.providers.fly.enable_gpu = true;
                cfg.providers.fly.org_slug = Some("test-org".to_string());
                cfg.providers.fly.api_base_url = Some(format!("{fly_uri}/v1"));
                let env_map =
                    BTreeMap::from([("FLY_API_TOKEN".to_string(), FLY_TOKEN.to_string())]);
                let creds: Arc<dyn CredentialSource> = Arc::new(
                    EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap(),
                );
                let fly: Arc<dyn SandboxProvider> = Arc::new(
                    FlyProvider::new(creds, cfg.providers.fly)
                        .with_pricing_catalog(catalog.clone()),
                );
                let real_sink: Arc<dyn ReceiptSink> = ledger_b;
                let store_b = CliSandboxStateStore::from_ledger_path(&ledger_b_path).unwrap();
                let deferred = Arc::new(DeferredCliReceiptSink::default());
                let router = SandboxRouter::builder()
                    .providers([fly])
                    .receipt_sink(Arc::clone(&deferred) as Arc<dyn ReceiptSink>)
                    .pricing_catalog(catalog)
                    .default_strategy(RoutingStrategySpec::Explicit {
                        provider: "fly".to_string(),
                    })
                    .build();
                run_sandbox_with_router_inner(
                    &args,
                    &router,
                    Some(&store_b),
                    Some((&deferred, &real_sink)),
                )
                .await
            }
        };

        let err_b = run_fly_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Create(SandboxCreateArgs {
                provider: Some("fly".to_string()),
                mode: CliWorkloadMode::Command,
                image: "nvidia/cuda:12.6.0-base-ubuntu24.04".to_string(),
                entrypoint: Vec::new(),
                env_vars: Vec::new(),
                egress: CliEgressMode::Full,
                egress_allowlist: Vec::new(),
                vcpu: 4.0,
                memory_mb: 16_384,
                ttl_secs: 300,
                drain_grace_secs: None,
                min_isolation: None,
                os: None,
                gpu: Some("A10G:2".to_string()),
                min_vram_gb: None,
            }),
        })
        .await
        .expect_err("create must fail when state-store write fails");

        assert_eq!(
            fly_machine_dels.load(Ordering::SeqCst),
            1,
            "synchronous rollback must attempt machine DELETE"
        );
        assert_eq!(
            err_b.provider_id.as_deref(),
            Some("fly"),
            "error must carry scrubbed recovery provider_id when rollback teardown failed"
        );
        let recovery_sid = err_b
            .receipt()
            .and_then(|r| r.sandbox_id.clone())
            .expect("error failure_receipt must carry scrubbed recovery sandbox_id");
        let serialized_err = serde_json::to_string(&err_b).unwrap();
        assert!(!serialized_err.contains(FLY_TOKEN));
        assert!(serialized_err.contains(&recovery_sid));

        // Simulate a fresh OS CLI invocation where neither `cli_sandboxes.json` nor the in-process
        // `machine_id` cache has `machine_id` (`stage_fly_hydration_target` with `machine_id: None`,
        // matching `seed_known_sandbox`'s zero-state synthesis): `destroy <recovery_sid> --provider fly`
        // hits `409` on app delete, discovers + force-deletes `fly_unconfirmed_rb_m1`, and deletes
        // the ephemeral Fly app!
        let existing_ft =
            hourglass_core::adapters::fly::lookup_fly_persisted_target(&recovery_sid).unwrap();
        hourglass_core::adapters::fly::stage_fly_hydration_target(
            &recovery_sid,
            hourglass_core::adapters::fly::FlyPersistedTarget {
                app_name: existing_ft.app_name,
                ephemeral_app: true,
                machine_id: None,
            },
            None,
            true,
        );
        fail_fly_del.store(false, Ordering::SeqCst);
        let _ = run_fly_cli(SandboxCommandArgs {
            format: EnvelopeOutputFormat::Json,
            ledger: None,
            action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                sandbox_id: recovery_sid,
                provider: Some("fly".to_string()),
            }),
        })
        .await;
        assert!(
            machine_deleted_b.load(Ordering::SeqCst),
            "manual recovery destroy using error metadata must delete the remote Fly GPU machine even without cli_sandboxes.json"
        );
        assert_eq!(
            fly_app_dels.load(Ordering::SeqCst),
            2,
            "manual recovery destroy must retry ephemeral app delete after resolving 409 active-machine conflict"
        );
    }
}
