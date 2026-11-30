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

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clap::{Args, Subcommand, ValueEnum};
use hourglass_core::adapters::blaxel::BlaxelProvider;
use hourglass_core::adapters::boat::BoatProvider;
use hourglass_core::adapters::cloudflare::CloudflareProvider;
use hourglass_core::adapters::daytona::DaytonaProvider;
use hourglass_core::adapters::docker::{
    CliDockerRuntime, DockerCommandFailure, DockerExecSpec, DockerProvider, DockerRuntime,
    PROVIDER_ID as DOCKER_PROVIDER_ID,
};
use hourglass_core::adapters::e2b::E2bProvider;
use hourglass_core::adapters::fly::FlyProvider;
use hourglass_core::adapters::modal::ModalProvider;
use hourglass_core::adapters::namespace::NamespaceProvider;
use hourglass_core::adapters::tensorlake::TensorlakeProvider;
use hourglass_core::router::SandboxRouter;
use hourglass_core::telemetry::{
    LocalLedgerSink, MultiReceiptSink, NoopReceiptSink, is_safe_receipt_identifier,
    sink_from_config,
};
use hourglass_core::{
    BillingModel, CapabilityDescriptor, ConfigErrorKind, CreateSandboxRequest, CredentialSource,
    DEFAULT_PRICING_CATALOG_VERSION, DiagnosticStep, EgressPolicy, EnvConfigCredentialSource,
    ExecOutput, ExecRequest, FailureCode, FileReadResponse, FileWriteRequest, HourglassConfig,
    HourglassError, IsolationTier, OsEnvironment, OutcomeEnvelope, PricingCatalog,
    ProviderCredentials, ProviderRateCard, Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources,
    ReceiptSink, ReceiptTimings, RequestAuthContext, ResourceSpec, RoutingStrategySpec,
    SandboxHandle, SandboxOperation, SandboxProvider, SandboxState, SandboxStatus, SecretEnvMap,
    TelemetrySinkKind, WorkloadMode,
};
use serde::{Deserialize, Serialize};

use crate::format::{
    CliWorkloadMode, EnvelopeOutputFormat, ProviderRosterEntry, ProvidersReportJson,
    TableOutputFormat, format_outcome_envelope, format_providers_report,
};

/// Default runtime configuration path checked in the working directory when `--config` is omitted.
pub const DEFAULT_CONFIG_PATH: &str = "hourglass.toml";

/// Canonical built-in provider IDs in display order.
pub const CANONICAL_PROVIDER_IDS: [&str; 10] = [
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
    IsolateRuntime,
}

impl From<CliOsEnvironment> for OsEnvironment {
    fn from(value: CliOsEnvironment) -> Self {
        match value {
            CliOsEnvironment::Linux => Self::Linux,
            CliOsEnvironment::Macos => Self::Macos,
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
    #[arg(long, default_value = "alpine:3.20", value_name = "IMAGE")]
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

    /// Optional guest OS environment required by the Capability Gate (`linux`, `macos`, `isolate-runtime`).
    #[arg(long, value_enum, value_name = "OS")]
    pub os: Option<CliOsEnvironment>,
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

/// Non-secret metadata persisted locally so stateless CLI invocations (`create` -> `exec` -> `destroy`)
/// resolve `sandbox_id -> (provider_id, provider_instance_id, mode, resources)` across processes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedSandboxRecord {
    pub sandbox_id: String,
    pub provider_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_instance_id: Option<String>,
    pub mode: WorkloadMode,
    pub resources: ResourceSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_grace_secs: Option<u64>,
}

/// Local non-secret metadata store for cross-invocation CLI sandbox lookup.
#[derive(Debug, Clone)]
pub struct CliSandboxStateStore {
    path: PathBuf,
}

impl CliSandboxStateStore {
    /// Creates a [`CliSandboxStateStore`] backed by `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Derives a sibling `cli_sandboxes.json` path next to a file-backed SQLite ledger.
    ///
    /// Returns `None` when `ledger_path == ":memory:"` or when local disk persistence is disabled.
    pub fn from_ledger_path(ledger_path: &Path) -> Option<Self> {
        if ledger_path == Path::new(":memory:") {
            return None;
        }
        let parent = ledger_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".hourglass"));
        Some(Self {
            path: parent.join(CLI_SANDBOX_STATE_FILENAME),
        })
    }

    /// Loads all persisted non-secret sandbox handles (`empty` if the file does not yet exist).
    pub fn load_all(&self) -> BTreeMap<String, PersistedSandboxRecord> {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return BTreeMap::new();
        };
        serde_json::from_str::<BTreeMap<String, PersistedSandboxRecord>>(&raw).unwrap_or_default()
    }

    /// Looks up a persisted sandbox record by `sandbox_id`.
    pub fn get(&self, sandbox_id: &str) -> Option<PersistedSandboxRecord> {
        self.load_all().remove(sandbox_id)
    }

    /// Saves or updates a non-secret [`PersistedSandboxRecord`].
    pub fn upsert(&self, record: PersistedSandboxRecord) -> Result<(), HourglassError> {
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

        let mut map = self.load_all();
        map.insert(record.sandbox_id.clone(), record);
        self.write_all(&map)
    }

    /// Removes `sandbox_id` from the local state index upon `destroy`.
    pub fn remove(&self, sandbox_id: &str) {
        let mut map = self.load_all();
        if map.remove(sandbox_id).is_some() {
            let _ = self.write_all(&map);
        }
    }

    fn write_all(&self, map: &BTreeMap<String, PersistedSandboxRecord>) -> Result<(), HourglassError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            }
        }
        let serialized = serde_json::to_string_pretty(map)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        fs::write(&self.path, serialized)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))
    }
}

/// Loads `HourglassConfig` from an explicit `--config` path, `./hourglass.toml` if present,
/// or `HourglassConfig::default()`.
pub fn load_runtime_config(explicit_path: Option<&Path>) -> Result<HourglassConfig, HourglassError> {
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

/// Builds the full 4-provider roster report (`docker`, `fly`, `e2b`, `cloudflare`) for `hourglass providers`.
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
    probe_cfg.providers.daytona.enabled = true;
    probe_cfg.providers.blaxel.enabled = true;
    probe_cfg.providers.tensorlake.enabled = true;
    probe_cfg.providers.boat.enabled = true;
    probe_cfg.providers.namespace.enabled = true;

    let probe_creds = match env_overrides {
        Some(map) => EnvConfigCredentialSource::with_env_map(probe_cfg, map)?,
        None => EnvConfigCredentialSource::from_config(probe_cfg)?,
    };

    let descriptors = [
        DockerProvider::default_capabilities(),
        FlyProvider::default_capabilities(),
        E2bProvider::default_capabilities(),
        CloudflareProvider::default_capabilities(),
        ModalProvider::default_capabilities(),
        DaytonaProvider::default_capabilities(),
        BlaxelProvider::default_capabilities(),
        TensorlakeProvider::default_capabilities(),
        BoatProvider::default_capabilities(),
        NamespaceProvider::default_capabilities(),
    ];

    let ctx = RequestAuthContext::default();
    let mut entries = Vec::with_capacity(descriptors.len());

    for caps in descriptors {
        let id = caps.provider_id.clone();
        let enabled = config.is_provider_enabled(&id);
        let configured = probe_creds.resolve(&id, &ctx).is_ok();
        let rate_card = catalog.providers.get(&id).cloned().unwrap_or(ProviderRateCard {
            display_name: Some(id.clone()),
            billing_model: BillingModel::Local,
            vcpu_per_second_usd: 0.0,
            memory_gb_per_second_usd: 0.0,
            disk_gb_per_second_usd: 0.0,
            base_invocation_usd: 0.0,
        });
        let display_name = rate_card
            .display_name
            .clone()
            .unwrap_or_else(|| id.clone());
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
    ) -> (String, WorkloadMode, ResourceSpec, u64) {
        if let Some(store) = &self.state_store {
            if let Some(rec) = store.get(sandbox_id) {
                let cid = rec
                    .provider_instance_id
                    .unwrap_or_else(|| sandbox_id.to_string());
                let grace = rec
                    .drain_grace_secs
                    .unwrap_or(DEFAULT_DOCKER_DRAIN_GRACE_SECS);
                return (cid, rec.mode, rec.resources, grace);
            }
        }
        (
            sandbox_id.to_string(),
            fallback_mode,
            ResourceSpec::default(),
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
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        let resources = ReceiptResources::from_spec_and_duration_ms(resources_spec, metered_ms);
        let cost = self
            .catalog
            .as_ref()
            .and_then(|cat| cat.build_receipt_cost(DOCKER_PROVIDER_ID, &resources, None).ok())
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

            let (container_id, mode, resources, _) =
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
                docker_host,
                container_id,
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
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::Exec,
                        &resources,
                        exec_ms.max(1),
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

            let (container_id, mode, resources, _) =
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

            let (container_id, mode, resources, _) =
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

            let (container_id, mode, resources, _) =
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
                    let active_ms = inspected.active_duration_ms.unwrap_or(1);

                    let status_out = SandboxStatus {
                        sandbox_id: sandbox_id.to_string(),
                        provider_id: DOCKER_PROVIDER_ID.to_string(),
                        mode,
                        state,
                        exit_code,
                        active_duration_ms: inspected.active_duration_ms,
                        failure_code,
                    };
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        mode,
                        SandboxOperation::Status,
                        &resources,
                        active_ms.max(1),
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

            let (container_id, mode, resources, drain_grace_secs) =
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
                    };
                    let receipt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Worker,
                        SandboxOperation::Drain,
                        &resources,
                        drain_ms.max(1),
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

            let (container_id, mode, resources, _) =
                self.resolve_stateless_target(sandbox_id, WorkloadMode::Command);
            let docker_host = self.resolve_docker_host(
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                &resources,
            )?;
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
            "daytona" => effective_cfg.providers.daytona.enabled = true,
            "blaxel" => effective_cfg.providers.blaxel.enabled = true,
            "tensorlake" => effective_cfg.providers.tensorlake.enabled = true,
            "boat" => effective_cfg.providers.boat.enabled = true,
            "namespace" => effective_cfg.providers.namespace.enabled = true,
            other => {
                return Err(HourglassError::config(ConfigErrorKind::UnknownProvider {
                    provider_id: other.to_string(),
                }));
            }
        }
    }

    let creds: Arc<dyn CredentialSource> =
        Arc::new(EnvConfigCredentialSource::from_config(effective_cfg.clone())?);
    let mut providers: Vec<Arc<dyn SandboxProvider>> = Vec::new();

    if effective_cfg.providers.docker.enabled {
        providers.push(Arc::new(StatelessCliDockerProvider::new(
            Arc::clone(&creds),
            Some(catalog.clone()),
            state_store,
        )));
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

    Ok(providers)
}

/// Resolves the [`ReceiptSink`] and optional [`CliSandboxStateStore`] for an imperative CLI call.
pub fn build_cli_sink_and_state_store(
    config: &HourglassConfig,
    ledger_override: Option<&str>,
) -> Result<(Arc<dyn ReceiptSink>, Option<CliSandboxStateStore>), HourglassError> {
    if let Some(ledger_str) = ledger_override {
        let ledger_path = Path::new(ledger_str);
        let sink: Arc<dyn ReceiptSink> = Arc::new(LocalLedgerSink::open(ledger_path)?);
        let store = CliSandboxStateStore::from_ledger_path(ledger_path);
        return Ok((sink, store));
    }

    let configured_sink = sink_from_config(&config.telemetry).unwrap_or_else(|_| {
        Arc::new(NoopReceiptSink)
    });
    let store = if config.telemetry.sink == TelemetrySinkKind::LocalLedger {
        CliSandboxStateStore::from_ledger_path(&config.telemetry.ledger_path)
    } else {
        None
    };
    Ok((configured_sink, store))
}

/// Executes an imperative `hourglass sandbox <subcommand>` against production providers.
pub async fn run_sandbox_command(
    args: &SandboxCommandArgs,
    config: &HourglassConfig,
    catalog: &PricingCatalog,
) -> Result<String, HourglassError> {
    let explicit_provider = explicit_provider_from_action(&args.action);
    let explicit_slice: Vec<String> = explicit_provider.into_iter().collect();
    let (sink, state_store) = build_cli_sink_and_state_store(config, args.ledger.as_deref())?;
    let providers = build_cli_providers(config, catalog, &explicit_slice, state_store.clone())?;

    let router = SandboxRouter::builder()
        .providers(providers)
        .receipt_sink(sink)
        .pricing_catalog(catalog.clone())
        .default_strategy(config.default_strategy.clone())
        .build();

    run_sandbox_with_router(args, &router, state_store.as_ref()).await
}

/// Executes an imperative `hourglass sandbox <subcommand>` against an assembled [`SandboxRouter`].
pub async fn run_sandbox_with_router(
    args: &SandboxCommandArgs,
    router: &SandboxRouter,
    state_store: Option<&CliSandboxStateStore>,
) -> Result<String, HourglassError> {
    if let Some(store) = state_store {
        for rec in store.load_all().into_values() {
            router.register_sandbox(rec.sandbox_id, rec.provider_id, rec.mode);
        }
    }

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
            req.resources = ResourceSpec::new(create_args.vcpu, create_args.memory_mb);
            req.ttl_secs = create_args.ttl_secs;
            if let Some(grace) = create_args.drain_grace_secs {
                req.drain_grace_secs = Some(grace);
            }
            req.capabilities.min_isolation_tier = create_args.min_isolation.map(Into::into);
            req.capabilities.os_environment = create_args.os.map(Into::into);

            let strategy_override = create_args
                .provider
                .as_ref()
                .map(|p| RoutingStrategySpec::Explicit {
                    provider: p.trim().to_string(),
                });

            let envelope = match mode {
                WorkloadMode::Command => router.create(&req, strategy_override.as_ref()).await?,
                WorkloadMode::Worker => {
                    router
                        .spawn_worker(&req, strategy_override.as_ref())
                        .await?
                }
            };

            if let Some(store) = state_store {
                let _ = store.upsert(PersistedSandboxRecord {
                    sandbox_id: envelope.data.sandbox_id.clone(),
                    provider_id: envelope.data.provider_id.clone(),
                    provider_instance_id: envelope.data.provider_instance_id.clone(),
                    mode: envelope.data.mode,
                    resources: req.resources,
                    drain_grace_secs: req.drain_grace_secs,
                });
            }

            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Exec(exec_args) => {
            let mut req = ExecRequest::new(exec_args.argv.clone());
            req.cwd = exec_args.cwd.clone();
            req.env = parse_secret_env_pairs(&exec_args.env_vars)?;
            req.timeout_ms = exec_args.timeout_ms;

            let target_provider = resolve_target_provider(
                router,
                &exec_args.sandbox_id,
                exec_args.provider.as_deref(),
                fallback_explicit.as_deref(),
            );
            let envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .exec_on(&provider_id, &exec_args.sandbox_id, &req)
                        .await?
                }
                None => router.exec(&exec_args.sandbox_id, &req).await?,
            };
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

            let target_provider = resolve_target_provider(
                router,
                &write_args.sandbox_id,
                write_args.provider.as_deref(),
                fallback_explicit.as_deref(),
            );
            let envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .write_file_on(&provider_id, &write_args.sandbox_id, &req)
                        .await?
                }
                None => router.write_file(&write_args.sandbox_id, &req).await?,
            };
            let cli_env = envelope.map(|()| CliFileWriteAck {
                path: write_args.path.clone(),
                bytes_written,
            });
            format_outcome_envelope(&cli_env, args.format)
        }
        SandboxSubcommand::ReadFile(read_args) => {
            let target_provider = resolve_target_provider(
                router,
                &read_args.sandbox_id,
                read_args.provider.as_deref(),
                fallback_explicit.as_deref(),
            );
            let envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .read_file_on(&provider_id, &read_args.sandbox_id, &read_args.path)
                        .await?
                }
                None => {
                    router
                        .read_file(&read_args.sandbox_id, &read_args.path)
                        .await?
                }
            };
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
            );
            let envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .status_on(&provider_id, &target_args.sandbox_id)
                        .await?
                }
                None => router.status(&target_args.sandbox_id).await?,
            };
            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Drain(target_args) => {
            let target_provider = resolve_target_provider(
                router,
                &target_args.sandbox_id,
                target_args.provider.as_deref(),
                fallback_explicit.as_deref(),
            );
            let envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .drain_on(&provider_id, &target_args.sandbox_id)
                        .await?
                }
                None => router.drain(&target_args.sandbox_id).await?,
            };
            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Destroy(target_args) => {
            let target_provider = resolve_target_provider(
                router,
                &target_args.sandbox_id,
                target_args.provider.as_deref(),
                fallback_explicit.as_deref(),
            );
            let envelope = match target_provider {
                Some(provider_id) => {
                    router
                        .destroy_on(&provider_id, &target_args.sandbox_id)
                        .await?
                }
                None => router.destroy(&target_args.sandbox_id).await?,
            };
            if let Some(store) = state_store {
                store.remove(&target_args.sandbox_id);
            }
            let cli_env = envelope.map(|()| CliDestroyAck {
                sandbox_id: target_args.sandbox_id.clone(),
                destroyed: true,
            });
            format_outcome_envelope(&cli_env, args.format)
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

fn resolve_target_provider(
    router: &SandboxRouter,
    sandbox_id: &str,
    explicit_flag: Option<&str>,
    fallback_explicit_default: Option<&str>,
) -> Option<String> {
    if let Some(flag) = explicit_flag.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(flag.to_string());
    }
    if router.owner_provider_id(sandbox_id).is_some() {
        return None;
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
