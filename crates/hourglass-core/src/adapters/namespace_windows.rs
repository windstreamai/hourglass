//! Namespace Cloud Windows sandbox adapter (`https://us.compute.namespaceapis.com`).
//!
//! Implements [`SandboxProvider`] for ephemeral cloud Windows virtual machines
//! (`OsEnvironment::Windows`, `IsolationTier::MicroVm`, `BillingModel::Uptime`,
//! `Command` + `Worker` modes):
//! - Control-plane calls target Namespace's Connect-JSON `ComputeService` endpoints:
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/CreateInstance` (`shape.os = "windows"`, `machineArch = "amd64"`)
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/WaitInstanceSync`
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/DescribeInstance`
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/SuspendInstance` (graceful worker drain)
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/DestroyInstance`
//! - Command and binary-safe `/workspace` (`C:\workspace`) file operations execute over
//!   `POST /namespace.cloud.compute.v1beta.CommandService/RunCommandSync` using constant
//!   UTF-16LE `-EncodedCommand` PowerShell scripts with zero caller string interpolation.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::adapters::common::{
    build_powershell_encoded_argv, build_provider_receipt, bytes_with_client_deadline,
    drain_bytes_until, elapsed_ms, is_valid_sandbox_id, json_with_client_deadline,
    map_upstream_http_status, normalize_windows_workspace_path, populate_windows_exec_env,
    require_valid_sandbox_id, sanitize_windows_guest_env, send_with_client_deadline,
    validate_exec_argv, WindowsStdinSource, PS_DELETE_FILE_SCRIPT, PS_EXEC_BOOTSTRAP_SCRIPT,
    PS_READ_FILE_SCRIPT, PS_READ_GUEST_ENV_SCRIPT, PS_WRITE_FILE_SCRIPT, PS_WRITE_GUEST_ENV_SCRIPT,
    WINDOWS_MAX_INLINE_PAYLOAD_BYTES, WINDOWS_MAX_PERSISTED_ENV_BYTES, WINDOWS_WORKSPACE_ROOT,
};
use crate::config::{NamespaceWindowsProviderConfig, PricingCatalog};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
    ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment,
    OutcomeEnvelope, Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec, SandboxHandle,
    SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Namespace Cloud (Windows).
pub const PROVIDER_ID: &str = "namespace_windows";

const CREATE_INSTANCE_PATH: &str = "/namespace.cloud.compute.v1beta.ComputeService/CreateInstance";
const WAIT_INSTANCE_SYNC_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/WaitInstanceSync";
const DESCRIBE_INSTANCE_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/DescribeInstance";
const SUSPEND_INSTANCE_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/SuspendInstance";
const DESTROY_INSTANCE_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/DestroyInstance";
const RUN_COMMAND_PATH: &str = "/namespace.cloud.compute.v1beta.CommandService/RunCommandSync";

const MIN_WINDOWS_VCPU: u32 = 1;
const MIN_WINDOWS_MEMORY_MB: u64 = 2_048;
const MAX_WINDOWS_VCPU: u32 = 32;
const MAX_WINDOWS_MEMORY_MB: u64 = 131_072;
const MIN_WINDOWS_TTL_SECS: u64 = 60;
/// Maximum ephemeral Namespace Cloud Windows instance TTL (`7` days = `604,800` seconds).
pub const MAX_WINDOWS_TTL_SECS: u64 = 7 * 24 * 60 * 60;

fn compute_namespace_windows_deadline(
    now: chrono::DateTime<chrono::Utc>,
    ttl_secs: u64,
) -> Option<String> {
    if ttl_secs > MAX_WINDOWS_TTL_SECS {
        return None;
    }
    let clamped = ttl_secs.max(MIN_WINDOWS_TTL_SECS);
    let secs_i64 = i64::try_from(clamped).ok()?;
    let delta = chrono::TimeDelta::try_seconds(secs_i64)?;
    let deadline = now.checked_add_signed(delta)?;
    Some(deadline.to_rfc3339())
}
const DEFAULT_TEARDOWN_POLL_INTERVAL_MS: u64 = 200;
const DEFAULT_TEARDOWN_MAX_POLLS: u32 = 100;
const DEFAULT_CONTROL_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_PROVISION_WAIT_TIMEOUT: Duration = Duration::from_secs(180);
const DEFAULT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_EXEC_TRANSPORT_OVERHEAD: Duration = Duration::from_secs(10);
const DOCUMENTED_PURPOSE_COMMAND: &str = "hourglass ephemeral Windows sandbox [mode=command]";
const DOCUMENTED_PURPOSE_WORKER: &str = "hourglass ephemeral Windows sandbox [mode=worker]";

#[derive(Debug, Default, Clone, Copy)]
struct PartialNamespaceResources {
    vcpu: Option<f64>,
    memory_mb: Option<u64>,
}

impl PartialNamespaceResources {
    fn from_spec(spec: &ResourceSpec) -> Self {
        Self {
            vcpu: Some(spec.vcpu),
            memory_mb: Some(spec.memory_mb),
        }
    }

    fn merge_from(&mut self, newer: Self) {
        if newer.vcpu.is_some() {
            self.vcpu = newer.vcpu;
        }
        if newer.memory_mb.is_some() {
            self.memory_mb = newer.memory_mb;
        }
    }

    fn resolve(&self) -> Option<ResourceSpec> {
        Some(ResourceSpec {
            vcpu: self.vcpu?,
            memory_mb: self.memory_mb?,
            disk_mb: None,
            gpu: None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum DrainProvenance {
    #[default]
    None,
    /// `drain()` returned `Draining` before VM inactivity was confirmed.
    InFlight,
    /// Drain reached confirmed VM inactivity (`SUSPENDED` / `STOPPED` / `FAILED`).
    ConfirmedInactive,
}

#[derive(Clone)]
struct NamespaceWindowsSession {
    mode: Option<WorkloadMode>,
    command_endpoint: Option<String>,
    resources: ResourceSpec,
    partial_resources: PartialNamespaceResources,
    observed_resources: Option<ResourceSpec>,
    guest_env: BTreeMap<String, String>,
    guest_env_loaded: bool,
    drain_provenance: DrainProvenance,
    undrained_failure: Option<(FailureCode, Option<i32>)>,
    observed_unsolicited_stop: bool,
    accumulated_active_ms: u64,
    active_since: Option<Instant>,
    last_billed_at: Option<Instant>,
    paused_at: Option<Instant>,
}

fn duration_ms_between(earlier: Instant, later: Instant) -> u64 {
    u64::try_from(later.saturating_duration_since(earlier).as_millis()).unwrap_or(u64::MAX)
}

/// Namespace Cloud Windows [`SandboxProvider`] (`Windows`, `MicroVm`, `Uptime`).
pub struct NamespaceWindowsProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: NamespaceWindowsProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    teardown_poll_interval: Duration,
    teardown_max_polls: u32,
    control_http_timeout: Duration,
    provision_wait_timeout: Duration,
    cleanup_timeout: Duration,
    default_exec_timeout: Duration,
    exec_transport_overhead: Duration,
    sessions: RwLock<HashMap<String, NamespaceWindowsSession>>,
}

impl std::fmt::Debug for NamespaceWindowsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NamespaceWindowsProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("os_environment", &self.capabilities.os_environment)
            .field("region", &self.config.region)
            .finish()
    }
}

impl NamespaceWindowsProvider {
    /// Returns the static capability posture for Namespace Cloud Windows VMs.
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Windows,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: true,
            gpu_models: Vec::new(),
            max_gpus: 0,
        }
    }

    /// Creates a [`NamespaceWindowsProvider`] with default configuration and built-in [`PricingCatalog`].
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            NamespaceWindowsProviderConfig {
                enabled: true,
                ..NamespaceWindowsProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`NamespaceWindowsProvider`] with explicit [`NamespaceWindowsProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: NamespaceWindowsProviderConfig,
        pricing_catalog: Option<PricingCatalog>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            capabilities: Self::default_capabilities(),
            credentials,
            http,
            config,
            pricing_catalog,
            teardown_poll_interval: Duration::from_millis(DEFAULT_TEARDOWN_POLL_INTERVAL_MS),
            teardown_max_polls: DEFAULT_TEARDOWN_MAX_POLLS,
            control_http_timeout: DEFAULT_CONTROL_HTTP_TIMEOUT,
            provision_wait_timeout: DEFAULT_PROVISION_WAIT_TIMEOUT,
            cleanup_timeout: DEFAULT_CLEANUP_TIMEOUT,
            default_exec_timeout: DEFAULT_EXEC_TIMEOUT,
            exec_transport_overhead: DEFAULT_EXEC_TRANSPORT_OVERHEAD,
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the client-side wall-clock HTTP deadlines for control-plane calls,
    /// synchronous boot wait, best-effort cleanup, default command execution, and transport overhead.
    pub fn with_http_timeouts(
        mut self,
        control_http_timeout: Duration,
        provision_wait_timeout: Duration,
        cleanup_timeout: Duration,
        default_exec_timeout: Duration,
        exec_transport_overhead: Duration,
    ) -> Self {
        self.control_http_timeout = control_http_timeout.max(Duration::from_millis(1));
        self.provision_wait_timeout = provision_wait_timeout.max(Duration::from_millis(1));
        self.cleanup_timeout = cleanup_timeout.max(Duration::from_millis(1));
        self.default_exec_timeout = default_exec_timeout.max(Duration::from_millis(1));
        self.exec_transport_overhead = exec_transport_overhead;
        self
    }

    fn rpc_transport_deadline(&self, timeout_ms: Option<u64>, step: DiagnosticStep) -> Duration {
        let base = match timeout_ms {
            Some(ms) if step == DiagnosticStep::Exec => Duration::from_millis(ms.max(1)),
            Some(ms) => Duration::from_millis(ms.max(1)).min(self.control_http_timeout),
            None => self.default_exec_timeout,
        };
        base.saturating_add(self.exec_transport_overhead)
            .max(Duration::from_millis(1))
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Returns the number of currently tracked sandbox sessions in memory.
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    #[cfg(test)]
    fn with_teardown_polling(mut self, poll_interval: Duration, max_polls: u32) -> Self {
        self.teardown_poll_interval = poll_interval;
        self.teardown_max_polls = max_polls.max(1);
        self
    }

    fn resolve_creds(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(String, String, String), HourglassError> {
        let creds = self
            .credentials
            .resolve(PROVIDER_ID, &RequestAuthContext::default())
            .map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    sandbox_id.clone(),
                    mode,
                    operation,
                    resources_spec,
                )
            })?;

        match creds {
            ProviderCredentials::Namespace {
                api_token,
                api_base_url,
                macos_arch,
                ..
            } => {
                let token = api_token.trim().to_string();
                let base = self
                    .config
                    .api_base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&api_base_url)
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                let arch = self
                    .config
                    .windows_arch
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        let candidate = macos_arch.trim();
                        if candidate.is_empty() || candidate.eq_ignore_ascii_case("arm64") {
                            "amd64"
                        } else {
                            candidate
                        }
                    })
                    .to_string();
                if token.is_empty() || base.is_empty() || arch.is_empty() {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::AuthFailed,
                        DiagnosticStep::Auth,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        sandbox_id,
                        mode,
                        operation,
                        resources_spec,
                    ));
                }
                Ok((token, base, arch))
            }
            _ => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::AuthFailed,
                    DiagnosticStep::Auth,
                );
                Err(self.attach_failure_receipt(err, sandbox_id, mode, operation, resources_spec))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_command_rpc(
        &self,
        instance_id: &str,
        command_endpoint: Option<&str>,
        argv: &[String],
        env: &BTreeMap<String, String>,
        timeout_ms: Option<u64>,
        step: DiagnosticStep,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(NamespaceRunCommandResponse, u64), HourglassError> {
        let (token, base_url, _) = self.resolve_creds(
            Some(instance_id.to_string()),
            WorkloadMode::Command,
            operation,
            resources_spec,
        )?;
        let cmd_base = command_endpoint
            .map(str::to_string)
            .or_else(|| self.session(instance_id).and_then(|s| s.command_endpoint))
            .unwrap_or(base_url);
        let url = format!("{cmd_base}{RUN_COMMAND_PATH}");
        let payload = NamespaceRunCommandRequest {
            instance_id,
            command: NamespaceCommandSpec { command: argv, env },
            timeout_ms,
        };
        let started = Instant::now();
        let rpc_deadline = self.rpc_transport_deadline(timeout_ms, step);
        let (response, rpc_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http
                .post(&url)
                .bearer_auth(&token)
                .header("Connect-Protocol-Version", "1")
                .json(&payload),
            rpc_deadline,
            step,
        )
        .await
        .map_err(|hg_err| {
            self.attach_failure_receipt(
                hg_err,
                Some(instance_id.to_string()),
                WorkloadMode::Command,
                operation,
                resources_spec,
            )
        })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, rpc_dl).await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, Some(instance_id), step);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(instance_id.to_string()),
                WorkloadMode::Command,
                operation,
                resources_spec,
            ));
        }

        let parsed: NamespaceRunCommandResponse =
            json_with_client_deadline(PROVIDER_ID, response, rpc_dl, step)
                .await
                .map_err(|err| {
                    self.attach_failure_receipt(
                        err,
                        Some(instance_id.to_string()),
                        WorkloadMode::Command,
                        operation,
                        resources_spec,
                    )
                })?;
        Ok((parsed, elapsed_ms(started).max(1)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_guest_bytes_chunked(
        &self,
        sandbox_id: &str,
        command_endpoint: Option<&str>,
        guest_path: &str,
        contents: &[u8],
        timeout_ms: Option<u64>,
        step: DiagnosticStep,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<u64, HourglassError> {
        let argv = build_powershell_encoded_argv(PS_WRITE_FILE_SCRIPT);
        let chunks: Vec<&[u8]> = if contents.is_empty() {
            vec![&[]]
        } else {
            contents.chunks(WINDOWS_MAX_INLINE_PAYLOAD_BYTES).collect()
        };
        let mut total_io_ms = 0u64;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mode = if idx == 0 { "truncate" } else { "append" };
            let mut io_env = BTreeMap::new();
            io_env.insert("HG_IO_PATH".to_string(), guest_path.to_string());
            io_env.insert("HG_IO_MODE".to_string(), mode.to_string());
            io_env.insert("HG_IO_B64".to_string(), BASE64_STANDARD.encode(chunk));

            let (parsed, chunk_ms) = self
                .run_command_rpc(
                    sandbox_id,
                    command_endpoint,
                    &argv,
                    &io_env,
                    timeout_ms,
                    step,
                    operation,
                    resources_spec,
                )
                .await?;
            total_io_ms = total_io_ms.saturating_add(chunk_ms);
            let write_exit = parsed
                .exit_status
                .map(|es| es.code)
                .or(parsed.exit_code)
                .unwrap_or(0);
            if write_exit != 0 {
                let err = HourglassError::provider(PROVIDER_ID, FailureCode::FileIoError, step);
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    operation,
                    resources_spec,
                ));
            }
        }
        Ok(total_io_ms.max(1))
    }

    async fn best_effort_delete_guest_file(
        &self,
        sandbox_id: &str,
        command_endpoint: Option<&str>,
        guest_path: &str,
        resources_spec: &ResourceSpec,
    ) {
        let mut io_env = BTreeMap::new();
        io_env.insert("HG_IO_PATH".to_string(), guest_path.to_string());
        let argv = build_powershell_encoded_argv(PS_DELETE_FILE_SCRIPT);
        let cleanup_ms = u64::try_from(self.cleanup_timeout.as_millis())
            .unwrap_or(5_000)
            .clamp(1, 5_000);
        let _ = tokio::time::timeout(
            self.cleanup_timeout,
            self.run_command_rpc(
                sandbox_id,
                command_endpoint,
                &argv,
                &io_env,
                Some(cleanup_ms),
                DiagnosticStep::Exec,
                SandboxOperation::Exec,
                resources_spec,
            ),
        )
        .await;
    }

    async fn persist_guest_env_chunked(
        &self,
        sandbox_id: &str,
        command_endpoint: Option<&str>,
        guest_env: &BTreeMap<String, String>,
        resources_spec: &ResourceSpec,
    ) -> Result<u64, HourglassError> {
        let json_bytes = serde_json::to_vec(guest_env).map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Create,
                resources_spec,
            )
        })?;
        if json_bytes.len() > WINDOWS_MAX_PERSISTED_ENV_BYTES {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Provision,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Create,
                resources_spec,
            ));
        }

        let argv = build_powershell_encoded_argv(PS_WRITE_GUEST_ENV_SCRIPT);
        let chunks: Vec<&[u8]> = if json_bytes.is_empty() {
            vec![&[]]
        } else {
            json_bytes
                .chunks(WINDOWS_MAX_INLINE_PAYLOAD_BYTES)
                .collect()
        };
        let mut total_ms = 0u64;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mode = if idx == 0 { "truncate" } else { "append" };
            let mut io_env = BTreeMap::new();
            io_env.insert("HG_IO_MODE".to_string(), mode.to_string());
            io_env.insert("HG_IO_B64".to_string(), BASE64_STANDARD.encode(chunk));

            let (parsed, chunk_ms) = self
                .run_command_rpc(
                    sandbox_id,
                    command_endpoint,
                    &argv,
                    &io_env,
                    Some(30_000),
                    DiagnosticStep::Provision,
                    SandboxOperation::Create,
                    resources_spec,
                )
                .await?;
            total_ms = total_ms.saturating_add(chunk_ms);
            let write_exit = parsed
                .exit_status
                .map(|es| es.code)
                .or(parsed.exit_code)
                .unwrap_or(0);
            if write_exit != 0 {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Provision,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Create,
                    resources_spec,
                ));
            }
        }
        Ok(total_ms.max(1))
    }

    async fn load_persisted_guest_env(
        &self,
        sandbox_id: &str,
        command_endpoint: Option<&str>,
        timeout_ms: Option<u64>,
        resources_spec: &ResourceSpec,
    ) -> Result<(BTreeMap<String, String>, u64), HourglassError> {
        let argv = build_powershell_encoded_argv(PS_READ_GUEST_ENV_SCRIPT);
        let empty_env = BTreeMap::new();
        let (parsed, rpc_ms) = self
            .run_command_rpc(
                sandbox_id,
                command_endpoint,
                &argv,
                &empty_env,
                timeout_ms.or(Some(30_000)),
                DiagnosticStep::Exec,
                SandboxOperation::Exec,
                resources_spec,
            )
            .await?;
        let read_exit = parsed
            .exit_status
            .map(|es| es.code)
            .or(parsed.exit_code)
            .unwrap_or(0);
        if read_exit != 0 {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                resources_spec,
            ));
        }

        let decoded_stdout =
            String::from_utf8_lossy(&decode_connect_bytes_field(&parsed.stdout)).into_owned();
        let trimmed: String = decoded_stdout
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if trimmed.is_empty() {
            return Ok((BTreeMap::new(), rpc_ms));
        }
        if trimmed.len() > (WINDOWS_MAX_PERSISTED_ENV_BYTES * 4) / 3 + 16 {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                resources_spec,
            ));
        }

        let json_bytes = BASE64_STANDARD.decode(trimmed.as_bytes()).map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                resources_spec,
            )
        })?;
        let raw_map: BTreeMap<String, String> =
            serde_json::from_slice(&json_bytes).map_err(|_| {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::InternalError,
                    DiagnosticStep::Exec,
                );
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    resources_spec,
                )
            })?;
        Ok((sanitize_windows_guest_env(&raw_map), rpc_ms))
    }

    async fn ensure_session(
        &self,
        instance_id: &str,
        fallback_mode: WorkloadMode,
        step: DiagnosticStep,
        operation: SandboxOperation,
    ) -> Result<NamespaceWindowsSession, HourglassError> {
        if let Some(existing) = self.session(instance_id) {
            if existing.mode.is_some() {
                return Ok(existing);
            }
        }

        let fallback_resources = default_namespace_windows_resources();
        require_valid_sandbox_id(PROVIDER_ID, instance_id, step).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(instance_id.to_string()),
                fallback_mode,
                operation,
                &fallback_resources,
            )
        })?;
        let (token, base_url, _) = self.resolve_creds(
            Some(instance_id.to_string()),
            fallback_mode,
            operation,
            &fallback_resources,
        )?;

        let url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
        let (response, desc_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http
                .post(&url)
                .bearer_auth(&token)
                .header("Connect-Protocol-Version", "1")
                .json(&NamespaceInstanceIdRequest { instance_id }),
            self.control_http_timeout,
            step,
        )
        .await
        .map_err(|hg_err| {
            self.attach_failure_receipt(
                hg_err,
                Some(instance_id.to_string()),
                fallback_mode,
                operation,
                &fallback_resources,
            )
        })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, desc_dl).await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, Some(instance_id), step);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(instance_id.to_string()),
                fallback_mode,
                operation,
                &fallback_resources,
            ));
        }

        let parsed: NamespaceInstanceEnvelope =
            json_with_client_deadline(PROVIDER_ID, response, desc_dl, step)
                .await
                .map_err(|err| {
                    self.attach_failure_receipt(
                        err,
                        Some(instance_id.to_string()),
                        fallback_mode,
                        operation,
                        &fallback_resources,
                    )
                })?;

        let parsed_partial = parse_partial_namespace_resources(&parsed);
        let observed_resources = parsed_partial.resolve();
        let resources = observed_resources
            .clone()
            .unwrap_or_else(|| extract_resources_from_envelope(&parsed, &fallback_resources));
        let observed_mode = extract_namespace_workload_mode(&parsed);
        let raw_lifecycle = parsed
            .metadata
            .as_ref()
            .and_then(|m| m.lifecycle.as_deref());
        let has_explicit_lifecycle = raw_lifecycle.map(str::trim).is_some_and(|s| !s.is_empty());
        let state = map_namespace_state(raw_lifecycle);
        let is_inactive = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        let should_meter = has_explicit_lifecycle && !is_inactive;
        let command_endpoint = normalize_endpoint(
            parsed
                .extended_metadata
                .as_ref()
                .and_then(|em| em.command_service_endpoint.clone()),
        );
        let (recovered_state, recovered_ec, recovered_fc) =
            resolve_namespace_status_and_diagnostics(
                observed_mode.unwrap_or(fallback_mode),
                raw_lifecycle,
                &parsed,
                false,
            );
        let undrained_failure = (recovered_state == SandboxState::Failed).then(|| {
            (
                recovered_fc.unwrap_or(FailureCode::WorkerEntrypointFailed),
                recovered_ec,
            )
        });
        let now = Instant::now();
        let recovered = NamespaceWindowsSession {
            mode: observed_mode,
            command_endpoint: command_endpoint.clone(),
            resources: resources.clone(),
            partial_resources: parsed_partial,
            observed_resources: observed_resources.clone(),
            guest_env: BTreeMap::new(),
            guest_env_loaded: observed_mode != Some(WorkloadMode::Command),
            drain_provenance: DrainProvenance::None,
            undrained_failure,
            observed_unsolicited_stop: is_inactive,
            accumulated_active_ms: 0,
            active_since: should_meter.then_some(now),
            last_billed_at: should_meter.then_some(now),
            paused_at: is_inactive.then_some(now),
        };

        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(instance_id) {
            if existing.drain_provenance == DrainProvenance::None {
                if undrained_failure.is_some() {
                    existing.undrained_failure = undrained_failure;
                }
                if is_inactive {
                    existing.observed_unsolicited_stop = true;
                }
            }
            existing.partial_resources.merge_from(parsed_partial);
            if let Some(obs) = existing.partial_resources.resolve() {
                existing.observed_resources = Some(obs);
            }
            existing.resources = existing.observed_resources.clone().unwrap_or(resources);
            if existing.command_endpoint.is_none() {
                existing.command_endpoint = command_endpoint;
            }
            if existing.mode.is_none() && observed_mode.is_some() {
                existing.mode = observed_mode;
                existing.guest_env_loaded = observed_mode != Some(WorkloadMode::Command);
            }
            return Ok(existing.clone());
        }
        guard.insert(instance_id.to_string(), recovered.clone());
        Ok(recovered)
    }

    async fn best_effort_destroy_instance(&self, base_url: &str, token: &str, instance_id: &str) {
        let destroy_url = format!("{base_url}{DESTROY_INSTANCE_PATH}");
        let desc_url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
        let cleanup_cap = self.cleanup_timeout;
        let _ = tokio::time::timeout(cleanup_cap, async {
            let Ok((resp, del_dl)) = send_with_client_deadline(
                PROVIDER_ID,
                self.http
                    .post(&destroy_url)
                    .bearer_auth(token)
                    .header("Connect-Protocol-Version", "1")
                    .json(&NamespaceInstanceIdRequest { instance_id }),
                cleanup_cap,
                DiagnosticStep::Teardown,
            )
            .await
            else {
                return;
            };
            let status = resp.status();
            let _ = drain_bytes_until(resp, del_dl).await;
            if status == reqwest::StatusCode::NOT_FOUND || !status.is_success() {
                return;
            }

            let poll_cap = self.teardown_max_polls.clamp(1, 5);
            for attempt in 0..poll_cap {
                let Ok((desc_resp, poll_dl)) = send_with_client_deadline(
                    PROVIDER_ID,
                    self.http
                        .post(&desc_url)
                        .bearer_auth(token)
                        .header("Connect-Protocol-Version", "1")
                        .json(&NamespaceInstanceIdRequest { instance_id }),
                    cleanup_cap,
                    DiagnosticStep::Teardown,
                )
                .await
                else {
                    break;
                };
                if desc_resp.status() == reqwest::StatusCode::NOT_FOUND
                    || !desc_resp.status().is_success()
                {
                    let _ = drain_bytes_until(desc_resp, poll_dl).await;
                    break;
                }
                let Ok(env) = json_with_client_deadline::<NamespaceInstanceEnvelope>(
                    PROVIDER_ID,
                    desc_resp,
                    poll_dl,
                    DiagnosticStep::Teardown,
                )
                .await
                else {
                    break;
                };
                let lifecycle = env.metadata.as_ref().and_then(|m| m.lifecycle.as_deref());
                if is_terminal_destroyed_lifecycle(lifecycle) {
                    break;
                }
                if attempt + 1 < poll_cap {
                    tokio::time::sleep(self.teardown_poll_interval).await;
                }
            }
        })
        .await;
    }

    fn session(&self, sandbox_id: &str) -> Option<NamespaceWindowsSession> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    fn record_active_operation_ms(
        &self,
        sandbox_id: &str,
        op_started: Instant,
        op_ms: u64,
        had_session: bool,
    ) -> u64 {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let Some(session) = guard.get_mut(sandbox_id) else {
            return op_ms;
        };
        if !had_session {
            session.drain_provenance = DrainProvenance::None;
            session.undrained_failure = None;
            session.observed_unsolicited_stop = false;
            if session.active_since.is_none() {
                session.active_since = Some(op_started.min(now));
            }
            session.last_billed_at = Some(now);
            return op_ms;
        }
        if session.active_since.is_some() {
            let delta = session
                .last_billed_at
                .map(|t| duration_ms_between(t, now))
                .unwrap_or(op_ms);
            if session.last_billed_at.is_none_or(|t| now > t) {
                session.last_billed_at = Some(now);
            }
            delta
        } else if session.paused_at.is_some_and(|p| op_started < p) {
            0
        } else {
            session.drain_provenance = DrainProvenance::None;
            session.undrained_failure = None;
            session.observed_unsolicited_stop = false;
            session.paused_at = None;
            session.active_since = Some(op_started.min(now));
            session.last_billed_at = Some(now);
            op_ms
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn pause_session_on_drain(
        &self,
        sandbox_id: &str,
        drain_ms: u64,
        resources: ResourceSpec,
        partial_resources: PartialNamespaceResources,
        observed_resources: Option<ResourceSpec>,
        mark_drained: bool,
        failed_details: Option<(FailureCode, Option<i32>)>,
    ) -> (Option<u64>, u64) {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
            if mark_drained && failed_details.is_none() {
                existing.drain_provenance = DrainProvenance::ConfirmedInactive;
            } else if let Some(fd) = failed_details {
                existing.undrained_failure = Some(fd);
            }
            existing.partial_resources.merge_from(partial_resources);
            if let Some(obs) = existing.partial_resources.resolve().or(observed_resources) {
                existing.observed_resources = Some(obs);
            }
            existing.resources = existing.observed_resources.clone().unwrap_or(resources);
            if let Some(since) = existing.active_since.take() {
                existing.accumulated_active_ms = existing
                    .accumulated_active_ms
                    .saturating_add(duration_ms_between(since, now))
                    .max(1);
                existing.paused_at = Some(now);
                let billed = existing
                    .last_billed_at
                    .take()
                    .map(|t| duration_ms_between(t, now))
                    .unwrap_or(drain_ms);
                (Some(existing.accumulated_active_ms), billed)
            } else {
                existing.last_billed_at = None;
                if existing.paused_at.is_none() {
                    existing.paused_at = Some(now);
                }
                (Some(existing.accumulated_active_ms.max(1)), 0)
            }
        } else {
            guard.insert(
                sandbox_id.to_string(),
                NamespaceWindowsSession {
                    mode: Some(WorkloadMode::Worker),
                    command_endpoint: None,
                    resources,
                    partial_resources,
                    observed_resources,
                    guest_env: BTreeMap::new(),
                    guest_env_loaded: true,
                    drain_provenance: if mark_drained && failed_details.is_none() {
                        DrainProvenance::ConfirmedInactive
                    } else {
                        DrainProvenance::None
                    },
                    undrained_failure: failed_details,
                    observed_unsolicited_stop: !mark_drained,
                    accumulated_active_ms: drain_ms.max(1),
                    active_since: None,
                    last_billed_at: None,
                    paused_at: Some(now),
                },
            );
            (Some(drain_ms.max(1)), drain_ms)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_draining_session_ms(
        &self,
        sandbox_id: &str,
        drain_ms: u64,
        resources: ResourceSpec,
        partial_resources: PartialNamespaceResources,
        observed_resources: Option<ResourceSpec>,
        mark_drained: bool,
        failed_details: Option<(FailureCode, Option<i32>)>,
    ) -> (Option<u64>, u64) {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
            if mark_drained && failed_details.is_none() {
                existing.drain_provenance = DrainProvenance::InFlight;
            } else if let Some(fd) = failed_details {
                existing.undrained_failure = Some(fd);
            }
            existing.partial_resources.merge_from(partial_resources);
            if let Some(obs) = existing.partial_resources.resolve().or(observed_resources) {
                existing.observed_resources = Some(obs);
            }
            existing.resources = existing.observed_resources.clone().unwrap_or(resources);
            if let Some(since) = existing.active_since {
                let active = existing
                    .accumulated_active_ms
                    .saturating_add(duration_ms_between(since, now))
                    .max(1);
                let billed = existing
                    .last_billed_at
                    .map(|t| duration_ms_between(t, now))
                    .unwrap_or(drain_ms);
                if existing.last_billed_at.is_none_or(|t| now > t) {
                    existing.last_billed_at = Some(now);
                }
                (Some(active), billed)
            } else {
                existing.paused_at = None;
                existing.active_since = Some(now);
                existing.last_billed_at = Some(now);
                (Some(existing.accumulated_active_ms.max(1)), 0)
            }
        } else {
            guard.insert(
                sandbox_id.to_string(),
                NamespaceWindowsSession {
                    mode: Some(WorkloadMode::Worker),
                    command_endpoint: None,
                    resources,
                    partial_resources,
                    observed_resources,
                    guest_env: BTreeMap::new(),
                    guest_env_loaded: true,
                    drain_provenance: if mark_drained && failed_details.is_none() {
                        DrainProvenance::InFlight
                    } else {
                        DrainProvenance::None
                    },
                    undrained_failure: failed_details,
                    observed_unsolicited_stop: !mark_drained,
                    accumulated_active_ms: 0,
                    active_since: Some(now),
                    last_billed_at: Some(now),
                    paused_at: None,
                },
            );
            (Some(drain_ms.max(1)), drain_ms)
        }
    }

    fn finish_session_teardown_ms(&self, sandbox_id: &str, teardown_ms: u64) -> u64 {
        let now = Instant::now();
        let removed = self
            .sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);
        match removed {
            Some(s) if s.active_since.is_some() => s
                .last_billed_at
                .map(|t| duration_ms_between(t, now))
                .unwrap_or(teardown_ms),
            Some(_) => 0,
            None => teardown_ms,
        }
    }

    fn require_command_mode(
        &self,
        sandbox_id: &str,
        session_mode: Option<WorkloadMode>,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(), HourglassError> {
        if session_mode == Some(WorkloadMode::Command) {
            return Ok(());
        }
        let receipt_mode = session_mode.unwrap_or(WorkloadMode::Command);
        let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Command,
        });
        Err(self.attach_failure_receipt(
            err,
            Some(sandbox_id.to_string()),
            receipt_mode,
            operation,
            resources_spec,
        ))
    }

    fn require_worker_mode(
        &self,
        sandbox_id: &str,
        session_mode: Option<WorkloadMode>,
        resources_spec: &ResourceSpec,
    ) -> Result<(), HourglassError> {
        if session_mode == Some(WorkloadMode::Worker) {
            return Ok(());
        }
        let receipt_mode = session_mode.unwrap_or(WorkloadMode::Worker);
        let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
        });
        Err(self.attach_failure_receipt(
            err,
            Some(sandbox_id.to_string()),
            receipt_mode,
            SandboxOperation::Drain,
            resources_spec,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        metered_ms: u64,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        build_provider_receipt(
            PROVIDER_ID,
            BillingModel::Uptime,
            self.pricing_catalog.as_ref(),
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            metered_ms,
            timings,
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
    ) -> HourglassError {
        if err.receipt().is_some() {
            return err;
        }
        let outcome = err.to_receipt_outcome();
        let rcpt = self.make_receipt(
            sandbox_id,
            mode,
            operation,
            false,
            resources_spec,
            0,
            ReceiptTimings::default(),
            outcome,
        );
        err.with_receipt(rcpt)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceCreateInstanceRequest<'a> {
    shape: NamespaceShape<'a>,
    documented_purpose: &'static str,
    deadline: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_policy: Option<NamespaceNetworkPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    applications: Vec<NamespaceApplicationRequest<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceNetworkPolicy {
    egress: NamespaceEgressPolicySpec,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceEgressPolicySpec {
    mode: &'static str,
    rules: &'static [NamespaceEgressRule],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceEgressRule {}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceApplicationRequest<'a> {
    name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    image_ref: Option<&'a str>,
    command: &'a str,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    args: &'a [String],
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    environment: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceShape<'a> {
    os: &'static str,
    machine_arch: &'a str,
    virtual_cpu: u32,
    memory_megabytes: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceResponseShape {
    #[serde(default)]
    virtual_cpu: Option<u32>,
    #[serde(default)]
    memory_megabytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceInstanceEnvelope {
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default)]
    documented_purpose: Option<String>,
    #[serde(default)]
    applications: Vec<NamespaceResponseApplication>,
    #[serde(default)]
    shape: Option<NamespaceResponseShape>,
    #[serde(default)]
    metadata: Option<NamespaceInstanceMeta>,
    #[serde(default)]
    extended_metadata: Option<NamespaceExtendedMeta>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceInstanceMeta {
    #[serde(default)]
    instance_id: String,
    #[serde(default, alias = "status")]
    lifecycle: Option<String>,
    #[serde(
        default,
        alias = "failure_reason",
        alias = "error_message",
        alias = "error"
    )]
    failure_reason: Option<String>,
    #[serde(default)]
    documented_purpose: Option<String>,
    #[serde(default)]
    applications: Vec<NamespaceResponseApplication>,
    #[serde(default)]
    shape: Option<NamespaceResponseShape>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceResponseApplication {
    #[serde(default)]
    name: String,
    #[serde(default, alias = "state")]
    status: Option<String>,
    #[serde(default, alias = "exit_code")]
    exit_code: Option<i32>,
    #[serde(default, alias = "failure_reason", alias = "reason")]
    error: Option<String>,
}

fn extract_namespace_workload_mode(env: &NamespaceInstanceEnvelope) -> Option<WorkloadMode> {
    if let Some(purpose) = env
        .metadata
        .as_ref()
        .and_then(|m| m.documented_purpose.as_deref())
        .or(env.documented_purpose.as_deref())
    {
        let lower = purpose.to_ascii_lowercase();
        if lower.contains("[mode=worker]") {
            return Some(WorkloadMode::Worker);
        }
        if lower.contains("[mode=command]") {
            return Some(WorkloadMode::Command);
        }
    }
    let apps = env
        .metadata
        .as_ref()
        .map(|m| m.applications.as_slice())
        .filter(|a| !a.is_empty())
        .unwrap_or(env.applications.as_slice());
    for app in apps {
        if app.name.eq_ignore_ascii_case("hourglass-worker") {
            return Some(WorkloadMode::Worker);
        }
        if app.name.eq_ignore_ascii_case("hourglass-command") {
            return Some(WorkloadMode::Command);
        }
    }
    None
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceExtendedMeta {
    #[serde(default)]
    command_service_endpoint: Option<String>,
}

#[derive(Deserialize)]
struct NamespaceConnectErrorCode {
    #[serde(default)]
    code: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceInstanceIdRequest<'a> {
    instance_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceRunCommandRequest<'a> {
    instance_id: &'a str,
    command: NamespaceCommandSpec<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceCommandSpec<'a> {
    command: &'a [String],
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceExitStatus {
    #[serde(default)]
    code: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceRunCommandResponse {
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    exit_status: Option<NamespaceExitStatus>,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
}

fn default_namespace_windows_resources() -> ResourceSpec {
    ResourceSpec::new(f64::from(MIN_WINDOWS_VCPU), MIN_WINDOWS_MEMORY_MB)
}

fn max_namespace_windows_resources() -> ResourceSpec {
    ResourceSpec {
        vcpu: f64::from(MAX_WINDOWS_VCPU),
        memory_mb: MAX_WINDOWS_MEMORY_MB,
        disk_mb: None,
        gpu: None,
    }
}

fn provisioned_namespace_windows_resources(
    requested: &ResourceSpec,
    min_resources: Option<&ResourceSpec>,
) -> ResourceSpec {
    let min_vcpu_req = min_resources
        .map(|m| m.vcpu)
        .filter(|&v| v.is_finite() && v > 0.0)
        .unwrap_or(0.0);
    let req_vcpu = if requested.vcpu.is_finite() && requested.vcpu > 0.0 {
        requested.vcpu
    } else {
        0.0
    };
    let target_vcpu = req_vcpu.max(min_vcpu_req);
    let vcpu = (target_vcpu.ceil() as u32).clamp(MIN_WINDOWS_VCPU, MAX_WINDOWS_VCPU);
    let min_mem_req = min_resources.map(|m| m.memory_mb).unwrap_or(0);
    let memory_mb = requested
        .memory_mb
        .max(min_mem_req)
        .clamp(MIN_WINDOWS_MEMORY_MB, MAX_WINDOWS_MEMORY_MB);
    ResourceSpec {
        vcpu: f64::from(vcpu),
        memory_mb,
        disk_mb: None,
        gpu: None,
    }
}

fn parse_partial_namespace_resources(env: &NamespaceInstanceEnvelope) -> PartialNamespaceResources {
    let shape = env
        .metadata
        .as_ref()
        .and_then(|m| m.shape.as_ref())
        .or(env.shape.as_ref());
    PartialNamespaceResources {
        vcpu: shape
            .and_then(|s| s.virtual_cpu)
            .filter(|&v| v > 0)
            .map(f64::from),
        memory_mb: shape.and_then(|s| s.memory_megabytes).filter(|&m| m > 0),
    }
}

fn extract_observed_resources_from_envelope(
    env: &NamespaceInstanceEnvelope,
    known: Option<&ResourceSpec>,
) -> Option<ResourceSpec> {
    let mut acc = known
        .map(PartialNamespaceResources::from_spec)
        .unwrap_or_default();
    acc.merge_from(parse_partial_namespace_resources(env));
    acc.resolve()
}

fn extract_resources_from_envelope(
    env: &NamespaceInstanceEnvelope,
    fallback: &ResourceSpec,
) -> ResourceSpec {
    extract_observed_resources_from_envelope(env, Some(fallback)).unwrap_or(ResourceSpec {
        vcpu: fallback.vcpu,
        memory_mb: fallback.memory_mb,
        disk_mb: None,
        gpu: None,
    })
}

fn normalize_endpoint(raw: Option<String>) -> Option<String> {
    raw.map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
}

fn is_connect_not_found_body(body: &[u8]) -> bool {
    serde_json::from_slice::<NamespaceConnectErrorCode>(body)
        .map(|err| err.code.trim().eq_ignore_ascii_case("not_found"))
        .unwrap_or(false)
}

fn is_terminal_destroyed_lifecycle(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|s| s.trim().to_ascii_uppercase()).as_deref(),
        Some("DESTROYED" | "STOPPED" | "TERMINATED")
    )
}

fn decode_connect_bytes_field(raw: &str) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    match BASE64_STANDARD.decode(raw.trim()) {
        Ok(bytes) => bytes,
        Err(_) => raw.as_bytes().to_vec(),
    }
}

fn map_namespace_state(raw: Option<&str>) -> SandboxState {
    match raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .as_deref()
    {
        Some("READY" | "RUNNING") => SandboxState::Running,
        Some("ACCEPTED" | "CREATE_PENDING" | "STARTING") | None => SandboxState::Pending,
        Some("SUSPENDING" | "STOPPING" | "DRAINING" | "DESTROYING") => SandboxState::Draining,
        Some("SUSPENDED" | "DESTROYED" | "STOPPED" | "TERMINATED") => SandboxState::Stopped,
        _ => SandboxState::Failed,
    }
}

fn resolve_namespace_status_and_diagnostics(
    mode: WorkloadMode,
    lifecycle: Option<&str>,
    env: &NamespaceInstanceEnvelope,
    was_drained: bool,
) -> (SandboxState, Option<i32>, Option<FailureCode>) {
    let vm_state = map_namespace_state(lifecycle);
    if mode == WorkloadMode::Worker {
        let apps = env
            .metadata
            .as_ref()
            .map(|m| m.applications.as_slice())
            .filter(|a| !a.is_empty())
            .unwrap_or(env.applications.as_slice());
        if let Some(app) = apps
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case("hourglass-worker"))
            .or_else(|| apps.first())
        {
            let app_status = app
                .status
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_uppercase());
            let app_is_active = matches!(
                app_status.as_deref(),
                Some(
                    "RUNNING"
                        | "READY"
                        | "STARTING"
                        | "PENDING"
                        | "CREATED"
                        | "PULLING"
                        | "ACCEPTED"
                )
            );
            let app_is_explicit_fail = matches!(
                app_status.as_deref(),
                Some(
                    "FAILED"
                        | "CRASHED"
                        | "ERROR"
                        | "OOM_KILLED"
                        | "KILLED"
                        | "IMAGE_PULL_BACKOFF"
                        | "ERR_IMAGE_PULL"
                )
            );
            let app_is_terminal_exit = matches!(
                app_status.as_deref(),
                Some("EXITED" | "STOPPED" | "COMPLETED" | "SUCCEEDED" | "TERMINATED" | "FINISHED")
            );
            let app_error_present = app
                .error
                .as_deref()
                .map(str::trim)
                .is_some_and(|e| !e.is_empty());
            let is_graceful_drained_stop = was_drained
                && matches!(vm_state, SandboxState::Stopped | SandboxState::Draining)
                && !app_is_explicit_fail
                && !app_error_present
                && matches!(app.exit_code, None | Some(0 | 143));

            if !is_graceful_drained_stop
                && (app_is_explicit_fail
                    || (!app_is_active
                        && (app.exit_code.is_some_and(|c| c != 0) || app_error_present)))
            {
                let ec = app.exit_code;
                let fc = classify_namespace_failed_state(WorkloadMode::Worker, lifecycle, env, ec);
                return (SandboxState::Failed, ec, Some(fc));
            }
            if (app_is_terminal_exit && app.exit_code.unwrap_or(0) == 0 && !app_error_present)
                || (app_status.is_none() && app.exit_code == Some(0) && !app_error_present)
            {
                let ec = app.exit_code.or(Some(0));
                if vm_state == SandboxState::Failed {
                    let fc =
                        classify_namespace_failed_state(WorkloadMode::Worker, lifecycle, env, ec);
                    return (SandboxState::Failed, ec, Some(fc));
                }
                if vm_state == SandboxState::Draining {
                    return (SandboxState::Draining, None, None);
                }
                return (SandboxState::Stopped, ec, None);
            }
        }
    }

    let ec = if matches!(vm_state, SandboxState::Running | SandboxState::Draining) {
        None
    } else {
        extract_namespace_app_exit_code(env, mode)
    };
    let fc = (vm_state == SandboxState::Failed)
        .then(|| classify_namespace_failed_state(mode, lifecycle, env, ec));
    (vm_state, ec, fc)
}

fn extract_namespace_app_exit_code(
    env: &NamespaceInstanceEnvelope,
    mode: WorkloadMode,
) -> Option<i32> {
    let apps = env
        .metadata
        .as_ref()
        .map(|m| m.applications.as_slice())
        .filter(|a| !a.is_empty())
        .unwrap_or(env.applications.as_slice());
    let target_name = match mode {
        WorkloadMode::Worker => "hourglass-worker",
        WorkloadMode::Command => "hourglass-command",
    };
    apps.iter()
        .find(|a| a.name.eq_ignore_ascii_case(target_name))
        .and_then(|a| a.exit_code)
        .or_else(|| apps.first().and_then(|a| a.exit_code))
}

fn classify_namespace_failed_state(
    mode: WorkloadMode,
    lifecycle: Option<&str>,
    env: &NamespaceInstanceEnvelope,
    exit_code: Option<i32>,
) -> FailureCode {
    let has_oom_hint = |raw: &str| {
        let lower = raw.to_ascii_lowercase();
        lower.contains("oom") || lower.contains("out of memory") || lower.contains("out-of-memory")
    };
    let has_image_pull_hint = |raw: &str| {
        let lower = raw.to_ascii_lowercase();
        lower.contains("image_pull")
            || lower.contains("image pull")
            || lower.contains("pull image")
            || lower.contains("manifest unknown")
            || lower.contains("image not found")
    };
    let meta_reason = env
        .metadata
        .as_ref()
        .and_then(|m| m.failure_reason.as_deref());
    let apps = env
        .metadata
        .as_ref()
        .map(|m| m.applications.as_slice())
        .filter(|a| !a.is_empty())
        .unwrap_or(env.applications.as_slice());
    let app_has_oom = apps.iter().any(|a| {
        a.status.as_deref().is_some_and(has_oom_hint)
            || a.error.as_deref().is_some_and(has_oom_hint)
    });
    let app_has_image_pull = apps.iter().any(|a| {
        a.status.as_deref().is_some_and(has_image_pull_hint)
            || a.error.as_deref().is_some_and(has_image_pull_hint)
    });

    if exit_code == Some(137)
        || lifecycle.is_some_and(has_oom_hint)
        || meta_reason.is_some_and(has_oom_hint)
        || app_has_oom
    {
        FailureCode::OomKilled
    } else if lifecycle.is_some_and(has_image_pull_hint)
        || meta_reason.is_some_and(has_image_pull_hint)
        || app_has_image_pull
    {
        FailureCode::ImagePullFailed
    } else if mode == WorkloadMode::Worker {
        FailureCode::WorkerEntrypointFailed
    } else {
        FailureCode::Provider5xx
    }
}

#[async_trait]
impl SandboxProvider for NamespaceWindowsProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    fn max_resources(&self) -> Option<ResourceSpec> {
        Some(max_namespace_windows_resources())
    }

    fn supports_request(&self, req: &CreateSandboxRequest) -> bool {
        if crate::types::resolve_requested_gpu(req) != Ok(None) {
            return false;
        }
        if req.ttl_secs > MAX_WINDOWS_TTL_SECS {
            return false;
        }
        if req.resources.disk_mb.is_some()
            || req
                .capabilities
                .min_resources
                .as_ref()
                .and_then(|m| m.disk_mb)
                .is_some()
        {
            return false;
        }
        let ceiling = max_namespace_windows_resources();
        req.resources.fits_within(&ceiling)
            && req
                .capabilities
                .min_resources
                .as_ref()
                .is_none_or(|m| m.fits_within(&ceiling))
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let operation = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };
        if !self
            .capabilities
            .satisfies(&req.capabilities, req.mode, &req.egress)
        {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                operation,
                &req.resources,
            ));
        }
        crate::adapters::common::resolve_provider_gpu_allocation(
            &self.capabilities,
            BillingModel::Uptime,
            self.pricing_catalog.as_ref(),
            req,
            operation,
            None,
        )?;
        let ceiling = max_namespace_windows_resources();
        let requested_resources = provisioned_namespace_windows_resources(
            &req.resources,
            req.capabilities.min_resources.as_ref(),
        );
        let mut effective_resources = requested_resources.clone();

        if !req.resources.fits_within(&ceiling)
            || req
                .capabilities
                .min_resources
                .as_ref()
                .is_some_and(|m| !m.fits_within(&ceiling))
            || req.resources.disk_mb.is_some()
            || req
                .capabilities
                .min_resources
                .as_ref()
                .and_then(|m| m.disk_mb)
                .is_some()
        {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                operation,
                &effective_resources,
            ));
        }

        let network_policy = match &req.egress {
            EgressPolicy::None => Some(NamespaceNetworkPolicy {
                egress: NamespaceEgressPolicySpec {
                    mode: "BLOCK",
                    rules: &[],
                },
            }),
            EgressPolicy::Full => None,
            EgressPolicy::Allowlist(_) => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::CapabilityGate,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    None,
                    req.mode,
                    operation,
                    &effective_resources,
                ));
            }
        };

        if req.mode == WorkloadMode::Worker
            && (req.entrypoint.is_empty() || req.entrypoint[0].trim().is_empty())
        {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::WorkerEntrypointFailed,
                DiagnosticStep::WorkerBoot,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                operation,
                &effective_resources,
            ));
        }

        let Some(deadline) = compute_namespace_windows_deadline(chrono::Utc::now(), req.ttl_secs)
        else {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                operation,
                &effective_resources,
            ));
        };

        let (token, base_url, windows_arch) =
            self.resolve_creds(None, req.mode, operation, &effective_resources)?;

        let vcpu = effective_resources.vcpu as u32;
        let memory_mb = effective_resources.memory_mb;

        let sanitized_guest_env = sanitize_windows_guest_env(req.env.expose_for_guest_injection());
        let guest_env_ref = &sanitized_guest_env;
        let image_ref = Some(req.image.trim())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("alpine:3.20"));
        let applications = if !req.entrypoint.is_empty() && !req.entrypoint[0].trim().is_empty() {
            let app_name = match req.mode {
                WorkloadMode::Worker => "hourglass-worker",
                WorkloadMode::Command => "hourglass-command",
            };
            vec![NamespaceApplicationRequest {
                name: app_name,
                image_ref,
                command: &req.entrypoint[0],
                args: &req.entrypoint[1..],
                environment: guest_env_ref,
            }]
        } else {
            Vec::new()
        };

        let documented_purpose = match req.mode {
            WorkloadMode::Command => DOCUMENTED_PURPOSE_COMMAND,
            WorkloadMode::Worker => DOCUMENTED_PURPOSE_WORKER,
        };
        let payload = NamespaceCreateInstanceRequest {
            shape: NamespaceShape {
                os: "windows",
                machine_arch: &windows_arch,
                virtual_cpu: vcpu,
                memory_megabytes: memory_mb,
            },
            documented_purpose,
            deadline,
            network_policy,
            applications,
        };

        let url = format!("{base_url}{CREATE_INSTANCE_PATH}");
        let started = Instant::now();
        let (response, create_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http
                .post(&url)
                .bearer_auth(&token)
                .header("Connect-Protocol-Version", "1")
                .json(&payload),
            self.control_http_timeout,
            DiagnosticStep::Provision,
        )
        .await
        .map_err(|hg_err| {
            self.attach_failure_receipt(hg_err, None, req.mode, operation, &effective_resources)
        })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, create_dl).await;
            let hg_err =
                map_upstream_http_status(PROVIDER_ID, code, None, DiagnosticStep::Provision);
            return Err(self.attach_failure_receipt(
                hg_err,
                None,
                req.mode,
                operation,
                &effective_resources,
            ));
        }

        let created: NamespaceInstanceEnvelope =
            json_with_client_deadline(PROVIDER_ID, response, create_dl, DiagnosticStep::Provision)
                .await
                .map_err(|err| {
                    self.attach_failure_receipt(
                        err,
                        None,
                        req.mode,
                        operation,
                        &effective_resources,
                    )
                })?;
        effective_resources = extract_resources_from_envelope(&created, &effective_resources);
        let mut lifecycle = created.metadata.as_ref().and_then(|m| m.lifecycle.clone());
        let mut boot_worker_failure = (req.mode == WorkloadMode::Worker)
            .then(|| {
                let (st, _, fc) = resolve_namespace_status_and_diagnostics(
                    req.mode,
                    lifecycle.as_deref(),
                    &created,
                    false,
                );
                (st == SandboxState::Failed)
                    .then_some(fc.unwrap_or(FailureCode::WorkerEntrypointFailed))
            })
            .flatten();
        let mut command_endpoint = normalize_endpoint(
            created
                .extended_metadata
                .and_then(|em| em.command_service_endpoint),
        );
        let instance_id = created
            .instance_id
            .or_else(|| created.metadata.map(|m| m.instance_id))
            .unwrap_or_default();

        if !is_valid_sandbox_id(&instance_id) {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                operation,
                &effective_resources,
            ));
        }

        // Wait synchronously until the Windows VM reaches RUNNING/READY.
        let initial_state = map_namespace_state(lifecycle.as_deref());
        if matches!(initial_state, SandboxState::Failed | SandboxState::Stopped) {
            self.best_effort_destroy_instance(&base_url, &token, &instance_id)
                .await;
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(instance_id),
                req.mode,
                operation,
                &effective_resources,
            ));
        }
        if initial_state != SandboxState::Running {
            let wait_url = format!("{base_url}{WAIT_INSTANCE_SYNC_PATH}");
            let (wait_resp, wait_dl) = match send_with_client_deadline(
                PROVIDER_ID,
                self.http
                    .post(&wait_url)
                    .bearer_auth(&token)
                    .header("Connect-Protocol-Version", "1")
                    .json(&NamespaceInstanceIdRequest {
                        instance_id: &instance_id,
                    }),
                self.provision_wait_timeout,
                DiagnosticStep::Provision,
            )
            .await
            {
                Ok(pair) => pair,
                Err(hg_err) => {
                    self.best_effort_destroy_instance(&base_url, &token, &instance_id)
                        .await;
                    return Err(self.attach_failure_receipt(
                        hg_err,
                        Some(instance_id),
                        req.mode,
                        operation,
                        &effective_resources,
                    ));
                }
            };

            if !wait_resp.status().is_success() {
                let code = wait_resp.status().as_u16();
                let _ = drain_bytes_until(wait_resp, wait_dl).await;
                self.best_effort_destroy_instance(&base_url, &token, &instance_id)
                    .await;
                let hg_err = map_upstream_http_status(
                    PROVIDER_ID,
                    code,
                    Some(&instance_id),
                    DiagnosticStep::Provision,
                );
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(instance_id),
                    req.mode,
                    operation,
                    &effective_resources,
                ));
            }

            let wait_env = match json_with_client_deadline::<NamespaceInstanceEnvelope>(
                PROVIDER_ID,
                wait_resp,
                wait_dl,
                DiagnosticStep::Provision,
            )
            .await
            {
                Ok(env) => env,
                Err(err) => {
                    self.best_effort_destroy_instance(&base_url, &token, &instance_id)
                        .await;
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(instance_id),
                        req.mode,
                        operation,
                        &effective_resources,
                    ));
                }
            };

            effective_resources = extract_resources_from_envelope(&wait_env, &effective_resources);
            let wait_lc = wait_env.metadata.as_ref().and_then(|m| m.lifecycle.clone());
            if req.mode == WorkloadMode::Worker {
                let (st, _, fc) = resolve_namespace_status_and_diagnostics(
                    req.mode,
                    wait_lc.as_deref(),
                    &wait_env,
                    false,
                );
                boot_worker_failure = (st == SandboxState::Failed)
                    .then_some(fc.unwrap_or(FailureCode::WorkerEntrypointFailed));
            }
            lifecycle = wait_lc;
            if command_endpoint.is_none() {
                command_endpoint = normalize_endpoint(
                    wait_env
                        .extended_metadata
                        .and_then(|em| em.command_service_endpoint),
                );
            }
        }

        let final_state = map_namespace_state(lifecycle.as_deref());
        if final_state != SandboxState::Running {
            self.best_effort_destroy_instance(&base_url, &token, &instance_id)
                .await;
            let code = match final_state {
                SandboxState::Failed | SandboxState::Stopped => FailureCode::Provider5xx,
                _ => FailureCode::ProvisionTimeout,
            };
            let err = HourglassError::provider(PROVIDER_ID, code, DiagnosticStep::Provision);
            return Err(self.attach_failure_receipt(
                err,
                Some(instance_id),
                req.mode,
                operation,
                &effective_resources,
            ));
        }

        if let Some(fc) = boot_worker_failure {
            self.best_effort_destroy_instance(&base_url, &token, &instance_id)
                .await;
            let step = if fc == FailureCode::ImagePullFailed {
                DiagnosticStep::Provision
            } else {
                DiagnosticStep::WorkerBoot
            };
            let err = HourglassError::provider(PROVIDER_ID, fc, step);
            return Err(self.attach_failure_receipt(
                err,
                Some(instance_id),
                req.mode,
                operation,
                &effective_resources,
            ));
        }

        if !requested_resources.fits_within(&effective_resources)
            || !req.resources.fits_within(&effective_resources)
            || req
                .capabilities
                .min_resources
                .as_ref()
                .is_some_and(|m| !m.fits_within(&effective_resources))
        {
            self.best_effort_destroy_instance(&base_url, &token, &instance_id)
                .await;
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(instance_id),
                req.mode,
                operation,
                &effective_resources,
            ));
        }

        if req.mode == WorkloadMode::Command && !sanitized_guest_env.is_empty() {
            if let Err(err) = self
                .persist_guest_env_chunked(
                    &instance_id,
                    command_endpoint.as_deref(),
                    guest_env_ref,
                    &effective_resources,
                )
                .await
            {
                self.best_effort_destroy_instance(&base_url, &token, &instance_id)
                    .await;
                return Err(err);
            }
        }

        let ready_at = Instant::now();
        let provision_ms = u64::try_from(ready_at.saturating_duration_since(started).as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                instance_id.clone(),
                NamespaceWindowsSession {
                    mode: Some(req.mode),
                    command_endpoint,
                    resources: effective_resources.clone(),
                    partial_resources: PartialNamespaceResources::from_spec(&effective_resources),
                    observed_resources: Some(effective_resources.clone()),
                    guest_env: guest_env_ref.clone(),
                    guest_env_loaded: true,
                    drain_provenance: DrainProvenance::None,
                    undrained_failure: None,
                    observed_unsolicited_stop: false,
                    accumulated_active_ms: 0,
                    active_since: Some(ready_at),
                    last_billed_at: Some(ready_at),
                    paused_at: None,
                },
            );

        let handle = SandboxHandle {
            sandbox_id: instance_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: final_state,
            provider_instance_id: Some(instance_id.clone()),
        };
        let timings = ReceiptTimings {
            provision_ms: Some(provision_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(instance_id),
            req.mode,
            operation,
            true,
            &effective_resources,
            provision_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(handle, receipt))
    }

    async fn exec(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let existing_session = self.session(sandbox_id);
        let had_session = existing_session.is_some();
        let prelim_resources = existing_session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_namespace_windows_resources);
        if let Some(s) = &existing_session {
            if s.mode.is_some() {
                self.require_command_mode(
                    sandbox_id,
                    s.mode,
                    SandboxOperation::Exec,
                    &prelim_resources,
                )?;
            }
        }
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Exec).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &prelim_resources,
            )
        })?;
        validate_exec_argv(PROVIDER_ID, &req.argv).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &prelim_resources,
            )
        })?;

        let mut session = match existing_session.filter(|s| s.mode.is_some()) {
            Some(s) => s,
            None => {
                self.ensure_session(
                    sandbox_id,
                    WorkloadMode::Command,
                    DiagnosticStep::Exec,
                    SandboxOperation::Exec,
                )
                .await?
            }
        };
        self.require_command_mode(
            sandbox_id,
            session.mode,
            SandboxOperation::Exec,
            &session.resources,
        )?;

        let op_started = Instant::now();
        let mut load_env_ms = 0u64;
        if !session.guest_env_loaded {
            let (recovered_env, env_ms) = self
                .load_persisted_guest_env(
                    sandbox_id,
                    session.command_endpoint.as_deref(),
                    req.timeout_ms,
                    &session.resources,
                )
                .await?;
            load_env_ms = env_ms;
            session.guest_env = recovered_env.clone();
            session.guest_env_loaded = true;
            if let Some(existing) = self
                .sessions
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(sandbox_id)
            {
                existing.guest_env = recovered_env;
                existing.guest_env_loaded = true;
            }
        }
        let mut staged_stdin_path: Option<String> = None;
        let mut staging_ms = 0u64;
        if let Some(bytes) = req.stdin.as_deref() {
            if bytes.len() > WINDOWS_MAX_INLINE_PAYLOAD_BYTES {
                let temp_path = format!(
                    r"{WINDOWS_WORKSPACE_ROOT}\.hourglass_stdin_{}.tmp",
                    Uuid::new_v4()
                );
                match self
                    .write_guest_bytes_chunked(
                        sandbox_id,
                        session.command_endpoint.as_deref(),
                        &temp_path,
                        bytes,
                        req.timeout_ms.or(Some(30_000)),
                        DiagnosticStep::Exec,
                        SandboxOperation::Exec,
                        &session.resources,
                    )
                    .await
                {
                    Ok(ms) => {
                        staging_ms = ms;
                        staged_stdin_path = Some(temp_path);
                    }
                    Err(err) => {
                        self.best_effort_delete_guest_file(
                            sandbox_id,
                            session.command_endpoint.as_deref(),
                            &temp_path,
                            &session.resources,
                        )
                        .await;
                        return Err(err);
                    }
                }
            }
        }

        let stdin_source = match (staged_stdin_path.as_deref(), req.stdin.as_deref()) {
            (Some(guest_path), _) => WindowsStdinSource::GuestFile(guest_path),
            (None, Some(bytes)) => WindowsStdinSource::Inline(bytes),
            (None, None) => WindowsStdinSource::None,
        };

        let mut merged_env = session.guest_env.clone();
        let _mapped_cwd = populate_windows_exec_env(
            &mut merged_env,
            req.env.expose_for_guest_injection(),
            &req.argv,
            req.cwd.as_deref(),
            stdin_source,
        );
        let argv = build_powershell_encoded_argv(PS_EXEC_BOOTSTRAP_SCRIPT);

        let (parsed, rpc_exec_ms) = match self
            .run_command_rpc(
                sandbox_id,
                session.command_endpoint.as_deref(),
                &argv,
                &merged_env,
                req.timeout_ms,
                DiagnosticStep::Exec,
                SandboxOperation::Exec,
                &session.resources,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                if let Some(ref temp_path) = staged_stdin_path {
                    self.best_effort_delete_guest_file(
                        sandbox_id,
                        session.command_endpoint.as_deref(),
                        temp_path,
                        &session.resources,
                    )
                    .await;
                }
                return Err(err);
            }
        };
        let exec_ms = load_env_ms
            .saturating_add(staging_ms)
            .saturating_add(rpc_exec_ms)
            .max(1);

        let metered_ms =
            self.record_active_operation_ms(sandbox_id, op_started, exec_ms, had_session);
        let timings = ReceiptTimings {
            exec_ms: Some(exec_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            &session.resources,
            metered_ms,
            timings,
            ReceiptOutcome::success(),
        );
        let exit_code = parsed
            .exit_status
            .map(|es| es.code)
            .or(parsed.exit_code)
            .unwrap_or(0);
        Ok(OutcomeEnvelope::new(
            ExecOutput {
                exit_code,
                stdout: decode_connect_bytes_field(&parsed.stdout),
                stderr: decode_connect_bytes_field(&parsed.stderr),
            },
            receipt,
        ))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let existing_session = self.session(sandbox_id);
        let had_session = existing_session.is_some();
        let prelim_resources = existing_session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_namespace_windows_resources);
        if let Some(s) = &existing_session {
            if s.mode.is_some() {
                self.require_command_mode(
                    sandbox_id,
                    s.mode,
                    SandboxOperation::WriteFile,
                    &prelim_resources,
                )?;
            }
        }
        let (_canonical_path, guest_path) =
            normalize_windows_workspace_path(&req.path, PROVIDER_ID).map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &prelim_resources,
                )
            })?;
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::FileIo).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &prelim_resources,
                )
            },
        )?;

        let session = match existing_session.filter(|s| s.mode.is_some()) {
            Some(s) => s,
            None => {
                self.ensure_session(
                    sandbox_id,
                    WorkloadMode::Command,
                    DiagnosticStep::FileIo,
                    SandboxOperation::WriteFile,
                )
                .await?
            }
        };
        self.require_command_mode(
            sandbox_id,
            session.mode,
            SandboxOperation::WriteFile,
            &session.resources,
        )?;

        let op_started = Instant::now();
        let file_io_ms = self
            .write_guest_bytes_chunked(
                sandbox_id,
                session.command_endpoint.as_deref(),
                &guest_path,
                &req.contents,
                Some(30_000),
                DiagnosticStep::FileIo,
                SandboxOperation::WriteFile,
                &session.resources,
            )
            .await?;

        let metered_ms =
            self.record_active_operation_ms(sandbox_id, op_started, file_io_ms, had_session);
        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            false,
            &session.resources,
            metered_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }

    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let existing_session = self.session(sandbox_id);
        let had_session = existing_session.is_some();
        let prelim_resources = existing_session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_namespace_windows_resources);
        if let Some(s) = &existing_session {
            if s.mode.is_some() {
                self.require_command_mode(
                    sandbox_id,
                    s.mode,
                    SandboxOperation::ReadFile,
                    &prelim_resources,
                )?;
            }
        }
        let (canonical_path, guest_path) = normalize_windows_workspace_path(path, PROVIDER_ID)
            .map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &prelim_resources,
                )
            })?;
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::FileIo).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &prelim_resources,
                )
            },
        )?;

        let session = match existing_session.filter(|s| s.mode.is_some()) {
            Some(s) => s,
            None => {
                self.ensure_session(
                    sandbox_id,
                    WorkloadMode::Command,
                    DiagnosticStep::FileIo,
                    SandboxOperation::ReadFile,
                )
                .await?
            }
        };
        self.require_command_mode(
            sandbox_id,
            session.mode,
            SandboxOperation::ReadFile,
            &session.resources,
        )?;

        let mut io_env = BTreeMap::new();
        io_env.insert("HG_IO_PATH".to_string(), guest_path);
        let argv = build_powershell_encoded_argv(PS_READ_FILE_SCRIPT);

        let op_started = Instant::now();
        let (parsed, file_io_ms) = self
            .run_command_rpc(
                sandbox_id,
                session.command_endpoint.as_deref(),
                &argv,
                &io_env,
                Some(30_000),
                DiagnosticStep::FileIo,
                SandboxOperation::ReadFile,
                &session.resources,
            )
            .await?;
        let read_exit = parsed
            .exit_status
            .map(|es| es.code)
            .or(parsed.exit_code)
            .unwrap_or(0);
        if read_exit != 0 {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &session.resources,
            ));
        }

        let decoded_stdout =
            String::from_utf8_lossy(&decode_connect_bytes_field(&parsed.stdout)).into_owned();
        let trimmed: String = decoded_stdout
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let contents = BASE64_STANDARD.decode(trimmed.as_bytes()).map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &session.resources,
            )
        })?;

        let metered_ms =
            self.record_active_operation_ms(sandbox_id, op_started, file_io_ms, had_session);
        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            false,
            &session.resources,
            metered_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(
            FileReadResponse {
                path: canonical_path,
                contents,
            },
            receipt,
        ))
    }

    async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let session = self.session(sandbox_id);
        let prelim_mode = session
            .as_ref()
            .and_then(|s| s.mode)
            .unwrap_or(WorkloadMode::Command);
        let mut resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_namespace_windows_resources);
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Status).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    prelim_mode,
                    SandboxOperation::Status,
                    &resources_spec,
                )
            },
        )?;

        let (token, base_url, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            prelim_mode,
            SandboxOperation::Status,
            &resources_spec,
        )?;
        let url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
        let (response, status_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http
                .post(&url)
                .bearer_auth(&token)
                .header("Connect-Protocol-Version", "1")
                .json(&NamespaceInstanceIdRequest {
                    instance_id: sandbox_id,
                }),
            self.control_http_timeout,
            DiagnosticStep::Status,
        )
        .await
        .map_err(|hg_err| {
            self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                prelim_mode,
                SandboxOperation::Status,
                &resources_spec,
            )
        })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, status_dl).await;
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::Status,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                prelim_mode,
                SandboxOperation::Status,
                &resources_spec,
            ));
        }

        let parsed: NamespaceInstanceEnvelope =
            json_with_client_deadline(PROVIDER_ID, response, status_dl, DiagnosticStep::Status)
                .await
                .map_err(|err| {
                    self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        prelim_mode,
                        SandboxOperation::Status,
                        &resources_spec,
                    )
                })?;
        let parsed_partial = parse_partial_namespace_resources(&parsed);
        let mut partial_acc = session
            .as_ref()
            .map(|s| s.partial_resources)
            .unwrap_or_default();
        partial_acc.merge_from(parsed_partial);
        let observed_resources = partial_acc.resolve();
        resources_spec = observed_resources
            .clone()
            .unwrap_or_else(|| extract_resources_from_envelope(&parsed, &resources_spec));
        let observed_mode = extract_namespace_workload_mode(&parsed);
        let lifecycle = parsed.metadata.as_ref().and_then(|m| m.lifecycle.clone());
        let has_explicit_lifecycle = lifecycle
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let recovered_endpoint = normalize_endpoint(
            parsed
                .extended_metadata
                .as_ref()
                .and_then(|em| em.command_service_endpoint.clone()),
        );
        let vm_state = map_namespace_state(lifecycle.as_deref());
        let is_inactive = matches!(vm_state, SandboxState::Stopped | SandboxState::Failed);
        let should_start_meter = has_explicit_lifecycle && !is_inactive;

        let (
            effective_mode,
            state,
            exit_code,
            failure_code,
            active_ms,
            metered_ms,
            final_observed_resources,
            final_resources_spec,
        ) = {
            let now = Instant::now();
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get_mut(sandbox_id) {
                let raw_was_drained = match existing.drain_provenance {
                    DrainProvenance::None => false,
                    DrainProvenance::InFlight => {
                        if is_inactive {
                            existing.drain_provenance = DrainProvenance::ConfirmedInactive;
                            true
                        } else if vm_state == SandboxState::Pending {
                            existing.drain_provenance = DrainProvenance::None;
                            false
                        } else {
                            true
                        }
                    }
                    DrainProvenance::ConfirmedInactive => {
                        if !is_inactive && has_explicit_lifecycle {
                            existing.drain_provenance = DrainProvenance::None;
                            false
                        } else {
                            true
                        }
                    }
                };
                let was_drained = raw_was_drained
                    && existing.undrained_failure.is_none()
                    && !existing.observed_unsolicited_stop;
                existing.partial_resources.merge_from(parsed_partial);
                if let Some(obs) = existing.partial_resources.resolve() {
                    existing.observed_resources = Some(obs);
                }
                existing.resources = existing
                    .observed_resources
                    .clone()
                    .unwrap_or_else(|| resources_spec.clone());
                if existing.command_endpoint.is_none() {
                    existing.command_endpoint = recovered_endpoint;
                }
                if existing.mode.is_none() && observed_mode.is_some() {
                    existing.mode = observed_mode;
                    existing.guest_env_loaded = observed_mode != Some(WorkloadMode::Command);
                }
                let eff_mode = existing.mode.unwrap_or(WorkloadMode::Command);
                let (mut resolved_st, mut resolved_ec, mut resolved_fc) =
                    resolve_namespace_status_and_diagnostics(
                        eff_mode,
                        lifecycle.as_deref(),
                        &parsed,
                        was_drained,
                    );
                if resolved_st != SandboxState::Failed && is_inactive {
                    if let Some((saved_fc, saved_ec)) = existing.undrained_failure {
                        resolved_st = SandboxState::Failed;
                        resolved_ec = resolved_ec.or(saved_ec);
                        resolved_fc = Some(saved_fc);
                    }
                }
                if !was_drained {
                    if resolved_st == SandboxState::Failed {
                        existing.undrained_failure = Some((
                            resolved_fc.unwrap_or(FailureCode::WorkerEntrypointFailed),
                            resolved_ec,
                        ));
                    }
                    if is_inactive {
                        existing.observed_unsolicited_stop = true;
                    }
                }
                if !is_inactive
                    && has_explicit_lifecycle
                    && matches!(resolved_st, SandboxState::Running | SandboxState::Pending)
                {
                    existing.undrained_failure = None;
                    existing.observed_unsolicited_stop = false;
                }
                let current_obs = existing.observed_resources.clone();
                let current_spec = existing.resources.clone();
                let (active, billed) = match (existing.active_since, is_inactive) {
                    (Some(since), false) => {
                        let active = existing
                            .accumulated_active_ms
                            .saturating_add(duration_ms_between(since, now))
                            .max(1);
                        let billed = existing
                            .last_billed_at
                            .map(|t| duration_ms_between(t, now))
                            .unwrap_or(0);
                        if existing.last_billed_at.is_none_or(|t| now > t) {
                            existing.last_billed_at = Some(now);
                        }
                        (active, billed)
                    }
                    (Some(since), true) => {
                        let closed_active = existing
                            .accumulated_active_ms
                            .saturating_add(duration_ms_between(since, now))
                            .max(1);
                        let billed = existing
                            .last_billed_at
                            .take()
                            .map(|t| duration_ms_between(t, now))
                            .unwrap_or(0);
                        existing.accumulated_active_ms = closed_active;
                        existing.active_since = None;
                        existing.paused_at = Some(now);
                        (closed_active, billed)
                    }
                    (None, false) if has_explicit_lifecycle => {
                        existing.paused_at = None;
                        existing.active_since = Some(now);
                        existing.last_billed_at = Some(now);
                        (existing.accumulated_active_ms.max(1), 0)
                    }
                    (None, _) => (existing.accumulated_active_ms.max(1), 0),
                };
                (
                    eff_mode,
                    resolved_st,
                    resolved_ec,
                    resolved_fc,
                    active,
                    billed,
                    current_obs,
                    current_spec,
                )
            } else {
                let eff_mode = observed_mode.unwrap_or(WorkloadMode::Command);
                let (resolved_st, resolved_ec, resolved_fc) =
                    resolve_namespace_status_and_diagnostics(
                        eff_mode,
                        lifecycle.as_deref(),
                        &parsed,
                        false,
                    );
                let undrained_failure = (resolved_st == SandboxState::Failed).then(|| {
                    (
                        resolved_fc.unwrap_or(FailureCode::WorkerEntrypointFailed),
                        resolved_ec,
                    )
                });
                guard.insert(
                    sandbox_id.to_string(),
                    NamespaceWindowsSession {
                        mode: observed_mode,
                        command_endpoint: recovered_endpoint,
                        resources: resources_spec.clone(),
                        partial_resources: partial_acc,
                        observed_resources: observed_resources.clone(),
                        guest_env: BTreeMap::new(),
                        guest_env_loaded: observed_mode != Some(WorkloadMode::Command),
                        drain_provenance: DrainProvenance::None,
                        undrained_failure,
                        observed_unsolicited_stop: is_inactive,
                        accumulated_active_ms: u64::from(is_inactive),
                        active_since: should_start_meter.then_some(now),
                        last_billed_at: should_start_meter.then_some(now),
                        paused_at: is_inactive.then_some(now),
                    },
                );
                (
                    eff_mode,
                    resolved_st,
                    resolved_ec,
                    resolved_fc,
                    1,
                    0,
                    observed_resources,
                    resources_spec,
                )
            }
        };
        let resources_spec = final_resources_spec;
        let outcome = match failure_code {
            Some(code) => ReceiptOutcome::failure(code, DiagnosticStep::Status),
            None => ReceiptOutcome::success(),
        };
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: effective_mode,
            state,
            exit_code,
            active_duration_ms: Some(active_ms),
            failure_code,
            resources: final_observed_resources,
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            active_duration_ms: Some(active_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            effective_mode,
            SandboxOperation::Status,
            false,
            &resources_spec,
            metered_ms,
            timings,
            outcome,
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let existing_session = self.session(sandbox_id);
        let prelim_resources = existing_session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_namespace_windows_resources);
        if let Some(s) = &existing_session {
            if s.mode.is_some() {
                self.require_worker_mode(sandbox_id, s.mode, &prelim_resources)?;
            }
        }
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Drain).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    &prelim_resources,
                )
            },
        )?;

        let was_warm_session = existing_session.as_ref().is_some_and(|s| s.mode.is_some());
        let mut session = match existing_session.filter(|s| s.mode.is_some()) {
            Some(s) => s,
            None => {
                self.ensure_session(
                    sandbox_id,
                    WorkloadMode::Worker,
                    DiagnosticStep::Drain,
                    SandboxOperation::Drain,
                )
                .await?
            }
        };
        self.require_worker_mode(sandbox_id, session.mode, &session.resources)?;
        let mut partial_acc = session.partial_resources;
        let mut observed_resources = session.observed_resources.clone();
        let mut resources_spec = session.resources.clone();

        let (token, base_url, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &resources_spec,
        )?;

        // Obtain and classify a fresh pre-suspend observation on warm sessions so an unsolicited
        // worker failure or an unobserved restart since a prior drain is reconciled before
        // calling `SuspendInstance`.
        if was_warm_session {
            let pre_url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
            let pre_cap = self.cleanup_timeout.min(self.control_http_timeout);
            if let Ok((pre_resp, pre_dl)) = send_with_client_deadline(
                PROVIDER_ID,
                self.http
                    .post(&pre_url)
                    .bearer_auth(&token)
                    .header("Connect-Protocol-Version", "1")
                    .json(&NamespaceInstanceIdRequest {
                        instance_id: sandbox_id,
                    }),
                pre_cap,
                DiagnosticStep::Drain,
            )
            .await
            {
                if pre_resp.status().is_success() {
                    if let Ok(pre_env) = json_with_client_deadline::<NamespaceInstanceEnvelope>(
                        PROVIDER_ID,
                        pre_resp,
                        pre_dl,
                        DiagnosticStep::Drain,
                    )
                    .await
                    {
                        let pre_id = pre_env.instance_id.as_deref().or_else(|| {
                            pre_env
                                .metadata
                                .as_ref()
                                .map(|m| m.instance_id.as_str())
                                .filter(|id| !id.is_empty())
                        });
                        if pre_id.is_none_or(|id| id == sandbox_id) {
                            let pre_partial = parse_partial_namespace_resources(&pre_env);
                            partial_acc.merge_from(pre_partial);
                            observed_resources = partial_acc.resolve().or(observed_resources);
                            resources_spec = observed_resources.clone().unwrap_or_else(|| {
                                extract_resources_from_envelope(&pre_env, &resources_spec)
                            });
                            let pre_lc = pre_env
                                .metadata
                                .as_ref()
                                .and_then(|m| m.lifecycle.as_deref());
                            let pre_has_explicit_lc =
                                pre_lc.map(str::trim).is_some_and(|s| !s.is_empty());
                            let pre_vm_state = map_namespace_state(pre_lc);
                            let pre_inactive = matches!(
                                pre_vm_state,
                                SandboxState::Stopped | SandboxState::Failed
                            );

                            let mut guard =
                                self.sessions.write().unwrap_or_else(|e| e.into_inner());
                            if let Some(existing) = guard.get_mut(sandbox_id) {
                                let raw_was_drained = match existing.drain_provenance {
                                    DrainProvenance::None => false,
                                    DrainProvenance::InFlight => {
                                        if pre_inactive {
                                            existing.drain_provenance =
                                                DrainProvenance::ConfirmedInactive;
                                            true
                                        } else if pre_vm_state == SandboxState::Pending {
                                            existing.drain_provenance = DrainProvenance::None;
                                            false
                                        } else {
                                            true
                                        }
                                    }
                                    DrainProvenance::ConfirmedInactive => {
                                        if !pre_inactive && pre_has_explicit_lc {
                                            existing.drain_provenance = DrainProvenance::None;
                                            false
                                        } else {
                                            true
                                        }
                                    }
                                };
                                let pre_was_drained = raw_was_drained
                                    && existing.undrained_failure.is_none()
                                    && !existing.observed_unsolicited_stop;
                                let (pre_st, pre_ec, pre_fc) =
                                    resolve_namespace_status_and_diagnostics(
                                        WorkloadMode::Worker,
                                        pre_lc,
                                        &pre_env,
                                        pre_was_drained,
                                    );
                                if !pre_was_drained {
                                    if pre_st == SandboxState::Failed {
                                        existing.undrained_failure = Some((
                                            pre_fc.unwrap_or(FailureCode::WorkerEntrypointFailed),
                                            pre_ec,
                                        ));
                                    }
                                    if pre_inactive {
                                        existing.observed_unsolicited_stop = true;
                                    }
                                }
                                if !pre_inactive
                                    && pre_has_explicit_lc
                                    && matches!(
                                        pre_st,
                                        SandboxState::Running | SandboxState::Pending
                                    )
                                {
                                    existing.undrained_failure = None;
                                    existing.observed_unsolicited_stop = false;
                                }
                                existing.partial_resources.merge_from(pre_partial);
                                if let Some(obs) = existing.partial_resources.resolve() {
                                    existing.observed_resources = Some(obs);
                                }
                                existing.resources = resources_spec.clone();
                                session = existing.clone();
                            }
                        }
                    }
                } else {
                    let _ = drain_bytes_until(pre_resp, pre_dl).await;
                }
            }
        }

        let allow_graceful_sigterm = session.undrained_failure.is_none()
            && !session.observed_unsolicited_stop
            && !(session.paused_at.is_some() && session.drain_provenance == DrainProvenance::None);
        let url = format!("{base_url}{SUSPEND_INSTANCE_PATH}");
        let started = Instant::now();
        let (response, suspend_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http
                .post(&url)
                .bearer_auth(&token)
                .header("Connect-Protocol-Version", "1")
                .json(&NamespaceInstanceIdRequest {
                    instance_id: sandbox_id,
                }),
            self.control_http_timeout,
            DiagnosticStep::Drain,
        )
        .await
        .map_err(|hg_err| {
            self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            )
        })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, suspend_dl).await;
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::Drain,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            ));
        }
        let suspend_bytes =
            bytes_with_client_deadline(PROVIDER_ID, response, suspend_dl, DiagnosticStep::Drain)
                .await
                .map_err(|hg_err| {
                    self.attach_failure_receipt(
                        hg_err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Worker,
                        SandboxOperation::Drain,
                        &resources_spec,
                    )
                })?;
        let mut vm_confirmed_inactive = false;
        let mut failed_details: Option<(FailureCode, Option<i32>)> = session.undrained_failure;
        let mut observed_exit_code: Option<i32> = None;
        if !suspend_bytes.is_empty() {
            if let Ok(env) = serde_json::from_slice::<NamespaceInstanceEnvelope>(&suspend_bytes) {
                partial_acc.merge_from(parse_partial_namespace_resources(&env));
                observed_resources = partial_acc.resolve().or(observed_resources);
                resources_spec = observed_resources
                    .clone()
                    .unwrap_or_else(|| extract_resources_from_envelope(&env, &resources_spec));
                let lc = env.metadata.as_ref().and_then(|m| m.lifecycle.as_deref());
                let (resolved_st, resolved_ec, resolved_fc) =
                    resolve_namespace_status_and_diagnostics(
                        WorkloadMode::Worker,
                        lc,
                        &env,
                        allow_graceful_sigterm,
                    );
                if resolved_st == SandboxState::Failed {
                    failed_details = Some((
                        resolved_fc.unwrap_or(FailureCode::WorkerEntrypointFailed),
                        resolved_ec,
                    ));
                } else {
                    observed_exit_code = resolved_ec;
                }
                if lc.is_some()
                    && matches!(
                        map_namespace_state(lc),
                        SandboxState::Stopped | SandboxState::Failed
                    )
                {
                    vm_confirmed_inactive = true;
                }
            }
        }

        if !vm_confirmed_inactive {
            let desc_url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
            let poll_cap = self.teardown_max_polls.clamp(1, 5);
            for attempt in 0..poll_cap {
                let now_tok = tokio::time::Instant::now();
                if now_tok >= suspend_dl {
                    break;
                }
                let rem = suspend_dl.saturating_duration_since(now_tok);
                let Ok((desc_resp, poll_dl)) = send_with_client_deadline(
                    PROVIDER_ID,
                    self.http
                        .post(&desc_url)
                        .bearer_auth(&token)
                        .header("Connect-Protocol-Version", "1")
                        .json(&NamespaceInstanceIdRequest {
                            instance_id: sandbox_id,
                        }),
                    rem,
                    DiagnosticStep::Drain,
                )
                .await
                else {
                    break;
                };
                if desc_resp.status() == reqwest::StatusCode::NOT_FOUND {
                    let _ = drain_bytes_until(desc_resp, poll_dl).await;
                    vm_confirmed_inactive = true;
                    break;
                }
                if !desc_resp.status().is_success() {
                    let body = drain_bytes_until(desc_resp, poll_dl).await;
                    if is_connect_not_found_body(&body) {
                        vm_confirmed_inactive = true;
                    }
                    break;
                }
                let Ok(env) = json_with_client_deadline::<NamespaceInstanceEnvelope>(
                    PROVIDER_ID,
                    desc_resp,
                    poll_dl,
                    DiagnosticStep::Drain,
                )
                .await
                else {
                    break;
                };
                partial_acc.merge_from(parse_partial_namespace_resources(&env));
                observed_resources = partial_acc.resolve().or(observed_resources);
                resources_spec = observed_resources
                    .clone()
                    .unwrap_or_else(|| extract_resources_from_envelope(&env, &resources_spec));
                let lc = env.metadata.as_ref().and_then(|m| m.lifecycle.as_deref());
                let (resolved_st, resolved_ec, resolved_fc) =
                    resolve_namespace_status_and_diagnostics(
                        WorkloadMode::Worker,
                        lc,
                        &env,
                        allow_graceful_sigterm,
                    );
                if resolved_st == SandboxState::Failed {
                    failed_details = Some((
                        resolved_fc.unwrap_or(FailureCode::WorkerEntrypointFailed),
                        resolved_ec,
                    ));
                } else if failed_details.is_none() {
                    observed_exit_code = resolved_ec;
                }
                if lc.is_some()
                    && matches!(
                        map_namespace_state(lc),
                        SandboxState::Stopped | SandboxState::Failed
                    )
                {
                    vm_confirmed_inactive = true;
                    break;
                }
                if attempt + 1 < poll_cap {
                    let now_sleep = tokio::time::Instant::now();
                    if now_sleep >= suspend_dl {
                        break;
                    }
                    tokio::time::sleep(
                        self.teardown_poll_interval
                            .min(suspend_dl.saturating_duration_since(now_sleep)),
                    )
                    .await;
                }
            }
        }

        let drain_ms = elapsed_ms(started).max(1);
        let (active_duration_ms, metered_ms) = if vm_confirmed_inactive {
            self.pause_session_on_drain(
                sandbox_id,
                drain_ms,
                resources_spec.clone(),
                partial_acc,
                observed_resources.clone(),
                allow_graceful_sigterm,
                failed_details,
            )
        } else {
            self.record_draining_session_ms(
                sandbox_id,
                drain_ms,
                resources_spec.clone(),
                partial_acc,
                observed_resources.clone(),
                allow_graceful_sigterm,
                failed_details,
            )
        };
        let state = if failed_details.is_some() {
            SandboxState::Failed
        } else if vm_confirmed_inactive {
            SandboxState::Stopped
        } else {
            SandboxState::Draining
        };
        let (failure_code, exit_code) = if state == SandboxState::Failed {
            match failed_details {
                Some((fc, ec)) => (Some(fc), ec),
                None => (Some(FailureCode::WorkerEntrypointFailed), None),
            }
        } else {
            (None, observed_exit_code)
        };
        let outcome = match failure_code {
            Some(code) => ReceiptOutcome::failure(code, DiagnosticStep::Drain),
            None => ReceiptOutcome::success(),
        };
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state,
            exit_code,
            active_duration_ms,
            failure_code,
            resources: observed_resources,
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            drain_ms: Some(drain_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            &resources_spec,
            metered_ms,
            timings,
            outcome,
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.session(sandbox_id);
        let mut resolved_mode = session.as_ref().and_then(|s| s.mode);
        let mut mode = resolved_mode.unwrap_or(WorkloadMode::Command);
        let mut resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_namespace_windows_resources);
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Teardown).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                )
            },
        )?;

        let (token, base_url, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            &resources_spec,
        )?;
        let desc_url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
        let mut cold_pre_delete_inactive = false;

        // On cold destroy (no cached session or unknown mode), best-effort call DescribeInstance
        // before DestroyInstance so immediate NotFound teardown polls still preserve Worker/OutOfBand
        // mode, allocated VM resources, and suspended zero-delta billing.
        if session.as_ref().is_none_or(|s| s.mode.is_none()) {
            let probe_cap = self.cleanup_timeout.min(Duration::from_secs(5));
            if let Ok((pre_resp, pre_dl)) = send_with_client_deadline(
                PROVIDER_ID,
                self.http
                    .post(&desc_url)
                    .bearer_auth(&token)
                    .header("Connect-Protocol-Version", "1")
                    .json(&NamespaceInstanceIdRequest {
                        instance_id: sandbox_id,
                    }),
                probe_cap,
                DiagnosticStep::Teardown,
            )
            .await
            {
                if pre_resp.status().is_success() {
                    if let Ok(env) = json_with_client_deadline::<NamespaceInstanceEnvelope>(
                        PROVIDER_ID,
                        pre_resp,
                        pre_dl,
                        DiagnosticStep::Teardown,
                    )
                    .await
                    {
                        resources_spec = extract_resources_from_envelope(&env, &resources_spec);
                        if resolved_mode.is_none() {
                            if let Some(m) = extract_namespace_workload_mode(&env) {
                                resolved_mode = Some(m);
                                mode = m;
                            }
                        }
                        let raw_lc = env.metadata.as_ref().and_then(|m| m.lifecycle.as_deref());
                        let has_explicit_lc = raw_lc.map(str::trim).is_some_and(|s| !s.is_empty());
                        let pre_state = map_namespace_state(raw_lc);
                        if !has_explicit_lc
                            || matches!(pre_state, SandboxState::Stopped | SandboxState::Failed)
                        {
                            cold_pre_delete_inactive = true;
                        }
                    }
                } else {
                    let _ = drain_bytes_until(pre_resp, pre_dl).await;
                }
            }
        }

        let url = format!("{base_url}{DESTROY_INSTANCE_PATH}");
        let started = Instant::now();
        let teardown_deadline_at = tokio::time::Instant::now() + self.provision_wait_timeout;
        let (response, del_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http
                .post(&url)
                .bearer_auth(&token)
                .header("Connect-Protocol-Version", "1")
                .json(&NamespaceInstanceIdRequest {
                    instance_id: sandbox_id,
                }),
            self.control_http_timeout.min(self.provision_wait_timeout),
            DiagnosticStep::Teardown,
        )
        .await
        .map_err(|hg_err| {
            self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                &resources_spec,
            )
        })?;

        let mut confirmed_destroyed = false;
        if !response.status().is_success() {
            let code = response.status().as_u16();
            let body = drain_bytes_until(response, del_dl).await;
            if session.is_some()
                && (code == 404 || (code < 500 && is_connect_not_found_body(&body)))
            {
                confirmed_destroyed = true;
            } else {
                let hg_err = map_upstream_http_status(
                    PROVIDER_ID,
                    code,
                    Some(sandbox_id),
                    DiagnosticStep::Teardown,
                );
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                ));
            }
        } else {
            let _ = drain_bytes_until(response, del_dl).await;
        }

        let max_polls = if confirmed_destroyed {
            0
        } else {
            self.teardown_max_polls.max(1)
        };
        for attempt in 0..max_polls {
            let now_tok = tokio::time::Instant::now();
            if now_tok >= teardown_deadline_at {
                break;
            }
            let poll_budget = self
                .control_http_timeout
                .min(teardown_deadline_at.saturating_duration_since(now_tok));
            let (desc_resp, poll_dl) = send_with_client_deadline(
                PROVIDER_ID,
                self.http
                    .post(&desc_url)
                    .bearer_auth(&token)
                    .header("Connect-Protocol-Version", "1")
                    .json(&NamespaceInstanceIdRequest {
                        instance_id: sandbox_id,
                    }),
                poll_budget,
                DiagnosticStep::Teardown,
            )
            .await
            .map_err(|hg_err| {
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                )
            })?;

            if desc_resp.status() == reqwest::StatusCode::NOT_FOUND {
                let _ = drain_bytes_until(desc_resp, poll_dl).await;
                confirmed_destroyed = true;
                break;
            }

            if !desc_resp.status().is_success() {
                let code = desc_resp.status().as_u16();
                let body = drain_bytes_until(desc_resp, poll_dl).await;
                if code < 500 && is_connect_not_found_body(&body) {
                    confirmed_destroyed = true;
                    break;
                }
                let hg_err = map_upstream_http_status(
                    PROVIDER_ID,
                    code,
                    Some(sandbox_id),
                    DiagnosticStep::Teardown,
                );
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                ));
            }

            let env = json_with_client_deadline::<NamespaceInstanceEnvelope>(
                PROVIDER_ID,
                desc_resp,
                poll_dl,
                DiagnosticStep::Teardown,
            )
            .await
            .map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                )
            })?;

            resources_spec = extract_resources_from_envelope(&env, &resources_spec);
            if resolved_mode.is_none() {
                if let Some(m) = extract_namespace_workload_mode(&env) {
                    resolved_mode = Some(m);
                    mode = m;
                }
            }
            let lifecycle = env.metadata.as_ref().and_then(|m| m.lifecycle.as_deref());
            if is_terminal_destroyed_lifecycle(lifecycle) {
                confirmed_destroyed = true;
                break;
            }

            if attempt + 1 < max_polls {
                let now_sleep = tokio::time::Instant::now();
                if now_sleep >= teardown_deadline_at {
                    break;
                }
                tokio::time::sleep(
                    self.teardown_poll_interval
                        .min(teardown_deadline_at.saturating_duration_since(now_sleep)),
                )
                .await;
            }
        }

        if !confirmed_destroyed {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::ProvisionTimeout,
                DiagnosticStep::Teardown,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                &resources_spec,
            ));
        }

        let teardown_ms = elapsed_ms(started).max(1);
        let metered_ms = if session.is_none() && cold_pre_delete_inactive {
            0
        } else {
            self.finish_session_teardown_ms(sandbox_id, teardown_ms)
        };

        let timings = ReceiptTimings {
            teardown_ms: Some(teardown_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            false,
            &resources_spec,
            metered_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::common::{
        decode_powershell_utf16le_b64, parse_command_line_to_argv_w_for_test,
    };
    use crate::config::HourglassConfig;
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_mode_aware_conformance,
        DEFAULT_CANARY_SECRET,
    };
    use crate::router::{filter_eligible_providers, SandboxRouter};
    use crate::telemetry::{LocalLedgerSink, ReceiptFilter};
    use crate::traits::{EnvConfigCredentialSource, ReceiptSink};
    use crate::types::{CapabilityRequirements, RoutingStrategySpec};
    use serde_json::json;
    use std::collections::HashSet;
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, header, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_NS_WIN_TOKEN: &str = "ns_test_windows_vm_token_99";

    fn build_test_provider(base_url: String) -> NamespaceWindowsProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.namespace_windows.enabled = true;
        cfg.providers.namespace.api_base_url = Some(base_url);
        let env_map = BTreeMap::from([(
            "NAMESPACE_API_TOKEN".to_string(),
            TEST_NS_WIN_TOKEN.to_string(),
        )]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        NamespaceWindowsProvider::with_config(
            creds,
            cfg.providers.namespace_windows,
            PricingCatalog::builtin().ok(),
        )
        .with_teardown_polling(Duration::from_millis(5), 4)
    }

    #[tokio::test]
    async fn namespace_windows_provider_passes_mode_aware_conformance_and_zero_interpolation_io() {
        let server = MockServer::start().await;
        let fs_store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let destroyed_ids: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let waited_ids: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

        struct CreateResp;
        impl Respond for CreateResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_NS_WIN_TOKEN));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(v["shape"]["os"], "windows");
                assert_eq!(v["shape"]["machineArch"], "amd64");
                assert_eq!(v["shape"]["virtualCpu"], 1);
                assert_eq!(v["shape"]["memoryMegabytes"], 2_048);
                let expected_purpose = if v.get("applications").is_some() {
                    DOCUMENTED_PURPOSE_WORKER
                } else {
                    DOCUMENTED_PURPOSE_COMMAND
                };
                assert_eq!(v["documentedPurpose"], expected_purpose);
                assert_eq!(
                    v["networkPolicy"],
                    json!({
                        "egress": {
                            "mode": "BLOCK",
                            "rules": []
                        }
                    })
                );

                let (id, initial_status) =
                    if let Some(apps) = v.get("applications").and_then(|a| a.as_array()) {
                        assert_eq!(apps.len(), 1);
                        assert_eq!(apps[0]["name"], "hourglass-worker");
                        assert_eq!(apps[0]["command"], "powershell.exe");
                        assert_eq!(
                            apps[0]["args"],
                            json!([
                                "-NoProfile",
                                "-NonInteractive",
                                "-Command",
                                "Start-Sleep -Seconds 30"
                            ])
                        );
                        assert_eq!(
                            apps[0]["environment"]["WORKER_SESSION_TOKEN"],
                            DEFAULT_CANARY_SECRET
                        );
                        assert!(apps[0]["environment"].get("NAMESPACE_API_TOKEN").is_none());
                        ("nsc_win_worker_01", "READY")
                    } else {
                        ("nsc_win_cmd_01", "STARTING")
                    };

                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": id, "status": initial_status }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .and(header("Connect-Protocol-Version", "1"))
            .respond_with(CreateResp)
            .mount(&server)
            .await;

        struct WaitResp(Arc<Mutex<HashSet<String>>>);
        impl Respond for WaitResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or_default().to_string();
                self.0.lock().unwrap().insert(id.clone());
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": id, "status": "READY" }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(WAIT_INSTANCE_SYNC_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(WaitResp(Arc::clone(&waited_ids)))
            .mount(&server)
            .await;

        struct CmdResp(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for CmdResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_NS_WIN_TOKEN));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_arr = v["command"]["command"].as_array().expect("command argv");
                assert_eq!(cmd_arr.len(), 5);
                assert_eq!(cmd_arr[0], "powershell.exe");
                assert_eq!(cmd_arr[1], "-NoProfile");
                assert_eq!(cmd_arr[2], "-NonInteractive");
                assert_eq!(cmd_arr[3], "-EncodedCommand");
                let decoded_ps = decode_powershell_utf16le_b64(cmd_arr[4].as_str().unwrap())
                    .expect("valid UTF-16LE PowerShell script");
                let default_env = serde_json::Map::new();
                let env_obj = v["command"]
                    .get("env")
                    .and_then(|e| e.as_object())
                    .unwrap_or(&default_env);

                if decoded_ps == PS_WRITE_FILE_SCRIPT {
                    let guest_path = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    assert_eq!(guest_path, r"C:\workspace\conformance.bin");
                    let raw_bytes = BASE64_STANDARD
                        .decode(env_obj["HG_IO_B64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    self.0.lock().unwrap().insert(guest_path, raw_bytes);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": ""
                    }))
                } else if decoded_ps == PS_WRITE_GUEST_ENV_SCRIPT {
                    let mode = env_obj
                        .get("HG_IO_MODE")
                        .and_then(|m| m.as_str())
                        .unwrap_or("truncate");
                    let raw_bytes = BASE64_STANDARD
                        .decode(env_obj["HG_IO_B64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let mut store = self.0.lock().unwrap();
                    if mode == "append" {
                        store
                            .entry("__guest_env__.json".to_string())
                            .or_default()
                            .extend_from_slice(&raw_bytes);
                    } else {
                        store.insert("__guest_env__.json".to_string(), raw_bytes);
                    }
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": ""
                    }))
                } else if decoded_ps == PS_READ_GUEST_ENV_SCRIPT {
                    let stdout_b64 = match self.0.lock().unwrap().get("__guest_env__.json") {
                        Some(bytes) => {
                            let inner_b64 = BASE64_STANDARD.encode(bytes);
                            BASE64_STANDARD.encode(inner_b64.as_bytes())
                        }
                        None => String::new(),
                    };
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": stdout_b64
                    }))
                } else if decoded_ps == PS_READ_FILE_SCRIPT {
                    let guest_path = env_obj["HG_IO_PATH"].as_str().unwrap();
                    match self.0.lock().unwrap().get(guest_path) {
                        Some(bytes) => {
                            let inner_b64 = BASE64_STANDARD.encode(bytes);
                            ResponseTemplate::new(200).set_body_json(json!({
                                "exitStatus": { "code": 0 },
                                "stdout": BASE64_STANDARD.encode(inner_b64.as_bytes())
                            }))
                        }
                        None => ResponseTemplate::new(200).set_body_json(json!({
                            "exitStatus": { "code": 44 },
                            "stdout": ""
                        })),
                    }
                } else {
                    assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                    assert!(decoded_ps.contains("System.Diagnostics.ProcessStartInfo"));
                    assert!(decoded_ps.contains("CopyToAsync"));
                    assert!(decoded_ps.contains("exit 127"));
                    assert!(!decoded_ps.contains("& $exe"));
                    assert_eq!(
                        env_obj["HOURGLASS_WORKSPACE"].as_str(),
                        Some(r"C:\workspace")
                    );
                    assert_eq!(env_obj["HG_EXEC_CWD"].as_str(), Some(r"C:\workspace"));
                    let exe = env_obj["HG_EXEC_EXE"].as_str().unwrap();
                    let tail_args = parse_command_line_to_argv_w_for_test(
                        env_obj["HG_EXEC_ARGS_LINE"].as_str().unwrap_or(""),
                    );
                    if exe == "powershell.exe" && tail_args.len() == 4 {
                        assert_eq!(tail_args[3], "[Console]::Write('conformance-ok')");
                        ResponseTemplate::new(200).set_body_json(json!({
                            "exitStatus": { "code": 0 },
                            "stdout": BASE64_STANDARD.encode(b"conformance-ok")
                        }))
                    } else {
                        let last = tail_args.last().map(String::as_str).unwrap_or(exe);
                        ResponseTemplate::new(200).set_body_json(json!({
                            "exitStatus": { "code": 0 },
                            "stdout": BASE64_STANDARD.encode(last.as_bytes())
                        }))
                    }
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(CmdResp(Arc::clone(&fs_store)))
            .mount(&server)
            .await;

        struct DescribeResp(Arc<Mutex<HashSet<String>>>);
        impl Respond for DescribeResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("nsc_win_cmd_01");
                let status = if self.0.lock().unwrap().contains(id) {
                    "DESTROYED"
                } else {
                    "READY"
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": id, "status": status }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(DescribeResp(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        struct DestroyResp(Arc<Mutex<HashSet<String>>>);
        impl Respond for DestroyResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                if let Some(id) = v["instanceId"].as_str() {
                    self.0.lock().unwrap().insert(id.to_string());
                }
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(DestroyResp(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());

        let mut win_req = CreateSandboxRequest::command("windows-server-2022");
        win_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Windows),
            ..CapabilityRequirements::default()
        };
        let slice: [&dyn SandboxProvider; 1] = [&provider];
        let eligible = filter_eligible_providers(&slice, &win_req);
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].provider_id(), "namespace_windows");

        let rcpts = run_mode_aware_conformance(&provider, "windows-server-2022")
            .await
            .expect("namespace_windows mode-aware conformance");
        assert_eq!(rcpts.len(), 10);
        assert!(waited_ids.lock().unwrap().contains("nsc_win_cmd_01"));
        for r in &rcpts {
            assert_eq!(r.provider, "namespace_windows");
            assert_eq!(r.cost.billing_model, BillingModel::Uptime);
            assert_eq!(r.resources.vcpu, 1.0);
            assert_eq!(r.resources.memory_mb, 2_048);
            assert!(r.cost.catalog_estimated_cost_usd >= 0.0);
            if matches!(
                r.operation,
                SandboxOperation::Create | SandboxOperation::SpawnWorker
            ) {
                assert!(r.cost.catalog_estimated_cost_usd > 0.0);
            }
            assert_no_canary_leak(r, TEST_NS_WIN_TOKEN, "namespace_windows control token");
        }
        let total_cost: f64 = rcpts
            .iter()
            .map(|r| r.cost.catalog_estimated_cost_usd)
            .sum();
        assert!(total_cost > 0.0);
    }

    #[tokio::test]
    async fn namespace_windows_egress_posture_and_403_entitlement_error_scrubbing() {
        let server = MockServer::start().await;
        let canary = DEFAULT_CANARY_SECRET;
        let entitlement_leak =
            "permission_denied: windows guest os is not enabled for tenant org_secret_777";

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "code": "permission_denied",
                "message": format!("{entitlement_leak} token={TEST_NS_WIN_TOKEN} canary={canary}")
            })))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());

        // 1. EgressPolicy::Allowlist fails closed at CapabilityGate before network I/O.
        let mut allowlist_req = CreateSandboxRequest::command("windows-server-2022");
        allowlist_req.egress = EgressPolicy::Allowlist(vec!["api.github.com".to_string()]);
        allowlist_req.env.insert("GUEST_CANARY", canary);
        let allow_err = provider.create(&allowlist_req).await.unwrap_err();
        assert_eq!(allow_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(allow_err.diagnostic_step(), DiagnosticStep::CapabilityGate);
        assert!(allow_err.receipt().is_some());
        assert_error_no_canary_leak(&allow_err, canary, "namespace_windows allowlist rejection");

        // 2. 403 PermissionDenied scrubs upstream body, control token, and canary -> AuthFailed.
        let mut create_req = CreateSandboxRequest::command("windows-server-2022");
        create_req.egress = EgressPolicy::None;
        create_req.env.insert("GUEST_CANARY", canary);
        let auth_err = provider.create(&create_req).await.unwrap_err();
        assert_eq!(auth_err.failure_code(), FailureCode::AuthFailed);
        assert_eq!(auth_err.upstream_status, Some(403));
        assert!(auth_err.receipt().is_some());
        assert_error_no_canary_leak(&auth_err, canary, "namespace_windows 403 canary");
        assert_error_no_canary_leak(
            &auth_err,
            TEST_NS_WIN_TOKEN,
            "namespace_windows 403 control token",
        );
        assert_error_no_canary_leak(
            &auth_err,
            "org_secret_777",
            "namespace_windows 403 upstream org detail",
        );
    }

    #[tokio::test]
    async fn namespace_windows_wait_instance_sync_errors_and_worker_file_io_mode_guards() {
        let server = MockServer::start().await;

        #[derive(Clone, Copy)]
        enum WaitMode {
            Http503,
            PostWaitFailed,
            PostWaitStillStarting,
            Ready,
        }

        let wait_mode = Arc::new(Mutex::new(WaitMode::Http503));
        let create_seq = Arc::new(Mutex::new(0usize));

        struct CreateStarting(Arc<Mutex<usize>>);
        impl Respond for CreateStarting {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let mut g = self.0.lock().unwrap();
                *g += 1;
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": format!("nsc_wait_{}", *g),
                        "status": "STARTING"
                    }
                }))
            }
        }

        struct WaitHandler(Arc<Mutex<WaitMode>>);
        impl Respond for WaitHandler {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("unknown");
                match *self.0.lock().unwrap() {
                    WaitMode::Http503 => ResponseTemplate::new(503).set_body_json(json!({
                        "code": "unavailable",
                        "message": format!("wait failed token={TEST_NS_WIN_TOKEN}")
                    })),
                    WaitMode::PostWaitFailed => ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id, "status": "FAILED" }
                    })),
                    WaitMode::PostWaitStillStarting => {
                        ResponseTemplate::new(200).set_body_json(json!({
                            "metadata": { "instanceId": id, "status": "STARTING" }
                        }))
                    }
                    WaitMode::Ready => ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id, "status": "READY" }
                    })),
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(CreateStarting(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(WAIT_INSTANCE_SYNC_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(WaitHandler(Arc::clone(&wait_mode)))
            .mount(&server)
            .await;

        struct StdinAndReadCmd;
        impl Respond for StdinAndReadCmd {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_arr = v["command"]["command"].as_array().unwrap();
                let decoded_ps =
                    decode_powershell_utf16le_b64(cmd_arr[4].as_str().unwrap()).unwrap();
                let default_env = serde_json::Map::new();
                let env_obj = v["command"]
                    .get("env")
                    .and_then(|e| e.as_object())
                    .unwrap_or(&default_env);
                if decoded_ps == PS_READ_FILE_SCRIPT {
                    let inner_b64 = BASE64_STANDARD.encode(b"ns-canon-ok");
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(inner_b64.as_bytes())
                    }))
                } else {
                    let stdin_b64 = env_obj["HG_EXEC_STDIN_B64"].as_str().expect("stdin b64");
                    assert_eq!(
                        BASE64_STANDARD.decode(stdin_b64.as_bytes()).unwrap(),
                        b"ns-stdin\x00bytes"
                    );
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(b"stdin-echo")
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(StdinAndReadCmd)
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());
        let cmd_req = CreateSandboxRequest::command("windows-server-2022");

        // 1. WaitInstanceSync HTTP 503 propagates as Provider5xx with attached failure receipt.
        let err_503 = provider.create(&cmd_req).await.unwrap_err();
        assert_eq!(err_503.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err_503.diagnostic_step(), DiagnosticStep::Provision);
        assert!(err_503.receipt().is_some());
        assert_error_no_canary_leak(&err_503, TEST_NS_WIN_TOKEN, "WaitInstanceSync 503");

        // 2. Post-wait FAILED lifecycle returns Provider5xx.
        *wait_mode.lock().unwrap() = WaitMode::PostWaitFailed;
        let err_failed = provider.create(&cmd_req).await.unwrap_err();
        assert_eq!(err_failed.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err_failed.diagnostic_step(), DiagnosticStep::Provision);
        assert!(err_failed.receipt().is_some());

        // 3. Post-wait non-Running (still STARTING) returns ProvisionTimeout.
        *wait_mode.lock().unwrap() = WaitMode::PostWaitStillStarting;
        let err_timeout = provider.create(&cmd_req).await.unwrap_err();
        assert_eq!(err_timeout.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(err_timeout.diagnostic_step(), DiagnosticStep::Provision);
        assert!(err_timeout.receipt().is_some());

        // 4. READY succeeds; verify stdin base64 wiring + canonical read_file path, and Worker mode guards.
        *wait_mode.lock().unwrap() = WaitMode::Ready;
        let ready_cmd = provider.create(&cmd_req).await.expect("create ready");
        let read_out = provider
            .read_file(&ready_cmd.data.sandbox_id, "nested/./data.bin")
            .await
            .expect("read_file canonical");
        assert_eq!(read_out.data.path, "/workspace/nested/data.bin");
        assert_eq!(read_out.data.contents, b"ns-canon-ok");

        let mut exec_req = ExecRequest::new(["cmd.exe", "/c", "more"]);
        exec_req.stdin = Some(b"ns-stdin\x00bytes".to_vec());
        let exec_out = provider
            .exec(&ready_cmd.data.sandbox_id, &exec_req)
            .await
            .expect("exec stdin");
        assert_eq!(exec_out.data.stdout_utf8_lossy(), "stdin-echo");

        let worker_req = CreateSandboxRequest::worker(
            "windows-server-2022",
            vec!["powershell.exe".into(), "-Command".into(), "sleep 5".into()],
        );
        let worker = provider
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker");
        let w_err = provider
            .write_file(
                &worker.data.sandbox_id,
                &FileWriteRequest {
                    path: "/workspace/nope.txt".into(),
                    contents: b"x".to_vec(),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            w_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
        assert!(w_err.receipt().is_some());

        let r_err = provider
            .read_file(&worker.data.sandbox_id, "/workspace/nope.txt")
            .await
            .unwrap_err();
        assert!(matches!(
            r_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
        assert!(r_err.receipt().is_some());
    }

    #[tokio::test]
    async fn namespace_windows_status_polling_uses_incremental_uptime_without_cumulative_overbilling(
    ) {
        let server = MockServer::start().await;
        let destroyed = Arc::new(Mutex::new(false));

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": { "instanceId": "nsc_win_meter_01", "status": "READY" }
            })))
            .mount(&server)
            .await;

        struct MeterDescribe(Arc<Mutex<bool>>);
        impl Respond for MeterDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let st = if *self.0.lock().unwrap() {
                    "DESTROYED"
                } else {
                    "READY"
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": "nsc_win_meter_01", "status": st }
                }))
            }
        }

        struct MeterDestroy(Arc<Mutex<bool>>);
        impl Respond for MeterDestroy {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                *self.0.lock().unwrap() = true;
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(MeterDescribe(Arc::clone(&destroyed)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(MeterDestroy(Arc::clone(&destroyed)))
            .mount(&server)
            .await;

        let provider = Arc::new(build_test_provider(server.uri()));
        let ledger = Arc::new(LocalLedgerSink::in_memory().expect("in-memory ledger"));
        let router = SandboxRouter::builder()
            .provider(provider as Arc<dyn SandboxProvider>)
            .receipt_sink(Arc::clone(&ledger) as Arc<dyn ReceiptSink>)
            .default_strategy(RoutingStrategySpec::Explicit {
                provider: PROVIDER_ID.to_string(),
            })
            .build();

        let wall_start = Instant::now();
        let created = router
            .create(&CreateSandboxRequest::command("windows-server-2022"), None)
            .await
            .expect("router create");
        let sbx_id = created.data.sandbox_id;

        tokio::time::sleep(Duration::from_millis(40)).await;
        let st1 = router.status(&sbx_id).await.expect("status 1");
        tokio::time::sleep(Duration::from_millis(40)).await;
        let st2 = router.status(&sbx_id).await.expect("status 2");
        router.destroy(&sbx_id).await.expect("destroy");
        let wall_secs = wall_start.elapsed().as_secs_f64();

        let a1 = st1.data.active_duration_ms.expect("status 1 active_ms");
        let a2 = st2.data.active_duration_ms.expect("status 2 active_ms");
        assert!(
            a2 > a1,
            "active_duration_ms must increase monotonically across polls ({a1} -> {a2})"
        );

        let summaries = ledger
            .summarize_by_provider(&ReceiptFilter::new().with_provider(PROVIDER_ID))
            .expect("summarize receipts");
        assert_eq!(summaries.len(), 1);
        let summary = &summaries[0];
        assert_eq!(summary.total_ops, 4);
        assert!(summary.total_vcpu_seconds >= wall_secs * 0.75);
        assert!(
            summary.total_vcpu_seconds < wall_secs * 1.5,
            "total_vcpu_seconds ({:.4}s) must match ~1x wall-clock ({wall_secs:.4}s) without cumulative status overbilling",
            summary.total_vcpu_seconds
        );
    }

    #[tokio::test]
    async fn namespace_windows_64kib_chunked_write_read_and_staged_stdin_bound_env_vars_under_win32_limit(
    ) {
        const WIN32_MAX_ENV_UTF16_UNITS: usize = 32_767;
        const PAYLOAD_LEN: usize = 64 * 1024;

        let server = MockServer::start().await;
        let fs_store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let write_events: Arc<Mutex<Vec<(String, String, usize)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let delete_events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_next_exec = Arc::new(Mutex::new(false));

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": { "instanceId": "nsc_win_64k_01", "status": "READY" }
            })))
            .mount(&server)
            .await;

        struct BoundedEnvRpcResponder {
            fs_store: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            write_events: Arc<Mutex<Vec<(String, String, usize)>>>,
            delete_events: Arc<Mutex<Vec<String>>>,
            fail_next_exec: Arc<Mutex<bool>>,
        }

        impl Respond for BoundedEnvRpcResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_arr = v["command"]["command"].as_array().expect("command argv");
                let decoded_ps = decode_powershell_utf16le_b64(cmd_arr[4].as_str().unwrap())
                    .expect("valid UTF-16LE PowerShell script");
                let default_env = serde_json::Map::new();
                let env_obj = v["command"]
                    .get("env")
                    .and_then(|e| e.as_object())
                    .unwrap_or(&default_env);

                assert!(
                    env_obj.values().all(|val| {
                        val.as_str()
                            .expect("string env val")
                            .encode_utf16()
                            .count()
                            < WIN32_MAX_ENV_UTF16_UNITS
                    }),
                    "every outbound RunCommandSync env var must stay strictly < 32,767 UTF-16 code units"
                );

                if decoded_ps == PS_WRITE_FILE_SCRIPT {
                    let guest_path = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    let mode = env_obj
                        .get("HG_IO_MODE")
                        .and_then(|m| m.as_str())
                        .unwrap_or("truncate")
                        .to_string();
                    let raw_chunk = BASE64_STANDARD
                        .decode(env_obj["HG_IO_B64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    self.write_events.lock().unwrap().push((
                        guest_path.clone(),
                        mode.clone(),
                        raw_chunk.len(),
                    ));
                    let mut store = self.fs_store.lock().unwrap();
                    match mode.as_str() {
                        "truncate" => {
                            store.insert(guest_path, raw_chunk);
                        }
                        "append" => {
                            store
                                .entry(guest_path)
                                .or_default()
                                .extend_from_slice(&raw_chunk);
                        }
                        other => panic!("unexpected HG_IO_MODE: {other}"),
                    }
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": ""
                    }))
                } else if decoded_ps == PS_READ_FILE_SCRIPT {
                    let guest_path = env_obj["HG_IO_PATH"].as_str().unwrap();
                    let store = self.fs_store.lock().unwrap();
                    let bytes = store.get(guest_path).expect("stored guest file");
                    let inner_b64 = BASE64_STANDARD.encode(bytes);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(inner_b64.as_bytes())
                    }))
                } else if decoded_ps == PS_DELETE_FILE_SCRIPT {
                    let guest_path = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    self.fs_store.lock().unwrap().remove(&guest_path);
                    self.delete_events.lock().unwrap().push(guest_path);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": ""
                    }))
                } else {
                    assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                    assert!(
                        !env_obj.contains_key("HG_EXEC_STDIN_B64"),
                        "64 KiB stdin must not inline HG_EXEC_STDIN_B64"
                    );
                    let stdin_path = env_obj["HG_EXEC_STDIN_PATH"]
                        .as_str()
                        .expect("HG_EXEC_STDIN_PATH set")
                        .to_string();
                    assert!(stdin_path.starts_with(r"C:\workspace\.hourglass_stdin_"));
                    assert!(stdin_path.ends_with(".tmp"));

                    let mut fail_guard = self.fail_next_exec.lock().unwrap();
                    if *fail_guard {
                        *fail_guard = false;
                        return ResponseTemplate::new(502)
                            .set_body_string("upstream gateway error");
                    }
                    drop(fail_guard);

                    let staged = self
                        .fs_store
                        .lock()
                        .unwrap()
                        .remove(&stdin_path)
                        .expect("staged 64 KiB stdin file must exist");
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(&staged)
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(BoundedEnvRpcResponder {
                fs_store: Arc::clone(&fs_store),
                write_events: Arc::clone(&write_events),
                delete_events: Arc::clone(&delete_events),
                fail_next_exec: Arc::clone(&fail_next_exec),
            })
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("windows-server-2022"))
            .await
            .expect("create");
        let sbx_id = &created.data.sandbox_id;

        let payload_64k: Vec<u8> = (0..PAYLOAD_LEN)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(i >> 8)) & 0xFF) as u8)
            .collect();
        assert_eq!(payload_64k.len(), 65_536);
        assert!(payload_64k.contains(&0x00));
        assert!(payload_64k.contains(&0xFF));

        // 1. 64 KiB write_file + read_file roundtrip across 4x 16 KiB chunks (truncate + 3 append).
        let write_env = provider
            .write_file(
                sbx_id,
                &FileWriteRequest {
                    path: "/workspace/sub/large_64k.bin".to_string(),
                    contents: payload_64k.clone(),
                },
            )
            .await
            .expect("64 KiB chunked write_file");
        assert!(write_env.receipt.timings.file_io_ms.unwrap_or(0) >= 4);

        let recorded_writes = write_events.lock().unwrap().clone();
        assert_eq!(
            recorded_writes,
            vec![
                (
                    r"C:\workspace\sub\large_64k.bin".to_string(),
                    "truncate".to_string(),
                    16_384
                ),
                (
                    r"C:\workspace\sub\large_64k.bin".to_string(),
                    "append".to_string(),
                    16_384
                ),
                (
                    r"C:\workspace\sub\large_64k.bin".to_string(),
                    "append".to_string(),
                    16_384
                ),
                (
                    r"C:\workspace\sub\large_64k.bin".to_string(),
                    "append".to_string(),
                    16_384
                ),
            ]
        );

        let read_back = provider
            .read_file(sbx_id, "/workspace/sub/large_64k.bin")
            .await
            .expect("64 KiB read_file");
        assert_eq!(read_back.data.path, "/workspace/sub/large_64k.bin");
        assert_eq!(read_back.data.contents, payload_64k);

        // 2. 64 KiB exec stdin stages 4x 16 KiB chunks to C:\workspace\.hourglass_stdin_<uuid>.tmp
        //    and passes HG_EXEC_STDIN_PATH without HG_EXEC_STDIN_B64.
        write_events.lock().unwrap().clear();
        let mut exec_req = ExecRequest::new(["powershell.exe", "-Command", "cat-stdin"]);
        exec_req.stdin = Some(payload_64k.clone());
        let exec_out = provider
            .exec(sbx_id, &exec_req)
            .await
            .expect("64 KiB staged stdin exec");
        assert_eq!(exec_out.data.exit_code, 0);
        assert_eq!(exec_out.data.stdout, payload_64k);

        let stdin_writes = write_events.lock().unwrap().clone();
        assert_eq!(stdin_writes.len(), 4);
        let staged_path = stdin_writes[0].0.clone();
        assert!(staged_path.starts_with(r"C:\workspace\.hourglass_stdin_"));
        assert!(staged_path.ends_with(".tmp"));
        assert_eq!(
            stdin_writes
                .iter()
                .map(|(p, m, sz)| {
                    assert_eq!(p, &staged_path);
                    (m.as_str(), *sz)
                })
                .collect::<Vec<_>>(),
            vec![
                ("truncate", 16_384),
                ("append", 16_384),
                ("append", 16_384),
                ("append", 16_384),
            ]
        );
        assert!(!fs_store.lock().unwrap().contains_key(&staged_path));

        // 3. Transport/HTTP failure on exec after staging cleans up temp file via PS_DELETE_FILE_SCRIPT.
        *fail_next_exec.lock().unwrap() = true;
        let failed_exec = provider.exec(sbx_id, &exec_req).await.unwrap_err();
        assert_eq!(failed_exec.failure_code(), FailureCode::Provider5xx);
        assert_eq!(delete_events.lock().unwrap().len(), 1);
        let cleaned_path = delete_events.lock().unwrap()[0].clone();
        assert!(!fs_store.lock().unwrap().contains_key(&cleaned_path));
    }

    #[tokio::test]
    async fn namespace_windows_drain_freezes_uptime_metering_and_resume_restarts_without_stopped_gap(
    ) {
        let server = MockServer::start().await;
        let create_seq = Arc::new(Mutex::new(0usize));
        let states: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));

        struct FreezeCreateResponder {
            seq: Arc<Mutex<usize>>,
            states: Arc<Mutex<BTreeMap<String, String>>>,
        }
        impl Respond for FreezeCreateResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let mut g = self.seq.lock().unwrap();
                *g += 1;
                let id = format!("nsc_win_freeze_{}", *g);
                self.states
                    .lock()
                    .unwrap()
                    .insert(id.clone(), "READY".to_string());
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": id, "status": "READY" }
                }))
            }
        }

        struct FreezeSuspendResponder(Arc<Mutex<BTreeMap<String, String>>>);
        impl Respond for FreezeSuspendResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap().to_string();
                self.0.lock().unwrap().insert(id, "SUSPENDED".to_string());
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        struct FreezeDescribeResponder(Arc<Mutex<BTreeMap<String, String>>>);
        impl Respond for FreezeDescribeResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap();
                let st = self
                    .0
                    .lock()
                    .unwrap()
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| "DESTROYED".to_string());
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": id, "status": st }
                }))
            }
        }

        struct FreezeDestroyResponder(Arc<Mutex<BTreeMap<String, String>>>);
        impl Respond for FreezeDestroyResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap().to_string();
                self.0.lock().unwrap().insert(id, "DESTROYED".to_string());
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(FreezeCreateResponder {
                seq: Arc::clone(&create_seq),
                states: Arc::clone(&states),
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(FreezeSuspendResponder(Arc::clone(&states)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(FreezeDescribeResponder(Arc::clone(&states)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(FreezeDestroyResponder(Arc::clone(&states)))
            .mount(&server)
            .await;

        let provider = Arc::new(build_test_provider(server.uri()));
        let ledger = Arc::new(LocalLedgerSink::in_memory().expect("in-memory ledger"));
        let router = SandboxRouter::builder()
            .provider(provider as Arc<dyn SandboxProvider>)
            .receipt_sink(Arc::clone(&ledger) as Arc<dyn ReceiptSink>)
            .default_strategy(RoutingStrategySpec::Explicit {
                provider: PROVIDER_ID.to_string(),
            })
            .build();

        let worker_req = CreateSandboxRequest::worker(
            "windows-server-2022",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 30".into(),
            ],
        );

        // 1. spawn_worker -> drain -> sleep(60ms) -> status -> sleep(60ms) -> status -> destroy
        let spawned1 = router
            .spawn_worker(&worker_req, None)
            .await
            .expect("spawn worker 1");
        let sbx1 = spawned1.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let drained1 = router.drain(&sbx1).await.expect("drain worker 1");
        assert_eq!(drained1.data.state, SandboxState::Stopped);

        tokio::time::sleep(Duration::from_millis(60)).await;
        let st1 = router.status(&sbx1).await.expect("post-drain status 1");
        tokio::time::sleep(Duration::from_millis(60)).await;
        let st2 = router.status(&sbx1).await.expect("post-drain status 2");
        let destroyed1 = router.destroy(&sbx1).await.expect("post-drain destroy");

        assert_eq!(st1.data.state, SandboxState::Stopped);
        assert_eq!(st2.data.state, SandboxState::Stopped);
        let frozen_active_ms = st1.data.active_duration_ms.expect("status 1 active_ms");
        assert_eq!(
            st2.data.active_duration_ms,
            Some(frozen_active_ms),
            "active_duration_ms must stay frozen across post-drain status polls"
        );

        for (label, rcpt) in [
            ("post-drain status 1", &st1.receipt),
            ("post-drain status 2", &st2.receipt),
            ("post-drain destroy", &destroyed1.receipt),
        ] {
            assert_eq!(rcpt.resources.vcpu_seconds, 0.0, "{label} vcpu_seconds");
            assert_eq!(
                rcpt.resources.memory_gb_seconds, 0.0,
                "{label} memory_gb_seconds"
            );
            assert_eq!(
                rcpt.cost.catalog_estimated_cost_usd, 0.0,
                "{label} catalog_estimated_cost_usd"
            );
        }

        let persisted1 = ledger
            .list_receipts(&ReceiptFilter::new().with_sandbox_id(&sbx1))
            .expect("list sbx1 receipts");
        assert_eq!(persisted1.len(), 5);
        for rcpt in &persisted1[2..] {
            assert_eq!(rcpt.resources.vcpu_seconds, 0.0);
            assert_eq!(rcpt.resources.memory_gb_seconds, 0.0);
            assert_eq!(rcpt.cost.catalog_estimated_cost_usd, 0.0);
        }

        // 2. Resume transition (Stopped -> Running on status) restarts clock at resume instant
        //    without billing or accumulating the suspended gap.
        let spawned2 = router
            .spawn_worker(&worker_req, None)
            .await
            .expect("spawn worker 2");
        let sbx2 = spawned2.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(25)).await;
        router.drain(&sbx2).await.expect("drain worker 2");

        tokio::time::sleep(Duration::from_millis(80)).await;
        let suspended_poll = router.status(&sbx2).await.expect("suspended status");
        let paused_active = suspended_poll
            .data
            .active_duration_ms
            .expect("paused active_ms");
        assert_eq!(suspended_poll.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(suspended_poll.receipt.cost.catalog_estimated_cost_usd, 0.0);

        tokio::time::sleep(Duration::from_millis(80)).await;
        states
            .lock()
            .unwrap()
            .insert(sbx2.clone(), "READY".to_string());

        let resume_poll = router.status(&sbx2).await.expect("resumed status");
        assert_eq!(resume_poll.data.state, SandboxState::Running);
        assert_eq!(resume_poll.data.active_duration_ms, Some(paused_active));
        assert_eq!(resume_poll.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(resume_poll.receipt.resources.memory_gb_seconds, 0.0);
        assert_eq!(resume_poll.receipt.cost.catalog_estimated_cost_usd, 0.0);

        tokio::time::sleep(Duration::from_millis(45)).await;
        let post_resume_poll = router
            .status(&sbx2)
            .await
            .expect("post-resume active status");
        let resumed_active = post_resume_poll
            .data
            .active_duration_ms
            .expect("resumed active_ms");
        assert!(
            resumed_active > paused_active && resumed_active < paused_active + 110,
            "resumed active_duration_ms ({resumed_active}) must advance from paused ({paused_active}) without counting the 160ms suspended gap"
        );
        assert!(post_resume_poll.receipt.resources.vcpu_seconds >= 0.03);
        assert!(
            post_resume_poll.receipt.resources.vcpu_seconds < 0.11,
            "post-resume vcpu_seconds ({}) must bill only resumed runtime, not the suspended interval",
            post_resume_poll.receipt.resources.vcpu_seconds
        );
        assert!(post_resume_poll.receipt.cost.catalog_estimated_cost_usd > 0.0);

        router.destroy(&sbx2).await.expect("destroy worker 2");
    }

    #[tokio::test]
    async fn namespace_windows_post_allocation_provision_failures_destroy_allocated_instances() {
        let server = MockServer::start().await;
        let create_seq = Arc::new(Mutex::new(0usize));
        let destroyed_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        struct CleanupCreateResponder(Arc<Mutex<usize>>);
        impl Respond for CleanupCreateResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let mut g = self.0.lock().unwrap();
                *g += 1;
                let idx = *g;
                let status = if idx == 4 { "FAILED" } else { "STARTING" };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": format!("nsc_cleanup_{idx}"),
                        "status": status
                    }
                }))
            }
        }

        struct CleanupWaitResponder;
        impl Respond for CleanupWaitResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                match id {
                    "nsc_cleanup_1" => ResponseTemplate::new(503).set_body_json(json!({
                        "code": "unavailable",
                        "message": "wait unavailable"
                    })),
                    "nsc_cleanup_2" => ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id, "status": "FAILED" }
                    })),
                    "nsc_cleanup_3" => ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id, "status": "STARTING" }
                    })),
                    _ => ResponseTemplate::new(400),
                }
            }
        }

        struct CleanupDestroyResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for CleanupDestroyResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap().to_string();
                self.0.lock().unwrap().push(id);
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        struct CleanupDescribeResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for CleanupDescribeResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                let status = if self.0.lock().unwrap().iter().any(|d| d == id) {
                    "DESTROYED"
                } else {
                    "STARTING"
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": id, "status": status }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(CleanupCreateResponder(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(WAIT_INSTANCE_SYNC_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(CleanupWaitResponder)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(CleanupDestroyResponder(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(CleanupDescribeResponder(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());
        let req = CreateSandboxRequest::command("windows-server-2022");

        // 1. WaitInstanceSync HTTP 503 destroys allocated instance via DestroyInstance.
        let err1 = provider.create(&req).await.unwrap_err();
        assert_eq!(err1.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err1.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            err1.receipt().unwrap().sandbox_id.as_deref(),
            Some("nsc_cleanup_1")
        );
        assert_eq!(destroyed_ids.lock().unwrap().as_slice(), &["nsc_cleanup_1"]);

        // 2. Post-wait FAILED lifecycle destroys allocated instance via DestroyInstance.
        let err2 = provider.create(&req).await.unwrap_err();
        assert_eq!(err2.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err2.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            destroyed_ids.lock().unwrap().as_slice(),
            &["nsc_cleanup_1", "nsc_cleanup_2"]
        );

        // 3. Post-wait non-Running (still STARTING) destroys allocated instance via DestroyInstance.
        let err3 = provider.create(&req).await.unwrap_err();
        assert_eq!(err3.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(err3.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            destroyed_ids.lock().unwrap().as_slice(),
            &["nsc_cleanup_1", "nsc_cleanup_2", "nsc_cleanup_3"]
        );

        // 4. Initial FAILED lifecycle on CreateInstance destroys allocated instance via DestroyInstance.
        let err4 = provider.create(&req).await.unwrap_err();
        assert_eq!(err4.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err4.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            destroyed_ids.lock().unwrap().as_slice(),
            &[
                "nsc_cleanup_1",
                "nsc_cleanup_2",
                "nsc_cleanup_3",
                "nsc_cleanup_4"
            ]
        );
        assert_eq!(provider.active_session_count(), 0);
    }

    #[tokio::test]
    async fn namespace_windows_rejects_unobserved_disk_requests_and_enforces_max_resources_ceiling()
    {
        let server = MockServer::start().await;
        let create_shapes: Arc<Mutex<Vec<(u32, u64)>>> = Arc::new(Mutex::new(Vec::new()));

        struct ShapeCreateResponder(Arc<Mutex<Vec<(u32, u64)>>>);
        impl Respond for ShapeCreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let vcpu = v["shape"]["virtualCpu"].as_u64().unwrap() as u32;
                let mem = v["shape"]["memoryMegabytes"].as_u64().unwrap();
                self.0.lock().unwrap().push((vcpu, mem));
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": "nsc_disk_none_01",
                        "status": "READY",
                        "shape": {
                            "virtualCpu": vcpu,
                            "memoryMegabytes": mem
                        }
                    }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ShapeCreateResponder(Arc::clone(&create_shapes)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_disk_none_01",
                    "status": "READY",
                    "shape": {
                        "virtualCpu": 4,
                        "memoryMegabytes": 8_192
                    }
                }
            })))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());
        assert_eq!(
            provider.max_resources(),
            Some(ResourceSpec {
                vcpu: 32.0,
                memory_mb: 131_072,
                disk_mb: None,
                gpu: None,
            })
        );

        // 1. Explicit req.resources.disk_mb fails fast at CapabilityGate without calling CreateInstance.
        let mut disk_req = CreateSandboxRequest::command("windows-server-2022");
        disk_req.resources = ResourceSpec {
            vcpu: 2.0,
            memory_mb: 4_096,
            disk_mb: Some(102_400),
            gpu: None,
        };
        let disk_err = provider.create(&disk_req).await.unwrap_err();
        assert_eq!(disk_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(disk_err.diagnostic_step(), DiagnosticStep::CapabilityGate);
        let disk_rcpt = disk_err.receipt().expect("attached failure receipt");
        assert_eq!(disk_rcpt.resources.disk_gb_seconds, None);
        assert!(create_shapes.lock().unwrap().is_empty());

        // 2. min_resources with disk_mb fails fast at CapabilityGate without calling CreateInstance.
        let mut min_disk_req = CreateSandboxRequest::command("windows-server-2022");
        min_disk_req.capabilities = CapabilityRequirements {
            min_resources: Some(ResourceSpec {
                vcpu: 2.0,
                memory_mb: 4_096,
                disk_mb: Some(51_200),
                gpu: None,
            }),
            ..CapabilityRequirements::default()
        };
        let min_disk_err = provider.create(&min_disk_req).await.unwrap_err();
        assert_eq!(
            min_disk_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            min_disk_err.diagnostic_step(),
            DiagnosticStep::CapabilityGate
        );
        assert_eq!(
            min_disk_err.receipt().unwrap().resources.disk_gb_seconds,
            None
        );
        assert!(create_shapes.lock().unwrap().is_empty());

        // 3. Exceeding 32x128 ceiling is blocked by both filter_eligible_providers and direct create().
        let mut over_ceiling = CreateSandboxRequest::command("windows-server-2022");
        over_ceiling.resources = ResourceSpec::new(64.0, 262_144);
        let slice: [&dyn SandboxProvider; 1] = [&provider];
        assert!(filter_eligible_providers(&slice, &over_ceiling).is_empty());
        let ceiling_err = provider.create(&over_ceiling).await.unwrap_err();
        assert_eq!(
            ceiling_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            ceiling_err.diagnostic_step(),
            DiagnosticStep::CapabilityGate
        );
        assert!(create_shapes.lock().unwrap().is_empty());

        // 4. Normal disk_mb == None creation succeeds and reports SandboxStatus.resources with disk_mb == None.
        let mut valid_req = CreateSandboxRequest::command("windows-server-2022");
        valid_req.capabilities = CapabilityRequirements {
            min_resources: Some(ResourceSpec::new(4.0, 8_192)),
            ..CapabilityRequirements::default()
        };
        let created = provider
            .create(&valid_req)
            .await
            .expect("create with disk_mb None");
        assert_eq!(created.receipt.resources.vcpu, 4.0);
        assert_eq!(created.receipt.resources.memory_mb, 8_192);
        assert_eq!(created.receipt.resources.disk_gb_seconds, None);
        assert_eq!(create_shapes.lock().unwrap().as_slice(), &[(4, 8_192)]);

        let st = provider
            .status(&created.data.sandbox_id)
            .await
            .expect("status with disk_mb None");
        assert_eq!(
            st.data.resources,
            Some(ResourceSpec {
                vcpu: 4.0,
                memory_mb: 8_192,
                disk_mb: None,
                gpu: None,
            })
        );
    }

    #[tokio::test]
    async fn namespace_windows_retains_verbatim_observed_resources_and_rejects_undersized_shapes() {
        let server = MockServer::start().await;
        let create_seq = Arc::new(Mutex::new(0usize));
        let destroyed_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        struct UndersizedCreateResponder(Arc<Mutex<usize>>);
        impl Respond for UndersizedCreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                // Outbound request still enforces the 2,048 MiB Windows minimum.
                assert_eq!(v["shape"]["virtualCpu"], 1);
                assert_eq!(v["shape"]["memoryMegabytes"], 2_048);

                let mut g = self.0.lock().unwrap();
                *g += 1;
                let idx = *g;
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": format!("nsc_undersized_{idx}"),
                        "status": "READY",
                        "shape": {
                            "virtualCpu": 1,
                            "memoryMegabytes": 1_024
                        }
                    }
                }))
            }
        }

        struct UndersizedDestroyResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for UndersizedDestroyResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap().to_string();
                self.0.lock().unwrap().push(id);
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        struct UndersizedDescribeResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for UndersizedDescribeResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                let status = if self.0.lock().unwrap().iter().any(|d| d == id) {
                    "DESTROYED"
                } else {
                    "READY"
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": id,
                        "status": status,
                        "shape": {
                            "virtualCpu": 1,
                            "memoryMegabytes": 1_024
                        }
                    }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(UndersizedCreateResponder(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(UndersizedDestroyResponder(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(UndersizedDescribeResponder(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());

        // 1. Explicit 2,048 MiB request receiving a 1,024 MiB upstream shape is rejected,
        //    destroys the undersized VM, and records verbatim 1,024 MiB on the failure receipt.
        let mut req_2048 = CreateSandboxRequest::command("windows-server-2022");
        req_2048.resources = ResourceSpec::new(1.0, 2_048);
        let err1 = provider.create(&req_2048).await.unwrap_err();
        assert_eq!(err1.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err1.diagnostic_step(), DiagnosticStep::CapabilityGate);
        let rcpt1 = err1.receipt().expect("undersized failure receipt");
        assert_eq!(rcpt1.sandbox_id.as_deref(), Some("nsc_undersized_1"));
        assert_eq!(rcpt1.resources.vcpu, 1.0);
        assert_eq!(rcpt1.resources.memory_mb, 1_024);
        assert_eq!(
            destroyed_ids.lock().unwrap().as_slice(),
            &["nsc_undersized_1"]
        );

        // 2. Default request (which requests 2,048 MiB on the wire) receiving a 1,024 MiB shape
        //    below the Windows minimum is also rejected and cleaned up without inflating 1,024 -> 2,048.
        let err2 = provider
            .create(&CreateSandboxRequest::command("windows-server-2022"))
            .await
            .unwrap_err();
        assert_eq!(err2.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err2.diagnostic_step(), DiagnosticStep::CapabilityGate);
        let rcpt2 = err2.receipt().expect("undersized default failure receipt");
        assert_eq!(rcpt2.resources.memory_mb, 1_024);
        assert_eq!(
            destroyed_ids.lock().unwrap().as_slice(),
            &["nsc_undersized_1", "nsc_undersized_2"]
        );

        // 3. Cold `status()` against an instance reporting 1,024 MiB retains the verbatim 1,024 MiB
        //    observation on both `SandboxStatus.resources` and the receipt.
        let st = provider
            .status("nsc_external_small_01")
            .await
            .expect("status verbatim observation");
        assert_eq!(
            st.data.resources,
            Some(ResourceSpec {
                vcpu: 1.0,
                memory_mb: 1_024,
                disk_mb: None,
                gpu: None,
            })
        );
        assert_eq!(st.receipt.resources.memory_mb, 1_024);
    }

    #[tokio::test]
    async fn namespace_windows_transitional_suspend_returns_draining_and_meters_until_suspended() {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new("READY".to_string()));

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_win_draining_01",
                    "status": "READY"
                }
            })))
            .mount(&server)
            .await;

        struct TransitionalSuspend(Arc<Mutex<String>>);
        impl Respond for TransitionalSuspend {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                *self.0.lock().unwrap() = "SUSPENDING".to_string();
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        struct TransitionalDescribe(Arc<Mutex<String>>);
        impl Respond for TransitionalDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let st = self.0.lock().unwrap().clone();
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": "nsc_win_draining_01",
                        "status": st
                    }
                }))
            }
        }

        struct TransitionalDestroy(Arc<Mutex<String>>);
        impl Respond for TransitionalDestroy {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                *self.0.lock().unwrap() = "DESTROYED".to_string();
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(TransitionalSuspend(Arc::clone(&state)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(TransitionalDescribe(Arc::clone(&state)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(TransitionalDestroy(Arc::clone(&state)))
            .mount(&server)
            .await;

        let provider = Arc::new(build_test_provider(server.uri()));
        let ledger = Arc::new(LocalLedgerSink::in_memory().expect("in-memory ledger"));
        let router = SandboxRouter::builder()
            .provider(provider as Arc<dyn SandboxProvider>)
            .receipt_sink(Arc::clone(&ledger) as Arc<dyn ReceiptSink>)
            .default_strategy(RoutingStrategySpec::Explicit {
                provider: PROVIDER_ID.to_string(),
            })
            .build();

        let spawned = router
            .spawn_worker(
                &CreateSandboxRequest::worker(
                    "windows-server-2022",
                    vec![
                        "powershell.exe".into(),
                        "-NoProfile".into(),
                        "-Command".into(),
                        "Start-Sleep -Seconds 30".into(),
                    ],
                ),
                None,
            )
            .await
            .expect("spawn worker");
        let sbx_id = spawned.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 1. Suspend acknowledged while still "SUSPENDING" -> returns Draining and keeps metering.
        let drained = router.drain(&sbx_id).await.expect("drain transitional");
        assert_eq!(drained.data.state, SandboxState::Draining);
        let drain_active = drained.data.active_duration_ms.expect("draining active_ms");
        assert!(drained.receipt.resources.vcpu_seconds > 0.0);

        // 2. Poll while still "SUSPENDING" bills transitional uptime.
        tokio::time::sleep(Duration::from_millis(35)).await;
        let poll_suspending = router
            .status(&sbx_id)
            .await
            .expect("status while suspending");
        assert_eq!(poll_suspending.data.state, SandboxState::Draining);
        let suspending_active = poll_suspending
            .data
            .active_duration_ms
            .expect("suspending active_ms");
        assert!(suspending_active > drain_active);
        assert!(poll_suspending.receipt.resources.vcpu_seconds > 0.0);
        assert!(poll_suspending.receipt.cost.catalog_estimated_cost_usd > 0.0);

        // 3. Transition to "SUSPENDED" -> bills final transitional tail and freezes uptime.
        tokio::time::sleep(Duration::from_millis(35)).await;
        *state.lock().unwrap() = "SUSPENDED".to_string();
        let poll_suspended_1 = router
            .status(&sbx_id)
            .await
            .expect("first confirmed suspended status");
        assert_eq!(poll_suspended_1.data.state, SandboxState::Stopped);
        let frozen_active = poll_suspended_1
            .data
            .active_duration_ms
            .expect("frozen active_ms");
        assert!(frozen_active > suspending_active);
        assert!(poll_suspended_1.receipt.resources.vcpu_seconds > 0.0);

        // 4. Subsequent suspended poll + destroy bill 0.0 delta.
        tokio::time::sleep(Duration::from_millis(45)).await;
        let poll_suspended_2 = router
            .status(&sbx_id)
            .await
            .expect("second suspended status");
        assert_eq!(poll_suspended_2.data.state, SandboxState::Stopped);
        assert_eq!(
            poll_suspended_2.data.active_duration_ms,
            Some(frozen_active)
        );
        assert_eq!(poll_suspended_2.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(
            poll_suspended_2.receipt.cost.catalog_estimated_cost_usd,
            0.0
        );

        let destroyed = router.destroy(&sbx_id).await.expect("destroy suspended");
        assert_eq!(destroyed.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(destroyed.receipt.cost.catalog_estimated_cost_usd, 0.0);
    }

    #[tokio::test]
    async fn namespace_windows_missing_lifecycle_requires_explicit_ready_and_never_resumes_paused_meter(
    ) {
        let server = MockServer::start().await;
        let create_seq = Arc::new(Mutex::new(0usize));
        let destroyed_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let status_2: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(Some("READY".to_string())));

        struct MissingLcCreate(Arc<Mutex<usize>>);
        impl Respond for MissingLcCreate {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let mut g = self.0.lock().unwrap();
                *g += 1;
                // Omits `status` / `lifecycle` on CreateInstance.
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": format!("nsc_missing_lc_{}", *g)
                    }
                }))
            }
        }

        struct MissingLcWait;
        impl Respond for MissingLcWait {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                if id == "nsc_missing_lc_1" {
                    // Omits `status` on WaitInstanceSync too -> must fail closed.
                    ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id }
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id, "status": "READY" }
                    }))
                }
            }
        }

        struct MissingLcSuspend(Arc<Mutex<Option<String>>>);
        impl Respond for MissingLcSuspend {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                *self.0.lock().unwrap() = Some("SUSPENDED".to_string());
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        struct MissingLcDescribe {
            status_2: Arc<Mutex<Option<String>>>,
            destroyed: Arc<Mutex<Vec<String>>>,
        }
        impl Respond for MissingLcDescribe {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                if self.destroyed.lock().unwrap().iter().any(|d| d == id) {
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id, "status": "DESTROYED" }
                    }));
                }
                match self.status_2.lock().unwrap().clone() {
                    Some(st) => ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id, "status": st }
                    })),
                    None => ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "instanceId": id }
                    })),
                }
            }
        }

        struct MissingLcDestroy(Arc<Mutex<Vec<String>>>);
        impl Respond for MissingLcDestroy {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap().to_string();
                self.0.lock().unwrap().push(id);
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(MissingLcCreate(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(WAIT_INSTANCE_SYNC_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(MissingLcWait)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(MissingLcSuspend(Arc::clone(&status_2)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(MissingLcDescribe {
                status_2: Arc::clone(&status_2),
                destroyed: Arc::clone(&destroyed_ids),
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(MissingLcDestroy(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());
        let worker_req = CreateSandboxRequest::worker(
            "windows-server-2022",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 30".into(),
            ],
        );

        // 1. Missing lifecycle on both CreateInstance and WaitInstanceSync fails closed + destroys instance.
        let err1 = provider.spawn_worker(&worker_req).await.unwrap_err();
        assert_eq!(err1.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(err1.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            destroyed_ids.lock().unwrap().as_slice(),
            &["nsc_missing_lc_1"]
        );

        // 2. Missing lifecycle on CreateInstance enters WaitInstanceSync -> explicit READY succeeds;
        //    after confirmed suspend, a DescribeInstance omitting lifecycle reports Pending and does NOT resume metering.
        let spawned = provider
            .spawn_worker(&worker_req)
            .await
            .expect("explicit READY on WaitInstanceSync succeeds");
        let sbx2 = spawned.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let drained = provider.drain(&sbx2).await.expect("confirmed suspend");
        assert_eq!(drained.data.state, SandboxState::Stopped);
        let frozen_active = drained.data.active_duration_ms.expect("frozen active_ms");

        *status_2.lock().unwrap() = None;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let st_missing_1 = provider
            .status(&sbx2)
            .await
            .expect("status with missing lifecycle");
        assert_eq!(st_missing_1.data.state, SandboxState::Pending);
        assert_eq!(st_missing_1.data.active_duration_ms, Some(frozen_active));
        assert_eq!(st_missing_1.receipt.resources.vcpu_seconds, 0.0);

        tokio::time::sleep(Duration::from_millis(40)).await;
        let st_missing_2 = provider
            .status(&sbx2)
            .await
            .expect("second status with missing lifecycle");
        assert_eq!(st_missing_2.data.state, SandboxState::Pending);
        assert_eq!(st_missing_2.data.active_duration_ms, Some(frozen_active));
        assert_eq!(st_missing_2.receipt.resources.vcpu_seconds, 0.0);
    }

    #[tokio::test]
    async fn namespace_windows_persists_create_env_across_cold_providers_and_preserves_embedded_argv_literals(
    ) {
        type CapturedExecCall = (String, Vec<String>, BTreeMap<String, String>);
        let server = MockServer::start().await;
        let create_seq = Arc::new(Mutex::new(0usize));
        let persisted_env_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let destroyed_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_exec_calls: Arc<Mutex<Vec<CapturedExecCall>>> =
            Arc::new(Mutex::new(Vec::new()));
        let fail_env_write = Arc::new(Mutex::new(false));

        struct EnvCreateResp(Arc<Mutex<usize>>);
        impl Respond for EnvCreateResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                // Command mode with empty entrypoint sends empty `applications` on CreateInstance.
                assert!(v.get("applications").is_none());
                assert_eq!(v["documentedPurpose"], DOCUMENTED_PURPOSE_COMMAND);
                let mut g = self.0.lock().unwrap();
                *g += 1;
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": format!("nsc_cold_env_{}", *g),
                        "status": "READY",
                        "documentedPurpose": DOCUMENTED_PURPOSE_COMMAND
                    }
                }))
            }
        }

        struct EnvDescribeResp(Arc<Mutex<Vec<String>>>);
        impl Respond for EnvDescribeResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                let st = if self.0.lock().unwrap().iter().any(|d| d == id) {
                    "DESTROYED"
                } else {
                    "READY"
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": id,
                        "status": st,
                        "documentedPurpose": DOCUMENTED_PURPOSE_COMMAND
                    }
                }))
            }
        }

        struct EnvDestroyResp(Arc<Mutex<Vec<String>>>);
        impl Respond for EnvDestroyResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap().to_string();
                self.0.lock().unwrap().push(id);
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        struct EnvCmdResp {
            env_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            exec_calls: Arc<Mutex<Vec<CapturedExecCall>>>,
            fail_env_write: Arc<Mutex<bool>>,
        }
        impl Respond for EnvCmdResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let instance_id = v["instanceId"].as_str().unwrap().to_string();
                let cmd_arr = v["command"]["command"].as_array().unwrap();
                let decoded_ps =
                    decode_powershell_utf16le_b64(cmd_arr[4].as_str().unwrap()).unwrap();
                let default_env = serde_json::Map::new();
                let env_obj = v["command"]
                    .get("env")
                    .and_then(|e| e.as_object())
                    .unwrap_or(&default_env);

                if decoded_ps == PS_WRITE_GUEST_ENV_SCRIPT {
                    if *self.fail_env_write.lock().unwrap() {
                        return ResponseTemplate::new(503).set_body_string("command service busy");
                    }
                    let mode = env_obj
                        .get("HG_IO_MODE")
                        .and_then(|m| m.as_str())
                        .unwrap_or("truncate");
                    let chunk = BASE64_STANDARD
                        .decode(env_obj["HG_IO_B64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let mut store = self.env_files.lock().unwrap();
                    if mode == "append" {
                        store
                            .entry(instance_id)
                            .or_default()
                            .extend_from_slice(&chunk);
                    } else {
                        store.insert(instance_id, chunk);
                    }
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": ""
                    }))
                } else if decoded_ps == PS_READ_GUEST_ENV_SCRIPT {
                    let stdout_b64 = match self.env_files.lock().unwrap().get(&instance_id) {
                        Some(bytes) => {
                            let inner_b64 = BASE64_STANDARD.encode(bytes);
                            BASE64_STANDARD.encode(inner_b64.as_bytes())
                        }
                        None => String::new(),
                    };
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": stdout_b64
                    }))
                } else {
                    assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                    let exe = env_obj["HG_EXEC_EXE"].as_str().unwrap().to_string();
                    let parsed_args = parse_command_line_to_argv_w_for_test(
                        env_obj["HG_EXEC_ARGS_LINE"].as_str().unwrap_or(""),
                    );
                    let flat_env: BTreeMap<String, String> = env_obj
                        .iter()
                        .map(|(k, val)| (k.clone(), val.as_str().unwrap().to_string()))
                        .collect();
                    self.exec_calls
                        .lock()
                        .unwrap()
                        .push((exe, parsed_args, flat_env));
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(b"exec-ok")
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(EnvCreateResp(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(EnvDescribeResp(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(EnvDestroyResp(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(EnvCmdResp {
                env_files: Arc::clone(&persisted_env_files),
                exec_calls: Arc::clone(&captured_exec_calls),
                fail_env_write: Arc::clone(&fail_env_write),
            })
            .mount(&server)
            .await;

        // 1. Create Command-mode sandbox on `provider_create` with `--env` variables (> 16 KiB total to verify chunking!).
        let large_val = "v".repeat(20_000);
        let provider_create = build_test_provider(server.uri());
        let mut create_req = CreateSandboxRequest::command("windows-server-2022");
        create_req
            .env
            .insert("CREATE_SECRET", DEFAULT_CANARY_SECRET);
        create_req.env.insert("LARGE_CREATE_VAR", &large_val);
        create_req.env.insert("OVERRIDE_TARGET", "from_create");
        create_req
            .env
            .insert("hg_exec_smuggled", "must_be_filtered");

        let created = provider_create
            .create(&create_req)
            .await
            .expect("create with persisted guest env");
        assert_no_canary_leak(
            &created,
            DEFAULT_CANARY_SECRET,
            "create receipt canary scrubbing",
        );
        let sbx_id = created.data.sandbox_id;
        drop(provider_create);

        // 2. Construct a completely fresh `NamespaceWindowsProvider` (simulating a separate CLI invocation),
        //    even calling `status()` first before `exec()`, and verify create-time env + embedded argv preservation!
        let provider_cold = build_test_provider(server.uri());
        assert_eq!(provider_cold.active_session_count(), 0);
        let cold_status = provider_cold.status(&sbx_id).await.expect("cold status");
        assert_eq!(cold_status.data.state, SandboxState::Running);

        let py_source = "import json; print('/workspace/test.txt')";
        let json_literal = r#"{"file":"/workspace/test.txt","escaped":"\t\n\"ok\""}"#;
        let mut exec_req = ExecRequest::new([
            "python.exe",
            "-c",
            py_source,
            json_literal,
            "/workspace/scripts/input.py",
        ]);
        exec_req.env.insert("override_target", "from_exec_override");
        exec_req.env.insert("EXEC_ONLY_VAR", "exec_val");

        let exec_out = provider_cold
            .exec(&sbx_id, &exec_req)
            .await
            .expect("cold provider exec");
        assert_eq!(exec_out.data.stdout_utf8_lossy(), "exec-ok");
        assert_no_canary_leak(
            &exec_out,
            DEFAULT_CANARY_SECRET,
            "cold exec receipt canary scrubbing",
        );

        let calls = captured_exec_calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        let (exe, args, env_sent) = &calls[0];
        assert_eq!(exe, "python.exe");
        assert_eq!(
            args,
            &vec![
                "-c".to_string(),
                py_source.to_string(),
                json_literal.to_string(),
                r"C:\workspace\scripts\input.py".to_string(),
            ],
            "interpreter source and JSON literal must stay byte-for-byte intact while standalone /workspace/<rel> token converts"
        );
        assert_eq!(
            env_sent.get("CREATE_SECRET").map(String::as_str),
            Some(DEFAULT_CANARY_SECRET)
        );
        assert_eq!(
            env_sent.get("LARGE_CREATE_VAR").map(String::as_str),
            Some(large_val.as_str())
        );
        assert_eq!(
            env_sent.get("override_target").map(String::as_str),
            Some("from_exec_override")
        );
        assert!(!env_sent.contains_key("OVERRIDE_TARGET"));
        assert_eq!(
            env_sent.get("EXEC_ONLY_VAR").map(String::as_str),
            Some("exec_val")
        );
        assert!(!env_sent.contains_key("hg_exec_smuggled"));

        // 3. Failure persisting create-time env destroys the allocated VM via DestroyInstance!
        *fail_env_write.lock().unwrap() = true;
        let fail_err = provider_cold.create(&create_req).await.unwrap_err();
        assert_eq!(fail_err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(fail_err.diagnostic_step(), DiagnosticStep::Provision);
        assert_error_no_canary_leak(&fail_err, DEFAULT_CANARY_SECRET, "env write failure");
        assert_eq!(
            destroyed_ids.lock().unwrap().as_slice(),
            &["nsc_cold_env_2"]
        );
    }

    #[tokio::test]
    async fn namespace_windows_recovers_worker_and_command_modes_across_cold_providers_and_fails_closed_when_unlabelled(
    ) {
        use crate::types::MeasurementVantage;

        type InstanceRecord = (String, Option<String>);
        let server = MockServer::start().await;
        let create_seq = Arc::new(Mutex::new(0usize));
        let instances: Arc<Mutex<BTreeMap<String, InstanceRecord>>> =
            Arc::new(Mutex::new(BTreeMap::from([(
                "nsc_unlabelled_ext".to_string(),
                ("READY".to_string(), None),
            )])));

        struct ModeCreateResp {
            seq: Arc<Mutex<usize>>,
            instances: Arc<Mutex<BTreeMap<String, InstanceRecord>>>,
        }
        impl Respond for ModeCreateResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let purpose = v["documentedPurpose"].as_str().map(str::to_string);
                let mut g = self.seq.lock().unwrap();
                *g += 1;
                let id = format!("nsc_mode_rec_{}", *g);
                self.instances
                    .lock()
                    .unwrap()
                    .insert(id.clone(), ("READY".to_string(), purpose.clone()));
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": id,
                        "status": "READY",
                        "documentedPurpose": purpose
                    }
                }))
            }
        }

        struct ModeDescribeResp(Arc<Mutex<BTreeMap<String, InstanceRecord>>>);
        impl Respond for ModeDescribeResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                let Some((st, purpose)) = self.0.lock().unwrap().get(id).cloned() else {
                    return ResponseTemplate::new(404);
                };
                let mut meta = json!({
                    "instanceId": id,
                    "status": st
                });
                if let Some(p) = purpose {
                    meta["documentedPurpose"] = json!(p);
                }
                ResponseTemplate::new(200).set_body_json(json!({ "metadata": meta }))
            }
        }

        struct ModeSuspendResp(Arc<Mutex<BTreeMap<String, InstanceRecord>>>);
        impl Respond for ModeSuspendResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                if let Some(entry) = self.0.lock().unwrap().get_mut(id) {
                    entry.0 = "SUSPENDED".to_string();
                }
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        struct ModeCmdResp;
        impl Respond for ModeCmdResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_arr = v["command"]["command"].as_array().unwrap();
                let decoded_ps =
                    decode_powershell_utf16le_b64(cmd_arr[4].as_str().unwrap()).unwrap();
                if decoded_ps == PS_READ_GUEST_ENV_SCRIPT {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": ""
                    }))
                } else {
                    assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(b"cmd-ok")
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ModeCreateResp {
                seq: Arc::clone(&create_seq),
                instances: Arc::clone(&instances),
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ModeDescribeResp(Arc::clone(&instances)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ModeSuspendResp(Arc::clone(&instances)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(ModeCmdResp)
            .mount(&server)
            .await;

        // 1. Spawn a Worker on `provider_creator`, then verify cold `status`, `exec`, `write_file`,
        //    `read_file`, and `drain` on fresh `NamespaceWindowsProvider` instances!
        let provider_creator = build_test_provider(server.uri());
        let worker_req = CreateSandboxRequest::worker(
            "windows-server-2022",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 30".into(),
            ],
        );
        let worker = provider_creator
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker");
        let worker_id = worker.data.sandbox_id;

        // Cold `status` recovers `WorkloadMode::Worker` + `MeasurementVantage::OutOfBand`.
        let cold_status_provider = build_test_provider(server.uri());
        let worker_status = cold_status_provider
            .status(&worker_id)
            .await
            .expect("cold worker status");
        assert_eq!(worker_status.data.mode, WorkloadMode::Worker);
        assert_eq!(worker_status.receipt.mode, WorkloadMode::Worker);
        assert_eq!(
            worker_status.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );

        // Cold `exec` / `write_file` / `read_file` on a brand-new provider reject Worker sandboxes!
        let cold_ops_provider = build_test_provider(server.uri());
        let exec_err = cold_ops_provider
            .exec(&worker_id, &ExecRequest::new(["whoami"]))
            .await
            .unwrap_err();
        assert!(matches!(
            exec_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode {
                mode: WorkloadMode::Command,
                ..
            })
        ));
        let exec_rcpt = exec_err.receipt().expect("worker exec failure receipt");
        assert_eq!(exec_rcpt.mode, WorkloadMode::Worker);
        assert_eq!(exec_rcpt.measurement_vantage, MeasurementVantage::OutOfBand);

        let write_err = cold_ops_provider
            .write_file(
                &worker_id,
                &FileWriteRequest {
                    path: "/workspace/nope.txt".into(),
                    contents: b"blocked".to_vec(),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            write_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));

        let read_err = cold_ops_provider
            .read_file(&worker_id, "/workspace/nope.txt")
            .await
            .unwrap_err();
        assert!(matches!(
            read_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));

        let drained = cold_ops_provider
            .drain(&worker_id)
            .await
            .expect("cold worker drain");
        assert_eq!(drained.data.mode, WorkloadMode::Worker);
        assert_eq!(drained.data.state, SandboxState::Stopped);

        // 2. Command sandbox rejects `drain` on both warm and cold providers while allowing cold `exec`.
        let cmd = provider_creator
            .create(&CreateSandboxRequest::command("windows-server-2022"))
            .await
            .expect("create command");
        let cmd_id = cmd.data.sandbox_id;
        assert!(matches!(
            provider_creator
                .drain(&cmd_id)
                .await
                .unwrap_err()
                .config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode {
                mode: WorkloadMode::Worker,
                ..
            })
        ));

        let cold_cmd_provider = build_test_provider(server.uri());
        let cold_drain_err = cold_cmd_provider.drain(&cmd_id).await.unwrap_err();
        assert!(matches!(
            cold_drain_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode {
                mode: WorkloadMode::Worker,
                ..
            })
        ));
        let cold_exec = cold_cmd_provider
            .exec(&cmd_id, &ExecRequest::new(["whoami"]))
            .await
            .expect("cold command exec");
        assert_eq!(cold_exec.data.stdout_utf8_lossy(), "cmd-ok");

        // 3. Unlabelled external instance (`documentedPurpose` absent) fails closed on mode-sensitive operations!
        let cold_ext_provider = build_test_provider(server.uri());
        assert!(matches!(
            cold_ext_provider
                .exec("nsc_unlabelled_ext", &ExecRequest::new(["whoami"]))
                .await
                .unwrap_err()
                .config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
        assert!(matches!(
            cold_ext_provider
                .drain("nsc_unlabelled_ext")
                .await
                .unwrap_err()
                .config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
    }

    #[tokio::test]
    async fn namespace_windows_empty_file_create_and_nonempty_to_empty_overwrite_roundtrip() {
        let server = MockServer::start().await;
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let write_calls: Arc<Mutex<Vec<(String, String, String)>>> =
            Arc::new(Mutex::new(Vec::new()));

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_empty_io_01",
                    "status": "READY",
                    "documentedPurpose": "Hourglass Windows Sandbox [mode=command]"
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(WAIT_INSTANCE_SYNC_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": { "instanceId": "nsc_empty_io_01", "status": "READY" }
            })))
            .mount(&server)
            .await;

        struct EmptyIoCmdResp {
            files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            write_calls: Arc<Mutex<Vec<(String, String, String)>>>,
        }
        impl Respond for EmptyIoCmdResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_arr = v["command"]["command"].as_array().unwrap();
                let decoded_ps =
                    decode_powershell_utf16le_b64(cmd_arr[4].as_str().unwrap()).unwrap();
                let env_obj = v["command"]["env"].as_object().unwrap();

                if decoded_ps == PS_WRITE_FILE_SCRIPT {
                    assert!(!decoded_ps.contains("[byte[]]@()"));
                    let p = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    let b64 = env_obj["HG_IO_B64"].as_str().unwrap().to_string();
                    let mode = env_obj["HG_IO_MODE"].as_str().unwrap().to_string();
                    self.write_calls
                        .lock()
                        .unwrap()
                        .push((p.clone(), b64.clone(), mode.clone()));
                    let bytes = if b64.is_empty() {
                        Vec::new()
                    } else {
                        BASE64_STANDARD.decode(b64.as_bytes()).unwrap()
                    };
                    let mut guard = self.files.lock().unwrap();
                    if mode == "append" {
                        guard.entry(p).or_default().extend_from_slice(&bytes);
                    } else {
                        guard.insert(p, bytes);
                    }
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": ""
                    }))
                } else {
                    assert_eq!(decoded_ps, PS_READ_FILE_SCRIPT);
                    let p = env_obj["HG_IO_PATH"].as_str().unwrap();
                    match self.files.lock().unwrap().get(p) {
                        Some(bytes) => {
                            let inner_b64 = BASE64_STANDARD.encode(bytes);
                            ResponseTemplate::new(200).set_body_json(json!({
                                "exitStatus": { "code": 0 },
                                "stdout": BASE64_STANDARD.encode(inner_b64.as_bytes())
                            }))
                        }
                        None => ResponseTemplate::new(200).set_body_json(json!({
                            "exitStatus": { "code": 44 },
                            "stdout": ""
                        })),
                    }
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .respond_with(EmptyIoCmdResp {
                files: Arc::clone(&files),
                write_calls: Arc::clone(&write_calls),
            })
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("windows-server-2022"))
            .await
            .expect("create");
        let id = created.data.sandbox_id;

        // 1. Create empty file -> read empty back.
        provider
            .write_file(
                &id,
                &FileWriteRequest {
                    path: "/workspace/empty.txt".into(),
                    contents: Vec::new(),
                },
            )
            .await
            .expect("write empty file");
        let read_empty = provider
            .read_file(&id, "/workspace/empty.txt")
            .await
            .expect("read empty file");
        assert!(read_empty.data.contents.is_empty());

        // 2. Write nonempty -> overwrite with empty -> read empty back.
        provider
            .write_file(
                &id,
                &FileWriteRequest {
                    path: "/workspace/empty.txt".into(),
                    contents: b"nonempty-before-truncate".to_vec(),
                },
            )
            .await
            .expect("write nonempty");
        assert_eq!(
            provider
                .read_file(&id, "/workspace/empty.txt")
                .await
                .unwrap()
                .data
                .contents,
            b"nonempty-before-truncate"
        );

        provider
            .write_file(
                &id,
                &FileWriteRequest {
                    path: "/workspace/empty.txt".into(),
                    contents: Vec::new(),
                },
            )
            .await
            .expect("overwrite nonempty with empty");
        let read_truncated = provider
            .read_file(&id, "/workspace/empty.txt")
            .await
            .expect("read truncated empty file");
        assert!(read_truncated.data.contents.is_empty());

        let recorded = write_calls.lock().unwrap().clone();
        assert_eq!(recorded.len(), 3);
        assert_eq!(
            recorded[0],
            (
                r"C:\workspace\empty.txt".to_string(),
                String::new(),
                "truncate".to_string()
            )
        );
        assert_eq!(
            recorded[2],
            (
                r"C:\workspace\empty.txt".to_string(),
                String::new(),
                "truncate".to_string()
            )
        );
    }

    #[tokio::test]
    async fn namespace_windows_cold_worker_destroy_recovers_mode_and_resources_before_immediate_404_delete(
    ) {
        use crate::types::MeasurementVantage;
        use std::sync::atomic::{AtomicUsize, Ordering};

        type NsRecord = (String, String, u64, u64);
        let server = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let instances: Arc<Mutex<BTreeMap<String, NsRecord>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        struct NsColdCreate {
            seq: Arc<AtomicUsize>,
            instances: Arc<Mutex<BTreeMap<String, NsRecord>>>,
        }
        impl Respond for NsColdCreate {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let purpose = v["documentedPurpose"].as_str().unwrap_or("").to_string();
                let vcpu = v["shape"]["virtualCpu"].as_u64().unwrap_or(2);
                let mem = v["shape"]["memoryMegabytes"].as_u64().unwrap_or(4096);
                let idx = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("nsc_cold_del_{idx}");
                self.instances.lock().unwrap().insert(
                    id.clone(),
                    ("READY".to_string(), purpose.clone(), vcpu, mem),
                );
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": id,
                        "status": "READY",
                        "documentedPurpose": purpose,
                        "shape": {
                            "virtualCpu": vcpu,
                            "memoryMegabytes": mem
                        }
                    }
                }))
            }
        }

        struct NsColdDescribe(Arc<Mutex<BTreeMap<String, NsRecord>>>);
        impl Respond for NsColdDescribe {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                let Some((st, purpose, vcpu, mem)) = self.0.lock().unwrap().get(id).cloned() else {
                    return ResponseTemplate::new(404).set_body_json(json!({
                        "code": "not_found",
                        "message": "instance not found"
                    }));
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": id,
                        "status": st,
                        "documentedPurpose": purpose,
                        "shape": {
                            "virtualCpu": vcpu,
                            "memoryMegabytes": mem
                        }
                    }
                }))
            }
        }

        struct NsColdSuspend(Arc<Mutex<BTreeMap<String, NsRecord>>>);
        impl Respond for NsColdSuspend {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                if let Some(entry) = self.0.lock().unwrap().get_mut(id) {
                    entry.0 = "SUSPENDED".to_string();
                }
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        struct NsColdImmediateDestroy(Arc<Mutex<BTreeMap<String, NsRecord>>>);
        impl Respond for NsColdImmediateDestroy {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("");
                // Immediately erase metadata on DestroyInstance so the very first confirmation DescribeInstance returns 404!
                if self.0.lock().unwrap().remove(id).is_none() {
                    return ResponseTemplate::new(404).set_body_json(json!({
                        "code": "not_found",
                        "message": "instance not found"
                    }));
                }
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(NsColdCreate {
                seq: Arc::clone(&create_seq),
                instances: Arc::clone(&instances),
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(NsColdDescribe(Arc::clone(&instances)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(NsColdSuspend(Arc::clone(&instances)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_WIN_TOKEN))
            .respond_with(NsColdImmediateDestroy(Arc::clone(&instances)))
            .mount(&server)
            .await;

        let creator = build_test_provider(server.uri());
        let mut worker_req = CreateSandboxRequest::worker(
            "windows-server-2022",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 30".into(),
            ],
        );
        worker_req.resources = ResourceSpec::new(4.0, 16_384);

        // 1. Active `4 vCPU / 16 GiB` Worker destroyed from a brand-new cold router (`destroy_on`)
        //    whose DestroyInstance immediately removes the instance before the first confirmation DescribeInstance.
        let w1 = creator
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker 1");
        let cold_router_1 = SandboxRouter::builder()
            .provider(Arc::new(build_test_provider(server.uri())) as Arc<dyn SandboxProvider>)
            .build();
        let del1 = cold_router_1
            .destroy_on(PROVIDER_ID, &w1.data.sandbox_id)
            .await
            .expect("cold worker destroy 1");
        assert_eq!(del1.receipt.mode, WorkloadMode::Worker);
        assert_eq!(
            del1.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        assert_eq!(del1.receipt.resources.vcpu, 4.0);
        assert_eq!(del1.receipt.resources.memory_mb, 16_384);

        // 2. Drained/suspended `4 vCPU / 16 GiB` Worker destroyed from a cold provider bills 0.0 delta
        //    while still preserving Worker/OutOfBand + 4 vCPU / 16 GiB.
        let w2 = creator
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker 2");
        creator
            .drain(&w2.data.sandbox_id)
            .await
            .expect("drain worker 2");
        let cold_provider_2 = build_test_provider(server.uri());
        let del2 = cold_provider_2
            .destroy(&w2.data.sandbox_id)
            .await
            .expect("cold suspended worker destroy");
        assert_eq!(del2.receipt.mode, WorkloadMode::Worker);
        assert_eq!(
            del2.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        assert_eq!(del2.receipt.resources.vcpu, 4.0);
        assert_eq!(del2.receipt.resources.memory_mb, 16_384);
        assert_eq!(del2.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(del2.receipt.cost.catalog_estimated_cost_usd, 0.0);

        // 3. Cold destroy on a non-existent instance still returns upstream 404 error.
        let cold_missing = build_test_provider(server.uri());
        let missing_err = cold_missing.destroy("nsc_cold_missing").await.unwrap_err();
        assert_eq!(missing_err.upstream_status, Some(404));
    }

    #[tokio::test]
    async fn namespace_windows_disk_floor_gates_at_stage_one_so_fallback_chain_routes_to_daytona_windows(
    ) {
        use crate::adapters::daytona_windows::{
            DaytonaWindowsProvider, PROVIDER_ID as DAYTONA_WIN_PROVIDER_ID,
        };
        use crate::types::{CapabilityRequirements, OsEnvironment, RoutingStrategySpec};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let server = MockServer::start().await;
        let ns_calls = Arc::new(AtomicUsize::new(0));
        let dtn_calls = Arc::new(AtomicUsize::new(0));

        struct NsMustNotBeCalled(Arc<AtomicUsize>);
        impl Respond for NsMustNotBeCalled {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.0.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(500)
            }
        }

        struct DtnFallbackCreate(Arc<AtomicUsize>);
        impl Respond for DtnFallbackCreate {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let snap = v["snapshot"].as_str().unwrap_or("windows-medium");
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": format!("dtn_fb_disk_{n}"),
                    "state": "started",
                    "snapshot": snap
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .respond_with(NsMustNotBeCalled(Arc::clone(&ns_calls)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(DtnFallbackCreate(Arc::clone(&dtn_calls)))
            .mount(&server)
            .await;

        let mut cfg = HourglassConfig::default();
        cfg.providers.namespace_windows.enabled = true;
        cfg.providers.namespace_windows.api_base_url = Some(server.uri());
        cfg.providers.daytona_windows.enabled = true;
        cfg.providers.daytona.api_base_url = Some(format!("{}/api", server.uri()));
        cfg.providers.daytona.toolbox_base_url = Some(format!("{}/toolbox", server.uri()));
        cfg.providers.daytona.target = Some("us".to_string());
        let env_map = BTreeMap::from([
            (
                "NAMESPACE_API_TOKEN".to_string(),
                TEST_NS_WIN_TOKEN.to_string(),
            ),
            ("DAYTONA_API_KEY".to_string(), "dtn_win_fb_key".to_string()),
        ]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        let ns_win = Arc::new(build_test_provider(server.uri()));
        let dtn_win = Arc::new(DaytonaWindowsProvider::with_config(
            creds,
            cfg.providers.daytona_windows,
            PricingCatalog::builtin().ok(),
        ));

        let router = SandboxRouter::builder()
            .provider(ns_win as Arc<dyn SandboxProvider>)
            .provider(dtn_win as Arc<dyn SandboxProvider>)
            .default_strategy(RoutingStrategySpec::FallbackChain {
                providers: vec![PROVIDER_ID.to_string(), DAYTONA_WIN_PROVIDER_ID.to_string()],
            })
            .build();

        // 1. `req.resources.disk_mb = Some(20_480)` skips `namespace_windows` at Stage 1 and routes to `daytona_windows`.
        let mut disk_res_req = CreateSandboxRequest::command("alpine:3.20");
        disk_res_req.capabilities.os_environment = Some(OsEnvironment::Windows);
        disk_res_req.resources = ResourceSpec {
            vcpu: 2.0,
            memory_mb: 4_096,
            disk_mb: Some(20_480),
            gpu: None,
        };
        let out1 = router.create(&disk_res_req, None).await.expect(
            "disk_mb floor on resources must route past namespace_windows to daytona_windows",
        );
        assert_eq!(out1.data.provider_id, DAYTONA_WIN_PROVIDER_ID);

        // 2. `req.capabilities.min_resources.disk_mb = Some(20_480)` also skips `namespace_windows` at Stage 1.
        let mut disk_min_req = CreateSandboxRequest::command("alpine:3.20");
        disk_min_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Windows),
            min_resources: Some(ResourceSpec {
                vcpu: 2.0,
                memory_mb: 4_096,
                disk_mb: Some(20_480),
                gpu: None,
            }),
            ..CapabilityRequirements::default()
        };
        let out2 = router.create(&disk_min_req, None).await.expect(
            "disk_mb floor on min_resources must route past namespace_windows to daytona_windows",
        );
        assert_eq!(out2.data.provider_id, DAYTONA_WIN_PROVIDER_ID);
        assert_eq!(ns_calls.load(Ordering::SeqCst), 0);
        assert_eq!(dtn_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn namespace_windows_cold_status_and_drain_leave_unobserved_shape_resources_none() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_win_unobs_shape",
                    "status": "READY",
                    "documentedPurpose": DOCUMENTED_PURPOSE_WORKER
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_win_unobs_shape",
                    "status": "SUSPENDED"
                }
            })))
            .mount(&server)
            .await;

        let cold_st_provider = build_test_provider(server.uri());
        let st = cold_st_provider
            .status("nsc_win_unobs_shape")
            .await
            .expect("cold status without shape");
        assert_eq!(st.data.resources, None);

        let cold_dr_provider = build_test_provider(server.uri());
        let dr = cold_dr_provider
            .drain("nsc_win_unobs_shape")
            .await
            .expect("cold drain without shape");
        assert_eq!(dr.data.resources, None);
    }

    #[tokio::test]
    async fn namespace_windows_failed_lifecycles_report_failure_code_and_unsuccessful_receipt() {
        let canary = DEFAULT_CANARY_SECRET;
        let server = MockServer::start().await;
        let desc_body: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({
            "metadata": {
                "instanceId": "nsc_win_failed_01",
                "status": "FAILED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "applications": [
                    { "name": "hourglass-worker", "status": "CRASHED", "exitCode": 42 }
                ]
            }
        })));

        struct DynamicDescribe(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .respond_with(DynamicDescribe(Arc::clone(&desc_body)))
            .mount(&server)
            .await;

        let provider = Arc::new(build_test_provider(server.uri()));
        let router = SandboxRouter::builder()
            .provider(Arc::clone(&provider) as Arc<dyn SandboxProvider>)
            .build();

        // 1. Worker in `"FAILED"` lifecycle -> `SandboxState::Failed`, `WorkerEntrypointFailed`,
        //    `exit_code: Some(42)`, and unsuccessful receipt on both provider and router surfaces.
        let worker_err_st = router
            .status_on(PROVIDER_ID, "nsc_win_failed_01")
            .await
            .expect("status on failed Namespace Windows worker");
        assert_eq!(worker_err_st.data.state, SandboxState::Failed);
        assert_eq!(worker_err_st.data.mode, WorkloadMode::Worker);
        assert_eq!(worker_err_st.data.exit_code, Some(42));
        assert_eq!(
            worker_err_st.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!worker_err_st.receipt.outcome.ok);
        assert_eq!(
            worker_err_st.receipt.outcome.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert_eq!(
            worker_err_st.receipt.outcome.diagnostic_step,
            Some(DiagnosticStep::Status)
        );

        // 2. Worker with OOM `failureReason` containing canary secret -> `OomKilled`, scrubbed.
        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_failed_01",
                "status": "FAILED",
                "failureReason": format!("container OOM killed ({canary})"),
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "applications": [
                    { "name": "hourglass-worker", "status": "OOM_KILLED", "exitCode": 137 }
                ]
            }
        });
        let worker_oom_st = provider
            .status("nsc_win_failed_01")
            .await
            .expect("status on OOM Namespace Windows worker");
        assert_no_canary_leak(&worker_oom_st, canary, "Namespace Windows OOM status");
        assert_eq!(worker_oom_st.data.state, SandboxState::Failed);
        assert_eq!(worker_oom_st.data.exit_code, Some(137));
        assert_eq!(
            worker_oom_st.data.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert!(!worker_oom_st.receipt.outcome.ok);
        assert_eq!(
            worker_oom_st.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );

        // 3. Command instance in `"FAILED"` lifecycle -> `Provider5xx` + `!outcome.ok`.
        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_failed_cmd",
                "status": "FAILED",
                "documentedPurpose": DOCUMENTED_PURPOSE_COMMAND
            }
        });
        let cmd_err_st = provider
            .status("nsc_win_failed_cmd")
            .await
            .expect("status on failed Namespace Windows command instance");
        assert_eq!(cmd_err_st.data.state, SandboxState::Failed);
        assert_eq!(cmd_err_st.data.mode, WorkloadMode::Command);
        assert_eq!(cmd_err_st.data.failure_code, Some(FailureCode::Provider5xx));
        assert!(!cmd_err_st.receipt.outcome.ok);
        assert_eq!(
            cmd_err_st.receipt.outcome.failure_code,
            Some(FailureCode::Provider5xx)
        );
    }

    #[tokio::test]
    async fn namespace_windows_cold_session_accumulates_split_cpu_and_memory_observations() {
        let server = MockServer::start().await;
        let desc_body: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({
            "metadata": {
                "instanceId": "nsc_win_split_obs",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 8 }
            }
        })));

        struct DynamicDescribe(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .respond_with(DynamicDescribe(Arc::clone(&desc_body)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_win_split_obs",
                    "status": "SUSPENDED"
                }
            })))
            .mount(&server)
            .await;

        let cold_provider = build_test_provider(server.uri());

        // 1. CPU-only shape (`virtualCpu: 8`) does not fabricate memory (`resources: None`),
        //    while retaining `vcpu = Some(8.0)` in partial session state.
        let st_cpu_only = cold_provider
            .status("nsc_win_split_obs")
            .await
            .expect("cold status 1 (CPU-only)");
        assert_eq!(st_cpu_only.data.resources, None);

        // 2. Memory-only shape (`memoryMegabytes: 16384`) combines with retained `virtualCpu: 8`
        //    to resolve `ResourceSpec { vcpu: 8.0, memory_mb: 16_384, disk_mb: None }`.
        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_split_obs",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "memoryMegabytes": 16_384 }
            }
        });
        let st_mem_only = cold_provider
            .status("nsc_win_split_obs")
            .await
            .expect("cold status 2 (memory-only)");
        let expected = ResourceSpec {
            vcpu: 8.0,
            memory_mb: 16_384,
            disk_mb: None,
            gpu: None,
        };
        assert_eq!(st_mem_only.data.resources, Some(expected.clone()));
        assert_eq!(st_mem_only.receipt.resources.vcpu, 8.0);
        assert_eq!(st_mem_only.receipt.resources.memory_mb, 16_384);

        // 3. Subsequent omitted-shape `status` and `drain` responses retain the resolved `ResourceSpec`.
        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_split_obs",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER
            }
        });
        let st_omitted = cold_provider
            .status("nsc_win_split_obs")
            .await
            .expect("cold status 3 (omitted shape)");
        assert_eq!(st_omitted.data.resources, Some(expected.clone()));

        let dr_omitted = cold_provider
            .drain("nsc_win_split_obs")
            .await
            .expect("drain (omitted shape)");
        assert_eq!(dr_omitted.data.resources, Some(expected));
    }

    #[tokio::test]
    async fn namespace_windows_ready_vm_surfaces_failed_oom_and_clean_exit_worker_applications() {
        let canary = DEFAULT_CANARY_SECRET;
        let server = MockServer::start().await;
        let desc_body: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({
            "metadata": {
                "instanceId": "nsc_win_ready_app_01",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "FAILED",
                        "exitCode": 7,
                        "error": format!("worker entrypoint panicked ({canary})")
                    }
                ]
            }
        })));

        struct DynamicDescribe(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_win_ready_app_01",
                    "status": "READY",
                    "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                    "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                    "applications": [
                        { "name": "hourglass-worker", "status": "RUNNING" }
                    ]
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .respond_with(DynamicDescribe(Arc::clone(&desc_body)))
            .mount(&server)
            .await;

        let provider = Arc::new(build_test_provider(server.uri()));
        let router = SandboxRouter::builder()
            .provider(Arc::clone(&provider) as Arc<dyn SandboxProvider>)
            .build();

        let mut worker_req = CreateSandboxRequest::worker(
            "mcr.microsoft.com/windows/nanoserver:ltsc2022",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "exit 7".into(),
            ],
        );
        worker_req.capabilities.os_environment = Some(OsEnvironment::Windows);
        let spawned = router
            .spawn_worker(
                &worker_req,
                Some(&crate::types::RoutingStrategySpec::Explicit {
                    provider: PROVIDER_ID.to_string(),
                }),
            )
            .await
            .expect("spawn worker on Namespace Windows");
        assert_eq!(spawned.data.sandbox_id, "nsc_win_ready_app_01");

        // 1. VM remains `READY` while `hourglass-worker` has `status: "FAILED"`, `exitCode: 7`:
        //    must promote to `SandboxState::Failed` + `WorkerEntrypointFailed` + `!outcome.ok`,
        //    never leaking raw `error` text.
        let failed_app_st = router
            .status("nsc_win_ready_app_01")
            .await
            .expect("status on READY VM with FAILED worker app");
        assert_no_canary_leak(&failed_app_st, canary, "READY VM failed worker app status");
        assert_eq!(failed_app_st.data.state, SandboxState::Failed);
        assert_eq!(failed_app_st.data.exit_code, Some(7));
        assert_eq!(
            failed_app_st.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!failed_app_st.receipt.outcome.ok);
        assert_eq!(
            failed_app_st.receipt.outcome.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );

        // 2. VM remains `READY` while `hourglass-worker` exited due to OOM (`exitCode: 137`):
        //    must promote to `SandboxState::Failed` + `OomKilled` + `!outcome.ok`, scrubbed.
        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_ready_app_01",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 137,
                        "error": format!("out of memory ({canary})")
                    }
                ]
            }
        });
        let oom_app_st = provider
            .status("nsc_win_ready_app_01")
            .await
            .expect("status on READY VM with OOM worker app");
        assert_no_canary_leak(&oom_app_st, canary, "READY VM OOM worker app status");
        assert_eq!(oom_app_st.data.state, SandboxState::Failed);
        assert_eq!(oom_app_st.data.exit_code, Some(137));
        assert_eq!(oom_app_st.data.failure_code, Some(FailureCode::OomKilled));
        assert!(!oom_app_st.receipt.outcome.ok);
        assert_eq!(
            oom_app_st.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );

        // 3. VM remains `READY` while `hourglass-worker` exited cleanly (`status: "EXITED"`, `exitCode: 0`):
        //    must report `SandboxState::Stopped` + `exit_code: Some(0)` + `failure_code: None` + `outcome.ok`.
        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_ready_app_01",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 0
                    }
                ]
            }
        });
        let clean_app_st = router
            .status("nsc_win_ready_app_01")
            .await
            .expect("status on READY VM with clean-exit worker app");
        assert_eq!(clean_app_st.data.state, SandboxState::Stopped);
        assert_eq!(clean_app_st.data.exit_code, Some(0));
        assert_eq!(clean_app_st.data.failure_code, None);
        assert!(clean_app_st.receipt.outcome.ok);
    }

    #[tokio::test]
    async fn namespace_windows_repeated_stopped_nonzero_polls_stay_failed_and_drain_surfaces_app_oom(
    ) {
        let canary = DEFAULT_CANARY_SECRET;
        let server = MockServer::start().await;

        let create_body: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({
            "metadata": {
                "instanceId": "nsc_win_stopped_42",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "RUNNING" }
                ]
            }
        })));
        let desc_body: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({
            "metadata": {
                "instanceId": "nsc_win_stopped_42",
                "status": "STOPPED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 42
                    }
                ]
            }
        })));
        let suspend_body: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({})));

        struct DynamicJson(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicJson {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .respond_with(DynamicJson(Arc::clone(&create_body)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .respond_with(DynamicJson(Arc::clone(&desc_body)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .respond_with(DynamicJson(Arc::clone(&suspend_body)))
            .mount(&server)
            .await;

        let provider = Arc::new(build_test_provider(server.uri()));
        let router = SandboxRouter::builder()
            .provider(Arc::clone(&provider) as Arc<dyn SandboxProvider>)
            .build();

        let mut worker_req = CreateSandboxRequest::worker(
            "mcr.microsoft.com/windows/nanoserver:ltsc2022",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "exit 42".into(),
            ],
        );
        worker_req.capabilities.os_environment = Some(OsEnvironment::Windows);
        let explicit_ns = crate::types::RoutingStrategySpec::Explicit {
            provider: PROVIDER_ID.to_string(),
        };
        router
            .spawn_worker(&worker_req, Some(&explicit_ns))
            .await
            .expect("spawn worker nsc_win_stopped_42");

        // 1. Two identical `status()` polls on a `STOPPED` VM with `exitCode: 42` and NO preceding
        //    `drain()` must BOTH report `SandboxState::Failed` + `WorkerEntrypointFailed` + `!outcome.ok`,
        //    both on warm sessions and on cold sessions.
        for poll_idx in 1..=2 {
            let st = router
                .status("nsc_win_stopped_42")
                .await
                .expect("warm status on undrained STOPPED worker");
            assert_eq!(
                st.data.state,
                SandboxState::Failed,
                "warm poll #{poll_idx} must stay Failed"
            );
            assert_eq!(st.data.exit_code, Some(42));
            assert_eq!(
                st.data.failure_code,
                Some(FailureCode::WorkerEntrypointFailed)
            );
            assert!(!st.receipt.outcome.ok);
            assert_eq!(
                st.receipt.outcome.failure_code,
                Some(FailureCode::WorkerEntrypointFailed)
            );
        }

        let cold_provider = build_test_provider(server.uri());
        for poll_idx in 1..=2 {
            let cold_st = cold_provider
                .status("nsc_win_stopped_42")
                .await
                .expect("cold status on undrained STOPPED worker");
            assert_eq!(
                cold_st.data.state,
                SandboxState::Failed,
                "cold poll #{poll_idx} must stay Failed"
            );
            assert_eq!(cold_st.data.exit_code, Some(42));
            assert_eq!(
                cold_st.data.failure_code,
                Some(FailureCode::WorkerEntrypointFailed)
            );
            assert!(!cold_st.receipt.outcome.ok);
        }

        // 2. `drain()` when `SuspendInstance` returns `status: "SUSPENDED"` with `hourglass-worker`
        //    `status: "OOM_KILLED", exitCode: 137` must surface `Failed` + `OomKilled` + `!outcome.ok`.
        *create_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_drain_oom_direct",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "RUNNING" }
                ]
            }
        });
        router
            .spawn_worker(&worker_req, Some(&explicit_ns))
            .await
            .expect("spawn worker nsc_win_drain_oom_direct");

        *suspend_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_drain_oom_direct",
                "status": "SUSPENDED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "OOM_KILLED",
                        "exitCode": 137,
                        "error": format!("container killed due to oom ({canary})")
                    }
                ]
            }
        });
        let direct_drain = router
            .drain("nsc_win_drain_oom_direct")
            .await
            .expect("drain suspended worker with OOM_KILLED app");
        assert_no_canary_leak(&direct_drain, canary, "direct suspend OOM worker drain");
        assert_eq!(direct_drain.data.state, SandboxState::Failed);
        assert_eq!(direct_drain.data.exit_code, Some(137));
        assert_eq!(direct_drain.data.failure_code, Some(FailureCode::OomKilled));
        assert!(!direct_drain.receipt.outcome.ok);
        assert_eq!(
            direct_drain.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert_eq!(
            direct_drain.receipt.outcome.diagnostic_step,
            Some(DiagnosticStep::Drain)
        );

        // 3. `drain()` when `SuspendInstance` returns `{}` and follow-up `DescribeInstance` returns
        //    `status: "SUSPENDED"` with `status: "OOM_KILLED", exitCode: 137` must also surface OOM.
        *create_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_drain_oom_polled",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "RUNNING" }
                ]
            }
        });
        router
            .spawn_worker(&worker_req, Some(&explicit_ns))
            .await
            .expect("spawn worker nsc_win_drain_oom_polled");

        *suspend_body.lock().unwrap() = json!({});
        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_drain_oom_polled",
                "status": "SUSPENDED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "OOM_KILLED",
                        "exitCode": 137,
                        "error": format!("polled describe oom ({canary})")
                    }
                ]
            }
        });
        let polled_drain = router
            .drain("nsc_win_drain_oom_polled")
            .await
            .expect("polled drain suspended worker with OOM_KILLED app");
        assert_no_canary_leak(&polled_drain, canary, "polled describe OOM worker drain");
        assert_eq!(polled_drain.data.state, SandboxState::Failed);
        assert_eq!(polled_drain.data.exit_code, Some(137));
        assert_eq!(polled_drain.data.failure_code, Some(FailureCode::OomKilled));
        assert!(!polled_drain.receipt.outcome.ok);
        assert_eq!(
            polled_drain.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert_eq!(
            polled_drain.receipt.outcome.diagnostic_step,
            Some(DiagnosticStep::Drain)
        );

        // 4. Transitional restart after drain (`drain -> SUSPENDED -> STARTING -> READY -> STOPPED/EXITED 143`
        //    without a second drain) must clear old drain provenance so the later 143 exit reports `Failed`.
        *create_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_restart_after_drain",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "RUNNING" }
                ]
            }
        });
        router
            .spawn_worker(&worker_req, Some(&explicit_ns))
            .await
            .expect("spawn worker nsc_win_restart_after_drain");
        *desc_body.lock().unwrap() = create_body.lock().unwrap().clone();

        *suspend_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_restart_after_drain",
                "status": "SUSPENDED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        let drained_clean = router
            .drain("nsc_win_restart_after_drain")
            .await
            .expect("initial clean drain");
        assert_eq!(drained_clean.data.state, SandboxState::Stopped);
        assert!(drained_clean.receipt.outcome.ok);

        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_restart_after_drain",
                "status": "SUSPENDED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        let post_drain_suspended = router
            .status("nsc_win_restart_after_drain")
            .await
            .expect("status while still SUSPENDED after drain");
        assert_eq!(post_drain_suspended.data.state, SandboxState::Stopped);
        assert!(post_drain_suspended.receipt.outcome.ok);

        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_restart_after_drain",
                "status": "STARTING",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "STARTING" }
                ]
            }
        });
        let starting_st = router
            .status("nsc_win_restart_after_drain")
            .await
            .expect("status during transitional STARTING resume");
        assert_eq!(starting_st.data.state, SandboxState::Pending);
        assert!(starting_st.receipt.outcome.ok);

        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_restart_after_drain",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "RUNNING" }
                ]
            }
        });
        let ready_st = router
            .status("nsc_win_restart_after_drain")
            .await
            .expect("status once resumed VM reaches READY");
        assert_eq!(ready_st.data.state, SandboxState::Running);
        assert!(ready_st.receipt.outcome.ok);

        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_restart_after_drain",
                "status": "STOPPED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        let post_restart_crash = router
            .status("nsc_win_restart_after_drain")
            .await
            .expect("status after undrained 143 exit on restarted VM");
        assert_eq!(post_restart_crash.data.state, SandboxState::Failed);
        assert_eq!(post_restart_crash.data.exit_code, Some(143));
        assert_eq!(
            post_restart_crash.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!post_restart_crash.receipt.outcome.ok);
        assert_eq!(
            post_restart_crash.receipt.outcome.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );

        // 5. `READY + EXITED/143 -> status(Failed) -> drain -> SUSPENDED + unchanged EXITED/143`:
        //    both `drain()` and subsequent `status()` polls must preserve `Failed/WorkerEntrypointFailed`.
        *create_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_ready_pre143",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "RUNNING" }
                ]
            }
        });
        router
            .spawn_worker(&worker_req, Some(&explicit_ns))
            .await
            .expect("spawn worker nsc_win_ready_pre143");

        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_ready_pre143",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        let ready_pre143_st = router
            .status("nsc_win_ready_pre143")
            .await
            .expect("status on READY VM with pre-drain EXITED/143");
        assert_eq!(ready_pre143_st.data.state, SandboxState::Failed);
        assert_eq!(ready_pre143_st.data.exit_code, Some(143));
        assert_eq!(
            ready_pre143_st.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!ready_pre143_st.receipt.outcome.ok);

        *suspend_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_ready_pre143",
                "status": "SUSPENDED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        *desc_body.lock().unwrap() = suspend_body.lock().unwrap().clone();
        let ready_pre143_drain = router
            .drain("nsc_win_ready_pre143")
            .await
            .expect("drain after READY EXITED/143");
        assert_eq!(ready_pre143_drain.data.state, SandboxState::Failed);
        assert_eq!(ready_pre143_drain.data.exit_code, Some(143));
        assert_eq!(
            ready_pre143_drain.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!ready_pre143_drain.receipt.outcome.ok);

        let ready_pre143_post_st = router
            .status("nsc_win_ready_pre143")
            .await
            .expect("post-drain status on pre-failed READY EXITED/143");
        assert_eq!(ready_pre143_post_st.data.state, SandboxState::Failed);
        assert_eq!(ready_pre143_post_st.data.exit_code, Some(143));
        assert_eq!(
            ready_pre143_post_st.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!ready_pre143_post_st.receipt.outcome.ok);

        // 6. Cold providers on an unsolicited `SUSPENDED + EXITED/143` VM must agree whether
        //    `drain()` is called directly or after `status()`: both report `Failed/WorkerEntrypointFailed`.
        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_cold_unsolicited_143",
                "status": "SUSPENDED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        *suspend_body.lock().unwrap() = desc_body.lock().unwrap().clone();

        let cold_direct = build_test_provider(server.uri());
        let cold_direct_dr = cold_direct
            .drain("nsc_win_cold_unsolicited_143")
            .await
            .expect("cold direct drain on unsolicited SUSPENDED/143");
        assert_eq!(cold_direct_dr.data.state, SandboxState::Failed);
        assert_eq!(cold_direct_dr.data.exit_code, Some(143));
        assert_eq!(
            cold_direct_dr.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!cold_direct_dr.receipt.outcome.ok);
        let cold_direct_st = cold_direct
            .status("nsc_win_cold_unsolicited_143")
            .await
            .expect("cold status after direct drain");
        assert_eq!(cold_direct_st.data.state, SandboxState::Failed);
        assert!(!cold_direct_st.receipt.outcome.ok);

        let cold_status_first = build_test_provider(server.uri());
        let cold_first_st = cold_status_first
            .status("nsc_win_cold_unsolicited_143")
            .await
            .expect("cold status before drain on unsolicited SUSPENDED/143");
        assert_eq!(cold_first_st.data.state, SandboxState::Failed);
        assert!(!cold_first_st.receipt.outcome.ok);
        let cold_then_dr = cold_status_first
            .drain("nsc_win_cold_unsolicited_143")
            .await
            .expect("cold drain after status on unsolicited SUSPENDED/143");
        assert_eq!(cold_then_dr.data.state, SandboxState::Failed);
        assert_eq!(cold_then_dr.data.exit_code, Some(143));
        assert_eq!(
            cold_then_dr.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!cold_then_dr.receipt.outcome.ok);

        // 7. Warm session with NO intervening `status()` call: worker exits unsolicited with 143
        //    while VM remains `READY`, then `drain()` runs (`SuspendInstance` returns `SUSPENDED`
        //    even if `SuspendInstance` omits `applications`): pre-suspend inspection must retain
        //    the terminal worker failure on both `drain()` and subsequent `status()` polls.
        *create_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_unpolled_ready_143",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "RUNNING" }
                ]
            }
        });
        router
            .spawn_worker(&worker_req, Some(&explicit_ns))
            .await
            .expect("spawn worker nsc_win_unpolled_ready_143");

        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_unpolled_ready_143",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        *suspend_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_unpolled_ready_143",
                "status": "SUSPENDED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        let unpolled_drain = router
            .drain("nsc_win_unpolled_ready_143")
            .await
            .expect("drain on warm session with unpolled READY EXITED/143");
        assert_eq!(unpolled_drain.data.state, SandboxState::Failed);
        assert_eq!(unpolled_drain.data.exit_code, Some(143));
        assert_eq!(
            unpolled_drain.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!unpolled_drain.receipt.outcome.ok);

        *desc_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_unpolled_ready_143",
                "status": "SUSPENDED",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 }
            }
        });
        let post_unpolled_st = router
            .status("nsc_win_unpolled_ready_143")
            .await
            .expect("status after unpolled failure drain even with omitted applications");
        assert_eq!(post_unpolled_st.data.state, SandboxState::Failed);
        assert_eq!(post_unpolled_st.data.exit_code, Some(143));
        assert_eq!(
            post_unpolled_st.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!post_unpolled_st.receipt.outcome.ok);

        // 8. Transitional graceful drain (`READY/RUNNING -> SUSPENDING/EXITED(143) -> SUSPENDED/EXITED(143)`):
        //    an intermediate `SUSPENDING` response where `hourglass-worker` already terminated with 143
        //    must NOT poison `failed_details`; once `SUSPENDED` is observed, both `drain()` and `status()`
        //    report `SandboxState::Stopped` with a successful receipt.
        *create_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_transitional_143",
                "status": "READY",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    { "name": "hourglass-worker", "status": "RUNNING" }
                ]
            }
        });
        *desc_body.lock().unwrap() = create_body.lock().unwrap().clone();
        router
            .spawn_worker(&worker_req, Some(&explicit_ns))
            .await
            .expect("spawn worker nsc_win_transitional_143");

        *suspend_body.lock().unwrap() = json!({
            "metadata": {
                "instanceId": "nsc_win_transitional_143",
                "status": "SUSPENDING",
                "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                "applications": [
                    {
                        "name": "hourglass-worker",
                        "status": "EXITED",
                        "exitCode": 143
                    }
                ]
            }
        });
        let describe_calls_for_transitional = Arc::new(Mutex::new(0usize));
        struct SequencedTransitionalDescribe(Arc<Mutex<usize>>);
        impl Respond for SequencedTransitionalDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let mut g = self.0.lock().unwrap();
                *g += 1;
                let body = match *g {
                    // Call 1: pre-suspend warm DescribeInstance -> still READY/RUNNING.
                    1 => json!({
                        "metadata": {
                            "instanceId": "nsc_win_transitional_143",
                            "status": "READY",
                            "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                            "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                            "applications": [
                                { "name": "hourglass-worker", "status": "RUNNING" }
                            ]
                        }
                    }),
                    // Call 2: first post-suspend poll -> still SUSPENDING with EXITED/143.
                    2 => json!({
                        "metadata": {
                            "instanceId": "nsc_win_transitional_143",
                            "status": "SUSPENDING",
                            "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                            "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                            "applications": [
                                {
                                    "name": "hourglass-worker",
                                    "status": "EXITED",
                                    "exitCode": 143
                                }
                            ]
                        }
                    }),
                    // Call 3+: reaches SUSPENDED with EXITED/143.
                    _ => json!({
                        "metadata": {
                            "instanceId": "nsc_win_transitional_143",
                            "status": "SUSPENDED",
                            "documentedPurpose": DOCUMENTED_PURPOSE_WORKER,
                            "shape": { "virtualCpu": 4, "memoryMegabytes": 8_192 },
                            "applications": [
                                {
                                    "name": "hourglass-worker",
                                    "status": "EXITED",
                                    "exitCode": 143
                                }
                            ]
                        }
                    }),
                };
                ResponseTemplate::new(200).set_body_json(body)
            }
        }
        server.reset().await;
        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .respond_with(DynamicJson(Arc::clone(&suspend_body)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .respond_with(SequencedTransitionalDescribe(Arc::clone(
                &describe_calls_for_transitional,
            )))
            .mount(&server)
            .await;

        let transitional_drained = router
            .drain("nsc_win_transitional_143")
            .await
            .expect("drain across SUSPENDING/EXITED(143) -> SUSPENDED/EXITED(143)");
        assert_eq!(transitional_drained.data.state, SandboxState::Stopped);
        assert_eq!(transitional_drained.data.failure_code, None);
        assert!(transitional_drained.receipt.outcome.ok);

        let transitional_post_st = router
            .status("nsc_win_transitional_143")
            .await
            .expect("status after transitional 143 drain");
        assert_eq!(transitional_post_st.data.state, SandboxState::Stopped);
        assert_eq!(transitional_post_st.data.failure_code, None);
        assert!(transitional_post_st.receipt.outcome.ok);
    }

    #[tokio::test]
    async fn namespace_windows_enforces_client_deadlines_on_stalled_wait_cleanup_and_exec_while_scaling_long_commands(
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stall server");
        let addr = listener.local_addr().unwrap();
        let base_uri = format!("http://{addr}");
        let destroy_seen = Arc::new(AtomicUsize::new(0));
        let destroy_seen_bg = Arc::clone(&destroy_seen);
        let create_seq = Arc::new(AtomicUsize::new(0));
        let create_seq_bg = Arc::clone(&create_seq);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let destroy_counter = Arc::clone(&destroy_seen_bg);
                let create_counter = Arc::clone(&create_seq_bg);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut read_total = 0usize;
                    while read_total < buf.len() {
                        match stream.read(&mut buf[read_total..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                read_total += n;
                                if let Some(hdr_end) =
                                    buf[..read_total].windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    let hdr_str =
                                        String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                                    let content_len = hdr_str
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                v.trim().parse::<usize>().ok()
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or(0);
                                    let body_start = hdr_end + 4;
                                    while read_total < body_start + content_len {
                                        match stream.read(&mut buf[read_total..]).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(m) => read_total += m,
                                        }
                                    }
                                    let first_line = hdr_str.lines().next().unwrap_or("");
                                    let req_body =
                                        String::from_utf8_lossy(&buf[body_start..read_total]);

                                    if first_line.contains(CREATE_INSTANCE_PATH) {
                                        let is_ready =
                                            create_counter.fetch_add(1, Ordering::SeqCst) >= 1;
                                        let json_str = serde_json::json!({
                                            "metadata": {
                                                "instanceId": if is_ready { "nsc_ready_exec" } else { "nsc_stall_wait" },
                                                "status": if is_ready { "READY" } else { "CREATE_PENDING" },
                                                "shape": { "virtualCpu": 2, "memoryMegabytes": 4096 }
                                            }
                                        })
                                        .to_string();
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            json_str.len(),
                                            json_str
                                        );
                                        let _ = stream.write_all(resp.as_bytes()).await;
                                    } else if first_line.contains(WAIT_INSTANCE_SYNC_PATH) {
                                        // Send 200 headers + partial chunk, then stall mid-body!
                                        let _ = stream
                                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n")
                                            .await;
                                        let _ = stream.flush().await;
                                        tokio::time::sleep(Duration::from_secs(5)).await;
                                    } else if first_line.contains(DESTROY_INSTANCE_PATH) {
                                        // Best-effort cleanup stalls before sending headers!
                                        destroy_counter.fetch_add(1, Ordering::SeqCst);
                                        tokio::time::sleep(Duration::from_secs(5)).await;
                                    } else if first_line.contains(RUN_COMMAND_PATH) {
                                        if req_body.contains("\"timeoutMs\":35") {
                                            // Stalled mid-body RPC when caller requested 35ms timeout.
                                            let _ = stream
                                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n")
                                                .await;
                                            let _ = stream.flush().await;
                                            tokio::time::sleep(Duration::from_secs(5)).await;
                                        } else {
                                            // Legitimate command running 90ms (> 45ms control timeout) when timeout_ms = 250ms!
                                            tokio::time::sleep(Duration::from_millis(90)).await;
                                            let json_str = serde_json::json!({
                                                "exitStatus": { "code": 0 },
                                                "stdout": BASE64_STANDARD.encode(b"ns-long-ok"),
                                                "stderr": ""
                                            })
                                            .to_string();
                                            let resp = format!(
                                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                                json_str.len(),
                                                json_str
                                            );
                                            let _ = stream.write_all(resp.as_bytes()).await;
                                        }
                                    }
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });

        let provider = build_test_provider(base_uri).with_http_timeouts(
            Duration::from_millis(45),
            Duration::from_millis(75),
            Duration::from_millis(40),
            Duration::from_millis(50),
            Duration::from_millis(30),
        );

        // 1. Stalled mid-body `WaitInstanceSync` + stalled-header `DestroyInstance` cleanup completes promptly with ProvisionTimeout.
        let t0 = Instant::now();
        let mut stall_req = CreateSandboxRequest::command("stall-win");
        stall_req.capabilities.os_environment = Some(OsEnvironment::Windows);
        let stall_err = provider
            .create(&stall_req)
            .await
            .expect_err("stalled WaitInstanceSync body must time out");
        assert!(
            t0.elapsed() < Duration::from_millis(800),
            "WaitInstanceSync + cleanup took too long: {:?}",
            t0.elapsed()
        );
        assert_eq!(destroy_seen.load(Ordering::SeqCst), 1);
        assert_eq!(stall_err.failure_code(), FailureCode::ProvisionTimeout);
        let stall_rcpt = stall_err.receipt().expect("provision timeout receipt");
        assert!(!stall_rcpt.outcome.ok);
        assert_eq!(
            stall_rcpt.outcome.failure_code,
            Some(FailureCode::ProvisionTimeout)
        );

        // 2. Legitimate `exec` (90ms) exceeding `control_http_timeout` (45ms) succeeds when `timeout_ms = Some(250)`!
        let mut ready_req = CreateSandboxRequest::command("ready-win");
        ready_req.capabilities.os_environment = Some(OsEnvironment::Windows);
        let ready = provider.create(&ready_req).await.expect("create ready VM");
        let mut long_exec = ExecRequest::new(["cmd.exe", "/c", "echo long"]);
        long_exec.timeout_ms = Some(250);
        let long_out = provider
            .exec(&ready.data.sandbox_id, &long_exec)
            .await
            .expect("long exec within requested timeout_ms must succeed");
        assert_eq!(long_out.data.exit_code, 0);
        assert_eq!(long_out.data.stdout, b"ns-long-ok");

        // 3. Stalled mid-body `RunCommandSync` with `timeout_ms = Some(35)` fails promptly with `ExecTimeout`!
        let t_exec = Instant::now();
        let mut short_exec = ExecRequest::new(["cmd.exe", "/c", "hang"]);
        short_exec.timeout_ms = Some(35);
        let exec_err = provider
            .exec(&ready.data.sandbox_id, &short_exec)
            .await
            .expect_err("stalled RunCommandSync body must time out");
        assert!(
            t_exec.elapsed() < Duration::from_millis(700),
            "stalled RunCommandSync took too long: {:?}",
            t_exec.elapsed()
        );
        assert_eq!(exec_err.failure_code(), FailureCode::ExecTimeout);
        let exec_rcpt = exec_err.receipt().expect("exec timeout receipt");
        assert!(!exec_rcpt.outcome.ok);
        assert_eq!(
            exec_rcpt.outcome.failure_code,
            Some(FailureCode::ExecTimeout)
        );

        srv_task.abort();
    }

    #[tokio::test]
    async fn namespace_windows_validates_ttl_boundaries_without_panicking() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_ttl_ok",
                    "status": "READY",
                    "shape": { "virtualCpu": 2, "memoryMegabytes": 4096 }
                }
            })))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());

        // 1. Checked date addition returns `None` on DateTime::MAX_UTC overflow without panicking.
        assert!(
            compute_namespace_windows_deadline(chrono::DateTime::<chrono::Utc>::MAX_UTC, 60)
                .is_none()
        );

        // 2. Valid boundary TTLs (`0`, `30`, `MAX_WINDOWS_TTL_SECS`) are supported and succeed.
        for ok_ttl in [0, 30, MAX_WINDOWS_TTL_SECS] {
            let mut req = CreateSandboxRequest::command("windows-base");
            req.capabilities.os_environment = Some(OsEnvironment::Windows);
            req.ttl_secs = ok_ttl;
            assert!(provider.supports_request(&req));
            let created = provider.create(&req).await.expect("valid boundary TTL");
            assert_eq!(created.data.sandbox_id, "nsc_ttl_ok");
        }

        // 3. Out-of-range / overflow TTLs (`MAX + 1`, `i64::MAX as u64`, `u64::MAX`) never panic
        //    and fail closed with `CapabilityUnsatisfied` + attached failure receipt.
        let calls_before = server.received_requests().await.unwrap().len();
        for bad_ttl in [MAX_WINDOWS_TTL_SECS + 1, i64::MAX as u64, u64::MAX] {
            let mut req = CreateSandboxRequest::command("windows-base");
            req.capabilities.os_environment = Some(OsEnvironment::Windows);
            req.ttl_secs = bad_ttl;
            assert!(
                !provider.supports_request(&req),
                "supports_request must reject ttl_secs={bad_ttl}"
            );
            let err = provider
                .create(&req)
                .await
                .expect_err("out-of-range TTL must fail closed without panicking");
            assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
            let rcpt = err.receipt().expect("TTL failure receipt");
            assert!(!rcpt.outcome.ok);
            assert_eq!(
                rcpt.outcome.failure_code,
                Some(FailureCode::CapabilityUnsatisfied)
            );
            assert_eq!(
                rcpt.outcome.diagnostic_step,
                Some(DiagnosticStep::CapabilityGate)
            );
        }
        let calls_after = server.received_requests().await.unwrap().len();
        assert_eq!(
            calls_before, calls_after,
            "out-of-range TTL must fail locally before any upstream HTTP request"
        );
    }
}
