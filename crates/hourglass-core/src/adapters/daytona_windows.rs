//! Daytona Windows cloud sandbox adapter (`https://app.daytona.io/api` + Toolbox runtime proxy).
//!
//! Implements [`SandboxProvider`] for Daytona Windows VM workspaces (`Command` + `Worker` modes,
//! `OsEnvironment::Windows`, `IsolationTier::MicroVm`, `BillingModel::Uptime`,
//! `warm_pool_supported = true`, `snapshot_pause_supported = true`):
//! - Control-plane requests (`POST /sandbox` with `{ snapshot }`, `GET /sandbox/{id}`,
//!   `POST /sandbox/{id}/stop`, `DELETE /sandbox/{id}`) authenticate with
//!   `Authorization: Bearer <DAYTONA_API_KEY>` (shared with `daytona`).
//! - Toolbox requests (`POST /{id}/process/execute`, `POST /{id}/files/upload`,
//!   `GET /{id}/files/download`) map `/workspace` strictly to `C:\workspace` and execute commands
//!   via constant zero-interpolation UTF-16LE `-EncodedCommand` PowerShell bootstrap.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::adapters::common::{
    build_provider_receipt, elapsed_ms, encode_powershell_utf16le_b64, is_valid_sandbox_id,
    map_reqwest_transport_error, map_upstream_http_status, normalize_windows_workspace_path,
    percent_encode_component, populate_windows_exec_env, require_valid_sandbox_id,
    validate_exec_argv, PS_EXEC_BOOTSTRAP_SCRIPT,
};
use crate::config::{DaytonaWindowsProviderConfig, PricingCatalog};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
    ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment,
    OutcomeEnvelope, Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec, SandboxHandle,
    SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Daytona Sandboxes (Windows).
pub const PROVIDER_ID: &str = "daytona_windows";

const DEFAULT_WINDOWS_SNAPSHOT: &str = "windows-small";
const MIN_WINDOWS_VCPU: f64 = 1.0;
const MIN_WINDOWS_MEMORY_MB: u64 = 4_096;

const DEFAULT_PROVISION_POLL_ATTEMPTS: usize = 120;
const DEFAULT_PROVISION_POLL_INTERVAL: Duration = Duration::from_millis(500);
const DEFAULT_TEARDOWN_POLL_ATTEMPTS: usize = 50;
const DEFAULT_TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone)]
struct DaytonaWindowsSession {
    mode: WorkloadMode,
    toolbox_base_url: Option<String>,
    resources: ResourceSpec,
    guest_env: BTreeMap<String, String>,
    created_at: Instant,
}

/// Daytona Windows [`SandboxProvider`] implementation (`Windows`, `MicroVm`, `Uptime`).
pub struct DaytonaWindowsProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: DaytonaWindowsProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    provision_poll_attempts: usize,
    provision_poll_interval: Duration,
    teardown_poll_attempts: usize,
    teardown_poll_interval: Duration,
    sessions: RwLock<HashMap<String, DaytonaWindowsSession>>,
}

impl std::fmt::Debug for DaytonaWindowsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaytonaWindowsProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("target", &self.config.target)
            .field("default_snapshot", &self.config.default_snapshot)
            .field("has_pricing_catalog", &self.pricing_catalog.is_some())
            .finish()
    }
}

impl DaytonaWindowsProvider {
    /// Returns the static capability posture for Daytona Windows Sandboxes.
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
        }
    }

    /// Creates a [`DaytonaWindowsProvider`] with default configuration and built-in [`PricingCatalog`].
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            DaytonaWindowsProviderConfig {
                enabled: true,
                ..DaytonaWindowsProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`DaytonaWindowsProvider`] with explicit [`DaytonaWindowsProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: DaytonaWindowsProviderConfig,
        pricing_catalog: Option<PricingCatalog>,
    ) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            credentials,
            http: reqwest::Client::new(),
            config,
            pricing_catalog,
            provision_poll_attempts: DEFAULT_PROVISION_POLL_ATTEMPTS,
            provision_poll_interval: DEFAULT_PROVISION_POLL_INTERVAL,
            teardown_poll_attempts: DEFAULT_TEARDOWN_POLL_ATTEMPTS,
            teardown_poll_interval: DEFAULT_TEARDOWN_POLL_INTERVAL,
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Overrides the provision startup poll attempts and interval (clamped to `>= 1` attempt).
    pub fn with_provision_poll_policy(mut self, attempts: usize, interval: Duration) -> Self {
        self.provision_poll_attempts = attempts.max(1);
        self.provision_poll_interval = interval;
        self
    }

    /// Overrides the teardown status-confirmation poll attempts and interval (clamped to `>= 1` attempt).
    pub fn with_teardown_poll_policy(mut self, attempts: usize, interval: Duration) -> Self {
        self.teardown_poll_attempts = attempts.max(1);
        self.teardown_poll_interval = interval;
        self
    }

    /// Returns the number of currently tracked sandbox sessions in memory.
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn resolve_snapshot<'a>(&'a self, raw_image: &'a str) -> &'a str {
        let trimmed = raw_image.trim();
        let stripped = trimmed
            .strip_prefix("daytona://")
            .map(str::trim)
            .unwrap_or(trimmed);
        if stripped.is_empty() || stripped == "alpine:3.20" {
            self.config
                .default_snapshot
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_WINDOWS_SNAPSHOT)
        } else {
            stripped
        }
    }

    fn resolve_creds(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(String, String, String, Option<String>), HourglassError> {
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
            ProviderCredentials::Daytona {
                api_key,
                api_base_url,
                toolbox_base_url,
                target,
            } => {
                let key = api_key.trim().to_string();
                let api = self
                    .config
                    .api_base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&api_base_url)
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                let toolbox = self
                    .config
                    .toolbox_base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&toolbox_base_url)
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                if key.is_empty() || api.is_empty() || toolbox.is_empty() {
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
                let resolved_target = self
                    .config
                    .target
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or(target);
                Ok((key, api, toolbox, resolved_target))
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

    fn session(&self, sandbox_id: &str) -> Option<DaytonaWindowsSession> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    async fn ensure_session(
        &self,
        sandbox_id: &str,
        fallback_mode: WorkloadMode,
        step: DiagnosticStep,
        operation: SandboxOperation,
        api_key: &str,
        api_base: &str,
    ) -> Result<DaytonaWindowsSession, HourglassError> {
        if let Some(existing) = self.session(sandbox_id) {
            return Ok(existing);
        }

        let fallback_resources = default_daytona_windows_resources();
        let url = format!("{api_base}/sandbox/{sandbox_id}");
        let response = self
            .http
            .get(&url)
            .bearer_auth(api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, step);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    fallback_mode,
                    operation,
                    &fallback_resources,
                )
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), step);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                operation,
                &fallback_resources,
            ));
        }

        let parsed: DaytonaGetResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(PROVIDER_ID, FailureCode::Provider5xx, step);
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                operation,
                &fallback_resources,
            )
        })?;

        let toolbox_base_url = parsed
            .toolbox_proxy_url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());

        let recovered = DaytonaWindowsSession {
            mode: fallback_mode,
            toolbox_base_url,
            resources: fallback_resources,
            guest_env: BTreeMap::new(),
            created_at: Instant::now(),
        };

        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .entry(sandbox_id.to_string())
            .or_insert_with(|| recovered.clone());
        Ok(entry.clone())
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
struct DaytonaWindowsCreateRequest<'a> {
    snapshot: &'a str,
    env: &'a BTreeMap<String, String>,
    network_block_all: bool,
    auto_stop_interval: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entrypoint: Option<&'a [String]>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaytonaCreateResponse {
    id: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    toolbox_proxy_url: Option<String>,
}

#[derive(Serialize)]
struct DaytonaProcessExecRequest<'a> {
    command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaytonaProcessExecResponse {
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    result: String,
    #[serde(default)]
    stderr: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaytonaGetResponse {
    id: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default, alias = "toolbox_proxy_url")]
    toolbox_proxy_url: Option<String>,
}

fn default_daytona_windows_resources() -> ResourceSpec {
    ResourceSpec::new(MIN_WINDOWS_VCPU, MIN_WINDOWS_MEMORY_MB)
}

fn provisioned_daytona_windows_resources(requested: &ResourceSpec) -> ResourceSpec {
    ResourceSpec {
        vcpu: requested.vcpu.max(MIN_WINDOWS_VCPU),
        memory_mb: requested.memory_mb.max(MIN_WINDOWS_MEMORY_MB),
        disk_mb: requested.disk_mb,
    }
}

fn map_daytona_state(raw: Option<&str>) -> SandboxState {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("started") | Some("running") | None => SandboxState::Running,
        Some("creating") | Some("starting") | Some("pending") => SandboxState::Pending,
        Some("stopping") | Some("draining") => SandboxState::Draining,
        Some("stopped") | Some("archived") | Some("destroyed") | Some("deleted") => {
            SandboxState::Stopped
        }
        _ => SandboxState::Failed,
    }
}

fn is_daytona_terminal_error_state(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("error" | "build_failed" | "failed" | "destroyed" | "deleted")
    )
}

#[async_trait]
impl SandboxProvider for DaytonaWindowsProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let operation = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };
        let effective_resources = provisioned_daytona_windows_resources(&req.resources);

        let network_block_all = match &req.egress {
            EgressPolicy::None => true,
            EgressPolicy::Full => false,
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

        let (api_key, api_base, _toolbox_base, target) =
            self.resolve_creds(None, req.mode, operation, &effective_resources)?;

        let snapshot = self.resolve_snapshot(&req.image);
        let guest_env_ref = req.env.expose_for_guest_injection();
        let payload = DaytonaWindowsCreateRequest {
            snapshot,
            env: guest_env_ref,
            network_block_all,
            auto_stop_interval: (req.ttl_secs / 60).max(1),
            target: target.as_deref(),
            entrypoint: (req.mode == WorkloadMode::Worker && !req.entrypoint.is_empty())
                .then_some(req.entrypoint.as_slice()),
        };

        let url = format!("{api_base}/sandbox");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Provision);
                self.attach_failure_receipt(hg_err, None, req.mode, operation, &effective_resources)
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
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

        let created: DaytonaCreateResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &effective_resources)
        })?;
        if !is_valid_sandbox_id(&created.id) {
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

        let mut current_state = created.state;
        let mut session_toolbox = created
            .toolbox_proxy_url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());

        if is_daytona_terminal_error_state(current_state.as_deref()) {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(created.id),
                req.mode,
                operation,
                &effective_resources,
            ));
        }

        if map_daytona_state(current_state.as_deref()) != SandboxState::Running {
            let get_url = format!("{api_base}/sandbox/{}", created.id);
            let mut became_running = false;
            for attempt in 0..self.provision_poll_attempts {
                if attempt > 0 {
                    tokio::time::sleep(self.provision_poll_interval).await;
                }
                let check = self
                    .http
                    .get(&get_url)
                    .bearer_auth(&api_key)
                    .send()
                    .await
                    .map_err(|err| {
                        let hg_err = map_reqwest_transport_error(
                            PROVIDER_ID,
                            &err,
                            DiagnosticStep::Provision,
                        );
                        self.attach_failure_receipt(
                            hg_err,
                            Some(created.id.clone()),
                            req.mode,
                            operation,
                            &effective_resources,
                        )
                    })?;

                if !check.status().is_success() {
                    let code = check.status().as_u16();
                    let _ = check.bytes().await;
                    let hg_err = map_upstream_http_status(
                        PROVIDER_ID,
                        code,
                        Some(&created.id),
                        DiagnosticStep::Provision,
                    );
                    return Err(self.attach_failure_receipt(
                        hg_err,
                        Some(created.id.clone()),
                        req.mode,
                        operation,
                        &effective_resources,
                    ));
                }

                let info: DaytonaGetResponse = check.json().await.map_err(|_| {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::Provider5xx,
                        DiagnosticStep::Provision,
                    );
                    self.attach_failure_receipt(
                        err,
                        Some(created.id.clone()),
                        req.mode,
                        operation,
                        &effective_resources,
                    )
                })?;

                if session_toolbox.is_none() {
                    session_toolbox = info
                        .toolbox_proxy_url
                        .as_deref()
                        .map(|u| u.trim().trim_end_matches('/').to_string())
                        .filter(|u| !u.is_empty());
                }

                if is_daytona_terminal_error_state(info.state.as_deref()) {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::Provider5xx,
                        DiagnosticStep::Provision,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(created.id),
                        req.mode,
                        operation,
                        &effective_resources,
                    ));
                }

                if map_daytona_state(info.state.as_deref()) == SandboxState::Running {
                    current_state = info.state;
                    became_running = true;
                    break;
                }
            }

            if !became_running {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::ProvisionTimeout,
                    DiagnosticStep::Provision,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(created.id),
                    req.mode,
                    operation,
                    &effective_resources,
                ));
            }
        }

        let provision_ms = elapsed_ms(started).max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                created.id.clone(),
                DaytonaWindowsSession {
                    mode: req.mode,
                    toolbox_base_url: session_toolbox,
                    resources: effective_resources.clone(),
                    guest_env: guest_env_ref.clone(),
                    created_at: Instant::now(),
                },
            );

        let handle = SandboxHandle {
            sandbox_id: created.id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: map_daytona_state(current_state.as_deref()),
            provider_instance_id: Some(created.id.clone()),
        };
        let timings = ReceiptTimings {
            provision_ms: Some(provision_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(created.id),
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
        let session = self.session(sandbox_id);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_daytona_windows_resources);
        if let Some(s) = &session {
            if s.mode != WorkloadMode::Command {
                return Err(HourglassError::config(
                    ConfigErrorKind::UnsupportedWorkloadMode {
                        provider_id: PROVIDER_ID.to_string(),
                        mode: WorkloadMode::Command,
                    },
                ));
            }
        }
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Exec).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            )
        })?;
        validate_exec_argv(PROVIDER_ID, &req.argv).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            )
        })?;

        let (api_key, api_base, toolbox_base, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &resources_spec,
        )?;
        let session = match session {
            Some(s) => s,
            None => {
                self.ensure_session(
                    sandbox_id,
                    WorkloadMode::Command,
                    DiagnosticStep::Exec,
                    SandboxOperation::Exec,
                    &api_key,
                    &api_base,
                )
                .await?
            }
        };

        let mut merged_env = session.guest_env.clone();
        let mapped_cwd = populate_windows_exec_env(
            &mut merged_env,
            req.env.expose_for_guest_injection(),
            &req.argv,
            req.cwd.as_deref(),
        );
        let encoded_ps = encode_powershell_utf16le_b64(PS_EXEC_BOOTSTRAP_SCRIPT);
        let command =
            format!("powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded_ps}");

        let payload = DaytonaProcessExecRequest {
            command,
            cwd: Some(mapped_cwd.as_str()),
            env: &merged_env,
            timeout: req.timeout_ms.map(|ms| (ms / 1000).max(1)),
        };

        let effective_toolbox = session.toolbox_base_url.as_deref().unwrap_or(&toolbox_base);
        let url = format!("{effective_toolbox}/{sandbox_id}/process/execute");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Exec);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    &session.resources,
                )
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err =
                map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), DiagnosticStep::Exec);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &session.resources,
            ));
        }

        let parsed: DaytonaProcessExecResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Exec,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &session.resources,
            )
        })?;
        let exec_ms = elapsed_ms(started).max(1);

        let output = ExecOutput {
            exit_code: parsed.exit_code,
            stdout: parsed.result.into_bytes(),
            stderr: parsed.stderr.unwrap_or_default().into_bytes(),
        };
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
            exec_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(output, receipt))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.session(sandbox_id);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_daytona_windows_resources);
        let (canonical_path, guest_path) = normalize_windows_workspace_path(&req.path, PROVIDER_ID)
            .map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &resources_spec,
                )
            })?;
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::FileIo).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &resources_spec,
                )
            },
        )?;

        let (api_key, api_base, toolbox_base, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &resources_spec,
        )?;
        let session = match session {
            Some(s) => s,
            None => {
                self.ensure_session(
                    sandbox_id,
                    WorkloadMode::Command,
                    DiagnosticStep::FileIo,
                    SandboxOperation::WriteFile,
                    &api_key,
                    &api_base,
                )
                .await?
            }
        };

        let effective_toolbox = session.toolbox_base_url.as_deref().unwrap_or(&toolbox_base);
        let encoded_path = percent_encode_component(&guest_path);
        let url = format!("{effective_toolbox}/{sandbox_id}/files/upload?path={encoded_path}");
        let boundary = format!("hourglass_daytona_win_{}", Uuid::new_v4().simple());
        let filename = safe_multipart_filename(&canonical_path);
        let multipart_body = encode_multipart_file_body(&boundary, &filename, &req.contents);
        let content_type = format!("multipart/form-data; boundary={boundary}");

        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&api_key)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(multipart_body)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &session.resources,
                )
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::FileIo,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &session.resources,
            ));
        }
        let _ = response.bytes().await;
        let file_io_ms = elapsed_ms(started).max(1);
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
            file_io_ms,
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
        let session = self.session(sandbox_id);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_daytona_windows_resources);
        let (_canonical_path, guest_path) = normalize_windows_workspace_path(path, PROVIDER_ID)
            .map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources_spec,
                )
            })?;
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::FileIo).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources_spec,
                )
            },
        )?;

        let (api_key, api_base, toolbox_base, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &resources_spec,
        )?;
        let session = match session {
            Some(s) => s,
            None => {
                self.ensure_session(
                    sandbox_id,
                    WorkloadMode::Command,
                    DiagnosticStep::FileIo,
                    SandboxOperation::ReadFile,
                    &api_key,
                    &api_base,
                )
                .await?
            }
        };

        let effective_toolbox = session.toolbox_base_url.as_deref().unwrap_or(&toolbox_base);
        let encoded_path = percent_encode_component(&guest_path);
        let url = format!("{effective_toolbox}/{sandbox_id}/files/download?path={encoded_path}");
        let started = Instant::now();
        let response = self
            .http
            .get(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &session.resources,
                )
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::FileIo,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &session.resources,
            ));
        }

        let contents = response
            .bytes()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &session.resources,
                )
            })?
            .to_vec();
        let file_io_ms = elapsed_ms(started).max(1);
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
            file_io_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(
            FileReadResponse {
                path: path.to_string(),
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
        let mode = session
            .as_ref()
            .map(|s| s.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_daytona_windows_resources);

        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Status).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Status,
                    &resources_spec,
                )
            },
        )?;

        let (api_key, api_base, _, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandbox/{sandbox_id}");
        let response = self
            .http
            .get(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Status);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Status,
                    &resources_spec,
                )
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::Status,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Status,
                &resources_spec,
            ));
        }

        let parsed: DaytonaGetResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Status,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Status,
                &resources_spec,
            )
        })?;
        let active_ms = session
            .as_ref()
            .map(|s| elapsed_ms(s.created_at).max(1))
            .unwrap_or(1);
        let status_out = SandboxStatus {
            sandbox_id: parsed.id,
            provider_id: PROVIDER_ID.to_string(),
            mode,
            state: map_daytona_state(parsed.state.as_deref()),
            exit_code: None,
            active_duration_ms: Some(active_ms),
            failure_code: None,
            resources: Some(resources_spec.clone()),
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            active_duration_ms: Some(active_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            false,
            &resources_spec,
            active_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let resources_spec = self
            .session(sandbox_id)
            .map(|s| s.resources)
            .unwrap_or_else(default_daytona_windows_resources);
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Drain).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    &resources_spec,
                )
            },
        )?;

        let (api_key, api_base, _, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandbox/{sandbox_id}/stop");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Drain);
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
            let _ = response.bytes().await;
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
        let _ = response.bytes().await;
        let drain_ms = elapsed_ms(started).max(1);
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state: SandboxState::Stopped,
            exit_code: None,
            active_duration_ms: None,
            failure_code: None,
            resources: Some(resources_spec.clone()),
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
            drain_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.session(sandbox_id);
        let mode = session
            .as_ref()
            .map(|s| s.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_daytona_windows_resources);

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

        let (api_key, api_base, _, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandbox/{sandbox_id}");
        let started = Instant::now();
        let response = self
            .http
            .delete(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Teardown);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                )
            })?;

        if response.status() == reqwest::StatusCode::NOT_FOUND && session.is_some() {
            let _ = response.bytes().await;
            self.sessions
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(sandbox_id);
            let teardown_ms = elapsed_ms(started).max(1);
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
                teardown_ms,
                timings,
                ReceiptOutcome::success(),
            );
            return Ok(OutcomeEnvelope::new((), receipt));
        }

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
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
        let _ = response.bytes().await;

        let mut confirmed = false;
        for attempt in 0..self.teardown_poll_attempts {
            let check = self
                .http
                .get(&url)
                .bearer_auth(&api_key)
                .send()
                .await
                .map_err(|err| {
                    let hg_err =
                        map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Teardown);
                    self.attach_failure_receipt(
                        hg_err,
                        Some(sandbox_id.to_string()),
                        mode,
                        SandboxOperation::Destroy,
                        &resources_spec,
                    )
                })?;

            if check.status() == reqwest::StatusCode::NOT_FOUND {
                let _ = check.bytes().await;
                confirmed = true;
                break;
            }
            if !check.status().is_success() {
                let code = check.status().as_u16();
                let _ = check.bytes().await;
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

            let info: DaytonaGetResponse = check.json().await.map_err(|_| {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Teardown,
                );
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                )
            })?;

            if matches!(
                info.state
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .as_deref(),
                Some("destroyed" | "deleted")
            ) {
                confirmed = true;
                break;
            }

            if attempt + 1 < self.teardown_poll_attempts {
                tokio::time::sleep(self.teardown_poll_interval).await;
            }
        }

        if !confirmed {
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

        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);

        let teardown_ms = elapsed_ms(started).max(1);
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
            teardown_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }
}

fn safe_multipart_filename(path: &str) -> String {
    let candidate = path.rsplit('/').next().unwrap_or("upload.bin");
    let sanitized: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if sanitized.is_empty() {
        "upload.bin".to_string()
    } else {
        sanitized
    }
}

fn encode_multipart_file_body(boundary: &str, filename: &str, contents: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(contents.len() + 256);
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!("Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
    body.extend_from_slice(contents);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::common::decode_powershell_utf16le_b64;
    use crate::config::HourglassConfig;
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_mode_aware_conformance,
        DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_DAYTONA_WIN_KEY: &str = "dtn_test_win_ctrl_secret_456";

    fn daytona_windows_for(uri: &str) -> DaytonaWindowsProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.daytona_windows.enabled = true;
        cfg.providers.daytona.api_base_url = Some(format!("{uri}/api"));
        cfg.providers.daytona.toolbox_base_url = Some(format!("{uri}/toolbox"));
        cfg.providers.daytona.target = Some("us".to_string());
        let env_map = BTreeMap::from([(
            "DAYTONA_API_KEY".to_string(),
            TEST_DAYTONA_WIN_KEY.to_string(),
        )]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        DaytonaWindowsProvider::with_config(
            creds,
            cfg.providers.daytona_windows,
            PricingCatalog::builtin().ok(),
        )
        .with_provision_poll_policy(4, Duration::from_millis(5))
        .with_teardown_poll_policy(4, Duration::from_millis(5))
    }

    fn parse_strict_multipart_file_part(req: &WireRequest) -> Option<Vec<u8>> {
        let ct = req
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())?;
        let mut segments = ct.split(';').map(str::trim);
        let media_type = segments.next()?;
        if !media_type.eq_ignore_ascii_case("multipart/form-data") {
            return None;
        }
        let boundary = segments
            .find_map(|param| {
                let (k, v) = param.split_once('=')?;
                k.trim()
                    .eq_ignore_ascii_case("boundary")
                    .then(|| v.trim().trim_matches('"'))
            })
            .filter(|b| !b.is_empty())?;

        let open = format!("--{boundary}\r\n").into_bytes();
        let close_marker = format!("\r\n--{boundary}").into_bytes();
        let body = req.body.as_slice();
        let after_open = body.strip_prefix(open.as_slice())?;
        let hdr_end = after_open.windows(4).position(|w| w == b"\r\n\r\n")?;
        let hdr_str = std::str::from_utf8(&after_open[..hdr_end]).ok()?;

        let mut has_file_disposition = false;
        let mut has_octet_stream = false;
        for line in hdr_str.split("\r\n") {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("content-disposition:")
                && lower.contains("form-data")
                && line.contains("name=\"file\"")
                && line.contains("filename=\"")
            {
                has_file_disposition = true;
            }
            if lower.starts_with("content-type:") && lower.contains("application/octet-stream") {
                has_octet_stream = true;
            }
        }
        if !has_file_disposition || !has_octet_stream {
            return None;
        }

        let payload_and_tail = &after_open[hdr_end + 4..];
        let payload_end = payload_and_tail
            .windows(close_marker.len())
            .position(|w| w == close_marker.as_slice())?;
        let tail = &payload_and_tail[payload_end + close_marker.len()..];
        if !tail.starts_with(b"--") {
            return None;
        }
        Some(payload_and_tail[..payload_end].to_vec())
    }

    #[tokio::test]
    async fn daytona_windows_provider_passes_mode_aware_conformance_with_creating_poll_and_windows_paths(
    ) {
        let server = MockServer::start().await;
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let cmd_get_polls = Arc::new(AtomicUsize::new(0));

        struct CreateResponder;
        impl Respond for CreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_DAYTONA_WIN_KEY));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                // Default conformance image "alpine:3.20" maps to Daytona Windows snapshot "windows-small".
                assert_eq!(v["snapshot"], "windows-small");
                assert!(v.get("image").is_none());
                assert_eq!(v["networkBlockAll"], true);
                assert_eq!(v["target"], "us");

                if let Some(ep) = v.get("entrypoint").and_then(|e| e.as_array()) {
                    assert_eq!(
                        ep,
                        &vec![
                            json!("powershell.exe"),
                            json!("-NoProfile"),
                            json!("-NonInteractive"),
                            json!("-Command"),
                            json!("Start-Sleep -Seconds 30"),
                        ]
                    );
                    assert_eq!(v["env"]["WORKER_SESSION_TOKEN"], DEFAULT_CANARY_SECRET);
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": "dtn_win_worker_01",
                        "state": "started"
                    }))
                } else {
                    assert_eq!(
                        v["env"]["HOURGLASS_CONFORMANCE_CANARY"],
                        DEFAULT_CANARY_SECRET
                    );
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": "dtn_win_cmd_01",
                        "state": "creating"
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(CreateResponder)
            .mount(&server)
            .await;

        struct UploadResponder(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for UploadResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let p = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "path")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                assert_eq!(p, r"C:\workspace\conformance.bin");
                let Some(parsed_bytes) = parse_strict_multipart_file_part(req) else {
                    return ResponseTemplate::new(400)
                        .set_body_string("expected multipart/form-data field name=\"file\"");
                };
                self.0.lock().unwrap().insert(p, parsed_bytes);
                ResponseTemplate::new(200)
            }
        }

        struct DownloadResponder(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for DownloadResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let p = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "path")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                assert_eq!(p, r"C:\workspace\conformance.bin");
                match self.0.lock().unwrap().get(&p) {
                    Some(b) => ResponseTemplate::new(200).set_body_bytes(b.clone()),
                    None => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_win_cmd_01/files/upload"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(UploadResponder(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/toolbox/dtn_win_cmd_01/files/download"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(DownloadResponder(Arc::clone(&files)))
            .mount(&server)
            .await;

        struct ExecResponder;
        impl Respond for ExecResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_DAYTONA_WIN_KEY));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_str = v["command"].as_str().unwrap_or("");
                let prefix = "powershell.exe -NoProfile -NonInteractive -EncodedCommand ";
                let b64 = cmd_str
                    .strip_prefix(prefix)
                    .expect("Daytona Windows exec must invoke powershell.exe -EncodedCommand");
                let decoded_ps = decode_powershell_utf16le_b64(b64).expect("decode UTF-16LE PS");
                assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                assert_eq!(v["cwd"], r"C:\workspace");
                assert_eq!(v["env"]["HOURGLASS_WORKSPACE"], r"C:\workspace");
                assert_eq!(v["env"]["HG_EXEC_CWD"], r"C:\workspace");
                assert_eq!(v["env"]["HG_EXEC_ARGC"], "5");
                assert_eq!(v["env"]["HG_EXEC_ARG_0"], "powershell.exe");
                assert_eq!(
                    v["env"]["HG_EXEC_ARG_4"],
                    "[Console]::Write('conformance-ok')"
                );
                assert_eq!(v["env"]["EXEC_CANARY"], DEFAULT_CANARY_SECRET);
                ResponseTemplate::new(200).set_body_json(json!({
                    "exitCode": 0,
                    "result": "conformance-ok"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_win_cmd_01/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ExecResponder)
            .mount(&server)
            .await;

        let deleted: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));

        struct GetSandboxResponder {
            id: String,
            deleted: Arc<Mutex<BTreeSet<String>>>,
            cmd_get_polls: Arc<AtomicUsize>,
        }
        impl Respond for GetSandboxResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                if self.deleted.lock().unwrap().contains(&self.id) {
                    if self.id == "dtn_win_cmd_01" {
                        return ResponseTemplate::new(404);
                    }
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "id": self.id,
                        "state": "destroyed"
                    }));
                }
                if self.id == "dtn_win_cmd_01" {
                    let n = self.cmd_get_polls.fetch_add(1, Ordering::SeqCst);
                    let state = if n == 0 { "creating" } else { "started" };
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "id": self.id,
                        "state": state
                    }));
                }
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": self.id,
                    "state": "started"
                }))
            }
        }

        struct DeleteSandboxResponder {
            id: String,
            deleted: Arc<Mutex<BTreeSet<String>>>,
        }
        impl Respond for DeleteSandboxResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.deleted.lock().unwrap().insert(self.id.clone());
                ResponseTemplate::new(200)
            }
        }

        for id in ["dtn_win_cmd_01", "dtn_win_worker_01"] {
            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/{id}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(GetSandboxResponder {
                    id: id.to_string(),
                    deleted: Arc::clone(&deleted),
                    cmd_get_polls: Arc::clone(&cmd_get_polls),
                })
                .mount(&server)
                .await;

            Mock::given(method("DELETE"))
                .and(path(format!("/api/sandbox/{id}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(DeleteSandboxResponder {
                    id: id.to_string(),
                    deleted: Arc::clone(&deleted),
                })
                .mount(&server)
                .await;
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox/dtn_win_worker_01/stop"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let rcpts = run_mode_aware_conformance(&provider, "alpine:3.20")
            .await
            .expect("daytona_windows mode-aware conformance");
        assert_eq!(rcpts.len(), 10);
        assert!(cmd_get_polls.load(Ordering::SeqCst) >= 2);
        for r in &rcpts {
            assert_eq!(r.provider, "daytona_windows");
            assert_eq!(r.cost.billing_model, BillingModel::Uptime);
            assert_eq!(r.resources.vcpu, 1.0);
            assert_eq!(r.resources.memory_mb, 4_096);
            assert!(r.cost.catalog_estimated_cost_usd > 0.0);
            assert_no_canary_leak(r, TEST_DAYTONA_WIN_KEY, "daytona_windows control key");
        }
        assert!(files
            .lock()
            .unwrap()
            .contains_key(r"C:\workspace\conformance.bin"));
        assert_eq!(provider.active_session_count(), 0);
    }

    #[tokio::test]
    async fn daytona_windows_403_class_windows_entitlement_scrubbing_and_validation() {
        let server = MockServer::start().await;
        let canary = DEFAULT_CANARY_SECRET;
        let raw_403 = format!(
            "Region us is not available to the organization for class windows (key={TEST_DAYTONA_WIN_KEY}, canary={canary})"
        );

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "statusCode": 403,
                "message": raw_403,
                "error": "Forbidden"
            })))
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());

        // 1. Empty Worker entrypoint fails fast with WorkerEntrypointFailed before network I/O.
        let empty_worker = CreateSandboxRequest::worker("daytona://windows-medium", Vec::new());
        let worker_err = provider.spawn_worker(&empty_worker).await.unwrap_err();
        assert_eq!(
            worker_err.failure_code(),
            FailureCode::WorkerEntrypointFailed
        );
        assert_eq!(worker_err.diagnostic_step(), DiagnosticStep::WorkerBoot);
        assert!(worker_err.receipt().is_some());

        // 2. 403 Forbidden (`class windows` region/org gate) -> AuthFailed with scrubbed receipt.
        let mut req = CreateSandboxRequest::command("daytona://windows-medium");
        req.env.insert("GUEST_SECRET", canary);
        let err = provider.create(&req).await.unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::AuthFailed);
        assert_eq!(err.upstream_status, Some(403));
        let rcpt = err.receipt().expect("attached scrubbed failure receipt");
        assert_eq!(rcpt.provider, "daytona_windows");
        assert!(!rcpt.outcome.ok);
        assert_eq!(rcpt.outcome.failure_code, Some(FailureCode::AuthFailed));
        assert_error_no_canary_leak(&err, canary, "daytona_windows 403 canary");
        assert_error_no_canary_leak(
            &err,
            TEST_DAYTONA_WIN_KEY,
            "daytona_windows 403 control key",
        );
        assert_error_no_canary_leak(
            &err,
            "class windows",
            "daytona_windows 403 raw upstream message",
        );
    }
}
