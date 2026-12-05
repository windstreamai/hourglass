//! Boat.dev root Ubuntu microVM sandbox adapter (`https://boat.dev/api/v1`).
//!
//! Implements [`SandboxProvider`] for Boat.dev isolated VMs (`Command` + `Worker` modes,
//! `OsEnvironment::Linux`, `IsolationTier::MicroVm`, `BillingModel::Uptime`,
//! `snapshot_pause_supported = true`):
//! - Control & execution requests (`POST /sandboxes`, `POST /sandboxes/{id}/commands`,
//!   `GET /sandboxes/{id}`, `POST /sandboxes/{id}/stop`, `DELETE /sandboxes/{id}`) authenticate
//!   with `Authorization: Bearer <BOAT_API_KEY>`.
//! - Binary-safe `/workspace` file writes and reads use base64 POSIX shell encoding over `/commands`
//!   with strict `/workspace` traversal confinement.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::adapters::common::{
    argv_to_posix_command, build_base64_read_command, build_base64_write_command,
    build_provider_receipt, elapsed_ms, is_valid_sandbox_id, map_reqwest_transport_error,
    map_upstream_http_status, normalize_workspace_path, require_valid_sandbox_id,
    resolve_provider_gpu_allocation, validate_exec_argv,
};
use crate::config::{BoatProviderConfig, PricingCatalog};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
#[cfg(test)]
use crate::types::EgressPolicy;
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, ExecOutput,
    ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment, OutcomeEnvelope,
    Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec, SandboxHandle, SandboxOperation,
    SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Boat.dev Sandboxes.
pub const PROVIDER_ID: &str = "boat";

const DEFAULT_TEARDOWN_POLL_ATTEMPTS: usize = 50;
const DEFAULT_TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone)]
struct BoatSession {
    mode: WorkloadMode,
    resources: ResourceSpec,
    observed_resources: Option<ResourceSpec>,
    created_at: Instant,
}

fn known_boat_tier_resources(machine_type: &str) -> Option<ResourceSpec> {
    match machine_type.trim().to_ascii_lowercase().as_str() {
        "small" => Some(ResourceSpec::new(2.0, 4_096)),
        "default" => Some(ResourceSpec::new(4.0, 8_192)),
        "large" => Some(ResourceSpec::new(8.0, 16_384)),
        "xlarge" => Some(ResourceSpec::new(16.0, 32_768)),
        _ => None,
    }
}

/// Boat.dev [`SandboxProvider`] implementation (`Linux`, `MicroVm`, `Uptime`).
pub struct BoatProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: BoatProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    teardown_poll_attempts: usize,
    teardown_poll_interval: Duration,
    sessions: RwLock<HashMap<String, BoatSession>>,
}

impl std::fmt::Debug for BoatProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoatProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("machine_type", &self.config.machine_type)
            .finish()
    }
}

impl BoatProvider {
    /// Returns the static capability posture for Boat.dev Sandboxes.
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: false,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: true,
            gpu_models: Vec::new(),
            max_gpus: 0,
        }
    }

    /// Creates a [`BoatProvider`] with default configuration and built-in [`PricingCatalog`].
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            BoatProviderConfig {
                enabled: true,
                ..BoatProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`BoatProvider`] with explicit [`BoatProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: BoatProviderConfig,
        pricing_catalog: Option<PricingCatalog>,
    ) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            credentials,
            http: reqwest::Client::new(),
            config,
            pricing_catalog,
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

    fn select_machine_type(&self, spec: &ResourceSpec) -> String {
        if let Some(explicit) = self
            .config
            .machine_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return explicit.to_string();
        }
        if spec.vcpu <= 2.0 && spec.memory_mb <= 4096 {
            "small".to_string()
        } else if spec.vcpu <= 4.0 && spec.memory_mb <= 8192 {
            "default".to_string()
        } else if spec.vcpu <= 8.0 && spec.memory_mb <= 16_384 {
            "large".to_string()
        } else {
            "xlarge".to_string()
        }
    }

    fn resolve_creds(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(String, String), HourglassError> {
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
            ProviderCredentials::Boat {
                api_key,
                api_base_url,
                ..
            } => {
                let key = api_key.trim().to_string();
                let base = self
                    .config
                    .api_base_url
                    .as_deref()
                    .unwrap_or(&api_base_url)
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                if key.is_empty() || base.is_empty() {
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
                Ok((key, base))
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
    async fn run_raw_command(
        &self,
        sandbox_id: &str,
        command: String,
        env: &BTreeMap<String, String>,
        timeout_ms: Option<u64>,
        step: DiagnosticStep,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(BoatCommandResponse, u64), HourglassError> {
        let (api_key, api_base) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            operation,
            resources_spec,
        )?;
        let url = format!("{api_base}/sandboxes/{sandbox_id}/commands");
        let payload = BoatCommandRequest {
            command,
            env,
            timeout_ms,
        };
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, step);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    operation,
                    resources_spec,
                )
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), step);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                operation,
                resources_spec,
            ));
        }

        let parsed: BoatCommandResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(PROVIDER_ID, FailureCode::Provider5xx, step);
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                operation,
                resources_spec,
            )
        })?;
        Ok((parsed, elapsed_ms(started).max(1)))
    }

    fn session(&self, sandbox_id: &str) -> Option<BoatSession> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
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
struct BoatCreateRequest<'a> {
    ttl_seconds: u64,
    #[serde(rename = "type")]
    machine_type: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entrypoint: Option<&'a [String]>,
}

#[derive(Deserialize)]
struct BoatSandboxEnvelope {
    #[serde(default)]
    sandbox: Option<BoatSandboxInner>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default, alias = "state")]
    status: Option<String>,
}

#[derive(Deserialize)]
struct BoatSandboxInner {
    id: String,
    #[serde(default, alias = "status")]
    state: Option<String>,
}

impl BoatSandboxEnvelope {
    fn into_id_and_state(self) -> (String, Option<String>) {
        if let Some(sb) = self.sandbox {
            (sb.id, sb.state)
        } else {
            (self.id.unwrap_or_default(), self.status)
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BoatCommandRequest<'a> {
    command: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoatCommandResponse {
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
}

fn map_boat_state(raw: Option<&str>) -> SandboxState {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("running") | Some("ready") | Some("active") | None => SandboxState::Running,
        Some("starting") | Some("provisioning") | Some("provisioned") | Some("pending") => {
            SandboxState::Pending
        }
        Some("stopping") => SandboxState::Draining,
        Some("stopped") | Some("archived") | Some("deleted") => SandboxState::Stopped,
        _ => SandboxState::Failed,
    }
}

#[async_trait]
impl SandboxProvider for BoatProvider {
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
        resolve_provider_gpu_allocation(
            &self.capabilities,
            BillingModel::Uptime,
            self.pricing_catalog.as_ref(),
            req,
            operation,
            None,
        )?;

        let (api_key, api_base) = self.resolve_creds(None, req.mode, operation, &req.resources)?;
        let payload = BoatCreateRequest {
            ttl_seconds: req.ttl_secs.max(60),
            machine_type: self.select_machine_type(&req.resources),
            env: req.env.expose_for_guest_injection(),
            entrypoint: (req.mode == WorkloadMode::Worker && !req.entrypoint.is_empty())
                .then_some(req.entrypoint.as_slice()),
        };

        let url = format!("{api_base}/sandboxes");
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
                self.attach_failure_receipt(hg_err, None, req.mode, operation, &req.resources)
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
                &req.resources,
            ));
        }

        let created_env: BoatSandboxEnvelope = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &req.resources)
        })?;
        let (created_id, mut created_state) = created_env.into_id_and_state();
        if !is_valid_sandbox_id(&created_id) {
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
                &req.resources,
            ));
        }

        // Live Boat returns `"state": "provisioned"` initially and transitions to `"ready"` within ~200ms.
        if matches!(
            map_boat_state(created_state.as_deref()),
            SandboxState::Pending
        ) {
            let get_url = format!("{api_base}/sandboxes/{created_id}");
            for _ in 0..50 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                if let Ok(resp) = self.http.get(&get_url).bearer_auth(&api_key).send().await {
                    if let Ok(env) = resp.json::<BoatSandboxEnvelope>().await {
                        let (_, st) = env.into_id_and_state();
                        if !matches!(map_boat_state(st.as_deref()), SandboxState::Pending) {
                            created_state = st;
                            break;
                        }
                    }
                }
            }
        }

        let selected_tier = known_boat_tier_resources(&payload.machine_type);
        let metered_resources = selected_tier
            .clone()
            .unwrap_or_else(|| req.resources.clone());
        let provision_ms = elapsed_ms(started).max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                created_id.clone(),
                BoatSession {
                    mode: req.mode,
                    resources: metered_resources.clone(),
                    observed_resources: selected_tier,
                    created_at: Instant::now(),
                },
            );

        let handle = SandboxHandle {
            sandbox_id: created_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: map_boat_state(created_state.as_deref()),
            provider_instance_id: Some(created_id.clone()),
        };
        let timings = ReceiptTimings {
            provision_ms: Some(provision_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(created_id),
            req.mode,
            operation,
            true,
            &metered_resources,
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
            .unwrap_or_default();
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

        let cmd = argv_to_posix_command(&req.argv, req.cwd.as_deref());
        let (parsed, exec_ms) = self
            .run_raw_command(
                sandbox_id,
                cmd,
                req.env.expose_for_guest_injection(),
                req.timeout_ms,
                DiagnosticStep::Exec,
                SandboxOperation::Exec,
                &resources_spec,
            )
            .await?;

        let timings = ReceiptTimings {
            exec_ms: Some(exec_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            &resources_spec,
            exec_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(
            ExecOutput {
                exit_code: parsed.exit_code,
                stdout: parsed.stdout.into_bytes(),
                stderr: parsed.stderr.into_bytes(),
            },
            receipt,
        ))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let resources_spec = self
            .session(sandbox_id)
            .map(|s| s.resources)
            .unwrap_or_default();
        let (canonical_path, _) =
            normalize_workspace_path(&req.path, PROVIDER_ID).map_err(|err| {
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

        let cmd = build_base64_write_command(&canonical_path, &req.contents);
        let (parsed, file_io_ms) = self
            .run_raw_command(
                sandbox_id,
                cmd,
                &BTreeMap::new(),
                Some(30_000),
                DiagnosticStep::FileIo,
                SandboxOperation::WriteFile,
                &resources_spec,
            )
            .await?;
        if parsed.exit_code != 0 {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            ));
        }

        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            false,
            &resources_spec,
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
        let resources_spec = self
            .session(sandbox_id)
            .map(|s| s.resources)
            .unwrap_or_default();
        let (canonical_path, _) = normalize_workspace_path(path, PROVIDER_ID).map_err(|err| {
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

        let cmd = build_base64_read_command(&canonical_path);
        let (parsed, file_io_ms) = self
            .run_raw_command(
                sandbox_id,
                cmd,
                &BTreeMap::new(),
                Some(30_000),
                DiagnosticStep::FileIo,
                SandboxOperation::ReadFile,
                &resources_spec,
            )
            .await?;
        if parsed.exit_code != 0 {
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
                &resources_spec,
            ));
        }

        let trimmed: String = parsed
            .stdout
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
                &resources_spec,
            )
        })?;

        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            false,
            &resources_spec,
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
            .unwrap_or_default();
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

        let (api_key, api_base) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandboxes/{sandbox_id}");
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

        let parsed_env: BoatSandboxEnvelope = response.json().await.map_err(|_| {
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
        let (parsed_id, parsed_state) = parsed_env.into_id_and_state();
        let active_ms = session
            .as_ref()
            .map(|s| elapsed_ms(s.created_at).max(1))
            .unwrap_or(1);
        let known_resources = session.as_ref().and_then(|s| s.observed_resources.clone());
        let status_out = SandboxStatus {
            sandbox_id: parsed_id,
            provider_id: PROVIDER_ID.to_string(),
            mode,
            state: map_boat_state(parsed_state.as_deref()),
            exit_code: None,
            active_duration_ms: Some(active_ms),
            failure_code: None,
            resources: known_resources,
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
        let session = self.session(sandbox_id);
        let known_resources = session.as_ref().and_then(|s| s.observed_resources.clone());
        let resources_spec = session.map(|s| s.resources).unwrap_or_default();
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

        let (api_key, api_base) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandboxes/{sandbox_id}/stop");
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
            resources: known_resources,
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
            .unwrap_or_default();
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

        let (api_key, api_base) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandboxes/{sandbox_id}");
        let started = Instant::now();
        let response = self
            .http
            .delete(&url)
            .bearer_auth(&api_key)
            .header("X-Ascii-Confirm-Delete", sandbox_id)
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

        // Require positive terminal confirmation via HTTP 404 or explicit terminal status
        // (`deleted` / `terminated`) before removing the handle or issuing a destroy receipt.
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

            let env: BoatSandboxEnvelope = check.json().await.map_err(|_| {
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
            let (_, st) = env.into_id_and_state();
            if matches!(
                st.as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .as_deref(),
                Some("deleted" | "terminated")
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HourglassConfig;
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_command_conformance,
        run_worker_conformance, DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_BOAT_KEY: &str = "boat_test_secret_key_88";

    fn boat_for(uri: &str) -> BoatProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.boat.enabled = true;
        cfg.providers.boat.api_base_url = Some(format!("{uri}/api/v1"));
        let env_map = BTreeMap::from([("BOAT_API_KEY".to_string(), TEST_BOAT_KEY.to_string())]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        BoatProvider::with_config(creds, cfg.providers.boat, PricingCatalog::builtin().ok())
            .with_teardown_poll_policy(3, Duration::from_millis(5))
    }

    #[tokio::test]
    async fn boat_provider_passes_command_and_worker_conformance_with_binary_files() {
        let server = MockServer::start().await;
        let stored_b64: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

        struct CreateResp;
        impl Respond for CreateResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_BOAT_KEY));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = if v.get("entrypoint").is_some() {
                    "boat_worker_01"
                } else {
                    "boat_cmd_01"
                };
                ResponseTemplate::new(201).set_body_json(json!({ "id": id, "status": "running" }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/v1/sandboxes"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(CreateResp)
            .mount(&server)
            .await;

        struct CmdResp(Arc<Mutex<String>>);
        impl Respond for CmdResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd = v["command"].as_str().unwrap_or("");
                if cmd.contains("mkdir -p") && cmd.contains("base64") {
                    // Extract the base64 payload passed to `printf '%s' <payload>`
                    let after_printf = cmd.split("printf '%s' ").nth(1).unwrap_or("");
                    let token = after_printf
                        .split(" |")
                        .next()
                        .unwrap_or("")
                        .trim_matches('\'');
                    *self.0.lock().unwrap() = token.to_string();
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "stdout": "",
                        "stderr": ""
                    }))
                } else if cmd.starts_with("test -f ") {
                    let b64 = self.0.lock().unwrap().clone();
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "stdout": format!("{b64}\n"),
                        "stderr": ""
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "stdout": "conformance-ok",
                        "stderr": ""
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/v1/sandboxes/boat_cmd_01/commands"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(CmdResp(Arc::clone(&stored_b64)))
            .mount(&server)
            .await;

        let deleted: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
        let post_delete_polls: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

        struct GetSandboxResp {
            id: String,
            deleted: Arc<Mutex<BTreeSet<String>>>,
            post_delete_polls: Arc<Mutex<usize>>,
        }
        impl Respond for GetSandboxResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                if self.deleted.lock().unwrap().contains(&self.id) {
                    *self.post_delete_polls.lock().unwrap() += 1;
                    if self.id == "boat_cmd_01" {
                        ResponseTemplate::new(404)
                    } else {
                        ResponseTemplate::new(200).set_body_json(json!({
                            "id": self.id,
                            "status": "terminated"
                        }))
                    }
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": self.id,
                        "status": "running"
                    }))
                }
            }
        }

        struct DeleteSandboxResp {
            id: String,
            deleted: Arc<Mutex<BTreeSet<String>>>,
        }
        impl Respond for DeleteSandboxResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.deleted.lock().unwrap().insert(self.id.clone());
                if self.id == "boat_cmd_01" {
                    ResponseTemplate::new(202)
                } else {
                    ResponseTemplate::new(200)
                }
            }
        }

        for id in ["boat_cmd_01", "boat_worker_01"] {
            Mock::given(method("GET"))
                .and(path(format!("/api/v1/sandboxes/{id}")))
                .and(bearer_token(TEST_BOAT_KEY))
                .respond_with(GetSandboxResp {
                    id: id.to_string(),
                    deleted: Arc::clone(&deleted),
                    post_delete_polls: Arc::clone(&post_delete_polls),
                })
                .mount(&server)
                .await;

            Mock::given(method("DELETE"))
                .and(path(format!("/api/v1/sandboxes/{id}")))
                .and(bearer_token(TEST_BOAT_KEY))
                .respond_with(DeleteSandboxResp {
                    id: id.to_string(),
                    deleted: Arc::clone(&deleted),
                })
                .mount(&server)
                .await;
        }

        Mock::given(method("POST"))
            .and(path("/api/v1/sandboxes/boat_worker_01/stop"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut provider = boat_for(&server.uri());
        provider
            .capabilities
            .egress_modes
            .push(EgressCapability::None);

        let rcpts = run_command_conformance(&provider, "ubuntu:24.04")
            .await
            .expect("boat command conformance");
        for r in &rcpts {
            assert_eq!(r.provider, "boat");
            assert_eq!(r.cost.billing_model, BillingModel::Uptime);
            assert_no_canary_leak(r, TEST_BOAT_KEY, "boat control key");
        }

        let worker_rcpts = run_worker_conformance(
            &provider,
            "ubuntu:24.04",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        )
        .await
        .expect("boat worker conformance");
        assert_eq!(worker_rcpts.len(), 4);
        assert_eq!(*post_delete_polls.lock().unwrap(), 2);
        assert_eq!(provider.active_session_count(), 0);
    }

    #[tokio::test]
    async fn boat_destroy_preserves_session_on_poll_exhaustion_and_status_5xx() {
        let server = MockServer::start().await;
        let phase: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("stopping"));

        Mock::given(method("POST"))
            .and(path("/api/v1/sandboxes"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(json!({ "id": "boat_stuck_01", "status": "running" })),
            )
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/api/v1/sandboxes/boat_stuck_01"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(ResponseTemplate::new(202))
            .mount(&server)
            .await;

        struct StatusPhaseResp(Arc<Mutex<&'static str>>);
        impl Respond for StatusPhaseResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                match *self.0.lock().unwrap() {
                    "stopping" => ResponseTemplate::new(200)
                        .set_body_json(json!({ "id": "boat_stuck_01", "status": "stopping" })),
                    "500" => ResponseTemplate::new(500)
                        .set_body_string(format!("internal error {}", DEFAULT_CANARY_SECRET)),
                    "404" => ResponseTemplate::new(404),
                    other => ResponseTemplate::new(200)
                        .set_body_json(json!({ "id": "boat_stuck_01", "status": other })),
                }
            }
        }

        Mock::given(method("GET"))
            .and(path("/api/v1/sandboxes/boat_stuck_01"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(StatusPhaseResp(Arc::clone(&phase)))
            .mount(&server)
            .await;

        let provider = boat_for(&server.uri());
        let mut req = CreateSandboxRequest::command("ubuntu:24.04");
        req.egress = EgressPolicy::Full;
        let created = provider.create(&req).await.expect("create boat sandbox");
        assert_eq!(created.data.sandbox_id, "boat_stuck_01");
        assert_eq!(provider.active_session_count(), 1);

        // (a) Stuck in non-terminal `"stopping"` state across all poll attempts -> Err + handle preserved.
        let timeout_err = provider
            .destroy("boat_stuck_01")
            .await
            .expect_err("stuck stopping state must fail destroy");
        assert_eq!(timeout_err.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(timeout_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert!(!timeout_err.receipt().expect("failure receipt").outcome.ok);
        assert!(provider.session("boat_stuck_01").is_some());

        // (b) Status GET returning HTTP 500 -> Err(Provider5xx) + handle preserved + scrubbed body.
        *phase.lock().unwrap() = "500";
        let status_err = provider
            .destroy("boat_stuck_01")
            .await
            .expect_err("500 during teardown poll must fail destroy");
        assert_eq!(status_err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(status_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert_error_no_canary_leak(&status_err, DEFAULT_CANARY_SECRET, "boat teardown 500");
        assert!(provider.session("boat_stuck_01").is_some());

        // Retry succeeds once upstream confirms HTTP 404, removing the session.
        *phase.lock().unwrap() = "404";
        let destroyed = provider
            .destroy("boat_stuck_01")
            .await
            .expect("retry after 404 confirmation must succeed");
        assert!(destroyed.receipt.outcome.ok);
        assert!(provider.session("boat_stuck_01").is_none());
    }

    #[tokio::test]
    async fn cold_session_status_and_drain_leave_unobserved_resources_none_while_warm_preserves_allocation(
    ) {
        use crate::adapters::daytona::DaytonaProvider;
        use crate::adapters::e2b::E2bProvider;
        use crate::adapters::namespace::NamespaceProvider;
        use crate::adapters::smolmachines::SmolMachinesProvider;
        use crate::types::ResourceSpec;

        let server = MockServer::start().await;

        // Boat mocks: non-default 4 vCPU / 16 GiB allocation at create time, omitted in status/stop JSON.
        Mock::given(method("POST"))
            .and(path("/api/v1/sandboxes"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(json!({ "id": "boat_alloc_4x16", "status": "running" })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/sandboxes/boat_alloc_4x16"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "id": "boat_alloc_4x16", "status": "running" })),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/sandboxes/boat_alloc_4x16/stop"))
            .and(bearer_token(TEST_BOAT_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let warm_boat = boat_for(&server.uri());
        let mut req =
            CreateSandboxRequest::worker("ubuntu:24.04", vec!["sleep".into(), "30".into()]);
        req.egress = EgressPolicy::Full;
        req.resources = ResourceSpec::new(4.0, 16_384);
        warm_boat.spawn_worker(&req).await.expect("warm boat spawn");

        let warm_st = warm_boat
            .status("boat_alloc_4x16")
            .await
            .expect("warm boat status");
        assert_eq!(warm_st.data.resources, Some(ResourceSpec::new(8.0, 16_384)));

        // Cold Boat provider has no in-memory session and upstream omits hardware -> `None` (never fabricated 1 vCPU / 512 MiB!).
        let cold_boat = boat_for(&server.uri());
        let cold_st = cold_boat
            .status("boat_alloc_4x16")
            .await
            .expect("cold boat status");
        assert_eq!(cold_st.data.resources, None);
        let cold_dr = cold_boat
            .drain("boat_alloc_4x16")
            .await
            .expect("cold boat drain");
        assert_eq!(cold_dr.data.resources, None);

        // Cold Daytona, SmolMachines, Namespace, and E2B status when upstream omits allocation -> `None`;
        // when upstream reports allocation (SmolMachines `resources` / E2B `cpuCount`+`memoryMB`) -> `Some(...)`.
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cold_01"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "id": "dtn_cold_01", "state": "started" })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_cold_unobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "smol_cold_unobs",
                "state": "running",
                "ready": true
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_cold_obs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "smol_cold_obs",
                "state": "running",
                "ready": true,
                "resources": { "cpus": 4.0, "memoryMb": 8192 }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(
                "/namespace.cloud.compute.v1beta.ComputeService/DescribeInstance",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": { "instanceId": "nsc_mac_cold_unobs", "status": "READY" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/sandboxes/e2b_cold_unobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sandboxID": "e2b_cold_unobs",
                "state": "running"
            })))
            .mount(&server)
            .await;

        let mut cfg = HourglassConfig::default();
        cfg.providers.daytona.enabled = true;
        cfg.providers.daytona.api_base_url = Some(format!("{}/api", server.uri()));
        cfg.providers.daytona.toolbox_base_url = Some(format!("{}/toolbox", server.uri()));
        cfg.providers.smolmachines.enabled = true;
        cfg.providers.smolmachines.api_base_url = Some(server.uri());
        cfg.providers.namespace.enabled = true;
        cfg.providers.namespace.api_base_url = Some(server.uri());
        cfg.providers.e2b.enabled = true;
        cfg.providers.e2b.api_base_url = Some(server.uri());
        let env_map = BTreeMap::from([
            ("DAYTONA_API_KEY".to_string(), "dtn_k".to_string()),
            ("SMOL_API_KEY".to_string(), "smol_k".to_string()),
            ("NAMESPACE_API_TOKEN".to_string(), "nsc_k".to_string()),
            ("E2B_API_KEY".to_string(), "e2b_k".to_string()),
        ]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());

        let cold_daytona =
            DaytonaProvider::with_config(Arc::clone(&creds) as _, cfg.providers.daytona, None);
        assert_eq!(
            cold_daytona
                .status("dtn_cold_01")
                .await
                .unwrap()
                .data
                .resources,
            None
        );

        let cold_smol = SmolMachinesProvider::with_config(
            Arc::clone(&creds) as _,
            cfg.providers.smolmachines,
            None,
        );
        assert_eq!(
            cold_smol
                .status("smol_cold_unobs")
                .await
                .unwrap()
                .data
                .resources,
            None
        );
        assert_eq!(
            cold_smol
                .status("smol_cold_obs")
                .await
                .unwrap()
                .data
                .resources,
            Some(ResourceSpec::new(4.0, 8_192))
        );

        let cold_ns =
            NamespaceProvider::with_config(Arc::clone(&creds) as _, cfg.providers.namespace, None);
        assert_eq!(
            cold_ns
                .status("nsc_mac_cold_unobs")
                .await
                .unwrap()
                .data
                .resources,
            None
        );

        let cold_e2b = E2bProvider::with_config(creds as _, cfg.providers.e2b, None);
        assert_eq!(
            cold_e2b
                .status("e2b_cold_unobs")
                .await
                .unwrap()
                .data
                .resources,
            None
        );
    }
}
