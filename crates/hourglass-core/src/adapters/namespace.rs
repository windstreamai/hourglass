//! Namespace Cloud Apple Silicon macOS sandbox adapter (`https://us.compute.namespaceapis.com`).
//!
//! Implements [`SandboxProvider`] for native Apple Silicon (`M4 Pro` / `M5 Max`) macOS ephemeral
//! virtual machines (`OsEnvironment::Macos`, `IsolationTier::MicroVm`, `BillingModel::Uptime`,
//! `Command` + `Worker` modes):
//! - Control-plane calls target Namespace's Connect-JSON `ComputeService` endpoints:
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/CreateInstance` (`shape.os = "macos"`, `machineArch = "arm64"`)
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/DescribeInstance`
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/SuspendInstance` (graceful worker drain)
//!   - `POST /namespace.cloud.compute.v1beta.ComputeService/DestroyInstance`
//! - Command and binary-safe `/workspace` file operations execute over Namespace's per-instance
//!   command endpoint (`POST /namespace.cloud.compute.v1beta.CommandService/RunCommand`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};

use crate::adapters::common::{
    argv_to_posix_command, build_base64_read_command, build_base64_write_command,
    build_provider_receipt, elapsed_ms, is_valid_sandbox_id, map_reqwest_transport_error,
    map_upstream_http_status, normalize_workspace_path, require_valid_sandbox_id,
    validate_exec_argv,
};
use crate::config::{NamespaceProviderConfig, PricingCatalog};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
    ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment,
    OutcomeEnvelope, Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec, SandboxHandle,
    SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Namespace Cloud (Apple Silicon macOS).
pub const PROVIDER_ID: &str = "namespace";

const CREATE_INSTANCE_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/CreateInstance";
const WAIT_INSTANCE_SYNC_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/WaitInstanceSync";
const DESCRIBE_INSTANCE_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/DescribeInstance";
const SUSPEND_INSTANCE_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/SuspendInstance";
const DESTROY_INSTANCE_PATH: &str =
    "/namespace.cloud.compute.v1beta.ComputeService/DestroyInstance";
const RUN_COMMAND_PATH: &str = "/namespace.cloud.compute.v1beta.CommandService/RunCommandSync";

#[derive(Debug, Clone)]
struct NamespaceSession {
    mode: WorkloadMode,
    command_endpoint: Option<String>,
    resources: ResourceSpec,
    created_at: Instant,
}

/// Namespace Cloud Apple Silicon [`SandboxProvider`] (`Macos`, `MicroVm`, `Uptime`).
pub struct NamespaceProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: NamespaceProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    sessions: RwLock<HashMap<String, NamespaceSession>>,
}

impl std::fmt::Debug for NamespaceProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NamespaceProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("os_environment", &self.capabilities.os_environment)
            .field("region", &self.config.region)
            .finish()
    }
}

impl NamespaceProvider {
    /// Returns the static capability posture for Namespace Cloud Apple Silicon macOS VMs.
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Macos,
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

    /// Creates a [`NamespaceProvider`] with default configuration and built-in [`PricingCatalog`].
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            NamespaceProviderConfig {
                enabled: true,
                ..NamespaceProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`NamespaceProvider`] with explicit [`NamespaceProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: NamespaceProviderConfig,
        pricing_catalog: Option<PricingCatalog>,
    ) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            credentials,
            http: reqwest::Client::new(),
            config,
            pricing_catalog,
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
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
                self.attach_failure_receipt(err, sandbox_id.clone(), mode, operation, resources_spec)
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
                    .unwrap_or(&api_base_url)
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                let arch = self
                    .config
                    .macos_arch
                    .as_deref()
                    .unwrap_or(&macos_arch)
                    .trim()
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
        command: String,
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
        let cmd_base = self
            .session(instance_id)
            .and_then(|s| s.command_endpoint)
            .unwrap_or(base_url);
        let url = format!("{cmd_base}{RUN_COMMAND_PATH}");
        let argv = ["/bin/sh".to_string(), "-lc".to_string(), command];
        let payload = NamespaceRunCommandRequest {
            instance_id,
            command: NamespaceCommandSpec {
                command: &argv,
                env,
            },
            timeout_ms,
        };
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .header("Connect-Protocol-Version", "1")
            .json(&payload)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, step);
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
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, Some(instance_id), step);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(instance_id.to_string()),
                WorkloadMode::Command,
                operation,
                resources_spec,
            ));
        }

        let parsed: NamespaceRunCommandResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(PROVIDER_ID, FailureCode::Provider5xx, step);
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

    fn session(&self, sandbox_id: &str) -> Option<NamespaceSession> {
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
struct NamespaceCreateInstanceRequest<'a> {
    shape: NamespaceShape<'a>,
    documented_purpose: &'static str,
    deadline: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    network_isolated: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entrypoint: Option<&'a [String]>,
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
struct NamespaceInstanceEnvelope {
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default)]
    metadata: Option<NamespaceInstanceMeta>,
    #[serde(default)]
    extended_metadata: Option<NamespaceExtendedMeta>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceInstanceMeta {
    instance_id: String,
    #[serde(default, alias = "status")]
    lifecycle: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamespaceExtendedMeta {
    #[serde(default)]
    command_service_endpoint: Option<String>,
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

fn decode_connect_bytes_field(raw: &str) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    match BASE64_STANDARD.decode(raw.trim()) {
        Ok(bytes) => bytes,
        Err(_) => raw.as_bytes().to_vec(),
    }
}

fn map_macos_workspace_path(canonical_workspace_path: &str) -> String {
    match canonical_workspace_path.strip_prefix("/workspace") {
        Some(rest) => format!("/private/tmp/hourglass-workspace{rest}"),
        None => canonical_workspace_path.to_string(),
    }
}

fn map_namespace_state(raw: Option<&str>) -> SandboxState {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("READY") | Some("RUNNING") | None => SandboxState::Running,
        Some("ACCEPTED") | Some("CREATE_PENDING") | Some("STARTING") => SandboxState::Pending,
        Some("SUSPENDING") | Some("DESTROYING") => SandboxState::Draining,
        Some("SUSPENDED") | Some("DESTROYED") | Some("STOPPED") => SandboxState::Stopped,
        _ => SandboxState::Failed,
    }
}

#[async_trait]
impl SandboxProvider for NamespaceProvider {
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
        let network_isolated = match &req.egress {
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
                    &req.resources,
                ));
            }
        };

        let (token, base_url, macos_arch) =
            self.resolve_creds(None, req.mode, operation, &req.resources)?;

        let vcpu = (req.resources.vcpu.ceil() as u32).max(6);
        let memory_mb = req.resources.memory_mb.max(14_336);
        let deadline = (chrono::Utc::now()
            + chrono::Duration::seconds(i64::try_from(req.ttl_secs.max(60)).unwrap_or(3600)))
        .to_rfc3339();

        let payload = NamespaceCreateInstanceRequest {
            shape: NamespaceShape {
                os: "macos",
                machine_arch: &macos_arch,
                virtual_cpu: vcpu,
                memory_megabytes: memory_mb,
            },
            documented_purpose: "hourglass ephemeral macOS sandbox",
            deadline,
            network_isolated,
            env: req.env.expose_for_guest_injection(),
            entrypoint: (req.mode == WorkloadMode::Worker && !req.entrypoint.is_empty())
                .then_some(req.entrypoint.as_slice()),
        };

        let url = format!("{base_url}{CREATE_INSTANCE_PATH}");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .header("Connect-Protocol-Version", "1")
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
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, None, DiagnosticStep::Provision);
            return Err(self.attach_failure_receipt(
                hg_err,
                None,
                req.mode,
                operation,
                &req.resources,
            ));
        }

        let created: NamespaceInstanceEnvelope = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &req.resources)
        })?;
        let mut lifecycle = created
            .metadata
            .as_ref()
            .and_then(|m| m.lifecycle.clone());
        let mut command_endpoint = created
            .extended_metadata
            .and_then(|em| em.command_service_endpoint)
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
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
                &req.resources,
            ));
        }

        // Wait synchronously until the Apple Silicon macOS VM reaches RUNNING/READY.
        if !matches!(
            lifecycle.as_deref().map(|s| s.to_ascii_uppercase()).as_deref(),
            Some("READY") | Some("RUNNING")
        ) {
            let wait_url = format!("{base_url}{WAIT_INSTANCE_SYNC_PATH}");
            if let Ok(wait_resp) = self
                .http
                .post(&wait_url)
                .bearer_auth(&token)
                .header("Connect-Protocol-Version", "1")
                .json(&NamespaceInstanceIdRequest {
                    instance_id: &instance_id,
                })
                .send()
                .await
            {
                if wait_resp.status().is_success() {
                    if let Ok(wait_env) = wait_resp.json::<NamespaceInstanceEnvelope>().await {
                        if let Some(lc) = wait_env.metadata.and_then(|m| m.lifecycle) {
                            lifecycle = Some(lc);
                        }
                        if command_endpoint.is_none() {
                            command_endpoint = wait_env
                                .extended_metadata
                                .and_then(|em| em.command_service_endpoint)
                                .map(|u| u.trim().trim_end_matches('/').to_string())
                                .filter(|u| !u.is_empty());
                        }
                    }
                }
            }
        }

        let provision_ms = elapsed_ms(started).max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                instance_id.clone(),
                NamespaceSession {
                    mode: req.mode,
                    command_endpoint,
                    resources: req.resources.clone(),
                    created_at: Instant::now(),
                },
            );

        let handle = SandboxHandle {
            sandbox_id: instance_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: map_namespace_state(lifecycle.as_deref()),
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
            &req.resources,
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
            .run_command_rpc(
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

        let guest_path = map_macos_workspace_path(&canonical_path);
        let cmd = build_base64_write_command(&guest_path, &req.contents);
        let (parsed, file_io_ms) = self
            .run_command_rpc(
                sandbox_id,
                cmd,
                &BTreeMap::new(),
                Some(30_000),
                DiagnosticStep::FileIo,
                SandboxOperation::WriteFile,
                &resources_spec,
            )
            .await?;
        let write_exit = parsed
            .exit_status
            .map(|es| es.code)
            .or(parsed.exit_code)
            .unwrap_or(0);
        if write_exit != 0 {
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

        let guest_path = map_macos_workspace_path(&canonical_path);
        let cmd = build_base64_read_command(&guest_path);
        let (parsed, file_io_ms) = self
            .run_command_rpc(
                sandbox_id,
                cmd,
                &BTreeMap::new(),
                Some(30_000),
                DiagnosticStep::FileIo,
                SandboxOperation::ReadFile,
                &resources_spec,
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
                &resources_spec,
            ));
        }

        let decoded_stdout = String::from_utf8_lossy(&decode_connect_bytes_field(&parsed.stdout)).into_owned();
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

        let (token, base_url, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            &resources_spec,
        )?;
        let url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
        let response = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .header("Connect-Protocol-Version", "1")
            .json(&NamespaceInstanceIdRequest {
                instance_id: sandbox_id,
            })
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Status);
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

        let parsed: NamespaceInstanceEnvelope = response.json().await.map_err(|_| {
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
        let lifecycle = parsed.metadata.as_ref().and_then(|m| m.lifecycle.clone());
        let active_ms = session
            .as_ref()
            .map(|s| elapsed_ms(s.created_at).max(1))
            .unwrap_or(1);
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode,
            state: map_namespace_state(lifecycle.as_deref()),
            exit_code: None,
            active_duration_ms: Some(active_ms),
            failure_code: None,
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
            .unwrap_or_default();
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Drain).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            )
        })?;

        let (token, base_url, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &resources_spec,
        )?;
        let url = format!("{base_url}{SUSPEND_INSTANCE_PATH}");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .header("Connect-Protocol-Version", "1")
            .json(&NamespaceInstanceIdRequest {
                instance_id: sandbox_id,
            })
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Drain);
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

        let (token, base_url, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            &resources_spec,
        )?;
        let url = format!("{base_url}{DESTROY_INSTANCE_PATH}");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .header("Connect-Protocol-Version", "1")
            .json(&NamespaceInstanceIdRequest {
                instance_id: sandbox_id,
            })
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
        // Wait until DescribeInstance leaves DESTROYING so the 6x14 Apple Silicon quota slot is released.
        let desc_url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
        for _ in 0..40 {
            if let Ok(desc_resp) = self
                .http
                .post(&desc_url)
                .bearer_auth(&token)
                .header("Connect-Protocol-Version", "1")
                .json(&NamespaceInstanceIdRequest {
                    instance_id: sandbox_id,
                })
                .send()
                .await
            {
                if desc_resp.status() == reqwest::StatusCode::NOT_FOUND {
                    break;
                }
                if let Ok(env) = desc_resp.json::<NamespaceInstanceEnvelope>().await {
                    let lc = env
                        .metadata
                        .and_then(|m| m.lifecycle)
                        .unwrap_or_default()
                        .to_ascii_uppercase();
                    if lc != "DESTROYING" {
                        break;
                    }
                } else {
                    break;
                }
            } else {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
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
        assert_no_canary_leak, run_command_conformance, run_worker_conformance,
    };
    use crate::router::filter_eligible_providers;
    use crate::traits::EnvConfigCredentialSource;
    use crate::types::CapabilityRequirements;
    use serde_json::json;
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, header, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_NS_TOKEN: &str = "ns_test_apple_silicon_token_42";

    #[tokio::test]
    async fn namespace_macos_provider_satisfies_macos_capability_gate_and_conformance() {
        let server = MockServer::start().await;
        let stored_b64: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

        struct CreateResp;
        impl Respond for CreateResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_NS_TOKEN));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(v["shape"]["os"], "macos");
                assert_eq!(v["shape"]["machineArch"], "arm64");
                let id = if v.get("entrypoint").is_some() {
                    "nsc_macos_worker_01"
                } else {
                    "nsc_macos_cmd_01"
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": id, "lifecycle": "READY" }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .and(header("Connect-Protocol-Version", "1"))
            .respond_with(CreateResp)
            .mount(&server)
            .await;

        struct CmdResp(Arc<Mutex<String>>);
        impl Respond for CmdResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd = v["command"]["command"]
                    .as_array()
                    .and_then(|arr| arr.get(2))
                    .and_then(|s| s.as_str())
                    .or_else(|| v["command"].as_str())
                    .unwrap_or("");
                if cmd.contains("mkdir -p") && cmd.contains("base64") {
                    let after_printf = cmd.split("printf '%s' ").nth(1).unwrap_or("");
                    let token = after_printf
                        .split(" |")
                        .next()
                        .unwrap_or("")
                        .trim_matches('\'');
                    *self.0.lock().unwrap() = token.to_string();
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": ""
                    }))
                } else if cmd.starts_with("test -f ") {
                    let b64 = self.0.lock().unwrap().clone();
                    let wire_stdout = BASE64_STANDARD.encode(format!("{b64}\n").as_bytes());
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": wire_stdout
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(b"conformance-ok")
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(CmdResp(Arc::clone(&stored_b64)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": { "instanceId": "nsc_macos_cmd_01", "lifecycle": "READY" }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let mut cfg = HourglassConfig::default();
        cfg.providers.namespace.enabled = true;
        cfg.providers.namespace.api_base_url = Some(server.uri());
        let env_map = BTreeMap::from([(
            "NAMESPACE_API_TOKEN".to_string(),
            TEST_NS_TOKEN.to_string(),
        )]);
        let creds = Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        let provider = NamespaceProvider::with_config(
            creds,
            cfg.providers.namespace,
            PricingCatalog::builtin().ok(),
        );

        // Verify Capability Gate routes `os_environment = Macos` exclusively to Namespace.
        let mut macos_req = CreateSandboxRequest::command("macos-sequoia-xcode:latest");
        macos_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Macos),
            ..CapabilityRequirements::default()
        };
        let providers_slice: [&dyn SandboxProvider; 1] = [&provider];
        let eligible = filter_eligible_providers(&providers_slice, &macos_req);
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].provider_id(), "namespace");

        let rcpts = run_command_conformance(&provider, "macos-sequoia-xcode:latest")
            .await
            .expect("namespace macOS command conformance");
        for r in &rcpts {
            assert_eq!(r.provider, "namespace");
            assert_eq!(r.cost.billing_model, BillingModel::Uptime);
            assert_no_canary_leak(r, TEST_NS_TOKEN, "namespace control token");
        }

        let worker_rcpts = run_worker_conformance(
            &provider,
            "macos-sequoia-xcode:latest",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        )
        .await
        .expect("namespace macOS worker conformance");
        assert_eq!(worker_rcpts.len(), 4);
    }
}
