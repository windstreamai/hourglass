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
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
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

const MIN_MACOS_VCPU: u32 = 6;
const MIN_MACOS_MEMORY_MB: u64 = 14_336;
const MACOS_WORKSPACE_ROOT: &str = "/private/tmp/hourglass-workspace";
const DEFAULT_TEARDOWN_POLL_INTERVAL_MS: u64 = 200;
const DEFAULT_TEARDOWN_MAX_POLLS: u32 = 100;

#[derive(Debug, Default, Clone, Copy)]
struct PartialNamespaceResources {
    vcpu: Option<f64>,
    memory_mb: Option<u64>,
    disk_mb: Option<u64>,
}

impl PartialNamespaceResources {
    fn from_spec(spec: &ResourceSpec) -> Self {
        Self {
            vcpu: Some(spec.vcpu),
            memory_mb: Some(spec.memory_mb),
            disk_mb: spec.disk_mb,
        }
    }

    fn merge_from(&mut self, newer: Self) {
        if newer.vcpu.is_some() {
            self.vcpu = newer.vcpu;
        }
        if newer.memory_mb.is_some() {
            self.memory_mb = newer.memory_mb;
        }
        if newer.disk_mb.is_some() {
            self.disk_mb = newer.disk_mb;
        }
    }

    fn resolve(&self) -> Option<ResourceSpec> {
        Some(ResourceSpec {
            vcpu: self.vcpu?,
            memory_mb: self.memory_mb?,
            disk_mb: self.disk_mb,
            gpu: None,
        })
    }
}

#[derive(Clone)]
struct NamespaceSession {
    mode: WorkloadMode,
    command_endpoint: Option<String>,
    resources: ResourceSpec,
    partial_resources: PartialNamespaceResources,
    observed_resources: Option<ResourceSpec>,
    guest_env: BTreeMap<String, String>,
    created_at: Instant,
}

/// Namespace Cloud Apple Silicon [`SandboxProvider`] (`Macos`, `MicroVm`, `Uptime`).
pub struct NamespaceProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: NamespaceProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    teardown_poll_interval: Duration,
    teardown_max_polls: u32,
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
            gpu_models: Vec::new(),
            max_gpus: 0,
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
            teardown_poll_interval: Duration::from_millis(DEFAULT_TEARDOWN_POLL_INTERVAL_MS),
            teardown_max_polls: DEFAULT_TEARDOWN_MAX_POLLS,
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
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
        command_endpoint: Option<&str>,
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
        let cmd_base = command_endpoint
            .map(str::to_string)
            .or_else(|| self.session(instance_id).and_then(|s| s.command_endpoint))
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

    async fn ensure_session(
        &self,
        instance_id: &str,
        fallback_mode: WorkloadMode,
        step: DiagnosticStep,
        operation: SandboxOperation,
    ) -> Result<NamespaceSession, HourglassError> {
        if let Some(existing) = self.session(instance_id) {
            return Ok(existing);
        }

        let fallback_resources = default_namespace_resources();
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
        let response = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .header("Connect-Protocol-Version", "1")
            .json(&NamespaceInstanceIdRequest { instance_id })
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, step);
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
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, Some(instance_id), step);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(instance_id.to_string()),
                fallback_mode,
                operation,
                &fallback_resources,
            ));
        }

        let parsed: NamespaceInstanceEnvelope = response.json().await.map_err(|_| {
            let err = HourglassError::provider(PROVIDER_ID, FailureCode::Provider5xx, step);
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
        let command_endpoint = normalize_endpoint(
            parsed
                .extended_metadata
                .and_then(|em| em.command_service_endpoint),
        );
        let recovered = NamespaceSession {
            mode: fallback_mode,
            command_endpoint: command_endpoint.clone(),
            resources: resources.clone(),
            partial_resources: parsed_partial,
            observed_resources,
            guest_env: BTreeMap::new(),
            created_at: Instant::now(),
        };

        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(instance_id) {
            existing.partial_resources.merge_from(parsed_partial);
            if let Some(obs) = existing.partial_resources.resolve() {
                existing.observed_resources = Some(obs.clone());
                existing.resources = obs;
            }
            if existing.command_endpoint.is_none() {
                existing.command_endpoint = command_endpoint;
            }
            return Ok(existing.clone());
        }
        guard.insert(instance_id.to_string(), recovered.clone());
        Ok(recovered)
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

fn default_namespace_resources() -> ResourceSpec {
    ResourceSpec::new(f64::from(MIN_MACOS_VCPU), MIN_MACOS_MEMORY_MB)
}

fn provisioned_namespace_resources(requested: &ResourceSpec) -> ResourceSpec {
    let vcpu = (requested.vcpu.ceil().max(0.0) as u32).max(MIN_MACOS_VCPU);
    let memory_mb = requested.memory_mb.max(MIN_MACOS_MEMORY_MB);
    ResourceSpec {
        vcpu: f64::from(vcpu),
        memory_mb,
        disk_mb: requested.disk_mb,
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
        disk_mb: None,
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
    extract_observed_resources_from_envelope(env, Some(fallback))
        .unwrap_or_else(|| fallback.clone())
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

fn map_macos_workspace_path(canonical_workspace_path: &str) -> String {
    match canonical_workspace_path.strip_prefix("/workspace") {
        Some(rest) => format!("{MACOS_WORKSPACE_ROOT}{rest}"),
        None => canonical_workspace_path.to_string(),
    }
}

fn map_macos_workspace_cwd(raw_cwd: Option<&str>) -> String {
    match raw_cwd.map(str::trim).filter(|c| !c.is_empty()) {
        None | Some("/workspace") => MACOS_WORKSPACE_ROOT.to_string(),
        Some(dir) => match dir.strip_prefix("/workspace/") {
            Some("") => MACOS_WORKSPACE_ROOT.to_string(),
            Some(rest) => format!("{MACOS_WORKSPACE_ROOT}/{rest}"),
            None => dir.to_string(),
        },
    }
}

fn rewrite_macos_workspace_arg(arg: &str) -> String {
    const PREFIX: &str = "/workspace";
    if !arg.contains(PREFIX) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 32);
    let mut cursor = 0;
    while let Some(rel_idx) = arg[cursor..].find(PREFIX) {
        let idx = cursor + rel_idx;
        let after_idx = idx + PREFIX.len();

        let prev_ok = if idx == 0 {
            true
        } else {
            let prev = arg[..idx].chars().next_back().unwrap_or(' ');
            !(prev.is_ascii_alphanumeric() || matches!(prev, '_' | '.' | '-' | '/'))
        };
        let next_ok = if after_idx == arg.len() {
            true
        } else {
            let next = arg[after_idx..].chars().next().unwrap_or(' ');
            next == '/' || !(next.is_ascii_alphanumeric() || matches!(next, '_' | '.' | '-'))
        };

        if prev_ok && next_ok {
            out.push_str(&arg[cursor..idx]);
            out.push_str(MACOS_WORKSPACE_ROOT);
            cursor = after_idx;
        } else {
            let step = arg[idx..].chars().next().map(char::len_utf8).unwrap_or(1);
            out.push_str(&arg[cursor..idx + step]);
            cursor = idx + step;
        }
    }
    out.push_str(&arg[cursor..]);
    out
}

fn build_macos_exec_command(argv: &[String], cwd: Option<&str>) -> String {
    let mapped_cwd = map_macos_workspace_cwd(cwd);
    let rewritten_argv: Vec<String> = argv
        .iter()
        .map(|arg| rewrite_macos_workspace_arg(arg))
        .collect();
    let posix_cmd = argv_to_posix_command(&rewritten_argv, Some(&mapped_cwd));
    format!("mkdir -p {MACOS_WORKSPACE_ROOT} && {posix_cmd}")
}

fn map_namespace_state(raw: Option<&str>) -> SandboxState {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("READY") | Some("RUNNING") | None => SandboxState::Running,
        Some("ACCEPTED") | Some("CREATE_PENDING") | Some("STARTING") => SandboxState::Pending,
        Some("SUSPENDING") | Some("DESTROYING") => SandboxState::Draining,
        Some("SUSPENDED") | Some("DESTROYED") | Some("STOPPED") | Some("TERMINATED") => {
            SandboxState::Stopped
        }
        _ => SandboxState::Failed,
    }
}

fn resolve_namespace_status_and_diagnostics(
    mode: WorkloadMode,
    lifecycle: Option<&str>,
    env: &NamespaceInstanceEnvelope,
) -> (SandboxState, Option<i32>, Option<FailureCode>) {
    let vm_state = map_namespace_state(lifecycle);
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

    let classify_fail = |ec: Option<i32>| {
        let app_has_oom = apps.iter().any(|a| {
            a.status.as_deref().is_some_and(has_oom_hint)
                || a.error.as_deref().is_some_and(has_oom_hint)
        });
        let app_has_pull = apps.iter().any(|a| {
            a.status.as_deref().is_some_and(has_image_pull_hint)
                || a.error.as_deref().is_some_and(has_image_pull_hint)
        });
        if ec == Some(137)
            || lifecycle.is_some_and(has_oom_hint)
            || meta_reason.is_some_and(has_oom_hint)
            || app_has_oom
        {
            FailureCode::OomKilled
        } else if lifecycle.is_some_and(has_image_pull_hint)
            || meta_reason.is_some_and(has_image_pull_hint)
            || app_has_pull
        {
            FailureCode::ImagePullFailed
        } else if mode == WorkloadMode::Worker {
            FailureCode::WorkerEntrypointFailed
        } else {
            FailureCode::Provider5xx
        }
    };

    if mode == WorkloadMode::Worker {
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

            if app_is_explicit_fail
                || (!app_is_active && (app.exit_code.is_some_and(|c| c != 0) || app_error_present))
            {
                let ec = app.exit_code;
                return (SandboxState::Failed, ec, Some(classify_fail(ec)));
            }
            if (app_is_terminal_exit && app.exit_code.unwrap_or(0) == 0 && !app_error_present)
                || (app_status.is_none() && app.exit_code == Some(0) && !app_error_present)
            {
                let ec = app.exit_code.or(Some(0));
                if vm_state == SandboxState::Failed {
                    return (SandboxState::Failed, ec, Some(classify_fail(ec)));
                }
                return (SandboxState::Stopped, ec, None);
            }
        }
    }

    let ec = if vm_state == SandboxState::Running {
        None
    } else {
        apps.first().and_then(|a| a.exit_code)
    };
    let fc = (vm_state == SandboxState::Failed).then(|| classify_fail(ec));
    (vm_state, ec, fc)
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
        let mut effective_resources = provisioned_namespace_resources(&req.resources);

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

        let (token, base_url, macos_arch) =
            self.resolve_creds(None, req.mode, operation, &effective_resources)?;

        let vcpu = effective_resources.vcpu as u32;
        let memory_mb = effective_resources.memory_mb;
        let deadline = (chrono::Utc::now()
            + chrono::Duration::seconds(i64::try_from(req.ttl_secs.max(60)).unwrap_or(3600)))
        .to_rfc3339();

        let guest_env_ref = req.env.expose_for_guest_injection();
        let image_ref = Some(req.image.trim()).filter(|s| !s.is_empty());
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

        let payload = NamespaceCreateInstanceRequest {
            shape: NamespaceShape {
                os: "macos",
                machine_arch: &macos_arch,
                virtual_cpu: vcpu,
                memory_megabytes: memory_mb,
            },
            documented_purpose: "hourglass ephemeral macOS sandbox",
            deadline,
            network_policy,
            applications,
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

        let created: NamespaceInstanceEnvelope = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &effective_resources)
        })?;
        effective_resources = extract_resources_from_envelope(&created, &effective_resources);
        let mut lifecycle = created.metadata.as_ref().and_then(|m| m.lifecycle.clone());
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

        // Wait synchronously until the Apple Silicon macOS VM reaches RUNNING/READY.
        if !matches!(
            lifecycle
                .as_deref()
                .map(|s| s.to_ascii_uppercase())
                .as_deref(),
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
                        effective_resources =
                            extract_resources_from_envelope(&wait_env, &effective_resources);
                        if let Some(lc) = wait_env.metadata.and_then(|m| m.lifecycle) {
                            lifecycle = Some(lc);
                        }
                        if command_endpoint.is_none() {
                            command_endpoint = normalize_endpoint(
                                wait_env
                                    .extended_metadata
                                    .and_then(|em| em.command_service_endpoint),
                            );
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
                    resources: effective_resources.clone(),
                    partial_resources: PartialNamespaceResources::from_spec(&effective_resources),
                    observed_resources: Some(effective_resources.clone()),
                    guest_env: guest_env_ref.clone(),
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
        let prelim_resources = self
            .session(sandbox_id)
            .map(|s| s.resources)
            .unwrap_or_else(default_namespace_resources);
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

        let session = self
            .ensure_session(
                sandbox_id,
                WorkloadMode::Command,
                DiagnosticStep::Exec,
                SandboxOperation::Exec,
            )
            .await?;
        if session.mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::Exec,
                &session.resources,
            ));
        }

        let cmd = build_macos_exec_command(&req.argv, req.cwd.as_deref());
        let mut merged_env = session.guest_env.clone();
        merged_env
            .entry("HOURGLASS_WORKSPACE".to_string())
            .or_insert_with(|| MACOS_WORKSPACE_ROOT.to_string());
        for (k, v) in req.env.expose_for_guest_injection() {
            merged_env.insert(k.clone(), v.clone());
        }

        let (parsed, exec_ms) = self
            .run_command_rpc(
                sandbox_id,
                session.command_endpoint.as_deref(),
                cmd,
                &merged_env,
                req.timeout_ms,
                DiagnosticStep::Exec,
                SandboxOperation::Exec,
                &session.resources,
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
            &session.resources,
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
        let prelim_resources = self
            .session(sandbox_id)
            .map(|s| s.resources)
            .unwrap_or_else(default_namespace_resources);
        let (canonical_path, _) =
            normalize_workspace_path(&req.path, PROVIDER_ID).map_err(|err| {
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

        let session = self
            .ensure_session(
                sandbox_id,
                WorkloadMode::Command,
                DiagnosticStep::FileIo,
                SandboxOperation::WriteFile,
            )
            .await?;

        let guest_path = map_macos_workspace_path(&canonical_path);
        let cmd = build_base64_write_command(&guest_path, &req.contents);
        let (parsed, file_io_ms) = self
            .run_command_rpc(
                sandbox_id,
                session.command_endpoint.as_deref(),
                cmd,
                &BTreeMap::new(),
                Some(30_000),
                DiagnosticStep::FileIo,
                SandboxOperation::WriteFile,
                &session.resources,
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
                &session.resources,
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
        let prelim_resources = self
            .session(sandbox_id)
            .map(|s| s.resources)
            .unwrap_or_else(default_namespace_resources);
        let (canonical_path, _) = normalize_workspace_path(path, PROVIDER_ID).map_err(|err| {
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

        let session = self
            .ensure_session(
                sandbox_id,
                WorkloadMode::Command,
                DiagnosticStep::FileIo,
                SandboxOperation::ReadFile,
            )
            .await?;

        let guest_path = map_macos_workspace_path(&canonical_path);
        let cmd = build_base64_read_command(&guest_path);
        let (parsed, file_io_ms) = self
            .run_command_rpc(
                sandbox_id,
                session.command_endpoint.as_deref(),
                cmd,
                &BTreeMap::new(),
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
        let mut resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_namespace_resources);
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
        let lifecycle = parsed.metadata.as_ref().and_then(|m| m.lifecycle.clone());
        let recovered_endpoint = normalize_endpoint(
            parsed
                .extended_metadata
                .as_ref()
                .and_then(|em| em.command_service_endpoint.clone()),
        );
        let final_observed_resources = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get_mut(sandbox_id) {
                existing.partial_resources.merge_from(parsed_partial);
                if let Some(obs) = existing.partial_resources.resolve() {
                    existing.observed_resources = Some(obs.clone());
                    existing.resources = obs;
                } else {
                    existing.resources = resources_spec.clone();
                }
                if existing.command_endpoint.is_none() {
                    existing.command_endpoint = recovered_endpoint;
                }
                existing.observed_resources.clone()
            } else {
                guard.insert(
                    sandbox_id.to_string(),
                    NamespaceSession {
                        mode,
                        command_endpoint: recovered_endpoint,
                        resources: resources_spec.clone(),
                        partial_resources: partial_acc,
                        observed_resources: observed_resources.clone(),
                        guest_env: BTreeMap::new(),
                        created_at: Instant::now(),
                    },
                );
                observed_resources
            }
        };
        if let Some(ref obs) = final_observed_resources {
            resources_spec = obs.clone();
        }
        let active_ms = session
            .as_ref()
            .map(|s| elapsed_ms(s.created_at).max(1))
            .unwrap_or(1);
        let (state, exit_code, failure_code) =
            resolve_namespace_status_and_diagnostics(mode, lifecycle.as_deref(), &parsed);
        let outcome = match failure_code {
            Some(code) => ReceiptOutcome::failure(code, DiagnosticStep::Status),
            None => ReceiptOutcome::success(),
        };
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode,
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
            mode,
            SandboxOperation::Status,
            false,
            &resources_spec,
            active_ms,
            timings,
            outcome,
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let session = self.session(sandbox_id);
        let known_resources = session.as_ref().and_then(|s| s.observed_resources.clone());
        let resources_spec = session
            .map(|s| s.resources)
            .unwrap_or_else(default_namespace_resources);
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
        let mut resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_else(default_namespace_resources);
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

        let mut confirmed_destroyed = false;
        if !response.status().is_success() {
            let code = response.status().as_u16();
            let body = response.bytes().await.unwrap_or_default();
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
            let _ = response.bytes().await;
        }

        // Require positive terminal confirmation (`404` / Connect `not_found` or explicit
        // `DESTROYED`/`STOPPED`/`TERMINATED`) before releasing session state or emitting a success receipt.
        let desc_url = format!("{base_url}{DESCRIBE_INSTANCE_PATH}");
        let max_polls = if confirmed_destroyed {
            0
        } else {
            self.teardown_max_polls.max(1)
        };
        for attempt in 0..max_polls {
            let desc_resp = self
                .http
                .post(&desc_url)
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

            if desc_resp.status() == reqwest::StatusCode::NOT_FOUND {
                let _ = desc_resp.bytes().await;
                confirmed_destroyed = true;
                break;
            }

            if !desc_resp.status().is_success() {
                let code = desc_resp.status().as_u16();
                let body = desc_resp.bytes().await.unwrap_or_default();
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

            let env = desc_resp
                .json::<NamespaceInstanceEnvelope>()
                .await
                .map_err(|_| {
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

            resources_spec = extract_resources_from_envelope(&env, &resources_spec);
            let lifecycle = env.metadata.as_ref().and_then(|m| m.lifecycle.as_deref());
            if is_terminal_destroyed_lifecycle(lifecycle) {
                confirmed_destroyed = true;
                break;
            }

            if attempt + 1 < max_polls {
                tokio::time::sleep(self.teardown_poll_interval).await;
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
    use crate::router::filter_eligible_providers;
    use crate::traits::EnvConfigCredentialSource;
    use crate::types::CapabilityRequirements;
    use serde_json::json;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, header, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_NS_TOKEN: &str = "ns_test_apple_silicon_token_42";

    fn build_test_provider(base_url: String) -> NamespaceProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.namespace.enabled = true;
        cfg.providers.namespace.api_base_url = Some(base_url);
        let env_map =
            BTreeMap::from([("NAMESPACE_API_TOKEN".to_string(), TEST_NS_TOKEN.to_string())]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        NamespaceProvider::with_config(
            creds,
            cfg.providers.namespace,
            PricingCatalog::builtin().ok(),
        )
        .with_teardown_polling(Duration::from_millis(5), 4)
    }

    #[tokio::test]
    async fn namespace_macos_provider_satisfies_macos_capability_gate_and_conformance() {
        let server = MockServer::start().await;
        let stored_b64: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let destroyed_ids: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

        struct CreateResp;
        impl Respond for CreateResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_NS_TOKEN));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(v["shape"]["os"], "macos");
                assert_eq!(v["shape"]["machineArch"], "arm64");
                assert_eq!(v["shape"]["virtualCpu"], 6);
                assert_eq!(v["shape"]["memoryMegabytes"], 14_336);
                // Undocumented top-level fields must never be serialized.
                assert!(v.get("networkIsolated").is_none());
                assert!(v.get("entrypoint").is_none());
                assert!(v.get("env").is_none());
                // Default conformance request uses EgressPolicy::None -> documented BLOCK policy.
                assert_eq!(
                    v["networkPolicy"],
                    json!({
                        "egress": {
                            "mode": "BLOCK",
                            "rules": []
                        }
                    })
                );

                let id = if let Some(apps) = v.get("applications").and_then(|a| a.as_array()) {
                    assert_eq!(apps.len(), 1);
                    assert_eq!(apps[0]["name"], "hourglass-worker");
                    assert_eq!(apps[0]["imageRef"], "macos-sequoia-xcode:latest");
                    assert_eq!(apps[0]["command"], "/bin/sh");
                    assert_eq!(apps[0]["args"], json!(["-c", "sleep 30"]));
                    assert_eq!(
                        apps[0]["environment"]["WORKER_SESSION_TOKEN"],
                        DEFAULT_CANARY_SECRET
                    );
                    assert!(apps[0]["environment"].get("NAMESPACE_API_TOKEN").is_none());
                    "nsc_macos_worker_01"
                } else {
                    "nsc_macos_cmd_01"
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "instanceId": id, "status": "READY" }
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
                if cmd.contains("printf '%s' ") && cmd.contains("base64") {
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

        struct DescribeResp(Arc<Mutex<HashSet<String>>>);
        impl Respond for DescribeResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = v["instanceId"].as_str().unwrap_or("nsc_macos_cmd_01");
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
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(DescribeResp(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(SUSPEND_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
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
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(DestroyResp(Arc::clone(&destroyed_ids)))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());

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
            assert_eq!(r.resources.vcpu, 6.0);
            assert_eq!(r.resources.memory_mb, 14_336);
            assert!(r.cost.catalog_estimated_cost_usd > 0.0);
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
        for r in &worker_rcpts {
            assert_eq!(r.resources.vcpu, 6.0);
            assert_eq!(r.resources.memory_mb, 14_336);
            assert!(r.cost.catalog_estimated_cost_usd > 0.0);
        }
    }

    #[tokio::test]
    async fn namespace_create_enforces_egress_policy_worker_applications_and_provisioned_shape_costs(
    ) {
        let server = MockServer::start().await;
        let captured_creates: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let seq = Arc::new(AtomicUsize::new(0));

        struct CaptureCreate(Arc<Mutex<Vec<serde_json::Value>>>, Arc<AtomicUsize>);
        impl Respond for CaptureCreate {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let raw = String::from_utf8_lossy(&req.body);
                assert!(!raw.contains(TEST_NS_TOKEN));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                self.0.lock().unwrap().push(v);
                let idx = self.1.fetch_add(1, Ordering::SeqCst) + 1;
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "instanceId": format!("nsc_shape_{idx}"),
                        "status": "READY"
                    }
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(CaptureCreate(
                Arc::clone(&captured_creates),
                Arc::clone(&seq),
            ))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());

        // 1. Default 1 vCPU / 512 MiB Command request with EgressPolicy::None:
        //    - Serializes networkPolicy.egress.mode == "BLOCK"
        //    - Receipts reflect provisioned 6.0 vCPU / 14,336 MiB shape and 6x catalog cost.
        let default_req = CreateSandboxRequest::command("macos-sequoia-xcode:latest");
        assert_eq!(default_req.resources.vcpu, 1.0);
        assert_eq!(default_req.resources.memory_mb, 512);
        let created_none = provider
            .create(&default_req)
            .await
            .expect("create egress=none");
        assert_eq!(created_none.receipt.resources.vcpu, 6.0);
        assert_eq!(created_none.receipt.resources.memory_mb, 14_336);
        let prov_ms = created_none.receipt.timings.provision_ms.unwrap();
        let expected_cost = 6.0 * (prov_ms as f64 / 1000.0) * 0.00025;
        assert!(
            (created_none.receipt.cost.catalog_estimated_cost_usd - expected_cost).abs() < 1e-12,
            "expected {expected_cost}, got {}",
            created_none.receipt.cost.catalog_estimated_cost_usd
        );

        // 2. Worker request with EgressPolicy::Full, custom OCI image, multi-arg entrypoint, and guest env:
        //    - Omits networkPolicy when EgressPolicy::Full
        //    - Serializes applications[0] with imageRef, command, args, and environment.
        let mut worker_req = CreateSandboxRequest::worker(
            "nscr.io/acme/macos-runner:sha256-deadbeef",
            vec![
                "./macos-worker".to_string(),
                "--queue".to_string(),
                "ios-builds".to_string(),
            ],
        );
        worker_req.egress = EgressPolicy::Full;
        worker_req
            .env
            .insert("RUNNER_QUEUE_SECRET", "guest_secret_val_99");
        let created_worker = provider
            .spawn_worker(&worker_req)
            .await
            .expect("spawn_worker egress=full");
        assert_no_canary_leak(
            &created_worker,
            "guest_secret_val_99",
            "worker create envelope",
        );
        assert_eq!(created_worker.receipt.resources.vcpu, 6.0);
        assert_eq!(created_worker.receipt.resources.memory_mb, 14_336);

        let payloads = captured_creates.lock().unwrap().clone();
        assert_eq!(payloads.len(), 2);

        // Verify payload #1 (Command, EgressPolicy::None)
        assert!(payloads[0].get("networkIsolated").is_none());
        assert!(payloads[0].get("applications").is_none());
        assert_eq!(
            payloads[0]["networkPolicy"],
            json!({
                "egress": {
                    "mode": "BLOCK",
                    "rules": []
                }
            })
        );

        // Verify payload #2 (Worker, EgressPolicy::Full)
        assert!(payloads[1].get("networkIsolated").is_none());
        assert!(payloads[1].get("networkPolicy").is_none());
        assert!(payloads[1].get("entrypoint").is_none());
        assert!(payloads[1].get("env").is_none());
        assert_eq!(
            payloads[1]["applications"],
            json!([{
                "name": "hourglass-worker",
                "imageRef": "nscr.io/acme/macos-runner:sha256-deadbeef",
                "command": "./macos-worker",
                "args": ["--queue", "ios-builds"],
                "environment": {
                    "RUNNER_QUEUE_SECRET": "guest_secret_val_99"
                }
            }])
        );

        // 3. Worker request with empty entrypoint fails fast before RPC.
        let empty_worker = CreateSandboxRequest::worker("nscr.io/acme/macos-runner:latest", vec![]);
        let err = provider
            .spawn_worker(&empty_worker)
            .await
            .expect_err("empty worker entrypoint must fail");
        assert_eq!(err.failure_code(), FailureCode::WorkerEntrypointFailed);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::WorkerBoot);
    }

    #[tokio::test]
    async fn namespace_destroy_requires_terminal_confirmation_and_preserves_session_for_retry() {
        let server = MockServer::start().await;

        #[derive(Clone, Copy)]
        enum DescribeBehavior {
            StuckDestroyingAndRunning,
            Http500,
            DestroyingThenDestroyed,
            Http404,
        }

        let mode_state: Arc<Mutex<DescribeBehavior>> =
            Arc::new(Mutex::new(DescribeBehavior::StuckDestroyingAndRunning));
        let poll_counter = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": { "instanceId": "nsc_teardown_01", "status": "READY" }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(DESTROY_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        struct StatefulDescribe(Arc<Mutex<DescribeBehavior>>, Arc<AtomicUsize>);
        impl Respond for StatefulDescribe {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let behavior = *self.0.lock().unwrap();
                let n = self.1.fetch_add(1, Ordering::SeqCst);
                match behavior {
                    DescribeBehavior::StuckDestroyingAndRunning => {
                        let st = if n.is_multiple_of(2) {
                            "DESTROYING"
                        } else {
                            "RUNNING"
                        };
                        ResponseTemplate::new(200).set_body_json(json!({
                            "metadata": { "instanceId": "nsc_teardown_01", "status": st }
                        }))
                    }
                    DescribeBehavior::Http500 => ResponseTemplate::new(500)
                        .set_body_string(format!("internal upstream error token={TEST_NS_TOKEN}")),
                    DescribeBehavior::DestroyingThenDestroyed => {
                        let st = if n == 0 { "DESTROYING" } else { "DESTROYED" };
                        ResponseTemplate::new(200).set_body_json(json!({
                            "metadata": { "instanceId": "nsc_teardown_01", "status": st }
                        }))
                    }
                    DescribeBehavior::Http404 => ResponseTemplate::new(404).set_body_json(json!({
                        "code": "not_found",
                        "message": "instance not found"
                    })),
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(StatefulDescribe(
                Arc::clone(&mode_state),
                Arc::clone(&poll_counter),
            ))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("macos-sequoia-xcode:latest"))
            .await
            .expect("create");
        let id = created.data.sandbox_id;
        assert!(provider.session(&id).is_some());

        // Attempt 1: Instance stays in DESTROYING / RUNNING across all 4 polls -> ProvisionTimeout, session preserved!
        let timeout_err = provider
            .destroy(&id)
            .await
            .expect_err("destroy must fail when instance never reaches terminal state");
        assert_eq!(timeout_err.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(timeout_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert!(!timeout_err.receipt().expect("failure receipt").outcome.ok);
        assert!(
            provider.session(&id).is_some(),
            "session handle must remain registered after poll exhaustion"
        );

        // Attempt 2: DescribeInstance returns 500 -> Provider5xx, scrubbed error, session preserved!
        *mode_state.lock().unwrap() = DescribeBehavior::Http500;
        let err_500 = provider
            .destroy(&id)
            .await
            .expect_err("destroy must fail on DescribeInstance 500");
        assert_eq!(err_500.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err_500.diagnostic_step(), DiagnosticStep::Teardown);
        assert_error_no_canary_leak(&err_500, TEST_NS_TOKEN, "teardown 500 scrubbing");
        assert!(
            provider.session(&id).is_some(),
            "session handle must remain registered after DescribeInstance 500"
        );

        // Attempt 3: Retry succeeds once DescribeInstance transitions DESTROYING -> DESTROYED.
        poll_counter.store(0, Ordering::SeqCst);
        *mode_state.lock().unwrap() = DescribeBehavior::DestroyingThenDestroyed;
        let destroyed = provider
            .destroy(&id)
            .await
            .expect("retry succeeds once DESTROYED");
        assert!(destroyed.receipt.outcome.ok);
        assert_eq!(destroyed.receipt.resources.vcpu, 6.0);
        assert!(provider.session(&id).is_none());

        // Verify HTTP 404 on DescribeInstance also confirms terminal deletion cleanly.
        let created_404 = provider
            .create(&CreateSandboxRequest::command("macos-sequoia-xcode:latest"))
            .await
            .expect("create second");
        *mode_state.lock().unwrap() = DescribeBehavior::Http404;
        provider
            .destroy(&created_404.data.sandbox_id)
            .await
            .expect("404 confirms terminal deletion");
        assert!(provider.session(&created_404.data.sandbox_id).is_none());
    }

    #[tokio::test]
    async fn namespace_exposes_unified_workspace_across_write_file_read_file_and_exec() {
        type RecordedCmdLog = Arc<Mutex<Vec<(String, BTreeMap<String, String>)>>>;

        let server = MockServer::start().await;
        let guest_fs: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let recorded_cmds: RecordedCmdLog = Arc::new(Mutex::new(Vec::new()));

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": { "instanceId": "nsc_ws_01", "status": "READY" }
            })))
            .mount(&server)
            .await;

        struct WorkspaceCmdMock {
            fs: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            cmds: RecordedCmdLog,
        }
        impl Respond for WorkspaceCmdMock {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd = v["command"]["command"][2]
                    .as_str()
                    .expect("shell command string")
                    .to_string();
                let env_map: BTreeMap<String, String> = v["command"]
                    .get("env")
                    .cloned()
                    .and_then(|e| serde_json::from_value(e).ok())
                    .unwrap_or_default();
                self.cmds
                    .lock()
                    .unwrap()
                    .push((cmd.clone(), env_map.clone()));

                // 1. write_file command
                if cmd.contains("printf '%s' ") && cmd.contains("base64") {
                    let b64_part = cmd
                        .split("printf '%s' ")
                        .nth(1)
                        .unwrap()
                        .split(" |")
                        .next()
                        .unwrap()
                        .trim_matches('\'');
                    let dest_path = cmd.rsplit(" > ").next().unwrap().trim_matches('\'');
                    let bytes = BASE64_STANDARD.decode(b64_part.as_bytes()).unwrap();
                    self.fs.lock().unwrap().insert(dest_path.to_string(), bytes);
                    return ResponseTemplate::new(200)
                        .set_body_json(json!({ "exitStatus": { "code": 0 }, "stdout": "" }));
                }

                // 2. read_file command
                if cmd.starts_with("test -f ") {
                    let src_path = cmd
                        .strip_prefix("test -f ")
                        .unwrap()
                        .split(" && ")
                        .next()
                        .unwrap()
                        .trim_matches('\'');
                    if let Some(bytes) = self.fs.lock().unwrap().get(src_path) {
                        let b64_txt = BASE64_STANDARD.encode(bytes);
                        return ResponseTemplate::new(200).set_body_json(json!({
                            "exitStatus": { "code": 0 },
                            "stdout": BASE64_STANDARD.encode(b64_txt.as_bytes())
                        }));
                    }
                    return ResponseTemplate::new(200)
                        .set_body_json(json!({ "exitStatus": { "code": 1 }, "stdout": "" }));
                }

                // 3. exec command: parse `mkdir -p /private/tmp/hourglass-workspace && cd <cwd> && <inner>`
                let after_mkdir = cmd
                    .strip_prefix("mkdir -p /private/tmp/hourglass-workspace && cd ")
                    .expect("exec must create and cd into mapped macOS workspace");
                let (cwd_token, rest_cmd) = after_mkdir.split_once(" && ").unwrap();
                let cwd = cwd_token.trim_matches('\'');

                let target_file = if rest_cmd == "cat input.txt" {
                    format!("{cwd}/input.txt")
                } else if rest_cmd.contains("/private/tmp/hourglass-workspace/input.txt") {
                    "/private/tmp/hourglass-workspace/input.txt".to_string()
                } else {
                    String::new()
                };

                if let Some(bytes) = self.fs.lock().unwrap().get(&target_file) {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 0 },
                        "stdout": BASE64_STANDARD.encode(bytes)
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitStatus": { "code": 1 },
                        "stderr": BASE64_STANDARD.encode(b"No such file")
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(WorkspaceCmdMock {
                fs: Arc::clone(&guest_fs),
                cmds: Arc::clone(&recorded_cmds),
            })
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("macos-sequoia-xcode:latest"))
            .await
            .unwrap();
        let id = created.data.sandbox_id;

        provider
            .write_file(
                &id,
                &FileWriteRequest {
                    path: "/workspace/input.txt".to_string(),
                    contents: b"hello-unified-workspace".to_vec(),
                },
            )
            .await
            .expect("write_file");

        // Exec #1: explicit `cwd = Some("/workspace")` reading relative `input.txt`
        let mut exec_cwd = ExecRequest::new(["cat", "input.txt"]);
        exec_cwd.cwd = Some("/workspace".to_string());
        let out_cwd = provider
            .exec(&id, &exec_cwd)
            .await
            .expect("exec in /workspace");
        assert_eq!(out_cwd.data.exit_code, 0);
        assert_eq!(out_cwd.data.stdout, b"hello-unified-workspace");

        // Exec #2: default `cwd = None` and explicit `/workspace/input.txt` inside shell script
        let exec_abs = ExecRequest::new([
            "/bin/sh",
            "-c",
            "cat /workspace/input.txt && test /Users/runner/workspace != /workspaces/other",
        ]);
        let out_abs = provider
            .exec(&id, &exec_abs)
            .await
            .expect("exec reading /workspace/input.txt");
        assert_eq!(out_abs.data.exit_code, 0);
        assert_eq!(out_abs.data.stdout, b"hello-unified-workspace");

        let cmds = recorded_cmds.lock().unwrap().clone();
        assert_eq!(
            cmds[1].1.get("HOURGLASS_WORKSPACE").map(String::as_str),
            Some("/private/tmp/hourglass-workspace")
        );
        // Verify standalone `/workspace/input.txt` was rewritten while `/Users/runner/workspace` and `/workspaces/other` stayed intact.
        assert!(cmds[2]
            .0
            .contains("/private/tmp/hourglass-workspace/input.txt"));
        assert!(cmds[2].0.contains("/Users/runner/workspace"));
        assert!(cmds[2].0.contains("/workspaces/other"));

        let read_back = provider
            .read_file(&id, "/workspace/input.txt")
            .await
            .expect("read_file");
        assert_eq!(read_back.data.contents, b"hello-unified-workspace");
    }

    #[tokio::test]
    async fn namespace_recovers_command_endpoint_and_shape_on_session_cache_miss() {
        let control_server = MockServer::start().await;
        let command_server = MockServer::start().await;
        let cmd_url = command_server.uri();

        Mock::given(method("POST"))
            .and(path(CREATE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_split_endpoint_01",
                    "status": "READY",
                    "shape": { "virtualCpu": 8, "memoryMegabytes": 16_384 }
                },
                "extendedMetadata": {
                    "commandServiceEndpoint": cmd_url
                }
            })))
            .mount(&control_server)
            .await;

        let cmd_url_for_describe = command_server.uri();
        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {
                    "instanceId": "nsc_split_endpoint_01",
                    "status": "READY",
                    "shape": { "virtualCpu": 8, "memoryMegabytes": 16_384 }
                },
                "extendedMetadata": {
                    "commandServiceEndpoint": cmd_url_for_describe
                }
            })))
            .expect(1)
            .mount(&control_server)
            .await;

        Mock::given(method("POST"))
            .and(path(RUN_COMMAND_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exitStatus": { "code": 0 },
                "stdout": BASE64_STANDARD.encode(b"from-dedicated-cmd-endpoint")
            })))
            .expect(1)
            .mount(&command_server)
            .await;

        // Provider #1 creates the instance.
        let provider_create = build_test_provider(control_server.uri());
        let created = provider_create
            .create(&CreateSandboxRequest::command("macos-sequoia-xcode:latest"))
            .await
            .expect("create on control_server");
        assert_eq!(created.receipt.resources.vcpu, 8.0);
        assert_eq!(created.receipt.resources.memory_mb, 16_384);

        // Provider #2 (fresh process / empty session cache!) recovers commandServiceEndpoint via DescribeInstance
        // and dispatches RunCommandSync to `command_server` (not `control_server`).
        let provider_exec = build_test_provider(control_server.uri());
        assert!(provider_exec.session(&created.data.sandbox_id).is_none());
        let exec_out = provider_exec
            .exec(
                &created.data.sandbox_id,
                &ExecRequest::new(["echo", "recovered"]),
            )
            .await
            .expect("exec on fresh NamespaceProvider");
        assert_eq!(exec_out.data.stdout, b"from-dedicated-cmd-endpoint");
        assert_eq!(exec_out.receipt.resources.vcpu, 8.0);
        assert_eq!(exec_out.receipt.resources.memory_mb, 16_384);
    }

    #[tokio::test]
    async fn namespace_preserves_sub_floor_observed_shape_for_complete_and_split_partial_polls() {
        let server = MockServer::start().await;
        let split_shape: Arc<Mutex<serde_json::Value>> =
            Arc::new(Mutex::new(json!({ "virtualCpu": 4 })));

        struct SplitDescribeResponder(Arc<Mutex<serde_json::Value>>);
        impl Respond for SplitDescribeResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                if body["instanceId"] == "nsc_cold_sub_floor" {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": {
                            "instanceId": "nsc_cold_sub_floor",
                            "status": "READY",
                            "shape": { "virtualCpu": 2, "memoryMegabytes": 8_192 }
                        }
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": {
                            "instanceId": "nsc_split_sub_floor",
                            "status": "READY",
                            "shape": self.0.lock().unwrap().clone()
                        }
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path(DESCRIBE_INSTANCE_PATH))
            .and(bearer_token(TEST_NS_TOKEN))
            .respond_with(SplitDescribeResponder(Arc::clone(&split_shape)))
            .mount(&server)
            .await;

        let provider = build_test_provider(server.uri());

        // 1. Complete sub-floor observation (`2 vCPU / 8,192 MiB`) on cold attachment is reported
        //    verbatim without clamping up to the `6 vCPU / 14,336 MiB` outbound provisioning floor.
        let cold_full = provider
            .status("nsc_cold_sub_floor")
            .await
            .expect("cold full sub-floor status");
        assert_eq!(
            cold_full.data.resources,
            Some(ResourceSpec::new(2.0, 8_192))
        );
        assert_eq!(cold_full.receipt.resources.vcpu, 2.0);
        assert_eq!(cold_full.receipt.resources.memory_mb, 8_192);

        // 2. Split partial sub-floor observations (`virtualCpu: 4` then `memoryMegabytes: 8_192`)
        //    stay `None` until both dimensions arrive, then resolve to exact `4.0 vCPU / 8,192 MiB`.
        let split_1 = provider
            .status("nsc_split_sub_floor")
            .await
            .expect("split poll 1");
        assert_eq!(split_1.data.resources, None);

        *split_shape.lock().unwrap() = json!({ "memoryMegabytes": 8_192 });
        let split_2 = provider
            .status("nsc_split_sub_floor")
            .await
            .expect("split poll 2");
        assert_eq!(split_2.data.resources, Some(ResourceSpec::new(4.0, 8_192)));
        assert_eq!(split_2.receipt.resources.vcpu, 4.0);
        assert_eq!(split_2.receipt.resources.memory_mb, 8_192);
    }
}
