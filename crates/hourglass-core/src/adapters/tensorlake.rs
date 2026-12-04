//! Tensorlake microVM sandbox adapter (`https://api.tensorlake.ai` + `sandbox.tensorlake.ai` proxy).
//!
//! Implements [`SandboxProvider`] for Tensorlake Firecracker / Cloud Hypervisor microVMs
//! (`Command` mode, `OsEnvironment::Linux`, `IsolationTier::MicroVm`, `BillingModel::ActiveCpu`,
//! `warm_pool_supported = true`, `snapshot_pause_supported = true`):
//! - Control-plane requests (`POST /sandboxes`, `GET /sandboxes/{id}`, `DELETE /sandboxes/{id}`)
//!   authenticate with `Authorization: Bearer <TENSORLAKE_API_KEY>`.
//! - Runtime requests (`POST /api/v1/processes`, `PUT /api/v1/files`, `GET /api/v1/files`) target
//!   `https://{id}.{sandbox_domain}` (or explicit session URL / override).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::adapters::common::{
    build_provider_receipt_with_gpu_duration_us, elapsed_ms, format_colon_gpu_spec,
    is_valid_sandbox_id, map_reqwest_transport_error, map_upstream_http_status,
    normalize_workspace_path, percent_encode_component, require_valid_sandbox_id,
    resolve_provider_gpu_allocation, validate_exec_argv, GpuRuntimeCursor,
};
use crate::config::{PricingCatalog, TensorlakeProviderConfig};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{
    CredentialSource, GpuRuntimeStateSnapshot, ProviderCredentials, RequestAuthContext,
    SandboxProvider,
};
use crate::types::{
    resolve_requested_gpu, BillingModel, CapabilityDescriptor, CreateSandboxRequest,
    EgressCapability, EgressPolicy, ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest,
    IsolationTier, OsEnvironment, OutcomeEnvelope, Receipt, ReceiptOutcome, ReceiptTimings,
    ResourceSpec, SandboxHandle, SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Tensorlake Sandboxes.
pub const PROVIDER_ID: &str = "tensorlake";

const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone)]
struct TensorlakeSession {
    proxy_url: String,
    resources: ResourceSpec,
    resources_known: bool,
    created_at: Instant,
}

/// Tensorlake [`SandboxProvider`] implementation (`Linux`, `MicroVm`, `ActiveCpu`).
pub struct TensorlakeProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: TensorlakeProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    proxy_url_override: Option<String>,
    default_exec_timeout: Duration,
    process_poll_interval: Duration,
    sessions: RwLock<HashMap<String, TensorlakeSession>>,
    seeded_fallbacks: RwLock<HashMap<String, ResourceSpec>>,
    gpu_cursors: RwLock<HashMap<String, GpuRuntimeCursor>>,
}

impl std::fmt::Debug for TensorlakeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TensorlakeProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("sandbox_domain", &self.config.sandbox_domain)
            .finish()
    }
}

impl TensorlakeProvider {
    /// Returns the static capability posture for Tensorlake Sandboxes.
    ///
    /// CPU-only sandboxes run on Firecracker/Cloud Hypervisor (`IsolationTier::MicroVm`), while
    /// GPU sandboxes execute under gVisor (`IsolationTier::GVisor`); [`Self::supports_request`]
    /// and [`Self::create`] enforce that `min_isolation_tier` cannot exceed `GVisor` when a GPU
    /// is requested.
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![
                EgressCapability::None,
                EgressCapability::Allowlist,
                EgressCapability::Full,
            ],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: false,
            gpu_models: vec![
                "T4".to_string(),
                "L4".to_string(),
                "A10G".to_string(),
                "L40S".to_string(),
                "A100-40GB".to_string(),
                "A100-80GB".to_string(),
                "H100".to_string(),
            ],
            max_gpus: 8,
        }
    }

    /// Creates a [`TensorlakeProvider`] with default configuration and built-in [`PricingCatalog`].
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            TensorlakeProviderConfig {
                enabled: true,
                ..TensorlakeProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`TensorlakeProvider`] with explicit [`TensorlakeProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: TensorlakeProviderConfig,
        pricing_catalog: Option<PricingCatalog>,
    ) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            credentials,
            http: reqwest::Client::new(),
            config,
            pricing_catalog,
            proxy_url_override: None,
            default_exec_timeout: DEFAULT_EXEC_TIMEOUT,
            process_poll_interval: DEFAULT_PROCESS_POLL_INTERVAL,
            sessions: RwLock::new(HashMap::new()),
            seeded_fallbacks: RwLock::new(HashMap::new()),
            gpu_cursors: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Overrides the per-sandbox runtime proxy URL (used in deterministic `wiremock` tests).
    pub fn with_proxy_url_override(mut self, url: impl Into<String>) -> Self {
        let clean = url.into().trim().trim_end_matches('/').to_string();
        self.proxy_url_override = (!clean.is_empty()).then_some(clean);
        self
    }

    /// Overrides the default `exec` deadline and `/api/v1/processes/{pid}` status poll interval.
    pub fn with_exec_timing(mut self, default_timeout: Duration, poll_interval: Duration) -> Self {
        self.default_exec_timeout = default_timeout;
        self.process_poll_interval = poll_interval;
        self
    }

    fn resolve_creds(
        &self,
        sandbox_id: Option<String>,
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
                    WorkloadMode::Command,
                    operation,
                    resources_spec,
                )
            })?;

        match creds {
            ProviderCredentials::Tensorlake {
                api_key,
                api_base_url,
                sandbox_domain,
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
                let domain = self
                    .config
                    .sandbox_domain
                    .as_deref()
                    .unwrap_or(&sandbox_domain)
                    .trim()
                    .to_string();
                if key.is_empty() || base.is_empty() || domain.is_empty() {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::AuthFailed,
                        DiagnosticStep::Auth,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        sandbox_id,
                        WorkloadMode::Command,
                        operation,
                        resources_spec,
                    ));
                }
                Ok((key, base, domain))
            }
            _ => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::AuthFailed,
                    DiagnosticStep::Auth,
                );
                Err(self.attach_failure_receipt(
                    err,
                    sandbox_id,
                    WorkloadMode::Command,
                    operation,
                    resources_spec,
                ))
            }
        }
    }

    fn session(&self, sandbox_id: &str) -> Option<TensorlakeSession> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    fn known_or_seeded_resources(&self, sandbox_id: &str) -> (ResourceSpec, bool) {
        if let Some(s) = self.session(sandbox_id) {
            return (s.resources, s.resources_known);
        }
        if let Some(seeded) = self
            .seeded_fallbacks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
        {
            return (seeded, true);
        }
        (ResourceSpec::default(), false)
    }

    /// Returns the number of currently tracked sandbox sessions in memory.
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_proxy_url(
        &self,
        sandbox_id: &str,
        session: Option<TensorlakeSession>,
        step: DiagnosticStep,
        operation: SandboxOperation,
        api_key: &str,
        api_base: &str,
        sandbox_domain: &str,
    ) -> Result<String, HourglassError> {
        if let Some(s) = session {
            return Ok(s.proxy_url);
        }
        if let Some(override_url) = &self.proxy_url_override {
            return Ok(override_url.clone());
        }

        let (fallback_resources, resources_known) = self.known_or_seeded_resources(sandbox_id);
        let url = format!("{api_base}/sandboxes/{sandbox_id}");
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
                    WorkloadMode::Command,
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
                WorkloadMode::Command,
                operation,
                &fallback_resources,
            ));
        }

        let parsed: TensorlakeSandboxResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(PROVIDER_ID, FailureCode::Provider5xx, step);
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                operation,
                &fallback_resources,
            )
        })?;

        let proxy_url = parsed
            .url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| format!("https://{sandbox_id}.{sandbox_domain}"));

        let recovered = TensorlakeSession {
            proxy_url,
            resources: fallback_resources,
            resources_known,
            created_at: Instant::now(),
        };

        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .entry(sandbox_id.to_string())
            .or_insert_with(|| recovered.clone());
        Ok(entry.proxy_url.clone())
    }

    fn current_gpu_generation(&self, sandbox_id: &str) -> Option<u64> {
        self.gpu_cursors
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .map(|c| c.generation())
    }

    fn settle_gpu_operation_us(
        &self,
        sandbox_id: &str,
        expected_generation: Option<u64>,
        reported_op_ms: u64,
    ) -> u64 {
        let now = Instant::now();
        self.gpu_cursors
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(sandbox_id.to_string())
            .or_insert_with(GpuRuntimeCursor::seeded)
            .settle_operation_us(expected_generation, reported_op_ms, false, now)
    }

    fn settle_gpu_status_us(
        &self,
        sandbox_id: &str,
        expected_generation: Option<u64>,
        state: SandboxState,
        active_duration_ms: Option<u64>,
    ) -> u64 {
        let now = Instant::now();
        let is_terminal = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        let stop_ms = is_terminal.then_some(active_duration_ms).flatten();
        let mut guard = self.gpu_cursors.write().unwrap_or_else(|e| e.into_inner());
        if let Some(cursor) = guard.get_mut(sandbox_id) {
            cursor.settle_status_us(expected_generation, state, stop_ms, now)
        } else if expected_generation.is_none() {
            guard.insert(
                sandbox_id.to_string(),
                GpuRuntimeCursor::from_provisioned(state, 0, now),
            );
            0
        } else {
            0
        }
    }

    fn settle_gpu_teardown_us(&self, sandbox_id: &str, teardown_ms: u64) -> u64 {
        const MAX_TOMBSTONES: usize = 4_096;
        let now = Instant::now();
        let mut guard = self.gpu_cursors.write().unwrap_or_else(|e| e.into_inner());
        let delta = if let Some(cursor) = guard.get_mut(sandbox_id) {
            cursor.settle_teardown_us(teardown_ms, None, now)
        } else {
            let mut closed = GpuRuntimeCursor::seeded();
            let _ = closed.settle_teardown_us(teardown_ms, None, now);
            guard.insert(sandbox_id.to_string(), closed);
            teardown_ms.saturating_mul(1_000)
        };
        if guard.len() > MAX_TOMBSTONES {
            if let Some(dead_key) = guard
                .iter()
                .find(|(k, v)| v.is_destroyed() && k.as_str() != sandbox_id)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&dead_key);
            }
        }
        delta
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        active_cpu_ms: u64,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        self.make_receipt_with_gpu_us(
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            active_cpu_ms,
            active_cpu_ms.saturating_mul(1_000),
            timings,
            outcome,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt_with_gpu_us(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        active_cpu_ms: u64,
        gpu_us: u64,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        build_provider_receipt_with_gpu_duration_us(
            PROVIDER_ID,
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            active_cpu_ms,
            gpu_us,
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
struct TensorlakeCreateRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<&'a str>,
    cpus: f64,
    memory_mb: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu: Option<&'a str>,
    timeout_secs: u64,
    network: TensorlakeNetworkSpec<'a>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
struct TensorlakeNetworkSpec<'a> {
    allow_internet_access: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_out: Option<&'a [String]>,
}

#[derive(Deserialize)]
struct TensorlakeSandboxResponse {
    #[serde(alias = "sandbox_id")]
    id: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, alias = "sandbox_url")]
    url: Option<String>,
    #[serde(default)]
    active_duration_ms: Option<u64>,
}

#[derive(Serialize)]
struct TensorlakeProcessRequest<'a> {
    command: &'a str,
    args: &'a [String],
    stdout_mode: &'static str,
    stderr_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    working_dir: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
struct TensorlakeProcessResponse {
    #[serde(default)]
    pid: Option<u64>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
}

#[derive(Deserialize)]
struct TensorlakeFollowEvent {
    #[serde(default)]
    line: Option<String>,
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    exit_code: Option<i32>,
}

fn map_tensorlake_state(raw: Option<&str>) -> SandboxState {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("running") | Some("ready") | None => SandboxState::Running,
        Some("pending") | Some("starting") => SandboxState::Pending,
        Some("stopping") => SandboxState::Draining,
        Some("terminated") | Some("stopped") | Some("suspended") => SandboxState::Stopped,
        _ => SandboxState::Failed,
    }
}

#[async_trait]
impl SandboxProvider for TensorlakeProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    fn supports_request(&self, req: &CreateSandboxRequest) -> bool {
        let requested_gpu = match resolve_requested_gpu(req) {
            Ok(gpu) => gpu,
            Err(_) => return false,
        };
        if let Some(ref gpu) = requested_gpu {
            if req
                .capabilities
                .min_isolation_tier
                .is_some_and(|min_tier| min_tier > IsolationTier::GVisor)
            {
                return false;
            }
            if !self.capabilities.satisfies_gpu(gpu) {
                return false;
            }
        }
        true
    }

    fn seed_known_sandbox(
        &self,
        sandbox_id: &str,
        _mode: WorkloadMode,
        resources: &ResourceSpec,
    ) -> bool {
        if !is_valid_sandbox_id(sandbox_id) {
            return false;
        }
        self.seeded_fallbacks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sandbox_id.to_string(), resources.clone());
        self.gpu_cursors
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(sandbox_id.to_string())
            .or_insert_with(GpuRuntimeCursor::seeded);
        true
    }

    fn seed_gpu_runtime_state(&self, sandbox_id: &str, state: GpuRuntimeStateSnapshot) {
        self.gpu_cursors
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                sandbox_id.to_string(),
                GpuRuntimeCursor::from_snapshot(state, Instant::now()),
            );
    }

    fn current_gpu_runtime_state(&self, sandbox_id: &str) -> Option<GpuRuntimeStateSnapshot> {
        self.gpu_cursors
            .read()
            .ok()?
            .get(sandbox_id)
            .map(|c| c.snapshot())
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        if !self.capabilities.supports_mode(req.mode) {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: req.mode,
            });
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                SandboxOperation::SpawnWorker,
                &req.resources,
            ));
        }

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
                WorkloadMode::Command,
                SandboxOperation::Create,
                &req.resources,
            ));
        }

        let allocated_gpu = resolve_provider_gpu_allocation(
            &self.capabilities,
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            req,
            SandboxOperation::Create,
            None,
        )?;
        let mut provisional_resources = req.resources.clone();
        provisional_resources.gpu = allocated_gpu.clone();

        if allocated_gpu.is_some()
            && req
                .capabilities
                .min_isolation_tier
                .is_some_and(|min_tier| min_tier > IsolationTier::GVisor)
        {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                WorkloadMode::Command,
                SandboxOperation::Create,
                &provisional_resources,
            ));
        }

        let (api_key, api_base, sandbox_domain) =
            self.resolve_creds(None, SandboxOperation::Create, &provisional_resources)?;

        let (allow_internet_access, allow_out) = match &req.egress {
            EgressPolicy::None => (false, None),
            EgressPolicy::Full => (true, None),
            EgressPolicy::Allowlist(list) => (true, Some(list.as_slice())),
        };
        let trimmed_img = req.image.trim();
        let image = (!trimmed_img.is_empty()).then_some(trimmed_img);
        let gpu_wire = allocated_gpu.as_ref().and_then(format_colon_gpu_spec);

        let payload = TensorlakeCreateRequest {
            image,
            cpus: req.resources.vcpu.max(1.0),
            memory_mb: req.resources.memory_mb.max(1024),
            gpu: gpu_wire.as_deref(),
            timeout_secs: req.ttl_secs.max(1),
            network: TensorlakeNetworkSpec {
                allow_internet_access,
                allow_out,
            },
            env: req.env.expose_for_guest_injection(),
        };

        let allocated_resources = ResourceSpec {
            vcpu: payload.cpus,
            memory_mb: payload.memory_mb,
            disk_mb: None,
            gpu: allocated_gpu,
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
                self.attach_failure_receipt(
                    hg_err,
                    None,
                    WorkloadMode::Command,
                    SandboxOperation::Create,
                    &allocated_resources,
                )
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err =
                map_upstream_http_status(PROVIDER_ID, code, None, DiagnosticStep::Provision);
            return Err(self.attach_failure_receipt(
                hg_err,
                None,
                WorkloadMode::Command,
                SandboxOperation::Create,
                &allocated_resources,
            ));
        }

        let created: TensorlakeSandboxResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(
                err,
                None,
                WorkloadMode::Command,
                SandboxOperation::Create,
                &allocated_resources,
            )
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
                WorkloadMode::Command,
                SandboxOperation::Create,
                &allocated_resources,
            ));
        }

        let proxy_url = self
            .proxy_url_override
            .clone()
            .or_else(|| {
                created
                    .url
                    .as_deref()
                    .map(|u| u.trim().trim_end_matches('/').to_string())
                    .filter(|u| !u.is_empty())
            })
            .unwrap_or_else(|| format!("https://{}.{sandbox_domain}", created.id));

        let now = Instant::now();
        let state = map_tensorlake_state(created.status.as_deref());
        let provision_ms = elapsed_ms(started).max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                created.id.clone(),
                TensorlakeSession {
                    proxy_url,
                    resources: allocated_resources.clone(),
                    resources_known: true,
                    created_at: now,
                },
            );
        self.gpu_cursors
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                created.id.clone(),
                GpuRuntimeCursor::from_provisioned(state, req.ttl_secs.max(1), now),
            );

        let handle = SandboxHandle {
            sandbox_id: created.id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Command,
            state,
            provider_instance_id: Some(created.id.clone()),
        };
        let timings = ReceiptTimings {
            provision_ms: Some(provision_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(created.id),
            WorkloadMode::Command,
            SandboxOperation::Create,
            true,
            &allocated_resources,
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
        let (resources_spec, _) = self.known_or_seeded_resources(sandbox_id);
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

        if req.timeout_ms == Some(0) {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::ExecTimeout,
                DiagnosticStep::Exec,
            );
            let timings = ReceiptTimings {
                exec_ms: Some(0),
                ..ReceiptTimings::default()
            };
            let rcpt = self.make_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                &resources_spec,
                0,
                timings,
                err.to_receipt_outcome(),
            );
            return Err(err.with_receipt(rcpt));
        }

        let (api_key, api_base, sandbox_domain) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            SandboxOperation::Exec,
            &resources_spec,
        )?;

        let payload = TensorlakeProcessRequest {
            command: &req.argv[0],
            args: &req.argv[1..],
            stdout_mode: "capture",
            stderr_mode: "capture",
            working_dir: req.cwd.as_deref(),
            env: req.env.expose_for_guest_injection(),
            timeout_ms: req.timeout_ms,
        };

        let exec_timeout = req
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.default_exec_timeout);

        let op_generation = self.current_gpu_generation(sandbox_id);
        let started = Instant::now();

        let exec_fut = async {
            let proxy_url = self
                .resolve_proxy_url(
                    sandbox_id,
                    session,
                    DiagnosticStep::Exec,
                    SandboxOperation::Exec,
                    &api_key,
                    &api_base,
                    &sandbox_domain,
                )
                .await?;
            let url = format!("{proxy_url}/api/v1/processes");
            let response = self
                .http
                .post(&url)
                .bearer_auth(&api_key)
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Exec)
                })?;

            if !response.status().is_success() {
                let code = response.status().as_u16();
                let _ = response.bytes().await;
                return Err(map_upstream_http_status(
                    PROVIDER_ID,
                    code,
                    Some(sandbox_id),
                    DiagnosticStep::Exec,
                ));
            }

            let parsed: TensorlakeProcessResponse = response.json().await.map_err(|_| {
                HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                )
            })?;

            match (parsed.stdout, parsed.pid, parsed.exit_code) {
                (Some(out), _, Some(code)) => Ok((code, out, parsed.stderr.unwrap_or_default())),
                (inline_stdout, Some(pid), initial_exit) => {
                    let mut out_buf = inline_stdout.unwrap_or_default();
                    let mut err_buf = parsed.stderr.unwrap_or_default();
                    let mut confirmed_exit = initial_exit;

                    let follow_url = format!("{proxy_url}/api/v1/processes/{pid}/output/follow");
                    if let Ok(follow_resp) = self
                        .http
                        .get(&follow_url)
                        .bearer_auth(&api_key)
                        .send()
                        .await
                    {
                        if follow_resp.status().is_success() {
                            if let Ok(text) = follow_resp.text().await {
                                for raw_line in text.lines() {
                                    let line = raw_line.trim();
                                    if let Some(data_json) = line.strip_prefix("data:") {
                                        if let Ok(ev) = serde_json::from_str::<TensorlakeFollowEvent>(
                                            data_json.trim(),
                                        ) {
                                            if let Some(l) = ev.line {
                                                if ev.stream.as_deref() == Some("stderr") {
                                                    err_buf.push_str(&l);
                                                    err_buf.push('\n');
                                                } else {
                                                    out_buf.push_str(&l);
                                                    out_buf.push('\n');
                                                }
                                            }
                                            if ev.exit_code.is_some() {
                                                confirmed_exit = ev.exit_code;
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            let f_code = follow_resp.status().as_u16();
                            let _ = follow_resp.bytes().await;
                            if matches!(f_code, 401 | 403 | 429) {
                                return Err(map_upstream_http_status(
                                    PROVIDER_ID,
                                    f_code,
                                    Some(sandbox_id),
                                    DiagnosticStep::Exec,
                                ));
                            }
                        }
                    }

                    if confirmed_exit.is_none() {
                        let info_url = format!("{proxy_url}/api/v1/processes/{pid}");
                        loop {
                            let info_resp = self
                                .http
                                .get(&info_url)
                                .bearer_auth(&api_key)
                                .send()
                                .await
                                .map_err(|err| {
                                    map_reqwest_transport_error(
                                        PROVIDER_ID,
                                        &err,
                                        DiagnosticStep::Exec,
                                    )
                                })?;

                            if !info_resp.status().is_success() {
                                let code = info_resp.status().as_u16();
                                let _ = info_resp.bytes().await;
                                return Err(map_upstream_http_status(
                                    PROVIDER_ID,
                                    code,
                                    Some(sandbox_id),
                                    DiagnosticStep::Exec,
                                ));
                            }

                            let info: TensorlakeProcessResponse =
                                info_resp.json().await.map_err(|_| {
                                    HourglassError::provider(
                                        PROVIDER_ID,
                                        FailureCode::Provider5xx,
                                        DiagnosticStep::Exec,
                                    )
                                })?;

                            let status_norm = info
                                .status
                                .as_deref()
                                .map(|s| s.trim().to_ascii_lowercase());
                            match status_norm.as_deref() {
                                Some("exited" | "signaled" | "completed") => {
                                    let Some(code) = info.exit_code else {
                                        return Err(HourglassError::provider(
                                            PROVIDER_ID,
                                            FailureCode::Provider5xx,
                                            DiagnosticStep::Exec,
                                        ));
                                    };
                                    if out_buf.is_empty() {
                                        if let Some(s) = info.stdout {
                                            out_buf = s;
                                        }
                                    }
                                    if err_buf.is_empty() {
                                        if let Some(s) = info.stderr {
                                            err_buf = s;
                                        }
                                    }
                                    confirmed_exit = Some(code);
                                    break;
                                }
                                None => {
                                    if let Some(code) = info.exit_code {
                                        if out_buf.is_empty() {
                                            if let Some(s) = info.stdout {
                                                out_buf = s;
                                            }
                                        }
                                        if err_buf.is_empty() {
                                            if let Some(s) = info.stderr {
                                                err_buf = s;
                                            }
                                        }
                                        confirmed_exit = Some(code);
                                        break;
                                    }
                                }
                                Some("failed" | "error" | "killed" | "terminated") => {
                                    if let Some(code) = info.exit_code {
                                        if out_buf.is_empty() {
                                            if let Some(s) = info.stdout {
                                                out_buf = s;
                                            }
                                        }
                                        if err_buf.is_empty() {
                                            if let Some(s) = info.stderr {
                                                err_buf = s;
                                            }
                                        }
                                        confirmed_exit = Some(code);
                                        break;
                                    }
                                    return Err(HourglassError::provider(
                                        PROVIDER_ID,
                                        FailureCode::Provider5xx,
                                        DiagnosticStep::Exec,
                                    ));
                                }
                                _ => {}
                            }

                            tokio::time::sleep(self.process_poll_interval).await;
                        }
                    }

                    let code = confirmed_exit.ok_or_else(|| {
                        HourglassError::provider(
                            PROVIDER_ID,
                            FailureCode::ExecTimeout,
                            DiagnosticStep::Exec,
                        )
                    })?;
                    Ok((code, out_buf, err_buf))
                }
                (None, None, Some(code)) => {
                    Ok((code, String::new(), parsed.stderr.unwrap_or_default()))
                }
                (_, None, None) => Err(HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                )),
            }
        };

        let (exit_code, stdout_str, stderr_str) = match tokio::time::timeout(exec_timeout, exec_fut)
            .await
        {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(hg_err)) => {
                let exec_ms = elapsed_ms(started).max(1);
                let timings = ReceiptTimings {
                    exec_ms: Some(exec_ms),
                    ..ReceiptTimings::default()
                };
                let (metered_ms, gpu_us) = if hg_err.failure_code() == FailureCode::ExecTimeout {
                    (
                        exec_ms,
                        self.settle_gpu_operation_us(sandbox_id, op_generation, exec_ms),
                    )
                } else {
                    (0, 0)
                };
                let rcpt = self.make_receipt_with_gpu_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &resources_spec,
                    metered_ms,
                    gpu_us,
                    timings,
                    hg_err.to_receipt_outcome(),
                );
                return Err(hg_err.with_receipt(rcpt));
            }
            Err(_deadline_elapsed) => {
                let exec_ms = elapsed_ms(started).max(1);
                let gpu_us = self.settle_gpu_operation_us(sandbox_id, op_generation, exec_ms);
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::ExecTimeout,
                    DiagnosticStep::Exec,
                );
                let timings = ReceiptTimings {
                    exec_ms: Some(exec_ms),
                    ..ReceiptTimings::default()
                };
                let rcpt = self.make_receipt_with_gpu_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &resources_spec,
                    exec_ms,
                    gpu_us,
                    timings,
                    err.to_receipt_outcome(),
                );
                return Err(err.with_receipt(rcpt));
            }
        };

        let exec_ms = elapsed_ms(started).max(1);
        let gpu_us = self.settle_gpu_operation_us(sandbox_id, op_generation, exec_ms);
        let timings = ReceiptTimings {
            exec_ms: Some(exec_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            &resources_spec,
            exec_ms,
            gpu_us,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(
            ExecOutput {
                exit_code,
                stdout: stdout_str.into_bytes(),
                stderr: stderr_str.into_bytes(),
            },
            receipt,
        ))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.session(sandbox_id);
        let (resources_spec, _) = self.known_or_seeded_resources(sandbox_id);
        let (canonical_path, _rel) =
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

        let (api_key, api_base, sandbox_domain) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            SandboxOperation::WriteFile,
            &resources_spec,
        )?;
        let proxy_url = self
            .resolve_proxy_url(
                sandbox_id,
                session,
                DiagnosticStep::FileIo,
                SandboxOperation::WriteFile,
                &api_key,
                &api_base,
                &sandbox_domain,
            )
            .await?;

        let encoded = percent_encode_component(&canonical_path);
        let url = format!("{proxy_url}/api/v1/files?path={encoded}");
        let op_generation = self.current_gpu_generation(sandbox_id);
        let started = Instant::now();
        let response = self
            .http
            .put(&url)
            .bearer_auth(&api_key)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(req.contents.clone())
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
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
                DiagnosticStep::FileIo,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            ));
        }
        let _ = response.bytes().await;
        let file_io_ms = elapsed_ms(started).max(1);
        let gpu_us = self.settle_gpu_operation_us(sandbox_id, op_generation, file_io_ms);
        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            false,
            &resources_spec,
            file_io_ms,
            gpu_us,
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
        let (resources_spec, _) = self.known_or_seeded_resources(sandbox_id);
        let (canonical_path, _rel) =
            normalize_workspace_path(path, PROVIDER_ID).map_err(|err| {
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

        let (api_key, api_base, sandbox_domain) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            SandboxOperation::ReadFile,
            &resources_spec,
        )?;
        let proxy_url = self
            .resolve_proxy_url(
                sandbox_id,
                session,
                DiagnosticStep::FileIo,
                SandboxOperation::ReadFile,
                &api_key,
                &api_base,
                &sandbox_domain,
            )
            .await?;

        let encoded = percent_encode_component(&canonical_path);
        let url = format!("{proxy_url}/api/v1/files?path={encoded}");
        let op_generation = self.current_gpu_generation(sandbox_id);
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
                DiagnosticStep::FileIo,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &resources_spec,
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
                    &resources_spec,
                )
            })?
            .to_vec();
        let file_io_ms = elapsed_ms(started).max(1);
        let gpu_us = self.settle_gpu_operation_us(sandbox_id, op_generation, file_io_ms);
        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            false,
            &resources_spec,
            file_io_ms,
            gpu_us,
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
        let pre_get_generation = self.current_gpu_generation(sandbox_id);
        let (resources_spec, resources_known) = self.known_or_seeded_resources(sandbox_id);
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Status).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Status,
                    &resources_spec,
                )
            },
        )?;

        let (api_key, api_base, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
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
                    WorkloadMode::Command,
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
                WorkloadMode::Command,
                SandboxOperation::Status,
                &resources_spec,
            ));
        }

        let parsed: TensorlakeSandboxResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Status,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Status,
                &resources_spec,
            )
        })?;
        let active_ms = session
            .as_ref()
            .map(|s| elapsed_ms(s.created_at))
            .unwrap_or(0);
        let state = map_tensorlake_state(parsed.status.as_deref());
        let gpu_us = self.settle_gpu_status_us(
            sandbox_id,
            pre_get_generation,
            state,
            parsed.active_duration_ms,
        );
        let known_resources = resources_known.then(|| resources_spec.clone());
        let status_out = SandboxStatus {
            sandbox_id: parsed.id,
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Command,
            state,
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
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Status,
            false,
            &resources_spec,
            0,
            gpu_us,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn drain(
        &self,
        _sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
        });
        Err(self.attach_failure_receipt(
            err,
            None,
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &ResourceSpec::default(),
        ))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let (resources_spec, _) = self.known_or_seeded_resources(sandbox_id);
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Teardown).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Destroy,
                    &resources_spec,
                )
            },
        )?;

        let (api_key, api_base, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            SandboxOperation::Destroy,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandboxes/{sandbox_id}");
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
                    WorkloadMode::Command,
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
                WorkloadMode::Command,
                SandboxOperation::Destroy,
                &resources_spec,
            ));
        }
        let _ = response.bytes().await;
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);
        self.seeded_fallbacks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);

        let teardown_ms = elapsed_ms(started).max(1);
        let gpu_us = self.settle_gpu_teardown_us(sandbox_id, teardown_ms);
        let timings = ReceiptTimings {
            teardown_ms: Some(teardown_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Destroy,
            false,
            &resources_spec,
            teardown_ms,
            gpu_us,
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
        DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_TL_KEY: &str = "tl_test_secret_key_55";

    fn tensorlake_for(uri: &str) -> TensorlakeProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.tensorlake.enabled = true;
        cfg.providers.tensorlake.api_base_url = Some(uri.to_string());
        let env_map = BTreeMap::from([("TENSORLAKE_API_KEY".to_string(), TEST_TL_KEY.to_string())]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        TensorlakeProvider::with_config(
            creds,
            cfg.providers.tensorlake,
            PricingCatalog::builtin().ok(),
        )
        .with_exec_timing(Duration::from_secs(5), Duration::from_millis(5))
    }

    #[tokio::test]
    async fn tensorlake_provider_passes_command_conformance() {
        let server = MockServer::start().await;
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let uri = server.uri();

        struct CreateResp(String);
        impl Respond for CreateResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_TL_KEY));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(v["image"], "alpine:3.20");
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": "tl_sbx_01",
                    "status": "running",
                    "url": format!("{}/proxy/tl_sbx_01", self.0)
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(CreateResp(uri.clone()))
            .mount(&server)
            .await;

        struct FilePut(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FilePut {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let p = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "path")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                self.0.lock().unwrap().insert(p, req.body.clone());
                ResponseTemplate::new(200)
            }
        }

        struct FileGet(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FileGet {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let p = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "path")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                match self.0.lock().unwrap().get(&p) {
                    Some(b) => ResponseTemplate::new(200).set_body_bytes(b.clone()),
                    None => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("PUT"))
            .and(path("/proxy/tl_sbx_01/api/v1/files"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(FilePut(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/proxy/tl_sbx_01/api/v1/files"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(FileGet(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/proxy/tl_sbx_01/api/v1/processes"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exit_code": 0,
                "stdout": "conformance-ok",
                "stderr": ""
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/sandboxes/tl_sbx_01"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tl_sbx_01",
                "status": "running"
            })))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/sandboxes/tl_sbx_01"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let provider = tensorlake_for(&uri);

        let rcpts = run_command_conformance(&provider, "alpine:3.20")
            .await
            .expect("tensorlake command conformance");
        for r in &rcpts {
            assert_eq!(r.provider, "tensorlake");
            assert_eq!(r.cost.billing_model, BillingModel::ActiveCpu);
            assert_no_canary_leak(r, TEST_TL_KEY, "tensorlake control key");
        }
    }

    #[tokio::test]
    async fn tensorlake_exec_rejects_unconfirmed_outcome_on_dropped_stream_and_honors_explicit_image(
    ) {
        let server = MockServer::start().await;
        let uri = server.uri();
        let seen_images: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let proc_mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("running"));
        let poll_count = Arc::new(AtomicUsize::new(0));

        struct CreateImageCapture {
            uri: String,
            seen: Arc<Mutex<Vec<Option<String>>>>,
        }
        impl Respond for CreateImageCapture {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let img = v.get("image").and_then(|i| i.as_str()).map(str::to_string);
                let mut guard = self.seen.lock().unwrap();
                guard.push(img);
                let id = format!("tl_exec_{:02}", guard.len());
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": id,
                    "status": "running",
                    "url": format!("{}/proxy/{id}", self.uri)
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(CreateImageCapture {
                uri: uri.clone(),
                seen: Arc::clone(&seen_images),
            })
            .mount(&server)
            .await;

        // Start process returns pid=77 with no inline exit_code/stdout.
        Mock::given(method("POST"))
            .and(path("/proxy/tl_exec_01/api/v1/processes"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "pid": 77,
                "status": "running"
            })))
            .mount(&server)
            .await;

        // Dropped/truncated SSE stream emits partial stdout line without an exit_code frame.
        Mock::given(method("GET"))
            .and(path("/proxy/tl_exec_01/api/v1/processes/77/output/follow"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("data: {\"line\":\"partial-out\",\"stream\":\"stdout\"}\n"),
            )
            .mount(&server)
            .await;

        struct ProcInfoResponder {
            mode: Arc<Mutex<&'static str>>,
            polls: Arc<AtomicUsize>,
        }
        impl Respond for ProcInfoResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let n = self.polls.fetch_add(1, Ordering::SeqCst);
                match *self.mode.lock().unwrap() {
                    "running" => ResponseTemplate::new(200).set_body_json(json!({
                        "pid": 77,
                        "status": "running",
                        "exit_code": null
                    })),
                    "500" => ResponseTemplate::new(500)
                        .set_body_string(format!("tensorlake proc 500 {}", DEFAULT_CANARY_SECRET)),
                    "converge" => {
                        if n == 0 {
                            ResponseTemplate::new(200).set_body_json(json!({
                                "pid": 77,
                                "status": "running",
                                "exit_code": null
                            }))
                        } else {
                            ResponseTemplate::new(200).set_body_json(json!({
                                "pid": 77,
                                "status": "exited",
                                "exit_code": 17
                            }))
                        }
                    }
                    _ => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("GET"))
            .and(path("/proxy/tl_exec_01/api/v1/processes/77"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ProcInfoResponder {
                mode: Arc::clone(&proc_mode),
                polls: Arc::clone(&poll_count),
            })
            .mount(&server)
            .await;

        let provider = tensorlake_for(&uri);

        // Verify explicit OCI image tag `ubuntu:22.04` is preserved verbatim and empty string uses provider default (`None`).
        provider
            .create(&CreateSandboxRequest::command("ubuntu:22.04"))
            .await
            .expect("create ubuntu");
        provider
            .create(&CreateSandboxRequest::command("   "))
            .await
            .expect("create default");
        assert_eq!(
            *seen_images.lock().unwrap(),
            vec![Some("ubuntu:22.04".to_string()), None]
        );

        // (a) Dropped SSE stream + `/api/v1/processes/77` remaining `"running"` (`exit_code: null`) -> Err(ExecTimeout), NEVER Ok(exit_code: 0).
        let mut timeout_req = ExecRequest::new(["/bin/sh", "-c", "sleep 10"]);
        timeout_req.timeout_ms = Some(40);
        let timeout_err = provider
            .exec("tl_exec_01", &timeout_req)
            .await
            .expect_err("unconfirmed running process must fail with ExecTimeout");
        assert_eq!(timeout_err.failure_code(), FailureCode::ExecTimeout);
        assert_eq!(timeout_err.diagnostic_step(), DiagnosticStep::Exec);
        assert!(!timeout_err.receipt().expect("failure receipt").outcome.ok);
        assert!(poll_count.load(Ordering::SeqCst) >= 1);

        // (b) Dropped SSE stream + `/api/v1/processes/77` returning HTTP 500 -> Err(Provider5xx) + scrubbed body.
        *proc_mode.lock().unwrap() = "500";
        let err_5xx = provider
            .exec("tl_exec_01", &ExecRequest::new(["/bin/sh", "-c", "false"]))
            .await
            .expect_err("500 during process status poll must fail");
        assert_eq!(err_5xx.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err_5xx.diagnostic_step(), DiagnosticStep::Exec);
        assert_error_no_canary_leak(&err_5xx, DEFAULT_CANARY_SECRET, "tensorlake exec 500");

        // (c) Dropped SSE stream + `/api/v1/processes/77` converging from `"running"` -> `"exited"` with `exit_code: 17` -> Ok(17).
        poll_count.store(0, Ordering::SeqCst);
        *proc_mode.lock().unwrap() = "converge";
        let converged = provider
            .exec(
                "tl_exec_01",
                &ExecRequest::new(["/bin/sh", "-c", "exit 17"]),
            )
            .await
            .expect("terminal exited status with exit_code must succeed");
        assert_eq!(converged.data.exit_code, 17);
        assert_eq!(converged.data.stdout_utf8_lossy(), "partial-out\n");
    }

    #[tokio::test]
    async fn tensorlake_recovers_proxy_url_on_session_cache_miss() {
        let control_server = MockServer::start().await;
        let proxy_server = MockServer::start().await;
        let describe_calls = Arc::new(AtomicUsize::new(0));
        let stored_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        struct DescribeResp {
            proxy_url: String,
            calls: Arc<AtomicUsize>,
        }
        impl Respond for DescribeResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.calls.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "tl_stateless_01",
                    "status": "running",
                    "url": self.proxy_url
                }))
            }
        }

        Mock::given(method("GET"))
            .and(path("/sandboxes/tl_stateless_01"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(DescribeResp {
                proxy_url: format!("{}/proxy-custom", proxy_server.uri()),
                calls: Arc::clone(&describe_calls),
            })
            .mount(&control_server)
            .await;

        struct FilePut(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FilePut {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let p = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "path")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                self.0.lock().unwrap().insert(p, req.body.clone());
                ResponseTemplate::new(200)
            }
        }

        struct FileGet(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FileGet {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let p = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "path")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                match self.0.lock().unwrap().get(&p) {
                    Some(b) => ResponseTemplate::new(200).set_body_bytes(b.clone()),
                    None => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("PUT"))
            .and(path("/proxy-custom/api/v1/files"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(FilePut(Arc::clone(&stored_files)))
            .mount(&proxy_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/proxy-custom/api/v1/files"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(FileGet(Arc::clone(&stored_files)))
            .mount(&proxy_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/proxy-custom/api/v1/processes"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exit_code": 0,
                "stdout": "recovered-tensorlake-ok",
                "stderr": ""
            })))
            .mount(&proxy_server)
            .await;

        let fresh_provider = tensorlake_for(&control_server.uri());
        assert_eq!(fresh_provider.active_session_count(), 0);

        let exec_out = fresh_provider
            .exec(
                "tl_stateless_01",
                &ExecRequest::new(["/bin/sh", "-c", "echo ok"]),
            )
            .await
            .expect("exec recovers proxy URL on cache miss");
        assert_eq!(exec_out.data.stdout_utf8_lossy(), "recovered-tensorlake-ok");
        assert_eq!(describe_calls.load(Ordering::SeqCst), 1);

        fresh_provider
            .write_file(
                "tl_stateless_01",
                &FileWriteRequest {
                    path: "/workspace/stateless.bin".to_string(),
                    contents: b"\x00\xfftl".to_vec(),
                },
            )
            .await
            .expect("write_file uses recovered proxy URL");
        let read_out = fresh_provider
            .read_file("tl_stateless_01", "/workspace/stateless.bin")
            .await
            .expect("read_file uses recovered proxy URL");
        assert_eq!(read_out.data.contents, b"\x00\xfftl");
        assert_eq!(describe_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tensorlake_gpu_wires_colon_spec_and_enforces_gvisor_isolation_ceiling() {
        let control_server = MockServer::start().await;

        struct GpuCreateResponder;
        impl Respond for GpuCreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["gpu"], json!("H100:2"));
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": "tl_gpu_01",
                    "status": "running"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(GpuCreateResponder)
            .mount(&control_server)
            .await;

        let provider = tensorlake_for(&control_server.uri());

        // 1. CPU-only request satisfies `MicroVm` floor.
        let mut cpu_microvm = CreateSandboxRequest::command("ubuntu:24.04");
        cpu_microvm.capabilities.min_isolation_tier = Some(IsolationTier::MicroVm);
        assert!(provider.supports_request(&cpu_microvm));

        // 2. GPU request with `min_isolation_tier = MicroVm` MUST fail closed because Tensorlake GPU
        //    sandboxes run on `IsolationTier::GVisor`!
        let mut gpu_microvm = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        gpu_microvm.resources =
            ResourceSpec::new(8.0, 32_768).with_gpu(crate::types::GpuSpec::new("H100", 2));
        gpu_microvm.capabilities.min_isolation_tier = Some(IsolationTier::MicroVm);
        assert!(!provider.supports_request(&gpu_microvm));
        let iso_err = provider.create(&gpu_microvm).await.unwrap_err();
        assert_eq!(iso_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(iso_err.diagnostic_step(), DiagnosticStep::CapabilityGate);

        // 3. GPU request with `min_isolation_tier = GVisor` succeeds and records GPU receipts.
        let mut gpu_gvisor = gpu_microvm;
        gpu_gvisor.capabilities.min_isolation_tier = Some(IsolationTier::GVisor);
        assert!(provider.supports_request(&gpu_gvisor));
        let created = provider
            .create(&gpu_gvisor)
            .await
            .expect("create GPU on tensorlake");
        assert_eq!(created.receipt.resources.gpu_model.as_deref(), Some("H100"));
        assert_eq!(created.receipt.resources.gpu_count, Some(2));
        assert!(created.receipt.cost.catalog_estimated_cost_usd > 0.0);
    }

    #[tokio::test]
    async fn tensorlake_stateless_reattach_seeds_gpu_and_preserves_zero_delta_status_metering() {
        use crate::router::SandboxRouter;
        use crate::types::{GpuSpec, RoutingStrategySpec};

        let control_server = MockServer::start().await;
        let proxy_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/sandboxes/tl_reattach_gpu_01"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tl_reattach_gpu_01",
                "status": "running",
                "url": proxy_server.uri()
            })))
            .mount(&control_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/v1/processes"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exit_code": 0,
                "stdout": "ok\n",
                "stderr": ""
            })))
            .mount(&proxy_server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/sandboxes/tl_reattach_gpu_01"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&control_server)
            .await;

        let provider: Arc<dyn SandboxProvider> = Arc::new(tensorlake_for(&control_server.uri()));
        let router = SandboxRouter::builder()
            .providers(vec![provider])
            .default_strategy(RoutingStrategySpec::Explicit {
                provider: "tensorlake".to_string(),
            })
            .build();

        let seeded_spec = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 2));
        router.register_sandbox_with_resources(
            "tl_reattach_gpu_01",
            "tensorlake",
            WorkloadMode::Command,
            seeded_spec.clone(),
        );

        // 1. Initial stateless `status` before any in-process cursor timestamp exists emits `0.0`
        //    GPU-seconds (never manufacturing cumulative `active_duration_ms`).
        let st_initial = router
            .status("tl_reattach_gpu_01")
            .await
            .expect("initial stateless Tensorlake GPU status");
        assert_eq!(st_initial.data.resources, Some(seeded_spec.clone()));
        assert_eq!(st_initial.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(
            st_initial.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert_eq!(st_initial.receipt.resources.gpu_count, Some(2));
        assert_eq!(st_initial.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(st_initial.receipt.cost.catalog_estimated_cost_usd, 0.0);

        // 2. Subsequent background GPU runtime is settled incrementally on `status` and `destroy`
        //    without double-counting `exec` intervals, while CPU stays strictly `ActiveCpu`.
        let window_started = Instant::now();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let exec_env = router
            .exec("tl_reattach_gpu_01", &ExecRequest::new(["nvidia-smi"]))
            .await
            .expect("stateless Tensorlake GPU exec");
        assert_eq!(
            exec_env.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert_eq!(exec_env.receipt.resources.gpu_count, Some(2));
        assert!(exec_env.receipt.resources.gpu_seconds.unwrap() > 0.0);

        tokio::time::sleep(Duration::from_millis(25)).await;
        let st_delta = router
            .status("tl_reattach_gpu_01")
            .await
            .expect("incremental Tensorlake GPU status");
        assert_eq!(st_delta.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(st_delta.receipt.resources.memory_gb_seconds, 0.0);
        assert!(
            st_delta.receipt.resources.gpu_seconds.unwrap() >= 0.04,
            "status must settle post-exec background 2x H100 runtime, got {:?}",
            st_delta.receipt.resources.gpu_seconds
        );

        tokio::time::sleep(Duration::from_millis(20)).await;
        let destroyed = router
            .destroy("tl_reattach_gpu_01")
            .await
            .expect("Tensorlake GPU destroy");
        let total_window_s = window_started.elapsed().as_secs_f64();
        let total_gpu_s = exec_env.receipt.resources.gpu_seconds.unwrap()
            + st_delta.receipt.resources.gpu_seconds.unwrap()
            + destroyed.receipt.resources.gpu_seconds.unwrap();
        assert!(destroyed.receipt.resources.gpu_seconds.unwrap() >= 0.03);
        assert!(
            total_gpu_s <= 2.0 * total_window_s + 0.02,
            "exec + status + destroy GPU-seconds ({total_gpu_s}) must not double-count intervals over 2 * window ({})",
            2.0 * total_window_s
        );
    }

    #[tokio::test]
    async fn stale_running_status_after_stopped_status_does_not_reopen_gpu_cursor_on_destroy() {
        use crate::types::GpuSpec;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let control_server = MockServer::start().await;
        let get_seq = Arc::new(AtomicUsize::new(0));
        let slow_entered = Arc::new(tokio::sync::Notify::new());
        let slow_entered_hook = Arc::clone(&slow_entered);
        let get_seq_hook = Arc::clone(&get_seq);

        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "tl_stale_status_gpu_01",
                "status": "running",
                "url": "https://tl_stale_status_gpu_01.sandbox.tensorlake.ai"
            })))
            .mount(&control_server)
            .await;

        // Request #1: delayed `running` (120ms); Request #2: fast `terminated` (`Stopped`).
        Mock::given(method("GET"))
            .and(path("/sandboxes/tl_stale_status_gpu_01"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(move |_req: &wiremock::Request| {
                let n = get_seq_hook.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    slow_entered_hook.notify_waiters();
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(120))
                        .set_body_json(json!({
                            "id": "tl_stale_status_gpu_01",
                            "status": "running"
                        }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": "tl_stale_status_gpu_01",
                        "status": "terminated",
                        "active_duration_ms": 20
                    }))
                }
            })
            .mount(&control_server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/sandboxes/tl_stale_status_gpu_01"))
            .and(bearer_token(TEST_TL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&control_server)
            .await;

        let provider = Arc::new(tensorlake_for(&control_server.uri()));
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 2));
        provider.create(&req).await.expect("create GPU sandbox");

        let wait_slow = slow_entered.notified();
        let p_slow = Arc::clone(&provider);
        let slow_fut = tokio::spawn(async move { p_slow.status("tl_stale_status_gpu_01").await });
        wait_slow.await;

        // Newer `status` completes first observing `Stopped` (`terminated`), closing the cursor.
        let fast_st = provider
            .status("tl_stale_status_gpu_01")
            .await
            .expect("fast stopped status");
        assert_eq!(fast_st.data.state, SandboxState::Stopped);

        // Delayed `Running` status from gen 0 completes later and MUST NOT reopen the cursor!
        let slow_st = slow_fut.await.unwrap().expect("delayed running status");
        assert_eq!(slow_st.receipt.resources.gpu_seconds, Some(0.0));
        assert!(
            !provider
                .current_gpu_runtime_state("tl_stale_status_gpu_01")
                .unwrap()
                .active,
            "stale Running status must not reactivate stopped Tensorlake GPU cursor"
        );

        // Wait 60ms and call `destroy`: stopped interval MUST bill `0.0` GPU-seconds!
        tokio::time::sleep(Duration::from_millis(60)).await;
        let del = provider
            .destroy("tl_stale_status_gpu_01")
            .await
            .expect("destroy stopped Tensorlake GPU sandbox");
        assert_eq!(del.receipt.resources.gpu_seconds, Some(0.0));
    }
}
