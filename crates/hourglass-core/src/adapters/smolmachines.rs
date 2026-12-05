//! Smol Machines (`smolfleet`) Linux microVM sandbox adapter (`https://api.smolmachines.com`).
//!
//! Implements [`SandboxProvider`] for Smol Machines (`Command` + `Worker` modes,
//! `OsEnvironment::Linux`, `IsolationTier::MicroVm`, `BillingModel::ActiveCpu`,
//! `snapshot_pause_supported = true`, `secret_proxy_supported = true`):
//! - Authenticates all control-plane and execution requests with `Authorization: Bearer <token>`
//!   resolved from `SMOL_CLOUD_TOKEN` (falling back to `SMOLMACHINES_API_KEY`, then `SMOL_API_KEY`).
//! - Passes outbound egress policy directly on `POST /v1/machines` at creation time (`blocked` for
//!   `EgressPolicy::None`, `allowCidrs` with `hosts` for `EgressPolicy::Allowlist`, and `open` for
//!   `EgressPolicy::Full`) for both `Command` and `Worker` modes, then polls `GET /v1/machines/{id}`
//!   until `ready == true`.
//! - Imperative `exec` decodes `stdoutB64` and `stderrB64` for byte-exact, untruncated binary output.
//! - File I/O uses `PUT` and `GET` `/v1/machines/{id}/files/workspace/{encoded_rel_path}` with strict
//!   `/workspace` traversal confinement.
//! - `destroy` captures best-effort metered cost from `GET /v1/machines/{id}/usage` (`cost.totalMicros`)
//!   and requires positive node-confirmed VM absence (`executionGone == true`) from
//!   `GET /v1/machines/{id}/deletion` rather than trusting `GET /v1/machines/{id}` `404`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::adapters::common::{
    build_provider_receipt_with_peak_memory, elapsed_ms, encode_rel_path_segments,
    is_valid_sandbox_id, map_reqwest_transport_error, map_upstream_http_status,
    normalize_workspace_path, require_valid_sandbox_id, validate_exec_argv,
};
use crate::config::{PricingCatalog, SmolMachinesProviderConfig};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
    ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment,
    OutcomeEnvelope, Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec, SandboxHandle,
    SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Smol Machines.
pub const PROVIDER_ID: &str = "smolmachines";

const DEFAULT_SMOL_API_BASE_URL: &str = "https://api.smolmachines.com";
const DEFAULT_SMOL_IMAGE: &str = "alpine:3.20";
const KEEPALIVE_ARGV: [&str; 3] = [
    "/bin/sh",
    "-c",
    "mkdir -p /workspace && while :; do sleep 3600; done",
];

const DEFAULT_READY_POLL_ATTEMPTS: usize = 60;
const DEFAULT_READY_POLL_INTERVAL: Duration = Duration::from_millis(250);
const DEFAULT_TEARDOWN_POLL_ATTEMPTS: usize = 60;
const DEFAULT_TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(150);
const DEFAULT_TELEMETRY_FETCH_TIMEOUT: Duration = Duration::from_millis(2_000);
const MAX_TELEMETRY_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
struct SmolSession {
    mode: WorkloadMode,
    resources: ResourceSpec,
    created_at: Instant,
    peak_memory_mb: Option<u64>,
}

#[derive(Debug, Default, Clone, Copy)]
struct PartialSmolResources {
    vcpu: Option<f64>,
    memory_mb: Option<u64>,
    disk_mb: Option<u64>,
}

impl PartialSmolResources {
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

#[derive(Debug, Default, Clone)]
struct SmolObservedTelemetry {
    partial_resources: PartialSmolResources,
    observed_resources: Option<ResourceSpec>,
    peak_memory_mb: Option<u64>,
}

/// Smol Machines [`SandboxProvider`] implementation (`Linux`, `MicroVm`, `ActiveCpu`).
pub struct SmolMachinesProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: SmolMachinesProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    ready_poll_attempts: usize,
    ready_poll_interval: Duration,
    teardown_poll_attempts: usize,
    teardown_poll_interval: Duration,
    telemetry_timeout: Duration,
    sessions: RwLock<HashMap<String, SmolSession>>,
    observed_telemetry: RwLock<HashMap<String, SmolObservedTelemetry>>,
}

impl std::fmt::Debug for SmolMachinesProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmolMachinesProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .finish()
    }
}

impl SmolMachinesProvider {
    /// Returns the static capability posture for Smol Machines.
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
            secret_proxy_supported: true,
            zero_ambient_credentials: true,
            warm_pool_supported: false,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: true,
            gpu_models: Vec::new(),
            max_gpus: 0,
        }
    }

    /// Creates a [`SmolMachinesProvider`] with default configuration and built-in [`PricingCatalog`].
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            SmolMachinesProviderConfig {
                enabled: true,
                ..SmolMachinesProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`SmolMachinesProvider`] with explicit [`SmolMachinesProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: SmolMachinesProviderConfig,
        pricing_catalog: Option<PricingCatalog>,
    ) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            credentials,
            http: reqwest::Client::new(),
            config,
            pricing_catalog,
            ready_poll_attempts: DEFAULT_READY_POLL_ATTEMPTS,
            ready_poll_interval: DEFAULT_READY_POLL_INTERVAL,
            teardown_poll_attempts: DEFAULT_TEARDOWN_POLL_ATTEMPTS,
            teardown_poll_interval: DEFAULT_TEARDOWN_POLL_INTERVAL,
            telemetry_timeout: DEFAULT_TELEMETRY_FETCH_TIMEOUT,
            sessions: RwLock::new(HashMap::new()),
            observed_telemetry: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Overrides the readiness poll attempts and interval during `create` (clamped to `>= 1` attempt).
    pub fn with_ready_poll_policy(mut self, attempts: usize, interval: Duration) -> Self {
        self.ready_poll_attempts = attempts.max(1);
        self.ready_poll_interval = interval;
        self
    }

    /// Overrides the `/deletion` confirmation poll attempts and interval during `destroy` (clamped to `>= 1` attempt).
    pub fn with_teardown_poll_policy(mut self, attempts: usize, interval: Duration) -> Self {
        self.teardown_poll_attempts = attempts.max(1);
        self.teardown_poll_interval = interval;
        self
    }

    /// Overrides the bounded wall-clock budget for optional `/usage` and `/metrics` telemetry reads.
    pub fn with_telemetry_timeout(mut self, timeout: Duration) -> Self {
        self.telemetry_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Returns the number of currently tracked sandbox sessions in memory.
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn session(&self, sandbox_id: &str) -> Option<SmolSession> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    fn observed_telemetry(&self, sandbox_id: &str) -> Option<SmolObservedTelemetry> {
        self.observed_telemetry
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    fn record_partial_smol_resources(
        &self,
        sandbox_id: &str,
        newer: PartialSmolResources,
        session_spec: Option<&ResourceSpec>,
    ) -> Option<ResourceSpec> {
        let resolved = {
            let mut tel_guard = self
                .observed_telemetry
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let entry = tel_guard.entry(sandbox_id.to_string()).or_default();
            if let Some(spec) = session_spec {
                if entry.observed_resources.is_none() {
                    entry.partial_resources = PartialSmolResources::from_spec(spec);
                }
            }
            entry.partial_resources.merge_from(newer);
            entry.observed_resources = entry.partial_resources.resolve();
            entry.observed_resources.clone()
        };
        if let Some(ref obs) = resolved {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(sandbox_id) {
                entry.resources = obs.clone();
            }
        }
        resolved
    }

    fn current_peak_memory_mb(&self, sandbox_id: &str) -> Option<u64> {
        let session_peak = self
            .sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .and_then(|s| s.peak_memory_mb);
        let observed_peak = self
            .observed_telemetry
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .and_then(|t| t.peak_memory_mb);
        match (session_peak, observed_peak) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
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
            ProviderCredentials::SmolMachines {
                api_key,
                api_base_url,
            } => {
                let key = api_key.trim().to_string();
                let resolved_base = api_base_url.trim();
                let base_candidate = if resolved_base == DEFAULT_SMOL_API_BASE_URL {
                    self.config
                        .api_base_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(resolved_base)
                } else {
                    resolved_base
                };
                let base = base_candidate.trim_end_matches('/').to_string();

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

    async fn best_effort_delete_machine(&self, api_base: &str, api_key: &str, machine_id: &str) {
        if !is_valid_sandbox_id(machine_id) {
            return;
        }
        let url = format!("{api_base}/v1/machines/{machine_id}");
        if let Ok(resp) = self.http.delete(&url).bearer_auth(api_key).send().await {
            let _ = resp.bytes().await;
        }
    }

    async fn read_bounded_telemetry_body(mut resp: reqwest::Response) -> Option<Vec<u8>> {
        if resp
            .content_length()
            .is_some_and(|len| len > MAX_TELEMETRY_RESPONSE_BYTES as u64)
        {
            return None;
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.ok()? {
            if out.len().saturating_add(chunk.len()) > MAX_TELEMETRY_RESPONSE_BYTES {
                return None;
            }
            out.extend_from_slice(&chunk);
        }
        Some(out)
    }

    async fn fetch_usage_reported_cost_usd(
        &self,
        api_base: &str,
        api_key: &str,
        machine_id: &str,
    ) -> Option<f64> {
        if !is_valid_sandbox_id(machine_id) {
            return None;
        }
        let url = format!("{api_base}/v1/machines/{machine_id}/usage");
        let budget = self.telemetry_timeout;
        tokio::time::timeout(budget, async {
            let resp = self
                .http
                .get(&url)
                .bearer_auth(api_key)
                .timeout(budget)
                .send()
                .await
                .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let body = Self::read_bounded_telemetry_body(resp).await?;
            let parsed: SmolUsageResponse = serde_json::from_slice(&body).ok()?;
            if parsed.cost.total_micros < 0 {
                return None;
            }
            Some((parsed.cost.total_micros as f64) / 1_000_000.0)
        })
        .await
        .ok()
        .flatten()
    }

    async fn fetch_metrics_memory_mb(
        &self,
        api_base: &str,
        api_key: &str,
        machine_id: &str,
    ) -> Option<u64> {
        if !is_valid_sandbox_id(machine_id) {
            return None;
        }
        let url = format!("{api_base}/v1/machines/{machine_id}/metrics");
        let budget = self.telemetry_timeout;
        tokio::time::timeout(budget, async {
            let resp = self
                .http
                .get(&url)
                .bearer_auth(api_key)
                .timeout(budget)
                .send()
                .await
                .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let body = Self::read_bounded_telemetry_body(resp).await?;
            let parsed: serde_json::Value = serde_json::from_slice(&body).ok()?;
            extract_smol_metrics_memory_mb(&parsed)
        })
        .await
        .ok()
        .flatten()
    }

    fn record_session_peak_memory_mb(
        &self,
        sandbox_id: &str,
        sampled: Option<u64>,
        prior: Option<u64>,
    ) -> Option<u64> {
        let merge_opt = |lhs: Option<u64>, rhs: Option<u64>| match (lhs, rhs) {
            (Some(prev), Some(curr)) => Some(prev.max(curr)),
            (Some(prev), None) => Some(prev),
            (None, Some(curr)) => Some(curr),
            (None, None) => None,
        };
        let mut high_water = merge_opt(prior, sampled);
        {
            let mut tel_guard = self
                .observed_telemetry
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let prev_obs = tel_guard.get(sandbox_id).and_then(|t| t.peak_memory_mb);
            high_water = merge_opt(prev_obs, high_water);
            if let Some(hw) = high_water {
                tel_guard
                    .entry(sandbox_id.to_string())
                    .or_default()
                    .peak_memory_mb = Some(hw);
            }
        }
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(sandbox_id) {
            high_water = merge_opt(entry.peak_memory_mb, high_water);
            entry.peak_memory_mb = high_water;
        }
        if let Some(hw) = high_water {
            let mut tel_guard = self
                .observed_telemetry
                .write()
                .unwrap_or_else(|e| e.into_inner());
            tel_guard
                .entry(sandbox_id.to_string())
                .or_default()
                .peak_memory_mb = Some(hw);
        }
        high_water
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
        let peak_memory_mb = sandbox_id.as_deref().and_then(|id| {
            let s_peak = self
                .sessions
                .try_read()
                .ok()
                .and_then(|g| g.get(id).and_then(|s| s.peak_memory_mb));
            let t_peak = self
                .observed_telemetry
                .try_read()
                .ok()
                .and_then(|g| g.get(id).and_then(|t| t.peak_memory_mb));
            match (s_peak, t_peak) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }
        });
        self.make_receipt_with_peak_memory(
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            metered_ms,
            peak_memory_mb,
            timings,
            outcome,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt_with_peak_memory(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        metered_ms: u64,
        peak_memory_mb: Option<u64>,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        build_provider_receipt_with_peak_memory(
            PROVIDER_ID,
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            metered_ms,
            peak_memory_mb,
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
struct SmolCreateMachineRequest<'a> {
    source: SmolMachineSource<'a>,
    resources: SmolMachineResourcesReq,
    command: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    network: SmolNetworkSpec,
    ephemeral: bool,
    ttl_seconds: u64,
    start: bool,
    wait_ready: bool,
}

#[derive(Serialize)]
struct SmolMachineSource<'a> {
    #[serde(rename = "type")]
    source_type: &'static str,
    reference: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SmolMachineResourcesReq {
    cpus: u32,
    memory_mb: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_gb: Option<u64>,
}

#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "camelCase")]
enum SmolNetworkSpec {
    Open,
    Blocked,
    AllowCidrs {
        cidrs: Vec<String>,
        hosts: Vec<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolMachineResourcesInfo {
    #[serde(default, alias = "vcpu")]
    cpus: Option<f64>,
    #[serde(default, alias = "memory_mb")]
    memory_mb: Option<u64>,
    #[serde(default, alias = "disk_gb")]
    disk_gb: Option<u64>,
    #[serde(default, alias = "disk_mb")]
    disk_mb: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolMachineInfo {
    id: String,
    state: String,
    #[serde(default)]
    ready: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    resources: Option<SmolMachineResourcesInfo>,
}

fn parse_partial_smol_resources(info: &SmolMachineInfo) -> PartialSmolResources {
    let parsed_cpu = info
        .resources
        .as_ref()
        .and_then(|r| r.cpus)
        .filter(|&c| c.is_finite() && c > 0.0);
    let parsed_mem = info
        .resources
        .as_ref()
        .and_then(|r| r.memory_mb)
        .filter(|&m| m > 0);
    let parsed_disk = info.resources.as_ref().and_then(|r| {
        r.disk_mb
            .filter(|&d| d > 0)
            .or_else(|| r.disk_gb.filter(|&g| g > 0).map(|g| g.saturating_mul(1024)))
    });
    PartialSmolResources {
        vcpu: parsed_cpu,
        memory_mb: parsed_mem,
        disk_mb: parsed_disk,
    }
}

fn extract_observed_smol_resources(
    info: &SmolMachineInfo,
    known: Option<&ResourceSpec>,
) -> Option<ResourceSpec> {
    let mut acc = known
        .map(PartialSmolResources::from_spec)
        .unwrap_or_default();
    acc.merge_from(parse_partial_smol_resources(info));
    acc.resolve()
}

fn extract_smol_resources(info: &SmolMachineInfo, fallback: &ResourceSpec) -> ResourceSpec {
    extract_observed_smol_resources(info, Some(fallback)).unwrap_or_else(|| fallback.clone())
}

fn json_positive_mb(val: &serde_json::Value) -> Option<u64> {
    if let Some(u) = val.as_u64() {
        return (u > 0).then_some(u);
    }
    if let Some(i) = val.as_i64() {
        return (i > 0).then_some(i as u64);
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f > 0.0 {
            let rounded = f.ceil();
            if rounded <= (u64::MAX as f64) {
                return Some(rounded as u64);
            }
        }
    }
    None
}

fn extract_smol_metrics_memory_mb(body: &serde_json::Value) -> Option<u64> {
    let candidates = [body].into_iter().chain(body.get("metrics"));
    for obj in candidates {
        for key in ["rssMb", "rss_mb", "memoryMb", "memory_mb"] {
            if let Some(mb) = obj.get(key).and_then(json_positive_mb) {
                return Some(mb);
            }
        }
    }
    None
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SmolCommandRequest<'a> {
    command: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolExecResponse {
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    stdout_b64: Option<String>,
    #[serde(default)]
    stderr_b64: Option<String>,
    #[serde(default)]
    duration_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolDeletionInfo {
    execution_gone: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolUsageResponse {
    cost: SmolCostBreakdown,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolCostBreakdown {
    total_micros: i64,
}

fn classify_machine_failure_code(mode: WorkloadMode, raw_error: Option<&str>) -> FailureCode {
    if raw_error.is_some_and(|e| e.to_ascii_lowercase().contains("oom")) {
        FailureCode::OomKilled
    } else if mode == WorkloadMode::Worker {
        FailureCode::WorkerEntrypointFailed
    } else {
        FailureCode::Provider5xx
    }
}

fn is_smol_error_state(raw_state: &str) -> bool {
    matches!(
        raw_state.trim().to_ascii_lowercase().as_str(),
        "error" | "failed"
    )
}

fn map_smol_status(
    info: &SmolMachineInfo,
    mode: WorkloadMode,
) -> (SandboxState, Option<FailureCode>) {
    let normalized = info.state.trim().to_ascii_lowercase();
    let has_error = info.error.as_deref().is_some_and(|e| !e.trim().is_empty());

    match normalized.as_str() {
        "started" | "running" => {
            if info.ready {
                (SandboxState::Running, None)
            } else {
                (SandboxState::Pending, None)
            }
        }
        "creating" | "starting" | "pending" => (SandboxState::Pending, None),
        "paused" | "pausing" | "stopping" => (SandboxState::Draining, None),
        "stopped" => {
            if mode == WorkloadMode::Worker && has_error {
                (
                    SandboxState::Failed,
                    Some(classify_machine_failure_code(mode, info.error.as_deref())),
                )
            } else {
                (SandboxState::Stopped, None)
            }
        }
        _ => (
            SandboxState::Failed,
            Some(classify_machine_failure_code(mode, info.error.as_deref())),
        ),
    }
}

fn decode_exec_stream(b64: Option<&str>, text_fallback: String) -> Result<Vec<u8>, ()> {
    if let Some(raw_b64) = b64 {
        let trimmed: String = raw_b64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if trimmed.is_empty() && !text_fallback.is_empty() {
            return Ok(text_fallback.into_bytes());
        }
        return BASE64_STANDARD.decode(trimmed.as_bytes()).map_err(|_| ());
    }
    Ok(text_fallback.into_bytes())
}

fn build_create_network_spec(egress: &EgressPolicy) -> SmolNetworkSpec {
    match egress {
        EgressPolicy::Full => SmolNetworkSpec::Open,
        EgressPolicy::None => SmolNetworkSpec::Blocked,
        EgressPolicy::Allowlist(domains) => {
            let hosts: Vec<String> = domains
                .iter()
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty())
                .collect();
            if hosts.is_empty() {
                SmolNetworkSpec::Blocked
            } else {
                SmolNetworkSpec::AllowCidrs {
                    cidrs: Vec::new(),
                    hosts,
                }
            }
        }
    }
}

#[async_trait]
impl SandboxProvider for SmolMachinesProvider {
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
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            req,
            operation,
            None,
        )?;

        if req.mode == WorkloadMode::Worker
            && (req.entrypoint.is_empty()
                || req.entrypoint[0].trim().is_empty()
                || req.entrypoint.iter().any(|a| a.contains('\0')))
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
                &req.resources,
            ));
        }

        let (api_key, api_base) = self.resolve_creds(None, req.mode, operation, &req.resources)?;
        let network_spec = build_create_network_spec(&req.egress);

        let initial_command: Vec<String> = match req.mode {
            WorkloadMode::Worker => req.entrypoint.clone(),
            WorkloadMode::Command => KEEPALIVE_ARGV.iter().map(|s| (*s).to_string()).collect(),
        };

        let image_trimmed = req.image.trim();
        let image_ref = if image_trimmed.is_empty() {
            DEFAULT_SMOL_IMAGE
        } else {
            image_trimmed
        };

        let cpus = if !req.resources.vcpu.is_finite() || req.resources.vcpu <= 0.0 {
            1
        } else {
            req.resources.vcpu.ceil().max(1.0) as u32
        };
        let memory_mb = req.resources.memory_mb.max(128);
        let disk_gb = req.resources.disk_mb.map(|mb| mb.div_ceil(1024).max(1));

        let create_payload = SmolCreateMachineRequest {
            source: SmolMachineSource {
                source_type: "image",
                reference: image_ref,
            },
            resources: SmolMachineResourcesReq {
                cpus,
                memory_mb,
                disk_gb,
            },
            command: initial_command,
            env: req.env.expose_for_guest_injection(),
            network: network_spec,
            ephemeral: true,
            ttl_seconds: req.ttl_secs.max(1),
            start: true,
            wait_ready: true,
        };

        let create_url = format!("{api_base}/v1/machines");
        let started = Instant::now();
        let response = self
            .http
            .post(&create_url)
            .bearer_auth(&api_key)
            .json(&create_payload)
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
            let hg_err = if code == 404 {
                let mut img_err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::ImagePullFailed,
                    DiagnosticStep::Provision,
                );
                img_err.upstream_status = Some(404);
                img_err
            } else {
                map_upstream_http_status(PROVIDER_ID, code, None, DiagnosticStep::Provision)
            };
            return Err(self.attach_failure_receipt(
                hg_err,
                None,
                req.mode,
                operation,
                &req.resources,
            ));
        }

        let mut current_info: SmolMachineInfo = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &req.resources)
        })?;

        let machine_id = current_info.id.clone();
        if !is_valid_sandbox_id(&machine_id) {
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

        let boot_step = match req.mode {
            WorkloadMode::Command => DiagnosticStep::Provision,
            WorkloadMode::Worker => DiagnosticStep::WorkerBoot,
        };

        if is_smol_error_state(&current_info.state) {
            let failure_code =
                classify_machine_failure_code(req.mode, current_info.error.as_deref());
            self.best_effort_delete_machine(&api_base, &api_key, &machine_id)
                .await;
            let err = HourglassError::provider(PROVIDER_ID, failure_code, boot_step);
            return Err(self.attach_failure_receipt(
                err,
                Some(machine_id),
                req.mode,
                operation,
                &req.resources,
            ));
        }

        if !current_info.ready {
            let machine_url = format!("{api_base}/v1/machines/{machine_id}");
            for _ in 0..self.ready_poll_attempts {
                tokio::time::sleep(self.ready_poll_interval).await;
                let poll_resp = match self
                    .http
                    .get(&machine_url)
                    .bearer_auth(&api_key)
                    .send()
                    .await
                {
                    Ok(resp) => resp,
                    Err(err) => {
                        let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, boot_step);
                        self.best_effort_delete_machine(&api_base, &api_key, &machine_id)
                            .await;
                        return Err(self.attach_failure_receipt(
                            hg_err,
                            Some(machine_id),
                            req.mode,
                            operation,
                            &req.resources,
                        ));
                    }
                };

                if !poll_resp.status().is_success() {
                    let code = poll_resp.status().as_u16();
                    let _ = poll_resp.bytes().await;
                    let hg_err =
                        map_upstream_http_status(PROVIDER_ID, code, Some(&machine_id), boot_step);
                    self.best_effort_delete_machine(&api_base, &api_key, &machine_id)
                        .await;
                    return Err(self.attach_failure_receipt(
                        hg_err,
                        Some(machine_id),
                        req.mode,
                        operation,
                        &req.resources,
                    ));
                }

                let polled: SmolMachineInfo = match poll_resp.json().await {
                    Ok(info) => info,
                    Err(_) => {
                        self.best_effort_delete_machine(&api_base, &api_key, &machine_id)
                            .await;
                        let err = HourglassError::provider(
                            PROVIDER_ID,
                            FailureCode::Provider5xx,
                            boot_step,
                        );
                        return Err(self.attach_failure_receipt(
                            err,
                            Some(machine_id),
                            req.mode,
                            operation,
                            &req.resources,
                        ));
                    }
                };

                let stopped_with_err = polled.state.trim().eq_ignore_ascii_case("stopped")
                    && polled
                        .error
                        .as_deref()
                        .is_some_and(|e| !e.trim().is_empty());
                if is_smol_error_state(&polled.state) || stopped_with_err {
                    let failure_code =
                        classify_machine_failure_code(req.mode, polled.error.as_deref());
                    self.best_effort_delete_machine(&api_base, &api_key, &machine_id)
                        .await;
                    let err = HourglassError::provider(PROVIDER_ID, failure_code, boot_step);
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(machine_id),
                        req.mode,
                        operation,
                        &req.resources,
                    ));
                }

                current_info = polled;
                if current_info.ready {
                    break;
                }
            }
        }

        if !current_info.ready {
            self.best_effort_delete_machine(&api_base, &api_key, &machine_id)
                .await;
            let timeout_code = match req.mode {
                WorkloadMode::Command => FailureCode::ProvisionTimeout,
                WorkloadMode::Worker => FailureCode::WorkerNeverReady,
            };
            let err = HourglassError::provider(PROVIDER_ID, timeout_code, boot_step);
            return Err(self.attach_failure_receipt(
                err,
                Some(machine_id),
                req.mode,
                operation,
                &req.resources,
            ));
        }

        let total_boot_ms = elapsed_ms(started).max(1);
        let partial_at_boot = parse_partial_smol_resources(&current_info);
        let observed_at_boot = partial_at_boot.resolve();
        let allocated_resources = extract_smol_resources(&current_info, &req.resources);
        {
            let mut tel_guard = self
                .observed_telemetry
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if partial_at_boot.vcpu.is_some()
                || partial_at_boot.memory_mb.is_some()
                || partial_at_boot.disk_mb.is_some()
            {
                tel_guard.insert(
                    machine_id.clone(),
                    SmolObservedTelemetry {
                        partial_resources: partial_at_boot,
                        observed_resources: observed_at_boot,
                        peak_memory_mb: None,
                    },
                );
            } else {
                tel_guard.remove(&machine_id);
            }
        }
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                machine_id.clone(),
                SmolSession {
                    mode: req.mode,
                    resources: allocated_resources.clone(),
                    created_at: Instant::now(),
                    peak_memory_mb: None,
                },
            );

        let handle = SandboxHandle {
            sandbox_id: machine_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: SandboxState::Running,
            provider_instance_id: Some(machine_id.clone()),
        };
        let timings = ReceiptTimings {
            provision_ms: Some(total_boot_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_peak_memory(
            Some(machine_id),
            req.mode,
            operation,
            true,
            &allocated_resources,
            total_boot_ms,
            None,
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
        if session
            .as_ref()
            .is_some_and(|s| s.mode != WorkloadMode::Command)
        {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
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

        let (api_key, api_base) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &resources_spec,
        )?;

        let cwd = req
            .cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("/workspace");
        let timeout_seconds = req.timeout_ms.map(|ms| ms.div_ceil(1000).max(1));
        let stdin = req
            .stdin
            .as_ref()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());

        let payload = SmolCommandRequest {
            command: &req.argv,
            cwd: Some(cwd),
            env: req.env.expose_for_guest_injection(),
            timeout_seconds,
            stdin,
        };

        let url = format!("{api_base}/v1/machines/{sandbox_id}/exec");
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
                    &resources_spec,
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
                &resources_spec,
            ));
        }

        let parsed: SmolExecResponse = response.json().await.map_err(|_| {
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
                &resources_spec,
            )
        })?;

        let wall_exec_ms = elapsed_ms(started).max(1);
        let metered_ms = parsed.duration_ms.unwrap_or(wall_exec_ms).max(1);

        let stdout =
            decode_exec_stream(parsed.stdout_b64.as_deref(), parsed.stdout).map_err(|()| {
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
                    &resources_spec,
                )
            })?;
        let stderr =
            decode_exec_stream(parsed.stderr_b64.as_deref(), parsed.stderr).map_err(|()| {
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
                    &resources_spec,
                )
            })?;

        let timings = ReceiptTimings {
            exec_ms: Some(wall_exec_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            &resources_spec,
            metered_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(
            ExecOutput {
                exit_code: parsed.exit_code,
                stdout,
                stderr,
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
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();
        if session
            .as_ref()
            .is_some_and(|s| s.mode != WorkloadMode::Command)
        {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            ));
        }

        let (_, rel_path) = normalize_workspace_path(&req.path, PROVIDER_ID).map_err(|err| {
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

        let (api_key, api_base) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &resources_spec,
        )?;

        let encoded_rel = encode_rel_path_segments(&rel_path);
        let url = format!("{api_base}/v1/machines/{sandbox_id}/files/workspace/{encoded_rel}");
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
        let session = self.session(sandbox_id);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();
        if session
            .as_ref()
            .is_some_and(|s| s.mode != WorkloadMode::Command)
        {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &resources_spec,
            ));
        }

        let (_, rel_path) = normalize_workspace_path(path, PROVIDER_ID).map_err(|err| {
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

        let (api_key, api_base) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &resources_spec,
        )?;

        let encoded_rel = encode_rel_path_segments(&rel_path);
        let url = format!("{api_base}/v1/machines/{sandbox_id}/files/workspace/{encoded_rel}");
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

        let bytes = response.bytes().await.map_err(|_| {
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
            &resources_spec,
            file_io_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(
            FileReadResponse {
                path: path.to_string(),
                contents: bytes.to_vec(),
            },
            receipt,
        ))
    }

    async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let session = self.session(sandbox_id);
        let prior_obs = self.observed_telemetry(sandbox_id);
        let mode = session
            .as_ref()
            .map(|s| s.mode)
            .unwrap_or(WorkloadMode::Command);
        let prior_known_resources = session.as_ref().map(|s| s.resources.clone()).or_else(|| {
            prior_obs
                .as_ref()
                .and_then(|t| t.observed_resources.clone())
        });
        let resources_spec = prior_known_resources.clone().unwrap_or_default();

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
        let url = format!("{api_base}/v1/machines/{sandbox_id}");
        let started = Instant::now();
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

        let info: SmolMachineInfo = response.json().await.map_err(|_| {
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

        let rpc_ms = elapsed_ms(started).max(1);
        let known_resources = self.record_partial_smol_resources(
            sandbox_id,
            parse_partial_smol_resources(&info),
            session.as_ref().map(|s| &s.resources),
        );
        let resolved_resources = known_resources
            .clone()
            .unwrap_or_else(|| resources_spec.clone());
        let active_ms = session
            .as_ref()
            .map(|s| elapsed_ms(s.created_at).max(1))
            .unwrap_or(rpc_ms);
        let (state, failure_code) = map_smol_status(&info, mode);

        let is_running_or_started = matches!(
            info.state.trim().to_ascii_lowercase().as_str(),
            "running" | "started"
        );
        let sampled_peak = if is_running_or_started {
            self.fetch_metrics_memory_mb(&api_base, &api_key, sandbox_id)
                .await
        } else {
            None
        };
        let peak_memory_mb = self.record_session_peak_memory_mb(
            sandbox_id,
            sampled_peak,
            session
                .as_ref()
                .and_then(|s| s.peak_memory_mb)
                .or_else(|| prior_obs.and_then(|t| t.peak_memory_mb)),
        );

        let safe_id = if is_valid_sandbox_id(&info.id) {
            info.id
        } else {
            sandbox_id.to_string()
        };
        let status_out = SandboxStatus {
            sandbox_id: safe_id,
            provider_id: PROVIDER_ID.to_string(),
            mode,
            state,
            exit_code: None,
            active_duration_ms: Some(active_ms),
            failure_code,
            resources: known_resources,
            peak_memory_mb,
        };
        let timings = ReceiptTimings {
            active_duration_ms: Some(active_ms),
            ..ReceiptTimings::default()
        };
        let outcome = match failure_code {
            Some(code) => ReceiptOutcome::failure(code, DiagnosticStep::Status),
            None => ReceiptOutcome::success(),
        };
        let receipt = self.make_receipt_with_peak_memory(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            false,
            &resolved_resources,
            rpc_ms,
            peak_memory_mb,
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
        let prior_obs = self.observed_telemetry(sandbox_id);
        let mut known_resources = session.as_ref().map(|s| s.resources.clone()).or_else(|| {
            prior_obs
                .as_ref()
                .and_then(|t| t.observed_resources.clone())
        });
        let resources_spec = known_resources.clone().unwrap_or_default();
        if session
            .as_ref()
            .is_some_and(|s| s.mode != WorkloadMode::Worker)
        {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Worker,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            ));
        }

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

        let url = format!("{api_base}/v1/machines/{sandbox_id}/stop");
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

        let body = response.bytes().await.unwrap_or_default();
        let state = if let Ok(info) = serde_json::from_slice::<SmolMachineInfo>(&body) {
            known_resources = self.record_partial_smol_resources(
                sandbox_id,
                parse_partial_smol_resources(&info),
                session.as_ref().map(|s| &s.resources),
            );
            match info.state.trim().to_ascii_lowercase().as_str() {
                "stopping" | "pausing" | "paused" => SandboxState::Draining,
                _ => SandboxState::Stopped,
            }
        } else {
            SandboxState::Stopped
        };
        let resolved_resources = known_resources.clone().unwrap_or(resources_spec);
        let peak_memory_mb = self.current_peak_memory_mb(sandbox_id);

        let drain_ms = elapsed_ms(started).max(1);
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state,
            exit_code: None,
            active_duration_ms: None,
            failure_code: None,
            resources: known_resources,
            peak_memory_mb,
        };
        let timings = ReceiptTimings {
            drain_ms: Some(drain_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_peak_memory(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            &resolved_resources,
            drain_ms,
            peak_memory_mb,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.session(sandbox_id);
        let prior_obs = self.observed_telemetry(sandbox_id);
        let mode = session
            .as_ref()
            .map(|s| s.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .or_else(|| {
                prior_obs
                    .as_ref()
                    .and_then(|t| t.observed_resources.clone())
            })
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

        let started = Instant::now();

        // 1. Best-effort per-machine cost and peak-memory reads prior to deletion.
        let reported_cost_usd = self
            .fetch_usage_reported_cost_usd(&api_base, &api_key, sandbox_id)
            .await;
        let sampled_peak = self
            .fetch_metrics_memory_mb(&api_base, &api_key, sandbox_id)
            .await;
        let peak_memory_mb = self.record_session_peak_memory_mb(
            sandbox_id,
            sampled_peak,
            session
                .as_ref()
                .and_then(|s| s.peak_memory_mb)
                .or_else(|| prior_obs.and_then(|t| t.peak_memory_mb)),
        );

        // 2. Initiate deletion (`DELETE /v1/machines/{id}`).
        let delete_url = format!("{api_base}/v1/machines/{sandbox_id}");
        let delete_resp = self
            .http
            .delete(&delete_url)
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

        let delete_status = delete_resp.status();
        let delete_returned_404 = delete_status == reqwest::StatusCode::NOT_FOUND;
        if !delete_status.is_success() && !delete_returned_404 {
            let code = delete_status.as_u16();
            let _ = delete_resp.bytes().await;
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
        let _ = delete_resp.bytes().await;

        // 3. Require positive node-confirmed execution absence via `GET /v1/machines/{id}/deletion`.
        // Smol's regular `GET /v1/machines/{id}` can return 404 before async node teardown finishes,
        // so we ONLY trust `GET /v1/machines/{id}/deletion` (`executionGone == true`), or 404 when
        // `DELETE` also returned 404 (never existed in account).
        let deletion_url = format!("{api_base}/v1/machines/{sandbox_id}/deletion");
        let mut confirmed = false;
        let mut last_retryable_status: Option<u16> = None;

        for attempt in 0..self.teardown_poll_attempts {
            let check = self
                .http
                .get(&deletion_url)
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

            let check_status = check.status();
            if check_status.is_success() {
                let info: SmolDeletionInfo = check.json().await.map_err(|_| {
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
                last_retryable_status = None;
                if info.execution_gone {
                    confirmed = true;
                    break;
                }
            } else if check_status == reqwest::StatusCode::NOT_FOUND && delete_returned_404 {
                let _ = check.bytes().await;
                confirmed = true;
                break;
            } else if check_status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                // 503 means the node has not yet answered deletion confirmation; retry until
                // poll budget expires, then fail closed if unconfirmed.
                let _ = check.bytes().await;
                last_retryable_status = Some(503);
            } else if check_status == reqwest::StatusCode::NOT_FOUND {
                // After a 2xx DELETE, 404 on `/deletion` is NOT proof of VM termination.
                let _ = check.bytes().await;
                last_retryable_status = Some(404);
            } else {
                let code = check_status.as_u16();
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

            if attempt + 1 < self.teardown_poll_attempts {
                tokio::time::sleep(self.teardown_poll_interval).await;
            }
        }

        if !confirmed {
            let err = match last_retryable_status {
                Some(503) => {
                    HourglassError::from_upstream_status(PROVIDER_ID, 503, DiagnosticStep::Teardown)
                }
                _ => HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::ProvisionTimeout,
                    DiagnosticStep::Teardown,
                ),
            };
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
        self.observed_telemetry
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);

        let teardown_ms = elapsed_ms(started).max(1);
        let active_ms = session
            .as_ref()
            .map(|s| elapsed_ms(s.created_at).max(1))
            .unwrap_or(teardown_ms);
        let timings = ReceiptTimings {
            teardown_ms: Some(teardown_ms),
            active_duration_ms: session.as_ref().map(|_| active_ms),
            ..ReceiptTimings::default()
        };
        let mut receipt = self.make_receipt_with_peak_memory(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            false,
            &resources_spec,
            teardown_ms,
            peak_memory_mb,
            timings,
            ReceiptOutcome::success(),
        );
        if let Some(cost_usd) = reported_cost_usd {
            receipt.cost.provider_reported_cost_usd = Some(cost_usd);
        }
        Ok(OutcomeEnvelope::new((), receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HourglassConfig, DEFAULT_PRICING_CATALOG_VERSION};
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_canary_scrubbing_conformance,
        run_mode_aware_conformance, DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;
    use serde_json::json;
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_SMOL_TOKEN: &str = "smol_test_cloud_token_77a1";

    fn smol_for(uri: &str) -> SmolMachinesProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.smolmachines.enabled = true;
        cfg.providers.smolmachines.api_base_url = Some(uri.to_string());
        let env_map =
            BTreeMap::from([("SMOL_CLOUD_TOKEN".to_string(), TEST_SMOL_TOKEN.to_string())]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        SmolMachinesProvider::with_config(
            creds,
            cfg.providers.smolmachines,
            PricingCatalog::builtin().ok(),
        )
        .with_ready_poll_policy(4, Duration::from_millis(5))
        .with_teardown_poll_policy(4, Duration::from_millis(5))
    }

    fn machine_info_json(
        id: &str,
        state: &str,
        ready: bool,
        error: Option<&str>,
    ) -> serde_json::Value {
        json!({
            "id": id,
            "source": { "type": "image", "reference": "alpine:3.20" },
            "state": state,
            "ready": ready,
            "error": error,
            "resources": { "cpus": 1, "memoryMb": 512 },
            "network": { "mode": "open" },
            "env": { "SECRET": "[REDACTED]" },
            "ephemeral": true,
            "createdAt": "2026-12-03T00:00:00Z",
            "updatedAt": "2026-12-03T00:00:01Z"
        })
    }

    #[tokio::test]
    async fn smolmachines_passes_mode_aware_conformance_with_binary_files_and_b64_exec() {
        let server = MockServer::start().await;
        let create_counter: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
        let stored_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let deletion_polls: Arc<Mutex<BTreeMap<String, usize>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        struct CreateMachineResp(Arc<Mutex<usize>>);
        impl Respond for CreateMachineResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_SMOL_TOKEN));
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["network"]["mode"], "blocked");
                assert_eq!(body["ephemeral"], true);
                assert_eq!(body["start"], true);
                assert_eq!(body["waitReady"], true);
                let mut n = self.0.lock().unwrap();
                *n += 1;
                let id = if *n == 1 {
                    assert_eq!(body["command"][0], "/bin/sh");
                    "smol_cmd_01"
                } else {
                    assert_eq!(body["command"], json!(["/bin/sh", "-c", "sleep 30"]));
                    "smol_worker_01"
                };
                ResponseTemplate::new(201)
                    .set_body_json(machine_info_json(id, "started", false, None))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(CreateMachineResp(Arc::clone(&create_counter)))
            .mount(&server)
            .await;

        for id in ["smol_cmd_01", "smol_worker_01"] {
            Mock::given(method("GET"))
                .and(path(format!("/v1/machines/{id}")))
                .and(bearer_token(TEST_SMOL_TOKEN))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(machine_info_json(id, "started", true, None)),
                )
                .mount(&server)
                .await;

            Mock::given(method("GET"))
                .and(path(format!("/v1/machines/{id}/usage")))
                .and(bearer_token(TEST_SMOL_TOKEN))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "machineId": id,
                    "from": "2026-12-01T00:00:00Z",
                    "to": "2026-12-03T00:00:10Z",
                    "usage": {},
                    "cost": {
                        "baseMicros": 700,
                        "cpuMicros": 500,
                        "memoryMicros": 300,
                        "execMicros": 0,
                        "totalMicros": 1500
                    }
                })))
                .mount(&server)
                .await;

            Mock::given(method("DELETE"))
                .and(path(format!("/v1/machines/{id}")))
                .and(bearer_token(TEST_SMOL_TOKEN))
                .respond_with(ResponseTemplate::new(204))
                .mount(&server)
                .await;

            struct DeletionPollResp {
                id: String,
                polls: Arc<Mutex<BTreeMap<String, usize>>>,
            }
            impl Respond for DeletionPollResp {
                fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                    let mut map = self.polls.lock().unwrap();
                    let count = map.entry(self.id.clone()).or_insert(0);
                    *count += 1;
                    let gone = *count >= 2;
                    ResponseTemplate::new(200).set_body_json(json!({
                        "machineId": self.id,
                        "executionGone": gone
                    }))
                }
            }

            Mock::given(method("GET"))
                .and(path(format!("/v1/machines/{id}/deletion")))
                .and(bearer_token(TEST_SMOL_TOKEN))
                .respond_with(DeletionPollResp {
                    id: id.to_string(),
                    polls: Arc::clone(&deletion_polls),
                })
                .mount(&server)
                .await;
        }

        struct PutFileResp(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for PutFileResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                self.0
                    .lock()
                    .unwrap()
                    .insert(req.url.path().to_string(), req.body.clone());
                ResponseTemplate::new(204)
            }
        }

        struct GetFileResp(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for GetFileResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                match self.0.lock().unwrap().get(req.url.path()) {
                    Some(bytes) => ResponseTemplate::new(200)
                        .set_body_raw(bytes.clone(), "application/octet-stream"),
                    None => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("PUT"))
            .and(path(
                "/v1/machines/smol_cmd_01/files/workspace/conformance.bin",
            ))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(PutFileResp(Arc::clone(&stored_files)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/v1/machines/smol_cmd_01/files/workspace/conformance.bin",
            ))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(GetFileResp(Arc::clone(&stored_files)))
            .mount(&server)
            .await;

        struct ExecResp;
        impl Respond for ExecResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let b64_out = BASE64_STANDARD.encode(b"conformance-ok");
                ResponseTemplate::new(200).set_body_json(json!({
                    "machineId": "smol_cmd_01",
                    "exitCode": 0,
                    "stdout": "truncated-fallback-ignored-when-b64-present",
                    "stderr": "",
                    "stdoutB64": b64_out,
                    "stderrB64": "",
                    "durationMs": 7
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v1/machines/smol_cmd_01/exec"))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(ExecResp)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/machines/smol_worker_01/stop"))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(machine_info_json(
                "smol_worker_01",
                "stopped",
                false,
                None,
            )))
            .mount(&server)
            .await;

        let provider = smol_for(&server.uri());
        let receipts = run_mode_aware_conformance(&provider, "alpine:3.20")
            .await
            .expect("smolmachines mode-aware conformance");
        assert_eq!(receipts.len(), 10);
        assert_eq!(provider.active_session_count(), 0);

        let mut destroy_count = 0;
        for rcpt in &receipts {
            assert_eq!(rcpt.provider, PROVIDER_ID);
            assert_eq!(rcpt.cost.billing_model, BillingModel::ActiveCpu);
            assert_eq!(
                rcpt.cost.pricing_catalog_version,
                DEFAULT_PRICING_CATALOG_VERSION
            );
            assert_no_canary_leak(rcpt, TEST_SMOL_TOKEN, "smolmachines control token");
            if rcpt.operation == SandboxOperation::Destroy {
                destroy_count += 1;
                assert_eq!(rcpt.cost.provider_reported_cost_usd, Some(0.0015));
            }
        }
        assert_eq!(destroy_count, 2);

        let polls = deletion_polls.lock().unwrap();
        assert_eq!(polls.get("smol_cmd_01").copied(), Some(2));
        assert_eq!(polls.get("smol_worker_01").copied(), Some(2));
    }

    #[tokio::test]
    async fn smolmachines_exec_decodes_untruncated_binary_stdout_and_stderr_b64() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(ResponseTemplate::new(201).set_body_json(machine_info_json(
                "smol_bin_01",
                "started",
                true,
                None,
            )))
            .mount(&server)
            .await;

        let expected_stdout = vec![0x00, 0xff, 0x1b, b'A', 0x00, 0x80];
        let expected_stderr = vec![0xfe, 0x00, b'E'];
        let out_b64 = BASE64_STANDARD.encode(&expected_stdout);
        let err_b64 = BASE64_STANDARD.encode(&expected_stderr);

        Mock::given(method("POST"))
            .and(path("/v1/machines/smol_bin_01/exec"))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "machineId": "smol_bin_01",
                "exitCode": 42,
                "stdout": "lossy",
                "stderr": "lossy-err",
                "stdoutB64": out_b64,
                "stderrB64": err_b64,
                "durationMs": 12
            })))
            .mount(&server)
            .await;

        let provider = smol_for(&server.uri());
        let mut req = CreateSandboxRequest::command("alpine:3.20");
        req.egress = EgressPolicy::Full;
        let created = provider.create(&req).await.expect("create");
        let exec_env = provider
            .exec(&created.data.sandbox_id, &ExecRequest::new(["/bin/true"]))
            .await
            .expect("binary exec");
        assert_eq!(exec_env.data.exit_code, 42);
        assert_eq!(exec_env.data.stdout, expected_stdout);
        assert_eq!(exec_env.data.stderr, expected_stderr);
    }

    #[tokio::test]
    async fn smolmachines_canary_scrubbing_conformance_scrubs_all_upstream_errors() {
        let healthy_server = MockServer::start().await;
        let failing_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .respond_with(ResponseTemplate::new(201).set_body_json(machine_info_json(
                "smol_canary_ok",
                "started",
                true,
                None,
            )))
            .mount(&healthy_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_canary_ok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(machine_info_json(
                "smol_canary_ok",
                "started",
                true,
                None,
            )))
            .mount(&healthy_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_canary_ok/usage"))
            .respond_with(ResponseTemplate::new(404).set_body_string(DEFAULT_CANARY_SECRET))
            .mount(&healthy_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/smol_canary_ok"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&healthy_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_canary_ok/deletion"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "machineId": "smol_canary_ok",
                "executionGone": true
            })))
            .mount(&healthy_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .respond_with(ResponseTemplate::new(502).set_body_json(json!({
                "error": "node_start_failed",
                "detail": format!("upstream leaked guest env {DEFAULT_CANARY_SECRET} and token {TEST_SMOL_TOKEN}")
            })))
            .mount(&failing_server)
            .await;

        let healthy = smol_for(&healthy_server.uri());
        let failing = smol_for(&failing_server.uri());

        run_canary_scrubbing_conformance(&healthy, &failing, "alpine:3.20", DEFAULT_CANARY_SECRET)
            .await
            .expect("canary scrubbing conformance");

        // Also verify file I/O (400 / 404 / 422) and status OOM error scrubbing.
        Mock::given(method("PUT"))
            .and(path("/v1/machines/smol_canary_ok/files/workspace/bad.txt"))
            .respond_with(
                ResponseTemplate::new(422)
                    .set_body_string(format!("managed file {DEFAULT_CANARY_SECRET}")),
            )
            .mount(&healthy_server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/machines/smol_canary_ok/files/workspace/missing.txt",
            ))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_string(format!("missing {DEFAULT_CANARY_SECRET}")),
            )
            .mount(&healthy_server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/machines/smol_canary_ok/files/workspace/badreq.txt",
            ))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_string(format!("bad path {DEFAULT_CANARY_SECRET}")),
            )
            .mount(&healthy_server)
            .await;

        let write_err = healthy
            .write_file(
                "smol_canary_ok",
                &FileWriteRequest {
                    path: "/workspace/bad.txt".to_string(),
                    contents: b"x".to_vec(),
                },
            )
            .await
            .expect_err("422 write must fail with FileIoError");
        assert_eq!(write_err.failure_code(), FailureCode::FileIoError);
        assert_error_no_canary_leak(&write_err, DEFAULT_CANARY_SECRET, "422 write_file");

        for bad_read in ["/workspace/missing.txt", "/workspace/badreq.txt"] {
            let read_err = healthy
                .read_file("smol_canary_ok", bad_read)
                .await
                .expect_err("404/400 read must fail with FileIoError");
            assert_eq!(read_err.failure_code(), FailureCode::FileIoError);
            assert_error_no_canary_leak(&read_err, DEFAULT_CANARY_SECRET, "404/400 read_file");
        }
    }

    #[tokio::test]
    async fn smolmachines_egress_policies_map_directly_onto_create_request_and_cleanup_on_boot_error(
    ) {
        let server = MockServer::start().await;
        let call_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let create_seq: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
        let ready_polls: Arc<Mutex<BTreeMap<String, usize>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        struct RecordingCreate {
            log: Arc<Mutex<Vec<String>>>,
            seq: Arc<Mutex<usize>>,
        }
        impl Respond for RecordingCreate {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let mut s = self.seq.lock().unwrap();
                *s += 1;
                let id = format!("smol_net_{}", *s);
                let net_summary = if v["network"]["mode"] == "allowCidrs" {
                    format!(
                        "allowCidrs hosts={:?} cidrs={:?}",
                        v["network"]["hosts"], v["network"]["cidrs"]
                    )
                } else {
                    v["network"]["mode"].as_str().unwrap_or("?").to_string()
                };
                let cmd0 = v["command"][0].as_str().unwrap_or("?");
                self.log.lock().unwrap().push(format!(
                    "POST /v1/machines id={id} net={net_summary} cmd0={cmd0}"
                ));
                ResponseTemplate::new(201)
                    .set_body_json(machine_info_json(&id, "started", false, None))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .respond_with(RecordingCreate {
                log: Arc::clone(&call_log),
                seq: Arc::clone(&create_seq),
            })
            .mount(&server)
            .await;

        for idx in 1..=5 {
            let id = format!("smol_net_{idx}");
            struct ReadyResp {
                id: String,
                log: Arc<Mutex<Vec<String>>>,
                polls: Arc<Mutex<BTreeMap<String, usize>>>,
            }
            impl Respond for ReadyResp {
                fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                    let mut m = self.polls.lock().unwrap();
                    let c = m.entry(self.id.clone()).or_insert(0);
                    *c += 1;
                    if self.id == "smol_net_5" && *c >= 2 {
                        self.log
                            .lock()
                            .unwrap()
                            .push(format!("GET /v1/machines/{} state=error", self.id));
                        let err_msg = format!("image pull failed {DEFAULT_CANARY_SECRET}");
                        return ResponseTemplate::new(200).set_body_json(machine_info_json(
                            &self.id,
                            "error",
                            false,
                            Some(&err_msg),
                        ));
                    }
                    let ready = *c >= 2;
                    self.log
                        .lock()
                        .unwrap()
                        .push(format!("GET /v1/machines/{} ready={ready}", self.id));
                    ResponseTemplate::new(200)
                        .set_body_json(machine_info_json(&self.id, "started", ready, None))
                }
            }

            Mock::given(method("GET"))
                .and(path(format!("/v1/machines/{id}")))
                .respond_with(ReadyResp {
                    id: id.clone(),
                    log: Arc::clone(&call_log),
                    polls: Arc::clone(&ready_polls),
                })
                .mount(&server)
                .await;

            struct ExecLogResp {
                id: String,
                log: Arc<Mutex<Vec<String>>>,
            }
            impl Respond for ExecLogResp {
                fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                    let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let cmd0 = v["command"][0].as_str().unwrap_or("?");
                    self.log
                        .lock()
                        .unwrap()
                        .push(format!("POST /v1/machines/{}/exec cmd0={cmd0}", self.id));
                    ResponseTemplate::new(200).set_body_json(json!({
                        "machineId": self.id,
                        "exitCode": 0,
                        "stdout": "ok",
                        "stderr": "",
                        "durationMs": 3
                    }))
                }
            }

            Mock::given(method("POST"))
                .and(path(format!("/v1/machines/{id}/exec")))
                .respond_with(ExecLogResp {
                    id: id.clone(),
                    log: Arc::clone(&call_log),
                })
                .mount(&server)
                .await;

            struct CleanupDeleteResp {
                id: String,
                log: Arc<Mutex<Vec<String>>>,
            }
            impl Respond for CleanupDeleteResp {
                fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                    self.log
                        .lock()
                        .unwrap()
                        .push(format!("DELETE /v1/machines/{}", self.id));
                    ResponseTemplate::new(204)
                }
            }

            Mock::given(method("DELETE"))
                .and(path(format!("/v1/machines/{id}")))
                .respond_with(CleanupDeleteResp {
                    id: id.clone(),
                    log: Arc::clone(&call_log),
                })
                .mount(&server)
                .await;
        }

        let provider = smol_for(&server.uri());

        // 1. Command mode + EgressPolicy::None -> `network: {"mode": "blocked"}` directly on create
        let cmd_none = CreateSandboxRequest::command("alpine:3.20");
        let h1 = provider.create(&cmd_none).await.expect("cmd none create");
        provider
            .exec(&h1.data.sandbox_id, &ExecRequest::new(["/bin/echo", "hi"]))
            .await
            .expect("cmd none exec");

        // 2. Command mode + EgressPolicy::Allowlist -> `network: {"mode": "allowCidrs", "cidrs": [], "hosts": [...]}` directly on create
        let mut cmd_allow = CreateSandboxRequest::command("alpine:3.20");
        cmd_allow.egress =
            EgressPolicy::Allowlist(vec!["api.github.com".into(), "pypi.org".into()]);
        let h2 = provider.create(&cmd_allow).await.expect("cmd allow create");
        provider
            .exec(
                &h2.data.sandbox_id,
                &ExecRequest::new(["/bin/echo", "allow"]),
            )
            .await
            .expect("cmd allow exec");

        // 3. Worker mode + EgressPolicy::Allowlist -> `allowCidrs` + `command: req.entrypoint` directly on create (1 RTT)
        let mut worker_allow = CreateSandboxRequest::worker(
            "alpine:3.20",
            vec!["/usr/local/bin/worker-daemon".into(), "--serve".into()],
        );
        worker_allow.egress = EgressPolicy::Allowlist(vec!["hooks.example.com".into()]);
        let _h3 = provider
            .spawn_worker(&worker_allow)
            .await
            .expect("worker allow create");

        // 4. Worker mode + EgressPolicy::Full -> `network: {"mode": "open"}` + `command: req.entrypoint` directly on create
        let mut worker_full =
            CreateSandboxRequest::worker("alpine:3.20", vec!["/usr/local/bin/full-worker".into()]);
        worker_full.egress = EgressPolicy::Full;
        let _h4 = provider
            .spawn_worker(&worker_full)
            .await
            .expect("worker full create");

        // 5. Readiness transition to `state: "error"` -> best-effort DELETE cleanup + scrubbed error receipt + session not stored
        let boot_fail_err = provider
            .create(&CreateSandboxRequest::command("alpine:3.20"))
            .await
            .expect_err("readiness state=error must fail create");
        assert_eq!(boot_fail_err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(boot_fail_err.diagnostic_step(), DiagnosticStep::Provision);
        assert_error_no_canary_leak(&boot_fail_err, DEFAULT_CANARY_SECRET, "boot error cleanup");
        assert_eq!(provider.active_session_count(), 4);

        let log = call_log.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                // 1: Command None
                "POST /v1/machines id=smol_net_1 net=blocked cmd0=/bin/sh",
                "GET /v1/machines/smol_net_1 ready=false",
                "GET /v1/machines/smol_net_1 ready=true",
                "POST /v1/machines/smol_net_1/exec cmd0=/bin/echo",
                // 2: Command Allowlist
                "POST /v1/machines id=smol_net_2 net=allowCidrs hosts=Array [String(\"api.github.com\"), String(\"pypi.org\")] cidrs=Array [] cmd0=/bin/sh",
                "GET /v1/machines/smol_net_2 ready=false",
                "GET /v1/machines/smol_net_2 ready=true",
                "POST /v1/machines/smol_net_2/exec cmd0=/bin/echo",
                // 3: Worker Allowlist (1 RTT create with allowCidrs + worker entrypoint)
                "POST /v1/machines id=smol_net_3 net=allowCidrs hosts=Array [String(\"hooks.example.com\")] cidrs=Array [] cmd0=/usr/local/bin/worker-daemon",
                "GET /v1/machines/smol_net_3 ready=false",
                "GET /v1/machines/smol_net_3 ready=true",
                // 4: Worker Full (1 RTT create with open + worker entrypoint)
                "POST /v1/machines id=smol_net_4 net=open cmd0=/usr/local/bin/full-worker",
                "GET /v1/machines/smol_net_4 ready=false",
                "GET /v1/machines/smol_net_4 ready=true",
                // 5: Readiness error -> best-effort DELETE
                "POST /v1/machines id=smol_net_5 net=blocked cmd0=/bin/sh",
                "GET /v1/machines/smol_net_5 ready=false",
                "GET /v1/machines/smol_net_5 state=error",
                "DELETE /v1/machines/smol_net_5",
            ]
        );
    }

    #[tokio::test]
    async fn smolmachines_destroy_requires_positive_deletion_execution_gone_and_fails_closed() {
        let server = MockServer::start().await;
        let deletion_mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("stuck_false"));
        let converge_counter: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
        let delete_status_code: Arc<Mutex<u16>> = Arc::new(Mutex::new(204));

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .respond_with(ResponseTemplate::new(201).set_body_json(machine_info_json(
                "smol_td_01",
                "started",
                true,
                None,
            )))
            .mount(&server)
            .await;

        // Even if regular `GET /v1/machines/{id}` returns 404 immediately after soft-delete,
        // `destroy` MUST NOT trust it and must instead consult `/v1/machines/{id}/deletion`!
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_td_01"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_td_01/usage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "machineId": "smol_td_01",
                "from": "2026-12-03T00:00:00Z",
                "to": "2026-12-03T00:01:00Z",
                "usage": {},
                "cost": {
                    "cpuMicros": 833,
                    "memoryMicros": 270,
                    "execMicros": 0,
                    "totalMicros": 41_103
                }
            })))
            .mount(&server)
            .await;

        struct DeleteResp(Arc<Mutex<u16>>);
        impl Respond for DeleteResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(*self.0.lock().unwrap())
            }
        }

        Mock::given(method("DELETE"))
            .and(path("/v1/machines/smol_td_01"))
            .respond_with(DeleteResp(Arc::clone(&delete_status_code)))
            .mount(&server)
            .await;

        struct DeletionPhaseResp {
            mode: Arc<Mutex<&'static str>>,
            counter: Arc<Mutex<usize>>,
        }
        impl Respond for DeletionPhaseResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                match *self.mode.lock().unwrap() {
                    "stuck_false" => ResponseTemplate::new(200).set_body_json(json!({
                        "machineId": "smol_td_01",
                        "executionGone": false
                    })),
                    "503" => ResponseTemplate::new(503)
                        .set_body_string(format!("node unreachable {DEFAULT_CANARY_SECRET}")),
                    "409" => ResponseTemplate::new(409)
                        .set_body_string(format!("placement changed {DEFAULT_CANARY_SECRET}")),
                    "404" => ResponseTemplate::new(404),
                    "converge" => {
                        let mut c = self.counter.lock().unwrap();
                        *c += 1;
                        ResponseTemplate::new(200).set_body_json(json!({
                            "machineId": "smol_td_01",
                            "executionGone": *c >= 3
                        }))
                    }
                    _ => ResponseTemplate::new(500),
                }
            }
        }

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_td_01/deletion"))
            .respond_with(DeletionPhaseResp {
                mode: Arc::clone(&deletion_mode),
                counter: Arc::clone(&converge_counter),
            })
            .mount(&server)
            .await;

        let provider = smol_for(&server.uri());
        let mut req = CreateSandboxRequest::command("alpine:3.20");
        req.egress = EgressPolicy::Full;
        provider.create(&req).await.expect("create");
        assert_eq!(provider.active_session_count(), 1);

        // (a) `executionGone: false` across all polls -> fails closed at Teardown, session retained.
        let timeout_err = provider
            .destroy("smol_td_01")
            .await
            .expect_err("executionGone=false must fail closed");
        assert_eq!(timeout_err.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(timeout_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert_eq!(provider.active_session_count(), 1);

        // (b) `503` on `/deletion` -> fails closed with Provider5xx at Teardown, session retained.
        *deletion_mode.lock().unwrap() = "503";
        let err_503 = provider
            .destroy("smol_td_01")
            .await
            .expect_err("503 on /deletion must fail closed");
        assert_eq!(err_503.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err_503.diagnostic_step(), DiagnosticStep::Teardown);
        assert_error_no_canary_leak(&err_503, DEFAULT_CANARY_SECRET, "deletion 503");
        assert_eq!(provider.active_session_count(), 1);

        // (c) `409` on `/deletion` -> fails closed immediately at Teardown, session retained.
        *deletion_mode.lock().unwrap() = "409";
        let err_409 = provider
            .destroy("smol_td_01")
            .await
            .expect_err("409 on /deletion must fail closed");
        assert_eq!(err_409.failure_code(), FailureCode::InternalError);
        assert_eq!(err_409.diagnostic_step(), DiagnosticStep::Teardown);
        assert_error_no_canary_leak(&err_409, DEFAULT_CANARY_SECRET, "deletion 409");
        assert_eq!(provider.active_session_count(), 1);

        // (d) `404` on `/deletion` after `204` DELETE -> NOT proof of deletion; fails closed!
        *deletion_mode.lock().unwrap() = "404";
        let err_404_after_204 = provider
            .destroy("smol_td_01")
            .await
            .expect_err("404 on /deletion after 204 DELETE must fail closed");
        assert_eq!(
            err_404_after_204.diagnostic_step(),
            DiagnosticStep::Teardown
        );
        assert_eq!(provider.active_session_count(), 1);

        // (e) `DELETE` 404 + `/deletion` `executionGone: false -> false -> true` -> converges & records usage cost!
        *delete_status_code.lock().unwrap() = 404;
        *deletion_mode.lock().unwrap() = "converge";
        let destroyed = provider
            .destroy("smol_td_01")
            .await
            .expect("converging executionGone=true must confirm teardown");
        assert!(destroyed.receipt.outcome.ok);
        assert_eq!(
            destroyed.receipt.cost.provider_reported_cost_usd,
            Some(0.041103)
        );
        assert_eq!(*converge_counter.lock().unwrap(), 3);
        assert_eq!(provider.active_session_count(), 0);

        // (f) `DELETE` 404 + `/deletion` 404 (never existed in account) -> confirmed idempotently.
        *deletion_mode.lock().unwrap() = "404";
        let idempotent = provider
            .destroy("smol_never_existed_01")
            .await
            .expect("DELETE 404 + /deletion 404 confirms never-existed machine");
        assert!(idempotent.receipt.outcome.ok);
    }

    #[tokio::test]
    async fn smolmachines_enforces_workload_modes_and_maps_status_states() {
        let server = MockServer::start().await;
        let state_json: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(machine_info_json(
            "smol_worker_st",
            "started",
            true,
            None,
        )));

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .respond_with(ResponseTemplate::new(201).set_body_json(machine_info_json(
                "smol_worker_st",
                "started",
                true,
                None,
            )))
            .mount(&server)
            .await;

        struct DynamicStatusResp(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicStatusResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_worker_st"))
            .respond_with(DynamicStatusResp(Arc::clone(&state_json)))
            .mount(&server)
            .await;

        let provider = smol_for(&server.uri());
        let mut worker_req =
            CreateSandboxRequest::worker("alpine:3.20", vec!["/bin/sleep".into(), "10".into()]);
        worker_req.egress = EgressPolicy::Full;
        provider
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker");

        // Worker rejects Command-only RPCs (`exec`, `write_file`, `read_file`).
        assert_eq!(
            provider
                .exec("smol_worker_st", &ExecRequest::new(["/bin/true"]))
                .await
                .unwrap_err()
                .failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            provider
                .write_file(
                    "smol_worker_st",
                    &FileWriteRequest {
                        path: "/workspace/a.txt".into(),
                        contents: b"1".to_vec(),
                    },
                )
                .await
                .unwrap_err()
                .failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            provider
                .read_file("smol_worker_st", "/workspace/a.txt")
                .await
                .unwrap_err()
                .failure_code(),
            FailureCode::CapabilityUnsatisfied
        );

        // Status mappings: `started` + `ready: false` -> `Pending`.
        *state_json.lock().unwrap() = machine_info_json("smol_worker_st", "started", false, None);
        let st_pending = provider.status("smol_worker_st").await.unwrap();
        assert_eq!(st_pending.data.state, SandboxState::Pending);

        // `paused` -> `Draining`.
        *state_json.lock().unwrap() = machine_info_json("smol_worker_st", "paused", false, None);
        let st_draining = provider.status("smol_worker_st").await.unwrap();
        assert_eq!(st_draining.data.state, SandboxState::Draining);

        // `error` with OOM reason -> `Failed` + `OomKilled` without leaking raw error text.
        let oom_msg = format!("guest cgroup OOM killed ({DEFAULT_CANARY_SECRET})");
        *state_json.lock().unwrap() =
            machine_info_json("smol_worker_st", "error", false, Some(&oom_msg));
        let st_oom = provider.status("smol_worker_st").await.unwrap();
        assert_eq!(st_oom.data.state, SandboxState::Failed);
        assert_eq!(st_oom.data.failure_code, Some(FailureCode::OomKilled));
        assert_no_canary_leak(&st_oom, DEFAULT_CANARY_SECRET, "status OOM error text");

        // `stopped` in Worker mode with non-OOM error -> `Failed` + `WorkerEntrypointFailed`.
        *state_json.lock().unwrap() =
            machine_info_json("smol_worker_st", "stopped", false, Some("exit status 1"));
        let st_worker_err = provider.status("smol_worker_st").await.unwrap();
        assert_eq!(st_worker_err.data.state, SandboxState::Failed);
        assert_eq!(
            st_worker_err.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
    }

    #[tokio::test]
    async fn smolmachines_propagates_guest_resources_and_high_water_peak_memory_mb() {
        let server = MockServer::start().await;
        let state_json: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({
            "id": "smol_peak_01",
            "state": "started",
            "ready": true,
            "resources": { "cpus": 2, "memoryMb": 2048, "diskGb": 10 }
        })));
        let metrics_json: Arc<Mutex<serde_json::Value>> =
            Arc::new(Mutex::new(json!({ "rssMb": 240, "memoryMb": 180 })));

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "smol_peak_01",
                "state": "started",
                "ready": true,
                "resources": { "cpus": 2, "memoryMb": 2048, "diskGb": 10 }
            })))
            .mount(&server)
            .await;

        struct DynamicJsonResp(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicJsonResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_peak_01"))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(DynamicJsonResp(Arc::clone(&state_json)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_peak_01/metrics"))
            .and(bearer_token(TEST_SMOL_TOKEN))
            .respond_with(DynamicJsonResp(Arc::clone(&metrics_json)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_peak_01/usage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "cost": { "totalMicros": 900 }
            })))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/v1/machines/smol_peak_01"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_peak_01/deletion"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "executionGone": true
            })))
            .mount(&server)
            .await;

        let provider = smol_for(&server.uri());
        let mut req = CreateSandboxRequest::command("alpine:3.20");
        req.resources = ResourceSpec::new(1.0, 512);
        let created = provider.create(&req).await.expect("create");
        assert_eq!(created.receipt.resources.vcpu, 2.0);
        assert_eq!(created.receipt.resources.memory_mb, 2048);

        let expected_resources = ResourceSpec {
            vcpu: 2.0,
            memory_mb: 2048,
            disk_mb: Some(10_240),
            gpu: None,
        };

        // 1. Running status reads `rssMb` = 240 and upstream `MachineInfo.resources`.
        let st1 = provider.status("smol_peak_01").await.unwrap();
        assert_eq!(st1.data.resources, Some(expected_resources.clone()));
        assert_eq!(st1.data.peak_memory_mb, Some(240));
        assert_eq!(st1.receipt.resources.peak_memory_mb, Some(240));

        // 2. When `rssMb` is 0/absent, falls back to `memoryMb` = 310 and updates high-water mark.
        *metrics_json.lock().unwrap() = json!({ "rssMb": 0, "memoryMb": 310 });
        let st2 = provider.status("smol_peak_01").await.unwrap();
        assert_eq!(st2.data.peak_memory_mb, Some(310));
        assert_eq!(st2.receipt.resources.peak_memory_mb, Some(310));

        // 3. Lower subsequent sample (150 MiB) keeps high-water mark at 310 MiB.
        *metrics_json.lock().unwrap() = json!({ "rssMb": 150 });
        let st3 = provider.status("smol_peak_01").await.unwrap();
        assert_eq!(st3.data.peak_memory_mb, Some(310));

        // 4. OOM error state skips live metrics fetch and retains both `resources` and high-water mark.
        *state_json.lock().unwrap() = json!({
            "id": "smol_peak_01",
            "state": "error",
            "ready": false,
            "error": "oom killed",
            "resources": { "cpus": 2, "memoryMb": 2048, "diskGb": 10 }
        });
        *metrics_json.lock().unwrap() = json!({ "rssMb": 999 });
        let st_oom = provider.status("smol_peak_01").await.unwrap();
        assert_eq!(st_oom.data.state, SandboxState::Failed);
        assert_eq!(st_oom.data.failure_code, Some(FailureCode::OomKilled));
        assert_eq!(st_oom.data.resources, Some(expected_resources));
        assert_eq!(st_oom.data.peak_memory_mb, Some(310));

        // 5. `destroy` samples `/metrics` right before `DELETE` and attaches high-water mark onto Receipt.
        *metrics_json.lock().unwrap() = json!({ "rssMb": 415 });
        let destroyed = provider.destroy("smol_peak_01").await.unwrap();
        assert_eq!(destroyed.receipt.resources.peak_memory_mb, Some(415));
        assert_eq!(
            destroyed.receipt.cost.provider_reported_cost_usd,
            Some(0.0009)
        );
    }

    #[tokio::test]
    async fn smolmachines_delayed_metrics_timeout_preserves_prior_peak_and_never_blocks_destroy() {
        let server = MockServer::start().await;
        let stall_telemetry = Arc::new(Mutex::new(false));
        let delete_calls = Arc::new(Mutex::new(0usize));

        Mock::given(method("POST"))
            .and(path("/v1/machines"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "smol_stall_01",
                "state": "running",
                "ready": true,
                "resources": { "cpus": 2, "memoryMb": 2048, "diskGb": 10 }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_stall_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "smol_stall_01",
                "state": "running",
                "ready": true,
                "resources": { "cpus": 2, "memoryMb": 2048, "diskGb": 10 }
            })))
            .mount(&server)
            .await;

        struct StallableMetricsResponder(Arc<Mutex<bool>>);
        impl Respond for StallableMetricsResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let tpl = ResponseTemplate::new(200).set_body_json(json!({ "rssMb": 256 }));
                if *self.0.lock().unwrap() {
                    tpl.set_delay(Duration::from_secs(5))
                } else {
                    tpl
                }
            }
        }

        struct StallableUsageResponder(Arc<Mutex<bool>>);
        impl Respond for StallableUsageResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let tpl = ResponseTemplate::new(200).set_body_json(json!({
                    "cost": { "totalMicros": 500 }
                }));
                if *self.0.lock().unwrap() {
                    tpl.set_delay(Duration::from_secs(5))
                } else {
                    tpl
                }
            }
        }

        struct CountingDeleteResponder(Arc<Mutex<usize>>);
        impl Respond for CountingDeleteResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                *self.0.lock().unwrap() += 1;
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        }

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_stall_01/metrics"))
            .respond_with(StallableMetricsResponder(Arc::clone(&stall_telemetry)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_stall_01/usage"))
            .respond_with(StallableUsageResponder(Arc::clone(&stall_telemetry)))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/v1/machines/smol_stall_01"))
            .respond_with(CountingDeleteResponder(Arc::clone(&delete_calls)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_stall_01/deletion"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "executionGone": true
            })))
            .mount(&server)
            .await;

        let provider = smol_for(&server.uri()).with_telemetry_timeout(Duration::from_millis(40));
        let created = provider
            .create(&CreateSandboxRequest::command("alpine:3.20"))
            .await
            .expect("create");
        assert_eq!(created.data.sandbox_id, "smol_stall_01");

        // 1. Initial status records `peak_memory_mb = Some(256)`.
        let st1 = provider.status("smol_stall_01").await.expect("status 1");
        assert_eq!(st1.data.peak_memory_mb, Some(256));

        // 2. Stall both `/metrics` and `/usage` for 5s; `status` and `destroy` must complete well
        //    within 1s, send `DELETE /v1/machines/smol_stall_01`, and retain prior `Some(256)`.
        *stall_telemetry.lock().unwrap() = true;
        let st_stalled =
            tokio::time::timeout(Duration::from_secs(1), provider.status("smol_stall_01"))
                .await
                .expect("status must not hang on stalled /metrics")
                .expect("status ok");
        assert_eq!(st_stalled.data.peak_memory_mb, Some(256));

        let destroyed =
            tokio::time::timeout(Duration::from_secs(1), provider.destroy("smol_stall_01"))
                .await
                .expect("destroy must not hang on stalled /metrics or /usage")
                .expect("destroy ok");
        assert_eq!(*delete_calls.lock().unwrap(), 1);
        assert_eq!(destroyed.receipt.resources.peak_memory_mb, Some(256));
        assert_eq!(destroyed.receipt.cost.provider_reported_cost_usd, None);
    }

    #[tokio::test]
    async fn smolmachines_cold_attached_session_retains_peak_memory_across_lower_samples_failure_and_destroy(
    ) {
        let server = MockServer::start().await;
        let state_json: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({
            "id": "smol_cold_attach_01",
            "state": "running",
            "ready": true
        })));
        let metrics_mode: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(Some(310)));

        struct DynamicStatusResp(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicStatusResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        struct DynamicMetricsResp(Arc<Mutex<Option<u64>>>);
        impl Respond for DynamicMetricsResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                match *self.0.lock().unwrap() {
                    Some(mb) => ResponseTemplate::new(200).set_body_json(json!({ "rssMb": mb })),
                    None => ResponseTemplate::new(503),
                }
            }
        }

        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_cold_attach_01"))
            .respond_with(DynamicStatusResp(Arc::clone(&state_json)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_cold_attach_01/metrics"))
            .respond_with(DynamicMetricsResp(Arc::clone(&metrics_mode)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_cold_attach_01/usage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "cost": { "totalMicros": 400 }
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/smol_cold_attach_01"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/smol_cold_attach_01/deletion"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "executionGone": true
            })))
            .mount(&server)
            .await;

        // Cold provider never called `create()`; `active_session_count()` remains 0 and
        // unobserved upstream `resources` remains `None` (never fabricated).
        let cold_provider =
            smol_for(&server.uri()).with_telemetry_timeout(Duration::from_millis(50));
        assert_eq!(cold_provider.active_session_count(), 0);

        // 1. Initial cold status observes 310 MiB peak without fabricating `resources`.
        let st1 = cold_provider
            .status("smol_cold_attach_01")
            .await
            .expect("cold status 1");
        assert_eq!(st1.data.state, SandboxState::Running);
        assert_eq!(st1.data.resources, None);
        assert_eq!(st1.data.peak_memory_mb, Some(310));
        assert_eq!(st1.receipt.resources.peak_memory_mb, Some(310));
        assert!(st1.receipt.outcome.ok);
        assert_eq!(cold_provider.active_session_count(), 0);

        // 2. Subsequent lower sample (150 MiB) retains monotonic high-water mark of 310 MiB.
        *metrics_mode.lock().unwrap() = Some(150);
        let st2 = cold_provider
            .status("smol_cold_attach_01")
            .await
            .expect("cold status 2");
        assert_eq!(st2.data.peak_memory_mb, Some(310));
        assert_eq!(st2.receipt.resources.peak_memory_mb, Some(310));

        // 3. Unavailable `/metrics` (HTTP 503) still retains 310 MiB.
        *metrics_mode.lock().unwrap() = None;
        let st3 = cold_provider
            .status("smol_cold_attach_01")
            .await
            .expect("cold status 3");
        assert_eq!(st3.data.peak_memory_mb, Some(310));
        assert_eq!(st3.receipt.resources.peak_memory_mb, Some(310));

        // 4. Transition to `error` (`SandboxState::Failed`) retains 310 MiB and emits a failure receipt.
        *state_json.lock().unwrap() = json!({
            "id": "smol_cold_attach_01",
            "state": "error",
            "ready": false,
            "error": "oom killed"
        });
        let st_failed = cold_provider
            .status("smol_cold_attach_01")
            .await
            .expect("cold failed status");
        assert_eq!(st_failed.data.state, SandboxState::Failed);
        assert_eq!(st_failed.data.failure_code, Some(FailureCode::OomKilled));
        assert_eq!(st_failed.data.peak_memory_mb, Some(310));
        assert_eq!(st_failed.receipt.resources.peak_memory_mb, Some(310));
        assert!(!st_failed.receipt.outcome.ok);
        assert_eq!(
            st_failed.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );

        // 5. `destroy` preserves 310 MiB on the Destroy receipt even when `/metrics` is unavailable,
        //    and removes the machine from `observed_telemetry` once deletion is confirmed.
        let destroyed = cold_provider
            .destroy("smol_cold_attach_01")
            .await
            .expect("cold destroy");
        assert_eq!(destroyed.receipt.resources.peak_memory_mb, Some(310));
        assert!(destroyed.receipt.outcome.ok);
        assert!(cold_provider
            .observed_telemetry("smol_cold_attach_01")
            .is_none());
    }
}
