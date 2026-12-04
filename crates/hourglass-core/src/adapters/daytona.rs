//! Daytona cloud sandbox adapter (`https://app.daytona.io/api` + Toolbox runtime proxy).
//!
//! Implements [`SandboxProvider`] for Daytona isolated workspaces (`Command` + `Worker` modes,
//! `OsEnvironment::Linux`, `IsolationTier::Container`, `BillingModel::Uptime`,
//! `warm_pool_supported = true`, `snapshot_pause_supported = true`):
//! - Control-plane requests (`POST /sandbox`, `GET /sandbox/{id}`, `POST /sandbox/{id}/stop`,
//!   `DELETE /sandbox/{id}`) authenticate with `Authorization: Bearer <DAYTONA_API_KEY>`.
//! - Toolbox requests (`POST /{id}/process/execute`, `POST /{id}/files/upload`,
//!   `GET /{id}/files/download`) target `{toolbox_base_url}` (or per-sandbox `toolboxProxyUrl`)
//!   with `/workspace` confinement.
//! - Guest `SecretEnvMap` values are injected exclusively into guest `env`; `DAYTONA_API_KEY`
//!   never enters guest payloads, and non-2xx upstream response bodies are discarded immediately.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::adapters::common::{
    argv_to_posix_command, build_provider_receipt, elapsed_ms, is_valid_sandbox_id,
    map_reqwest_transport_error, map_upstream_http_status, normalize_workspace_path,
    percent_encode_component, require_valid_sandbox_id, resolve_provider_gpu_allocation,
    validate_exec_argv,
};
use crate::config::{DaytonaProviderConfig, PricingCatalog};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    canonicalize_gpu_model, known_gpu_model_vram_gb, BillingModel, CapabilityDescriptor,
    CreateSandboxRequest, EgressCapability, EgressPolicy, ExecOutput, ExecRequest,
    FileReadResponse, FileWriteRequest, GpuSpec, IsolationTier, OsEnvironment, OutcomeEnvelope,
    Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec, SandboxHandle, SandboxOperation,
    SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Daytona Sandboxes.
pub const PROVIDER_ID: &str = "daytona";

const DEFAULT_TEARDOWN_POLL_ATTEMPTS: usize = 50;
const DEFAULT_TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Default, Clone)]
struct PartialDaytonaResources {
    vcpu: Option<f64>,
    memory_mb: Option<u64>,
    disk_mb: Option<u64>,
    /// `None` = omitted upstream; `Some(None)` = explicit `gpu: 0`; `Some(Some(spec))` = observed GPU.
    gpu: Option<Option<GpuSpec>>,
}

impl PartialDaytonaResources {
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
        match (self.gpu.as_mut(), newer.gpu) {
            (_, Some(None)) => self.gpu = Some(None),
            (Some(Some(existing_gpu)), Some(Some(mut newer_gpu))) => {
                if newer_gpu.min_vram_gb.is_none() {
                    newer_gpu.min_vram_gb = existing_gpu.min_vram_gb;
                }
                self.gpu = Some(Some(newer_gpu));
            }
            (_, Some(Some(newer_gpu))) => self.gpu = Some(Some(newer_gpu)),
            (_, None) => {}
        }
    }

    fn resolve(&self, fallback_gpu: Option<&GpuSpec>) -> Option<ResourceSpec> {
        let gpu = match &self.gpu {
            Some(explicit) => explicit.clone(),
            None => fallback_gpu.cloned(),
        };
        Some(ResourceSpec {
            vcpu: self.vcpu?,
            memory_mb: self.memory_mb?,
            disk_mb: self.disk_mb,
            gpu,
        })
    }
}

#[derive(Debug, Clone)]
struct DaytonaSession {
    mode: WorkloadMode,
    toolbox_base_url: Option<String>,
    resources: ResourceSpec,
    partial_resources: PartialDaytonaResources,
    observed_resources: Option<ResourceSpec>,
    accumulated_active_ms: u64,
    active_since: Option<Instant>,
    last_billed_at: Option<Instant>,
    paused_at: Option<Instant>,
}

fn duration_ms_between(start: Instant, end: Instant) -> u64 {
    end.checked_duration_since(start)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Daytona [`SandboxProvider`] implementation (`Linux`, `Container`, `Uptime`).
pub struct DaytonaProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: DaytonaProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    teardown_poll_attempts: usize,
    teardown_poll_interval: Duration,
    sessions: RwLock<HashMap<String, DaytonaSession>>,
    seeded_fallbacks: RwLock<HashMap<String, (WorkloadMode, ResourceSpec)>>,
}

impl std::fmt::Debug for DaytonaProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaytonaProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("target", &self.config.target)
            .field("has_pricing_catalog", &self.pricing_catalog.is_some())
            .finish()
    }
}

impl DaytonaProvider {
    /// Returns the static capability posture for Daytona Sandboxes.
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::Container,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: true,
            gpu_models: vec![
                "T4".to_string(),
                "L4".to_string(),
                "A10G".to_string(),
                "RTX-4090".to_string(),
                "L40S".to_string(),
                "A100-40GB".to_string(),
                "A100-80GB".to_string(),
                "H100".to_string(),
                "RTX-PRO-6000".to_string(),
            ],
            max_gpus: 8,
        }
    }

    /// Creates a [`DaytonaProvider`] with default configuration and built-in [`PricingCatalog`].
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            DaytonaProviderConfig {
                enabled: true,
                ..DaytonaProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`DaytonaProvider`] with explicit [`DaytonaProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: DaytonaProviderConfig,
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
            seeded_fallbacks: RwLock::new(HashMap::new()),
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
                    .unwrap_or(&api_base_url)
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                let toolbox = self
                    .config
                    .toolbox_base_url
                    .as_deref()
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
                Ok((key, api, toolbox, self.config.target.clone().or(target)))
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

    fn session(&self, sandbox_id: &str) -> Option<DaytonaSession> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    fn session_or_seeded(
        &self,
        sandbox_id: &str,
        default_mode: WorkloadMode,
    ) -> (Option<DaytonaSession>, WorkloadMode, ResourceSpec) {
        let session = self.session(sandbox_id);
        if let Some(ref s) = session {
            return (session.clone(), s.mode, s.resources.clone());
        }
        if let Some((mode, res)) = self
            .seeded_fallbacks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
        {
            return (None, mode, res);
        }
        (None, default_mode, ResourceSpec::default())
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
            session.paused_at = None;
            session.active_since = Some(op_started.min(now));
            session.last_billed_at = Some(now);
            op_ms
        }
    }

    fn pause_session_on_drain(
        &self,
        sandbox_id: &str,
        drain_ms: u64,
        resources_spec: &ResourceSpec,
    ) -> (Option<u64>, u64) {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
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
                DaytonaSession {
                    mode: WorkloadMode::Worker,
                    toolbox_base_url: None,
                    resources: resources_spec.clone(),
                    partial_resources: PartialDaytonaResources::default(),
                    observed_resources: None,
                    accumulated_active_ms: drain_ms.max(1),
                    active_since: None,
                    last_billed_at: None,
                    paused_at: Some(now),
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
        self.seeded_fallbacks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);
        match removed {
            Some(s) => {
                if s.active_since.is_some() {
                    s.last_billed_at
                        .map(|t| duration_ms_between(t, now))
                        .unwrap_or(teardown_ms)
                } else {
                    0
                }
            }
            None => teardown_ms,
        }
    }

    async fn ensure_session(
        &self,
        sandbox_id: &str,
        fallback_mode: WorkloadMode,
        step: DiagnosticStep,
        operation: SandboxOperation,
        api_key: &str,
        api_base: &str,
    ) -> Result<DaytonaSession, HourglassError> {
        if let Some(existing) = self.session(sandbox_id) {
            return Ok(existing);
        }

        let seeded = self
            .seeded_fallbacks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned();
        let fallback_mode = seeded.as_ref().map(|(m, _)| *m).unwrap_or(fallback_mode);
        let fallback_resources = seeded.as_ref().map(|(_, r)| r.clone()).unwrap_or_default();
        let fallback_gpu = seeded.as_ref().and_then(|(_, r)| r.gpu.as_ref());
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
        let parsed_partial = parse_partial_daytona_resources(
            parsed.cpu,
            parsed.memory_mb,
            parsed.memory,
            parsed.disk_mb,
            parsed.disk,
            parsed.gpu,
            parsed.gpu_type.as_deref(),
            fallback_gpu,
        );
        let observed_resources = parsed_partial.resolve(fallback_gpu);
        let mut metered_resources = observed_resources
            .clone()
            .unwrap_or_else(|| fallback_resources.clone());
        if let Some(explicit) = &parsed_partial.gpu {
            metered_resources.gpu = explicit.clone();
        }

        let now = Instant::now();
        let state = map_daytona_state(parsed.state.as_deref());
        let is_inactive = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        let recovered = DaytonaSession {
            mode: fallback_mode,
            toolbox_base_url: toolbox_base_url.clone(),
            resources: metered_resources,
            partial_resources: parsed_partial.clone(),
            observed_resources,
            accumulated_active_ms: 0,
            active_since: (!is_inactive).then_some(now),
            last_billed_at: (!is_inactive).then_some(now),
            paused_at: is_inactive.then_some(now),
        };

        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
            let fb_gpu = existing.resources.gpu.clone();
            existing.partial_resources.merge_from(parsed_partial);
            if let Some(obs) = existing.partial_resources.resolve(fb_gpu.as_ref()) {
                existing.observed_resources = Some(obs.clone());
                existing.resources = obs;
            } else if let Some(ref explicit) = existing.partial_resources.gpu {
                existing.resources.gpu = explicit.clone();
            }
            if existing.toolbox_base_url.is_none() {
                existing.toolbox_base_url = toolbox_base_url;
            }
            let updated = existing.clone();
            drop(guard);
            if let Some(entry) = self
                .seeded_fallbacks
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(sandbox_id)
            {
                entry.1 = updated.resources.clone();
            }
            return Ok(updated);
        }
        guard.insert(sandbox_id.to_string(), recovered.clone());
        drop(guard);
        if let Some(entry) = self
            .seeded_fallbacks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(sandbox_id)
        {
            entry.1 = recovered.resources.clone();
        }
        Ok(recovered)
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
struct DaytonaCreateRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<&'a str>,
    env: &'a BTreeMap<String, String>,
    network_block_all: bool,
    auto_stop_interval: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entrypoint: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu_type: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaytonaCreateResponse {
    id: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default, alias = "toolbox_proxy_url")]
    toolbox_proxy_url: Option<String>,
    #[serde(default, alias = "vcpu")]
    cpu: Option<f64>,
    #[serde(default, alias = "memoryGiB", alias = "memory_gib")]
    memory: Option<f64>,
    #[serde(default, alias = "memory_mb")]
    memory_mb: Option<u64>,
    #[serde(default, alias = "diskGiB", alias = "disk_gib")]
    disk: Option<f64>,
    #[serde(default, alias = "disk_mb")]
    disk_mb: Option<u64>,
    #[serde(default)]
    gpu: Option<u32>,
    #[serde(default, alias = "gpu_type")]
    gpu_type: Option<Vec<String>>,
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
    #[serde(default, alias = "vcpu")]
    cpu: Option<f64>,
    #[serde(default, alias = "memoryGiB", alias = "memory_gib")]
    memory: Option<f64>,
    #[serde(default, alias = "memory_mb")]
    memory_mb: Option<u64>,
    #[serde(default, alias = "diskGiB", alias = "disk_gib")]
    disk: Option<f64>,
    #[serde(default, alias = "disk_mb")]
    disk_mb: Option<u64>,
    #[serde(default)]
    gpu: Option<u32>,
    #[serde(default, alias = "gpu_type")]
    gpu_type: Option<Vec<String>>,
}

fn daytona_gpu_type_to_canonical(raw: &str) -> Option<&'static str> {
    if !crate::types::is_safe_gpu_model_id(raw.trim()) {
        return None;
    }
    match canonicalize_gpu_model(raw).as_str() {
        "T4" => Some("T4"),
        "L4" => Some("L4"),
        "A10G" => Some("A10G"),
        "RTX-4090" => Some("RTX-4090"),
        "L40S" => Some("L40S"),
        "A100-40GB" => Some("A100-40GB"),
        "A100-80GB" => Some("A100-80GB"),
        "H100" => Some("H100"),
        "RTX-PRO-6000" => Some("RTX-PRO-6000"),
        _ => None,
    }
}

fn daytona_observed_gpu_satisfies_request(
    req_gpu: &GpuSpec,
    observed_count: Option<u32>,
    observed_types: Option<&[String]>,
) -> bool {
    if let Some(count) = observed_count {
        if count < req_gpu.count {
            return false;
        }
    }
    if let Some(types) = observed_types.filter(|list| list.iter().any(|s| !s.trim().is_empty())) {
        let Some(obs_canon) = types.iter().find_map(|s| daytona_gpu_type_to_canonical(s)) else {
            return false;
        };
        if let Some(ref wanted) = req_gpu.model {
            if canonicalize_gpu_model(wanted) != obs_canon {
                return false;
            }
        }
        if let (Some(req_vram), Some(obs_vram)) =
            (req_gpu.min_vram_gb, known_gpu_model_vram_gb(obs_canon))
        {
            if obs_vram < req_vram {
                return false;
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn parse_partial_daytona_resources(
    cpu: Option<f64>,
    memory_mb: Option<u64>,
    memory_gib: Option<f64>,
    disk_mb: Option<u64>,
    disk_gib: Option<f64>,
    gpu_count: Option<u32>,
    gpu_types: Option<&[String]>,
    fallback_gpu: Option<&GpuSpec>,
) -> PartialDaytonaResources {
    let parsed_cpu = cpu.filter(|&c| c.is_finite() && c > 0.0);
    let parsed_mem_mb = memory_mb.filter(|&m| m > 0).or_else(|| {
        memory_gib
            .filter(|&g| g.is_finite() && g > 0.0)
            .map(|g| (g * 1024.0).round() as u64)
            .filter(|&m| m > 0)
    });
    let parsed_disk_mb = disk_mb.filter(|&d| d > 0).or_else(|| {
        disk_gib
            .filter(|&g| g.is_finite() && g > 0.0)
            .map(|g| (g * 1024.0).round() as u64)
            .filter(|&d| d > 0)
    });
    let has_explicit_gpu_types =
        gpu_types.is_some_and(|list| list.iter().any(|s| !s.trim().is_empty()));
    let observed_model = gpu_types
        .and_then(|list| list.iter().find_map(|s| daytona_gpu_type_to_canonical(s)))
        .map(str::to_string);
    let parsed_gpu = match gpu_count {
        Some(0) => Some(None),
        Some(count) => Some(Some(GpuSpec {
            model: if has_explicit_gpu_types {
                observed_model
            } else {
                fallback_gpu.and_then(|g| g.model.clone())
            },
            count,
            min_vram_gb: fallback_gpu.and_then(|g| g.min_vram_gb),
        })),
        None => observed_model.map(|model| {
            Some(GpuSpec {
                model: Some(model),
                count: fallback_gpu.map(|g| g.count).unwrap_or(1),
                min_vram_gb: fallback_gpu.and_then(|g| g.min_vram_gb),
            })
        }),
    };
    PartialDaytonaResources {
        vcpu: parsed_cpu,
        memory_mb: parsed_mem_mb,
        disk_mb: parsed_disk_mb,
        gpu: parsed_gpu,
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

#[async_trait]
impl SandboxProvider for DaytonaProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    fn seed_known_sandbox(
        &self,
        sandbox_id: &str,
        mode: WorkloadMode,
        resources: &ResourceSpec,
    ) -> bool {
        if !is_valid_sandbox_id(sandbox_id) {
            return false;
        }
        self.seeded_fallbacks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sandbox_id.to_string(), (mode, resources.clone()));
        true
    }

    fn current_sandbox_resources(&self, sandbox_id: &str) -> Option<ResourceSpec> {
        let session = self.session(sandbox_id)?;
        session.observed_resources.or_else(|| {
            session
                .partial_resources
                .gpu
                .as_ref()
                .map(|_| session.resources)
        })
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let operation = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };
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
                    &req.resources,
                ));
            }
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

        let caller_requested_gpu = crate::types::resolve_requested_gpu(req).ok().flatten();
        let allocated_gpu = resolve_provider_gpu_allocation(
            &self.capabilities,
            BillingModel::Uptime,
            self.pricing_catalog.as_ref(),
            req,
            operation,
            None,
        )?;
        let mut requested_resources = req.resources.clone();
        requested_resources.gpu = allocated_gpu.clone();

        let (api_key, api_base, _toolbox_base, target) =
            self.resolve_creds(None, req.mode, operation, &requested_resources)?;

        let resolved_image = {
            let trimmed = req.image.trim();
            let candidate = trimmed
                .strip_prefix("daytona://")
                .map(str::trim)
                .unwrap_or(trimmed);
            (!candidate.is_empty()).then_some(candidate)
        };
        let gpu_count_wire = allocated_gpu.as_ref().map(|g| g.count);
        let gpu_type_wire = allocated_gpu
            .as_ref()
            .and_then(|g| g.model.as_ref())
            .map(|m| vec![m.clone()]);

        let payload = DaytonaCreateRequest {
            image: resolved_image,
            env: req.env.expose_for_guest_injection(),
            network_block_all,
            auto_stop_interval: req.ttl_secs.div_ceil(60).max(1),
            target: target.as_deref(),
            entrypoint: (req.mode == WorkloadMode::Worker && !req.entrypoint.is_empty())
                .then_some(req.entrypoint.as_slice()),
            gpu: gpu_count_wire,
            gpu_type: gpu_type_wire,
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
                self.attach_failure_receipt(hg_err, None, req.mode, operation, &requested_resources)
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
                &requested_resources,
            ));
        }

        let created: DaytonaCreateResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &requested_resources)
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
                &requested_resources,
            ));
        }

        let session_toolbox = created
            .toolbox_proxy_url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());

        let created_partial = parse_partial_daytona_resources(
            created.cpu,
            created.memory_mb,
            created.memory,
            created.disk_mb,
            created.disk,
            created.gpu,
            created.gpu_type.as_deref(),
            allocated_gpu.as_ref(),
        );
        let observed_resources = created_partial.resolve(allocated_gpu.as_ref());
        let mut metered_resources = observed_resources
            .clone()
            .unwrap_or_else(|| requested_resources.clone());
        if let Some(explicit) = &created_partial.gpu {
            metered_resources.gpu = explicit.clone();
        }

        if let Some(req_gpu) = caller_requested_gpu.as_ref().or(allocated_gpu.as_ref()) {
            if !daytona_observed_gpu_satisfies_request(
                req_gpu,
                created.gpu,
                created.gpu_type.as_deref(),
            ) {
                let del_url = format!("{api_base}/sandbox/{}", created.id);
                let _ = self
                    .http
                    .delete(&del_url)
                    .bearer_auth(&api_key)
                    .send()
                    .await;
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::Provision,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(created.id),
                    req.mode,
                    operation,
                    &metered_resources,
                ));
            }
        }

        let now = Instant::now();
        let provision_ms = elapsed_ms(started).max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                created.id.clone(),
                DaytonaSession {
                    mode: req.mode,
                    toolbox_base_url: session_toolbox,
                    resources: metered_resources.clone(),
                    partial_resources: created_partial,
                    observed_resources,
                    accumulated_active_ms: 0,
                    active_since: Some(now),
                    last_billed_at: Some(now),
                    paused_at: None,
                },
            );

        let handle = SandboxHandle {
            sandbox_id: created.id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: map_daytona_state(created.state.as_deref()),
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
        let (session, known_mode, resources_spec) =
            self.session_or_seeded(sandbox_id, WorkloadMode::Command);
        let had_session = session.is_some();
        if known_mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                known_mode,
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
        let resources_spec = session.resources.clone();

        let payload = DaytonaProcessExecRequest {
            command: argv_to_posix_command(&req.argv, None),
            cwd: req.cwd.as_deref(),
            env: req.env.expose_for_guest_injection(),
            timeout: req.timeout_ms.map(|ms| ms.div_ceil(1000).max(1)),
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
                let exec_ms = elapsed_ms(started).max(1);
                let metered_ms = if err.is_connect() {
                    0
                } else {
                    self.record_active_operation_ms(sandbox_id, started, exec_ms, had_session)
                };
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Exec);
                let timings = if err.is_connect() {
                    ReceiptTimings::default()
                } else {
                    ReceiptTimings {
                        exec_ms: Some(exec_ms),
                        ..ReceiptTimings::default()
                    }
                };
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &resources_spec,
                    metered_ms,
                    timings,
                    hg_err.to_receipt_outcome(),
                );
                hg_err.with_receipt(rcpt)
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let exec_ms = elapsed_ms(started).max(1);
            let hg_err =
                map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), DiagnosticStep::Exec);
            if code >= 500 {
                let metered_ms =
                    self.record_active_operation_ms(sandbox_id, started, exec_ms, had_session);
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &resources_spec,
                    metered_ms,
                    ReceiptTimings {
                        exec_ms: Some(exec_ms),
                        ..ReceiptTimings::default()
                    },
                    hg_err.to_receipt_outcome(),
                );
                return Err(hg_err.with_receipt(rcpt));
            }
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
        }

        let parsed: DaytonaProcessExecResponse = response.json().await.map_err(|_| {
            let exec_ms = elapsed_ms(started).max(1);
            let metered_ms =
                self.record_active_operation_ms(sandbox_id, started, exec_ms, had_session);
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Exec,
            );
            let rcpt = self.make_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                &resources_spec,
                metered_ms,
                ReceiptTimings {
                    exec_ms: Some(exec_ms),
                    ..ReceiptTimings::default()
                },
                err.to_receipt_outcome(),
            );
            err.with_receipt(rcpt)
        })?;
        let exec_ms = elapsed_ms(started).max(1);
        let metered_ms = self.record_active_operation_ms(sandbox_id, started, exec_ms, had_session);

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
            &resources_spec,
            metered_ms,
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
        let (session, known_mode, resources_spec) =
            self.session_or_seeded(sandbox_id, WorkloadMode::Command);
        let had_session = session.is_some();
        if known_mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                known_mode,
                SandboxOperation::WriteFile,
                &resources_spec,
            ));
        }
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
        let resources_spec = session.resources.clone();

        let effective_toolbox = session.toolbox_base_url.as_deref().unwrap_or(&toolbox_base);
        let encoded_path = percent_encode_component(&canonical_path);
        let url = format!("{effective_toolbox}/{sandbox_id}/files/upload?path={encoded_path}");
        let boundary = format!("hourglass_daytona_{}", Uuid::new_v4().simple());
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
                let file_io_ms = elapsed_ms(started).max(1);
                let metered_ms = if err.is_connect() {
                    0
                } else {
                    self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session)
                };
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                let timings = if err.is_connect() {
                    ReceiptTimings::default()
                } else {
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    }
                };
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    false,
                    &resources_spec,
                    metered_ms,
                    timings,
                    hg_err.to_receipt_outcome(),
                );
                hg_err.with_receipt(rcpt)
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let file_io_ms = elapsed_ms(started).max(1);
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::FileIo,
            );
            if code >= 500 {
                let metered_ms =
                    self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session);
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    false,
                    &resources_spec,
                    metered_ms,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    hg_err.to_receipt_outcome(),
                );
                return Err(hg_err.with_receipt(rcpt));
            }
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
        let metered_ms =
            self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session);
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
        let (session, known_mode, resources_spec) =
            self.session_or_seeded(sandbox_id, WorkloadMode::Command);
        let had_session = session.is_some();
        if known_mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                known_mode,
                SandboxOperation::ReadFile,
                &resources_spec,
            ));
        }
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
        let resources_spec = session.resources.clone();

        let effective_toolbox = session.toolbox_base_url.as_deref().unwrap_or(&toolbox_base);
        let encoded_path = percent_encode_component(&canonical_path);
        let url = format!("{effective_toolbox}/{sandbox_id}/files/download?path={encoded_path}");
        let started = Instant::now();
        let response = self
            .http
            .get(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let file_io_ms = elapsed_ms(started).max(1);
                let metered_ms = if err.is_connect() {
                    0
                } else {
                    self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session)
                };
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                let timings = if err.is_connect() {
                    ReceiptTimings::default()
                } else {
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    }
                };
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &resources_spec,
                    metered_ms,
                    timings,
                    hg_err.to_receipt_outcome(),
                );
                hg_err.with_receipt(rcpt)
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let file_io_ms = elapsed_ms(started).max(1);
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::FileIo,
            );
            if code >= 500 {
                let metered_ms =
                    self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session);
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &resources_spec,
                    metered_ms,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    hg_err.to_receipt_outcome(),
                );
                return Err(hg_err.with_receipt(rcpt));
            }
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
                let file_io_ms = elapsed_ms(started).max(1);
                let metered_ms =
                    self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session);
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &resources_spec,
                    metered_ms,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    hg_err.to_receipt_outcome(),
                );
                hg_err.with_receipt(rcpt)
            })?
            .to_vec();
        let file_io_ms = elapsed_ms(started).max(1);
        let metered_ms =
            self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session);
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
            metered_ms,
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
        let seeded = self
            .seeded_fallbacks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned();
        let mode = session
            .as_ref()
            .map(|s| s.mode)
            .or_else(|| seeded.as_ref().map(|(m, _)| *m))
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .or_else(|| seeded.as_ref().map(|(_, r)| r.clone()))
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
        let fallback_gpu = session
            .as_ref()
            .and_then(|s| s.resources.gpu.as_ref())
            .or_else(|| seeded.as_ref().and_then(|(_, r)| r.gpu.as_ref()));
        let parsed_partial = parse_partial_daytona_resources(
            parsed.cpu,
            parsed.memory_mb,
            parsed.memory,
            parsed.disk_mb,
            parsed.disk,
            parsed.gpu,
            parsed.gpu_type.as_deref(),
            fallback_gpu,
        );
        let recovered_toolbox = parsed
            .toolbox_proxy_url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        let state = map_daytona_state(parsed.state.as_deref());
        let is_inactive = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        let now = Instant::now();
        let (known_resources, current_resources, metered_resources, active_ms, metered_ms) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get_mut(sandbox_id) {
                let prior_resources = existing.resources.clone();
                let had_active_interval = existing.active_since.is_some();
                let fb_gpu = existing.resources.gpu.clone();
                existing.partial_resources.merge_from(parsed_partial);
                if let Some(obs) = existing.partial_resources.resolve(fb_gpu.as_ref()) {
                    existing.observed_resources = Some(obs.clone());
                    existing.resources = obs;
                } else if let Some(ref explicit) = existing.partial_resources.gpu {
                    existing.resources.gpu = explicit.clone();
                }
                if existing.toolbox_base_url.is_none() {
                    existing.toolbox_base_url = recovered_toolbox;
                }
                let (active_ms, delta_ms) = match (existing.active_since, is_inactive) {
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
                        // Sandbox transitioned from active to Stopped/Failed since the last check:
                        // meter the final active interval once, then close the active cursor so
                        // subsequent terminal polls emit 0.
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
                    (None, false) => {
                        existing.paused_at = None;
                        existing.active_since = Some(now);
                        existing.last_billed_at = Some(now);
                        (existing.accumulated_active_ms.max(1), 0)
                    }
                    (None, true) => (existing.accumulated_active_ms.max(1), 0),
                };
                // Settle the elapsed active interval `[last_billed_at, now]` against the prior
                // allocation before the newly observed resources take effect for subsequent intervals.
                let settled_resources = if had_active_interval && delta_ms > 0 {
                    prior_resources
                } else {
                    existing.resources.clone()
                };
                (
                    existing.observed_resources.clone(),
                    existing.resources.clone(),
                    settled_resources,
                    active_ms,
                    delta_ms,
                )
            } else {
                let obs = parsed_partial.resolve(fallback_gpu);
                let mut metered = obs.clone().unwrap_or_else(|| resources_spec.clone());
                if let Some(ref explicit) = parsed_partial.gpu {
                    metered.gpu = explicit.clone();
                }
                guard.insert(
                    sandbox_id.to_string(),
                    DaytonaSession {
                        mode,
                        toolbox_base_url: recovered_toolbox,
                        resources: metered.clone(),
                        partial_resources: parsed_partial,
                        observed_resources: obs.clone(),
                        accumulated_active_ms: 0,
                        active_since: (!is_inactive).then_some(now),
                        last_billed_at: (!is_inactive).then_some(now),
                        paused_at: is_inactive.then_some(now),
                    },
                );
                (obs, metered.clone(), metered, 1, 0)
            }
        };
        if let Some(entry) = self
            .seeded_fallbacks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(sandbox_id)
        {
            entry.1 = current_resources;
        }
        let status_out = SandboxStatus {
            sandbox_id: parsed.id,
            provider_id: PROVIDER_ID.to_string(),
            mode,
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
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            false,
            &metered_resources,
            metered_ms,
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
        let seeded = self
            .seeded_fallbacks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned();
        let known_resources = session.as_ref().and_then(|s| s.observed_resources.clone());
        let resources_spec = session
            .map(|s| s.resources)
            .or_else(|| seeded.map(|(_, r)| r))
            .unwrap_or_default();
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
        let (active_duration_ms, metered_ms) =
            self.pause_session_on_drain(sandbox_id, drain_ms, &resources_spec);
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state: SandboxState::Stopped,
            exit_code: None,
            active_duration_ms,
            failure_code: None,
            resources: known_resources,
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            drain_ms: Some(drain_ms),
            active_duration_ms,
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
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.session(sandbox_id);
        let seeded = self
            .seeded_fallbacks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned();
        let mode = session
            .as_ref()
            .map(|s| s.mode)
            .or_else(|| seeded.as_ref().map(|(m, _)| *m))
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .or_else(|| seeded.as_ref().map(|(_, r)| r.clone()))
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

        if response.status() == reqwest::StatusCode::NOT_FOUND
            && (session.is_some() || seeded.is_some())
        {
            let _ = response.bytes().await;
            let teardown_ms = elapsed_ms(started).max(1);
            let metered_ms = self.finish_session_teardown_ms(sandbox_id, 0);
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

        // Poll until Daytona positively confirms HTTP 404 or an explicit terminal state
        // (`destroyed` / `deleted` / `stopped`) before removing the handle or sealing the receipt.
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
                Some("destroyed" | "deleted" | "stopped")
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

        let teardown_ms = elapsed_ms(started).max(1);
        let metered_ms = self.finish_session_teardown_ms(sandbox_id, teardown_ms);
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
    use crate::config::HourglassConfig;
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_command_conformance,
        run_worker_conformance, DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;
    use serde_json::json;
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_DAYTONA_KEY: &str = "dtn_test_ctrl_secret_123";

    fn daytona_for(uri: &str) -> DaytonaProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.daytona.enabled = true;
        cfg.providers.daytona.api_base_url = Some(format!("{uri}/api"));
        cfg.providers.daytona.toolbox_base_url = Some(format!("{uri}/toolbox"));
        let env_map =
            BTreeMap::from([("DAYTONA_API_KEY".to_string(), TEST_DAYTONA_KEY.to_string())]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        DaytonaProvider::with_config(creds, cfg.providers.daytona, PricingCatalog::builtin().ok())
            .with_teardown_poll_policy(3, Duration::from_millis(5))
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
    async fn daytona_provider_passes_command_and_worker_conformance_and_scrubs_secrets() {
        let server = MockServer::start().await;
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));

        struct CreateResponder;
        impl Respond for CreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_DAYTONA_KEY));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(v["image"], "alpine:3.20");
                let id = if v.get("entrypoint").is_some() {
                    "dtn_worker_01"
                } else {
                    "dtn_cmd_01"
                };
                ResponseTemplate::new(201).set_body_json(json!({ "id": id, "state": "started" }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_KEY))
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
                match self.0.lock().unwrap().get(&p) {
                    Some(b) => ResponseTemplate::new(200).set_body_bytes(b.clone()),
                    None => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_cmd_01/files/upload"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(UploadResponder(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/toolbox/dtn_cmd_01/files/download"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(DownloadResponder(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_cmd_01/process/execute"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exitCode": 0,
                "result": "conformance-ok"
            })))
            .mount(&server)
            .await;

        let deleted: Arc<Mutex<std::collections::BTreeSet<String>>> =
            Arc::new(Mutex::new(std::collections::BTreeSet::new()));
        let post_delete_polls: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

        struct GetSandboxResponder {
            id: String,
            deleted: Arc<Mutex<std::collections::BTreeSet<String>>>,
            post_delete_polls: Arc<Mutex<usize>>,
        }
        impl Respond for GetSandboxResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                if self.deleted.lock().unwrap().contains(&self.id) {
                    *self.post_delete_polls.lock().unwrap() += 1;
                    if self.id == "dtn_cmd_01" {
                        ResponseTemplate::new(404)
                    } else {
                        ResponseTemplate::new(200).set_body_json(json!({
                            "id": self.id,
                            "state": "destroyed"
                        }))
                    }
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": self.id,
                        "state": "started"
                    }))
                }
            }
        }

        struct DeleteSandboxResponder {
            id: String,
            deleted: Arc<Mutex<std::collections::BTreeSet<String>>>,
        }
        impl Respond for DeleteSandboxResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.deleted.lock().unwrap().insert(self.id.clone());
                ResponseTemplate::new(200)
            }
        }

        for id in ["dtn_cmd_01", "dtn_worker_01"] {
            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/{id}")))
                .and(bearer_token(TEST_DAYTONA_KEY))
                .respond_with(GetSandboxResponder {
                    id: id.to_string(),
                    deleted: Arc::clone(&deleted),
                    post_delete_polls: Arc::clone(&post_delete_polls),
                })
                .mount(&server)
                .await;

            Mock::given(method("DELETE"))
                .and(path(format!("/api/sandbox/{id}")))
                .and(bearer_token(TEST_DAYTONA_KEY))
                .respond_with(DeleteSandboxResponder {
                    id: id.to_string(),
                    deleted: Arc::clone(&deleted),
                })
                .mount(&server)
                .await;
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox/dtn_worker_01/stop"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());
        let rcpts = run_command_conformance(&provider, "alpine:3.20")
            .await
            .expect("daytona command conformance");
        for r in &rcpts {
            assert_eq!(r.provider, "daytona");
            assert_eq!(r.cost.billing_model, BillingModel::Uptime);
            assert_no_canary_leak(r, TEST_DAYTONA_KEY, "daytona control key");
        }

        let worker_rcpts = run_worker_conformance(
            &provider,
            "alpine:3.20",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        )
        .await
        .expect("daytona worker conformance");
        assert_eq!(worker_rcpts.len(), 4);
        assert_eq!(*post_delete_polls.lock().unwrap(), 2);

        let err = provider
            .write_file(
                "dtn_cmd_01",
                &FileWriteRequest {
                    path: "/etc/passwd".to_string(),
                    contents: b"nope".to_vec(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::FileIoError);
        assert_error_no_canary_leak(&err, DEFAULT_CANARY_SECRET, "daytona traversal");
        assert_eq!(provider.active_session_count(), 0);

        // Verify UploadResponder rejects raw application/octet-stream with HTTP 400.
        let raw_status = reqwest::Client::new()
            .post(format!(
                "{}/toolbox/dtn_cmd_01/files/upload?path=%2Fworkspace%2Fraw.bin",
                server.uri()
            ))
            .bearer_auth(TEST_DAYTONA_KEY)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(b"\x00\xffraw".to_vec())
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(raw_status, reqwest::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn daytona_destroy_preserves_session_on_poll_exhaustion_and_5xx_and_honors_explicit_image(
    ) {
        let server = MockServer::start().await;
        let seen_images: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let phase: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("stopping"));

        struct CreateImageCapture(Arc<Mutex<Vec<Option<String>>>>);
        impl Respond for CreateImageCapture {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let img = v.get("image").and_then(|i| i.as_str()).map(str::to_string);
                let mut guard = self.0.lock().unwrap();
                guard.push(img);
                let id = format!("dtn_img_{:02}", guard.len());
                ResponseTemplate::new(201).set_body_json(json!({ "id": id, "state": "started" }))
            }
        }

        struct StrictUpload(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for StrictUpload {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let p = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "path")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let Some(parsed_bytes) = parse_strict_multipart_file_part(req) else {
                    return ResponseTemplate::new(400);
                };
                self.0.lock().unwrap().insert(p, parsed_bytes);
                ResponseTemplate::new(200)
            }
        }

        struct StrictDownload(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for StrictDownload {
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

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(CreateImageCapture(Arc::clone(&seen_images)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_img_01/files/upload"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(StrictUpload(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/toolbox/dtn_img_01/files/download"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(StrictDownload(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_img_01"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        struct StatusPhaseResp(Arc<Mutex<&'static str>>);
        impl Respond for StatusPhaseResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                match *self.0.lock().unwrap() {
                    "stopping" => ResponseTemplate::new(200)
                        .set_body_json(json!({ "id": "dtn_img_01", "state": "stopping" })),
                    "archived" => ResponseTemplate::new(200)
                        .set_body_json(json!({ "id": "dtn_img_01", "state": "archived" })),
                    "500" => ResponseTemplate::new(500)
                        .set_body_string(format!("daytona 500 {}", DEFAULT_CANARY_SECRET)),
                    "destroyed" => ResponseTemplate::new(200)
                        .set_body_json(json!({ "id": "dtn_img_01", "state": "destroyed" })),
                    _ => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_img_01"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(StatusPhaseResp(Arc::clone(&phase)))
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());

        // Explicit OCI tags (`ubuntu:22.04`, `daytona://debian:12`) are serialized verbatim; empty uses provider default (`None`).
        provider
            .create(&CreateSandboxRequest::command("ubuntu:22.04"))
            .await
            .expect("create ubuntu");
        provider
            .create(&CreateSandboxRequest::command("daytona://debian:12"))
            .await
            .expect("create prefixed debian");
        provider
            .create(&CreateSandboxRequest::command("   "))
            .await
            .expect("create default");
        assert_eq!(
            *seen_images.lock().unwrap(),
            vec![
                Some("ubuntu:22.04".to_string()),
                Some("debian:12".to_string()),
                None,
            ]
        );

        // Multipart binary roundtrip containing NUL, CRLF, and 0xff bytes.
        let binary_payload = b"\x00\r\n--fake-boundary\r\n\xff\xfe\x00binary".to_vec();
        provider
            .write_file(
                "dtn_img_01",
                &FileWriteRequest {
                    path: "/workspace/nested/payload.bin".to_string(),
                    contents: binary_payload.clone(),
                },
            )
            .await
            .expect("multipart binary upload");
        let read_back = provider
            .read_file("dtn_img_01", "/workspace/nested/payload.bin")
            .await
            .expect("multipart binary download");
        assert_eq!(read_back.data.contents, binary_payload);

        // (a) Stuck in `"stopping"` (and `"archived"`) across all polls -> Err(ProvisionTimeout) + session preserved.
        let timeout_err = provider
            .destroy("dtn_img_01")
            .await
            .expect_err("stuck stopping must fail destroy");
        assert_eq!(timeout_err.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(timeout_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert!(!timeout_err.receipt().expect("failure receipt").outcome.ok);
        assert!(provider.session("dtn_img_01").is_some());

        *phase.lock().unwrap() = "archived";
        let archived_err = provider
            .destroy("dtn_img_01")
            .await
            .expect_err("archived is not terminal destroy confirmation");
        assert_eq!(archived_err.failure_code(), FailureCode::ProvisionTimeout);
        assert!(provider.session("dtn_img_01").is_some());

        // (b) Status GET returning HTTP 500 -> Err(Provider5xx) + session preserved + scrubbed body.
        *phase.lock().unwrap() = "500";
        let status_err = provider
            .destroy("dtn_img_01")
            .await
            .expect_err("500 during Daytona teardown poll must fail destroy");
        assert_eq!(status_err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(status_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert_error_no_canary_leak(&status_err, DEFAULT_CANARY_SECRET, "daytona teardown 500");
        assert!(provider.session("dtn_img_01").is_some());

        // Retry succeeds once upstream confirms `"destroyed"`, removing the session.
        *phase.lock().unwrap() = "destroyed";
        let destroyed = provider
            .destroy("dtn_img_01")
            .await
            .expect("retry after destroyed must succeed");
        assert!(destroyed.receipt.outcome.ok);
        assert!(provider.session("dtn_img_01").is_none());
    }

    #[tokio::test]
    async fn daytona_recovers_toolbox_proxy_url_on_session_cache_miss() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let control_server = MockServer::start().await;
        let toolbox_server = MockServer::start().await;
        let describe_calls = Arc::new(AtomicUsize::new(0));
        let stored_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        struct DescribeResponder {
            toolbox_url: String,
            calls: Arc<AtomicUsize>,
        }
        impl Respond for DescribeResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.calls.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "dtn_stateless_01",
                    "state": "started",
                    "toolboxProxyUrl": self.toolbox_url
                }))
            }
        }

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_stateless_01"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(DescribeResponder {
                toolbox_url: format!("{}/tbx-instance", toolbox_server.uri()),
                calls: Arc::clone(&describe_calls),
            })
            .mount(&control_server)
            .await;

        struct UploadPart(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for UploadPart {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let p = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "path")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let Some(bytes) = parse_strict_multipart_file_part(req) else {
                    return ResponseTemplate::new(400);
                };
                self.0.lock().unwrap().insert(p, bytes);
                ResponseTemplate::new(200)
            }
        }

        struct DownloadPart(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for DownloadPart {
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

        Mock::given(method("POST"))
            .and(path("/tbx-instance/dtn_stateless_01/files/upload"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(UploadPart(Arc::clone(&stored_files)))
            .mount(&toolbox_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/tbx-instance/dtn_stateless_01/files/download"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(DownloadPart(Arc::clone(&stored_files)))
            .mount(&toolbox_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/tbx-instance/dtn_stateless_01/process/execute"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exitCode": 0,
                "result": "recovered-toolbox-ok"
            })))
            .mount(&toolbox_server)
            .await;

        // Fresh DaytonaProvider with unroutable default toolbox_base_url and empty session cache.
        let mut cfg = HourglassConfig::default();
        cfg.providers.daytona.enabled = true;
        cfg.providers.daytona.api_base_url = Some(format!("{}/api", control_server.uri()));
        cfg.providers.daytona.toolbox_base_url = Some("http://127.0.0.1:9/unreachable".to_string());
        let env_map =
            BTreeMap::from([("DAYTONA_API_KEY".to_string(), TEST_DAYTONA_KEY.to_string())]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        let fresh_provider = DaytonaProvider::with_config(
            creds,
            cfg.providers.daytona,
            PricingCatalog::builtin().ok(),
        );
        assert_eq!(fresh_provider.active_session_count(), 0);

        let exec_out = fresh_provider
            .exec(
                "dtn_stateless_01",
                &ExecRequest::new(["/bin/sh", "-c", "echo ok"]),
            )
            .await
            .expect("exec recovers toolboxProxyUrl from control-plane GET");
        assert_eq!(exec_out.data.stdout_utf8_lossy(), "recovered-toolbox-ok");
        assert_eq!(describe_calls.load(Ordering::SeqCst), 1);

        fresh_provider
            .write_file(
                "dtn_stateless_01",
                &FileWriteRequest {
                    path: "/workspace/stateless.bin".to_string(),
                    contents: b"\x00\xffok".to_vec(),
                },
            )
            .await
            .expect("write_file uses recovered cached toolboxProxyUrl");
        let read_out = fresh_provider
            .read_file("dtn_stateless_01", "/workspace/stateless.bin")
            .await
            .expect("read_file uses recovered cached toolboxProxyUrl");
        assert_eq!(read_out.data.contents, b"\x00\xffok");
        assert_eq!(describe_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn daytona_warm_session_does_not_publish_unrequested_allocation_until_observed_upstream()
    {
        let server = MockServer::start().await;
        let get_body: Arc<std::sync::Mutex<serde_json::Value>> =
            Arc::new(std::sync::Mutex::new(json!({
                "id": "dtn_warm_unobs",
                "state": "started"
            })));

        struct DynamicGet(Arc<std::sync::Mutex<serde_json::Value>>);
        impl Respond for DynamicGet {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_warm_unobs",
                "state": "started"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_warm_unobs"))
            .respond_with(DynamicGet(Arc::clone(&get_body)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/sandbox/dtn_warm_unobs/stop"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());
        let mut req =
            CreateSandboxRequest::worker("alpine:3.20", vec!["/bin/sleep".into(), "30".into()]);
        req.resources = ResourceSpec::new(17.0, 12_345);
        provider.spawn_worker(&req).await.expect("spawn worker");

        // 1. Outbound create sent no CPU/memory and upstream omitted hardware -> `resources: None`.
        let st_unobs = provider
            .status("dtn_warm_unobs")
            .await
            .expect("warm status without observed resources");
        assert_eq!(st_unobs.data.resources, None);

        let dr_unobs = provider
            .drain("dtn_warm_unobs")
            .await
            .expect("warm drain without observed resources");
        assert_eq!(dr_unobs.data.resources, None);

        // 2. Once upstream `GET /sandbox/{id}` reports hardware, `status` exposes observed allocation.
        *get_body.lock().unwrap() = json!({
            "id": "dtn_warm_unobs",
            "state": "started",
            "cpu": 4.0,
            "memory": 8.0
        });
        let st_obs = provider
            .status("dtn_warm_unobs")
            .await
            .expect("warm status with observed resources");
        assert_eq!(st_obs.data.resources, Some(ResourceSpec::new(4.0, 8_192)));
    }

    #[tokio::test]
    async fn daytona_provider_wires_gpu_type_and_scrubs_unrecognized_upstream_gpu_strings() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let server = MockServer::start().await;
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let create_attempt = Arc::new(AtomicUsize::new(0));

        struct GpuCreateSequence(Arc<AtomicUsize>);
        impl Respond for GpuCreateSequence {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["gpu"], json!(2));
                assert_eq!(body["gpuType"], json!(["A100-40GB"]));
                let n = self.0.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": "dtn_gpu_bad_01",
                        "state": "started",
                        "cpu": 8.0,
                        "memory": 32.0,
                        "gpu": 2,
                        "gpuType": [DEFAULT_CANARY_SECRET]
                    }))
                } else {
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": "dtn_gpu_01",
                        "state": "started",
                        "cpu": 8.0,
                        "memory": 32.0,
                        "gpu": 2,
                        "gpuType": ["a100-40gb"]
                    }))
                }
            }
        }
        struct DeleteCounter(Arc<AtomicUsize>);
        impl Respond for DeleteCounter {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.0.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(GpuCreateSequence(Arc::clone(&create_attempt)))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_gpu_bad_01"))
            .respond_with(DeleteCounter(Arc::clone(&delete_calls)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_gpu_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_gpu_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 2,
                "gpuType": [DEFAULT_CANARY_SECRET]
            })))
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources =
            ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::any(2).with_min_vram_gb(40));

        // 1. Unrecognized explicit `gpuType` on `create` fails closed, cleans up, scrubs the
        //    unrecognized string, and leaves `gpu_model: None` on the 0ms rejection receipt.
        let bad_err = provider
            .create(&req)
            .await
            .expect_err("unrecognized explicit gpuType must fail closed");
        assert_eq!(bad_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 1);
        assert_error_no_canary_leak(
            &bad_err,
            DEFAULT_CANARY_SECRET,
            "daytona create unrecognized gpuType",
        );
        let bad_rcpt = bad_err.receipt().unwrap();
        assert_eq!(bad_rcpt.resources.gpu_model, None);
        assert_eq!(bad_rcpt.resources.gpu_count, Some(2));
        assert_eq!(bad_rcpt.resources.gpu_seconds, Some(0.0));

        // 2. Recognized canonical alias `a100-40gb` succeeds and prices as `A100-40GB`.
        let created = provider
            .create(&req)
            .await
            .expect("daytona selects A100-40GB for 40 GiB floor");
        assert_eq!(
            created.receipt.resources.gpu_model.as_deref(),
            Some("A100-40GB")
        );
        assert_eq!(created.receipt.resources.gpu_count, Some(2));
        assert!(created.receipt.resources.gpu_seconds.unwrap() > 0.0);
        assert!(created.receipt.cost.catalog_estimated_cost_usd > 0.0);

        // 3. Subsequent `status` poll returning unrecognized `gpuType` scrubs `model` to `None`
        //    rather than leaking the raw string or mislabeling it as `A100-40GB`.
        let st = provider.status("dtn_gpu_01").await.expect("daytona status");
        assert_no_canary_leak(&st, DEFAULT_CANARY_SECRET, "daytona status gpuType");
        assert_eq!(
            st.data
                .resources
                .as_ref()
                .and_then(|r| r.gpu.as_ref())
                .and_then(|g| g.model.as_deref()),
            None
        );
        assert_eq!(
            st.data
                .resources
                .as_ref()
                .and_then(|r| r.gpu.as_ref())
                .map(|g| g.count),
            Some(2)
        );
    }

    #[tokio::test]
    async fn daytona_provider_rejects_and_cleans_up_underprovisioned_gpu_create_and_honors_zero_gpu_status(
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let server = MockServer::start().await;
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let create_response = Arc::new(Mutex::new(json!({
            "id": "dtn_under_gpu_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 0
        })));
        let status_response = Arc::new(Mutex::new(json!({
            "id": "dtn_gpu_resize_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 0
        })));

        struct DynamicPost(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicPost {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(201).set_body_json(self.0.lock().unwrap().clone())
            }
        }
        struct DeleteCounter(Arc<AtomicUsize>);
        impl Respond for DeleteCounter {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.0.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200)
            }
        }
        struct DynamicStatus(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicStatus {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(DynamicPost(Arc::clone(&create_response)))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_under_gpu_01"))
            .respond_with(DeleteCounter(Arc::clone(&delete_calls)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_gpu_resize_01"))
            .respond_with(DynamicStatus(Arc::clone(&status_response)))
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 2));

        // 1. Explicit `gpu: 0` from upstream cleans up immediately and returns CapabilityUnsatisfied
        //    with a CPU-only rejection receipt (never billing unallocated GPUs).
        let err0 = provider.create(&req).await.unwrap_err();
        assert_eq!(err0.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 1);
        assert_eq!(err0.receipt().unwrap().resources.gpu_count, None);
        assert_eq!(err0.receipt().unwrap().resources.gpu_model, None);

        // 2. Under-provisioned `gpu: 1` (when 2 requested) cleans up and fails closed.
        *create_response.lock().unwrap() = json!({
            "id": "dtn_under_gpu_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 1,
            "gpuType": ["H100"]
        });
        let err1 = provider.create(&req).await.unwrap_err();
        assert_eq!(err1.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 2);

        // 3. Mismatched SKU `T4` (when `H100` requested) cleans up and fails closed.
        *create_response.lock().unwrap() = json!({
            "id": "dtn_under_gpu_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 2,
            "gpuType": ["T4"]
        });
        let err_sku = provider.create(&req).await.unwrap_err();
        assert_eq!(err_sku.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 3);

        // 4. Valid `gpu: 2` succeeds; repeated `status()` polls meter ONLY incremental uptime delta
        //    (never double-counting cumulative lifetime), and subsequent `gpu: 0` clears `resources.gpu`.
        *create_response.lock().unwrap() = json!({
            "id": "dtn_gpu_resize_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 2,
            "gpuType": ["H100"]
        });
        *status_response.lock().unwrap() = json!({
            "id": "dtn_gpu_resize_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 2,
            "gpuType": ["H100"]
        });
        provider.create(&req).await.expect("valid 2x H100 create");
        tokio::time::sleep(Duration::from_millis(25)).await;
        let st_poll_1 = provider.status("dtn_gpu_resize_01").await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let st_poll_2 = provider.status("dtn_gpu_resize_01").await.unwrap();
        let sum_gpu_s = st_poll_1.receipt.resources.gpu_seconds.unwrap()
            + st_poll_2.receipt.resources.gpu_seconds.unwrap();
        let total_active_s = st_poll_2.data.active_duration_ms.unwrap() as f64 / 1000.0;
        assert!(
            sum_gpu_s <= 2.0 * total_active_s + 0.005,
            "summed Daytona status gpu_seconds ({sum_gpu_s}) must not exceed 2 * active_duration ({}) by double-counting cumulative uptime",
            2.0 * total_active_s
        );

        tokio::time::sleep(Duration::from_millis(25)).await;
        *status_response.lock().unwrap() = json!({
            "id": "dtn_gpu_resize_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 0
        });
        let st_zero = provider
            .status("dtn_gpu_resize_01")
            .await
            .expect("status with explicit gpu: 0");
        assert_eq!(
            st_zero.data.resources.as_ref().and_then(|r| r.gpu.as_ref()),
            None,
            "explicit upstream gpu: 0 must clear GPU allocation rather than retaining stale H100"
        );
        assert_eq!(
            st_zero.receipt.resources.gpu_model.as_deref(),
            Some("H100"),
            "status observing gpu: 0 must settle the preceding 25ms active 2x H100 interval before clearing GPUs"
        );
        assert!(st_zero.receipt.resources.gpu_seconds.unwrap() >= 0.04);

        tokio::time::sleep(Duration::from_millis(20)).await;
        let st_after_zero = provider
            .status("dtn_gpu_resize_01")
            .await
            .expect("subsequent status after gpu: 0");
        assert_eq!(st_after_zero.receipt.resources.gpu_model, None);
        assert_eq!(st_after_zero.receipt.resources.gpu_count, None);
        assert_eq!(st_after_zero.receipt.resources.gpu_seconds, None);
    }

    #[tokio::test]
    async fn daytona_provider_synchronizes_uptime_cursor_across_exec_status_terminal_transition_and_seeded_failures(
    ) {
        let server = MockServer::start().await;
        let status_response = Arc::new(Mutex::new(json!({
            "id": "dtn_cursor_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 2,
            "gpuType": ["H100"]
        })));

        struct DynamicStatus(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynamicStatus {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_cursor_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_cursor_01/process/execute"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(50))
                    .set_body_json(json!({
                        "exitCode": 0,
                        "result": "ok\n"
                    })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cursor_01"))
            .respond_with(DynamicStatus(Arc::clone(&status_response)))
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());

        // 1. Pre-hydration validation failure on a seeded GPU sandbox retains seeded GPU metadata
        //    with `gpu_seconds == Some(0.0)` instead of emitting default CPU-only resources.
        assert!(provider.seed_known_sandbox(
            "dtn_seeded_gpu_01",
            WorkloadMode::Command,
            &ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 2)),
        ));
        let seeded_err = provider
            .exec("dtn_seeded_gpu_01", &ExecRequest::new(Vec::<String>::new()))
            .await
            .expect_err("empty argv must fail validation before hydration");
        let seeded_rcpt = seeded_err.receipt().unwrap();
        assert_eq!(seeded_rcpt.resources.vcpu, 8.0);
        assert_eq!(seeded_rcpt.resources.memory_mb, 32_768);
        assert_eq!(seeded_rcpt.resources.gpu_model.as_deref(), Some("H100"));
        assert_eq!(seeded_rcpt.resources.gpu_count, Some(2));
        assert_eq!(seeded_rcpt.resources.gpu_seconds, Some(0.0));

        // 2. `exec` advances `last_billed_at` so an immediate `status` poll does NOT double-charge
        //    the 50ms `exec` interval.
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 2));
        provider.create(&req).await.expect("create 2x H100");

        let exec_out = provider
            .exec("dtn_cursor_01", &ExecRequest::new(["nvidia-smi"]))
            .await
            .expect("exec on 2x H100");
        let st_after_exec = provider
            .status("dtn_cursor_01")
            .await
            .expect("status immediately after exec");
        let exec_gpu_s = exec_out.receipt.resources.gpu_seconds.unwrap();
        let st_gpu_s = st_after_exec.receipt.resources.gpu_seconds.unwrap();
        let total_active_s = st_after_exec.data.active_duration_ms.unwrap() as f64 / 1000.0;
        assert!(
            exec_gpu_s >= 0.09,
            "2x H100 over >=50ms exec should bill >=0.09 gpu_s, got {exec_gpu_s}"
        );
        assert!(
            exec_gpu_s + st_gpu_s <= 2.0 * total_active_s + 0.015,
            "exec ({exec_gpu_s}) + status ({st_gpu_s}) must not double-count active window ({})",
            2.0 * total_active_s
        );

        // 3. Active -> `Stopped` transition bills the final active interval once, then freezes
        //    subsequent terminal `status` polls at `0.0`.
        tokio::time::sleep(Duration::from_millis(35)).await;
        *status_response.lock().unwrap() = json!({
            "id": "dtn_cursor_01",
            "state": "stopped",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 2,
            "gpuType": ["H100"]
        });
        let st_stopped_1 = provider
            .status("dtn_cursor_01")
            .await
            .expect("first stopped status");
        assert_eq!(st_stopped_1.data.state, SandboxState::Stopped);
        assert!(
            st_stopped_1.receipt.resources.gpu_seconds.unwrap() >= 0.05,
            "transition to Stopped must bill the final >=35ms active window once"
        );

        tokio::time::sleep(Duration::from_millis(25)).await;
        let st_stopped_2 = provider
            .status("dtn_cursor_01")
            .await
            .expect("second stopped status");
        assert_eq!(st_stopped_2.data.state, SandboxState::Stopped);
        assert_eq!(st_stopped_2.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(st_stopped_2.receipt.cost.catalog_estimated_cost_usd, 0.0);
    }
}
