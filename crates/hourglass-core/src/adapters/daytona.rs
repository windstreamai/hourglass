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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::adapters::common::{
    argv_to_posix_command, build_provider_receipt_us, elapsed_ms, is_valid_sandbox_id,
    map_reqwest_transport_error, map_upstream_http_status, normalize_workspace_path,
    percent_encode_component, require_valid_sandbox_id, resolve_provider_gpu_allocation,
    unix_now_us, validate_exec_argv,
};
use crate::config::{DaytonaProviderConfig, PricingCatalog};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{
    CredentialSource, GpuRuntimeStateSnapshot, ProviderCredentials, ReceiptSink,
    RequestAuthContext, SandboxProvider,
};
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
const MAX_CLEANUP_ONLY_SESSIONS: usize = 1024;
const CREATE_CLEANUP_INLINE_ATTEMPTS: usize = 3;
const CREATE_CLEANUP_BG_ATTEMPTS: usize = 6;

fn daytona_cleanup_ids() -> &'static Mutex<BTreeSet<String>> {
    static SET: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(BTreeSet::new()))
}

/// Returns candidate Daytona `sandbox_id`s retained for unconfirmed create-time cleanup in this process.
pub fn snapshot_daytona_cleanup_ids() -> Vec<String> {
    daytona_cleanup_ids()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}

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

const MAX_DESTROYED_TOMBSTONES: usize = 4_096;

#[derive(Debug, Clone, Copy)]
struct SeededDaytonaRuntime {
    accumulated_active_us: u64,
    unbilled_carry_us: u64,
    active_since: Option<Instant>,
    last_billed_at: Option<Instant>,
    paused_at: Option<Instant>,
    destroyed: bool,
    generation: u64,
    cpu_memory_confirmed: bool,
}

impl SeededDaytonaRuntime {
    fn from_snapshot(snap: GpuRuntimeStateSnapshot, now: Instant) -> Self {
        let cur_us = unix_now_us();
        if snap.destroyed {
            return Self {
                accumulated_active_us: snap.settled_runtime_us,
                unbilled_carry_us: 0,
                active_since: None,
                last_billed_at: None,
                paused_at: Some(now),
                destroyed: true,
                generation: snap.generation,
                cpu_memory_confirmed: snap.cpu_memory_confirmed,
            };
        }
        if snap.active {
            let total_elapsed_us = snap
                .created_at_epoch_us
                .map(|origin| cur_us.saturating_sub(origin))
                .unwrap_or(snap.settled_runtime_us);
            let unbilled_us = total_elapsed_us.saturating_sub(snap.settled_runtime_us);
            Self {
                accumulated_active_us: total_elapsed_us,
                unbilled_carry_us: unbilled_us,
                active_since: Some(now),
                last_billed_at: Some(now),
                paused_at: None,
                destroyed: false,
                generation: snap.generation,
                cpu_memory_confirmed: snap.cpu_memory_confirmed,
            }
        } else {
            Self {
                accumulated_active_us: snap
                    .settled_runtime_us
                    .saturating_add(snap.unbilled_carry_us),
                unbilled_carry_us: snap.unbilled_carry_us,
                active_since: None,
                last_billed_at: None,
                paused_at: Some(now),
                destroyed: false,
                generation: snap.generation,
                cpu_memory_confirmed: snap.cpu_memory_confirmed,
            }
        }
    }

    fn snapshot(&self, now: Instant) -> GpuRuntimeStateSnapshot {
        let cur_us = unix_now_us();
        if self.destroyed {
            return GpuRuntimeStateSnapshot {
                created_at_epoch_us: None,
                settled_runtime_us: self.accumulated_active_us,
                unbilled_carry_us: 0,
                ttl_secs: None,
                active: false,
                destroyed: true,
                generation: self.generation,
                cpu_memory_confirmed: self.cpu_memory_confirmed,
            };
        }
        if let Some(since) = self.active_since {
            let total_active_us = self
                .accumulated_active_us
                .saturating_add(duration_us_between(since, now));
            let unbilled_us = self.unbilled_carry_us.saturating_add(
                self.last_billed_at
                    .map(|t| duration_us_between(t, now))
                    .unwrap_or(0),
            );
            let settled_us = total_active_us.saturating_sub(unbilled_us);
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: Some(cur_us.saturating_sub(total_active_us)),
                settled_runtime_us: settled_us,
                unbilled_carry_us: 0,
                ttl_secs: None,
                active: true,
                destroyed: false,
                generation: self.generation,
                cpu_memory_confirmed: self.cpu_memory_confirmed,
            }
        } else {
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: None,
                settled_runtime_us: self
                    .accumulated_active_us
                    .saturating_sub(self.unbilled_carry_us),
                unbilled_carry_us: self.unbilled_carry_us,
                ttl_secs: None,
                active: false,
                destroyed: false,
                generation: self.generation,
                cpu_memory_confirmed: self.cpu_memory_confirmed,
            }
        }
    }
}

#[derive(Debug, Clone)]
struct DaytonaSession {
    mode: WorkloadMode,
    toolbox_base_url: Option<String>,
    resources: ResourceSpec,
    partial_resources: PartialDaytonaResources,
    observed_resources: Option<ResourceSpec>,
    accumulated_active_us: u64,
    unbilled_carry_us: u64,
    pending_prior_settlements: Vec<(ResourceSpec, u64)>,
    pending_cleanup_settlement: Option<(Receipt, u64)>,
    active_since: Option<Instant>,
    last_billed_at: Option<Instant>,
    paused_at: Option<Instant>,
    generation: u64,
    cleanup_only: bool,
    reaper_confirmed: bool,
    cleanup_nonce: Option<u128>,
}

impl DaytonaSession {
    fn from_seeded_runtime(
        mode: WorkloadMode,
        resources: ResourceSpec,
        rt: SeededDaytonaRuntime,
    ) -> Self {
        let confirmed = rt.cpu_memory_confirmed
            && resources.vcpu.is_finite()
            && resources.vcpu > 0.0
            && resources.memory_mb > 0;
        let partial_resources = if confirmed {
            PartialDaytonaResources {
                vcpu: Some(resources.vcpu),
                memory_mb: Some(resources.memory_mb),
                disk_mb: resources.disk_mb,
                gpu: Some(resources.gpu.clone()),
            }
        } else {
            PartialDaytonaResources::default()
        };
        let observed_resources = confirmed.then(|| resources.clone());
        Self {
            mode,
            toolbox_base_url: None,
            resources,
            partial_resources,
            observed_resources,
            accumulated_active_us: rt.accumulated_active_us,
            unbilled_carry_us: rt.unbilled_carry_us,
            pending_prior_settlements: Vec::new(),
            pending_cleanup_settlement: None,
            active_since: rt.active_since,
            last_billed_at: rt.last_billed_at,
            paused_at: rt.paused_at,
            generation: rt.generation,
            cleanup_only: false,
            reaper_confirmed: false,
            cleanup_nonce: None,
        }
    }

    fn apply_seeded_runtime(&mut self, rt: SeededDaytonaRuntime) {
        self.accumulated_active_us = rt.accumulated_active_us;
        self.unbilled_carry_us = rt.unbilled_carry_us;
        self.pending_prior_settlements.clear();
        self.pending_cleanup_settlement = None;
        self.active_since = rt.active_since;
        self.last_billed_at = rt.last_billed_at;
        self.paused_at = rt.paused_at;
        self.generation = rt.generation;
        if rt.cpu_memory_confirmed
            && self.observed_resources.is_none()
            && self.resources.vcpu.is_finite()
            && self.resources.vcpu > 0.0
            && self.resources.memory_mb > 0
        {
            self.observed_resources = Some(self.resources.clone());
            self.partial_resources.vcpu = Some(self.resources.vcpu);
            self.partial_resources.memory_mb = Some(self.resources.memory_mb);
            if self.partial_resources.disk_mb.is_none() {
                self.partial_resources.disk_mb = self.resources.disk_mb;
            }
        }
    }

    fn latch_prior_allocation_on_observation(
        &mut self,
        prior_resources: ResourceSpec,
        had_prior_cpu_mem: bool,
        now: Instant,
        is_inactive: bool,
    ) {
        let effective_prior = if had_prior_cpu_mem {
            prior_resources
        } else {
            ResourceSpec {
                gpu: prior_resources.gpu,
                ..self.resources.clone()
            }
        };
        if let Some(since) = self.active_since {
            if is_inactive {
                let closed_active_us = self
                    .accumulated_active_us
                    .saturating_add(duration_us_between(since, now))
                    .max(1_000);
                let carry = std::mem::take(&mut self.unbilled_carry_us);
                let prior_us = carry.saturating_add(
                    self.last_billed_at
                        .take()
                        .map(|t| duration_us_between(t, now))
                        .unwrap_or(0),
                );
                self.accumulated_active_us = closed_active_us;
                self.active_since = None;
                self.paused_at = Some(now);
                self.generation = self.generation.saturating_add(1);
                if prior_us > 0 {
                    self.pending_prior_settlements
                        .push((effective_prior, prior_us));
                }
            } else if self.resources != effective_prior {
                let carry = std::mem::take(&mut self.unbilled_carry_us);
                let prior_us = carry.saturating_add(
                    self.last_billed_at
                        .map(|t| duration_us_between(t, now))
                        .unwrap_or(0),
                );
                if self.last_billed_at.is_none_or(|t| now > t) {
                    self.last_billed_at = Some(now);
                }
                if prior_us > 0 {
                    self.pending_prior_settlements
                        .push((effective_prior, prior_us));
                }
            }
        } else if !is_inactive {
            let carry = std::mem::take(&mut self.unbilled_carry_us);
            if carry > 0 {
                self.pending_prior_settlements
                    .push((effective_prior, carry));
            }
            self.paused_at = None;
            self.active_since = Some(now);
            self.last_billed_at = Some(now);
            self.generation = self.generation.saturating_add(1);
        }
    }

    fn has_unsettled_runtime(&self) -> bool {
        self.active_since.is_some()
            || self.unbilled_carry_us > 0
            || !self.pending_prior_settlements.is_empty()
            || self.pending_cleanup_settlement.is_some()
    }

    fn prepare_or_get_cleanup_receipt(
        &mut self,
        sandbox_id: &str,
        catalog: Option<&PricingCatalog>,
    ) -> Option<Receipt> {
        if let Some((ref rcpt, _)) = self.pending_cleanup_settlement {
            return Some(rcpt.clone());
        }
        if self.unbilled_carry_us == 0 && self.pending_prior_settlements.is_empty() {
            return None;
        }
        let carry_us = std::mem::take(&mut self.unbilled_carry_us);
        let prior_segs = std::mem::take(&mut self.pending_prior_settlements);
        let total_pending_us = prior_segs
            .iter()
            .map(|(_, u)| *u)
            .fold(carry_us, u64::saturating_add);
        let rcpt = build_daytona_combined_receipt_us(
            catalog,
            Some(sandbox_id.to_string()),
            self.mode,
            SandboxOperation::Destroy,
            false,
            &self.resources,
            carry_us,
            prior_segs,
            ReceiptTimings::default(),
            ReceiptOutcome::success(),
        );
        self.pending_cleanup_settlement = Some((rcpt.clone(), total_pending_us));
        Some(rcpt)
    }

    fn runtime_snapshot(&self, now: Instant) -> GpuRuntimeStateSnapshot {
        let confirmed = self.observed_resources.is_some();
        let pending_us: u64 = self
            .pending_prior_settlements
            .iter()
            .map(|(_, u)| *u)
            .fold(0u64, u64::saturating_add)
            .saturating_add(
                self.pending_cleanup_settlement
                    .as_ref()
                    .map(|(_, u)| *u)
                    .unwrap_or(0),
            );
        SeededDaytonaRuntime {
            accumulated_active_us: self.accumulated_active_us,
            unbilled_carry_us: self.unbilled_carry_us.saturating_add(pending_us),
            active_since: self.active_since,
            last_billed_at: self.last_billed_at,
            paused_at: self.paused_at,
            destroyed: false,
            generation: self.generation,
            cpu_memory_confirmed: confirmed,
        }
        .snapshot(now)
    }
}

fn duration_us_between(start: Instant, end: Instant) -> u64 {
    end.checked_duration_since(start)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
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
    max_cleanup_sessions: usize,
    background_sink: Arc<RwLock<Option<Arc<dyn ReceiptSink>>>>,
    settlement_gate: Arc<tokio::sync::Mutex<()>>,
    sessions: Arc<RwLock<HashMap<String, DaytonaSession>>>,
    seeded_fallbacks: RwLock<HashMap<String, (WorkloadMode, ResourceSpec)>>,
    seeded_runtime_states: RwLock<HashMap<String, SeededDaytonaRuntime>>,
    destroyed_sessions: Arc<RwLock<HashMap<String, GpuRuntimeStateSnapshot>>>,
    cleanup_tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for DaytonaProvider {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.cleanup_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
    }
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
            max_cleanup_sessions: MAX_CLEANUP_ONLY_SESSIONS,
            background_sink: Arc::new(RwLock::new(None)),
            settlement_gate: Arc::new(tokio::sync::Mutex::new(())),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            seeded_fallbacks: RwLock::new(HashMap::new()),
            seeded_runtime_states: RwLock::new(HashMap::new()),
            destroyed_sessions: Arc::new(RwLock::new(HashMap::new())),
            cleanup_tasks: std::sync::Mutex::new(Vec::new()),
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

    #[cfg(test)]
    fn with_max_cleanup_sessions(mut self, max_cleanup_sessions: usize) -> Self {
        self.max_cleanup_sessions = max_cleanup_sessions.max(1);
        self
    }

    async fn flush_pending_cleanup_for_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<(), HourglassError> {
        let bg_sink = self
            .background_sink
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(sink) = bg_sink else {
            return Ok(());
        };
        let pending = self
            .sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .and_then(|s| {
                s.pending_cleanup_settlement
                    .as_ref()
                    .map(|(r, _)| r.clone())
            });
        if let Some(rcpt) = pending {
            sink.emit(&rcpt).await?;
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = guard.get_mut(sandbox_id) {
                s.pending_cleanup_settlement = None;
            }
        }
        Ok(())
    }

    async fn flush_and_ensure_cleanup_capacity_before_create(
        &self,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(), HourglassError> {
        let _gate = self.settlement_gate.lock().await;
        let bg_sink = self
            .background_sink
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let candidates: Vec<(String, Receipt)> = {
            let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let mut zero_carry_pruned = Vec::new();
            let mut to_settle = Vec::new();
            sessions.retain(|k, s| {
                if s.cleanup_only && s.reaper_confirmed {
                    if !s.has_unsettled_runtime() {
                        zero_carry_pruned.push(k.clone());
                        return false;
                    }
                    if bg_sink.is_some() {
                        if let Some(rcpt) =
                            s.prepare_or_get_cleanup_receipt(k, self.pricing_catalog.as_ref())
                        {
                            to_settle.push((k.clone(), rcpt));
                        }
                    }
                }
                true
            });
            if !zero_carry_pruned.is_empty() {
                let mut set = daytona_cleanup_ids()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for id in zero_carry_pruned {
                    set.remove(&id);
                }
            }
            to_settle
        };

        if let Some(ref sink) = bg_sink {
            for (sid, rcpt) in candidates {
                if sink.emit(&rcpt).await.is_ok() {
                    let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
                    if let Some(removed) = sessions.remove(&sid) {
                        let mut tombstones = self
                            .destroyed_sessions
                            .write()
                            .unwrap_or_else(|e| e.into_inner());
                        if tombstones.len() >= MAX_DESTROYED_TOMBSTONES
                            && !tombstones.contains_key(&sid)
                        {
                            if let Some(evict) = tombstones.keys().next().cloned() {
                                tombstones.remove(&evict);
                            }
                        }
                        tombstones.insert(
                            sid.clone(),
                            GpuRuntimeStateSnapshot {
                                created_at_epoch_us: None,
                                settled_runtime_us: removed.accumulated_active_us,
                                unbilled_carry_us: 0,
                                ttl_secs: None,
                                active: false,
                                destroyed: true,
                                generation: removed.generation.saturating_add(1),
                                cpu_memory_confirmed: true,
                            },
                        );
                    }
                    daytona_cleanup_ids()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid);
                }
            }
        }
        drop(_gate);

        let remaining_cleanup = self
            .sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.cleanup_only)
            .count();
        if remaining_cleanup >= self.max_cleanup_sessions {
            let step = match mode {
                WorkloadMode::Command => DiagnosticStep::Provision,
                WorkloadMode::Worker => DiagnosticStep::WorkerBoot,
            };
            let err = HourglassError::provider(PROVIDER_ID, FailureCode::QuotaExceeded, step);
            return Err(self.attach_failure_receipt(err, None, mode, operation, resources_spec));
        }
        Ok(())
    }

    /// Returns the number of currently tracked sandbox sessions in memory.
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| !s.cleanup_only)
            .count()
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

    fn record_active_operation_us(
        &self,
        sandbox_id: &str,
        expected_generation: u64,
        op_started: Instant,
        op_us: u64,
        allow_resume_from_paused: bool,
        fallback_resources: &ResourceSpec,
    ) -> (ResourceSpec, u64, Vec<(ResourceSpec, u64)>) {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if self
            .destroyed_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(sandbox_id)
        {
            return (fallback_resources.clone(), 0, Vec::new());
        }
        let Some(session) = guard.get_mut(sandbox_id) else {
            let unseeded_us = if allow_resume_from_paused { op_us } else { 0 };
            return (fallback_resources.clone(), unseeded_us, Vec::new());
        };
        let settled_spec = session.resources.clone();
        let prior_segments = std::mem::take(&mut session.pending_prior_settlements);
        if expected_generation != session.generation {
            if !prior_segments.is_empty() {
                drop(guard);
                if let Some(entry) = self
                    .seeded_fallbacks
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(sandbox_id)
                {
                    entry.1 = settled_spec.clone();
                }
            }
            return (settled_spec, 0, prior_segments);
        }
        let current_us = if session.active_since.is_some() {
            let carry = std::mem::take(&mut session.unbilled_carry_us);
            let since_last = session
                .last_billed_at
                .map(|t| duration_us_between(t, now).max(1))
                .unwrap_or(op_us);
            if session.last_billed_at.is_none_or(|t| now > t) {
                session.last_billed_at = Some(now);
            }
            carry.saturating_add(since_last)
        } else if !allow_resume_from_paused || session.paused_at.is_some_and(|p| op_started < p) {
            0
        } else {
            let origin = op_started.min(now);
            session.paused_at = None;
            session.active_since = Some(origin);
            session.last_billed_at = Some(now);
            session.generation = session.generation.saturating_add(1);
            let carry = std::mem::take(&mut session.unbilled_carry_us);
            carry.saturating_add(duration_us_between(origin, now).max(1))
        };
        if !prior_segments.is_empty() {
            drop(guard);
            if let Some(entry) = self
                .seeded_fallbacks
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(sandbox_id)
            {
                entry.1 = settled_spec.clone();
            }
        }
        (settled_spec, current_us, prior_segments)
    }

    fn drain_pending_prior_settlements(
        &self,
        sandbox_id: &str,
        fallback_resources: &ResourceSpec,
    ) -> (ResourceSpec, Vec<(ResourceSpec, u64)>) {
        let (settled_spec, prior_segments) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if self
                .destroyed_sessions
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(sandbox_id)
            {
                return (fallback_resources.clone(), Vec::new());
            }
            let Some(session) = guard.get_mut(sandbox_id) else {
                return (fallback_resources.clone(), Vec::new());
            };
            (
                session.resources.clone(),
                std::mem::take(&mut session.pending_prior_settlements),
            )
        };
        if !prior_segments.is_empty() {
            if let Some(entry) = self
                .seeded_fallbacks
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(sandbox_id)
            {
                entry.1 = settled_spec.clone();
            }
        }
        (settled_spec, prior_segments)
    }

    fn pause_session_on_drain(
        &self,
        sandbox_id: &str,
        drain_ms: u64,
        resources_spec: &ResourceSpec,
    ) -> (ResourceSpec, Option<u64>, u64, Vec<(ResourceSpec, u64)>) {
        let now = Instant::now();
        let drain_us = drain_ms.saturating_mul(1_000);
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if self
            .destroyed_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(sandbox_id)
        {
            return (resources_spec.clone(), None, 0, Vec::new());
        }
        if !guard.contains_key(sandbox_id) {
            let seeded_rt = self
                .seeded_runtime_states
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(sandbox_id);
            if let Some(rt) = seeded_rt {
                guard.insert(
                    sandbox_id.to_string(),
                    DaytonaSession::from_seeded_runtime(
                        WorkloadMode::Worker,
                        resources_spec.clone(),
                        rt,
                    ),
                );
            }
        }
        if let Some(existing) = guard.get_mut(sandbox_id) {
            let settled_spec = existing.resources.clone();
            let prior_segments = std::mem::take(&mut existing.pending_prior_settlements);
            if let Some(since) = existing.active_since.take() {
                existing.accumulated_active_us = existing
                    .accumulated_active_us
                    .saturating_add(duration_us_between(since, now))
                    .max(1_000);
                existing.paused_at = Some(now);
                existing.generation = existing.generation.saturating_add(1);
                let carry = std::mem::take(&mut existing.unbilled_carry_us);
                let billed = carry.saturating_add(
                    existing
                        .last_billed_at
                        .take()
                        .map(|t| duration_us_between(t, now))
                        .unwrap_or(drain_us),
                );
                let active_ms = (existing.accumulated_active_us / 1_000).max(1);
                (settled_spec, Some(active_ms), billed, prior_segments)
            } else {
                existing.last_billed_at = None;
                let billed = std::mem::take(&mut existing.unbilled_carry_us);
                if existing.paused_at.is_none() {
                    existing.paused_at = Some(now);
                }
                let active_ms = (existing.accumulated_active_us / 1_000).max(1);
                (settled_spec, Some(active_ms), billed, prior_segments)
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
                    accumulated_active_us: drain_us.max(1_000),
                    unbilled_carry_us: 0,
                    pending_prior_settlements: Vec::new(),
                    pending_cleanup_settlement: None,
                    active_since: None,
                    last_billed_at: None,
                    paused_at: Some(now),
                    generation: 1,
                    cleanup_only: false,
                    reaper_confirmed: false,
                    cleanup_nonce: None,
                },
            );
            (
                resources_spec.clone(),
                Some(drain_ms.max(1)),
                drain_us,
                Vec::new(),
            )
        }
    }

    fn finish_session_teardown_us(
        &self,
        sandbox_id: &str,
        teardown_ms: u64,
        fallback_resources: &ResourceSpec,
    ) -> (ResourceSpec, u64, Vec<(ResourceSpec, u64)>) {
        let now = Instant::now();
        let teardown_us = teardown_ms.saturating_mul(1_000);
        let (settled_spec, current_us, prior_segments) = {
            let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let removed = sessions.remove(sandbox_id);
            let removed_seeded_rt = self
                .seeded_runtime_states
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(sandbox_id);
            let mut tombstones = self
                .destroyed_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing_tomb) = tombstones.get(sandbox_id).copied() {
                let _ = existing_tomb;
                return (fallback_resources.clone(), 0, Vec::new());
            }
            let (settled_spec, current_us, prior_segments, final_settled_us, final_gen) =
                match removed {
                    Some(mut s) => {
                        let before_snap = s.runtime_snapshot(now);
                        let settled_spec = s.resources.clone();
                        let prior_segments = std::mem::take(&mut s.pending_prior_settlements);
                        let prior_us: u64 = prior_segments
                            .iter()
                            .map(|(_, u)| *u)
                            .fold(0u64, u64::saturating_add);
                        let current_us = if s.active_since.is_some() {
                            s.unbilled_carry_us.saturating_add(
                                s.last_billed_at
                                    .map(|t| duration_us_between(t, now))
                                    .unwrap_or(teardown_us),
                            )
                        } else {
                            s.unbilled_carry_us
                        };
                        let final_settled = before_snap
                            .settled_runtime_us
                            .saturating_add(prior_us)
                            .saturating_add(current_us);
                        (
                            settled_spec,
                            current_us,
                            prior_segments,
                            final_settled,
                            s.generation.saturating_add(1),
                        )
                    }
                    None => match removed_seeded_rt {
                        Some(rt) => {
                            let before_snap = rt.snapshot(now);
                            let current_us = if rt.destroyed {
                                0
                            } else if rt.active_since.is_some() {
                                rt.unbilled_carry_us.saturating_add(
                                    rt.last_billed_at
                                        .map(|t| duration_us_between(t, now))
                                        .unwrap_or(teardown_us),
                                )
                            } else {
                                rt.unbilled_carry_us
                            };
                            let final_settled =
                                before_snap.settled_runtime_us.saturating_add(current_us);
                            (
                                fallback_resources.clone(),
                                current_us,
                                Vec::new(),
                                final_settled,
                                rt.generation.saturating_add(1),
                            )
                        }
                        None => (
                            fallback_resources.clone(),
                            teardown_us,
                            Vec::new(),
                            teardown_us,
                            1,
                        ),
                    },
                };
            if tombstones.len() >= MAX_DESTROYED_TOMBSTONES {
                if let Some(evict) = tombstones.keys().next().cloned() {
                    tombstones.remove(&evict);
                }
            }
            tombstones.insert(
                sandbox_id.to_string(),
                GpuRuntimeStateSnapshot {
                    created_at_epoch_us: None,
                    settled_runtime_us: final_settled_us,
                    unbilled_carry_us: 0,
                    ttl_secs: None,
                    active: false,
                    destroyed: true,
                    generation: final_gen,
                    cpu_memory_confirmed: true,
                },
            );
            (settled_spec, current_us, prior_segments)
        };
        self.seeded_fallbacks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);
        daytona_cleanup_ids()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);
        (settled_spec, current_us, prior_segments)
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
        let pre_get_generation = {
            let sessions = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = sessions.get(sandbox_id).cloned() {
                return Ok(existing);
            }
            self.seeded_runtime_states
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(sandbox_id)
                .map(|rt| rt.generation)
        };

        let recovery_started = Instant::now();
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

        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if self
            .destroyed_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(sandbox_id)
        {
            return Ok(DaytonaSession {
                mode: fallback_mode,
                toolbox_base_url,
                resources: metered_resources,
                partial_resources: parsed_partial,
                observed_resources,
                accumulated_active_us: 0,
                unbilled_carry_us: 0,
                pending_prior_settlements: Vec::new(),
                pending_cleanup_settlement: None,
                active_since: None,
                last_billed_at: None,
                paused_at: Some(now),
                generation: 1,
                cleanup_only: false,
                reaper_confirmed: false,
                cleanup_nonce: None,
            });
        }
        if !guard.contains_key(sandbox_id) {
            let seeded_rt = self
                .seeded_runtime_states
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(sandbox_id);
            if let Some(rt) = seeded_rt {
                guard.insert(
                    sandbox_id.to_string(),
                    DaytonaSession::from_seeded_runtime(
                        fallback_mode,
                        fallback_resources.clone(),
                        rt,
                    ),
                );
            }
        }
        if let Some(existing) = guard.get_mut(sandbox_id) {
            if pre_get_generation != Some(existing.generation) {
                if existing.toolbox_base_url.is_none() {
                    existing.toolbox_base_url = toolbox_base_url;
                }
                return Ok(existing.clone());
            }
            let prior_resources = existing.resources.clone();
            let had_prior_cpu_mem = existing.observed_resources.is_some();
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
            existing.latch_prior_allocation_on_observation(
                prior_resources,
                had_prior_cpu_mem,
                now,
                is_inactive,
            );
            let updated = existing.clone();
            let can_update_fallback = existing.pending_prior_settlements.is_empty();
            drop(guard);
            if can_update_fallback {
                if let Some(entry) = self
                    .seeded_fallbacks
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(sandbox_id)
                {
                    entry.1 = updated.resources.clone();
                }
            }
            return Ok(updated);
        }
        let origin = recovery_started.min(now);
        let recovered = DaytonaSession {
            mode: fallback_mode,
            toolbox_base_url: toolbox_base_url.clone(),
            resources: metered_resources,
            partial_resources: parsed_partial.clone(),
            observed_resources,
            accumulated_active_us: 0,
            unbilled_carry_us: 0,
            pending_prior_settlements: Vec::new(),
            pending_cleanup_settlement: None,
            active_since: (!is_inactive).then_some(origin),
            last_billed_at: (!is_inactive).then_some(origin),
            paused_at: is_inactive.then_some(now),
            generation: 0,
            cleanup_only: false,
            reaper_confirmed: false,
            cleanup_nonce: None,
        };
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
    fn make_combined_receipt_us(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        current_spec: &ResourceSpec,
        current_us: u64,
        prior_segments: Vec<(ResourceSpec, u64)>,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        build_daytona_combined_receipt_us(
            self.pricing_catalog.as_ref(),
            sandbox_id,
            mode,
            operation,
            cold_start,
            current_spec,
            current_us,
            prior_segments,
            timings,
            outcome,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt_us(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        metered_us: u64,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        build_provider_receipt_us(
            PROVIDER_ID,
            BillingModel::Uptime,
            self.pricing_catalog.as_ref(),
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            metered_us,
            timings,
            outcome,
        )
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
        self.make_receipt_us(
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            metered_ms.saturating_mul(1_000),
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

    fn pause_session_at_inactive_observation(&self, sandbox_id: &str, stopped_at: Instant) {
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
            if let Some(since) = existing.active_since.take() {
                let elapsed = duration_us_between(since, stopped_at);
                existing.accumulated_active_us =
                    existing.accumulated_active_us.saturating_add(elapsed);
                let delta = existing
                    .last_billed_at
                    .take()
                    .map(|t| duration_us_between(t, stopped_at))
                    .unwrap_or(0);
                existing.unbilled_carry_us = existing.unbilled_carry_us.saturating_add(delta);
                existing.paused_at = Some(stopped_at);
                existing.generation = existing.generation.saturating_add(1);
            }
            return;
        }
        drop(guard);
        let mut seeded_guard = self
            .seeded_runtime_states
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(rt) = seeded_guard.get_mut(sandbox_id) {
            if let Some(since) = rt.active_since.take() {
                let elapsed = duration_us_between(since, stopped_at);
                rt.accumulated_active_us = rt.accumulated_active_us.saturating_add(elapsed);
                let delta = rt
                    .last_billed_at
                    .take()
                    .map(|t| duration_us_between(t, stopped_at))
                    .unwrap_or(0);
                rt.unbilled_carry_us = rt.unbilled_carry_us.saturating_add(delta);
                rt.paused_at = Some(stopped_at);
                rt.generation = rt.generation.saturating_add(1);
            }
        }
    }

    fn attach_teardown_failure_receipt(
        &self,
        err: HourglassError,
        sandbox_id: &str,
        mode: WorkloadMode,
        fallback_resources: &ResourceSpec,
    ) -> HourglassError {
        if err.receipt().is_some() {
            return err;
        }
        let settled_paused = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get_mut(sandbox_id) {
                if existing.active_since.is_none() {
                    let carry = std::mem::take(&mut existing.unbilled_carry_us);
                    let prior = std::mem::take(&mut existing.pending_prior_settlements);
                    Some((existing.resources.clone(), carry, prior))
                } else {
                    None
                }
            } else {
                drop(guard);
                let mut seeded_guard = self
                    .seeded_runtime_states
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                seeded_guard.get_mut(sandbox_id).and_then(|rt| {
                    if rt.active_since.is_none() {
                        let carry = std::mem::take(&mut rt.unbilled_carry_us);
                        Some((fallback_resources.clone(), carry, Vec::new()))
                    } else {
                        None
                    }
                })
            }
        };
        if let Some((settled_spec, carry_us, prior_segments)) = settled_paused {
            let outcome = err.to_receipt_outcome();
            let rcpt = self.make_combined_receipt_us(
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                false,
                &settled_spec,
                carry_us,
                prior_segments,
                ReceiptTimings::default(),
                outcome,
            );
            return err.with_receipt(rcpt);
        }
        self.attach_failure_receipt(
            err,
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            fallback_resources,
        )
    }

    async fn confirm_create_cleanup(
        &self,
        api_base: &str,
        api_key: &str,
        sandbox_id: &str,
    ) -> (bool, Option<Instant>) {
        let poll_attempts = self.teardown_poll_attempts.clamp(1, 10);
        let mut first_inactive_at: Option<Instant> = None;
        for attempt in 0..CREATE_CLEANUP_INLINE_ATTEMPTS {
            match confirm_daytona_cleanup_once(
                &self.http,
                api_base,
                api_key,
                sandbox_id,
                poll_attempts,
                self.teardown_poll_interval,
            )
            .await
            {
                CleanupAttemptOutcome::Confirmed {
                    first_inactive_at: obs,
                } => {
                    if let Some(ts) = obs {
                        first_inactive_at.get_or_insert(ts);
                    }
                    return (true, first_inactive_at);
                }
                CleanupAttemptOutcome::PermanentFailure {
                    first_inactive_at: obs,
                } => {
                    if let Some(ts) = obs {
                        first_inactive_at.get_or_insert(ts);
                    }
                    return (false, first_inactive_at);
                }
                CleanupAttemptOutcome::Retryable {
                    first_inactive_at: obs,
                } => {
                    if let Some(ts) = obs {
                        first_inactive_at.get_or_insert(ts);
                    }
                    if attempt + 1 < CREATE_CLEANUP_INLINE_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(50u64 << attempt)).await;
                    }
                }
            }
        }
        (false, first_inactive_at)
    }

    fn spawn_cleanup_reaper(
        &self,
        api_base: String,
        api_key: String,
        sandbox_id: String,
        nonce: u128,
    ) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let http = self.http.clone();
        let sessions = Arc::clone(&self.sessions);
        let bg_sink_lock = Arc::clone(&self.background_sink);
        let settlement_gate = Arc::clone(&self.settlement_gate);
        let catalog = self.pricing_catalog.clone();
        let poll_attempts = self.teardown_poll_attempts.clamp(1, 10);
        let poll_interval = self.teardown_poll_interval;
        let handle = rt.spawn(async move {
            for attempt in 0..CREATE_CLEANUP_BG_ATTEMPTS {
                let backoff_ms = (500u64 << attempt.min(3)).min(4_000);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                let still_pending = sessions
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&sandbox_id)
                    .is_some_and(|s| {
                        s.cleanup_only && !s.reaper_confirmed && s.cleanup_nonce == Some(nonce)
                    });
                if !still_pending {
                    return;
                }
                match confirm_daytona_cleanup_once(
                    &http,
                    &api_base,
                    &api_key,
                    &sandbox_id,
                    poll_attempts,
                    poll_interval,
                )
                .await
                {
                    CleanupAttemptOutcome::Confirmed { first_inactive_at } => {
                        let stop_ts = first_inactive_at.unwrap_or_else(Instant::now);
                        daytona_cleanup_ids()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&sandbox_id);
                        {
                            let mut guard = sessions.write().unwrap_or_else(|e| e.into_inner());
                            if let Some(s) = guard.get_mut(&sandbox_id) {
                                if s.cleanup_only && s.cleanup_nonce == Some(nonce) {
                                    s.reaper_confirmed = true;
                                    if let Some(since) = s.active_since.take() {
                                        let elapsed = duration_us_between(since, stop_ts);
                                        s.accumulated_active_us =
                                            s.accumulated_active_us.saturating_add(elapsed);
                                        let delta = s
                                            .last_billed_at
                                            .take()
                                            .map(|t| duration_us_between(t, stop_ts))
                                            .unwrap_or(0);
                                        s.unbilled_carry_us =
                                            s.unbilled_carry_us.saturating_add(delta);
                                        s.paused_at = Some(stop_ts);
                                        s.generation = s.generation.saturating_add(1);
                                    }
                                }
                            }
                        }
                        let _gate = settlement_gate.lock().await;
                        let bg_sink = bg_sink_lock
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        if let Some(sink) = bg_sink {
                            let prepared_rcpt = {
                                let mut guard = sessions.write().unwrap_or_else(|e| e.into_inner());
                                guard
                                    .get_mut(&sandbox_id)
                                    .filter(|s| s.cleanup_only && s.cleanup_nonce == Some(nonce))
                                    .and_then(|s| {
                                        s.prepare_or_get_cleanup_receipt(
                                            &sandbox_id,
                                            catalog.as_ref(),
                                        )
                                    })
                            };
                            if let Some(rcpt) = prepared_rcpt {
                                if sink.emit(&rcpt).await.is_ok() {
                                    let mut guard =
                                        sessions.write().unwrap_or_else(|e| e.into_inner());
                                    if let Some(s) = guard.get_mut(&sandbox_id) {
                                        if s.cleanup_only && s.cleanup_nonce == Some(nonce) {
                                            s.pending_cleanup_settlement = None;
                                        }
                                    }
                                }
                            }
                        }
                        return;
                    }
                    CleanupAttemptOutcome::PermanentFailure { first_inactive_at } => {
                        if let Some(stop_ts) = first_inactive_at {
                            let mut guard = sessions.write().unwrap_or_else(|e| e.into_inner());
                            if let Some(s) = guard.get_mut(&sandbox_id) {
                                if s.cleanup_only && s.cleanup_nonce == Some(nonce) {
                                    if let Some(since) = s.active_since.take() {
                                        let elapsed = duration_us_between(since, stop_ts);
                                        s.accumulated_active_us =
                                            s.accumulated_active_us.saturating_add(elapsed);
                                        let delta = s
                                            .last_billed_at
                                            .take()
                                            .map(|t| duration_us_between(t, stop_ts))
                                            .unwrap_or(0);
                                        s.unbilled_carry_us =
                                            s.unbilled_carry_us.saturating_add(delta);
                                        s.paused_at = Some(stop_ts);
                                        s.generation = s.generation.saturating_add(1);
                                    }
                                }
                            }
                        }
                        return;
                    }
                    CleanupAttemptOutcome::Retryable { first_inactive_at } => {
                        if let Some(stop_ts) = first_inactive_at {
                            let mut guard = sessions.write().unwrap_or_else(|e| e.into_inner());
                            if let Some(s) = guard.get_mut(&sandbox_id) {
                                if s.cleanup_only && s.cleanup_nonce == Some(nonce) {
                                    if let Some(since) = s.active_since.take() {
                                        let elapsed = duration_us_between(since, stop_ts);
                                        s.accumulated_active_us =
                                            s.accumulated_active_us.saturating_add(elapsed);
                                        let delta = s
                                            .last_billed_at
                                            .take()
                                            .map(|t| duration_us_between(t, stop_ts))
                                            .unwrap_or(0);
                                        s.unbilled_carry_us =
                                            s.unbilled_carry_us.saturating_add(delta);
                                        s.paused_at = Some(stop_ts);
                                        s.generation = s.generation.saturating_add(1);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        if let Ok(mut tasks) = self.cleanup_tasks.lock() {
            tasks.retain(|t| !t.is_finished());
            tasks.push(handle);
        }
    }
}

enum CleanupAttemptOutcome {
    Confirmed { first_inactive_at: Option<Instant> },
    Retryable { first_inactive_at: Option<Instant> },
    PermanentFailure { first_inactive_at: Option<Instant> },
}

async fn confirm_daytona_cleanup_once(
    http: &reqwest::Client,
    api_base: &str,
    api_key: &str,
    sandbox_id: &str,
    poll_attempts: usize,
    poll_interval: Duration,
) -> CleanupAttemptOutcome {
    let url = format!("{api_base}/sandbox/{sandbox_id}");
    let resp = match http.delete(&url).bearer_auth(api_key).send().await {
        Ok(r) => r,
        Err(_) => {
            return CleanupAttemptOutcome::Retryable {
                first_inactive_at: None,
            }
        }
    };
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        let _ = resp.bytes().await;
        return CleanupAttemptOutcome::Confirmed {
            first_inactive_at: None,
        };
    }
    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        let _ = resp.bytes().await;
        return if matches!(code, 408 | 429 | 500..=599) {
            CleanupAttemptOutcome::Retryable {
                first_inactive_at: None,
            }
        } else {
            CleanupAttemptOutcome::PermanentFailure {
                first_inactive_at: None,
            }
        };
    }
    let _ = resp.bytes().await;

    let mut first_inactive_at: Option<Instant> = None;
    for attempt in 0..poll_attempts {
        let check = match http.get(&url).bearer_auth(api_key).send().await {
            Ok(r) => r,
            Err(_) => return CleanupAttemptOutcome::Retryable { first_inactive_at },
        };
        if check.status() == reqwest::StatusCode::NOT_FOUND {
            let _ = check.bytes().await;
            return CleanupAttemptOutcome::Confirmed { first_inactive_at };
        }
        if !check.status().is_success() {
            let code = check.status().as_u16();
            let _ = check.bytes().await;
            return if matches!(code, 408 | 429 | 500..=599) {
                CleanupAttemptOutcome::Retryable { first_inactive_at }
            } else {
                CleanupAttemptOutcome::PermanentFailure { first_inactive_at }
            };
        }
        let Ok(info) = check.json::<DaytonaGetResponse>().await else {
            return CleanupAttemptOutcome::Retryable { first_inactive_at };
        };
        if matches!(
            info.state
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("destroyed" | "deleted")
        ) {
            return CleanupAttemptOutcome::Confirmed { first_inactive_at };
        }
        if matches!(
            map_daytona_state(info.state.as_deref()),
            SandboxState::Stopped | SandboxState::Failed
        ) {
            first_inactive_at.get_or_insert_with(Instant::now);
        }
        if attempt + 1 < poll_attempts {
            tokio::time::sleep(poll_interval).await;
        }
    }
    CleanupAttemptOutcome::Retryable { first_inactive_at }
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
        None if has_explicit_gpu_types => Some(Some(GpuSpec {
            model: observed_model,
            count: fallback_gpu.map(|g| g.count).unwrap_or(1),
            min_vram_gb: fallback_gpu.and_then(|g| g.min_vram_gb),
        })),
        None => None,
    };
    PartialDaytonaResources {
        vcpu: parsed_cpu,
        memory_mb: parsed_mem_mb,
        disk_mb: parsed_disk_mb,
        gpu: parsed_gpu,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_daytona_combined_receipt_us(
    catalog: Option<&PricingCatalog>,
    sandbox_id: Option<String>,
    mode: WorkloadMode,
    operation: SandboxOperation,
    cold_start: bool,
    current_spec: &ResourceSpec,
    current_us: u64,
    prior_segments: Vec<(ResourceSpec, u64)>,
    timings: ReceiptTimings,
    outcome: ReceiptOutcome,
) -> Receipt {
    let mut rcpt = build_provider_receipt_us(
        PROVIDER_ID,
        BillingModel::Uptime,
        catalog,
        sandbox_id,
        mode,
        operation,
        cold_start,
        current_spec,
        current_us,
        timings,
        outcome,
    );
    if prior_segments.is_empty() {
        return rcpt;
    }
    let base_inv = catalog
        .and_then(|c| c.providers.get(PROVIDER_ID))
        .map(|card| card.base_invocation_usd)
        .unwrap_or(0.0);
    for (seg_spec, seg_us) in prior_segments {
        if seg_us == 0 {
            continue;
        }
        let seg = build_provider_receipt_us(
            PROVIDER_ID,
            BillingModel::Uptime,
            catalog,
            None,
            mode,
            operation,
            false,
            &seg_spec,
            seg_us,
            ReceiptTimings::default(),
            ReceiptOutcome::success(),
        );
        rcpt.resources.vcpu_seconds += seg.resources.vcpu_seconds;
        rcpt.resources.memory_gb_seconds += seg.resources.memory_gb_seconds;
        if let Some(d) = seg.resources.disk_gb_seconds {
            *rcpt.resources.disk_gb_seconds.get_or_insert(0.0) += d;
        }
        if let Some(gs) = seg.resources.gpu_seconds {
            *rcpt.resources.gpu_seconds.get_or_insert(0.0) += gs;
            if rcpt.resources.gpu_count.is_none() {
                rcpt.resources.gpu_count = seg.resources.gpu_count;
            }
            if rcpt.resources.gpu_model.is_none() {
                rcpt.resources.gpu_model = seg.resources.gpu_model;
            }
        }
        rcpt.cost.catalog_estimated_cost_usd +=
            (seg.cost.catalog_estimated_cost_usd - base_inv).max(0.0);
    }
    rcpt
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

    fn seed_gpu_runtime_state(&self, sandbox_id: &str, state: GpuRuntimeStateSnapshot) {
        if !is_valid_sandbox_id(sandbox_id) {
            return;
        }
        let now = Instant::now();
        let seeded_rt = SeededDaytonaRuntime::from_snapshot(state, now);
        let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if seeded_rt.destroyed {
            sessions.remove(sandbox_id);
            self.seeded_runtime_states
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(sandbox_id);
            let snap = seeded_rt.snapshot(now);
            let mut tombstones = self
                .destroyed_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if tombstones.len() >= MAX_DESTROYED_TOMBSTONES && !tombstones.contains_key(sandbox_id)
            {
                if let Some(evict) = tombstones.keys().next().cloned() {
                    tombstones.remove(&evict);
                }
            }
            tombstones.insert(sandbox_id.to_string(), snap);
            return;
        }
        if let Some(existing) = sessions.get_mut(sandbox_id) {
            existing.apply_seeded_runtime(seeded_rt);
            return;
        }
        self.seeded_runtime_states
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sandbox_id.to_string(), seeded_rt);
    }

    fn current_gpu_runtime_state(&self, sandbox_id: &str) -> Option<GpuRuntimeStateSnapshot> {
        let now = Instant::now();
        let sessions = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        if let Some(snap) = self
            .destroyed_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .copied()
        {
            return Some(snap);
        }
        if let Some(session) = sessions.get(sandbox_id) {
            return Some(session.runtime_snapshot(now));
        }
        self.seeded_runtime_states
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .map(|rt| rt.snapshot(now))
    }

    fn current_sandbox_resources(&self, sandbox_id: &str) -> Option<ResourceSpec> {
        let session = self.session(sandbox_id)?;
        if let Some((oldest_prior, _)) = session.pending_prior_settlements.first() {
            return Some(oldest_prior.clone());
        }
        session.observed_resources.or_else(|| {
            session
                .partial_resources
                .gpu
                .as_ref()
                .map(|_| session.resources)
        })
    }

    fn attach_background_receipt_sink(&self, sink: Arc<dyn ReceiptSink>) {
        *self
            .background_sink
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(sink);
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

        self.flush_and_ensure_cleanup_capacity_before_create(
            req.mode,
            operation,
            &requested_resources,
        )
        .await?;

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
                let created_state = map_daytona_state(created.state.as_deref());
                let created_inactive =
                    matches!(created_state, SandboxState::Stopped | SandboxState::Failed);
                let (confirmed, observed_inactive_at) = self
                    .confirm_create_cleanup(&api_base, &api_key, &created.id)
                    .await;
                let cleanup_done_at = Instant::now();
                let elapsed_us = duration_us_between(started, cleanup_done_at).max(1_000);
                let provision_ms = (elapsed_us / 1_000).max(1);
                let (metered_us, cursor_inactive, paused_ts) = if created_inactive {
                    (0, true, cleanup_done_at)
                } else if let Some(stopped_at) = observed_inactive_at {
                    (
                        duration_us_between(started, stopped_at).max(1_000),
                        true,
                        stopped_at,
                    )
                } else {
                    (elapsed_us, false, cleanup_done_at)
                };
                if !confirmed {
                    let nonce = Uuid::new_v4().as_u128();
                    {
                        let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
                        // Evict ONLY confirmed-deleted cleanup entries; never evict an unconfirmed
                        // cleanup entry whose remote Daytona sandbox still requires reaping/teardown!
                        let mut pruned_ids = Vec::new();
                        sessions.retain(|k, s| {
                            if s.cleanup_only && s.reaper_confirmed && !s.has_unsettled_runtime() {
                                pruned_ids.push(k.clone());
                                false
                            } else {
                                true
                            }
                        });
                        {
                            let mut set = daytona_cleanup_ids()
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            for id in pruned_ids {
                                set.remove(&id);
                            }
                            set.insert(created.id.clone());
                        }
                        self.seeded_runtime_states
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&created.id);
                        self.destroyed_sessions
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&created.id);
                        sessions.insert(
                            created.id.clone(),
                            DaytonaSession {
                                mode: req.mode,
                                toolbox_base_url: session_toolbox,
                                resources: metered_resources.clone(),
                                partial_resources: created_partial,
                                observed_resources,
                                accumulated_active_us: metered_us,
                                unbilled_carry_us: 0,
                                pending_prior_settlements: Vec::new(),
                                pending_cleanup_settlement: None,
                                active_since: (!cursor_inactive).then_some(cleanup_done_at),
                                last_billed_at: (!cursor_inactive).then_some(cleanup_done_at),
                                paused_at: cursor_inactive.then_some(paused_ts),
                                generation: u64::from(cursor_inactive),
                                cleanup_only: true,
                                reaper_confirmed: false,
                                cleanup_nonce: Some(nonce),
                            },
                        );
                    }
                    self.spawn_cleanup_reaper(api_base, api_key, created.id.clone(), nonce);
                }
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::Provision,
                );
                let rcpt = self.make_receipt_us(
                    Some(created.id),
                    req.mode,
                    operation,
                    true,
                    &metered_resources,
                    metered_us,
                    ReceiptTimings {
                        provision_ms: Some(provision_ms),
                        ..ReceiptTimings::default()
                    },
                    err.to_receipt_outcome(),
                );
                return Err(err.with_receipt(rcpt));
            }
        }

        let now = Instant::now();
        let provision_us = duration_us_between(started, now).max(1_000);
        let provision_ms = (provision_us / 1_000).max(1);
        let created_state = map_daytona_state(created.state.as_deref());
        let created_inactive =
            matches!(created_state, SandboxState::Stopped | SandboxState::Failed);
        {
            let mut sessions = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            self.seeded_runtime_states
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&created.id);
            self.destroyed_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&created.id);
            sessions.insert(
                created.id.clone(),
                DaytonaSession {
                    mode: req.mode,
                    toolbox_base_url: session_toolbox,
                    resources: metered_resources.clone(),
                    partial_resources: created_partial,
                    observed_resources,
                    accumulated_active_us: 0,
                    unbilled_carry_us: 0,
                    pending_prior_settlements: Vec::new(),
                    pending_cleanup_settlement: None,
                    active_since: (!created_inactive).then_some(now),
                    last_billed_at: (!created_inactive).then_some(now),
                    paused_at: created_inactive.then_some(now),
                    generation: 0,
                    cleanup_only: false,
                    reaper_confirmed: false,
                    cleanup_nonce: None,
                },
            );
        }

        let handle = SandboxHandle {
            sandbox_id: created.id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: created_state,
            provider_instance_id: Some(created.id.clone()),
        };
        let timings = ReceiptTimings {
            provision_ms: Some(provision_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_us(
            Some(created.id),
            req.mode,
            operation,
            true,
            &metered_resources,
            provision_us,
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
        if session.as_ref().is_some_and(|s| s.cleanup_only) {
            let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                provider_id: PROVIDER_ID.to_string(),
                sandbox_id: sandbox_id.to_string(),
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
        }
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
        let op_generation = session.generation;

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
                let exec_us = duration_us_between(started, Instant::now()).max(1);
                let exec_ms = elapsed_ms(started).max(1);
                let (settled_spec, metered_us, prior_segments) = if err.is_connect() {
                    let (spec, segs) =
                        self.drain_pending_prior_settlements(sandbox_id, &resources_spec);
                    (spec, 0, segs)
                } else {
                    self.record_active_operation_us(
                        sandbox_id,
                        op_generation,
                        started,
                        exec_us,
                        false,
                        &resources_spec,
                    )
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
                let rcpt = self.make_combined_receipt_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &settled_spec,
                    metered_us,
                    prior_segments,
                    timings,
                    hg_err.to_receipt_outcome(),
                );
                hg_err.with_receipt(rcpt)
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let exec_us = duration_us_between(started, Instant::now()).max(1);
            let exec_ms = elapsed_ms(started).max(1);
            let hg_err =
                map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), DiagnosticStep::Exec);
            if code >= 500 {
                let (settled_spec, metered_us, prior_segments) = self.record_active_operation_us(
                    sandbox_id,
                    op_generation,
                    started,
                    exec_us,
                    false,
                    &resources_spec,
                );
                let rcpt = self.make_combined_receipt_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &settled_spec,
                    metered_us,
                    prior_segments,
                    ReceiptTimings {
                        exec_ms: Some(exec_ms),
                        ..ReceiptTimings::default()
                    },
                    hg_err.to_receipt_outcome(),
                );
                return Err(hg_err.with_receipt(rcpt));
            }
            let (settled_spec, prior_segments) =
                self.drain_pending_prior_settlements(sandbox_id, &resources_spec);
            let rcpt = self.make_combined_receipt_us(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                &settled_spec,
                0,
                prior_segments,
                ReceiptTimings::default(),
                hg_err.to_receipt_outcome(),
            );
            return Err(hg_err.with_receipt(rcpt));
        }

        let parsed: DaytonaProcessExecResponse = response.json().await.map_err(|_| {
            let exec_us = duration_us_between(started, Instant::now()).max(1);
            let exec_ms = elapsed_ms(started).max(1);
            let (settled_spec, metered_us, prior_segments) = self.record_active_operation_us(
                sandbox_id,
                op_generation,
                started,
                exec_us,
                false,
                &resources_spec,
            );
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Exec,
            );
            let rcpt = self.make_combined_receipt_us(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                &settled_spec,
                metered_us,
                prior_segments,
                ReceiptTimings {
                    exec_ms: Some(exec_ms),
                    ..ReceiptTimings::default()
                },
                err.to_receipt_outcome(),
            );
            err.with_receipt(rcpt)
        })?;
        let exec_us = duration_us_between(started, Instant::now()).max(1);
        let exec_ms = elapsed_ms(started).max(1);
        let (settled_spec, metered_us, prior_segments) = self.record_active_operation_us(
            sandbox_id,
            op_generation,
            started,
            exec_us,
            true,
            &resources_spec,
        );

        let output = ExecOutput {
            exit_code: parsed.exit_code,
            stdout: parsed.result.into_bytes(),
            stderr: parsed.stderr.unwrap_or_default().into_bytes(),
        };
        let timings = ReceiptTimings {
            exec_ms: Some(exec_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_combined_receipt_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            &settled_spec,
            metered_us,
            prior_segments,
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
        if session.as_ref().is_some_and(|s| s.cleanup_only) {
            let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                provider_id: PROVIDER_ID.to_string(),
                sandbox_id: sandbox_id.to_string(),
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            ));
        }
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
        let op_generation = session.generation;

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
                let file_io_us = duration_us_between(started, Instant::now()).max(1);
                let file_io_ms = elapsed_ms(started).max(1);
                let (settled_spec, metered_us, prior_segments) = if err.is_connect() {
                    let (spec, segs) =
                        self.drain_pending_prior_settlements(sandbox_id, &resources_spec);
                    (spec, 0, segs)
                } else {
                    self.record_active_operation_us(
                        sandbox_id,
                        op_generation,
                        started,
                        file_io_us,
                        false,
                        &resources_spec,
                    )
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
                let rcpt = self.make_combined_receipt_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    false,
                    &settled_spec,
                    metered_us,
                    prior_segments,
                    timings,
                    hg_err.to_receipt_outcome(),
                );
                hg_err.with_receipt(rcpt)
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let file_io_us = duration_us_between(started, Instant::now()).max(1);
            let file_io_ms = elapsed_ms(started).max(1);
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::FileIo,
            );
            if code >= 500 {
                let (settled_spec, metered_us, prior_segments) = self.record_active_operation_us(
                    sandbox_id,
                    op_generation,
                    started,
                    file_io_us,
                    false,
                    &resources_spec,
                );
                let rcpt = self.make_combined_receipt_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    false,
                    &settled_spec,
                    metered_us,
                    prior_segments,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    hg_err.to_receipt_outcome(),
                );
                return Err(hg_err.with_receipt(rcpt));
            }
            let (settled_spec, prior_segments) =
                self.drain_pending_prior_settlements(sandbox_id, &resources_spec);
            let rcpt = self.make_combined_receipt_us(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                false,
                &settled_spec,
                0,
                prior_segments,
                ReceiptTimings::default(),
                hg_err.to_receipt_outcome(),
            );
            return Err(hg_err.with_receipt(rcpt));
        }
        let _ = response.bytes().await;
        let file_io_us = duration_us_between(started, Instant::now()).max(1);
        let file_io_ms = elapsed_ms(started).max(1);
        let (settled_spec, metered_us, prior_segments) = self.record_active_operation_us(
            sandbox_id,
            op_generation,
            started,
            file_io_us,
            true,
            &resources_spec,
        );
        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_combined_receipt_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            false,
            &settled_spec,
            metered_us,
            prior_segments,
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
        if session.as_ref().is_some_and(|s| s.cleanup_only) {
            let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                provider_id: PROVIDER_ID.to_string(),
                sandbox_id: sandbox_id.to_string(),
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &resources_spec,
            ));
        }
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
        let op_generation = session.generation;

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
                let file_io_us = duration_us_between(started, Instant::now()).max(1);
                let file_io_ms = elapsed_ms(started).max(1);
                let (settled_spec, metered_us, prior_segments) = if err.is_connect() {
                    let (spec, segs) =
                        self.drain_pending_prior_settlements(sandbox_id, &resources_spec);
                    (spec, 0, segs)
                } else {
                    self.record_active_operation_us(
                        sandbox_id,
                        op_generation,
                        started,
                        file_io_us,
                        false,
                        &resources_spec,
                    )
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
                let rcpt = self.make_combined_receipt_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &settled_spec,
                    metered_us,
                    prior_segments,
                    timings,
                    hg_err.to_receipt_outcome(),
                );
                hg_err.with_receipt(rcpt)
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let file_io_us = duration_us_between(started, Instant::now()).max(1);
            let file_io_ms = elapsed_ms(started).max(1);
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::FileIo,
            );
            if code >= 500 {
                let (settled_spec, metered_us, prior_segments) = self.record_active_operation_us(
                    sandbox_id,
                    op_generation,
                    started,
                    file_io_us,
                    false,
                    &resources_spec,
                );
                let rcpt = self.make_combined_receipt_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &settled_spec,
                    metered_us,
                    prior_segments,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    hg_err.to_receipt_outcome(),
                );
                return Err(hg_err.with_receipt(rcpt));
            }
            let (settled_spec, prior_segments) =
                self.drain_pending_prior_settlements(sandbox_id, &resources_spec);
            let rcpt = self.make_combined_receipt_us(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                false,
                &settled_spec,
                0,
                prior_segments,
                ReceiptTimings::default(),
                hg_err.to_receipt_outcome(),
            );
            return Err(hg_err.with_receipt(rcpt));
        }

        let contents = response
            .bytes()
            .await
            .map_err(|err| {
                let file_io_us = duration_us_between(started, Instant::now()).max(1);
                let file_io_ms = elapsed_ms(started).max(1);
                let (settled_spec, metered_us, prior_segments) = self.record_active_operation_us(
                    sandbox_id,
                    op_generation,
                    started,
                    file_io_us,
                    false,
                    &resources_spec,
                );
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                let rcpt = self.make_combined_receipt_us(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &settled_spec,
                    metered_us,
                    prior_segments,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    hg_err.to_receipt_outcome(),
                );
                hg_err.with_receipt(rcpt)
            })?
            .to_vec();
        let file_io_us = duration_us_between(started, Instant::now()).max(1);
        let file_io_ms = elapsed_ms(started).max(1);
        let (settled_spec, metered_us, prior_segments) = self.record_active_operation_us(
            sandbox_id,
            op_generation,
            started,
            file_io_us,
            true,
            &resources_spec,
        );
        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_combined_receipt_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            false,
            &settled_spec,
            metered_us,
            prior_segments,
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
        let (session, pre_get_generation) = {
            let sessions = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = sessions.get(sandbox_id).cloned() {
                let gen = s.generation;
                (Some(s), Some(gen))
            } else {
                let gen = self
                    .seeded_runtime_states
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(sandbox_id)
                    .map(|rt| rt.generation);
                (None, gen)
            }
        };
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
        let _gate = self.settlement_gate.lock().await;
        let _ = self.flush_pending_cleanup_for_sandbox(sandbox_id).await;
        let now = Instant::now();
        let (
            known_resources,
            current_resources,
            metered_resources,
            active_ms,
            metered_us,
            prior_segments,
            update_fallback,
        ) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let already_destroyed = self
                .destroyed_sessions
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(sandbox_id);
            if !already_destroyed && !guard.contains_key(sandbox_id) {
                let seeded_rt = self
                    .seeded_runtime_states
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(sandbox_id);
                if let Some(rt) = seeded_rt {
                    guard.insert(
                        sandbox_id.to_string(),
                        DaytonaSession::from_seeded_runtime(mode, resources_spec.clone(), rt),
                    );
                }
            }
            if already_destroyed {
                let obs = parsed_partial.resolve(fallback_gpu);
                let mut metered = obs.clone().unwrap_or_else(|| resources_spec.clone());
                if let Some(ref explicit) = parsed_partial.gpu {
                    metered.gpu = explicit.clone();
                }
                (obs, metered.clone(), metered, 0, 0, Vec::new(), false)
            } else if let Some(existing) = guard.get_mut(sandbox_id) {
                if pre_get_generation != Some(existing.generation) {
                    // A concurrent lifecycle transition (`drain`, stop observation, or `exec`
                    // resume) changed `existing.generation` while this `GET` was in flight;
                    // reject stale lifecycle/resource mutations so a stopped cursor never reopens.
                    if existing.toolbox_base_url.is_none() {
                        existing.toolbox_base_url = recovered_toolbox;
                    }
                    let active_ms = match existing.active_since {
                        Some(since) => ((existing
                            .accumulated_active_us
                            .saturating_add(duration_us_between(since, now))
                            .max(1_000))
                            / 1_000)
                            .max(1),
                        None => (existing.accumulated_active_us / 1_000).max(1),
                    };
                    (
                        existing.observed_resources.clone(),
                        existing.resources.clone(),
                        existing.resources.clone(),
                        active_ms,
                        0,
                        Vec::new(),
                        false,
                    )
                } else {
                    let prior_segments = std::mem::take(&mut existing.pending_prior_settlements);
                    let prior_resources = existing.resources.clone();
                    let had_prior_cpu_mem = existing.observed_resources.is_some();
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
                    let (active_ms, delta_us) = match (existing.active_since, is_inactive) {
                        (Some(since), false) => {
                            let active_us = existing
                                .accumulated_active_us
                                .saturating_add(duration_us_between(since, now))
                                .max(1_000);
                            let carry = std::mem::take(&mut existing.unbilled_carry_us);
                            let billed = carry.saturating_add(
                                existing
                                    .last_billed_at
                                    .map(|t| duration_us_between(t, now))
                                    .unwrap_or(0),
                            );
                            if existing.last_billed_at.is_none_or(|t| now > t) {
                                existing.last_billed_at = Some(now);
                            }
                            ((active_us / 1_000).max(1), billed)
                        }
                        (Some(since), true) => {
                            // Sandbox transitioned from active to Stopped/Failed since the last check:
                            // meter the final active interval once, then close the active cursor so
                            // subsequent terminal polls emit 0.
                            let closed_active_us = existing
                                .accumulated_active_us
                                .saturating_add(duration_us_between(since, now))
                                .max(1_000);
                            let carry = std::mem::take(&mut existing.unbilled_carry_us);
                            let billed = carry.saturating_add(
                                existing
                                    .last_billed_at
                                    .take()
                                    .map(|t| duration_us_between(t, now))
                                    .unwrap_or(0),
                            );
                            existing.accumulated_active_us = closed_active_us;
                            existing.active_since = None;
                            existing.paused_at = Some(now);
                            existing.generation = existing.generation.saturating_add(1);
                            ((closed_active_us / 1_000).max(1), billed)
                        }
                        (None, false) => {
                            let billed = std::mem::take(&mut existing.unbilled_carry_us);
                            if !existing.reaper_confirmed {
                                existing.paused_at = None;
                                existing.active_since = Some(now);
                                existing.last_billed_at = Some(now);
                                existing.generation = existing.generation.saturating_add(1);
                            }
                            ((existing.accumulated_active_us / 1_000).max(1), billed)
                        }
                        (None, true) => {
                            let billed = std::mem::take(&mut existing.unbilled_carry_us);
                            ((existing.accumulated_active_us / 1_000).max(1), billed)
                        }
                    };
                    // Settle any elapsed active or frozen pre-stop interval against the prior
                    // confirmed allocation before newly observed resizes take effect for subsequent
                    // intervals; if CPU/memory were previously unobserved, adopt the first-observed
                    // CPU/memory tier immediately while still settling any prior GPU allocation.
                    let settled_resources = if (had_active_interval || delta_us > 0) && delta_us > 0
                    {
                        if had_prior_cpu_mem {
                            prior_resources
                        } else {
                            ResourceSpec {
                                gpu: prior_resources.gpu,
                                ..existing.resources.clone()
                            }
                        }
                    } else {
                        existing.resources.clone()
                    };
                    (
                        existing.observed_resources.clone(),
                        existing.resources.clone(),
                        settled_resources,
                        active_ms,
                        delta_us,
                        prior_segments,
                        true,
                    )
                }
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
                        accumulated_active_us: 0,
                        unbilled_carry_us: 0,
                        pending_prior_settlements: Vec::new(),
                        pending_cleanup_settlement: None,
                        active_since: (!is_inactive).then_some(now),
                        last_billed_at: (!is_inactive).then_some(now),
                        paused_at: is_inactive.then_some(now),
                        generation: 0,
                        cleanup_only: false,
                        reaper_confirmed: false,
                        cleanup_nonce: None,
                    },
                );
                (obs, metered.clone(), metered, 1, 0, Vec::new(), true)
            }
        };
        drop(_gate);
        if update_fallback {
            if let Some(entry) = self
                .seeded_fallbacks
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(sandbox_id)
            {
                entry.1 = current_resources;
            }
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
        let receipt = self.make_combined_receipt_us(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            false,
            &metered_resources,
            metered_us,
            prior_segments,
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
        let _gate = self.settlement_gate.lock().await;
        let _ = self.flush_pending_cleanup_for_sandbox(sandbox_id).await;
        let (settled_spec, active_duration_ms, metered_us, prior_segments) =
            self.pause_session_on_drain(sandbox_id, drain_ms, &resources_spec);
        drop(_gate);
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
        let receipt = self.make_combined_receipt_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            &settled_spec,
            metered_us,
            prior_segments,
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
            let _gate = self.settlement_gate.lock().await;
            self.flush_pending_cleanup_for_sandbox(sandbox_id)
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
            let (settled_spec, metered_us, prior_segments) =
                self.finish_session_teardown_us(sandbox_id, 0, &resources_spec);
            drop(_gate);
            let timings = ReceiptTimings {
                teardown_ms: Some(teardown_ms),
                ..ReceiptTimings::default()
            };
            let receipt = self.make_combined_receipt_us(
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                false,
                &settled_spec,
                metered_us,
                prior_segments,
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

        // Poll until Daytona positively confirms HTTP 404 or an explicit deleted state
        // (`destroyed` / `deleted`) before removing the handle or sealing the receipt.
        // A `stopped` sandbox still retains persistent disk and is not yet deleted, but
        // compute/GPU accrual pauses immediately at the first inactive observation regardless
        // of whether deletion subsequently succeeds, fails, or times out.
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
                    self.attach_teardown_failure_receipt(hg_err, sandbox_id, mode, &resources_spec)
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
                return Err(self.attach_teardown_failure_receipt(
                    hg_err,
                    sandbox_id,
                    mode,
                    &resources_spec,
                ));
            }

            let info: DaytonaGetResponse = check.json().await.map_err(|_| {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Teardown,
                );
                self.attach_teardown_failure_receipt(err, sandbox_id, mode, &resources_spec)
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
            if matches!(
                map_daytona_state(info.state.as_deref()),
                SandboxState::Stopped | SandboxState::Failed
            ) {
                self.pause_session_at_inactive_observation(sandbox_id, Instant::now());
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
            return Err(self.attach_teardown_failure_receipt(
                err,
                sandbox_id,
                mode,
                &resources_spec,
            ));
        }

        let teardown_ms = elapsed_ms(started).max(1);
        let _gate = self.settlement_gate.lock().await;
        self.flush_pending_cleanup_for_sandbox(sandbox_id)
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
        let (settled_spec, metered_us, prior_segments) =
            self.finish_session_teardown_us(sandbox_id, teardown_ms, &resources_spec);
        drop(_gate);
        let timings = ReceiptTimings {
            teardown_ms: Some(teardown_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_combined_receipt_us(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            false,
            &settled_spec,
            metered_us,
            prior_segments,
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
        //    unrecognized string, and leaves `gpu_model: None` while metering observed allocation
        //    duration through inline cleanup confirmation.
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
        assert!(bad_rcpt.resources.gpu_seconds.unwrap_or(0.0) > 0.0);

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
        assert!(err0.receipt().unwrap().resources.vcpu_seconds > 0.0);

        // 2. Under-provisioned `gpu: 1` (when 2 requested) cleans up, meters observed 1x H100
        //    allocation through inline deletion, and fails closed.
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
        assert_eq!(err1.receipt().unwrap().resources.gpu_count, Some(1));
        assert_eq!(
            err1.receipt().unwrap().resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert!(err1.receipt().unwrap().resources.gpu_seconds.unwrap_or(0.0) > 0.0);
        assert!(err1.receipt().unwrap().cost.catalog_estimated_cost_usd > 0.0);

        // 3. Mismatched SKU `T4` (when `H100` requested) cleans up, meters observed 2x T4, and fails closed.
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
        assert_eq!(
            err_sku.receipt().unwrap().resources.gpu_model.as_deref(),
            Some("T4")
        );
        assert!(
            err_sku
                .receipt()
                .unwrap()
                .resources
                .gpu_seconds
                .unwrap_or(0.0)
                > 0.0
        );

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

    #[tokio::test]
    async fn daytona_provider_persists_runtime_across_stateless_reattachments_and_deduplicates_concurrent_cold_ops(
    ) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_cli_rt_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 1,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cli_rt_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_cli_rt_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 1,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_cli_rt_01"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        // 1. Stateless CLI reattachment: create -> 60ms idle -> fresh-process status -> 40ms idle -> fresh-process destroy.
        let p1 = daytona_for(&server.uri());
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 1));
        let created = p1.create(&req).await.expect("p1 create 1x H100");
        let spec = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 1));
        let snap1 = p1
            .current_gpu_runtime_state(&created.data.sandbox_id)
            .expect("daytona exports runtime snapshot on create");

        let window_started = Instant::now();
        tokio::time::sleep(Duration::from_millis(60)).await;

        let p2 = daytona_for(&server.uri());
        assert!(p2.seed_known_sandbox("dtn_cli_rt_01", WorkloadMode::Command, &spec));
        p2.seed_gpu_runtime_state("dtn_cli_rt_01", snap1);
        let st_p2 = p2.status("dtn_cli_rt_01").await.expect("p2 status");
        let st_gpu_s = st_p2.receipt.resources.gpu_seconds.unwrap();
        assert!(
            st_gpu_s >= 0.05,
            "fresh-process Daytona status must settle inter-process >=60ms H100 uptime, got {st_gpu_s}"
        );
        assert!(st_p2.receipt.cost.catalog_estimated_cost_usd > 0.0);
        let snap2 = p2
            .current_gpu_runtime_state("dtn_cli_rt_01")
            .expect("p2 exports updated runtime snapshot");

        tokio::time::sleep(Duration::from_millis(40)).await;

        let p3 = daytona_for(&server.uri());
        assert!(p3.seed_known_sandbox("dtn_cli_rt_01", WorkloadMode::Command, &spec));
        p3.seed_gpu_runtime_state("dtn_cli_rt_01", snap2);
        let destroyed_p3 = p3.destroy("dtn_cli_rt_01").await.expect("p3 destroy");
        let destroy_gpu_s = destroyed_p3.receipt.resources.gpu_seconds.unwrap();
        let total_elapsed_s = window_started.elapsed().as_secs_f64();
        assert!(
            destroy_gpu_s >= 0.03,
            "fresh-process Daytona destroy must settle remaining >=40ms H100 uptime, got {destroy_gpu_s}"
        );
        assert!(
            (st_gpu_s + destroy_gpu_s) <= total_elapsed_s + 0.02,
            "cross-process Daytona status + destroy ({}) must not double-count total window ({total_elapsed_s})",
            st_gpu_s + destroy_gpu_s
        );

        // 2. Concurrent cold operations on an uncached Daytona GPU sandbox must NOT double-charge
        //    overlapping uptime (`had_session = false` race).
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cold_overlap_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_cold_overlap_01",
                "state": "started",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 1,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_cold_overlap_01/process/execute"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(80))
                    .set_body_json(json!({
                        "exitCode": 0,
                        "result": "ok\n"
                    })),
            )
            .mount(&server)
            .await;

        let cold_provider = daytona_for(&server.uri());
        let exec_req = ExecRequest::new(["nvidia-smi"]);
        let cold_started = Instant::now();
        let (r1, r2) = tokio::join!(
            cold_provider.exec("dtn_cold_overlap_01", &exec_req),
            cold_provider.exec("dtn_cold_overlap_01", &exec_req),
        );
        let cold_window_s = cold_started.elapsed().as_secs_f64();
        let e1 = r1.expect("concurrent cold exec 1");
        let e2 = r2.expect("concurrent cold exec 2");
        let combined_gpu_s =
            e1.receipt.resources.gpu_seconds.unwrap() + e2.receipt.resources.gpu_seconds.unwrap();
        let combined_vcpu_s = e1.receipt.resources.vcpu_seconds + e2.receipt.resources.vcpu_seconds;
        assert!(
            combined_gpu_s >= 0.07 && combined_gpu_s <= cold_window_s + 0.02,
            "overlapping 80ms cold Daytona execs must bill ~1x window ({cold_window_s}s), got {combined_gpu_s}s"
        );
        assert!(
            combined_vcpu_s <= 4.0 * (cold_window_s + 0.02),
            "overlapping cold Daytona execs must not double-charge vCPU-seconds ({combined_vcpu_s} vs max {})",
            4.0 * (cold_window_s + 0.02)
        );
    }

    #[tokio::test]
    async fn daytona_stateless_exec_settles_accrued_runtime_under_prior_allocation_before_observed_gpu_change(
    ) {
        let server = MockServer::start().await;

        // Direction A: persisted 2x H100 accrues 80ms before stateless `exec` observes `gpu: 0`
        // and runs a 40ms command. The `exec` receipt must preserve the ~80ms 2x H100 usage (~0.16s)
        // without billing the 40ms post-observation interval at H100 rates, and subsequent `exec`
        // must be CPU-only.
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_detach_gpu_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_detach_gpu_01",
                "state": "started",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 0
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_detach_gpu_01/process/execute"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(40))
                    .set_body_json(json!({
                        "exitCode": 0,
                        "result": "detached-ok\n"
                    })),
            )
            .mount(&server)
            .await;

        let p_detach = daytona_for(&server.uri());
        let h100_2x = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 2));
        let origin_a = unix_now_us().saturating_sub(80_000);
        assert!(p_detach.seed_known_sandbox("dtn_detach_gpu_01", WorkloadMode::Command, &h100_2x));
        p_detach.seed_gpu_runtime_state(
            "dtn_detach_gpu_01",
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: Some(origin_a),
                settled_runtime_us: 0,
                unbilled_carry_us: 0,
                ttl_secs: None,
                active: true,
                destroyed: false,
                generation: 0,
                cpu_memory_confirmed: true,
            },
        );
        let detach_exec = p_detach
            .exec("dtn_detach_gpu_01", &ExecRequest::new(["echo", "ok"]))
            .await
            .expect("stateless exec observing gpu: 0");
        assert_eq!(
            detach_exec.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert_eq!(detach_exec.receipt.resources.gpu_count, Some(2));
        let detach_gpu_s = detach_exec.receipt.resources.gpu_seconds.unwrap();
        assert!(
            (0.14..=0.21).contains(&detach_gpu_s),
            "accrued 80ms on 2x H100 before gpu:0 must settle ~0.16 GPU-s (not 0 and not 2x 120ms), got {detach_gpu_s}"
        );
        assert_eq!(
            p_detach
                .current_sandbox_resources("dtn_detach_gpu_01")
                .and_then(|r| r.gpu),
            None
        );
        let detach_exec_2 = p_detach
            .exec("dtn_detach_gpu_01", &ExecRequest::new(["echo", "ok"]))
            .await
            .expect("second exec after gpu: 0");
        assert_eq!(detach_exec_2.receipt.resources.gpu_model, None);
        assert_eq!(detach_exec_2.receipt.resources.gpu_count, None);
        assert_eq!(detach_exec_2.receipt.resources.gpu_seconds, None);

        // Direction B: persisted CPU-only accrues 100ms before stateless `exec` observes `1x H100`
        // and runs a 20ms command. Only the ~20ms post-observation interval may bill H100 GPU-seconds!
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_attach_gpu_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_attach_gpu_01",
                "state": "started",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 1,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_attach_gpu_01/process/execute"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(20))
                    .set_body_json(json!({
                        "exitCode": 0,
                        "result": "attached-ok\n"
                    })),
            )
            .mount(&server)
            .await;

        let p_attach = daytona_for(&server.uri());
        let cpu_only = ResourceSpec::new(4.0, 16_384);
        let origin_b = unix_now_us().saturating_sub(100_000);
        assert!(p_attach.seed_known_sandbox("dtn_attach_gpu_01", WorkloadMode::Command, &cpu_only));
        p_attach.seed_gpu_runtime_state(
            "dtn_attach_gpu_01",
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: Some(origin_b),
                settled_runtime_us: 0,
                unbilled_carry_us: 0,
                ttl_secs: None,
                active: true,
                destroyed: false,
                generation: 0,
                cpu_memory_confirmed: true,
            },
        );
        let attach_exec = p_attach
            .exec("dtn_attach_gpu_01", &ExecRequest::new(["nvidia-smi"]))
            .await
            .expect("stateless exec observing newly attached 1x H100");
        assert_eq!(
            attach_exec.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert_eq!(attach_exec.receipt.resources.gpu_count, Some(1));
        let attach_gpu_s = attach_exec.receipt.resources.gpu_seconds.unwrap();
        assert!(
            (0.015..=0.06).contains(&attach_gpu_s),
            "newly observed 1x H100 must NOT retroactively bill preceding 100ms CPU-only runtime, got {attach_gpu_s}"
        );
        assert!(
            attach_exec.receipt.resources.vcpu_seconds >= 4.0 * 0.11,
            "CPU-seconds must still settle both the 100ms prior interval and 20ms exec interval"
        );
    }

    #[tokio::test]
    async fn daytona_rejects_stale_generation_ops_across_resume_and_prices_inflight_exec_after_concurrent_resize(
    ) {
        let server = MockServer::start().await;
        let status_body = Arc::new(Mutex::new(json!({
            "id": "dtn_gen_resize_01",
            "state": "stopped",
            "cpu": 4.0,
            "memory": 16.0,
            "gpu": 1,
            "gpuType": ["H100"]
        })));
        struct DynStatus(Arc<Mutex<serde_json::Value>>);
        impl Respond for DynStatus {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_gen_resize_01",
                "state": "started",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 1,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_gen_resize_01"))
            .respond_with(DynStatus(Arc::clone(&status_body)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_gen_resize_01/process/execute"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(120))
                    .set_body_json(json!({
                        "exitCode": 0,
                        "result": "ok\n"
                    })),
            )
            .mount(&server)
            .await;

        let provider = Arc::new(daytona_for(&server.uri()));
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 1));
        provider.create(&req).await.expect("create 1x H100");

        // 1. Late `exec` started in generation 0 completing AFTER `Stopped` (t+20ms) and `Running`
        //    resume (t+90ms) must emit 0.0 GPU-seconds instead of backdating across the 70ms downtime!
        let p_exec = Arc::clone(&provider);
        let p_st = Arc::clone(&provider);
        let st_body_clone = Arc::clone(&status_body);
        let exec_req = ExecRequest::new(["sleep", "1"]);
        let (late_exec, (st_stop, st_resume)) =
            tokio::join!(p_exec.exec("dtn_gen_resize_01", &exec_req), async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let stop_res = p_st.status("dtn_gen_resize_01").await.unwrap();
                tokio::time::sleep(Duration::from_millis(70)).await;
                *st_body_clone.lock().unwrap() = json!({
                    "id": "dtn_gen_resize_01",
                    "state": "started",
                    "cpu": 4.0,
                    "memory": 16.0,
                    "gpu": 1,
                    "gpuType": ["H100"]
                });
                let resume_res = p_st.status("dtn_gen_resize_01").await.unwrap();
                (stop_res, resume_res)
            });
        let late_exec = late_exec.expect("late exec finishes");
        assert!(st_stop.receipt.resources.gpu_seconds.unwrap() >= 0.015);
        assert_eq!(st_resume.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(
            late_exec.receipt.resources.gpu_seconds,
            Some(0.0),
            "stale-generation exec completing after stop+resume must emit 0.0 GPU-seconds"
        );

        // 2. Concurrent `status` observing `gpu: 0` mid-flight during an active H100 `exec`:
        //    `status` settles the pre-detach H100 interval, and the completing `exec` prices its
        //    remaining post-detach interval under the live CPU-only allocation (`gpu_model: None`).
        *status_body.lock().unwrap() = json!({
            "id": "dtn_gen_resize_01",
            "state": "started",
            "cpu": 4.0,
            "memory": 16.0,
            "gpu": 0
        });
        let p_exec2 = Arc::clone(&provider);
        let p_st2 = Arc::clone(&provider);
        let (inflight_exec, mid_resize_st) =
            tokio::join!(p_exec2.exec("dtn_gen_resize_01", &exec_req), async move {
                tokio::time::sleep(Duration::from_millis(35)).await;
                p_st2.status("dtn_gen_resize_01").await.unwrap()
            });
        let inflight_exec = inflight_exec.expect("in-flight exec across gpu:0 resize");
        assert_eq!(
            mid_resize_st.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert!(mid_resize_st.receipt.resources.gpu_seconds.unwrap() >= 0.03);
        assert_eq!(
            inflight_exec.receipt.resources.gpu_model,
            None,
            "post-resize remainder of in-flight exec must use live CPU-only allocation, not stale H100"
        );
        assert_eq!(inflight_exec.receipt.resources.gpu_count, None);
        assert_eq!(inflight_exec.receipt.resources.gpu_seconds, None);
    }

    #[tokio::test]
    async fn daytona_concurrent_cold_recovery_atomically_adopts_seeded_runtime_without_loss_or_double_charge(
    ) {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cold_seed_01"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(20))
                    .set_body_json(json!({
                        "id": "dtn_cold_seed_01",
                        "state": "started",
                        "cpu": 4.0,
                        "memory": 16.0,
                        "gpu": 2,
                        "gpuType": ["H100"]
                    })),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_cold_seed_01/process/execute"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(30))
                    .set_body_json(json!({
                        "exitCode": 0,
                        "result": "ok\n"
                    })),
            )
            .mount(&server)
            .await;

        let provider = Arc::new(daytona_for(&server.uri()));
        let spec = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 2));
        provider.seed_known_sandbox("dtn_cold_seed_01", WorkloadMode::Command, &spec);
        // Seed 500ms of prior unsettled GPU runtime (`2x H100` -> `1.0` GPU-seconds).
        provider.seed_gpu_runtime_state(
            "dtn_cold_seed_01",
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: Some(unix_now_us().saturating_sub(500_000)),
                settled_runtime_us: 0,
                unbilled_carry_us: 0,
                ttl_secs: None,
                active: true,
                destroyed: false,
                generation: 0,
                cpu_memory_confirmed: true,
            },
        );

        let started = Instant::now();
        let p1 = Arc::clone(&provider);
        let p2 = Arc::clone(&provider);
        let exec_req = ExecRequest::new(["echo", "ok"]);
        let (st_res, ex_res) = tokio::join!(
            p1.status("dtn_cold_seed_01"),
            p2.exec("dtn_cold_seed_01", &exec_req)
        );
        let wall_secs = started.elapsed().as_secs_f64();
        let st_gpu = st_res.unwrap().receipt.resources.gpu_seconds.unwrap();
        let ex_gpu = ex_res.unwrap().receipt.resources.gpu_seconds.unwrap();
        let total_gpu = st_gpu + ex_gpu;
        // Total across both concurrent cold callers must preserve the 1.0 GPU-s seeded runtime
        // plus ~2 * wall_secs without dropping or double-charging the 1.0 GPU-s carry.
        assert!(
            total_gpu >= 1.0,
            "expected seeded 1.0 GPU-s preserved across concurrent cold recovery, got {total_gpu}"
        );
        assert!(
            total_gpu <= 1.0 + (2.0 * wall_secs) + 0.08,
            "expected seeded 1.0 GPU-s settled at most once, got {total_gpu} (wall={wall_secs})"
        );
    }

    #[tokio::test]
    async fn daytona_failed_exec_and_file_io_do_not_reopen_paused_billing_cursor() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_paused_err_01",
                "state": "stopped",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_paused_err_01/process/execute"))
            .respond_with(ResponseTemplate::new(502).set_body_string("sandbox stopped"))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_paused_err_01/files/upload"))
            .respond_with(ResponseTemplate::new(500).set_body_string("sandbox stopped"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_paused_err_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_paused_err_01",
                "state": "stopped",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 2));
        provider
            .create(&req)
            .await
            .expect("create stopped 2x H100 sandbox");

        // Failing `exec` (502) and `write_file` (500) on a paused sandbox must emit 0.0 GPU-s
        // and MUST NOT reopen `active_since`!
        let exec_err = provider
            .exec("dtn_paused_err_01", &ExecRequest::new(["nvidia-smi"]))
            .await
            .expect_err("502 exec on stopped sandbox");
        assert_eq!(exec_err.receipt().unwrap().resources.gpu_seconds, Some(0.0));

        let write_err = provider
            .write_file(
                "dtn_paused_err_01",
                &FileWriteRequest {
                    path: "/workspace/a.txt".to_string(),
                    contents: b"x".to_vec(),
                },
            )
            .await
            .expect_err("500 write_file on stopped sandbox");
        assert_eq!(
            write_err.receipt().unwrap().resources.gpu_seconds,
            Some(0.0)
        );

        // Wait 80ms; if failed requests reopened the cursor, `status` would charge ~0.16 GPU-s!
        tokio::time::sleep(Duration::from_millis(80)).await;
        let st = provider.status("dtn_paused_err_01").await.unwrap();
        assert_eq!(st.data.state, SandboxState::Stopped);
        assert_eq!(st.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(st.receipt.resources.vcpu_seconds, 0.0);
    }

    #[tokio::test]
    async fn daytona_stateless_reattachment_preserves_confirmed_cpu_memory_on_subsequent_tier_upgrade(
    ) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_cpu_upgrade_01",
                "state": "started",
                "cpu": 2.0,
                "memory": 4.0,
                "gpu": 1,
                "gpuType": ["T4"]
            })))
            .mount(&server)
            .await;
        // Upstream resizes from `2 vCPU / 4 GiB` -> `8 vCPU / 16 GiB` before fresh-process status/exec.
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cpu_upgrade_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_cpu_upgrade_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 16.0,
                "gpu": 1,
                "gpuType": ["T4"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_cpu_upgrade_01/process/execute"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exitCode": 0,
                "result": "ok\n"
            })))
            .mount(&server)
            .await;

        let p_create = daytona_for(&server.uri());
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(2.0, 4_096).with_gpu(GpuSpec::new("T4", 1));
        let created = p_create.create(&req).await.expect("create 2 vCPU / 4 GiB");
        assert_eq!(created.receipt.resources.vcpu, 2.0);
        assert_eq!(created.receipt.resources.memory_mb, 4_096);
        let snap = p_create
            .current_gpu_runtime_state("dtn_cpu_upgrade_01")
            .expect("runtime snapshot");
        assert!(snap.cpu_memory_confirmed);

        // Simulate 500ms of unbilled runtime on `2 vCPU / 4 GiB` before reattaching in a fresh process.
        let seeded_snap = GpuRuntimeStateSnapshot {
            created_at_epoch_us: Some(unix_now_us().saturating_sub(500_000)),
            settled_runtime_us: 0,
            ..snap
        };
        let p_reattach = daytona_for(&server.uri());
        p_reattach.seed_known_sandbox(
            "dtn_cpu_upgrade_01",
            WorkloadMode::Command,
            &ResourceSpec::new(2.0, 4_096).with_gpu(GpuSpec::new("T4", 1)),
        );
        p_reattach.seed_gpu_runtime_state("dtn_cpu_upgrade_01", seeded_snap);

        // `status` observes `8 vCPU / 16 GiB`, but MUST settle the preceding ~500ms at `2 vCPU / 4 GiB`
        // (`~1.0` vcpu-seconds, NOT `~4.0` vcpu-seconds!) while reporting `8 vCPU / 16 GiB` in `data.resources`.
        let st = p_reattach.status("dtn_cpu_upgrade_01").await.unwrap();
        assert_eq!(st.data.resources.as_ref().unwrap().vcpu, 8.0);
        assert_eq!(st.receipt.resources.vcpu, 2.0);
        assert_eq!(st.receipt.resources.memory_mb, 4_096);
        assert!(
            (0.95..=1.25).contains(&st.receipt.resources.vcpu_seconds),
            "expected ~1.0 vcpu-seconds (2 vCPU * 0.5s), got {}",
            st.receipt.resources.vcpu_seconds
        );
    }

    #[tokio::test]
    async fn stale_status_response_and_stopped_recovery_4xx_never_reopen_paused_billing_cursor() {
        let server = MockServer::start().await;
        let get_entered = Arc::new(tokio::sync::Notify::new());
        let get_entered_hook = Arc::clone(&get_entered);

        // Part 1: In-process `status` observes `"started"` (delayed 120ms) while concurrent `drain`
        // stops the Worker sandbox; completing `status` must NOT reopen the paused cursor!
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_stale_status_01",
                "state": "started",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_stale_status_01"))
            .respond_with(move |_req: &wiremock::Request| {
                get_entered_hook.notify_waiters();
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(120))
                    .set_body_json(json!({
                        "id": "dtn_stale_status_01",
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
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_stale_status_01"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/sandbox/dtn_stale_status_01/stop"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_stale_status_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let provider = Arc::new(daytona_for(&server.uri()));
        let mut worker_req = CreateSandboxRequest::worker(
            "nvidia/cuda:12.6.0-base-ubuntu24.04",
            vec!["sleep".to_string(), "300".to_string()],
        );
        worker_req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 2));
        provider
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker");
        tokio::time::sleep(Duration::from_millis(25)).await;

        let notified = get_entered.notified();
        let p_status = Arc::clone(&provider);
        let status_fut = tokio::spawn(async move { p_status.status("dtn_stale_status_01").await });
        notified.await;

        provider
            .drain("dtn_stale_status_01")
            .await
            .expect("drain worker while status GET is in flight");
        let st_env = status_fut.await.unwrap().expect("stale status finishes");
        assert_eq!(st_env.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(st_env.receipt.resources.vcpu_seconds, 0.0);
        assert!(
            !provider
                .current_gpu_runtime_state("dtn_stale_status_01")
                .unwrap()
                .active,
            "stale in-flight Running status must not reopen drained Daytona cursor"
        );

        tokio::time::sleep(Duration::from_millis(60)).await;
        let del_env = provider
            .destroy("dtn_stale_status_01")
            .await
            .expect("destroy drained worker");
        assert_eq!(del_env.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(del_env.receipt.resources.vcpu_seconds, 0.0);

        // Part 2: Stateless recovery observes `Stopped` (queuing 300ms of prior runtime) followed by
        // toolbox HTTP 400; prior usage MUST settle into the failure receipt and exported snapshot
        // MUST persist `active: false` so subsequent invocations do not bill stopped wall-clock time!
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_stopped_4xx_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_stopped_4xx_01",
                "state": "stopped",
                "cpu": 4.0,
                "memory": 16.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_stopped_4xx_01"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_stopped_4xx_01/process/execute"))
            .respond_with(ResponseTemplate::new(400).set_body_string("sandbox is stopped"))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_stopped_4xx_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        let spec = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 2));
        let p_cold = daytona_for(&server.uri());
        p_cold.seed_known_sandbox("dtn_stopped_4xx_01", WorkloadMode::Command, &spec);
        p_cold.seed_gpu_runtime_state(
            "dtn_stopped_4xx_01",
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: Some(unix_now_us().saturating_sub(300_000)),
                settled_runtime_us: 0,
                unbilled_carry_us: 0,
                ttl_secs: None,
                active: true,
                destroyed: false,
                generation: 0,
                cpu_memory_confirmed: true,
            },
        );

        let err = p_cold
            .exec(
                "dtn_stopped_4xx_01",
                &ExecRequest::new(vec!["echo".to_string(), "hi".to_string()]),
            )
            .await
            .expect_err("toolbox 400 on stopped sandbox");
        let fail_rcpt = err.receipt().expect("attached failure receipt");
        assert!(
            fail_rcpt.resources.gpu_seconds.unwrap() >= 0.55,
            "300ms of 2x H100 prior active usage must settle on 4xx failure receipt, got {:?}",
            fail_rcpt.resources.gpu_seconds
        );

        let exported_snap = p_cold
            .current_gpu_runtime_state("dtn_stopped_4xx_01")
            .expect("exported snapshot");
        assert!(
            !exported_snap.active,
            "stopped Daytona sandbox must never export active=true after 4xx failure"
        );

        // Sleep 80ms and reattach in a brand-new DaytonaProvider: `destroy` must bill 0.0!
        tokio::time::sleep(Duration::from_millis(80)).await;
        let p_next = daytona_for(&server.uri());
        p_next.seed_known_sandbox("dtn_stopped_4xx_01", WorkloadMode::Command, &spec);
        p_next.seed_gpu_runtime_state("dtn_stopped_4xx_01", exported_snap);
        let next_del = p_next.destroy("dtn_stopped_4xx_01").await.unwrap();
        assert_eq!(next_del.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(next_del.receipt.resources.vcpu_seconds, 0.0);
    }

    #[tokio::test]
    async fn daytona_unconfirmed_gpu_mismatch_cleanup_retains_cleanup_only_session_and_reaper() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let server = MockServer::start().await;
        let delete_calls_1 = Arc::new(AtomicUsize::new(0));
        let toolbox_hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_orphan_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 1,
                "gpuType": ["H100"]
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        let del_counter_1 = Arc::clone(&delete_calls_1);
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_orphan_01"))
            .respond_with(move |_req: &WireRequest| {
                let n = del_counter_1.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 3 {
                    ResponseTemplate::new(503).set_body_string("daytona delete unavailable")
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({}))
                }
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_orphan_01"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let tbx_counter = Arc::clone(&toolbox_hits);
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_orphan_01/process/execute"))
            .respond_with(move |_req: &WireRequest| {
                tbx_counter.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({ "exitCode": 0, "result": "bad" }))
            })
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 2));

        let create_err = provider.create(&req).await.unwrap_err();
        assert_eq!(
            create_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            delete_calls_1.load(Ordering::SeqCst),
            3,
            "create cleanup must retry transient 503s before retaining cleanup_only session"
        );
        assert_eq!(
            create_err.receipt().unwrap().sandbox_id.as_deref(),
            Some("dtn_orphan_01")
        );
        let create_gpu_secs = create_err.receipt().unwrap().resources.gpu_seconds.unwrap();
        assert!(
            create_gpu_secs >= 0.14,
            "create failure receipt meters [started, cleanup_done_at], got {create_gpu_secs}"
        );
        assert_eq!(provider.active_session_count(), 0);

        // Cleanup-only session MUST block exec / write_file / read_file with SandboxNotFound.
        let exec_err = provider
            .exec("dtn_orphan_01", &ExecRequest::new(["echo", "nope"]))
            .await
            .unwrap_err();
        assert!(matches!(
            exec_err.config_error,
            Some(ConfigErrorKind::SandboxNotFound { .. })
        ));
        assert_eq!(toolbox_hits.load(Ordering::SeqCst), 0);

        tokio::time::sleep(Duration::from_millis(30)).await;
        let destroyed = provider
            .destroy("dtn_orphan_01")
            .await
            .expect("explicit destroy tears down retained cleanup_only orphan");
        assert_eq!(delete_calls_1.load(Ordering::SeqCst), 4);
        assert_eq!(destroyed.receipt.resources.gpu_count, Some(1));
        assert_eq!(
            destroyed.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        let destroy_gpu_secs = destroyed.receipt.resources.gpu_seconds.unwrap_or(0.0);
        assert!(
            (0.025..0.14).contains(&destroy_gpu_secs),
            "destroy meters non-overlapping [cleanup_done_at, destroy_done_at], got {destroy_gpu_secs}"
        );

        // Part 2: Background reaper automatically deletes orphaned GPU sandbox when caller never retries immediately.
        let reaped = Arc::new(AtomicBool::new(false));
        let delete_calls_2 = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_orphan_reaper_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 1,
                "gpuType": ["H100"]
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        let del_counter_2 = Arc::clone(&delete_calls_2);
        let reaped_flag = Arc::clone(&reaped);
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_orphan_reaper_01"))
            .respond_with(move |_req: &WireRequest| {
                let n = del_counter_2.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 3 {
                    ResponseTemplate::new(503)
                } else {
                    reaped_flag.store(true, Ordering::SeqCst);
                    ResponseTemplate::new(200).set_body_json(json!({}))
                }
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_orphan_reaper_01"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let err2 = provider.create(&req).await.unwrap_err();
        assert_eq!(err2.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert!(!reaped.load(Ordering::SeqCst));

        tokio::time::sleep(Duration::from_millis(620)).await;
        assert!(
            reaped.load(Ordering::SeqCst),
            "background reaper must delete unconfirmed Daytona GPU orphan"
        );
        let snap_after_reap = provider
            .current_gpu_runtime_state("dtn_orphan_reaper_01")
            .unwrap();
        assert!(
            !snap_after_reap.active,
            "background reaper must pause billing cursor once upstream deletion is confirmed"
        );

        let late_del = provider
            .destroy("dtn_orphan_reaper_01")
            .await
            .expect("late destroy settles pre-reaper carry cleanly");
        assert!(late_del.receipt.resources.gpu_seconds.unwrap_or(0.0) > 0.0);
        assert!(
            provider
                .current_gpu_runtime_state("dtn_orphan_reaper_01")
                .unwrap()
                .destroyed
        );
    }

    #[tokio::test]
    async fn daytona_stopped_state_never_confirms_cleanup_or_destroy_until_deleted_or_404() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let server = MockServer::start().await;
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let get_state = Arc::new(Mutex::new("stopped"));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_stopped_not_deleted_01",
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
            .and(path("/api/sandbox/dtn_stopped_not_deleted_01"))
            .respond_with(move |_req: &WireRequest| {
                del_counter.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({}))
            })
            .mount(&server)
            .await;

        let state_ref = Arc::clone(&get_state);
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_stopped_not_deleted_01"))
            .respond_with(move |_req: &WireRequest| {
                let st = *state_ref.lock().unwrap();
                if st == "404" {
                    ResponseTemplate::new(404)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_stopped_not_deleted_01",
                        "state": st
                    }))
                }
            })
            .mount(&server)
            .await;

        let provider = daytona_for(&server.uri());
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 2));

        // 1. Create mismatch (`1x H100` vs `2x H100` requested) while `GET` reports `"stopped"`:
        //    must NOT treat `"stopped"` as confirmed deletion! Must retain `cleanup_only` handle
        //    and keep retrying deletion while pausing compute/GPU accrual (`active == false`).
        let create_err = provider.create(&req).await.unwrap_err();
        assert_eq!(
            create_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            delete_calls.load(Ordering::SeqCst),
            3,
            "inline cleanup must retry all 3 attempts when GET remains stopped"
        );
        assert!(
            snapshot_daytona_cleanup_ids()
                .iter()
                .any(|s| s == "dtn_stopped_not_deleted_01"),
            "stopped Daytona sandbox still retains persistent disk and must stay tracked for cleanup"
        );
        let snap = provider
            .current_gpu_runtime_state("dtn_stopped_not_deleted_01")
            .expect("retained cleanup_only snapshot");
        assert!(
            !snap.active,
            "compute/GPU accrual must pause once stopped is observed"
        );

        // 2. Explicit `destroy()` while still `"stopped"` must ALSO reject premature confirmation,
        //    returning `ProvisionTimeout` and preserving the session handle!
        let destroy_stopped_err = provider
            .destroy("dtn_stopped_not_deleted_01")
            .await
            .expect_err("stopped state must not confirm destroy");
        assert_eq!(
            destroy_stopped_err.failure_code(),
            FailureCode::ProvisionTimeout
        );
        assert!(provider.session("dtn_stopped_not_deleted_01").is_some());

        // 3. Background reaper continues retrying while stopped and confirms once state becomes `"deleted"`.
        *get_state.lock().unwrap() = "deleted";
        tokio::time::sleep(Duration::from_millis(620)).await;
        assert!(
            !snapshot_daytona_cleanup_ids()
                .iter()
                .any(|s| s == "dtn_stopped_not_deleted_01"),
            "reaper removes cleanup ID once explicit deleted state is confirmed"
        );

        // Explicit `destroy()` now succeeds and seals the destroyed tombstone with 0 extra GPU-seconds.
        let final_del = provider
            .destroy("dtn_stopped_not_deleted_01")
            .await
            .expect("destroy succeeds once deleted");
        assert_eq!(final_del.receipt.resources.gpu_seconds, Some(0.0));
        assert!(provider.session("dtn_stopped_not_deleted_01").is_none());

        // 4. Multi-poll `destroy` where poll #1 returns `"stopped"` immediately and poll #2 returns
        //    `"deleted"` after an 80ms storage-deletion delay MUST cap GPU/CPU billing at poll #1!
        let slow_del_srv = MockServer::start().await;
        let poll_seq = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_stop_then_del_01",
                "state": "started",
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .mount(&slow_del_srv)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_stop_then_del_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&slow_del_srv)
            .await;
        let seq_ref = Arc::clone(&poll_seq);
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_stop_then_del_01"))
            .respond_with(move |_req: &WireRequest| {
                let n = seq_ref.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_stop_then_del_01",
                        "state": "stopped"
                    }))
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_json(json!({
                            "id": "dtn_stop_then_del_01",
                            "state": "deleted"
                        }))
                }
            })
            .mount(&slow_del_srv)
            .await;

        let p_slow = daytona_for(&slow_del_srv.uri());
        p_slow
            .create(&req)
            .await
            .expect("create 2x H100 for stop->deleted poll test");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let del_out = p_slow
            .destroy("dtn_stop_then_del_01")
            .await
            .expect("destroy succeeds on second poll");
        let del_gpu_s = del_out.receipt.resources.gpu_seconds.unwrap();
        assert!(
            del_gpu_s < 0.12,
            "destroy polling stopped then 90ms delayed deleted must pause at stopped (~0.04 GPU-s, NOT >=0.22 GPU-s), got {del_gpu_s}"
        );
    }

    #[tokio::test]
    async fn daytona_cleanup_capacity_never_evicts_unconfirmed_orphans_and_rejects_new_creates_until_reaped(
    ) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use wiremock::matchers::{bearer_token, method, path, path_regex};
        use wiremock::Request as WireRequest;

        let srv = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let allow_del = Arc::new(AtomicBool::new(false));
        let deleted_ids = Arc::new(Mutex::new(Vec::<String>::new()));

        let seq_hook = Arc::clone(&create_seq);
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(move |_req: &WireRequest| {
                let n = seq_hook.fetch_add(1, Ordering::SeqCst) + 1;
                // Under-provisioned 1x H100 vs requested 2x H100 triggers create-time cleanup!
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": format!("dtn_cap_orphan_{n}"),
                    "state": "started",
                    "cpu": 4.0,
                    "memory": 16.0,
                    "gpu": 1,
                    "gpuType": ["H100"]
                }))
            })
            .mount(&srv)
            .await;

        let allow_del_hook = Arc::clone(&allow_del);
        let del_ids_hook = Arc::clone(&deleted_ids);
        Mock::given(method("DELETE"))
            .and(path_regex(r"^/api/sandbox/dtn_cap_orphan_[0-9]+$"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(move |req: &WireRequest| {
                if allow_del_hook.load(Ordering::SeqCst) {
                    let id = req.url.path().rsplit('/').next().unwrap().to_string();
                    del_ids_hook.lock().unwrap().push(id);
                    ResponseTemplate::new(200).set_body_json(json!({}))
                } else {
                    ResponseTemplate::new(503).set_body_string("delete unavailable")
                }
            })
            .mount(&srv)
            .await;

        let allow_get_hook = Arc::clone(&allow_del);
        Mock::given(method("GET"))
            .and(path_regex(r"^/api/sandbox/dtn_cap_orphan_[0-9]+$"))
            .and(bearer_token(TEST_DAYTONA_KEY))
            .respond_with(move |_req: &WireRequest| {
                if allow_get_hook.load(Ordering::SeqCst) {
                    ResponseTemplate::new(404)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "state": "started"
                    }))
                }
            })
            .mount(&srv)
            .await;

        let provider = daytona_for(&srv.uri())
            .with_teardown_poll_policy(1, Duration::from_millis(2))
            .with_max_cleanup_sessions(2);

        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 2));

        // Fill capacity (`2` unconfirmed cleanup sessions: `dtn_cap_orphan_1` and `dtn_cap_orphan_2`).
        let e1 = provider.create(&req).await.unwrap_err();
        let e2 = provider.create(&req).await.unwrap_err();
        assert_eq!(e1.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(e2.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(create_seq.load(Ordering::SeqCst), 2);
        assert!(provider
            .current_sandbox_resources("dtn_cap_orphan_1")
            .is_some());
        assert!(provider
            .current_sandbox_resources("dtn_cap_orphan_2")
            .is_some());

        // 3rd `create` while capacity is exhausted MUST fail closed BEFORE allocating a 3rd
        // upstream sandbox (`create_seq` stays `2`) and MUST NOT evict `dtn_cap_orphan_1`!
        let e3 = provider.create(&req).await.unwrap_err();
        assert_eq!(e3.failure_code(), FailureCode::QuotaExceeded);
        assert_eq!(
            create_seq.load(Ordering::SeqCst),
            2,
            "exhausted unconfirmed cleanup capacity must block upstream POST /sandbox"
        );
        assert!(
            provider
                .current_sandbox_resources("dtn_cap_orphan_1")
                .is_some(),
            "unconfirmed cleanup session #1 must never be evicted"
        );

        // Once upstream DELETE succeeds, explicit `destroy` (or background reaper) confirms cleanup
        // and frees capacity for subsequent `create` calls!
        allow_del.store(true, Ordering::SeqCst);
        provider
            .destroy("dtn_cap_orphan_1")
            .await
            .expect("destroy orphan #1");
        assert!(deleted_ids
            .lock()
            .unwrap()
            .iter()
            .any(|id| id == "dtn_cap_orphan_1"));

        let _ = provider.create(&req).await;
        assert_eq!(
            create_seq.load(Ordering::SeqCst),
            3,
            "capacity reopens once an unconfirmed cleanup entry is confirmed deleted"
        );

        // Verify inactive snapshot preserves frozen `unbilled_carry_us` across stateless CLI
        // rehydration AND background sink durably receives completed-cleanup settlement before pruning!
        let inactive_snap = GpuRuntimeStateSnapshot {
            created_at_epoch_us: None,
            settled_runtime_us: 150_000,
            unbilled_carry_us: 500_000,
            ttl_secs: None,
            active: false,
            destroyed: false,
            generation: 1,
            cpu_memory_confirmed: true,
        };
        let fresh_provider =
            daytona_for(&srv.uri()).with_teardown_poll_policy(1, Duration::from_millis(2));
        fresh_provider.seed_known_sandbox(
            "dtn_cap_orphan_99",
            WorkloadMode::Command,
            &ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("H100", 1)),
        );
        fresh_provider.seed_gpu_runtime_state("dtn_cap_orphan_99", inactive_snap);
        let rehydrated_del = fresh_provider
            .destroy("dtn_cap_orphan_99")
            .await
            .expect("destroy rehydrated inactive carry");
        assert!(
            (rehydrated_del.receipt.resources.gpu_seconds.unwrap() - 0.5).abs() < 0.01,
            "rehydrated inactive carry (500,000 us on 1x H100) must settle ~0.5 GPU-s, got {:?}",
            rehydrated_del.receipt.resources.gpu_seconds
        );
    }
}
