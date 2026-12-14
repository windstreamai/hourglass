//! Fly Machines Firecracker microVM provider adapter (`https://api.machines.dev/v1`).
//!
//! Supports both imperative `Command` mode (`InPath` telemetry vantage) and long-lived outbound
//! `Worker` mode (`OutOfBand` telemetry vantage) with `BillingModel::Uptime` resource accounting
//! and strict upstream error scrubbing so Fly `config.env` values and control-plane tokens never
//! leak into [`HourglassError`] or [`Receipt`].

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use reqwest::{Client, Method, Response};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::adapters::common::{
    build_provider_receipt, is_valid_sandbox_id, resolve_provider_gpu_allocation_with_ceiling,
    unix_now_us,
};
use crate::config::{FlyProviderConfig, PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{
    CredentialSource, GpuRuntimeStateSnapshot, ProviderCredentials, ReceiptSink,
    RequestAuthContext, SandboxProvider,
};
use crate::types::{
    canonicalize_gpu_model, known_gpu_model_vram_gb, resolve_requested_gpu, BillingModel,
    CapabilityDescriptor, CreateSandboxRequest, EgressCapability, ExecOutput, ExecRequest,
    FileReadResponse, FileWriteRequest, GpuSpec, IsolationTier, OsEnvironment, OutcomeEnvelope,
    Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptTimings, ResourceSpec,
    SandboxHandle, SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for the Fly Machines adapter.
pub const PROVIDER_ID: &str = "fly";

/// Default Fly Machines REST API v1 base URL.
pub const DEFAULT_FLY_API_BASE_URL: &str = "https://api.machines.dev/v1";

/// Default Fly placement region when none is configured.
pub const DEFAULT_FLY_REGION: &str = "sjc";

/// Default Fly organization slug used when creating ephemeral per-sandbox apps.
pub const DEFAULT_FLY_ORG_SLUG: &str = "personal";

const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DRAIN_GRACE_SECS: u64 = 15;
const MAX_SCRUB_CLASSIFY_BYTES: usize = 512;
const MAX_CLEANUP_ONLY_SESSIONS: usize = 1024;
const MAX_FLY_TARGET_CACHE: usize = 4096;
const CREATE_CLEANUP_INLINE_ATTEMPTS: usize = 3;
const CREATE_CLEANUP_INLINE_BACKOFF_MS: u64 = 50;
const CREATE_CLEANUP_BG_ATTEMPTS: usize = 6;
const CREATE_CLEANUP_BG_BACKOFF_MS: u64 = 500;

/// Non-secret Fly Machine target metadata persisted across stateless CLI invocations so both
/// active sandboxes and unconfirmed create-time cleanup orphans can be addressed and torn down
/// after the originating CLI process exits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyPersistedTarget {
    pub app_name: String,
    pub ephemeral_app: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

#[derive(Debug, Clone)]
struct FlyHydrationMeta {
    target: FlyPersistedTarget,
    drain_grace_secs: Option<u64>,
    cleanup_only: bool,
}

fn fly_persisted_targets() -> &'static Mutex<BTreeMap<String, FlyPersistedTarget>> {
    static MAP: OnceLock<Mutex<BTreeMap<String, FlyPersistedTarget>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn fly_hydration_targets() -> &'static Mutex<BTreeMap<String, FlyHydrationMeta>> {
    static MAP: OnceLock<Mutex<BTreeMap<String, FlyHydrationMeta>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn record_fly_persisted_target(sandbox_id: &str, target: FlyPersistedTarget) {
    let mut guard = fly_persisted_targets()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_FLY_TARGET_CACHE && !guard.contains_key(sandbox_id) {
        if let Some(evict) = guard.keys().next().cloned() {
            guard.remove(&evict);
        }
    }
    guard.insert(sandbox_id.to_string(), target);
}

/// Returns the non-secret [`FlyPersistedTarget`] recorded for `sandbox_id` in this process, if any.
pub fn lookup_fly_persisted_target(sandbox_id: &str) -> Option<FlyPersistedTarget> {
    fly_persisted_targets()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(sandbox_id)
        .cloned()
}

/// Returns all non-secret `(sandbox_id, FlyPersistedTarget)` entries recorded in this process.
pub fn snapshot_fly_persisted_targets() -> Vec<(String, FlyPersistedTarget)> {
    fly_persisted_targets()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Stages non-secret [`FlyPersistedTarget`] metadata for `sandbox_id` prior to calling
/// [`SandboxProvider::seed_known_sandbox`] when rehydrating stateless CLI state across processes.
pub fn stage_fly_hydration_target(
    sandbox_id: &str,
    target: FlyPersistedTarget,
    drain_grace_secs: Option<u64>,
    cleanup_only: bool,
) {
    let mut guard = fly_hydration_targets()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_FLY_TARGET_CACHE && !guard.contains_key(sandbox_id) {
        if let Some(evict) = guard.keys().next().cloned() {
            guard.remove(&evict);
        }
    }
    guard.insert(
        sandbox_id.to_string(),
        FlyHydrationMeta {
            target,
            drain_grace_secs,
            cleanup_only,
        },
    );
}

fn derive_fly_short_suffix(sandbox_id: &str) -> String {
    sandbox_id
        .strip_prefix("sbx_")
        .unwrap_or(sandbox_id)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Fly Machine vCPU class (`"shared"` vs `"performance"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlyCpuKind {
    #[default]
    Shared,
    Performance,
}

impl FlyCpuKind {
    /// Wire value expected by Fly Machines `config.guest.cpu_kind`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Performance => "performance",
        }
    }
}

/// Normalized Fly Machine guest hardware configuration (`config.guest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyGuestSpec {
    pub cpu_kind: String,
    pub cpus: u32,
    pub memory_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_kind: Option<String>,
}

fn canonical_to_fly_gpu_kind(model: &str) -> Option<&'static str> {
    match canonicalize_gpu_model(model).as_str() {
        "A10G" => Some("a10"),
        "L40S" => Some("l40s"),
        "A100-40GB" => Some("a100-pcie-40gb"),
        "A100-80GB" => Some("a100-sxm4-80gb"),
        _ => None,
    }
}

fn fly_gpu_kind_to_canonical(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "a10" | "a10g" => Some("A10G"),
        "l40s" => Some("L40S"),
        "a100-pcie-40gb" | "a100-40gb" => Some("A100-40GB"),
        "a100-sxm4-80gb" | "a100-80gb" => Some("A100-80GB"),
        _ => None,
    }
}

/// Normalizes a generic [`ResourceSpec`] to valid Fly Machines Firecracker guest dimensions.
///
/// - Shared vCPUs support `{1, 2, 4, 8}` with memory in `256 MiB` increments (`>= 256 MiB`).
/// - Performance vCPUs support `{1, 2, 4, 8, 16}` with memory in `1024 MiB` increments (`>= 1024 MiB`).
/// - Requests above `8` vCPUs or carrying a GPU automatically promote to `performance` class.
pub fn normalize_fly_guest(spec: &ResourceSpec, preferred_kind: FlyCpuKind) -> FlyGuestSpec {
    let raw_cpus = if spec.vcpu.is_finite() && spec.vcpu > 0.0 {
        spec.vcpu.ceil() as u32
    } else {
        1
    };

    let has_gpu = spec.gpu.as_ref().is_some_and(|g| g.count > 0);
    let effective_kind = if raw_cpus > 8 || has_gpu {
        FlyCpuKind::Performance
    } else {
        preferred_kind
    };

    let cpus = match raw_cpus {
        0 | 1 => 1,
        2 => 2,
        3 | 4 => 4,
        5..=8 => 8,
        _ => 16,
    };

    let memory_mb = match effective_kind {
        FlyCpuKind::Shared => {
            let min_mb = 256_u64;
            let max_mb = (cpus as u64) * 2048;
            let clamped = spec.memory_mb.max(min_mb);
            let rounded = clamped.div_ceil(256) * 256;
            rounded.min(max_mb).max(min_mb)
        }
        FlyCpuKind::Performance => {
            let min_mb = ((cpus as u64) * 1024).max(1024);
            let max_mb = (cpus as u64) * 8192;
            let clamped = spec.memory_mb.max(min_mb);
            let rounded = clamped.div_ceil(1024) * 1024;
            rounded.min(max_mb).max(min_mb)
        }
    };

    let (gpus, gpu_kind) = match &spec.gpu {
        Some(gpu) if gpu.count > 0 => (
            Some(gpu.count),
            gpu.model
                .as_deref()
                .and_then(canonical_to_fly_gpu_kind)
                .map(str::to_string),
        ),
        _ => (None, None),
    };

    FlyGuestSpec {
        cpu_kind: effective_kind.as_str().to_string(),
        cpus,
        memory_mb,
        gpus,
        gpu_kind,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlyDrainState {
    None,
    Ambiguous,
    Confirmed,
    /// A `Confirmed` drain already reached `Stopped`/`Failed`; repeated status polls while stopped
    /// continue treating exit `143`/`137` (non-OOM) as clean drain termination, while a subsequent
    /// `Running`/`Pending` restart clears drain state back to `None`.
    CompletedStop,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct FlyEventIdentity {
    id: Option<String>,
    timestamp: Option<i64>,
}

impl FlyEventIdentity {
    fn from_wire(ev: &FlyMachineEventWire) -> Self {
        Self {
            id: ev
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            timestamp: ev.timestamp,
        }
    }

    fn is_identifiable(&self) -> bool {
        self.id.is_some() || self.timestamp.is_some()
    }

    fn is_strictly_newer_or_distinct(&self, baseline: &Self) -> bool {
        if let (Some(cur_ts), Some(base_ts)) = (self.timestamp, baseline.timestamp) {
            if cur_ts != base_ts {
                return cur_ts > base_ts;
            }
        }
        if let (Some(cur_id), Some(base_id)) = (&self.id, &baseline.id) {
            return cur_id != base_id;
        }
        false
    }
}

#[derive(Debug, Clone)]
struct FlySandboxSession {
    app_name: String,
    ephemeral_app: bool,
    machine_id: String,
    mode: WorkloadMode,
    resources: ResourceSpec,
    drain_grace_secs: u64,
    draining: FlyDrainState,
    pre_drain_state: FlyDrainState,
    in_flight_drains: usize,
    observed_exit_count: usize,
    drain_exit_baseline: usize,
    observed_run_start: Option<FlyEventIdentity>,
    observed_latest_exit: Option<FlyEventIdentity>,
    drained_run_start: Option<FlyEventIdentity>,
    pre_drain_exit: Option<FlyEventIdentity>,
    created_at: Instant,
    last_billed_at: Instant,
    settled_runtime_us: u64,
    unbilled_carry_ms: u64,
    pending_cleanup_settlement: Option<(Receipt, u64)>,
    generation: u64,
    cleanup_only: bool,
    cleanup_nonce: Option<u128>,
    runtime_stopped_at: Option<Instant>,
    reaper_confirmed: bool,
    reaper_done: Arc<AtomicBool>,
}

impl FlySandboxSession {
    fn pending_cleanup_carry_us(&self) -> u64 {
        self.pending_cleanup_settlement
            .as_ref()
            .map(|(_, u)| *u)
            .unwrap_or(0)
    }

    fn unsettled_stopped_ms(&self) -> u64 {
        let post_bill = match self.runtime_stopped_at {
            Some(stopped_at) if stopped_at > self.last_billed_at => {
                elapsed_ms_at_least_one(self.last_billed_at, stopped_at)
            }
            _ => 0,
        };
        self.unbilled_carry_ms.saturating_add(post_bill)
    }

    fn has_unsettled_runtime(&self) -> bool {
        self.runtime_stopped_at.is_none()
            || self.unsettled_stopped_ms() > 0
            || self.pending_cleanup_settlement.is_some()
    }

    fn prepare_or_get_cleanup_receipt(
        &mut self,
        sandbox_id: &str,
        catalog: Option<&PricingCatalog>,
        now: Instant,
    ) -> Option<Receipt> {
        if let Some((ref rcpt, _)) = self.pending_cleanup_settlement {
            return Some(rcpt.clone());
        }
        if self.unsettled_stopped_ms() == 0 {
            return None;
        }
        let settled_ms = self.settle_without_reopen(now);
        if settled_ms == 0 {
            return None;
        }
        let rcpt = build_provider_receipt(
            PROVIDER_ID,
            BillingModel::Uptime,
            catalog,
            Some(sandbox_id.to_string()),
            self.mode,
            SandboxOperation::Destroy,
            false,
            &self.resources,
            settled_ms,
            ReceiptTimings::default(),
            ReceiptOutcome::success(),
        );
        self.pending_cleanup_settlement = Some((rcpt.clone(), settled_ms.saturating_mul(1_000)));
        Some(rcpt)
    }

    fn settle_without_reopen(&mut self, now: Instant) -> u64 {
        let carry = std::mem::take(&mut self.unbilled_carry_ms);
        let since_last = match self.runtime_stopped_at {
            Some(stopped_at) if stopped_at <= self.last_billed_at => 0,
            Some(stopped_at) => {
                let d = elapsed_ms_at_least_one(self.last_billed_at, stopped_at);
                self.last_billed_at = stopped_at;
                d
            }
            None => {
                let d = elapsed_ms_at_least_one(self.last_billed_at, now);
                self.last_billed_at = now;
                d
            }
        };
        let delta = carry.saturating_add(since_last);
        self.settled_runtime_us = self
            .settled_runtime_us
            .saturating_add(delta.saturating_mul(1_000));
        delta
    }

    fn settle_active_exec_success(
        &mut self,
        op_started_at: Instant,
        op_generation: u64,
        now: Instant,
    ) -> u64 {
        if op_generation != self.generation {
            if self.runtime_stopped_at.is_some() {
                return self.settle_without_reopen(now);
            }
            let carry = std::mem::take(&mut self.unbilled_carry_ms);
            let since_last = if now <= self.last_billed_at {
                0
            } else {
                let d = elapsed_ms_at_least_one(self.last_billed_at, now);
                self.last_billed_at = now;
                d
            };
            let delta = carry.saturating_add(since_last);
            self.settled_runtime_us = self
                .settled_runtime_us
                .saturating_add(delta.saturating_mul(1_000));
            return delta;
        }
        match self.runtime_stopped_at {
            None => self.settle_without_reopen(now),
            Some(stopped_at) => {
                let carry = std::mem::take(&mut self.unbilled_carry_ms);
                let pre_stop = if stopped_at > self.last_billed_at {
                    elapsed_ms_at_least_one(self.last_billed_at, stopped_at)
                } else {
                    0
                };
                if !self.cleanup_only && !self.reaper_confirmed {
                    let resume_at = op_started_at.max(stopped_at).min(now);
                    let run_ms = elapsed_ms_at_least_one(resume_at, now);
                    let delta = carry.saturating_add(pre_stop).saturating_add(run_ms);
                    self.settled_runtime_us = self
                        .settled_runtime_us
                        .saturating_add(delta.saturating_mul(1_000));
                    self.runtime_stopped_at = None;
                    self.last_billed_at = now;
                    self.generation = self.generation.saturating_add(1);
                    delta
                } else {
                    let delta = carry.saturating_add(pre_stop);
                    self.settled_runtime_us = self
                        .settled_runtime_us
                        .saturating_add(delta.saturating_mul(1_000));
                    self.last_billed_at = self.last_billed_at.max(stopped_at);
                    delta
                }
            }
        }
    }

    fn settle_on_authoritative_status(
        &mut self,
        is_inactive: bool,
        pre_get_generation: u64,
        now: Instant,
    ) -> u64 {
        if pre_get_generation != self.generation {
            return self.settle_without_reopen(now);
        }
        match (self.runtime_stopped_at, is_inactive) {
            (None, false) => self.settle_without_reopen(now),
            (None, true) => {
                let delta = self.settle_without_reopen(now);
                self.runtime_stopped_at = Some(now);
                self.generation = self.generation.saturating_add(1);
                delta
            }
            (Some(_), true) => self.settle_without_reopen(now),
            (Some(stopped_at), false) => {
                let carry = std::mem::take(&mut self.unbilled_carry_ms);
                let pre_stop = if stopped_at > self.last_billed_at {
                    let d = elapsed_ms_at_least_one(self.last_billed_at, stopped_at);
                    self.last_billed_at = stopped_at;
                    d
                } else {
                    0
                };
                let delta = carry.saturating_add(pre_stop);
                self.settled_runtime_us = self
                    .settled_runtime_us
                    .saturating_add(delta.saturating_mul(1_000));
                if !self.cleanup_only && !self.reaper_confirmed {
                    self.runtime_stopped_at = None;
                    self.last_billed_at = now;
                    self.generation = self.generation.saturating_add(1);
                }
                delta
            }
        }
    }
}

struct DrainInFlightGuard<'a> {
    sessions: &'a RwLock<HashMap<String, FlySandboxSession>>,
    sandbox_id: &'a str,
    completed: bool,
}

impl Drop for DrainInFlightGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if let Ok(mut guard) = self.sessions.write() {
            if let Some(entry) = guard.get_mut(self.sandbox_id) {
                entry.in_flight_drains = entry.in_flight_drains.saturating_sub(1);
                if !matches!(
                    entry.draining,
                    FlyDrainState::Confirmed | FlyDrainState::CompletedStop
                ) {
                    entry.draining = FlyDrainState::Ambiguous;
                    entry.pre_drain_state = FlyDrainState::Ambiguous;
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ResolvedFlyTarget {
    api_token: String,
    org_slug: String,
    region: String,
    api_base_url: String,
}

#[derive(Serialize)]
struct CreateFlyAppPayload<'a> {
    app_name: &'a str,
    org_slug: &'a str,
}

#[derive(Serialize)]
struct CreateFlyMachinePayload<'a> {
    name: &'a str,
    region: &'a str,
    config: FlyMachineConfigPayload<'a>,
}

#[derive(Serialize)]
struct FlyMachineConfigPayload<'a> {
    image: &'a str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    init: FlyMachineInitPayload,
    guest: FlyGuestSpec,
    restart: FlyRestartPolicyPayload,
    auto_destroy: bool,
}

#[derive(Serialize)]
struct FlyMachineInitPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    entrypoint: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cmd: Option<Vec<String>>,
}

#[derive(Serialize)]
struct FlyRestartPolicyPayload {
    policy: &'static str,
}

#[derive(Serialize)]
struct FlyExecPayload {
    command: Vec<String>,
    timeout: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin: Option<String>,
}

#[derive(Serialize)]
struct FlyStopPayload {
    signal: &'static str,
    timeout: String,
}

/// Intentionally omits `config.env` (which in Fly's API echoes guest secrets!) so secrets from
/// upstream `200 OK` responses are discarded during JSON deserialization while still parsing
/// optional `config.guest` hardware allocation.
#[derive(Deserialize)]
struct FlyMachineWireResponse {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    config: Option<FlyMachineConfigGuestOnlyWire>,
    #[serde(default)]
    events: Vec<FlyMachineEventWire>,
}

#[derive(Deserialize)]
struct FlyMachineConfigGuestOnlyWire {
    #[serde(default)]
    guest: Option<FlyMachineGuestWire>,
}

#[derive(Deserialize)]
struct FlyMachineGuestWire {
    #[serde(default)]
    cpus: Option<u32>,
    #[serde(default)]
    memory_mb: Option<u64>,
    #[serde(default)]
    gpus: Option<u32>,
    #[serde(default)]
    gpu_kind: Option<String>,
}

#[derive(Deserialize)]
struct FlyMachineEventWire {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "type")]
    event_type: String,
    #[serde(default)]
    timestamp: Option<i64>,
    #[serde(default)]
    request: Option<FlyMachineEventRequestWire>,
}

#[derive(Deserialize)]
struct FlyMachineEventRequestWire {
    #[serde(default)]
    exit_event: Option<FlyMachineExitEventWire>,
}

#[derive(Deserialize)]
struct FlyMachineExitEventWire {
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    oom_killed: Option<bool>,
}

#[derive(Deserialize)]
struct FlyExecWireResponse {
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
    #[serde(default)]
    stdout_b64: Option<String>,
    #[serde(default)]
    stderr_b64: Option<String>,
    #[serde(default)]
    exit_code: i32,
}

/// Fly Machines [`SandboxProvider`] implementation.
pub struct FlyProvider {
    credential_source: Arc<dyn CredentialSource>,
    config: FlyProviderConfig,
    capabilities: CapabilityDescriptor,
    pricing_catalog: Option<PricingCatalog>,
    client: Client,
    cpu_kind: FlyCpuKind,
    wait_timeout_secs: Option<u64>,
    max_resources: Option<ResourceSpec>,
    cleanup_inline_attempts: usize,
    cleanup_inline_backoff_ms: u64,
    cleanup_bg_attempts: usize,
    cleanup_bg_backoff_ms: u64,
    max_cleanup_sessions: usize,
    background_sink: Arc<RwLock<Option<Arc<dyn ReceiptSink>>>>,
    settlement_gate: Arc<tokio::sync::Mutex<()>>,
    sessions: Arc<RwLock<HashMap<String, FlySandboxSession>>>,
    destroyed_sessions: RwLock<HashMap<String, GpuRuntimeStateSnapshot>>,
    cleanup_tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for FlyProvider {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.cleanup_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
    }
}

impl fmt::Debug for FlyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_sessions = self
            .sessions
            .read()
            .map(|g| g.values().filter(|s| !s.cleanup_only).count())
            .unwrap_or(0);
        f.debug_struct("FlyProvider")
            .field("provider_id", &PROVIDER_ID)
            .field("app_name", &self.config.app_name)
            .field("region", &self.config.region)
            .field("org_slug", &self.config.org_slug)
            .field("cpu_kind", &self.cpu_kind)
            .field("active_sessions", &active_sessions)
            .finish()
    }
}

impl FlyProvider {
    /// Creates a [`FlyProvider`] resolving `FLY_API_TOKEN` via `credential_source` on every call.
    pub fn new(credential_source: Arc<dyn CredentialSource>, config: FlyProviderConfig) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(90))
            .build()
            .unwrap_or_else(|_| Client::new());
        let capabilities = if config.enable_gpu {
            Self::gpu_capabilities()
        } else {
            Self::default_capabilities()
        };

        Self {
            credential_source,
            config,
            capabilities,
            pricing_catalog: PricingCatalog::builtin().ok(),
            client,
            cpu_kind: FlyCpuKind::Shared,
            wait_timeout_secs: None,
            max_resources: None,
            cleanup_inline_attempts: CREATE_CLEANUP_INLINE_ATTEMPTS,
            cleanup_inline_backoff_ms: CREATE_CLEANUP_INLINE_BACKOFF_MS,
            cleanup_bg_attempts: CREATE_CLEANUP_BG_ATTEMPTS,
            cleanup_bg_backoff_ms: CREATE_CLEANUP_BG_BACKOFF_MS,
            max_cleanup_sessions: MAX_CLEANUP_ONLY_SESSIONS,
            background_sink: Arc::new(RwLock::new(None)),
            settlement_gate: Arc::new(tokio::sync::Mutex::new(())),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            destroyed_sessions: RwLock::new(HashMap::new()),
            cleanup_tasks: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Creates a [`FlyProvider`] with default [`FlyProviderConfig`] settings.
    pub fn from_credential_source(credential_source: Arc<dyn CredentialSource>) -> Self {
        Self::new(credential_source, FlyProviderConfig::default())
    }

    /// Canonical default [`CapabilityDescriptor`] for public Fly Machines Firecracker microVMs
    /// (`gpu_models: []`, `max_gpus: 0` because public Fly GPU infrastructure shut down on July 31, 2026).
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::Full],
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

    /// [`CapabilityDescriptor`] when `providers.fly.enable_gpu = true` (opt-in dedicated Fly GPU hosts).
    pub fn gpu_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            gpu_models: vec![
                "A10G".to_string(),
                "L40S".to_string(),
                "A100-40GB".to_string(),
                "A100-80GB".to_string(),
            ],
            max_gpus: 8,
            ..Self::default_capabilities()
        }
    }

    /// Enables or disables opt-in Fly GPU Machine advertisement and `guest.gpus`/`guest.gpu_kind` wiring.
    pub fn with_gpu_enabled(mut self, enabled: bool) -> Self {
        self.config.enable_gpu = enabled;
        let egress_modes = self.capabilities.egress_modes.clone();
        self.capabilities = if enabled {
            Self::gpu_capabilities()
        } else {
            Self::default_capabilities()
        };
        self.capabilities.egress_modes = egress_modes;
        self
    }

    /// Overrides the [`PricingCatalog`] used to stamp `catalog_estimated_cost_usd` on receipts.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Sets or clears the optional [`PricingCatalog`].
    pub fn with_optional_pricing_catalog(mut self, catalog: Option<PricingCatalog>) -> Self {
        self.pricing_catalog = catalog;
        self
    }

    /// Overrides the underlying `reqwest::Client`.
    pub fn with_http_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    #[cfg(test)]
    fn with_cleanup_policy(
        mut self,
        inline_attempts: usize,
        inline_backoff_ms: u64,
        bg_attempts: usize,
        bg_backoff_ms: u64,
    ) -> Self {
        self.cleanup_inline_attempts = inline_attempts.max(1);
        self.cleanup_inline_backoff_ms = inline_backoff_ms;
        self.cleanup_bg_attempts = bg_attempts.max(1);
        self.cleanup_bg_backoff_ms = bg_backoff_ms;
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
        let bg_sink = self.background_sink.read().ok().and_then(|g| g.clone());
        let Some(sink) = bg_sink else {
            return Ok(());
        };
        let pending = self.sessions.read().ok().and_then(|g| {
            g.get(sandbox_id).and_then(|s| {
                s.pending_cleanup_settlement
                    .as_ref()
                    .map(|(r, _)| r.clone())
            })
        });
        if let Some(rcpt) = pending {
            sink.emit(&rcpt).await?;
            if let Ok(mut g) = self.sessions.write() {
                if let Some(s) = g.get_mut(sandbox_id) {
                    s.pending_cleanup_settlement = None;
                }
            }
        }
        Ok(())
    }

    async fn flush_and_ensure_cleanup_capacity_before_create(
        &self,
        mode: WorkloadMode,
        operation: SandboxOperation,
        step: DiagnosticStep,
        resources_spec: &ResourceSpec,
    ) -> Result<(), HourglassError> {
        let _gate = self.settlement_gate.lock().await;
        let bg_sink = self.background_sink.read().ok().and_then(|g| g.clone());
        let now = Instant::now();
        let candidates: Vec<(String, Receipt)> = {
            let mut to_settle = Vec::new();
            if let Ok(mut guard) = self.sessions.write() {
                guard.retain(|sid, s| {
                    if s.cleanup_only && s.reaper_done.load(Ordering::Acquire) {
                        if !s.has_unsettled_runtime() {
                            return false;
                        }
                        if bg_sink.is_some() {
                            if let Some(rcpt) = s.prepare_or_get_cleanup_receipt(
                                sid,
                                self.pricing_catalog.as_ref(),
                                now,
                            ) {
                                to_settle.push((sid.clone(), rcpt));
                            }
                        }
                    }
                    true
                });
            }
            to_settle
        };

        if let Some(ref sink) = bg_sink {
            for (sid, rcpt) in candidates {
                if sink.emit(&rcpt).await.is_ok() {
                    if let Ok(mut guard) = self.sessions.write() {
                        if let Some(mut removed) = guard.remove(&sid) {
                            removed.pending_cleanup_settlement = None;
                            let _ = removed.settle_without_reopen(Instant::now());
                            let final_settled_us = removed.settled_runtime_us;
                            if let Ok(mut d) = self.destroyed_sessions.write() {
                                if d.len() >= MAX_CLEANUP_ONLY_SESSIONS && !d.contains_key(&sid) {
                                    if let Some(evict) = d.keys().next().cloned() {
                                        d.remove(&evict);
                                    }
                                }
                                d.insert(
                                    sid,
                                    GpuRuntimeStateSnapshot {
                                        created_at_epoch_us: None,
                                        settled_runtime_us: final_settled_us,
                                        unbilled_carry_us: 0,
                                        ttl_secs: None,
                                        active: false,
                                        destroyed: true,
                                        generation: removed.generation.saturating_add(1),
                                        cpu_memory_confirmed: true,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
        drop(_gate);

        if let Ok(guard) = self.sessions.read() {
            let remaining_cleanup = guard.values().filter(|s| s.cleanup_only).count();
            if remaining_cleanup >= self.max_cleanup_sessions {
                drop(guard);
                let err = HourglassError::provider(PROVIDER_ID, FailureCode::QuotaExceeded, step);
                return Err(self.attach_failure_receipt(
                    err,
                    None,
                    mode,
                    operation,
                    resources_spec,
                    ReceiptTimings::default(),
                ));
            }
        }
        Ok(())
    }

    fn freeze_session_after_confirmed_machine_delete(
        &self,
        sandbox_id: &str,
        app_name: &str,
        ephemeral_app: bool,
        stopped_at: Instant,
    ) {
        if let Ok(mut guard) = self.sessions.write() {
            if let Some(entry) = guard.get_mut(sandbox_id) {
                entry.runtime_stopped_at.get_or_insert(stopped_at);
                entry.reaper_confirmed = true;
                entry.cleanup_only = true;
                entry.machine_id.clear();
                entry.generation = entry.generation.saturating_add(1);
            }
        }
        record_fly_persisted_target(
            sandbox_id,
            FlyPersistedTarget {
                app_name: app_name.to_string(),
                ephemeral_app,
                machine_id: None,
            },
        );
    }

    /// Configures advertised [`EgressCapability`] modes (e.g. `vec![EgressCapability::None, EgressCapability::Full]`
    /// when targeting an isolated private Fly network).
    pub fn with_egress_modes(mut self, egress_modes: Vec<EgressCapability>) -> Self {
        self.capabilities.egress_modes = egress_modes;
        self
    }

    /// Sets the preferred Fly vCPU class (`Shared` vs `Performance`).
    pub fn with_cpu_kind(mut self, cpu_kind: FlyCpuKind) -> Self {
        self.cpu_kind = cpu_kind;
        self
    }

    /// Configures an explicit `timeout` query parameter (clamped to Fly's `[1, 60]` second bound)
    /// for `GET /apps/{app}/machines/{id}/wait?state=started`.
    pub fn with_wait_timeout_secs(mut self, secs: u64) -> Self {
        self.wait_timeout_secs = Some(secs.clamp(1, 60));
        self
    }

    /// Sets an optional per-sandbox resource ceiling enforced by the router's Capability Gate.
    pub fn with_max_resources(mut self, max_resources: ResourceSpec) -> Self {
        self.max_resources = Some(max_resources);
        self
    }

    fn normalized_guest_and_resources(
        &self,
        req: &CreateSandboxRequest,
        allocated_gpu: Option<GpuSpec>,
    ) -> (ResourceSpec, FlyGuestSpec, ResourceSpec) {
        let mut effective = req.resources.clone();
        if let Some(min_res) = &req.capabilities.min_resources {
            if min_res.vcpu.is_finite() && min_res.vcpu > effective.vcpu {
                effective.vcpu = min_res.vcpu;
            }
            if min_res.memory_mb > effective.memory_mb {
                effective.memory_mb = min_res.memory_mb;
            }
            if let Some(min_disk) = min_res.disk_mb {
                effective.disk_mb = Some(effective.disk_mb.map_or(min_disk, |d| d.max(min_disk)));
            }
        }
        effective.gpu = allocated_gpu.clone();
        let guest = normalize_fly_guest(&effective, self.cpu_kind);
        let provisioned = ResourceSpec {
            vcpu: f64::from(guest.cpus),
            memory_mb: guest.memory_mb,
            disk_mb: effective.disk_mb,
            gpu: allocated_gpu,
        };
        (effective, guest, provisioned)
    }

    fn normalized_resources_within_bounds(
        &self,
        req: &CreateSandboxRequest,
        effective: &ResourceSpec,
        provisioned: &ResourceSpec,
    ) -> bool {
        if let Some(min_res) = &req.capabilities.min_resources {
            if !min_res.vcpu.is_finite()
                || min_res.vcpu <= 0.0
                || min_res.memory_mb == 0
                || provisioned.vcpu < min_res.vcpu
                || provisioned.memory_mb < min_res.memory_mb
            {
                return false;
            }
        }
        if let Some(ceiling) = &self.max_resources {
            if !effective.fits_within(ceiling)
                || !provisioned.fits_within(ceiling)
                || req
                    .capabilities
                    .min_resources
                    .as_ref()
                    .is_some_and(|m| !m.fits_within(ceiling))
            {
                return false;
            }
        }
        true
    }

    fn resolve_target(
        &self,
        sandbox_id: Option<&str>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources: &ResourceSpec,
    ) -> Result<ResolvedFlyTarget, HourglassError> {
        let creds = self
            .credential_source
            .resolve(PROVIDER_ID, &RequestAuthContext::default())
            .map_err(|err| {
                self.attach_failure_receipt_if_missing(
                    err,
                    sandbox_id.map(str::to_string),
                    mode,
                    operation,
                    resources,
                    ReceiptTimings::default(),
                )
            })?;

        match creds {
            ProviderCredentials::Fly {
                api_token,
                org_slug,
                region,
                api_base_url,
            } => {
                let token = api_token.trim().to_string();
                if token.is_empty() {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::AuthFailed,
                        DiagnosticStep::Auth,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        sandbox_id.map(str::to_string),
                        mode,
                        operation,
                        resources,
                        ReceiptTimings::default(),
                    ));
                }

                let resolved_base = if !api_base_url.trim().is_empty() {
                    api_base_url.trim().trim_end_matches('/').to_string()
                } else if let Some(cfg_url) = &self.config.api_base_url {
                    cfg_url.trim().trim_end_matches('/').to_string()
                } else {
                    DEFAULT_FLY_API_BASE_URL.to_string()
                };

                let resolved_region = region
                    .or_else(|| self.config.region.clone())
                    .map(|r| r.trim().to_string())
                    .filter(|r| !r.is_empty())
                    .unwrap_or_else(|| DEFAULT_FLY_REGION.to_string());

                let resolved_org = org_slug
                    .or_else(|| self.config.org_slug.clone())
                    .map(|o| o.trim().to_string())
                    .filter(|o| !o.is_empty())
                    .unwrap_or_else(|| DEFAULT_FLY_ORG_SLUG.to_string());

                Ok(ResolvedFlyTarget {
                    api_token: token,
                    org_slug: resolved_org,
                    region: resolved_region,
                    api_base_url: resolved_base,
                })
            }
            _ => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::AuthFailed,
                    DiagnosticStep::Auth,
                );
                Err(self.attach_failure_receipt(
                    err,
                    sandbox_id.map(str::to_string),
                    mode,
                    operation,
                    resources,
                    ReceiptTimings::default(),
                ))
            }
        }
    }

    fn format_auth_header_value(api_token: &str) -> String {
        let trimmed = api_token.trim();
        if trimmed.starts_with("FlyV1 ") || trimmed.starts_with("Bearer ") {
            trimmed.to_string()
        } else {
            format!("Bearer {trimmed}")
        }
    }

    fn build_receipt_cost(&self, resources: &ReceiptResources) -> ReceiptCost {
        if let Some(catalog) = &self.pricing_catalog {
            if let Ok(cost) = catalog.build_receipt_cost(PROVIDER_ID, resources, None) {
                return cost;
            }
        }
        ReceiptCost {
            billing_model: BillingModel::Uptime,
            pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
        metered_duration_ms: u64,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        let resources =
            ReceiptResources::from_spec_and_duration_ms(resources_spec, metered_duration_ms);
        let cost = self.build_receipt_cost(&resources);
        Receipt::new(
            sandbox_id,
            PROVIDER_ID,
            mode,
            operation,
            matches!(
                operation,
                SandboxOperation::Create | SandboxOperation::SpawnWorker
            ),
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
        let raw_ms = timings
            .provision_ms
            .or(timings.exec_ms)
            .or(timings.file_io_ms)
            .or(timings.drain_ms)
            .or(timings.teardown_ms);
        let (metered_ms, effective_resources) = match (raw_ms, sandbox_id.as_deref(), operation) {
            (
                Some(ms),
                Some(sid),
                SandboxOperation::Exec
                | SandboxOperation::WriteFile
                | SandboxOperation::ReadFile
                | SandboxOperation::Drain
                | SandboxOperation::Destroy,
            ) => self.take_incremental_uptime_ms(sid, ms, resources_spec),
            (
                None,
                Some(sid),
                SandboxOperation::Exec
                | SandboxOperation::WriteFile
                | SandboxOperation::ReadFile
                | SandboxOperation::Drain
                | SandboxOperation::Destroy,
            ) => (
                0,
                self.current_sandbox_resources(sid)
                    .unwrap_or_else(|| resources_spec.clone()),
            ),
            (Some(ms), _, _) => (ms, resources_spec.clone()),
            (None, _, _) => (0, resources_spec.clone()),
        };
        let receipt = self.make_receipt(
            sandbox_id,
            mode,
            operation,
            &effective_resources,
            metered_ms,
            timings,
            err.to_receipt_outcome(),
        );
        err.with_receipt(receipt)
    }

    fn attach_failure_receipt_if_missing(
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
        self.attach_failure_receipt(err, sandbox_id, mode, operation, resources_spec, timings)
    }

    fn take_incremental_uptime_ms(
        &self,
        sandbox_id: &str,
        fallback_ms: u64,
        fallback_resources: &ResourceSpec,
    ) -> (u64, ResourceSpec) {
        let now = Instant::now();
        if self
            .destroyed_sessions
            .read()
            .ok()
            .is_some_and(|d| d.contains_key(sandbox_id))
        {
            return (0, fallback_resources.clone());
        }
        if let Ok(mut guard) = self.sessions.write() {
            if self
                .destroyed_sessions
                .read()
                .ok()
                .is_some_and(|d| d.contains_key(sandbox_id))
            {
                return (0, fallback_resources.clone());
            }
            if let Some(session) = guard.get_mut(sandbox_id) {
                let delta = session.settle_without_reopen(now);
                return (delta, session.resources.clone());
            }
        }
        (fallback_ms.max(1), fallback_resources.clone())
    }

    fn settle_active_op_uptime_ms(
        &self,
        sandbox_id: &str,
        op_started_at: Instant,
        op_generation: u64,
        fallback_ms: u64,
        fallback_resources: &ResourceSpec,
    ) -> (u64, ResourceSpec) {
        let now = Instant::now();
        if self
            .destroyed_sessions
            .read()
            .ok()
            .is_some_and(|d| d.contains_key(sandbox_id))
        {
            return (0, fallback_resources.clone());
        }
        if let Ok(mut guard) = self.sessions.write() {
            if self
                .destroyed_sessions
                .read()
                .ok()
                .is_some_and(|d| d.contains_key(sandbox_id))
            {
                return (0, fallback_resources.clone());
            }
            if let Some(session) = guard.get_mut(sandbox_id) {
                let delta = session.settle_active_exec_success(op_started_at, op_generation, now);
                return (delta, session.resources.clone());
            }
        }
        (fallback_ms.max(1), fallback_resources.clone())
    }

    async fn resolve_session_machine_id(
        &self,
        sandbox_id: &str,
        target: &ResolvedFlyTarget,
        session: &FlySandboxSession,
        step: DiagnosticStep,
    ) -> Result<FlySessionMachineLookup, HourglassError> {
        if !session.machine_id.is_empty() {
            if is_safe_url_segment(&session.machine_id) {
                return Ok(FlySessionMachineLookup::Found(session.machine_id.clone()));
            }
            return Err(HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                step,
            ));
        }
        if !is_safe_url_segment(&session.app_name) {
            return Err(HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                step,
            ));
        }
        let expected_name = format!("hg-vm-{}", derive_fly_short_suffix(sandbox_id));
        let list_url = format!("{}/apps/{}/machines", target.api_base_url, session.app_name);
        let max_attempts = if step == DiagnosticStep::Teardown && !session.reaper_confirmed {
            self.cleanup_inline_attempts.max(1)
        } else {
            1
        };
        for attempt in 0..max_attempts {
            let resp = match self
                .send_fly_request::<()>(
                    target,
                    Method::GET,
                    &list_url,
                    None,
                    Some(Duration::from_secs(10)),
                    step,
                )
                .await
            {
                Ok(r) => r,
                Err(err)
                    if matches!(step, DiagnosticStep::Status | DiagnosticStep::Teardown)
                        && err.upstream_status == Some(404) =>
                {
                    return Ok(FlySessionMachineLookup::AppNotFound);
                }
                Err(err) => return Err(err),
            };
            let machines: Vec<FlyMachineWireResponse> = resp.json().await.map_err(|_| {
                HourglassError::provider(PROVIDER_ID, FailureCode::Provider5xx, step)
            })?;
            if let Some(found) = machines
                .into_iter()
                .find(|m| m.name.as_deref() == Some(expected_name.as_str()))
            {
                if !is_safe_url_segment(&found.id) {
                    return Err(HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::Provider5xx,
                        step,
                    ));
                }
                let found_id = found.id;
                if let Ok(mut guard) = self.sessions.write() {
                    if let Some(entry) = guard.get_mut(sandbox_id) {
                        if entry.machine_id.is_empty() {
                            entry.machine_id = found_id.clone();
                        }
                    }
                }
                record_fly_persisted_target(
                    sandbox_id,
                    FlyPersistedTarget {
                        app_name: session.app_name.clone(),
                        ephemeral_app: session.ephemeral_app,
                        machine_id: Some(found_id.clone()),
                    },
                );
                return Ok(FlySessionMachineLookup::Found(found_id));
            }
            if attempt + 1 < max_attempts {
                tokio::time::sleep(Duration::from_millis(
                    self.cleanup_inline_backoff_ms << attempt,
                ))
                .await;
            }
        }
        Ok(FlySessionMachineLookup::NotVisibleYet)
    }

    fn lookup_session(&self, sandbox_id: &str) -> Result<FlySandboxSession, HourglassError> {
        let guard = self.sessions.read().map_err(|_| {
            HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Status,
            )
        })?;
        guard.get(sandbox_id).cloned().ok_or_else(|| {
            let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                provider_id: PROVIDER_ID.to_string(),
                sandbox_id: sandbox_id.to_string(),
            });
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Status,
                &ResourceSpec::default(),
                ReceiptTimings::default(),
            )
        })
    }

    fn lookup_active_session(
        &self,
        sandbox_id: &str,
        operation: SandboxOperation,
    ) -> Result<FlySandboxSession, HourglassError> {
        let step = match operation {
            SandboxOperation::Exec => DiagnosticStep::Exec,
            SandboxOperation::WriteFile | SandboxOperation::ReadFile => DiagnosticStep::FileIo,
            _ => DiagnosticStep::Status,
        };
        let guard = self
            .sessions
            .read()
            .map_err(|_| HourglassError::provider(PROVIDER_ID, FailureCode::InternalError, step))?;
        match guard.get(sandbox_id) {
            Some(s) if !s.cleanup_only => Ok(s.clone()),
            Some(s) => {
                let resources = s.resources.clone();
                drop(guard);
                let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                    provider_id: PROVIDER_ID.to_string(),
                    sandbox_id: sandbox_id.to_string(),
                });
                Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    operation,
                    &resources,
                    ReceiptTimings::default(),
                ))
            }
            None => {
                drop(guard);
                let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                    provider_id: PROVIDER_ID.to_string(),
                    sandbox_id: sandbox_id.to_string(),
                });
                Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    operation,
                    &ResourceSpec::default(),
                    ReceiptTimings::default(),
                ))
            }
        }
    }

    async fn send_fly_request<B: Serialize + ?Sized>(
        &self,
        target: &ResolvedFlyTarget,
        method: Method,
        url: &str,
        body: Option<&B>,
        timeout_override: Option<Duration>,
        step: DiagnosticStep,
    ) -> Result<Response, HourglassError> {
        let mut builder = self
            .client
            .request(method, url)
            .header(
                reqwest::header::AUTHORIZATION,
                Self::format_auth_header_value(&target.api_token),
            )
            .header(reqwest::header::ACCEPT, "application/json");

        if let Some(timeout) = timeout_override {
            builder = builder.timeout(timeout);
        }
        if let Some(json_body) = body {
            builder = builder.json(json_body);
        }

        let resp = builder
            .send()
            .await
            .map_err(|err| classify_reqwest_transport_error(&err, step))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }

        let status_u16 = status.as_u16();
        let bounded_snippet = read_bounded_snippet(resp, MAX_SCRUB_CLASSIFY_BYTES).await;
        let code = classify_fly_upstream_failure(status_u16, step, &bounded_snippet);
        drop(bounded_snippet);

        let mut err = HourglassError::from_upstream_status(PROVIDER_ID, status_u16, step);
        err.code = code;
        Err(err)
    }

    async fn best_effort_cleanup(
        &self,
        target: &ResolvedFlyTarget,
        app_name: &str,
        ephemeral_app: bool,
        machine_id: Option<&str>,
        discover_machine_name: Option<&str>,
    ) -> (bool, bool, Option<String>) {
        let auth_header = Self::format_auth_header_value(&target.api_token);
        let mut discovered_mid: Option<String> = None;

        // If `machine_id` is unknown on an ephemeral app, attempt `DELETE /apps/{app}` first:
        // when app deletion succeeds, the app and any machine inside it are both gone without
        // requiring an extra machine-list round-trip.
        if ephemeral_app && machine_id.is_none() && is_safe_url_segment(app_name) {
            let delete_app_url = format!("{}/apps/{}", target.api_base_url, app_name);
            if confirm_fly_delete_with_retries(
                &self.client,
                &delete_app_url,
                &auth_header,
                self.cleanup_inline_attempts,
                self.cleanup_inline_backoff_ms,
            )
            .await
            {
                return (true, true, None);
            }
        }

        let machine_ok = match machine_id {
            Some(mid) if is_safe_url_segment(app_name) && is_safe_url_segment(mid) => {
                discovered_mid = Some(mid.to_string());
                let delete_machine_url = format!(
                    "{}/apps/{}/machines/{}?force=true",
                    target.api_base_url, app_name, mid
                );
                confirm_fly_delete_with_retries(
                    &self.client,
                    &delete_machine_url,
                    &auth_header,
                    self.cleanup_inline_attempts,
                    self.cleanup_inline_backoff_ms,
                )
                .await
            }
            Some(_) => false,
            None => match discover_machine_name {
                Some(mname) if is_safe_url_segment(app_name) => {
                    match discover_fly_machine_id_with_retries(
                        &self.client,
                        &target.api_base_url,
                        app_name,
                        mname,
                        &auth_header,
                        self.cleanup_inline_attempts,
                        self.cleanup_inline_backoff_ms,
                    )
                    .await
                    {
                        FlyDiscoveryOutcome::Found(mid) => {
                            let delete_machine_url = format!(
                                "{}/apps/{}/machines/{}?force=true",
                                target.api_base_url, app_name, mid
                            );
                            let deleted = confirm_fly_delete_with_retries(
                                &self.client,
                                &delete_machine_url,
                                &auth_header,
                                self.cleanup_inline_attempts,
                                self.cleanup_inline_backoff_ms,
                            )
                            .await;
                            discovered_mid = Some(mid);
                            deleted
                        }
                        FlyDiscoveryOutcome::AppNotFound => true,
                        // An in-flight ambiguous `POST /apps/{app}/machines` may complete slightly
                        // after the initial `GET /apps/{app}/machines` list returns `200 []`, so
                        // `NotVisibleYet` must NOT confirm cleanup prematurely!
                        FlyDiscoveryOutcome::NotVisibleYet | FlyDiscoveryOutcome::Failed => false,
                    }
                }
                Some(_) => false,
                None => true,
            },
        };

        let app_ok = if ephemeral_app && is_safe_url_segment(app_name) {
            if machine_id.is_some() || (discover_machine_name.is_some() && machine_ok) {
                let delete_app_url = format!("{}/apps/{}", target.api_base_url, app_name);
                confirm_fly_delete_with_retries(
                    &self.client,
                    &delete_app_url,
                    &auth_header,
                    self.cleanup_inline_attempts,
                    self.cleanup_inline_backoff_ms,
                )
                .await
            } else {
                false
            }
        } else {
            !ephemeral_app
        };

        (
            machine_ok || (ephemeral_app && app_ok),
            app_ok,
            discovered_mid,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn retain_unconfirmed_cleanup_session(
        &self,
        sandbox_id: &str,
        target: &ResolvedFlyTarget,
        app_name: &str,
        ephemeral_app: bool,
        machine_id: &str,
        mode: WorkloadMode,
        resources: &ResourceSpec,
        drain_grace_secs: Option<u64>,
        started_at: Instant,
        failed_at: Instant,
        provision_billed_ms: u64,
        machine_already_deleted: bool,
    ) {
        record_fly_persisted_target(
            sandbox_id,
            FlyPersistedTarget {
                app_name: app_name.to_string(),
                ephemeral_app,
                machine_id: (!machine_id.is_empty()).then(|| machine_id.to_string()),
            },
        );
        let nonce = Uuid::new_v4().as_u128();
        let reaper_done = Arc::new(AtomicBool::new(machine_already_deleted && !ephemeral_app));
        let settled_us = provision_billed_ms.saturating_mul(1_000);
        if let Ok(mut guard) = self.sessions.write() {
            // Evict ONLY fully resolved AND fully settled cleanup entries (`reaper_done == true`
            // and `!has_unsettled_runtime()`); never discard unpaid runtime or unconfirmed resources!
            guard.retain(|_, s| {
                !(s.cleanup_only
                    && s.reaper_done.load(Ordering::Acquire)
                    && !s.has_unsettled_runtime())
            });
            if let Ok(mut d) = self.destroyed_sessions.write() {
                d.remove(sandbox_id);
            }
            if let Some(prev) = guard.insert(
                sandbox_id.to_string(),
                FlySandboxSession {
                    app_name: app_name.to_string(),
                    ephemeral_app,
                    machine_id: machine_id.to_string(),
                    mode,
                    resources: resources.clone(),
                    drain_grace_secs: drain_grace_secs.unwrap_or(DEFAULT_DRAIN_GRACE_SECS),
                    draining: FlyDrainState::None,
                    pre_drain_state: FlyDrainState::None,
                    in_flight_drains: 0,
                    observed_exit_count: 0,
                    drain_exit_baseline: 0,
                    observed_run_start: None,
                    observed_latest_exit: None,
                    drained_run_start: None,
                    pre_drain_exit: None,
                    created_at: started_at,
                    last_billed_at: failed_at,
                    settled_runtime_us: settled_us,
                    unbilled_carry_ms: 0,
                    pending_cleanup_settlement: None,
                    generation: u64::from(machine_already_deleted),
                    cleanup_only: true,
                    cleanup_nonce: Some(nonce),
                    runtime_stopped_at: machine_already_deleted.then_some(failed_at),
                    reaper_confirmed: machine_already_deleted,
                    reaper_done: Arc::clone(&reaper_done),
                },
            ) {
                prev.reaper_done.store(true, Ordering::Release);
            }
        }

        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let client = self.client.clone();
        let sessions = Arc::clone(&self.sessions);
        let bg_sink_lock = Arc::clone(&self.background_sink);
        let settlement_gate = Arc::clone(&self.settlement_gate);
        let catalog = self.pricing_catalog.clone();
        let sid = sandbox_id.to_string();
        let app = app_name.to_string();
        let mut mid = machine_id.to_string();
        let expected_name = format!("hg-vm-{}", derive_fly_short_suffix(sandbox_id));
        let base = target.api_base_url.clone();
        let auth_header = Self::format_auth_header_value(&target.api_token);
        let bg_attempts = self.cleanup_bg_attempts.max(1);
        let bg_base_ms = self.cleanup_bg_backoff_ms;
        let mut machine_done = machine_already_deleted;
        let handle = rt.spawn(async move {
            let mut app_done = !ephemeral_app;
            for attempt in 0..bg_attempts {
                let backoff_ms = (bg_base_ms << attempt.min(3)).min(4_000);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                if reaper_done.load(Ordering::Acquire) {
                    return;
                }
                if let Some((confirmed, cached_mid)) = sessions.read().ok().and_then(|g| {
                    g.get(&sid)
                        .filter(|s| s.cleanup_only && s.cleanup_nonce == Some(nonce))
                        .map(|s| (s.reaper_confirmed, s.machine_id.clone()))
                }) {
                    if confirmed {
                        machine_done = true;
                    }
                    if mid.is_empty() && !cached_mid.is_empty() {
                        mid = cached_mid;
                    }
                }
                if machine_done && app_done {
                    settle_fly_reaper_completion(
                        &sessions,
                        &bg_sink_lock,
                        &settlement_gate,
                        catalog.as_ref(),
                        &sid,
                        nonce,
                        Instant::now(),
                    )
                    .await;
                    reaper_done.store(true, Ordering::Release);
                    return;
                }
                if !app_done && mid.is_empty() && is_safe_url_segment(&app) {
                    let del_app = format!("{base}/apps/{app}");
                    if confirm_fly_delete_once(&client, &del_app, &auth_header).await {
                        settle_fly_reaper_completion(
                            &sessions,
                            &bg_sink_lock,
                            &settlement_gate,
                            catalog.as_ref(),
                            &sid,
                            nonce,
                            Instant::now(),
                        )
                        .await;
                        reaper_done.store(true, Ordering::Release);
                        return;
                    }
                }
                if !machine_done && mid.is_empty() && is_safe_url_segment(&app) {
                    match discover_fly_machine_id_once(
                        &client,
                        &base,
                        &app,
                        &expected_name,
                        &auth_header,
                    )
                    .await
                    {
                        FlyDiscoveryOutcome::Found(found_mid) => {
                            mid = found_mid.clone();
                            record_fly_persisted_target(
                                &sid,
                                FlyPersistedTarget {
                                    app_name: app.clone(),
                                    ephemeral_app,
                                    machine_id: Some(found_mid.clone()),
                                },
                            );
                            if let Ok(mut g) = sessions.write() {
                                if let Some(s) = g.get_mut(&sid) {
                                    if s.cleanup_only
                                        && s.cleanup_nonce == Some(nonce)
                                        && s.machine_id.is_empty()
                                    {
                                        s.machine_id = found_mid;
                                    }
                                }
                            }
                        }
                        FlyDiscoveryOutcome::AppNotFound => {
                            settle_fly_reaper_completion(
                                &sessions,
                                &bg_sink_lock,
                                &settlement_gate,
                                catalog.as_ref(),
                                &sid,
                                nonce,
                                Instant::now(),
                            )
                            .await;
                            reaper_done.store(true, Ordering::Release);
                            return;
                        }
                        FlyDiscoveryOutcome::NotVisibleYet => {
                            // Keep polling across remaining reaper attempts in case an in-flight
                            // `POST /apps/{app}/machines` completes late; never mark
                            // `reaper_confirmed` without authoritative deletion or `404 AppNotFound`.
                        }
                        FlyDiscoveryOutcome::Failed => {}
                    }
                }
                if !machine_done
                    && !mid.is_empty()
                    && is_safe_url_segment(&app)
                    && is_safe_url_segment(&mid)
                {
                    let del_machine = format!("{base}/apps/{app}/machines/{mid}?force=true");
                    if confirm_fly_delete_once(&client, &del_machine, &auth_header).await {
                        machine_done = true;
                        let stopped_now = Instant::now();
                        if let Ok(mut g) = sessions.write() {
                            if let Some(s) = g.get_mut(&sid) {
                                if s.cleanup_only && s.cleanup_nonce == Some(nonce) {
                                    s.runtime_stopped_at.get_or_insert(stopped_now);
                                    s.reaper_confirmed = true;
                                    s.generation = s.generation.saturating_add(1);
                                }
                            }
                        }
                    }
                }
                if !app_done && is_safe_url_segment(&app) {
                    let del_app = format!("{base}/apps/{app}");
                    if confirm_fly_delete_once(&client, &del_app, &auth_header).await {
                        app_done = true;
                        machine_done = true;
                        let stopped_now = Instant::now();
                        if let Ok(mut g) = sessions.write() {
                            if let Some(s) = g.get_mut(&sid) {
                                if s.cleanup_only && s.cleanup_nonce == Some(nonce) {
                                    s.runtime_stopped_at.get_or_insert(stopped_now);
                                    s.reaper_confirmed = true;
                                    s.generation = s.generation.saturating_add(1);
                                }
                            }
                        }
                    }
                }
                if machine_done && app_done {
                    settle_fly_reaper_completion(
                        &sessions,
                        &bg_sink_lock,
                        &settlement_gate,
                        catalog.as_ref(),
                        &sid,
                        nonce,
                        Instant::now(),
                    )
                    .await;
                    reaper_done.store(true, Ordering::Release);
                    return;
                }
            }
        });
        if let Ok(mut tasks) = self.cleanup_tasks.lock() {
            tasks.retain(|t| !t.is_finished());
            tasks.push(handle);
        }
    }

    async fn run_raw_fly_exec(
        &self,
        sandbox_id: &str,
        target: &ResolvedFlyTarget,
        session: &FlySandboxSession,
        payload: &FlyExecPayload,
        http_timeout: Duration,
        step: DiagnosticStep,
    ) -> Result<FlyExecWireResponse, HourglassError> {
        let machine_id = if session.machine_id.is_empty() {
            match self
                .resolve_session_machine_id(sandbox_id, target, session, step)
                .await?
            {
                FlySessionMachineLookup::Found(mid) => mid,
                FlySessionMachineLookup::AppNotFound | FlySessionMachineLookup::NotVisibleYet => {
                    return Err(HourglassError::config(ConfigErrorKind::SandboxNotFound {
                        provider_id: PROVIDER_ID.to_string(),
                        sandbox_id: sandbox_id.to_string(),
                    }));
                }
            }
        } else if is_safe_url_segment(&session.machine_id) {
            session.machine_id.clone()
        } else {
            return Err(HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                step,
            ));
        };
        let exec_url = format!(
            "{}/apps/{}/machines/{}/exec",
            target.api_base_url, session.app_name, machine_id
        );
        let resp = self
            .send_fly_request(
                target,
                Method::POST,
                &exec_url,
                Some(payload),
                Some(http_timeout),
                step,
            )
            .await?;

        let parsed: FlyExecWireResponse = resp
            .json()
            .await
            .map_err(|_| HourglassError::provider(PROVIDER_ID, FailureCode::InternalError, step))?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlySessionMachineLookup {
    Found(String),
    AppNotFound,
    NotVisibleYet,
}

enum FlyDiscoveryOutcome {
    Found(String),
    AppNotFound,
    NotVisibleYet,
    Failed,
}

async fn discover_fly_machine_id_once(
    client: &Client,
    api_base_url: &str,
    app_name: &str,
    expected_name: &str,
    auth_header: &str,
) -> FlyDiscoveryOutcome {
    let list_url = format!("{api_base_url}/apps/{app_name}/machines");
    let Ok(resp) = client
        .get(&list_url)
        .header(reqwest::header::AUTHORIZATION, auth_header)
        .header(reqwest::header::ACCEPT, "application/json")
        .timeout(Duration::from_secs(10))
        .send()
        .await
    else {
        return FlyDiscoveryOutcome::Failed;
    };
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        let _ = resp.bytes().await;
        return FlyDiscoveryOutcome::AppNotFound;
    }
    if !status.is_success() {
        let _ = resp.bytes().await;
        return FlyDiscoveryOutcome::Failed;
    }
    let Ok(machines) = resp.json::<Vec<FlyMachineWireResponse>>().await else {
        return FlyDiscoveryOutcome::Failed;
    };
    match machines
        .into_iter()
        .find(|m| m.name.as_deref() == Some(expected_name))
    {
        Some(found) if is_safe_url_segment(&found.id) => FlyDiscoveryOutcome::Found(found.id),
        Some(_) => FlyDiscoveryOutcome::Failed,
        None => FlyDiscoveryOutcome::NotVisibleYet,
    }
}

async fn discover_fly_machine_id_with_retries(
    client: &Client,
    api_base_url: &str,
    app_name: &str,
    expected_name: &str,
    auth_header: &str,
    inline_attempts: usize,
    inline_backoff_ms: u64,
) -> FlyDiscoveryOutcome {
    let attempts = inline_attempts.max(1);
    let mut last_outcome = FlyDiscoveryOutcome::Failed;
    for attempt in 0..attempts {
        last_outcome = discover_fly_machine_id_once(
            client,
            api_base_url,
            app_name,
            expected_name,
            auth_header,
        )
        .await;
        match &last_outcome {
            FlyDiscoveryOutcome::Found(_) | FlyDiscoveryOutcome::AppNotFound => {
                return last_outcome;
            }
            FlyDiscoveryOutcome::NotVisibleYet | FlyDiscoveryOutcome::Failed => {
                if attempt + 1 < attempts {
                    tokio::time::sleep(Duration::from_millis(inline_backoff_ms << attempt)).await;
                }
            }
        }
    }
    last_outcome
}

async fn confirm_fly_delete_once(client: &Client, url: &str, auth_header: &str) -> bool {
    let Ok(resp) = client
        .delete(url)
        .header(reqwest::header::AUTHORIZATION, auth_header)
        .send()
        .await
    else {
        return false;
    };
    let status = resp.status();
    let _ = resp.bytes().await;
    status.is_success() || status == reqwest::StatusCode::NOT_FOUND
}

async fn confirm_fly_delete_with_retries(
    client: &Client,
    url: &str,
    auth_header: &str,
    inline_attempts: usize,
    inline_backoff_ms: u64,
) -> bool {
    let attempts = inline_attempts.max(1);
    for attempt in 0..attempts {
        if let Ok(resp) = client
            .delete(url)
            .header(reqwest::header::AUTHORIZATION, auth_header)
            .send()
            .await
        {
            let status = resp.status();
            let code = status.as_u16();
            let _ = resp.bytes().await;
            if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
                return true;
            }
            if !matches!(code, 408 | 429 | 500..=599) {
                return false;
            }
        }
        if attempt + 1 < attempts {
            tokio::time::sleep(Duration::from_millis(inline_backoff_ms << attempt)).await;
        }
    }
    false
}

#[async_trait]
impl SandboxProvider for FlyProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    fn max_resources(&self) -> Option<ResourceSpec> {
        self.max_resources.clone()
    }

    fn supports_request(&self, req: &CreateSandboxRequest) -> bool {
        let requested_gpu = match resolve_requested_gpu(req) {
            Ok(gpu) => gpu,
            Err(_) => return false,
        };
        let vram_hint = self
            .max_resources
            .as_ref()
            .and_then(|c| c.gpu.as_ref())
            .and_then(|g| g.min_vram_gb);
        let allocated_gpu = match requested_gpu {
            Some(ref gpu) => {
                let Some(model) = self.capabilities.select_gpu_model_within_ceiling(
                    gpu,
                    vram_hint,
                    self.max_resources.as_ref(),
                ) else {
                    return false;
                };
                Some(GpuSpec {
                    model: Some(model),
                    count: gpu.count,
                    min_vram_gb: gpu.min_vram_gb,
                })
            }
            None => None,
        };
        let (effective, _guest, provisioned) =
            self.normalized_guest_and_resources(req, allocated_gpu);
        self.normalized_resources_within_bounds(req, &effective, &provisioned)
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
        let staged = fly_hydration_targets()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned();
        let (app_name, ephemeral_app, machine_id, drain_grace_secs, cleanup_only) = match staged {
            Some(meta) => (
                meta.target.app_name,
                meta.target.ephemeral_app,
                meta.target.machine_id.unwrap_or_default(),
                meta.drain_grace_secs.unwrap_or(DEFAULT_DRAIN_GRACE_SECS),
                meta.cleanup_only,
            ),
            None => match lookup_fly_persisted_target(sandbox_id) {
                Some(t) => (
                    t.app_name,
                    t.ephemeral_app,
                    t.machine_id.unwrap_or_default(),
                    DEFAULT_DRAIN_GRACE_SECS,
                    false,
                ),
                None => match self
                    .config
                    .app_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(configured) if is_safe_url_segment(configured) => (
                        configured.to_string(),
                        false,
                        String::new(),
                        DEFAULT_DRAIN_GRACE_SECS,
                        false,
                    ),
                    Some(_) => return false,
                    None => (
                        format!("hg-sbx-{}", derive_fly_short_suffix(sandbox_id)),
                        true,
                        String::new(),
                        DEFAULT_DRAIN_GRACE_SECS,
                        false,
                    ),
                },
            },
        };
        if !is_safe_url_segment(&app_name)
            || (!machine_id.is_empty() && !is_safe_url_segment(&machine_id))
        {
            return false;
        }
        let now = Instant::now();
        if let Ok(mut guard) = self.sessions.write() {
            guard
                .entry(sandbox_id.to_string())
                .and_modify(|existing| {
                    existing.mode = mode;
                    existing.resources = resources.clone();
                })
                .or_insert_with(|| FlySandboxSession {
                    app_name,
                    ephemeral_app,
                    machine_id,
                    mode,
                    resources: resources.clone(),
                    drain_grace_secs,
                    draining: FlyDrainState::None,
                    pre_drain_state: FlyDrainState::None,
                    in_flight_drains: 0,
                    observed_exit_count: 0,
                    drain_exit_baseline: 0,
                    observed_run_start: None,
                    observed_latest_exit: None,
                    drained_run_start: None,
                    pre_drain_exit: None,
                    created_at: now,
                    last_billed_at: now,
                    settled_runtime_us: 0,
                    unbilled_carry_ms: 0,
                    pending_cleanup_settlement: None,
                    generation: 0,
                    cleanup_only,
                    cleanup_nonce: None,
                    runtime_stopped_at: None,
                    reaper_confirmed: false,
                    reaper_done: Arc::new(AtomicBool::new(false)),
                });
            true
        } else {
            false
        }
    }

    fn seed_gpu_runtime_state(&self, sandbox_id: &str, state: GpuRuntimeStateSnapshot) {
        if !is_valid_sandbox_id(sandbox_id) {
            return;
        }
        let now = Instant::now();
        let cur_us = unix_now_us();
        if state.destroyed {
            if let Ok(mut guard) = self.sessions.write() {
                guard.remove(sandbox_id);
            }
            if let Ok(mut d) = self.destroyed_sessions.write() {
                if d.len() >= MAX_CLEANUP_ONLY_SESSIONS && !d.contains_key(sandbox_id) {
                    if let Some(evict) = d.keys().next().cloned() {
                        d.remove(&evict);
                    }
                }
                d.insert(sandbox_id.to_string(), state);
            }
            return;
        }
        if let Ok(mut guard) = self.sessions.write() {
            if let Some(session) = guard.get_mut(sandbox_id) {
                session.settled_runtime_us = state.settled_runtime_us;
                session.pending_cleanup_settlement = None;
                session.generation = state.generation;
                if state.active {
                    let total_elapsed_us = state
                        .created_at_epoch_us
                        .map(|origin| cur_us.saturating_sub(origin))
                        .unwrap_or(state.settled_runtime_us);
                    let unbilled_us = total_elapsed_us.saturating_sub(state.settled_runtime_us);
                    session.unbilled_carry_ms = unbilled_us / 1_000;
                    session.last_billed_at = now;
                    session.runtime_stopped_at = None;
                } else {
                    session.unbilled_carry_ms = state.unbilled_carry_us.div_ceil(1_000);
                    session.last_billed_at = now;
                    session.runtime_stopped_at = Some(now);
                }
            }
        }
    }

    fn current_gpu_runtime_state(&self, sandbox_id: &str) -> Option<GpuRuntimeStateSnapshot> {
        let now = Instant::now();
        let cur_us = unix_now_us();
        if let Ok(d) = self.destroyed_sessions.read() {
            if let Some(tomb) = d.get(sandbox_id).copied() {
                return Some(tomb);
            }
        }
        let guard = self.sessions.read().ok()?;
        let session = guard.get(sandbox_id)?;
        match session.runtime_stopped_at {
            Some(_) => {
                let pending_us = session.pending_cleanup_carry_us();
                let unsettled_us = session
                    .unsettled_stopped_ms()
                    .saturating_mul(1_000)
                    .saturating_add(pending_us);
                Some(GpuRuntimeStateSnapshot {
                    created_at_epoch_us: None,
                    settled_runtime_us: session.settled_runtime_us.saturating_sub(pending_us),
                    unbilled_carry_us: unsettled_us,
                    ttl_secs: None,
                    active: false,
                    destroyed: false,
                    generation: session.generation,
                    cpu_memory_confirmed: true,
                })
            }
            None => {
                let delta_us = u64::try_from(
                    now.checked_duration_since(session.last_billed_at)
                        .unwrap_or_default()
                        .as_micros(),
                )
                .unwrap_or(u64::MAX);
                let total_active_us = session
                    .settled_runtime_us
                    .saturating_add(session.unbilled_carry_ms.saturating_mul(1_000))
                    .saturating_add(delta_us);
                Some(GpuRuntimeStateSnapshot {
                    created_at_epoch_us: Some(cur_us.saturating_sub(total_active_us)),
                    settled_runtime_us: session.settled_runtime_us,
                    unbilled_carry_us: 0,
                    ttl_secs: None,
                    active: true,
                    destroyed: false,
                    generation: session.generation,
                    cpu_memory_confirmed: true,
                })
            }
        }
    }

    fn current_sandbox_resources(&self, sandbox_id: &str) -> Option<ResourceSpec> {
        self.sessions
            .read()
            .ok()?
            .get(sandbox_id)
            .map(|s| s.resources.clone())
    }

    fn attach_background_receipt_sink(&self, sink: Arc<dyn ReceiptSink>) {
        if let Ok(mut g) = self.background_sink.write() {
            *g = Some(sink);
        }
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        if !self.capabilities.supports_mode(req.mode) {
            return Err(HourglassError::config(
                ConfigErrorKind::UnsupportedWorkloadMode {
                    provider_id: PROVIDER_ID.to_string(),
                    mode: req.mode,
                },
            ));
        }

        let op = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };
        let provision_step = match req.mode {
            WorkloadMode::Command => DiagnosticStep::Provision,
            WorkloadMode::Worker => DiagnosticStep::WorkerBoot,
        };

        let vram_hint = self
            .max_resources
            .as_ref()
            .and_then(|c| c.gpu.as_ref())
            .and_then(|g| g.min_vram_gb);
        let allocated_gpu = resolve_provider_gpu_allocation_with_ceiling(
            &self.capabilities,
            BillingModel::Uptime,
            self.pricing_catalog.as_ref(),
            req,
            op,
            vram_hint,
            self.max_resources.as_ref(),
        )?;
        let (effective_req_resources, guest, mut provisioned_resources) =
            self.normalized_guest_and_resources(req, allocated_gpu.clone());

        if !self.normalized_resources_within_bounds(
            req,
            &effective_req_resources,
            &provisioned_resources,
        ) {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                op,
                &effective_req_resources,
                ReceiptTimings::default(),
            ));
        }

        if req.image.trim().is_empty() {
            let err =
                HourglassError::provider(PROVIDER_ID, FailureCode::ImagePullFailed, provision_step);
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                op,
                &effective_req_resources,
                ReceiptTimings::default(),
            ));
        }

        let init = match req.mode {
            WorkloadMode::Command => FlyMachineInitPayload {
                entrypoint: if req.entrypoint.is_empty() {
                    None
                } else {
                    Some(req.entrypoint.clone())
                },
                cmd: Some(vec!["sleep".to_string(), "infinity".to_string()]),
            },
            WorkloadMode::Worker => {
                if req.entrypoint.is_empty() {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::WorkerEntrypointFailed,
                        DiagnosticStep::WorkerBoot,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        None,
                        req.mode,
                        op,
                        &effective_req_resources,
                        ReceiptTimings::default(),
                    ));
                }
                FlyMachineInitPayload {
                    entrypoint: Some(req.entrypoint.clone()),
                    cmd: None,
                }
            }
        };

        let target = self.resolve_target(None, req.mode, op, &provisioned_resources)?;
        self.flush_and_ensure_cleanup_capacity_before_create(
            req.mode,
            op,
            provision_step,
            &provisioned_resources,
        )
        .await?;
        let sandbox_id = CreateSandboxRequest::new_sandbox_id();
        let short_suffix = sandbox_id
            .strip_prefix("sbx_")
            .unwrap_or(&sandbox_id)
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(16)
            .collect::<String>()
            .to_ascii_lowercase();

        let (app_name, ephemeral_app) = match self
            .config
            .app_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(configured) => {
                if !is_safe_url_segment(configured) {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::InternalError,
                        DiagnosticStep::Config,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id),
                        req.mode,
                        op,
                        &provisioned_resources,
                        ReceiptTimings::default(),
                    ));
                }
                (configured.to_string(), false)
            }
            None => (format!("hg-sbx-{short_suffix}"), true),
        };

        let machine_name = format!("hg-vm-{short_suffix}");
        let started_at = Instant::now();

        if ephemeral_app {
            let apps_url = format!("{}/apps", target.api_base_url);
            let app_payload = CreateFlyAppPayload {
                app_name: &app_name,
                org_slug: &target.org_slug,
            };
            if let Err(err) = self
                .send_fly_request(
                    &target,
                    Method::POST,
                    &apps_url,
                    Some(&app_payload),
                    None,
                    provision_step,
                )
                .await
            {
                let elapsed_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id),
                    req.mode,
                    op,
                    &provisioned_resources,
                    ReceiptTimings {
                        provision_ms: Some(elapsed_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        }

        // Two-plane isolation: populate `config.env` strictly from `expose_for_guest_injection()`.
        // `target.api_token` is never inserted into guest `env`.
        let guest_env = req.env.expose_for_guest_injection();
        let create_payload = CreateFlyMachinePayload {
            name: &machine_name,
            region: &target.region,
            config: FlyMachineConfigPayload {
                image: req.image.trim(),
                env: guest_env,
                init,
                guest,
                restart: FlyRestartPolicyPayload { policy: "no" },
                auto_destroy: true,
            },
        };

        let machines_url = format!("{}/apps/{}/machines", target.api_base_url, app_name);
        let create_resp = match self
            .send_fly_request(
                &target,
                Method::POST,
                &machines_url,
                Some(&create_payload),
                None,
                provision_step,
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let machine_creation_ambiguous = match err.upstream_status {
                    Some(status) => matches!(status, 408 | 500..=599),
                    None => err.code != FailureCode::NetworkBlocked,
                };
                let (machine_deleted, app_deleted, discovered_mid) = self
                    .best_effort_cleanup(
                        &target,
                        &app_name,
                        ephemeral_app,
                        None,
                        machine_creation_ambiguous.then_some(machine_name.as_str()),
                    )
                    .await;
                let failed_at = Instant::now();
                let elapsed_ms = elapsed_ms_at_least_one(started_at, failed_at);
                if !(machine_deleted && app_deleted) {
                    self.retain_unconfirmed_cleanup_session(
                        &sandbox_id,
                        &target,
                        &app_name,
                        ephemeral_app,
                        discovered_mid.as_deref().unwrap_or(""),
                        req.mode,
                        &provisioned_resources,
                        req.drain_grace_secs,
                        started_at,
                        failed_at,
                        if machine_creation_ambiguous {
                            elapsed_ms
                        } else {
                            0
                        },
                        machine_deleted,
                    );
                }
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id),
                    req.mode,
                    op,
                    &provisioned_resources,
                    ReceiptTimings {
                        provision_ms: Some(elapsed_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        };

        let created_machine: FlyMachineWireResponse = match create_resp.json().await {
            Ok(parsed) => parsed,
            Err(_) => {
                let (machine_deleted, app_deleted, discovered_mid) = self
                    .best_effort_cleanup(
                        &target,
                        &app_name,
                        ephemeral_app,
                        None,
                        Some(&machine_name),
                    )
                    .await;
                let failed_at = Instant::now();
                let elapsed_ms = elapsed_ms_at_least_one(started_at, failed_at);
                if !(machine_deleted && app_deleted) {
                    self.retain_unconfirmed_cleanup_session(
                        &sandbox_id,
                        &target,
                        &app_name,
                        ephemeral_app,
                        discovered_mid.as_deref().unwrap_or(""),
                        req.mode,
                        &provisioned_resources,
                        req.drain_grace_secs,
                        started_at,
                        failed_at,
                        elapsed_ms,
                        machine_deleted,
                    );
                }
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::InternalError,
                    provision_step,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id),
                    req.mode,
                    op,
                    &provisioned_resources,
                    ReceiptTimings {
                        provision_ms: Some(elapsed_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        };

        if !is_safe_url_segment(&created_machine.id) {
            let (machine_deleted, app_deleted, _) = self
                .best_effort_cleanup(
                    &target,
                    &app_name,
                    ephemeral_app,
                    Some(&created_machine.id),
                    None,
                )
                .await;
            let failed_at = Instant::now();
            let elapsed_ms = elapsed_ms_at_least_one(started_at, failed_at);
            if !(machine_deleted && app_deleted) {
                self.retain_unconfirmed_cleanup_session(
                    &sandbox_id,
                    &target,
                    &app_name,
                    ephemeral_app,
                    "",
                    req.mode,
                    &provisioned_resources,
                    req.drain_grace_secs,
                    started_at,
                    failed_at,
                    elapsed_ms,
                    machine_deleted,
                );
            }
            let err =
                HourglassError::provider(PROVIDER_ID, FailureCode::InternalError, provision_step);
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id),
                req.mode,
                op,
                &provisioned_resources,
                ReceiptTimings {
                    provision_ms: Some(elapsed_ms),
                    ..ReceiptTimings::default()
                },
            ));
        }

        if let Some(obs) =
            merge_observed_fly_guest_resources(&created_machine, &provisioned_resources)
        {
            provisioned_resources = obs;
        }

        if let Some(ref req_gpu) = allocated_gpu {
            if !fly_observed_gpu_satisfies_request(&created_machine, req_gpu) {
                let (machine_deleted, app_deleted, _) = self
                    .best_effort_cleanup(
                        &target,
                        &app_name,
                        ephemeral_app,
                        Some(&created_machine.id),
                        None,
                    )
                    .await;
                let failed_at = Instant::now();
                let elapsed_ms = elapsed_ms_at_least_one(started_at, failed_at);
                if !(machine_deleted && app_deleted) {
                    self.retain_unconfirmed_cleanup_session(
                        &sandbox_id,
                        &target,
                        &app_name,
                        ephemeral_app,
                        &created_machine.id,
                        req.mode,
                        &provisioned_resources,
                        req.drain_grace_secs,
                        started_at,
                        failed_at,
                        elapsed_ms,
                        machine_deleted,
                    );
                }
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::CapabilityUnsatisfied,
                    provision_step,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id),
                    req.mode,
                    op,
                    &provisioned_resources,
                    ReceiptTimings {
                        provision_ms: Some(elapsed_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        }

        let wait_url = match self.wait_timeout_secs {
            Some(secs) => format!(
                "{}/apps/{}/machines/{}/wait?state=started&timeout={}",
                target.api_base_url, app_name, created_machine.id, secs
            ),
            None => format!(
                "{}/apps/{}/machines/{}/wait?state=started",
                target.api_base_url, app_name, created_machine.id
            ),
        };

        if let Err(err) = self
            .send_fly_request::<()>(
                &target,
                Method::GET,
                &wait_url,
                None,
                self.wait_timeout_secs
                    .map(|s| Duration::from_secs(s.saturating_add(5))),
                provision_step,
            )
            .await
        {
            let (machine_deleted, app_deleted, _) = self
                .best_effort_cleanup(
                    &target,
                    &app_name,
                    ephemeral_app,
                    Some(&created_machine.id),
                    None,
                )
                .await;
            let failed_at = Instant::now();
            let elapsed_ms = elapsed_ms_at_least_one(started_at, failed_at);
            if !(machine_deleted && app_deleted) {
                self.retain_unconfirmed_cleanup_session(
                    &sandbox_id,
                    &target,
                    &app_name,
                    ephemeral_app,
                    &created_machine.id,
                    req.mode,
                    &provisioned_resources,
                    req.drain_grace_secs,
                    started_at,
                    failed_at,
                    elapsed_ms,
                    machine_deleted,
                );
            }
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id),
                req.mode,
                op,
                &provisioned_resources,
                ReceiptTimings {
                    provision_ms: Some(elapsed_ms),
                    ..ReceiptTimings::default()
                },
            ));
        }

        let ready_at = Instant::now();
        let provision_ms = elapsed_ms_at_least_one(started_at, ready_at);
        let initial_exit_count = count_exit_events(&created_machine.events);
        let initial_run_start = extract_latest_start_identity(&created_machine.events);
        let initial_latest_exit = extract_latest_exit_identity(&created_machine.events);
        let machine_id = created_machine.id;

        record_fly_persisted_target(
            &sandbox_id,
            FlyPersistedTarget {
                app_name: app_name.clone(),
                ephemeral_app,
                machine_id: Some(machine_id.clone()),
            },
        );
        if let Ok(mut d) = self.destroyed_sessions.write() {
            d.remove(&sandbox_id);
        }

        let session = FlySandboxSession {
            app_name,
            ephemeral_app,
            machine_id: machine_id.clone(),
            mode: req.mode,
            resources: provisioned_resources.clone(),
            drain_grace_secs: req.drain_grace_secs.unwrap_or(DEFAULT_DRAIN_GRACE_SECS),
            draining: FlyDrainState::None,
            pre_drain_state: FlyDrainState::None,
            in_flight_drains: 0,
            observed_exit_count: initial_exit_count,
            drain_exit_baseline: initial_exit_count,
            observed_run_start: initial_run_start.clone(),
            observed_latest_exit: initial_latest_exit.clone(),
            drained_run_start: initial_run_start,
            pre_drain_exit: initial_latest_exit,
            created_at: ready_at,
            last_billed_at: ready_at,
            settled_runtime_us: provision_ms.saturating_mul(1_000),
            unbilled_carry_ms: 0,
            pending_cleanup_settlement: None,
            generation: 0,
            cleanup_only: false,
            cleanup_nonce: None,
            runtime_stopped_at: None,
            reaper_confirmed: false,
            reaper_done: Arc::new(AtomicBool::new(false)),
        };

        {
            let mut guard = self.sessions.write().map_err(|_| {
                HourglassError::provider(PROVIDER_ID, FailureCode::InternalError, provision_step)
            })?;
            if let Some(prev) = guard.insert(sandbox_id.clone(), session) {
                prev.reaper_done.store(true, Ordering::Release);
            }
        }

        let handle = SandboxHandle {
            sandbox_id: sandbox_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: SandboxState::Running,
            provider_instance_id: Some(machine_id),
        };

        let receipt = self.make_receipt(
            Some(sandbox_id),
            req.mode,
            op,
            &provisioned_resources,
            provision_ms,
            ReceiptTimings {
                provision_ms: Some(provision_ms),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(handle, receipt))
    }

    async fn exec(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let session = self.lookup_active_session(sandbox_id, SandboxOperation::Exec)?;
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
                ReceiptTimings::default(),
            ));
        }

        let command = build_fly_exec_command(req).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::Exec,
                &session.resources,
                ReceiptTimings::default(),
            )
        })?;

        let target = self.resolve_target(
            Some(sandbox_id),
            session.mode,
            SandboxOperation::Exec,
            &session.resources,
        )?;

        let timeout_secs = req
            .timeout_ms
            .map(|ms| ms.div_ceil(1000).max(1))
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS);
        let http_timeout = req
            .timeout_ms
            .map(|ms| Duration::from_millis(ms.max(50)))
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_EXEC_TIMEOUT_SECS + 5));

        let stdin_str = req
            .stdin
            .as_ref()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());

        let payload = FlyExecPayload {
            command,
            timeout: timeout_secs,
            stdin: stdin_str,
        };

        let started_at = Instant::now();
        let wire = match self
            .run_raw_fly_exec(
                sandbox_id,
                &target,
                &session,
                &payload,
                http_timeout,
                DiagnosticStep::Exec,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                let exec_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    session.mode,
                    SandboxOperation::Exec,
                    &session.resources,
                    ReceiptTimings {
                        exec_ms: Some(exec_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        };

        let exec_ms = elapsed_ms_at_least_one(started_at, Instant::now());
        let (metered_ms, settled_resources) = self.settle_active_op_uptime_ms(
            sandbox_id,
            started_at,
            session.generation,
            exec_ms,
            &session.resources,
        );

        let stdout = decode_exec_stream_field(wire.stdout_b64, wire.stdout);
        let stderr = decode_exec_stream_field(wire.stderr_b64, wire.stderr);

        let output = ExecOutput {
            exit_code: wire.exit_code,
            stdout,
            stderr,
        };

        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &settled_resources,
            metered_ms,
            ReceiptTimings {
                exec_ms: Some(exec_ms),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(output, receipt))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.lookup_active_session(sandbox_id, SandboxOperation::WriteFile)?;
        if session.mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::WriteFile,
                &session.resources,
                ReceiptTimings::default(),
            ));
        }

        let validated_path = validate_workspace_path(&req.path).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::WriteFile,
                &session.resources,
                ReceiptTimings::default(),
            )
        })?;

        let target = self.resolve_target(
            Some(sandbox_id),
            session.mode,
            SandboxOperation::WriteFile,
            &session.resources,
        )?;

        let encoded = BASE64_STANDARD.encode(&req.contents);
        let payload = FlyExecPayload {
            command: vec![
                "sh".to_string(),
                "-lc".to_string(),
                "mkdir -p -- \"$(dirname -- \"$1\")\" && printf '%s' \"$2\" | base64 -d > \"$1\""
                    .to_string(),
                "sh".to_string(),
                validated_path,
                encoded,
            ],
            timeout: DEFAULT_EXEC_TIMEOUT_SECS,
            stdin: None,
        };

        let started_at = Instant::now();
        let wire = match self
            .run_raw_fly_exec(
                sandbox_id,
                &target,
                &session,
                &payload,
                Duration::from_secs(DEFAULT_EXEC_TIMEOUT_SECS + 5),
                DiagnosticStep::FileIo,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                let file_io_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    session.mode,
                    SandboxOperation::WriteFile,
                    &session.resources,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        };

        let file_io_ms = elapsed_ms_at_least_one(started_at, Instant::now());
        if wire.exit_code != 0 {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::WriteFile,
                &session.resources,
                ReceiptTimings {
                    file_io_ms: Some(file_io_ms),
                    ..ReceiptTimings::default()
                },
            ));
        }

        let (metered_ms, settled_resources) = self.settle_active_op_uptime_ms(
            sandbox_id,
            started_at,
            session.generation,
            file_io_ms,
            &session.resources,
        );
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &settled_resources,
            metered_ms,
            ReceiptTimings {
                file_io_ms: Some(file_io_ms),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new((), receipt))
    }

    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let session = self.lookup_active_session(sandbox_id, SandboxOperation::ReadFile)?;
        if session.mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::ReadFile,
                &session.resources,
                ReceiptTimings::default(),
            ));
        }

        let validated_path = validate_workspace_path(path).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::ReadFile,
                &session.resources,
                ReceiptTimings::default(),
            )
        })?;

        let target = self.resolve_target(
            Some(sandbox_id),
            session.mode,
            SandboxOperation::ReadFile,
            &session.resources,
        )?;

        let payload = FlyExecPayload {
            command: vec![
                "sh".to_string(),
                "-lc".to_string(),
                "test -f \"$1\" && base64 < \"$1\" | tr -d '\\r\\n'".to_string(),
                "sh".to_string(),
                validated_path,
            ],
            timeout: DEFAULT_EXEC_TIMEOUT_SECS,
            stdin: None,
        };

        let started_at = Instant::now();
        let wire = match self
            .run_raw_fly_exec(
                sandbox_id,
                &target,
                &session,
                &payload,
                Duration::from_secs(DEFAULT_EXEC_TIMEOUT_SECS + 5),
                DiagnosticStep::FileIo,
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                let file_io_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    session.mode,
                    SandboxOperation::ReadFile,
                    &session.resources,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        };

        let file_io_ms = elapsed_ms_at_least_one(started_at, Instant::now());
        if wire.exit_code != 0 {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::ReadFile,
                &session.resources,
                ReceiptTimings {
                    file_io_ms: Some(file_io_ms),
                    ..ReceiptTimings::default()
                },
            ));
        }

        let raw_b64 = wire.stdout_b64.or(wire.stdout).unwrap_or_default();
        let compact_b64: String = raw_b64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();

        let contents = BASE64_STANDARD.decode(&compact_b64).map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::ReadFile,
                &session.resources,
                ReceiptTimings {
                    file_io_ms: Some(file_io_ms),
                    ..ReceiptTimings::default()
                },
            )
        })?;

        let (metered_ms, settled_resources) = self.settle_active_op_uptime_ms(
            sandbox_id,
            started_at,
            session.generation,
            file_io_ms,
            &session.resources,
        );
        let response = FileReadResponse {
            path: path.to_string(),
            contents,
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &settled_resources,
            metered_ms,
            ReceiptTimings {
                file_io_ms: Some(file_io_ms),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(response, receipt))
    }

    async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let mut session = self.lookup_session(sandbox_id)?;
        let target = self.resolve_target(
            Some(sandbox_id),
            session.mode,
            SandboxOperation::Status,
            &session.resources,
        )?;
        if session.machine_id.is_empty() {
            match self
                .resolve_session_machine_id(sandbox_id, &target, &session, DiagnosticStep::Status)
                .await
            {
                Ok(FlySessionMachineLookup::Found(mid)) => session.machine_id = mid,
                Ok(
                    lookup @ (FlySessionMachineLookup::AppNotFound
                    | FlySessionMachineLookup::NotVisibleYet),
                ) => {
                    if lookup == FlySessionMachineLookup::AppNotFound {
                        let confirmed_absent_at = Instant::now();
                        if let Ok(mut guard) = self.sessions.write() {
                            if let Some(entry) = guard.get_mut(sandbox_id) {
                                if entry.cleanup_only {
                                    entry.runtime_stopped_at.get_or_insert(confirmed_absent_at);
                                    entry.reaper_confirmed = true;
                                    entry.reaper_done.store(true, Ordering::Release);
                                    entry.generation = entry.generation.saturating_add(1);
                                }
                            }
                        }
                    }
                    let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                        provider_id: PROVIDER_ID.to_string(),
                        sandbox_id: sandbox_id.to_string(),
                    });
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        session.mode,
                        SandboxOperation::Status,
                        &session.resources,
                        ReceiptTimings::default(),
                    ));
                }
                Err(err) => {
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        session.mode,
                        SandboxOperation::Status,
                        &session.resources,
                        ReceiptTimings::default(),
                    ));
                }
            }
        }

        let pre_get_generation = self
            .sessions
            .read()
            .ok()
            .and_then(|g| g.get(sandbox_id).map(|s| s.generation))
            .unwrap_or(session.generation);

        let status_url = format!(
            "{}/apps/{}/machines/{}",
            target.api_base_url, session.app_name, session.machine_id
        );
        let resp = match self
            .send_fly_request::<()>(
                &target,
                Method::GET,
                &status_url,
                None,
                None,
                DiagnosticStep::Status,
            )
            .await
        {
            Ok(r) => r,
            Err(err) => {
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    session.mode,
                    SandboxOperation::Status,
                    &session.resources,
                    ReceiptTimings::default(),
                ));
            }
        };

        let machine: FlyMachineWireResponse = resp.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Status,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::Status,
                &session.resources,
                ReceiptTimings::default(),
            )
        })?;

        let base_state = map_fly_machine_state(&machine.state);
        let current_exit_count = count_exit_events(&machine.events);
        let current_run_start = extract_latest_start_identity(&machine.events);
        let current_latest_exit = extract_latest_exit_identity(&machine.events);
        let visible_post_restart_exit = has_post_restart_exit_sequence(&machine.events);
        let exit_after_baseline =
            |pre_exit: &Option<FlyEventIdentity>, exit_baseline: usize| -> bool {
                match (pre_exit, &current_latest_exit) {
                    (None, Some(_)) => true,
                    (None, None) => current_exit_count > exit_baseline,
                    (Some(base_e), Some(cur_e))
                        if base_e.is_identifiable() && cur_e.is_identifiable() =>
                    {
                        cur_e.is_strictly_newer_or_distinct(base_e)
                    }
                    _ => current_exit_count > exit_baseline,
                }
            };
        let mut exit_occurred_after_drain =
            exit_after_baseline(&session.pre_drain_exit, session.drain_exit_baseline);
        let effective_draining = if let Ok(mut guard) = self.sessions.write() {
            if let Some(entry) = guard.get_mut(sandbox_id) {
                entry.observed_exit_count = current_exit_count;
                if let Some(ref cur_s) = current_run_start {
                    entry.observed_run_start = Some(cur_s.clone());
                }
                if let Some(ref cur_e) = current_latest_exit {
                    entry.observed_latest_exit = Some(cur_e.clone());
                }
                let post_drain_exit =
                    exit_after_baseline(&entry.pre_drain_exit, entry.drain_exit_baseline);
                exit_occurred_after_drain = post_drain_exit;
                if entry.in_flight_drains == 0 {
                    let subsequent_run_started =
                        match (&entry.drained_run_start, &current_run_start) {
                            (Some(base_s), Some(cur_s))
                                if base_s.is_identifiable() && cur_s.is_identifiable() =>
                            {
                                cur_s.is_strictly_newer_or_distinct(base_s)
                            }
                            _ => false,
                        } || (entry.pre_drain_exit.is_none() && visible_post_restart_exit)
                            || current_exit_count > entry.drain_exit_baseline.saturating_add(1);

                    let drained_run_already_exited = subsequent_run_started || post_drain_exit;

                    match (entry.draining, base_state) {
                        (FlyDrainState::None, _) => {}
                        (_, _) if subsequent_run_started => {
                            entry.draining = FlyDrainState::None;
                            entry.pre_drain_state = FlyDrainState::None;
                        }
                        (
                            FlyDrainState::Ambiguous | FlyDrainState::CompletedStop,
                            SandboxState::Running | SandboxState::Pending,
                        ) => {
                            entry.draining = FlyDrainState::None;
                            entry.pre_drain_state = FlyDrainState::None;
                        }
                        (
                            FlyDrainState::Confirmed,
                            SandboxState::Running | SandboxState::Pending,
                        ) if drained_run_already_exited => {
                            entry.draining = FlyDrainState::None;
                            entry.pre_drain_state = FlyDrainState::None;
                        }
                        (
                            FlyDrainState::Confirmed | FlyDrainState::Ambiguous,
                            SandboxState::Stopped | SandboxState::Failed,
                        ) if post_drain_exit || current_latest_exit.is_none() => {
                            entry.draining = FlyDrainState::CompletedStop;
                            entry.pre_drain_state = FlyDrainState::CompletedStop;
                        }
                        (
                            FlyDrainState::Confirmed | FlyDrainState::Ambiguous,
                            SandboxState::Stopped | SandboxState::Failed,
                        ) => {
                            entry.draining = FlyDrainState::None;
                            entry.pre_drain_state = FlyDrainState::None;
                        }
                        _ => {}
                    }
                }
                entry.draining
            } else {
                session.draining
            }
        } else {
            session.draining
        };

        let (raw_exit_code, oom_killed) = extract_latest_exit_metadata(&machine.events);
        let is_terminal_state = matches!(base_state, SandboxState::Stopped | SandboxState::Failed);
        let exit_code = if is_terminal_state {
            raw_exit_code
        } else {
            None
        };
        let (state, failure_code) = if oom_killed && is_terminal_state {
            (SandboxState::Failed, Some(FailureCode::OomKilled))
        } else if base_state == SandboxState::Failed {
            (
                SandboxState::Failed,
                Some(match session.mode {
                    WorkloadMode::Worker => FailureCode::WorkerEntrypointFailed,
                    WorkloadMode::Command => FailureCode::InternalError,
                }),
            )
        } else if session.mode == WorkloadMode::Worker && base_state == SandboxState::Stopped {
            match exit_code {
                Some(code) if code != 0 => {
                    if matches!(
                        effective_draining,
                        FlyDrainState::Confirmed
                            | FlyDrainState::CompletedStop
                            | FlyDrainState::Ambiguous
                    ) && exit_occurred_after_drain
                        && (code == 143 || code == 137)
                    {
                        (SandboxState::Stopped, None)
                    } else if code == 137 {
                        (SandboxState::Failed, Some(FailureCode::OomKilled))
                    } else {
                        (
                            SandboxState::Failed,
                            Some(FailureCode::WorkerEntrypointFailed),
                        )
                    }
                }
                _ => (SandboxState::Stopped, None),
            }
        } else {
            (base_state, None)
        };

        let outcome = match failure_code {
            Some(code) => ReceiptOutcome::failure(code, DiagnosticStep::Status),
            None => ReceiptOutcome::success(),
        };

        let _gate = self.settlement_gate.lock().await;
        let _ = self.flush_pending_cleanup_for_sandbox(sandbox_id).await;
        let now = Instant::now();
        let is_inactive_state = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        let (metered_ms, active_duration_ms, prior_resources, resolved_resources) = {
            let mut guard = self.sessions.write().map_err(|_| {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::InternalError,
                    DiagnosticStep::Status,
                );
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    session.mode,
                    SandboxOperation::Status,
                    &session.resources,
                    ReceiptTimings::default(),
                )
            })?;
            if let Some(entry) = guard.get_mut(sandbox_id) {
                let was_authoritative = pre_get_generation == entry.generation;
                let delta_ms = entry.settle_on_authoritative_status(
                    is_inactive_state,
                    pre_get_generation,
                    now,
                );
                let active_end = entry.runtime_stopped_at.unwrap_or(now);
                let active_ms = elapsed_ms_at_least_one(entry.created_at, active_end);
                let prior = entry.resources.clone();
                let next = if was_authoritative {
                    if let Some(obs) = merge_observed_fly_guest_resources(&machine, &prior) {
                        entry.resources = obs.clone();
                        obs
                    } else {
                        prior.clone()
                    }
                } else {
                    prior.clone()
                };
                (delta_ms, active_ms, prior, next)
            } else {
                let is_destroyed = self
                    .destroyed_sessions
                    .read()
                    .ok()
                    .is_some_and(|d| d.contains_key(sandbox_id));
                let active_ms = elapsed_ms_at_least_one(session.created_at, now);
                let prior = session.resources.clone();
                let next = merge_observed_fly_guest_resources(&machine, &prior)
                    .unwrap_or_else(|| prior.clone());
                (if is_destroyed { 0 } else { 1 }, active_ms, prior, next)
            }
        };
        drop(_gate);

        let status_snapshot = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: session.mode,
            state,
            exit_code,
            active_duration_ms: Some(active_duration_ms),
            failure_code,
            resources: Some(resolved_resources),
            peak_memory_mb: None,
        };

        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            session.mode,
            SandboxOperation::Status,
            &prior_resources,
            metered_ms,
            ReceiptTimings {
                active_duration_ms: Some(active_duration_ms),
                ..ReceiptTimings::default()
            },
            outcome,
        );

        Ok(OutcomeEnvelope::new(status_snapshot, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let session = self.lookup_session(sandbox_id)?;
        if session.mode != WorkloadMode::Worker {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Worker,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                session.mode,
                SandboxOperation::Drain,
                &session.resources,
                ReceiptTimings::default(),
            ));
        }

        let target = self.resolve_target(
            Some(sandbox_id),
            session.mode,
            SandboxOperation::Drain,
            &session.resources,
        )?;
        let mut session = session;
        if session.machine_id.is_empty() {
            match self
                .resolve_session_machine_id(sandbox_id, &target, &session, DiagnosticStep::Drain)
                .await
            {
                Ok(FlySessionMachineLookup::Found(mid)) => session.machine_id = mid,
                Ok(
                    FlySessionMachineLookup::AppNotFound | FlySessionMachineLookup::NotVisibleYet,
                ) => {
                    let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                        provider_id: PROVIDER_ID.to_string(),
                        sandbox_id: sandbox_id.to_string(),
                    });
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        session.mode,
                        SandboxOperation::Drain,
                        &session.resources,
                        ReceiptTimings::default(),
                    ));
                }
                Err(err) => {
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        session.mode,
                        SandboxOperation::Drain,
                        &session.resources,
                        ReceiptTimings::default(),
                    ));
                }
            }
        }

        let pre_drain_generation = self
            .sessions
            .read()
            .ok()
            .and_then(|g| g.get(sandbox_id).map(|s| s.generation))
            .unwrap_or(session.generation);
        let inspect_url = format!(
            "{}/apps/{}/machines/{}",
            target.api_base_url, session.app_name, session.machine_id
        );
        let mut snap_state_and_post_restart: Option<(SandboxState, bool)> = None;
        let mut pre_drain_snap: Option<FlyMachineWireResponse> = None;
        let mut pre_drain_at: Option<Instant> = None;
        if let Ok(resp) = self
            .send_fly_request::<()>(
                &target,
                Method::GET,
                &inspect_url,
                None,
                Some(Duration::from_secs(2)),
                DiagnosticStep::Drain,
            )
            .await
        {
            if let Ok(snap) = resp.json::<FlyMachineWireResponse>().await {
                let observed_at = Instant::now();
                let s_state = map_fly_machine_state(&snap.state);
                let s_post_restart = has_post_restart_exit_sequence(&snap.events);
                snap_state_and_post_restart = Some((s_state, s_post_restart));
                pre_drain_at = Some(observed_at);
                if let Ok(mut guard) = self.sessions.write() {
                    if let Some(entry) = guard.get_mut(sandbox_id) {
                        entry.observed_exit_count = count_exit_events(&snap.events);
                        if let Some(s) = extract_latest_start_identity(&snap.events) {
                            entry.observed_run_start = Some(s);
                        }
                        entry.observed_latest_exit = extract_latest_exit_identity(&snap.events);
                    }
                }
                pre_drain_snap = Some(snap);
            }
        }
        {
            let mut guard = self.sessions.write().map_err(|_| {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::InternalError,
                    DiagnosticStep::Drain,
                );
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    session.mode,
                    SandboxOperation::Drain,
                    &session.resources,
                    ReceiptTimings::default(),
                )
            })?;
            if let Some(entry) = guard.get_mut(sandbox_id) {
                if entry.in_flight_drains == 0 {
                    if let Some((snap_state, snap_post_restart)) = snap_state_and_post_restart {
                        let prior_exit_observed =
                            match (&entry.pre_drain_exit, &entry.observed_latest_exit) {
                                (None, Some(_)) => true,
                                (None, None) => {
                                    entry.observed_exit_count > entry.drain_exit_baseline
                                }
                                (Some(base_e), Some(cur_e))
                                    if base_e.is_identifiable() && cur_e.is_identifiable() =>
                                {
                                    cur_e.is_strictly_newer_or_distinct(base_e)
                                }
                                _ => entry.observed_exit_count > entry.drain_exit_baseline,
                            };
                        let subsequent_run_started =
                            match (&entry.drained_run_start, &entry.observed_run_start) {
                                (Some(base_s), Some(cur_s))
                                    if base_s.is_identifiable() && cur_s.is_identifiable() =>
                                {
                                    cur_s.is_strictly_newer_or_distinct(base_s)
                                }
                                _ => false,
                            } || (entry.pre_drain_exit.is_none() && snap_post_restart)
                                || entry.observed_exit_count
                                    > entry.drain_exit_baseline.saturating_add(1);
                        let restarted_since_prior_drain = subsequent_run_started
                            || match (entry.draining, snap_state) {
                                (
                                    FlyDrainState::Ambiguous | FlyDrainState::CompletedStop,
                                    SandboxState::Running | SandboxState::Pending,
                                ) => true,
                                (
                                    FlyDrainState::Confirmed,
                                    SandboxState::Running | SandboxState::Pending,
                                ) => prior_exit_observed,
                                (
                                    FlyDrainState::Confirmed | FlyDrainState::Ambiguous,
                                    SandboxState::Stopped | SandboxState::Failed,
                                ) if !prior_exit_observed
                                    && entry.observed_latest_exit.is_some() =>
                                {
                                    true
                                }
                                _ => false,
                            };
                        if restarted_since_prior_drain {
                            entry.draining = FlyDrainState::None;
                            entry.pre_drain_state = FlyDrainState::None;
                        }
                    }

                    let entry_already_drained = matches!(
                        entry.draining,
                        FlyDrainState::Confirmed | FlyDrainState::CompletedStop
                    );
                    entry.pre_drain_state = entry.draining;
                    if !entry_already_drained {
                        entry.drain_exit_baseline = entry.observed_exit_count;
                        entry.drained_run_start = entry.observed_run_start.clone();
                        entry.pre_drain_exit = entry.observed_latest_exit.clone();
                    }
                }
                let entry_already_drained = matches!(
                    entry.draining,
                    FlyDrainState::Confirmed | FlyDrainState::CompletedStop
                );
                entry.in_flight_drains = entry.in_flight_drains.saturating_add(1);
                entry.draining = if entry_already_drained {
                    entry.draining
                } else {
                    FlyDrainState::Ambiguous
                };
            }
        }
        let mut drain_guard = DrainInFlightGuard {
            sessions: &self.sessions,
            sandbox_id,
            completed: false,
        };

        let stop_url = format!(
            "{}/apps/{}/machines/{}/stop",
            target.api_base_url, session.app_name, session.machine_id
        );
        let payload = FlyStopPayload {
            signal: "SIGTERM",
            timeout: format!("{}s", session.drain_grace_secs),
        };

        let started_at = Instant::now();
        match self
            .send_fly_request(
                &target,
                Method::POST,
                &stop_url,
                Some(&payload),
                Some(Duration::from_secs(
                    session.drain_grace_secs.saturating_add(10),
                )),
                DiagnosticStep::Drain,
            )
            .await
        {
            Ok(_) => {
                if let Ok(mut guard) = self.sessions.write() {
                    if let Some(entry) = guard.get_mut(sandbox_id) {
                        entry.in_flight_drains = entry.in_flight_drains.saturating_sub(1);
                        if entry.draining != FlyDrainState::CompletedStop {
                            entry.draining = FlyDrainState::Confirmed;
                            entry.pre_drain_state = FlyDrainState::Confirmed;
                        }
                    }
                    drain_guard.completed = true;
                }
            }
            Err(err) => {
                if let Ok(mut guard) = self.sessions.write() {
                    if let Some(entry) = guard.get_mut(sandbox_id) {
                        entry.in_flight_drains = entry.in_flight_drains.saturating_sub(1);
                        if !matches!(
                            entry.draining,
                            FlyDrainState::Confirmed | FlyDrainState::CompletedStop
                        ) {
                            if err.upstream_status.is_some()
                                || err.code == FailureCode::NetworkBlocked
                            {
                                if entry.in_flight_drains == 0 {
                                    entry.draining = entry.pre_drain_state;
                                }
                            } else {
                                entry.draining = FlyDrainState::Ambiguous;
                                entry.pre_drain_state = FlyDrainState::Ambiguous;
                            }
                        }
                    }
                    drain_guard.completed = true;
                }
                let drain_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    session.mode,
                    SandboxOperation::Drain,
                    &session.resources,
                    ReceiptTimings {
                        drain_ms: Some(drain_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        }

        let _gate = self.settlement_gate.lock().await;
        let _ = self.flush_pending_cleanup_for_sandbox(sandbox_id).await;
        let now = Instant::now();
        let drain_ms = elapsed_ms_at_least_one(started_at, now);
        let (metered_ms, active_duration_ms, prior_drain_resources, drain_resources) = {
            if let Ok(mut guard) = self.sessions.write() {
                if let Some(entry) = guard.get_mut(sandbox_id) {
                    let delta_ms = match snap_state_and_post_restart {
                        Some((SandboxState::Stopped | SandboxState::Failed, _)) => entry
                            .settle_on_authoritative_status(
                                true,
                                pre_drain_generation,
                                pre_drain_at.unwrap_or(now),
                            ),
                        Some(_) if entry.runtime_stopped_at.is_some() => entry
                            .settle_active_exec_success(
                                pre_drain_at.unwrap_or(started_at),
                                pre_drain_generation,
                                now,
                            ),
                        _ => entry.settle_without_reopen(now),
                    };
                    let active_end = entry.runtime_stopped_at.unwrap_or(now);
                    let active_ms = elapsed_ms_at_least_one(entry.created_at, active_end);
                    let prior = entry.resources.clone();
                    let next = pre_drain_snap
                        .as_ref()
                        .and_then(|snap| merge_observed_fly_guest_resources(snap, &prior))
                        .inspect(|obs| {
                            entry.resources = obs.clone();
                        })
                        .unwrap_or_else(|| prior.clone());
                    (delta_ms, active_ms, prior, next)
                } else {
                    let is_destroyed = self
                        .destroyed_sessions
                        .read()
                        .ok()
                        .is_some_and(|d| d.contains_key(sandbox_id));
                    let active_ms = elapsed_ms_at_least_one(session.created_at, now);
                    (
                        if is_destroyed { 0 } else { drain_ms },
                        active_ms,
                        session.resources.clone(),
                        session.resources.clone(),
                    )
                }
            } else {
                (
                    drain_ms,
                    elapsed_ms_at_least_one(session.created_at, now),
                    session.resources.clone(),
                    session.resources.clone(),
                )
            }
        };
        drop(_gate);

        let status_snapshot = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state: SandboxState::Draining,
            exit_code: None,
            active_duration_ms: Some(active_duration_ms),
            failure_code: None,
            resources: Some(drain_resources),
            peak_memory_mb: None,
        };

        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &prior_drain_resources,
            metered_ms,
            ReceiptTimings {
                active_duration_ms: Some(active_duration_ms),
                drain_ms: Some(drain_ms),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(status_snapshot, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let mut session = self.lookup_session(sandbox_id)?;
        let target = self.resolve_target(
            Some(sandbox_id),
            session.mode,
            SandboxOperation::Destroy,
            &session.resources,
        )?;

        let started_at = Instant::now();
        let mut delete_confirmed = session.reaper_confirmed;
        if session.machine_id.is_empty() && !session.ephemeral_app {
            match self
                .resolve_session_machine_id(sandbox_id, &target, &session, DiagnosticStep::Teardown)
                .await
            {
                Ok(FlySessionMachineLookup::Found(mid)) => session.machine_id = mid,
                Ok(FlySessionMachineLookup::AppNotFound) => {
                    delete_confirmed = true;
                }
                Ok(FlySessionMachineLookup::NotVisibleYet) if session.reaper_confirmed => {
                    delete_confirmed = true;
                }
                Ok(FlySessionMachineLookup::NotVisibleYet) => {
                    let teardown_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::Provider5xx,
                        DiagnosticStep::Teardown,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        session.mode,
                        SandboxOperation::Destroy,
                        &session.resources,
                        ReceiptTimings {
                            teardown_ms: Some(teardown_ms),
                            ..ReceiptTimings::default()
                        },
                    ));
                }
                Err(err) => {
                    let teardown_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        session.mode,
                        SandboxOperation::Destroy,
                        &session.resources,
                        ReceiptTimings {
                            teardown_ms: Some(teardown_ms),
                            ..ReceiptTimings::default()
                        },
                    ));
                }
            }
        }
        if !session.machine_id.is_empty() {
            let delete_machine_url = format!(
                "{}/apps/{}/machines/{}?force=true",
                target.api_base_url, session.app_name, session.machine_id
            );

            if let Err(err) = self
                .send_fly_request::<()>(
                    &target,
                    Method::DELETE,
                    &delete_machine_url,
                    None,
                    None,
                    DiagnosticStep::Teardown,
                )
                .await
            {
                if err.upstream_status != Some(404) {
                    let teardown_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        session.mode,
                        SandboxOperation::Destroy,
                        &session.resources,
                        ReceiptTimings {
                            teardown_ms: Some(teardown_ms),
                            ..ReceiptTimings::default()
                        },
                    ));
                }
            }
            let machine_deleted_at = Instant::now();
            self.freeze_session_after_confirmed_machine_delete(
                sandbox_id,
                &session.app_name,
                session.ephemeral_app,
                machine_deleted_at,
            );
            session.machine_id.clear();
            delete_confirmed = true;
        }

        if session.ephemeral_app {
            let delete_app_url = format!("{}/apps/{}", target.api_base_url, session.app_name);
            if let Err(err) = self
                .send_fly_request::<()>(
                    &target,
                    Method::DELETE,
                    &delete_app_url,
                    None,
                    None,
                    DiagnosticStep::Teardown,
                )
                .await
            {
                if err.upstream_status != Some(404) {
                    let mut recovered_after_machine_del = false;
                    if session.machine_id.is_empty()
                        && matches!(err.upstream_status, Some(400 | 409 | 412 | 422))
                    {
                        if let Ok(FlySessionMachineLookup::Found(mid)) = self
                            .resolve_session_machine_id(
                                sandbox_id,
                                &target,
                                &session,
                                DiagnosticStep::Teardown,
                            )
                            .await
                        {
                            let del_m_url = format!(
                                "{}/apps/{}/machines/{}?force=true",
                                target.api_base_url, session.app_name, mid
                            );
                            let m_ok = match self
                                .send_fly_request::<()>(
                                    &target,
                                    Method::DELETE,
                                    &del_m_url,
                                    None,
                                    None,
                                    DiagnosticStep::Teardown,
                                )
                                .await
                            {
                                Ok(_) => true,
                                Err(e) => e.upstream_status == Some(404),
                            };
                            if m_ok {
                                let machine_deleted_at = Instant::now();
                                self.freeze_session_after_confirmed_machine_delete(
                                    sandbox_id,
                                    &session.app_name,
                                    session.ephemeral_app,
                                    machine_deleted_at,
                                );
                                recovered_after_machine_del = match self
                                    .send_fly_request::<()>(
                                        &target,
                                        Method::DELETE,
                                        &delete_app_url,
                                        None,
                                        None,
                                        DiagnosticStep::Teardown,
                                    )
                                    .await
                                {
                                    Ok(_) => true,
                                    Err(e) => e.upstream_status == Some(404),
                                };
                            }
                        }
                    }
                    if !recovered_after_machine_del {
                        let teardown_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                        return Err(self.attach_failure_receipt(
                            err,
                            Some(sandbox_id.to_string()),
                            session.mode,
                            SandboxOperation::Destroy,
                            &session.resources,
                            ReceiptTimings {
                                teardown_ms: Some(teardown_ms),
                                ..ReceiptTimings::default()
                            },
                        ));
                    }
                }
            }
            delete_confirmed = true;
        }

        let _gate = self.settlement_gate.lock().await;
        self.flush_pending_cleanup_for_sandbox(sandbox_id)
            .await
            .map_err(|err| {
                let teardown_ms = elapsed_ms_at_least_one(started_at, Instant::now());
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    session.mode,
                    SandboxOperation::Destroy,
                    &session.resources,
                    ReceiptTimings {
                        teardown_ms: Some(teardown_ms),
                        ..ReceiptTimings::default()
                    },
                )
            })?;
        let now = Instant::now();
        let teardown_ms = elapsed_ms_at_least_one(started_at, now);
        let (metered_ms, active_duration_ms, destroy_resources) = {
            let mut guard = self.sessions.write().map_err(|_| {
                HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::InternalError,
                    DiagnosticStep::Teardown,
                )
            })?;
            if let Some(mut removed) = guard.remove(sandbox_id) {
                if delete_confirmed {
                    removed.reaper_done.store(true, Ordering::Release);
                }
                let active_end = removed.runtime_stopped_at.unwrap_or(now);
                let active_ms = elapsed_ms_at_least_one(removed.created_at, active_end);
                let metered = removed.settle_without_reopen(now);
                let final_settled_us = removed.settled_runtime_us;
                if let Ok(mut d) = self.destroyed_sessions.write() {
                    if d.len() >= MAX_CLEANUP_ONLY_SESSIONS && !d.contains_key(sandbox_id) {
                        if let Some(evict) = d.keys().next().cloned() {
                            d.remove(&evict);
                        }
                    }
                    d.insert(
                        sandbox_id.to_string(),
                        GpuRuntimeStateSnapshot {
                            created_at_epoch_us: None,
                            settled_runtime_us: final_settled_us,
                            unbilled_carry_us: 0,
                            ttl_secs: None,
                            active: false,
                            destroyed: true,
                            generation: removed.generation.saturating_add(1),
                            cpu_memory_confirmed: true,
                        },
                    );
                }
                (metered, active_ms, removed.resources)
            } else {
                let is_destroyed = self
                    .destroyed_sessions
                    .read()
                    .ok()
                    .is_some_and(|d| d.contains_key(sandbox_id));
                (
                    if is_destroyed { 0 } else { teardown_ms },
                    elapsed_ms_at_least_one(session.created_at, now),
                    session.resources.clone(),
                )
            }
        };
        drop(_gate);
        fly_persisted_targets()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);
        fly_hydration_targets()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);

        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            session.mode,
            SandboxOperation::Destroy,
            &destroy_resources,
            metered_ms,
            ReceiptTimings {
                active_duration_ms: Some(active_duration_ms),
                teardown_ms: Some(teardown_ms),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new((), receipt))
    }
}

async fn settle_fly_reaper_completion(
    sessions: &RwLock<HashMap<String, FlySandboxSession>>,
    bg_sink_lock: &RwLock<Option<Arc<dyn ReceiptSink>>>,
    settlement_gate: &tokio::sync::Mutex<()>,
    catalog: Option<&PricingCatalog>,
    sid: &str,
    nonce: u128,
    stopped_now: Instant,
) {
    if let Ok(mut g) = sessions.write() {
        if let Some(s) = g.get_mut(sid) {
            if s.cleanup_only && s.cleanup_nonce == Some(nonce) {
                let was_running = s.runtime_stopped_at.is_none();
                s.runtime_stopped_at.get_or_insert(stopped_now);
                s.reaper_confirmed = true;
                if was_running {
                    s.generation = s.generation.saturating_add(1);
                }
            }
        }
    }
    let _gate = settlement_gate.lock().await;
    let bg_sink = bg_sink_lock.read().ok().and_then(|g| g.clone());
    if let Some(sink) = bg_sink {
        let prepared_rcpt = sessions.write().ok().and_then(|mut g| {
            g.get_mut(sid)
                .filter(|s| s.cleanup_only && s.cleanup_nonce == Some(nonce))
                .and_then(|s| s.prepare_or_get_cleanup_receipt(sid, catalog, stopped_now))
        });
        if let Some(rcpt) = prepared_rcpt {
            if sink.emit(&rcpt).await.is_ok() {
                if let Ok(mut g) = sessions.write() {
                    if let Some(s) = g.get_mut(sid) {
                        if s.cleanup_only && s.cleanup_nonce == Some(nonce) {
                            s.pending_cleanup_settlement = None;
                        }
                    }
                }
            }
        }
    }
}

fn fly_observed_gpu_satisfies_request(machine: &FlyMachineWireResponse, req_gpu: &GpuSpec) -> bool {
    let Some(guest) = machine.config.as_ref().and_then(|c| c.guest.as_ref()) else {
        return true;
    };
    if let Some(obs_count) = guest.gpus {
        if obs_count < req_gpu.count {
            return false;
        }
    }
    if let Some(raw_kind) = guest
        .gpu_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Some(obs_canon) = fly_gpu_kind_to_canonical(raw_kind) else {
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

fn merge_observed_fly_guest_resources(
    machine: &FlyMachineWireResponse,
    base: &ResourceSpec,
) -> Option<ResourceSpec> {
    let g = machine.config.as_ref()?.guest.as_ref()?;
    let obs_cpu = g.cpus.filter(|&c| c > 0).map(f64::from);
    let obs_mem = g.memory_mb.filter(|&m| m > 0);
    let observed_model = g
        .gpu_kind
        .as_deref()
        .and_then(fly_gpu_kind_to_canonical)
        .map(str::to_string);
    if obs_cpu.is_none() && obs_mem.is_none() && g.gpus.is_none() && observed_model.is_none() {
        return None;
    }
    let fallback_gpu = base.gpu.as_ref();
    let gpu = match g.gpus {
        Some(0) => None,
        Some(count) => Some(GpuSpec {
            model: observed_model.or_else(|| fallback_gpu.and_then(|fg| fg.model.clone())),
            count,
            min_vram_gb: fallback_gpu.and_then(|fg| fg.min_vram_gb),
        }),
        None => match (observed_model, fallback_gpu) {
            (Some(model), fb) => Some(GpuSpec {
                model: Some(model),
                count: fb.map(|fg| fg.count).unwrap_or(1),
                min_vram_gb: fb.and_then(|fg| fg.min_vram_gb),
            }),
            (None, Some(fb)) => Some(fb.clone()),
            (None, None) => None,
        },
    };
    Some(ResourceSpec {
        vcpu: obs_cpu.unwrap_or(base.vcpu),
        memory_mb: obs_mem.unwrap_or(base.memory_mb),
        disk_mb: base.disk_mb,
        gpu,
    })
}

fn elapsed_ms_at_least_one(start: Instant, end: Instant) -> u64 {
    end.checked_duration_since(start)
        .map(|d| (d.as_millis() as u64).max(1))
        .unwrap_or(1)
}

fn is_safe_url_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 128
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_workspace_path(path: &str) -> Result<String, HourglassError> {
    if path.is_empty() || path.contains('\0') || path.contains('\\') {
        return Err(HourglassError::provider(
            PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        ));
    }

    let rel = path.strip_prefix("/workspace/").ok_or_else(|| {
        HourglassError::provider(
            PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        )
    })?;

    let mut clean_segments = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            ));
        }
        clean_segments.push(seg);
    }

    if clean_segments.is_empty() {
        return Err(HourglassError::provider(
            PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        ));
    }

    Ok(format!("/workspace/{}", clean_segments.join("/")))
}

fn build_fly_exec_command(req: &ExecRequest) -> Result<Vec<String>, HourglassError> {
    if req.argv.is_empty() || req.argv.iter().any(|arg| arg.contains('\0')) {
        return Err(HourglassError::provider(
            PROVIDER_ID,
            FailureCode::InternalError,
            DiagnosticStep::Exec,
        ));
    }

    let guest_env = req.env.expose_for_guest_injection();
    for (k, v) in guest_env {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            ));
        }
    }

    if let Some(cwd) = &req.cwd {
        if cwd.is_empty() || cwd.contains('\0') {
            return Err(HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            ));
        }
        let mut cmd = vec![
            "sh".to_string(),
            "-c".to_string(),
            "cd -- \"$1\" && shift && exec \"$@\"".to_string(),
            "sh".to_string(),
            cwd.clone(),
        ];
        if !guest_env.is_empty() {
            cmd.push("env".to_string());
            for (k, v) in guest_env {
                cmd.push(format!("{k}={v}"));
            }
        }
        cmd.extend(req.argv.iter().cloned());
        return Ok(cmd);
    }

    if !guest_env.is_empty() {
        let mut cmd = Vec::with_capacity(1 + guest_env.len() + req.argv.len());
        cmd.push("env".to_string());
        for (k, v) in guest_env {
            cmd.push(format!("{k}={v}"));
        }
        cmd.extend(req.argv.iter().cloned());
        return Ok(cmd);
    }

    Ok(req.argv.clone())
}

fn decode_exec_stream_field(b64_field: Option<String>, raw_field: Option<String>) -> Vec<u8> {
    if let Some(b64) = b64_field {
        let trimmed: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if let Ok(decoded) = BASE64_STANDARD.decode(&trimmed) {
            return decoded;
        }
    }
    raw_field.map(String::into_bytes).unwrap_or_default()
}

fn map_fly_machine_state(raw_state: &str) -> SandboxState {
    match raw_state.trim().to_ascii_lowercase().as_str() {
        "created" | "starting" | "replacing" => SandboxState::Pending,
        "started" => SandboxState::Running,
        "stopping" | "suspending" => SandboxState::Draining,
        "stopped" | "suspended" | "destroyed" | "destroying" => SandboxState::Stopped,
        "failed" => SandboxState::Failed,
        _ => SandboxState::Failed,
    }
}

fn count_exit_events(events: &[FlyMachineEventWire]) -> usize {
    events
        .iter()
        .filter(|ev| ev.event_type.eq_ignore_ascii_case("exit"))
        .count()
}

fn is_start_boundary_event(event_type: &str) -> bool {
    event_type.eq_ignore_ascii_case("start")
        || event_type.eq_ignore_ascii_case("restart")
        || event_type.eq_ignore_ascii_case("launch")
        || event_type.eq_ignore_ascii_case("replace")
}

fn is_run_boundary_event(event_type: &str) -> bool {
    event_type.eq_ignore_ascii_case("exit") || is_start_boundary_event(event_type)
}

fn select_newest_matching_event<F>(
    events: &[FlyMachineEventWire],
    mut pred: F,
) -> Option<&FlyMachineEventWire>
where
    F: FnMut(&FlyMachineEventWire) -> bool,
{
    let matched: Vec<(usize, &FlyMachineEventWire)> = events
        .iter()
        .enumerate()
        .filter(|(_, ev)| pred(ev))
        .collect();
    if !matched.is_empty() && matched.iter().all(|(_, ev)| ev.timestamp.is_some()) {
        matched
            .into_iter()
            .max_by_key(|(idx, ev)| (ev.timestamp.unwrap_or_default(), std::cmp::Reverse(*idx)))
            .map(|(_, ev)| ev)
    } else {
        matched.first().map(|(_, ev)| *ev)
    }
}

fn extract_latest_start_identity(events: &[FlyMachineEventWire]) -> Option<FlyEventIdentity> {
    select_newest_matching_event(events, |ev| is_start_boundary_event(&ev.event_type))
        .map(FlyEventIdentity::from_wire)
}

fn extract_latest_exit_identity(events: &[FlyMachineEventWire]) -> Option<FlyEventIdentity> {
    select_newest_matching_event(events, |ev| ev.event_type.eq_ignore_ascii_case("exit"))
        .map(FlyEventIdentity::from_wire)
}

/// Returns `true` when the visible newest-first `events` slice proves at least two distinct runs
/// exited (`exit_newest` -> `start/restart` -> `exit_older`).
fn has_post_restart_exit_sequence(events: &[FlyMachineEventWire]) -> bool {
    let mut ordered: Vec<(usize, &FlyMachineEventWire)> = events
        .iter()
        .enumerate()
        .filter(|(_, ev)| is_run_boundary_event(&ev.event_type))
        .collect();
    if ordered.len() < 3 {
        return false;
    }
    if ordered.iter().all(|(_, ev)| ev.timestamp.is_some()) {
        ordered
            .sort_by_key(|(idx, ev)| (std::cmp::Reverse(ev.timestamp.unwrap_or_default()), *idx));
    }
    let mut phase = 0_u8;
    for (_, ev) in ordered {
        match phase {
            0 if ev.event_type.eq_ignore_ascii_case("exit") => phase = 1,
            1 if is_start_boundary_event(&ev.event_type) => phase = 2,
            2 if ev.event_type.eq_ignore_ascii_case("exit") => return true,
            _ => {}
        }
    }
    false
}

fn extract_latest_exit_metadata(events: &[FlyMachineEventWire]) -> (Option<i32>, bool) {
    // Fly's Machines API returns `events` newest-first (`events[0]` is most recent) and
    // attaches a millisecond `timestamp` to each event. Prefer explicit timestamps when
    // present across all run-boundary events (breaking ties by earliest newest-first index),
    // and otherwise select the first run-boundary event in upstream newest-first order.
    // If a `start`/`restart`/`launch` event is newer than any historical `exit`, the
    // current machine execution has not produced an exit event yet.
    if let Some(ev) =
        select_newest_matching_event(events, |ev| is_run_boundary_event(&ev.event_type))
    {
        if ev.event_type.eq_ignore_ascii_case("exit") {
            if let Some(req) = &ev.request {
                if let Some(exit_ev) = &req.exit_event {
                    return (exit_ev.exit_code, exit_ev.oom_killed.unwrap_or(false));
                }
            }
        }
    }
    (None, false)
}

async fn read_bounded_snippet(mut resp: Response, max_bytes: usize) -> Vec<u8> {
    let mut snippet = Vec::with_capacity(max_bytes.min(256));
    while snippet.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - snippet.len();
                let take = chunk.len().min(remaining);
                snippet.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    snippet
}

/// Classifies an upstream Fly HTTP status and bounded response snippet into a closed [`FailureCode`]
/// without retaining, formatting, or logging any portion of `bounded_snippet`.
fn classify_fly_upstream_failure(
    status: u16,
    step: DiagnosticStep,
    bounded_snippet: &[u8],
) -> FailureCode {
    match status {
        401 | 403 => return FailureCode::AuthFailed,
        429 => return FailureCode::QuotaExceeded,
        408 | 504 => {
            return match step {
                DiagnosticStep::Exec => FailureCode::ExecTimeout,
                DiagnosticStep::FileIo => FailureCode::FileIoError,
                DiagnosticStep::WorkerBoot => FailureCode::WorkerNeverReady,
                DiagnosticStep::Drain => FailureCode::DrainDeadlineExceeded,
                _ => FailureCode::ProvisionTimeout,
            };
        }
        _ => {}
    }

    if matches!(step, DiagnosticStep::Provision | DiagnosticStep::WorkerBoot) {
        let lower = String::from_utf8_lossy(bounded_snippet).to_ascii_lowercase();
        let has_explicit_pull_signal = lower.contains("manifest")
            || lower.contains("pull")
            || lower.contains("registry")
            || lower.contains("image not found")
            || lower.contains("invalid image")
            || lower.contains("unable to fetch image");
        let has_4xx_image_signal = (400..500).contains(&status) && lower.contains("image");
        drop(lower);

        if has_explicit_pull_signal || has_4xx_image_signal {
            return FailureCode::ImagePullFailed;
        }
    }

    HourglassError::from_upstream_status(PROVIDER_ID, status, step).code
}

fn classify_reqwest_transport_error(err: &reqwest::Error, step: DiagnosticStep) -> HourglassError {
    let code = if err.is_timeout() {
        match step {
            DiagnosticStep::Exec => FailureCode::ExecTimeout,
            DiagnosticStep::FileIo => FailureCode::FileIoError,
            DiagnosticStep::WorkerBoot => FailureCode::WorkerNeverReady,
            DiagnosticStep::Drain => FailureCode::DrainDeadlineExceeded,
            _ => FailureCode::ProvisionTimeout,
        }
    } else if err.is_connect() {
        FailureCode::NetworkBlocked
    } else {
        FailureCode::InternalError
    };
    HourglassError::provider(PROVIDER_ID, code, step)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::{json, Value};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::*;
    use crate::config::HourglassConfig;
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_canary_scrubbing_conformance,
        run_mode_aware_conformance, DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;

    const TEST_FLY_CTRL_TOKEN: &str = "fm2_ctrl_secret_token_a1b2c3d4";

    #[derive(Debug, Clone)]
    struct RecordedFlyRequest {
        method: String,
        path: String,
        query: Option<String>,
        authorization: Option<String>,
        body_json: Option<Value>,
    }

    #[derive(Debug, Clone)]
    struct MockFlyMachineRecord {
        id: String,
        name: Option<String>,
        state: String,
        image: String,
        env: BTreeMap<String, String>,
        files: BTreeMap<String, Vec<u8>>,
        events: Vec<Value>,
        last_stop_signal: Option<String>,
        last_stop_timeout: Option<String>,
    }

    #[derive(Debug, Clone)]
    struct FaultRule {
        method: &'static str,
        path_contains: &'static str,
        status: u16,
        body: String,
    }

    #[derive(Clone, Default)]
    struct StatefulMockFlyServer {
        state: Arc<Mutex<MockFlyServerState>>,
    }

    #[derive(Default)]
    struct MockFlyServerState {
        next_id: u64,
        next_event_ts_ms: i64,
        apps: BTreeMap<String, String>,
        machines: BTreeMap<(String, String), MockFlyMachineRecord>,
        requests: Vec<RecordedFlyRequest>,
        faults: Vec<FaultRule>,
        stop_delay: Option<(Duration, bool)>,
    }

    impl MockFlyServerState {
        fn alloc_event_ts_ms(&mut self) -> i64 {
            if self.next_event_ts_ms == 0 {
                self.next_event_ts_ms = 1_700_000_000_000;
            }
            self.next_event_ts_ms += 100;
            self.next_event_ts_ms
        }
    }

    impl StatefulMockFlyServer {
        fn new_with_preexisting_app(app_name: &str) -> Self {
            let srv = Self::default();
            srv.state
                .lock()
                .expect("mock state lock")
                .apps
                .insert(app_name.to_string(), "personal".to_string());
            srv
        }

        fn add_fault(&self, rule: FaultRule) {
            self.state
                .lock()
                .expect("mock state lock")
                .faults
                .push(rule);
        }

        fn clear_faults(&self) {
            self.state.lock().expect("mock state lock").faults.clear();
        }

        fn set_stop_delay(&self, delay: Option<(Duration, bool)>) {
            self.state.lock().expect("mock state lock").stop_delay = delay;
        }

        fn recorded_requests(&self) -> Vec<RecordedFlyRequest> {
            self.state.lock().expect("mock state lock").requests.clone()
        }

        fn set_machine_exit(
            &self,
            app_name: &str,
            machine_id: &str,
            new_state: &str,
            exit_code: Option<i32>,
            oom_killed: Option<bool>,
        ) {
            let mut guard = self.state.lock().expect("mock state lock");
            let ts = guard.alloc_event_ts_ms();
            let record = guard
                .machines
                .get_mut(&(app_name.to_string(), machine_id.to_string()))
                .expect("mock machine exists");
            record.state = new_state.to_string();
            let mut exit_event = serde_json::Map::new();
            if let Some(code) = exit_code {
                exit_event.insert("exit_code".to_string(), json!(code));
            }
            if let Some(oom) = oom_killed {
                exit_event.insert("oom_killed".to_string(), json!(oom));
            }
            // Fly's Machines API returns `events` newest-first (`events[0]` is most recent).
            record.events.insert(
                0,
                json!({
                    "type": "exit",
                    "status": new_state,
                    "timestamp": ts,
                    "request": {
                        "exit_event": Value::Object(exit_event)
                    }
                }),
            );
        }

        fn set_machine_restarted(&self, app_name: &str, machine_id: &str) {
            let mut guard = self.state.lock().expect("mock state lock");
            let ts = guard.alloc_event_ts_ms();
            let record = guard
                .machines
                .get_mut(&(app_name.to_string(), machine_id.to_string()))
                .expect("mock machine exists");
            record.state = "started".to_string();
            record.events.insert(
                0,
                json!({
                    "type": "start",
                    "status": "started",
                    "timestamp": ts
                }),
            );
        }

        fn set_machine_state_and_raw_events(
            &self,
            app_name: &str,
            machine_id: &str,
            new_state: &str,
            events: Vec<Value>,
        ) {
            let mut guard = self.state.lock().expect("mock state lock");
            let record = guard
                .machines
                .get_mut(&(app_name.to_string(), machine_id.to_string()))
                .expect("mock machine exists");
            record.state = new_state.to_string();
            record.events = events;
        }
    }

    impl Respond for StatefulMockFlyServer {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let method_str = request.method.as_str().to_string();
            let path = request.url.path().to_string();
            let query = request.url.query().map(str::to_string);
            let auth_hdr = request
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body_json: Option<Value> = serde_json::from_slice(&request.body).ok();

            let mut state = self.state.lock().expect("mock state lock");
            state.requests.push(RecordedFlyRequest {
                method: method_str.clone(),
                path: path.clone(),
                query: query.clone(),
                authorization: auth_hdr.clone(),
                body_json: body_json.clone(),
            });

            // Check auth header presence on all Fly v1 routes.
            let Some(auth) = auth_hdr.as_deref() else {
                return ResponseTemplate::new(401).set_body_json(json!({
                    "error": "missing Authorization header"
                }));
            };
            if !auth.starts_with("Bearer ") && !auth.starts_with("FlyV1 ") {
                return ResponseTemplate::new(401).set_body_json(json!({
                    "error": "invalid Authorization scheme"
                }));
            }

            for fault in &state.faults {
                if fault.method == method_str && path.contains(fault.path_contains) {
                    return ResponseTemplate::new(fault.status).set_body_string(fault.body.clone());
                }
            }

            let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
            match (method_str.as_str(), segments.as_slice()) {
                // POST /v1/apps
                ("POST", ["v1", "apps"]) => {
                    let Some(payload) = &body_json else {
                        return ResponseTemplate::new(400);
                    };
                    let app_name = payload["app_name"].as_str().unwrap_or_default().to_string();
                    let org_slug = payload["org_slug"]
                        .as_str()
                        .unwrap_or("personal")
                        .to_string();
                    state.apps.insert(app_name.clone(), org_slug);
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": app_name,
                        "created_at": 1700000000
                    }))
                }
                // DELETE /v1/apps/{app}
                ("DELETE", ["v1", "apps", app]) => {
                    if state.apps.remove(*app).is_some() {
                        ResponseTemplate::new(202)
                    } else {
                        ResponseTemplate::new(404)
                    }
                }
                // GET /v1/apps/{app}/machines
                ("GET", ["v1", "apps", app, "machines"]) => {
                    if !state.apps.contains_key(*app) {
                        return ResponseTemplate::new(404);
                    }
                    let list: Vec<Value> = state
                        .machines
                        .iter()
                        .filter(|((a, _), _)| a == app)
                        .map(|(_, m)| {
                            json!({
                                "id": m.id,
                                "name": m.name,
                                "state": m.state,
                                "events": m.events
                            })
                        })
                        .collect();
                    ResponseTemplate::new(200).set_body_json(list)
                }
                // POST /v1/apps/{app}/machines
                ("POST", ["v1", "apps", app, "machines"]) => {
                    let Some(payload) = &body_json else {
                        return ResponseTemplate::new(400);
                    };
                    state.next_id += 1;
                    let machine_id = format!("148ed72a9c{:04x}", state.next_id);
                    let machine_name = payload["name"].as_str().map(str::to_string);
                    let image = payload["config"]["image"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    let env: BTreeMap<String, String> = payload["config"]
                        .get("env")
                        .and_then(|e| serde_json::from_value(e.clone()).ok())
                        .unwrap_or_default();

                    let start_ts = state.alloc_event_ts_ms();
                    let record = MockFlyMachineRecord {
                        id: machine_id.clone(),
                        name: machine_name.clone(),
                        state: "created".to_string(),
                        image: image.clone(),
                        env: env.clone(),
                        files: BTreeMap::new(),
                        events: vec![json!({
                            "type": "start",
                            "status": "started",
                            "timestamp": start_ts
                        })],
                        last_stop_signal: None,
                        last_stop_timeout: None,
                    };
                    state
                        .machines
                        .insert(((*app).to_string(), machine_id.clone()), record);

                    // Real Fly API echoes `config.env` in Machine responses!
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": machine_id,
                        "state": "created",
                        "region": payload["region"],
                        "config": {
                            "image": image,
                            "env": env
                        }
                    }))
                }
                // GET /v1/apps/{app}/machines/{id}/wait
                ("GET", ["v1", "apps", app, "machines", id, "wait"]) => {
                    let wanted_state = query
                        .as_deref()
                        .unwrap_or_default()
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("state="))
                        .unwrap_or("started");
                    let Some(machine) = state
                        .machines
                        .get_mut(&((*app).to_string(), (*id).to_string()))
                    else {
                        return ResponseTemplate::new(404);
                    };
                    machine.state = wanted_state.to_string();
                    ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
                }
                // GET /v1/apps/{app}/machines/{id}
                ("GET", ["v1", "apps", app, "machines", id]) => {
                    let Some(machine) =
                        state.machines.get(&((*app).to_string(), (*id).to_string()))
                    else {
                        return ResponseTemplate::new(404);
                    };
                    // Echo `config.env` just like Fly's real GET machine endpoint to verify scrubbing!
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": machine.id,
                        "state": machine.state,
                        "config": {
                            "image": machine.image,
                            "env": machine.env
                        },
                        "events": machine.events
                    }))
                }
                // POST /v1/apps/{app}/machines/{id}/exec
                ("POST", ["v1", "apps", app, "machines", id, "exec"]) => {
                    let Some(machine) = state
                        .machines
                        .get_mut(&((*app).to_string(), (*id).to_string()))
                    else {
                        return ResponseTemplate::new(404);
                    };
                    let cmd: Vec<String> = body_json
                        .as_ref()
                        .and_then(|b| b.get("command"))
                        .and_then(|c| serde_json::from_value(c.clone()).ok())
                        .unwrap_or_default();

                    let (exit_code, stdout, stderr) = simulate_mock_fly_exec(machine, &cmd);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exit_code": exit_code,
                        "stdout": stdout,
                        "stderr": stderr
                    }))
                }
                // POST /v1/apps/{app}/machines/{id}/stop
                ("POST", ["v1", "apps", app, "machines", id, "stop"]) => {
                    let stop_delay = state.stop_delay;
                    let Some(machine) = state
                        .machines
                        .get_mut(&((*app).to_string(), (*id).to_string()))
                    else {
                        return ResponseTemplate::new(404);
                    };
                    let accept_stop = stop_delay.map(|(_, accept)| accept).unwrap_or(true);
                    if accept_stop && machine.state != "stopped" && machine.state != "destroyed" {
                        machine.state = "stopping".to_string();
                        machine.last_stop_signal = body_json
                            .as_ref()
                            .and_then(|b| b["signal"].as_str())
                            .map(str::to_string);
                        machine.last_stop_timeout = body_json
                            .as_ref()
                            .and_then(|b| b["timeout"].as_str())
                            .map(str::to_string);
                    }
                    let resp = ResponseTemplate::new(200).set_body_json(json!({ "ok": true }));
                    if let Some((delay, _)) = stop_delay {
                        resp.set_delay(delay)
                    } else {
                        resp
                    }
                }
                // DELETE /v1/apps/{app}/machines/{id}
                ("DELETE", ["v1", "apps", app, "machines", id]) => {
                    if !query.as_deref().unwrap_or_default().contains("force=true") {
                        return ResponseTemplate::new(400).set_body_json(json!({
                            "error": "expected force=true"
                        }));
                    }
                    if state
                        .machines
                        .remove(&((*app).to_string(), (*id).to_string()))
                        .is_some()
                    {
                        ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
                    } else {
                        ResponseTemplate::new(404)
                    }
                }
                _ => ResponseTemplate::new(404),
            }
        }
    }

    fn simulate_mock_fly_exec(
        machine: &mut MockFlyMachineRecord,
        cmd: &[String],
    ) -> (i32, String, String) {
        // Base64 write_file via `/exec`:
        // ["sh", "-lc", "mkdir -p ... | base64 -d > \"$1\"", "sh", path, b64]
        if cmd.len() == 6 && cmd[0] == "sh" && cmd[1] == "-lc" && cmd[2].contains("base64 -d") {
            let target_path = &cmd[4];
            let encoded = &cmd[5];
            return match BASE64_STANDARD.decode(encoded) {
                Ok(bytes) => {
                    machine.files.insert(target_path.clone(), bytes);
                    (0, String::new(), String::new())
                }
                Err(_) => (1, String::new(), "base64 decode error".to_string()),
            };
        }

        // Base64 read_file via `/exec`:
        // ["sh", "-lc", "test -f \"$1\" && base64 < \"$1\" | tr -d '\\r\\n'", "sh", path]
        if cmd.len() == 5 && cmd[0] == "sh" && cmd[1] == "-lc" && cmd[2].contains("base64 <") {
            let target_path = &cmd[4];
            return match machine.files.get(target_path) {
                Some(bytes) => {
                    // Insert line wraps at 76 chars to verify whitespace-tolerant decoding too.
                    let raw = BASE64_STANDARD.encode(bytes);
                    let wrapped = raw
                        .as_bytes()
                        .chunks(76)
                        .map(|c| std::str::from_utf8(c).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join("\n");
                    (0, wrapped, String::new())
                }
                None => (1, String::new(), String::new()),
            };
        }

        // Strip `cwd` / `env` wrapper prefixes if present.
        let mut idx = 0;
        if cmd.len() >= 5 && cmd[0] == "sh" && cmd[1] == "-c" && cmd[2].starts_with("cd -- ") {
            idx = 5;
        }
        if idx < cmd.len() && cmd[idx] == "env" {
            idx += 1;
            while idx < cmd.len() && cmd[idx].contains('=') {
                idx += 1;
            }
        }
        let inner = &cmd[idx..];
        if inner.len() >= 3 && inner[1] == "-c" {
            let script = inner[2].trim();
            if let Some(rest) = script.strip_prefix("printf ") {
                let text = rest.trim_matches('\'').trim_matches('"').to_string();
                return (0, text, String::new());
            }
            if let Some(rest) = script.strip_prefix("echo ") {
                let mut text = rest.trim_matches('\'').trim_matches('"').to_string();
                text.push('\n');
                return (0, text, String::new());
            }
        }
        (0, String::new(), String::new())
    }

    fn make_fly_provider(base_url: &str, token: &str, app_name: Option<&str>) -> FlyProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.fly.enabled = true;
        cfg.providers.fly.org_slug = Some("acme-org".to_string());
        cfg.providers.fly.region = Some("sjc".to_string());
        cfg.providers.fly.app_name = app_name.map(str::to_string);
        cfg.providers.fly.api_base_url = Some(format!("{base_url}/v1"));

        let fly_cfg = cfg.providers.fly.clone();
        let env_map = BTreeMap::from([("FLY_API_TOKEN".to_string(), token.to_string())]);
        let cred_source = Arc::new(
            EnvConfigCredentialSource::with_env_map(cfg, env_map).expect("valid credential source"),
        );

        FlyProvider::new(cred_source, fly_cfg)
    }

    #[tokio::test]
    async fn fly_provider_passes_mode_aware_conformance_in_command_and_worker_modes() {
        let mock_server = MockServer::start().await;
        let fly_api = StatefulMockFlyServer::new_with_preexisting_app("hg-shared-app");
        Mock::given(wiremock::matchers::any())
            .respond_with(fly_api.clone())
            .mount(&mock_server)
            .await;

        let provider = make_fly_provider(
            &mock_server.uri(),
            TEST_FLY_CTRL_TOKEN,
            Some("hg-shared-app"),
        );

        let caps = provider.capabilities();
        assert_eq!(caps.provider_id, "fly");
        assert_eq!(caps.os_environment, OsEnvironment::Linux);
        assert_eq!(caps.isolation_tier, IsolationTier::MicroVm);
        assert_eq!(caps.egress_modes, vec![EgressCapability::Full]);
        assert!(!caps.secret_proxy_supported);
        assert!(caps.zero_ambient_credentials);
        assert!(caps.warm_pool_supported);
        assert!(caps.snapshot_pause_supported);
        assert!(caps.command_mode);
        assert!(caps.worker_mode);

        let receipts = run_mode_aware_conformance(&provider, "ubuntu:24.04")
            .await
            .expect("Fly mode-aware conformance (Command + Worker) must pass");
        assert_eq!(receipts.len(), 10);

        for rcpt in &receipts {
            assert_eq!(rcpt.provider, "fly");
            assert_eq!(rcpt.cost.billing_model, BillingModel::Uptime);
            assert_eq!(
                rcpt.cost.pricing_catalog_version,
                crate::DEFAULT_PRICING_CATALOG_VERSION
            );
            assert!(rcpt.cost.catalog_estimated_cost_usd > 0.0);
            assert!(rcpt.resources.vcpu_seconds > 0.0);
            assert!(rcpt.resources.memory_gb_seconds > 0.0);
            assert_no_canary_leak(rcpt, TEST_FLY_CTRL_TOKEN, "Fly control token check");
        }

        // Verify wire details on recorded requests:
        let recorded = fly_api.recorded_requests();
        let create_reqs: Vec<_> = recorded
            .iter()
            .filter(|r| r.method == "POST" && r.path == "/v1/apps/hg-shared-app/machines")
            .collect();
        assert_eq!(create_reqs.len(), 2);

        // 1st create = Command mode (`["sleep", "infinity"]`)
        let cmd_body = create_reqs[0]
            .body_json
            .as_ref()
            .expect("command create JSON");
        assert_eq!(cmd_body["region"], "sjc");
        assert_eq!(cmd_body["config"]["restart"]["policy"], "no");
        assert_eq!(
            cmd_body["config"]["init"]["cmd"],
            json!(["sleep", "infinity"])
        );
        assert_eq!(cmd_body["config"]["guest"]["cpu_kind"], "shared");
        assert_eq!(cmd_body["config"]["guest"]["cpus"], 1);
        assert_eq!(cmd_body["config"]["guest"]["memory_mb"], 512);

        // 2nd create = Worker mode (`req.entrypoint` + SIGTERM drain)
        let worker_body = create_reqs[1]
            .body_json
            .as_ref()
            .expect("worker create JSON");
        assert_eq!(
            worker_body["config"]["init"]["entrypoint"],
            json!(["/bin/sh", "-c", "sleep 30"])
        );
        let stop_req = recorded
            .iter()
            .find(|r| r.method == "POST" && r.path.ends_with("/stop"))
            .expect("worker drain must call POST /stop");
        let stop_body = stop_req.body_json.as_ref().expect("stop JSON");
        assert_eq!(stop_body["signal"], "SIGTERM");
        assert_eq!(stop_body["timeout"], "5s");

        let wait_req = recorded
            .iter()
            .find(|r| r.method == "GET" && r.path.ends_with("/wait"))
            .expect("create must call GET /wait?state=started");
        assert_eq!(wait_req.query.as_deref(), Some("state=started"));

        let delete_machine_req = recorded
            .iter()
            .find(|r| r.method == "DELETE" && r.path.contains("/machines/"))
            .expect("destroy must call DELETE /machines/{id}?force=true");
        assert_eq!(delete_machine_req.query.as_deref(), Some("force=true"));
    }

    #[tokio::test]
    async fn fly_provider_passes_canary_scrubbing_conformance_on_500_and_422_echoing_env_and_token()
    {
        let canary = DEFAULT_CANARY_SECRET;

        // Healthy server (also echoes `config.env` on 200 OK!)
        let healthy_server = MockServer::start().await;
        let healthy_api = StatefulMockFlyServer::default();
        Mock::given(wiremock::matchers::any())
            .respond_with(healthy_api.clone())
            .mount(&healthy_server)
            .await;
        // Exercise ephemeral app lifecycle (`app_name: None` -> POST /apps + DELETE /apps/{app})
        let healthy_provider = make_fly_provider(&healthy_server.uri(), TEST_FLY_CTRL_TOKEN, None);

        // Failing 500 server echoing both guest canary secret AND FLY_API_TOKEN!
        let failing_500_server = MockServer::start().await;
        let failing_500_api = StatefulMockFlyServer::new_with_preexisting_app("hg-fail-500");
        failing_500_api.add_fault(FaultRule {
            method: "POST",
            path_contains: "/machines",
            status: 500,
            body: format!(
                r#"{{"error":"machine launch panic","auth_header":"Bearer {TEST_FLY_CTRL_TOKEN}","config":{{"image":"alpine:3.20","env":{{"CANARY_SECRET_KEY":"{canary}"}}}}}}"#
            ),
        });
        Mock::given(wiremock::matchers::any())
            .respond_with(failing_500_api)
            .mount(&failing_500_server)
            .await;
        let failing_500_provider = make_fly_provider(
            &failing_500_server.uri(),
            TEST_FLY_CTRL_TOKEN,
            Some("hg-fail-500"),
        );

        run_canary_scrubbing_conformance(
            &healthy_provider,
            &failing_500_provider,
            "alpine:3.20",
            canary,
        )
        .await
        .expect("canary scrubbing conformance against Fly 500 must pass");

        // Verify ephemeral app creation & cleanup happened on healthy_provider:
        let healthy_reqs = healthy_api.recorded_requests();
        assert!(
            healthy_reqs
                .iter()
                .any(|r| r.method == "POST" && r.path == "/v1/apps"),
            "ephemeral Fly app should be created via POST /v1/apps"
        );
        assert!(
            healthy_reqs.iter().any(|r| r.method == "DELETE"
                && r.path.starts_with("/v1/apps/hg-sbx-")
                && !r.path.contains("/machines/")),
            "ephemeral Fly app should be deleted on destroy"
        );

        // Also explicitly verify 500 mapped to retryable `Provider5xx` with zero control-token leak,
        // and 422 echoing canary + control token also scrubs 100%!
        let mut req = CreateSandboxRequest::command("alpine:3.20");
        req.env.insert("WORKER_SECRET", canary);

        let err_500 = failing_500_provider
            .create(&req)
            .await
            .expect_err("500 must fail");
        assert_eq!(err_500.failure_code(), FailureCode::Provider5xx);
        assert!(err_500.is_retryable());
        assert_error_no_canary_leak(&err_500, canary, "Fly 500 guest canary");
        assert_error_no_canary_leak(&err_500, TEST_FLY_CTRL_TOKEN, "Fly 500 control token");
        assert!(err_500.receipt().is_some());

        let failing_422_server = MockServer::start().await;
        let failing_422_api = StatefulMockFlyServer::new_with_preexisting_app("hg-fail-422");
        failing_422_api.add_fault(FaultRule {
            method: "POST",
            path_contains: "/machines",
            status: 422,
            body: format!(
                r#"{{"error":"unprocessable machine spec","token":"{TEST_FLY_CTRL_TOKEN}","env_dump":"WORKER_SECRET={canary}"}}"#
            ),
        });
        Mock::given(wiremock::matchers::any())
            .respond_with(failing_422_api)
            .mount(&failing_422_server)
            .await;
        let failing_422_provider = make_fly_provider(
            &failing_422_server.uri(),
            TEST_FLY_CTRL_TOKEN,
            Some("hg-fail-422"),
        );

        let err_422 = failing_422_provider
            .create(&req)
            .await
            .expect_err("422 must fail");
        assert_error_no_canary_leak(&err_422, canary, "Fly 422 guest canary");
        assert_error_no_canary_leak(&err_422, TEST_FLY_CTRL_TOKEN, "Fly 422 control token");
        assert!(err_422.receipt().is_some());
    }

    #[tokio::test]
    async fn fly_429_maps_to_retryable_quota_exceeded_and_manifest_unknown_maps_to_image_pull_failed(
    ) {
        let canary = DEFAULT_CANARY_SECRET;

        // 1. 429 -> QuotaExceeded (retryable)
        let quota_server = MockServer::start().await;
        let quota_api = StatefulMockFlyServer::new_with_preexisting_app("hg-quota");
        quota_api.add_fault(FaultRule {
            method: "POST",
            path_contains: "/machines",
            status: 429,
            body: format!(r#"{{"error":"rate limit exceeded","env":"{canary}"}}"#),
        });
        Mock::given(wiremock::matchers::any())
            .respond_with(quota_api)
            .mount(&quota_server)
            .await;
        let quota_provider =
            make_fly_provider(&quota_server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-quota"));

        let mut req = CreateSandboxRequest::command("ubuntu:24.04");
        req.env.insert("CANARY", canary);
        let err_429 = quota_provider
            .create(&req)
            .await
            .expect_err("429 must return QuotaExceeded");
        assert_eq!(err_429.failure_code(), FailureCode::QuotaExceeded);
        assert_eq!(err_429.diagnostic_step(), DiagnosticStep::Provision);
        assert!(err_429.is_retryable());
        assert_error_no_canary_leak(&err_429, canary, "429 error scrubbing");
        let rcpt_429 = err_429.receipt().expect("attached failure receipt on 429");
        assert!(!rcpt_429.outcome.ok);
        assert_eq!(
            rcpt_429.outcome.failure_code,
            Some(FailureCode::QuotaExceeded)
        );

        // 2. `manifest unknown` -> ImagePullFailed (non-retryable) with canary scrubbed
        let img_server = MockServer::start().await;
        let img_api = StatefulMockFlyServer::new_with_preexisting_app("hg-img");
        img_api.add_fault(FaultRule {
            method: "POST",
            path_contains: "/machines",
            status: 422,
            body: format!(
                r#"{{"error":"failed to resolve reference: manifest unknown for registry-1.docker.io/nope:latest","env":"{canary}"}}"#
            ),
        });
        Mock::given(wiremock::matchers::any())
            .respond_with(img_api)
            .mount(&img_server)
            .await;
        let img_provider =
            make_fly_provider(&img_server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-img"));

        let err_img = img_provider
            .create(&req)
            .await
            .expect_err("manifest unknown must return ImagePullFailed");
        assert_eq!(err_img.failure_code(), FailureCode::ImagePullFailed);
        assert!(!err_img.is_retryable());
        assert_error_no_canary_leak(&err_img, canary, "manifest unknown scrubbing");
    }

    #[tokio::test]
    async fn control_token_never_enters_guest_env_and_flyv1_header_is_preserved_verbatim() {
        let mock_server = MockServer::start().await;
        let fly_api = StatefulMockFlyServer::new_with_preexisting_app("hg-isolation");
        Mock::given(wiremock::matchers::any())
            .respond_with(fly_api.clone())
            .mount(&mock_server)
            .await;

        let flyv1_token = "FlyV1 fm2_macaroon_secret_xyz987";
        let provider = make_fly_provider(&mock_server.uri(), flyv1_token, Some("hg-isolation"));

        let mut req = CreateSandboxRequest::command("alpine:3.20");
        req.env.insert("GUEST_WORKLOAD_KEY", "workload_val_123");
        req.resources = ResourceSpec::new(2.0, 300); // 300 MiB rounds to valid 512 MiB

        let created = provider.create(&req).await.expect("create succeeds");
        let sandbox_id = created.data.sandbox_id;

        // Verify path traversal & null bytes fail locally before touching `/exec` over HTTP!
        let before_count = fly_api.recorded_requests().len();
        for bad_path in [
            "/etc/passwd",
            "/workspace/../etc/shadow",
            "/workspace",
            "relative/path.txt",
            "/workspace/bad\0file.bin",
        ] {
            let err = provider
                .read_file(&sandbox_id, bad_path)
                .await
                .expect_err("path escape must be rejected");
            assert_eq!(err.failure_code(), FailureCode::FileIoError);
            assert_eq!(err.diagnostic_step(), DiagnosticStep::FileIo);
            assert!(err.receipt().is_some());
        }
        assert_eq!(
            fly_api.recorded_requests().len(),
            before_count,
            "invalid workspace paths must fail locally without issuing /exec HTTP calls"
        );

        provider
            .destroy(&sandbox_id)
            .await
            .expect("destroy succeeds");

        let recorded = fly_api.recorded_requests();
        let create_call = recorded
            .iter()
            .find(|r| r.method == "POST" && r.path == "/v1/apps/hg-isolation/machines")
            .expect("captured POST /machines");

        // `FlyV1 ...` token must be sent directly without `Bearer ` prefixing.
        assert_eq!(
            create_call.authorization.as_deref(),
            Some("FlyV1 fm2_macaroon_secret_xyz987")
        );

        let body = create_call.body_json.as_ref().expect("JSON body");
        let sent_env = body["config"]["env"]
            .as_object()
            .expect("config.env object");
        assert_eq!(sent_env.len(), 1);
        assert_eq!(sent_env["GUEST_WORKLOAD_KEY"], "workload_val_123");
        assert!(!sent_env.contains_key("FLY_API_TOKEN"));
        let serialized_body = serde_json::to_string(body).unwrap();
        assert!(!serialized_body.contains("fm2_macaroon_secret_xyz987"));

        // Guest memory_mb was rounded from 300 -> 512 and cpus = 2.
        assert_eq!(body["config"]["guest"]["cpus"], 2);
        assert_eq!(body["config"]["guest"]["memory_mb"], 512);
    }

    #[tokio::test]
    async fn fly_provider_exercises_command_and_worker_failure_families_and_state_mappings() {
        use crate::error::FailureFamily;

        // 1. Guest resource normalization across shared & performance classes.
        assert_eq!(
            normalize_fly_guest(&ResourceSpec::new(0.5, 128), FlyCpuKind::Shared),
            FlyGuestSpec {
                cpu_kind: "shared".to_string(),
                cpus: 1,
                memory_mb: 256,
                gpus: None,
                gpu_kind: None,
            }
        );
        assert_eq!(
            normalize_fly_guest(&ResourceSpec::new(3.0, 600), FlyCpuKind::Shared),
            FlyGuestSpec {
                cpu_kind: "shared".to_string(),
                cpus: 4,
                memory_mb: 768,
                gpus: None,
                gpu_kind: None,
            }
        );
        assert_eq!(
            normalize_fly_guest(&ResourceSpec::new(12.0, 2000), FlyCpuKind::Shared),
            FlyGuestSpec {
                cpu_kind: "performance".to_string(),
                cpus: 16,
                memory_mb: 16384,
                gpus: None,
                gpu_kind: None,
            }
        );

        // 2. Fly machine state string mapping.
        assert_eq!(map_fly_machine_state("created"), SandboxState::Pending);
        assert_eq!(map_fly_machine_state("starting"), SandboxState::Pending);
        assert_eq!(map_fly_machine_state("started"), SandboxState::Running);
        assert_eq!(map_fly_machine_state("stopping"), SandboxState::Draining);
        assert_eq!(map_fly_machine_state("stopped"), SandboxState::Stopped);
        assert_eq!(map_fly_machine_state("destroyed"), SandboxState::Stopped);
        assert_eq!(map_fly_machine_state("failed"), SandboxState::Failed);

        // 3. WorkerEntrypointFailed when Worker mode has empty entrypoint.
        let mock_server = MockServer::start().await;
        let fly_api = StatefulMockFlyServer::new_with_preexisting_app("hg-families");
        Mock::given(wiremock::matchers::any())
            .respond_with(fly_api.clone())
            .mount(&mock_server)
            .await;
        let provider =
            make_fly_provider(&mock_server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-families"));

        let empty_worker_req = CreateSandboxRequest::worker("ubuntu:24.04", Vec::new());
        let entry_err = provider
            .spawn_worker(&empty_worker_req)
            .await
            .expect_err("empty worker entrypoint must fail");
        assert_eq!(
            entry_err.failure_code(),
            FailureCode::WorkerEntrypointFailed
        );
        assert_eq!(entry_err.failure_code().family(), FailureFamily::Worker);
        assert!(entry_err.receipt().is_some());

        // 4. WorkerNeverReady when `/wait?state=started` times out (504) during `spawn_worker`.
        let wait_timeout_server = MockServer::start().await;
        let wait_timeout_api = StatefulMockFlyServer::new_with_preexisting_app("hg-wait-to");
        wait_timeout_api.add_fault(FaultRule {
            method: "GET",
            path_contains: "/wait",
            status: 504,
            body: format!(
                r#"{{"error":"machine wait deadline","secret":"{DEFAULT_CANARY_SECRET}"}}"#
            ),
        });
        Mock::given(wiremock::matchers::any())
            .respond_with(wait_timeout_api)
            .mount(&wait_timeout_server)
            .await;
        let wait_timeout_provider = make_fly_provider(
            &wait_timeout_server.uri(),
            TEST_FLY_CTRL_TOKEN,
            Some("hg-wait-to"),
        );

        let mut worker_req = CreateSandboxRequest::worker(
            "ubuntu:24.04",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        );
        worker_req
            .env
            .insert("WORKER_SECRET", DEFAULT_CANARY_SECRET);
        let never_ready_err = wait_timeout_provider
            .spawn_worker(&worker_req)
            .await
            .expect_err("worker wait 504 must return WorkerNeverReady");
        assert_eq!(
            never_ready_err.failure_code(),
            FailureCode::WorkerNeverReady
        );
        assert_eq!(
            never_ready_err.failure_code().family(),
            FailureFamily::Worker
        );
        assert_error_no_canary_leak(&never_ready_err, DEFAULT_CANARY_SECRET, "WorkerNeverReady");

        // 5. DrainDeadlineExceeded when `POST /stop` times out (504) during Worker `drain`.
        let worker_created = provider
            .spawn_worker(&worker_req)
            .await
            .expect("worker spawn succeeds");
        let worker_id = worker_created.data.sandbox_id.clone();

        // Calling Command-mode `exec` on a Worker sandbox must fail cleanly without panicking.
        let wrong_mode_err = provider
            .exec(&worker_id, &ExecRequest::new(["echo", "hi"]))
            .await
            .expect_err("exec on Worker sandbox must reject");
        assert_eq!(
            wrong_mode_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );

        fly_api.add_fault(FaultRule {
            method: "POST",
            path_contains: "/stop",
            status: 504,
            body: format!(r#"{{"error":"stop timeout","secret":"{DEFAULT_CANARY_SECRET}"}}"#),
        });
        let drain_err = provider
            .drain(&worker_id)
            .await
            .expect_err("504 on /stop must return DrainDeadlineExceeded");
        assert_eq!(drain_err.failure_code(), FailureCode::DrainDeadlineExceeded);
        assert_eq!(drain_err.failure_code().family(), FailureFamily::Worker);
        assert_error_no_canary_leak(&drain_err, DEFAULT_CANARY_SECRET, "DrainDeadlineExceeded");

        // 6. ExecTimeout (Command family) when `/exec` returns 504 on a Command sandbox.
        let cmd_server = MockServer::start().await;
        let cmd_api = StatefulMockFlyServer::new_with_preexisting_app("hg-cmd-to");
        Mock::given(wiremock::matchers::any())
            .respond_with(cmd_api.clone())
            .mount(&cmd_server)
            .await;
        let cmd_provider =
            make_fly_provider(&cmd_server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-cmd-to"));
        let cmd_created = cmd_provider
            .create(&CreateSandboxRequest::command("alpine:3.20"))
            .await
            .expect("command create succeeds");
        let cmd_id = cmd_created.data.sandbox_id.clone();

        // Calling Worker-mode `drain` on a Command sandbox must fail cleanly without panicking.
        let bad_drain = cmd_provider
            .drain(&cmd_id)
            .await
            .expect_err("drain on Command sandbox must reject");
        assert_eq!(bad_drain.failure_code(), FailureCode::CapabilityUnsatisfied);

        cmd_api.add_fault(FaultRule {
            method: "POST",
            path_contains: "/exec",
            status: 504,
            body: format!(
                r#"{{"error":"exec deadline exceeded","secret":"{DEFAULT_CANARY_SECRET}"}}"#
            ),
        });
        let exec_to_err = cmd_provider
            .exec(&cmd_id, &ExecRequest::new(["sleep", "999"]))
            .await
            .expect_err("504 on /exec must return ExecTimeout");
        assert_eq!(exec_to_err.failure_code(), FailureCode::ExecTimeout);
        assert_eq!(exec_to_err.failure_code().family(), FailureFamily::Command);
        assert_error_no_canary_leak(&exec_to_err, DEFAULT_CANARY_SECRET, "ExecTimeout");
    }

    #[tokio::test]
    async fn fly_status_promotes_oom_killed_and_nonzero_worker_exits_while_respecting_graceful_drain(
    ) {
        let canary = DEFAULT_CANARY_SECRET;
        let mock_server = MockServer::start().await;
        let fly_api = StatefulMockFlyServer::new_with_preexisting_app("hg-exit-parity");
        Mock::given(wiremock::matchers::any())
            .respond_with(fly_api.clone())
            .mount(&mock_server)
            .await;

        let provider = make_fly_provider(
            &mock_server.uri(),
            TEST_FLY_CTRL_TOKEN,
            Some("hg-exit-parity"),
        );

        let make_worker_req = || {
            let mut req = CreateSandboxRequest::worker(
                "ubuntu:24.04",
                vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
            );
            req.env.insert("WORKER_SECRET", canary);
            req
        };

        // 1a. OOM-killed in Command mode (`state: "stopped"`, `oom_killed: true`, `exit_code: 137`)
        //     -> `SandboxState::Failed` + `Some(FailureCode::OomKilled)`.
        let mut cmd_req = CreateSandboxRequest::command("ubuntu:24.04");
        cmd_req.env.insert("CMD_SECRET", canary);
        let cmd_oom = provider.create(&cmd_req).await.expect("create command");
        let cmd_oom_id = cmd_oom.data.sandbox_id;
        let cmd_oom_mid = cmd_oom.data.provider_instance_id.expect("machine id");
        fly_api.set_machine_exit(
            "hg-exit-parity",
            &cmd_oom_mid,
            "stopped",
            Some(137),
            Some(true),
        );

        let cmd_oom_status = provider
            .status(&cmd_oom_id)
            .await
            .expect("command OOM status");
        assert_no_canary_leak(&cmd_oom_status, canary, "Command OOM status");
        assert_eq!(cmd_oom_status.data.state, SandboxState::Failed);
        assert_eq!(
            cmd_oom_status.data.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert_eq!(cmd_oom_status.data.exit_code, Some(137));
        assert!(!cmd_oom_status.receipt.outcome.ok);
        assert_eq!(
            cmd_oom_status.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );

        // 1b. OOM-killed in Worker mode (`state: "stopped"`, `oom_killed: true`, `exit_code: 137`)
        //     -> `SandboxState::Failed` + `Some(FailureCode::OomKilled)`.
        let worker_oom = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn worker for OOM");
        let worker_oom_id = worker_oom.data.sandbox_id;
        let worker_oom_mid = worker_oom.data.provider_instance_id.expect("machine id");
        fly_api.set_machine_exit(
            "hg-exit-parity",
            &worker_oom_mid,
            "stopped",
            Some(137),
            Some(true),
        );

        let worker_oom_status = provider
            .status(&worker_oom_id)
            .await
            .expect("worker OOM status");
        assert_no_canary_leak(&worker_oom_status, canary, "Worker OOM status");
        assert_eq!(worker_oom_status.data.state, SandboxState::Failed);
        assert_eq!(
            worker_oom_status.data.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert_eq!(worker_oom_status.data.exit_code, Some(137));
        assert!(!worker_oom_status.receipt.outcome.ok);
        assert_eq!(
            worker_oom_status.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );

        // 2. Non-zero Worker exit (`state: "stopped"`, `oom_killed: false`, `exit_code: 1`)
        //    -> `SandboxState::Failed` + `Some(FailureCode::WorkerEntrypointFailed)`.
        let worker_crash = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn worker for crash");
        let worker_crash_id = worker_crash.data.sandbox_id;
        let worker_crash_mid = worker_crash.data.provider_instance_id.expect("machine id");
        fly_api.set_machine_exit(
            "hg-exit-parity",
            &worker_crash_mid,
            "stopped",
            Some(1),
            Some(false),
        );

        let crash_status = provider
            .status(&worker_crash_id)
            .await
            .expect("worker crash status");
        assert_no_canary_leak(&crash_status, canary, "Worker crash status");
        assert_eq!(crash_status.data.state, SandboxState::Failed);
        assert_eq!(
            crash_status.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert_eq!(crash_status.data.exit_code, Some(1));
        assert!(!crash_status.receipt.outcome.ok);
        assert_eq!(
            crash_status.receipt.outcome.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );

        // 3a. Worker `exit_code: 137` WITHOUT `drain()` (`oom_killed: false`)
        //     -> `SandboxState::Failed` + `Some(FailureCode::OomKilled)`.
        let worker_sigkill = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn worker for unexpected 137");
        let worker_sigkill_id = worker_sigkill.data.sandbox_id;
        let worker_sigkill_mid = worker_sigkill
            .data
            .provider_instance_id
            .expect("machine id");
        fly_api.set_machine_exit(
            "hg-exit-parity",
            &worker_sigkill_mid,
            "stopped",
            Some(137),
            Some(false),
        );

        let sigkill_status = provider
            .status(&worker_sigkill_id)
            .await
            .expect("worker unexpected 137 status");
        assert_no_canary_leak(&sigkill_status, canary, "Worker unexpected 137 status");
        assert_eq!(sigkill_status.data.state, SandboxState::Failed);
        assert_eq!(
            sigkill_status.data.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert_eq!(sigkill_status.data.exit_code, Some(137));

        // 3b. Worker AFTER `drain()` exiting with `143` (SIGTERM) or `137` (SIGKILL after grace)
        //     -> `SandboxState::Stopped` + `None`.
        for drain_exit_code in [143, 137] {
            let drained_worker = provider
                .spawn_worker(&make_worker_req())
                .await
                .expect("spawn worker for graceful drain");
            let drained_id = drained_worker.data.sandbox_id;
            let drained_mid = drained_worker
                .data
                .provider_instance_id
                .expect("machine id");

            let drain_env = provider.drain(&drained_id).await.expect("drain worker");
            assert_eq!(drain_env.data.state, SandboxState::Draining);

            fly_api.set_machine_exit(
                "hg-exit-parity",
                &drained_mid,
                "stopped",
                Some(drain_exit_code),
                Some(false),
            );

            let post_drain_status = provider
                .status(&drained_id)
                .await
                .expect("post-drain worker status");
            assert_no_canary_leak(&post_drain_status, canary, "Post-drain worker status");
            assert_eq!(post_drain_status.data.state, SandboxState::Stopped);
            assert_eq!(post_drain_status.data.failure_code, None);
            assert_eq!(post_drain_status.data.exit_code, Some(drain_exit_code));
            assert!(post_drain_status.receipt.outcome.ok);
            assert_eq!(post_drain_status.receipt.outcome.failure_code, None);
        }

        // 4. Clean Worker stop (`state: "stopped"`, `oom_killed: false`, `exit_code: 0`)
        //    -> `SandboxState::Stopped` + `None`.
        let clean_worker = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn worker for clean exit");
        let clean_id = clean_worker.data.sandbox_id;
        let clean_mid = clean_worker.data.provider_instance_id.expect("machine id");
        fly_api.set_machine_exit(
            "hg-exit-parity",
            &clean_mid,
            "stopped",
            Some(0),
            Some(false),
        );

        let clean_status = provider
            .status(&clean_id)
            .await
            .expect("clean worker stop status");
        assert_no_canary_leak(&clean_status, canary, "Clean worker stop status");
        assert_eq!(clean_status.data.state, SandboxState::Stopped);
        assert_eq!(clean_status.data.failure_code, None);
        assert_eq!(clean_status.data.exit_code, Some(0));
        assert!(clean_status.receipt.outcome.ok);
        assert_eq!(clean_status.receipt.outcome.failure_code, None);
    }

    #[tokio::test]
    async fn fly_failed_or_timed_out_drain_does_not_mask_subsequent_worker_oom() {
        let canary = DEFAULT_CANARY_SECRET;
        let mock_server = MockServer::start().await;
        let fly_api = StatefulMockFlyServer::new_with_preexisting_app("hg-drain-recovery");
        Mock::given(wiremock::matchers::any())
            .respond_with(fly_api.clone())
            .mount(&mock_server)
            .await;

        let short_read_client = Client::builder()
            .read_timeout(Duration::from_millis(50))
            .build()
            .expect("valid reqwest client");
        let provider = make_fly_provider(
            &mock_server.uri(),
            TEST_FLY_CTRL_TOKEN,
            Some("hg-drain-recovery"),
        )
        .with_http_client(short_read_client);

        let make_worker_req = || {
            let mut req = CreateSandboxRequest::worker(
                "ubuntu:24.04",
                vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
            );
            req.env.insert("WORKER_SECRET", canary);
            req
        };

        // 1. Rejected `drain()` (`HTTP 500` on `POST /stop`) must restore `FlyDrainState::None`
        //    so a subsequent worker `exit_code = 137` (`oom_killed: false`) classifies as
        //    `SandboxState::Failed` + `FailureCode::OomKilled` + `!outcome.ok`.
        let rejected_worker = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn worker for rejected drain");
        let rejected_id = rejected_worker.data.sandbox_id;
        let rejected_mid = rejected_worker
            .data
            .provider_instance_id
            .expect("machine id");

        fly_api.add_fault(FaultRule {
            method: "POST",
            path_contains: "/stop",
            status: 500,
            body: format!(r#"{{"error":"internal stop failure","secret":"{canary}"}}"#),
        });
        let rejected_err = provider
            .drain(&rejected_id)
            .await
            .expect_err("500 on POST /stop must fail drain");
        assert_eq!(rejected_err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(rejected_err.upstream_status, Some(500));
        assert_error_no_canary_leak(&rejected_err, canary, "Rejected drain 500 scrubbing");
        fly_api.clear_faults();

        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &rejected_mid,
            "stopped",
            Some(137),
            Some(false),
        );
        let post_reject_status = provider
            .status(&rejected_id)
            .await
            .expect("status after rejected drain + exit 137");
        assert_no_canary_leak(&post_reject_status, canary, "Post-reject OOM status");
        assert_eq!(post_reject_status.data.state, SandboxState::Failed);
        assert_eq!(
            post_reject_status.data.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert_eq!(post_reject_status.data.exit_code, Some(137));
        assert!(!post_reject_status.receipt.outcome.ok);
        assert_eq!(
            post_reject_status.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );

        // 2a. Transport-ambiguous `drain()` timeout where Fly DID accept stop and machine
        //     subsequently stops with `137` (`oom_killed: false`) -> `SandboxState::Stopped`.
        let accepted_timeout_worker = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn worker for accepted ambiguous drain");
        let accepted_timeout_id = accepted_timeout_worker.data.sandbox_id;
        let accepted_timeout_mid = accepted_timeout_worker
            .data
            .provider_instance_id
            .expect("machine id");

        fly_api.set_stop_delay(Some((Duration::from_millis(200), true)));
        let ambig_err = provider
            .drain(&accepted_timeout_id)
            .await
            .expect_err("delayed POST /stop must hit client timeout");
        assert_eq!(ambig_err.failure_code(), FailureCode::DrainDeadlineExceeded);
        assert_eq!(ambig_err.upstream_status, None);
        fly_api.set_stop_delay(None);

        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &accepted_timeout_mid,
            "stopped",
            Some(137),
            Some(false),
        );
        let ambig_stopped_status = provider
            .status(&accepted_timeout_id)
            .await
            .expect("status after ambiguous drain accepted stop");
        assert_eq!(ambig_stopped_status.data.state, SandboxState::Stopped);
        assert_eq!(ambig_stopped_status.data.failure_code, None);
        assert!(ambig_stopped_status.receipt.outcome.ok);

        // 2b. Transport-ambiguous `drain()` timeout cleared once `status()` observes the machine
        //     still `"started"` (`Running`), followed by later `exit_code = 137` ->
        //     `SandboxState::Failed` + `FailureCode::OomKilled` + `!outcome.ok`.
        let unaccepted_timeout_worker = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn worker for unaccepted ambiguous drain");
        let unaccepted_timeout_id = unaccepted_timeout_worker.data.sandbox_id;
        let unaccepted_timeout_mid = unaccepted_timeout_worker
            .data
            .provider_instance_id
            .expect("machine id");

        fly_api.set_stop_delay(Some((Duration::from_millis(200), false)));
        let ambig_err_2 = provider
            .drain(&unaccepted_timeout_id)
            .await
            .expect_err("delayed POST /stop must hit client timeout");
        assert_eq!(
            ambig_err_2.failure_code(),
            FailureCode::DrainDeadlineExceeded
        );
        assert_eq!(ambig_err_2.upstream_status, None);
        fly_api.set_stop_delay(None);

        let running_status = provider
            .status(&unaccepted_timeout_id)
            .await
            .expect("status while machine still started");
        assert_eq!(running_status.data.state, SandboxState::Running);
        assert_eq!(running_status.data.failure_code, None);
        assert!(running_status.receipt.outcome.ok);

        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &unaccepted_timeout_mid,
            "stopped",
            Some(137),
            Some(false),
        );
        let later_oom_status = provider
            .status(&unaccepted_timeout_id)
            .await
            .expect("status after later exit 137");
        assert_no_canary_leak(&later_oom_status, canary, "Later OOM status");
        assert_eq!(later_oom_status.data.state, SandboxState::Failed);
        assert_eq!(
            later_oom_status.data.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert_eq!(later_oom_status.data.exit_code, Some(137));
        assert!(!later_oom_status.receipt.outcome.ok);
        assert_eq!(
            later_oom_status.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );

        // -------------------------------------------------------------------------
        // 4. Confirmed drain -> brief `Running` (still pending stop) keeps Confirmed ->
        //    `Stopped` (exit 143) -> restarted `Running` clears drain -> later unrelated
        //    exit 143 / 137 (without oom_killed) reports `Failed`!
        // -------------------------------------------------------------------------
        let restarted_worker = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn restarted worker");
        let restarted_id = restarted_worker.data.sandbox_id;
        let restarted_mid = restarted_worker
            .data
            .provider_instance_id
            .expect("machine id");

        // Configure POST /stop to return 200 OK while leaving the machine briefly "started"
        // (simulating async SIGTERM propagation).
        fly_api.set_stop_delay(Some((Duration::from_millis(1), false)));
        let confirmed_drain = provider
            .drain(&restarted_id)
            .await
            .expect("POST /stop succeeds");
        assert_eq!(confirmed_drain.data.state, SandboxState::Draining);
        fly_api.set_stop_delay(None);

        // Brief `Running` before the stop completes must NOT clear `Confirmed` drain!
        let still_stopping_running = provider
            .status(&restarted_id)
            .await
            .expect("status while SIGTERM still pending");
        assert_eq!(still_stopping_running.data.state, SandboxState::Running);

        // Machine now completes stop with SIGTERM exit 143 -> must report clean `Stopped`.
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &restarted_mid,
            "stopped",
            Some(143),
            Some(false),
        );
        let first_stop_status = provider
            .status(&restarted_id)
            .await
            .expect("status after first drained stop");
        assert_eq!(first_stop_status.data.state, SandboxState::Stopped);
        assert_eq!(first_stop_status.data.failure_code, None);
        assert!(first_stop_status.receipt.outcome.ok);

        // Repeated poll while still stopped continues to report clean `Stopped`.
        let second_stop_status = provider
            .status(&restarted_id)
            .await
            .expect("repeated status while stopped");
        assert_eq!(second_stop_status.data.state, SandboxState::Stopped);
        assert_eq!(second_stop_status.data.failure_code, None);

        // Machine is restarted (`"started"` -> `Running`) -> clears `CompletedStop` back to `None`.
        fly_api.set_machine_restarted("hg-drain-recovery", &restarted_mid);
        let restarted_running = provider
            .status(&restarted_id)
            .await
            .expect("status after machine restart");
        assert_eq!(restarted_running.data.state, SandboxState::Running);
        assert_eq!(restarted_running.data.failure_code, None);

        // Subsequent unrelated non-zero exit 143 (and 137 without OOM flag) on the new run MUST fail!
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &restarted_mid,
            "stopped",
            Some(143),
            Some(false),
        );
        let post_restart_143 = provider
            .status(&restarted_id)
            .await
            .expect("status after unrelated exit 143 on restarted run");
        assert_eq!(post_restart_143.data.state, SandboxState::Failed);
        assert_eq!(
            post_restart_143.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!post_restart_143.receipt.outcome.ok);

        fly_api.set_machine_restarted("hg-drain-recovery", &restarted_mid);
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &restarted_mid,
            "stopped",
            Some(137),
            Some(false),
        );
        let post_restart_137 = provider
            .status(&restarted_id)
            .await
            .expect("status after unrelated exit 137 on restarted run");
        assert_eq!(post_restart_137.data.state, SandboxState::Failed);
        assert_eq!(
            post_restart_137.data.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert!(!post_restart_137.receipt.outcome.ok);

        // 4b. Unpolled stop + restart + crash after Confirmed drain must ALSO report `Failed`!
        let unpolled_worker = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn unpolled restarted worker");
        let unpolled_id = unpolled_worker.data.sandbox_id;
        let unpolled_mid = unpolled_worker
            .data
            .provider_instance_id
            .expect("machine id");
        provider
            .drain(&unpolled_id)
            .await
            .expect("confirmed drain on unpolled worker");
        // Drained stop happens, machine restarts, and second run exits 143 — all before any status() poll!
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &unpolled_mid,
            "stopped",
            Some(143),
            Some(false),
        );
        fly_api.set_machine_restarted("hg-drain-recovery", &unpolled_mid);
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &unpolled_mid,
            "stopped",
            Some(143),
            Some(false),
        );
        let unpolled_crash = provider
            .status(&unpolled_id)
            .await
            .expect("status after unpolled stop+restart+crash");
        assert_eq!(unpolled_crash.data.state, SandboxState::Failed);
        assert_eq!(
            unpolled_crash.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!unpolled_crash.receipt.outcome.ok);

        // 5. Multi-exit newest-first histories (timestamped and untimestamped):
        //    5a. Clean exit 0 followed by restart + exit 42 -> Failed / WorkerEntrypointFailed.
        let clean_then_fail = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn clean->fail worker");
        let ctf_id = clean_then_fail.data.sandbox_id;
        let ctf_mid = clean_then_fail
            .data
            .provider_instance_id
            .expect("machine id");
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &ctf_mid,
            "stopped",
            Some(0),
            Some(false),
        );
        fly_api.set_machine_restarted("hg-drain-recovery", &ctf_mid);
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &ctf_mid,
            "stopped",
            Some(42),
            Some(false),
        );
        let ctf_status = provider
            .status(&ctf_id)
            .await
            .expect("status after clean->fail newest-first history");
        assert_eq!(ctf_status.data.state, SandboxState::Failed);
        assert_eq!(
            ctf_status.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert_eq!(ctf_status.data.exit_code, Some(42));
        assert!(!ctf_status.receipt.outcome.ok);

        // Same clean->fail history without timestamps in Fly's newest-first slice order:
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &ctf_mid,
            "stopped",
            vec![
                json!({
                    "type": "exit",
                    "status": "stopped",
                    "request": { "exit_event": { "exit_code": 42, "oom_killed": false } }
                }),
                json!({ "type": "start", "status": "started" }),
                json!({
                    "type": "exit",
                    "status": "stopped",
                    "request": { "exit_event": { "exit_code": 0, "oom_killed": false } }
                }),
                json!({ "type": "start", "status": "started" }),
            ],
        );
        let ctf_untimestamped = provider
            .status(&ctf_id)
            .await
            .expect("untimestamped newest-first clean->fail status");
        assert_eq!(ctf_untimestamped.data.state, SandboxState::Failed);
        assert_eq!(
            ctf_untimestamped.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert_eq!(ctf_untimestamped.data.exit_code, Some(42));

        //    5b. Historical OOM (137, oom_killed=true) followed by restart + clean exit 0 -> Stopped / None.
        let oom_then_clean = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn oom->clean worker");
        let otc_id = oom_then_clean.data.sandbox_id;
        let otc_mid = oom_then_clean
            .data
            .provider_instance_id
            .expect("machine id");
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &otc_mid,
            "stopped",
            Some(137),
            Some(true),
        );
        fly_api.set_machine_restarted("hg-drain-recovery", &otc_mid);
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &otc_mid,
            "stopped",
            Some(0),
            Some(false),
        );
        let otc_status = provider
            .status(&otc_id)
            .await
            .expect("status after oom->clean newest-first history");
        assert_eq!(otc_status.data.state, SandboxState::Stopped);
        assert_eq!(otc_status.data.failure_code, None);
        assert_eq!(otc_status.data.exit_code, Some(0));
        assert!(otc_status.receipt.outcome.ok);

        // Same OOM->clean history without timestamps in newest-first order:
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &otc_mid,
            "stopped",
            vec![
                json!({
                    "type": "exit",
                    "status": "stopped",
                    "request": { "exit_event": { "exit_code": 0, "oom_killed": false } }
                }),
                json!({ "type": "start", "status": "started" }),
                json!({
                    "type": "exit",
                    "status": "stopped",
                    "request": { "exit_event": { "exit_code": 137, "oom_killed": true } }
                }),
                json!({ "type": "start", "status": "started" }),
            ],
        );
        let otc_untimestamped = provider
            .status(&otc_id)
            .await
            .expect("untimestamped newest-first oom->clean status");
        assert_eq!(otc_untimestamped.data.state, SandboxState::Stopped);
        assert_eq!(otc_untimestamped.data.failure_code, None);
        assert_eq!(otc_untimestamped.data.exit_code, Some(0));
        assert!(otc_untimestamped.receipt.outcome.ok);

        //    5c. Historical OOM followed by restart + suspend (no exit on current run) -> Stopped / None.
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &otc_mid,
            "suspended",
            vec![
                json!({ "type": "suspend", "status": "suspended", "timestamp": 4_000 }),
                json!({ "type": "start", "status": "started", "timestamp": 3_000 }),
                json!({
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 2_000,
                    "request": { "exit_event": { "exit_code": 137, "oom_killed": true } }
                }),
                json!({ "type": "start", "status": "started", "timestamp": 1_000 }),
            ],
        );
        let suspended_after_restart = provider
            .status(&otc_id)
            .await
            .expect("suspended after restart should not inherit prior OOM");
        assert_eq!(suspended_after_restart.data.state, SandboxState::Stopped);
        assert_eq!(suspended_after_restart.data.failure_code, None);
        assert_eq!(suspended_after_restart.data.exit_code, None);
        assert!(suspended_after_restart.receipt.outcome.ok);

        //    5d. Event-window rollover: drained worker stops (exit 143), restarts (unpolled), and
        //        exits 143 / non-OOM 137 after Fly's recent-events window rolled over and evicted
        //        the prior start + drained exit (so `events` has ONLY `[exit_new, start_new]`,
        //        leaving `count_exit_events == 1`!). Must still clear stale drain state and fail!
        let rollover_worker = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn rollover worker");
        let rollover_id = rollover_worker.data.sandbox_id;
        let rollover_mid = rollover_worker
            .data
            .provider_instance_id
            .expect("machine id");
        provider
            .drain(&rollover_id)
            .await
            .expect("drain rollover worker");
        // Simulate window rollover: prior `start` and drained `exit` were evicted; only the
        // restarted run's `start` and subsequent `exit 143` remain (`count_exit_events == 1`).
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &rollover_mid,
            "stopped",
            vec![
                json!({
                    "id": "ev_new_exit_143",
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 9_000_000_000_200_i64,
                    "request": { "exit_event": { "exit_code": 143, "oom_killed": false } }
                }),
                json!({
                    "id": "ev_new_start",
                    "type": "start",
                    "status": "started",
                    "timestamp": 9_000_000_000_100_i64
                }),
            ],
        );
        let rollover_143 = provider
            .status(&rollover_id)
            .await
            .expect("status after rolled-over unpolled restart + exit 143");
        assert_eq!(rollover_143.data.state, SandboxState::Failed);
        assert_eq!(
            rollover_143.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!rollover_143.receipt.outcome.ok);

        // Same rollover starting from `CompletedStop` followed by unpolled restart + non-OOM 137:
        let rollover_worker_2 = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn second rollover worker");
        let rollover_id_2 = rollover_worker_2.data.sandbox_id;
        let rollover_mid_2 = rollover_worker_2
            .data
            .provider_instance_id
            .expect("machine id");
        provider
            .drain(&rollover_id_2)
            .await
            .expect("drain second rollover worker");
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &rollover_mid_2,
            "stopped",
            Some(143),
            Some(false),
        );
        let polled_stopped = provider
            .status(&rollover_id_2)
            .await
            .expect("status transitions to CompletedStop");
        assert_eq!(polled_stopped.data.state, SandboxState::Stopped);

        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &rollover_mid_2,
            "stopped",
            vec![
                json!({
                    "id": "ev_roll2_exit_137",
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 9_000_000_000_400_i64,
                    "request": { "exit_event": { "exit_code": 137, "oom_killed": false } }
                }),
                json!({
                    "id": "ev_roll2_start",
                    "type": "start",
                    "status": "started",
                    "timestamp": 9_000_000_000_300_i64
                }),
            ],
        );
        let rollover_137 = provider
            .status(&rollover_id_2)
            .await
            .expect("status after CompletedStop + rolled-over unpolled restart + exit 137");
        assert_eq!(rollover_137.data.state, SandboxState::Failed);
        assert_eq!(rollover_137.data.failure_code, Some(FailureCode::OomKilled));
        assert!(!rollover_137.receipt.outcome.ok);

        //    5e. OOM exit -> restarting (`starting` / `replacing`, both before and after newer
        //        `start` event) -> `started`: middle `starting` responses must remain `Pending`
        //        with `exit_code: None`, `failure_code: None`, and `receipt.outcome.ok == true`.
        let restarting_oom = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn restarting oom worker");
        let room_id = restarting_oom.data.sandbox_id;
        let room_mid = restarting_oom
            .data
            .provider_instance_id
            .expect("machine id");

        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &room_mid,
            "stopped",
            vec![
                json!({
                    "id": "ev_room_oom",
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 1_000,
                    "request": { "exit_event": { "exit_code": 137, "oom_killed": true } }
                }),
                json!({
                    "id": "ev_room_start_1",
                    "type": "start",
                    "status": "started",
                    "timestamp": 900
                }),
            ],
        );
        let room_failed = provider.status(&room_id).await.expect("initial OOM status");
        assert_eq!(room_failed.data.state, SandboxState::Failed);
        assert_eq!(room_failed.data.failure_code, Some(FailureCode::OomKilled));
        assert!(!room_failed.receipt.outcome.ok);

        // Machine enters `starting` while previous run's OOM exit is still the latest event:
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &room_mid,
            "starting",
            vec![
                json!({
                    "id": "ev_room_oom",
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 1_000,
                    "request": { "exit_event": { "exit_code": 137, "oom_killed": true } }
                }),
                json!({
                    "id": "ev_room_start_1",
                    "type": "start",
                    "status": "started",
                    "timestamp": 900
                }),
            ],
        );
        let room_starting_pre = provider
            .status(&room_id)
            .await
            .expect("starting before new start event must stay Pending");
        assert_eq!(room_starting_pre.data.state, SandboxState::Pending);
        assert_eq!(room_starting_pre.data.exit_code, None);
        assert_eq!(room_starting_pre.data.failure_code, None);
        assert!(room_starting_pre.receipt.outcome.ok);

        // Newer `start` event recorded while machine state is still `starting`:
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &room_mid,
            "starting",
            vec![
                json!({
                    "id": "ev_room_start_2",
                    "type": "start",
                    "status": "starting",
                    "timestamp": 2_000
                }),
                json!({
                    "id": "ev_room_oom",
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 1_000,
                    "request": { "exit_event": { "exit_code": 137, "oom_killed": true } }
                }),
                json!({
                    "id": "ev_room_start_1",
                    "type": "start",
                    "status": "started",
                    "timestamp": 900
                }),
            ],
        );
        let room_starting_post = provider
            .status(&room_id)
            .await
            .expect("starting with newer start event must stay Pending");
        assert_eq!(room_starting_post.data.state, SandboxState::Pending);
        assert_eq!(room_starting_post.data.exit_code, None);
        assert_eq!(room_starting_post.data.failure_code, None);
        assert!(room_starting_post.receipt.outcome.ok);

        // Machine reaches `started`:
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &room_mid,
            "started",
            vec![
                json!({
                    "id": "ev_room_start_2",
                    "type": "start",
                    "status": "started",
                    "timestamp": 2_000
                }),
                json!({
                    "id": "ev_room_oom",
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 1_000,
                    "request": { "exit_event": { "exit_code": 137, "oom_killed": true } }
                }),
                json!({
                    "id": "ev_room_start_1",
                    "type": "start",
                    "status": "started",
                    "timestamp": 900
                }),
            ],
        );
        let room_started = provider
            .status(&room_id)
            .await
            .expect("started after restart must report Running");
        assert_eq!(room_started.data.state, SandboxState::Running);
        assert_eq!(room_started.data.exit_code, None);
        assert_eq!(room_started.data.failure_code, None);
        assert!(room_started.receipt.outcome.ok);

        //    5f. Pre-existing abnormal exits (`143` and non-OOM `137`) already present before
        //        `drain()` must NOT be retroactively reclassified as clean `Stopped` when a later
        //        `POST .../stop` succeeds with unchanged exit identity; whereas an idempotent
        //        second `drain()` after a genuine post-drain `143` stop remains `Stopped`.
        let pre_fail_143 = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn pre-drain 143 worker");
        let pf143_id = pre_fail_143.data.sandbox_id;
        let pf143_mid = pre_fail_143
            .data
            .provider_instance_id
            .expect("pf143 machine id");
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &pf143_mid,
            "stopped",
            vec![
                json!({
                    "id": "ev_pre_143",
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 5_000,
                    "request": { "exit_event": { "exit_code": 143, "oom_killed": false } }
                }),
                json!({
                    "id": "ev_pre_start",
                    "type": "start",
                    "status": "started",
                    "timestamp": 4_000
                }),
            ],
        );
        let before_drain_143 = provider.status(&pf143_id).await.expect("pre-drain 143");
        assert_eq!(before_drain_143.data.state, SandboxState::Failed);
        assert_eq!(
            before_drain_143.data.failure_code,
            Some(FailureCode::WorkerEntrypointFailed)
        );
        assert!(!before_drain_143.receipt.outcome.ok);

        provider
            .drain(&pf143_id)
            .await
            .expect("cleanup drain on already-stopped 143 worker");
        for poll in 1..=2 {
            let after_drain_143 = provider
                .status(&pf143_id)
                .await
                .expect("post-drain status on pre-failed 143 worker");
            assert_eq!(
                after_drain_143.data.state,
                SandboxState::Failed,
                "poll #{poll} must preserve pre-drain 143 failure"
            );
            assert_eq!(after_drain_143.data.exit_code, Some(143));
            assert_eq!(
                after_drain_143.data.failure_code,
                Some(FailureCode::WorkerEntrypointFailed)
            );
            assert!(!after_drain_143.receipt.outcome.ok);
        }

        // Direct `drain()` (without prior `status()`) on an already-stopped non-OOM 137 worker:
        let pre_fail_137 = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn pre-drain 137 worker");
        let pf137_id = pre_fail_137.data.sandbox_id;
        let pf137_mid = pre_fail_137
            .data
            .provider_instance_id
            .expect("pf137 machine id");
        fly_api.set_machine_state_and_raw_events(
            "hg-drain-recovery",
            &pf137_mid,
            "stopped",
            vec![
                json!({
                    "id": "ev_pre_137",
                    "type": "exit",
                    "status": "stopped",
                    "timestamp": 6_000,
                    "request": { "exit_event": { "exit_code": 137, "oom_killed": false } }
                }),
                json!({
                    "id": "ev_pre_137_start",
                    "type": "start",
                    "status": "started",
                    "timestamp": 5_500
                }),
            ],
        );
        provider
            .drain(&pf137_id)
            .await
            .expect("direct drain on already-stopped 137 worker");
        for poll in 1..=2 {
            let after_drain_137 = provider
                .status(&pf137_id)
                .await
                .expect("post-drain status on pre-failed 137 worker");
            assert_eq!(
                after_drain_137.data.state,
                SandboxState::Failed,
                "poll #{poll} must preserve pre-drain 137 failure"
            );
            assert_eq!(after_drain_137.data.exit_code, Some(137));
            assert_eq!(
                after_drain_137.data.failure_code,
                Some(FailureCode::OomKilled)
            );
            assert!(!after_drain_137.receipt.outcome.ok);
        }

        // Genuine drain -> post-drain 143 exit -> status -> idempotent second drain -> status:
        let idemp_worker = provider
            .spawn_worker(&make_worker_req())
            .await
            .expect("spawn idempotent drain worker");
        let idemp_id = idemp_worker.data.sandbox_id;
        let idemp_mid = idemp_worker
            .data
            .provider_instance_id
            .expect("idemp machine id");
        provider.drain(&idemp_id).await.expect("first drain");
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &idemp_mid,
            "stopped",
            Some(143),
            Some(false),
        );
        let idemp_st_1 = provider.status(&idemp_id).await.expect("status 1");
        assert_eq!(idemp_st_1.data.state, SandboxState::Stopped);
        assert!(idemp_st_1.receipt.outcome.ok);
        provider
            .drain(&idemp_id)
            .await
            .expect("idempotent second drain");
        let idemp_st_2 = provider.status(&idemp_id).await.expect("status 2");
        assert_eq!(idemp_st_2.data.state, SandboxState::Stopped);
        assert!(idemp_st_2.receipt.outcome.ok);

        //    5g. Two-drain sequence across an unobserved external restart (`drain(run A) -> status(Stopped)
        //        -> external restart into run B without status poll -> drain(run B) -> run B exits 143 -> status`):
        //        must reconcile run B's fresh baseline and classify run B's drained stop as `Stopped` (`ok == true`).
        fly_api.set_machine_restarted("hg-drain-recovery", &idemp_mid);
        provider
            .drain(&idemp_id)
            .await
            .expect("drain run B without intervening status poll");
        fly_api.set_machine_exit(
            "hg-drain-recovery",
            &idemp_mid,
            "stopped",
            Some(143),
            Some(false),
        );
        let run_b_stopped = provider
            .status(&idemp_id)
            .await
            .expect("status after run B drained stop");
        assert_eq!(run_b_stopped.data.state, SandboxState::Stopped);
        assert_eq!(run_b_stopped.data.exit_code, Some(143));
        assert_eq!(run_b_stopped.data.failure_code, None);
        assert!(run_b_stopped.receipt.outcome.ok);
    }

    #[tokio::test]
    async fn fly_persists_observed_guest_allocation_across_omitted_status_exec_drain_and_destroy() {
        let server = MockServer::start().await;
        let guest_override: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(Some(json!({
            "cpus": 2,
            "memory_mb": 1024
        }))));

        struct ResizeMachineGet(Arc<Mutex<Option<Value>>>);
        impl Respond for ResizeMachineGet {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                let mut body = json!({
                    "id": "fly_resize_m1",
                    "state": "started",
                    "events": [{ "id": "ev1", "type": "start", "status": "started", "timestamp": 1000 }]
                });
                if let Some(guest) = self.0.lock().unwrap().clone() {
                    body["config"] = json!({ "guest": guest });
                }
                ResponseTemplate::new(200).set_body_json(body)
            }
        }

        use wiremock::matchers::{method, path};

        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-resize-app/machines"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_resize_m1",
                "state": "started",
                "config": { "guest": { "cpus": 2, "memory_mb": 1024 } },
                "events": [{ "id": "ev1", "type": "start", "status": "started", "timestamp": 1000 }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-resize-app/machines/fly_resize_m1/wait"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-resize-app/machines/fly_resize_m1"))
            .respond_with(ResizeMachineGet(Arc::clone(&guest_override)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-resize-app/machines/fly_resize_m1/exec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exit_code": 0,
                "stdout": "ok\n",
                "stderr": ""
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-resize-app/machines/fly_resize_m1/stop"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-resize-app/machines/fly_resize_m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&server)
            .await;

        let provider = make_fly_provider(&server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-resize-app"));

        let mut cmd_req = CreateSandboxRequest::command("alpine:3.20");
        cmd_req.resources = ResourceSpec {
            vcpu: 2.0,
            memory_mb: 1024,
            disk_mb: Some(10_240),
            gpu: None,
        };
        let created = provider.create(&cmd_req).await.expect("create cmd machine");
        let sbx_id = created.data.sandbox_id;
        assert_eq!(created.receipt.resources.vcpu, 2.0);
        assert_eq!(created.receipt.resources.memory_mb, 1024);
        assert!(created
            .receipt
            .resources
            .disk_gb_seconds
            .is_some_and(|d| d > 0.0));

        // Simulate upstream machine resize to 4 vCPU / 4096 MiB observed on `status()`.
        *guest_override.lock().unwrap() = Some(json!({ "cpus": 4, "memory_mb": 4096 }));
        let st_resized = provider.status(&sbx_id).await.expect("status after resize");
        let expected_resized = ResourceSpec {
            vcpu: 4.0,
            memory_mb: 4096,
            disk_mb: Some(10_240),
            gpu: None,
        };
        assert_eq!(st_resized.data.resources, Some(expected_resized.clone()));
        assert_eq!(st_resized.receipt.resources.vcpu, 2.0);
        assert_eq!(st_resized.receipt.resources.memory_mb, 1024);
        assert!(st_resized
            .receipt
            .resources
            .disk_gb_seconds
            .is_some_and(|d| d > 0.0));

        // Subsequent `status()` omitting `config.guest`, `exec()`, and `destroy()` must all retain 4 vCPU / 4096 MiB + 10_240 MiB disk.
        *guest_override.lock().unwrap() = None;
        let st_omitted = provider
            .status(&sbx_id)
            .await
            .expect("status with omitted guest");
        assert_eq!(st_omitted.data.resources, Some(expected_resized));
        assert_eq!(st_omitted.receipt.resources.vcpu, 4.0);
        assert_eq!(st_omitted.receipt.resources.memory_mb, 4096);

        let exec_out = provider
            .exec(&sbx_id, &ExecRequest::new(["/bin/sh", "-c", "echo ok"]))
            .await
            .expect("exec after resize");
        assert_eq!(exec_out.receipt.resources.vcpu, 4.0);
        assert_eq!(exec_out.receipt.resources.memory_mb, 4096);
        assert!(exec_out
            .receipt
            .resources
            .disk_gb_seconds
            .is_some_and(|d| d > 0.0));

        let destroyed = provider
            .destroy(&sbx_id)
            .await
            .expect("destroy after resize");
        assert_eq!(destroyed.receipt.resources.vcpu, 4.0);
        assert_eq!(destroyed.receipt.resources.memory_mb, 4096);
        assert!(destroyed
            .receipt
            .resources
            .disk_gb_seconds
            .is_some_and(|d| d > 0.0));

        // Also verify Worker `drain()` updates and persists resized allocation on pre-drain GET.
        *guest_override.lock().unwrap() = Some(json!({ "cpus": 8, "memory_mb": 8192 }));
        let mut worker_req = CreateSandboxRequest::worker(
            "alpine:3.20",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        );
        worker_req.resources = ResourceSpec {
            vcpu: 2.0,
            memory_mb: 1024,
            disk_mb: Some(10_240),
            gpu: None,
        };
        let spawned = provider
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker");
        let w_id = spawned.data.sandbox_id;
        let drained = provider.drain(&w_id).await.expect("drain resized worker");
        assert_eq!(
            drained.data.resources,
            Some(ResourceSpec {
                vcpu: 8.0,
                memory_mb: 8192,
                disk_mb: Some(10_240),
                gpu: None,
            })
        );
        assert_eq!(drained.receipt.resources.vcpu, 2.0);
        assert_eq!(drained.receipt.resources.memory_mb, 1024);
        *guest_override.lock().unwrap() = None;
        let w_destroyed = provider
            .destroy(&w_id)
            .await
            .expect("destroy resized worker");
        assert_eq!(w_destroyed.receipt.resources.vcpu, 8.0);
        assert_eq!(w_destroyed.receipt.resources.memory_mb, 8192);
    }

    #[tokio::test]
    async fn fly_provider_disables_gpu_by_default_and_maps_opt_in_gpu_guest_fields() {
        use wiremock::matchers::{method, path};
        use wiremock::Request as WireRequest;

        let server = MockServer::start().await;

        struct FlyGpuCreateResponder;
        impl Respond for FlyGpuCreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let guest = &body["config"]["guest"];
                assert_eq!(guest["cpu_kind"], json!("performance"));
                assert_eq!(guest["gpus"], json!(2));
                assert_eq!(guest["gpu_kind"], json!("a100-sxm4-80gb"));
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "fly_gpu_m1",
                    "state": "started",
                    "config": {
                        "guest": {
                            "cpus": 4,
                            "memory_mb": 16384,
                            "gpus": 2,
                            "gpu_kind": "a100-sxm4-80gb"
                        }
                    },
                    "events": []
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-gpu-app/machines"))
            .respond_with(FlyGpuCreateResponder)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-gpu-app/machines/fly_gpu_m1/wait"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-gpu-app/machines/fly_gpu_m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_gpu_m1",
                "state": "started",
                "config": {
                    "guest": {
                        "gpus": 0
                    }
                },
                "events": []
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-gpu-app/machines/fly_gpu_m1/exec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exit_code": 0,
                "stdout": "cpu-only-now\n",
                "stderr": ""
            })))
            .mount(&server)
            .await;

        // 1. Default FlyProvider (`enable_gpu = false`) fails closed on GPU requests.
        let default_provider =
            make_fly_provider(&server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-gpu-app"));
        assert_eq!(default_provider.capabilities().max_gpus, 0);
        assert!(default_provider.capabilities().gpu_models.is_empty());

        let mut gpu_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        gpu_req.egress = crate::types::EgressPolicy::Full;
        gpu_req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("A100-80GB", 2));
        assert!(!default_provider.supports_request(&gpu_req));
        let disabled_err = default_provider.create(&gpu_req).await.unwrap_err();
        assert_eq!(
            disabled_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            disabled_err.diagnostic_step(),
            DiagnosticStep::CapabilityGate
        );

        // 2. Opt-in `with_gpu_enabled(true)` advertises GPU SKUs, promotes `cpu_kind` to `performance`,
        //    wires `gpus` + `gpu_kind`, and prices A100-80GB GPU-seconds.
        let gpu_provider = default_provider.with_gpu_enabled(true);
        assert_eq!(gpu_provider.capabilities().max_gpus, 8);
        assert!(gpu_provider.supports_request(&gpu_req));
        let created = gpu_provider
            .create(&gpu_req)
            .await
            .expect("create opt-in Fly GPU machine");
        assert_eq!(
            created.receipt.resources.gpu_model.as_deref(),
            Some("A100-80GB")
        );
        assert_eq!(created.receipt.resources.gpu_count, Some(2));
        assert!(created.receipt.resources.gpu_seconds.unwrap() > 0.0);
        assert!(created.receipt.cost.catalog_estimated_cost_usd > 0.0);

        // Partial `status` response reporting `guest: { gpus: 0 }` (omitting `cpus`/`memory_mb`)
        // must clear GPU allocation while retaining 4 vCPU / 16384 MiB across both provider and router!
        let gpu_arc: Arc<dyn SandboxProvider> = Arc::new(gpu_provider);
        let router = crate::router::SandboxRouter::builder()
            .providers(vec![gpu_arc])
            .default_strategy(crate::types::RoutingStrategySpec::Explicit {
                provider: "fly".to_string(),
            })
            .build();
        let routed_created = router.create(&gpu_req, None).await.unwrap();
        let routed_id = routed_created.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let routed_st = router.status(&routed_id).await.unwrap();
        assert_eq!(
            routed_st.data.resources,
            Some(ResourceSpec::new(4.0, 16_384))
        );
        // Preceding `[create..status]` interval settles at the prior `2x A100-80GB` allocation,
        // while `status.data.resources` and all subsequent intervals reflect `gpus: 0`.
        assert_eq!(
            routed_st.receipt.resources.gpu_model.as_deref(),
            Some("A100-80GB")
        );
        assert_eq!(routed_st.receipt.resources.gpu_count, Some(2));
        assert!(routed_st.receipt.resources.gpu_seconds.unwrap() >= 0.03);

        let routed_st_after = router.status(&routed_id).await.unwrap();
        assert_eq!(routed_st_after.receipt.resources.gpu_model, None);
        assert_eq!(routed_st_after.receipt.resources.gpu_count, None);
        assert_eq!(routed_st_after.receipt.resources.gpu_seconds, None);

        let routed_exec = router
            .exec(&routed_id, &ExecRequest::new(["echo", "ok"]))
            .await
            .unwrap();
        assert_eq!(routed_exec.receipt.resources.vcpu, 4.0);
        assert_eq!(routed_exec.receipt.resources.memory_mb, 16_384);
        assert_eq!(routed_exec.receipt.resources.gpu_model, None);
        assert_eq!(routed_exec.receipt.resources.gpu_count, None);
        assert_eq!(routed_exec.receipt.resources.gpu_seconds, None);

        // 3. Under-provisioned / zero-GPU upstream guest (`gpus: 0`) destroys machine and fails closed.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let bad_server = MockServer::start().await;
        let deleted_bad = Arc::new(AtomicUsize::new(0));
        struct BadFlyGpuCreate;
        impl Respond for BadFlyGpuCreate {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "fly_under_gpu_01",
                    "state": "started",
                    "config": {
                        "guest": {
                            "cpus": 4,
                            "memory_mb": 16384,
                            "gpus": 0
                        }
                    },
                    "events": []
                }))
            }
        }
        struct BadFlyDelete(Arc<AtomicUsize>);
        impl Respond for BadFlyDelete {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.0.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
            }
        }
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-gpu-app/machines"))
            .respond_with(BadFlyGpuCreate)
            .mount(&bad_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-gpu-app/machines/fly_under_gpu_01"))
            .respond_with(BadFlyDelete(Arc::clone(&deleted_bad)))
            .mount(&bad_server)
            .await;

        let bad_fly = make_fly_provider(&bad_server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-gpu-app"))
            .with_gpu_enabled(true);
        let under_err = bad_fly.create(&gpu_req).await.unwrap_err();
        assert_eq!(under_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(deleted_bad.load(Ordering::SeqCst), 1);
        let under_rcpt = under_err.receipt().expect("rejection receipt");
        assert_eq!(
            under_rcpt.resources.gpu_model, None,
            "rejected gpus: 0 Fly machine must not bill requested GPUs"
        );
        assert_eq!(under_rcpt.resources.gpu_count, None);
        assert_eq!(under_rcpt.resources.gpu_seconds, None);

        // 4. `max_resources` ceiling checks the normalized Fly guest (`performance` CPU 1024 MiB/CPU
        //    minimum on GPU requests) in both `supports_request` and `create`.
        let mut small_gpu_req =
            CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        small_gpu_req.egress = crate::types::EgressPolicy::Full;
        small_gpu_req.resources = ResourceSpec::new(1.0, 512).with_gpu(GpuSpec::new("A10G", 1));

        let tight_fly = make_fly_provider(
            "http://127.0.0.1:9",
            TEST_FLY_CTRL_TOKEN,
            Some("hg-gpu-app"),
        )
        .with_gpu_enabled(true)
        .with_max_resources(ResourceSpec::new(1.0, 512).with_gpu(GpuSpec::new("A10G", 1)));
        assert!(
            !tight_fly.supports_request(&small_gpu_req),
            "1 vCPU / 512 MiB GPU request promotes to 1024 MiB performance RAM and must fail a 512 MiB ceiling"
        );
        let ceiling_err = tight_fly.create(&small_gpu_req).await.unwrap_err();
        assert_eq!(
            ceiling_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            ceiling_err.diagnostic_step(),
            DiagnosticStep::CapabilityGate
        );

        let fitting_fly = make_fly_provider(
            "http://127.0.0.1:9",
            TEST_FLY_CTRL_TOKEN,
            Some("hg-gpu-app"),
        )
        .with_gpu_enabled(true)
        .with_max_resources(ResourceSpec::new(1.0, 1024).with_gpu(GpuSpec::new("A10G", 1)));
        assert!(fitting_fly.supports_request(&small_gpu_req));
    }

    #[tokio::test]
    async fn shared_app_truncated_create_and_failed_discovery_never_falsely_report_destroy_success()
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::Request as WireRequest;

        let server = MockServer::start().await;
        let list_phase = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let created_name = Arc::new(Mutex::new(String::new()));

        let name_sink = Arc::clone(&created_name);
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-shared-gpu-app/machines"))
            .respond_with(move |req: &WireRequest| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                *name_sink.lock().unwrap() = body["name"].as_str().unwrap().to_string();
                // Truncated 200 OK body after upstream created the GPU Machine!
                ResponseTemplate::new(200).set_body_string("{\"id\":\"fly_trunc_m1\",\"state\":")
            })
            .mount(&server)
            .await;

        let phase_ref = Arc::clone(&list_phase);
        let name_ref = Arc::clone(&created_name);
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-shared-gpu-app/machines"))
            .respond_with(move |_req: &WireRequest| {
                let step = phase_ref.fetch_add(1, Ordering::SeqCst);
                match step {
                    // Steps 0..=2: 3 inline discovery retries during `create` fail with 503.
                    0..=2 => ResponseTemplate::new(503).set_body_string("list 503"),
                    // Step 3: first `destroy` sees HTTP 503 on machine discovery.
                    3 => ResponseTemplate::new(503).set_body_string("list still 503"),
                    // Step 4: second `destroy` sees corrupt/truncated JSON on machine discovery.
                    4 => ResponseTemplate::new(200).set_body_string("[{\"id\":\"fly_trunc_m1\""),
                    // Step 5+: discovery succeeds and reveals the live GPU Machine by deterministic name.
                    _ => ResponseTemplate::new(200).set_body_json(json!([{
                        "id": "fly_trunc_m1",
                        "name": name_ref.lock().unwrap().clone(),
                        "state": "started"
                    }])),
                }
            })
            .mount(&server)
            .await;

        let del_counter = Arc::clone(&delete_calls);
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-shared-gpu-app/machines/fly_trunc_m1"))
            .respond_with(move |_req: &WireRequest| {
                del_counter.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
            })
            .mount(&server)
            .await;

        let fly = make_fly_provider(
            &server.uri(),
            TEST_FLY_CTRL_TOKEN,
            Some("hg-shared-gpu-app"),
        )
        .with_gpu_enabled(true);
        let mut gpu_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        gpu_req.egress = crate::types::EgressPolicy::Full;
        gpu_req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("A10G", 1));

        let create_err = fly
            .create(&gpu_req)
            .await
            .expect_err("truncated machine JSON must fail create");
        let orphan_id = create_err
            .receipt()
            .and_then(|r| r.sandbox_id.clone())
            .expect("failure receipt carries sandbox_id");
        assert!(fly.current_sandbox_resources(&orphan_id).is_some());

        // 1. Discovery 503 MUST fail `destroy` and retain cleanup state!
        let d_err1 = fly
            .destroy(&orphan_id)
            .await
            .expect_err("503 during machine discovery must fail destroy");
        assert_eq!(d_err1.failure_code(), FailureCode::Provider5xx);
        assert!(fly.current_sandbox_resources(&orphan_id).is_some());
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);

        // 2. Truncated discovery JSON MUST fail `destroy` and retain cleanup state!
        let d_err2 = fly
            .destroy(&orphan_id)
            .await
            .expect_err("corrupt discovery JSON must fail destroy");
        assert_eq!(d_err2.failure_code(), FailureCode::Provider5xx);
        assert!(fly.current_sandbox_resources(&orphan_id).is_some());
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);

        // 3. Once discovery succeeds, `destroy` deletes `fly_trunc_m1`, meters GPU usage, and clears state!
        let destroyed = fly
            .destroy(&orphan_id)
            .await
            .expect("destroy succeeds once discovery resolves machine_id");
        assert_eq!(delete_calls.load(Ordering::SeqCst), 1);
        assert_eq!(destroyed.receipt.resources.gpu_count, Some(1));
        assert_eq!(
            destroyed.receipt.resources.gpu_model.as_deref(),
            Some("A10G")
        );
        assert!(destroyed.receipt.resources.gpu_seconds.unwrap_or(0.0) > 0.0);
        assert!(fly.current_sandbox_resources(&orphan_id).is_none());
    }

    #[tokio::test]
    async fn overlapping_fly_exec_status_and_concurrent_destroy_never_double_count_gpu_runtime() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::Request as WireRequest;

        let server = MockServer::start().await;
        let exec_entered = Arc::new(tokio::sync::Notify::new());
        let deleted = Arc::new(AtomicBool::new(false));

        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-overlap-app/machines"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_overlap_m1",
                "state": "started",
                "config": {
                    "guest": {
                        "cpus": 4,
                        "memory_mb": 16384,
                        "gpus": 2,
                        "gpu_kind": "a10"
                    }
                },
                "events": []
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-overlap-app/machines/fly_overlap_m1/wait"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&server)
            .await;

        let get_guest = Arc::new(Mutex::new(json!({
            "cpus": 4,
            "memory_mb": 16384,
            "gpus": 2,
            "gpu_kind": "a10"
        })));
        let get_guest_hook = Arc::clone(&get_guest);
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-overlap-app/machines/fly_overlap_m1"))
            .respond_with(move |_req: &WireRequest| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "fly_overlap_m1",
                    "state": "started",
                    "config": {
                        "guest": get_guest_hook.lock().unwrap().clone()
                    },
                    "events": []
                }))
            })
            .mount(&server)
            .await;

        let exec_notify = Arc::clone(&exec_entered);
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-overlap-app/machines/fly_overlap_m1/exec"))
            .respond_with(move |_req: &WireRequest| {
                exec_notify.notify_waiters();
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(120))
                    .set_body_json(json!({
                        "exit_code": 0,
                        "stdout": "ok"
                    }))
            })
            .mount(&server)
            .await;

        let del_flag = Arc::clone(&deleted);
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-overlap-app/machines/fly_overlap_m1"))
            .respond_with(move |_req: &WireRequest| {
                del_flag.store(true, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
            })
            .mount(&server)
            .await;

        let fly = Arc::new(
            make_fly_provider(&server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-overlap-app"))
                .with_gpu_enabled(true),
        );
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.egress = crate::types::EgressPolicy::Full;
        req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("A10G", 2));

        let created = fly.create(&req).await.expect("create 2x A10G");
        let sbx_id = created.data.sandbox_id;
        let window_started = Instant::now();

        // 1. Start a 120ms `exec`, poll `status` midway at ~60ms: `exec` MUST bill only the
        //    remaining ~60ms since `status` (NOT `max(60ms, 120ms) = 120ms`!).
        let wait1 = exec_entered.notified();
        let fly_exec1 = Arc::clone(&fly);
        let sid1 = sbx_id.clone();
        let exec1_fut = tokio::spawn(async move {
            fly_exec1
                .exec(&sid1, &ExecRequest::new(["echo", "1"]))
                .await
        });
        wait1.await;
        tokio::time::sleep(Duration::from_millis(55)).await;
        let st_env = fly.status(&sbx_id).await.expect("mid-exec status");
        let exec1_env = exec1_fut.await.unwrap().expect("exec #1");
        let wall_secs = window_started.elapsed().as_secs_f64();

        let st_gpu = st_env.receipt.resources.gpu_seconds.unwrap();
        let ex_gpu = exec1_env.receipt.resources.gpu_seconds.unwrap();
        assert!(st_gpu >= 0.08, "st_gpu={st_gpu}");
        assert!(
            ex_gpu < 0.22,
            "exec must bill only incremental delta after status (~0.13 GPU-s), got {ex_gpu}"
        );
        assert!(
            st_gpu + ex_gpu <= (2.0 * wall_secs) + 0.05,
            "overlapping status + exec must not double-count GPU-seconds: st={st_gpu} + ex={ex_gpu} vs 2*wall={}",
            2.0 * wall_secs
        );

        // 1b. Start a 120ms `exec` while `status` midway observes `gpus: 0`: `status` settles the
        //     pre-resize 2x A10G interval, and the completing `exec` MUST bill its post-status
        //     remainder under the updated CPU-only allocation (`gpu_model: None`, `gpu_seconds: None`)!
        *get_guest.lock().unwrap() = json!({
            "cpus": 4,
            "memory_mb": 16384,
            "gpus": 0
        });
        let wait_resize = exec_entered.notified();
        let fly_exec_resize = Arc::clone(&fly);
        let sid_resize = sbx_id.clone();
        let exec_resize_fut = tokio::spawn(async move {
            fly_exec_resize
                .exec(&sid_resize, &ExecRequest::new(["echo", "resized"]))
                .await
        });
        wait_resize.await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let st_resize = fly.status(&sbx_id).await.expect("mid-exec resize status");
        assert_eq!(
            st_resize.receipt.resources.gpu_model.as_deref(),
            Some("A10G"),
            "status settles pre-resize A10G interval"
        );
        let exec_resized = exec_resize_fut.await.unwrap().expect("exec across resize");
        assert_eq!(
            exec_resized.receipt.resources.gpu_model, None,
            "post-status exec remainder must use updated CPU-only resources rather than stale A10G"
        );
        assert_eq!(exec_resized.receipt.resources.gpu_count, None);
        assert_eq!(exec_resized.receipt.resources.gpu_seconds, None);

        // Restore 2x A10G via `status` before testing concurrent `destroy`.
        *get_guest.lock().unwrap() = json!({
            "cpus": 4,
            "memory_mb": 16384,
            "gpus": 2,
            "gpu_kind": "a10"
        });
        fly.status(&sbx_id).await.expect("restore 2x A10G");

        // 2. Start a second 120ms `exec`, complete `destroy` while `exec` is in flight: when `exec`
        //    completes after `destroy`, its settlement against the destroyed tombstone MUST be 0!
        let wait2 = exec_entered.notified();
        let fly_exec2 = Arc::clone(&fly);
        let sid2 = sbx_id.clone();
        let exec2_fut = tokio::spawn(async move {
            fly_exec2
                .exec(&sid2, &ExecRequest::new(["echo", "2"]))
                .await
        });
        wait2.await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        let del_env = fly.destroy(&sbx_id).await.expect("concurrent destroy");
        assert!(deleted.load(Ordering::SeqCst));
        assert!(del_env.receipt.resources.gpu_seconds.unwrap() > 0.0);

        let exec2_env = exec2_fut.await.unwrap().expect("in-flight exec finishes");
        assert_eq!(exec2_env.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(exec2_env.receipt.resources.vcpu_seconds, 0.0);
    }

    #[tokio::test]
    async fn ambiguous_fly_machine_post_keeps_cursor_active_and_terminal_status_stops_and_reopens_cleanly(
    ) {
        use std::sync::atomic::{AtomicBool, Ordering};
        use wiremock::matchers::{method, path_regex};

        // Part 1: Ambiguous `POST /machines` failure (`504`) when `DELETE /apps/{app}` AND
        // machine-list discovery also fail (`503`) MUST retain an active billing cursor (`active == true`)
        // until deletion is confirmed, rather than freezing `runtime_stopped_at` prematurely.
        let ambig_srv = MockServer::start().await;
        let allow_app_delete = Arc::new(AtomicBool::new(false));
        let allow_app_del_hook = Arc::clone(&allow_app_delete);

        Mock::given(method("POST"))
            .and(path_regex(r"^/v1/apps$"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": "ok" })))
            .mount(&ambig_srv)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/v1/apps/[^/]+/machines$"))
            .respond_with(ResponseTemplate::new(504).set_body_string("upstream gateway timeout"))
            .mount(&ambig_srv)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/v1/apps/[^/]+/machines$"))
            .respond_with(ResponseTemplate::new(503).set_body_string("discovery unavailable"))
            .mount(&ambig_srv)
            .await;
        Mock::given(method("DELETE"))
            .and(path_regex(r"^/v1/apps/[^/]+$"))
            .respond_with(move |_req: &Request| {
                if allow_app_del_hook.load(Ordering::SeqCst) {
                    ResponseTemplate::new(202)
                } else {
                    ResponseTemplate::new(503).set_body_string("app delete unavailable")
                }
            })
            .mount(&ambig_srv)
            .await;

        let ambig_fly =
            make_fly_provider(&ambig_srv.uri(), TEST_FLY_CTRL_TOKEN, None).with_gpu_enabled(true);
        let mut gpu_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        gpu_req.egress = crate::types::EgressPolicy::Full;
        gpu_req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("A10G", 2));

        let create_err = ambig_fly.create(&gpu_req).await.unwrap_err();
        let orphan_sid = create_err
            .receipt()
            .and_then(|r| r.sandbox_id.clone())
            .expect("ambiguous create failure carries sandbox_id");
        let snap_after_ambig = ambig_fly
            .current_gpu_runtime_state(&orphan_sid)
            .expect("retained cleanup_only snapshot");
        assert!(
            snap_after_ambig.active,
            "ambiguous POST /machines failure with unconfirmed cleanup must keep cursor active"
        );

        tokio::time::sleep(Duration::from_millis(35)).await;
        allow_app_delete.store(true, Ordering::SeqCst);
        let orphan_del = ambig_fly
            .destroy(&orphan_sid)
            .await
            .expect("destroy tears down ambiguous ephemeral app");
        assert!(
            orphan_del.receipt.resources.gpu_seconds.unwrap_or(0.0) >= 0.05,
            "destroy after 35ms on 2x A10G ambiguous allocation must meter elapsed GPU-seconds, got {:?}",
            orphan_del.receipt.resources.gpu_seconds
        );

        // Part 2: Ordinary GPU session stops metering on `Stopped`/`Suspended`/`Failed` observation,
        // exports `active == false`, charges 0 across repeated stopped polls, and reopens on a fresh
        // `Running` observation excluding the stopped gap!
        let mock = StatefulMockFlyServer::new_with_preexisting_app("hg-gpu-lifecycle");
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(mock.clone())
            .mount(&server)
            .await;

        let fly = make_fly_provider(&server.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-gpu-lifecycle"))
            .with_gpu_enabled(true);
        let created = fly.create(&gpu_req).await.expect("create 2x A10G");
        let sbx_id = created.data.sandbox_id;
        let vm_id = created.data.provider_instance_id.unwrap();

        tokio::time::sleep(Duration::from_millis(30)).await;
        mock.set_machine_exit("hg-gpu-lifecycle", &vm_id, "stopped", Some(0), Some(false));

        let st_stop_1 = fly.status(&sbx_id).await.expect("first stopped status");
        assert_eq!(st_stop_1.data.state, SandboxState::Stopped);
        assert!(
            st_stop_1.receipt.resources.gpu_seconds.unwrap() >= 0.04,
            "first Stopped observation settles final running interval once"
        );
        assert!(
            !fly.current_gpu_runtime_state(&sbx_id).unwrap().active,
            "Stopped Fly GPU session must export active=false"
        );

        // Sleep 80ms while stopped: subsequent `status` poll MUST emit 0.0 GPU-s and 0.0 vCPU-s!
        tokio::time::sleep(Duration::from_millis(80)).await;
        let st_stop_2 = fly.status(&sbx_id).await.expect("second stopped status");
        assert_eq!(st_stop_2.data.state, SandboxState::Stopped);
        assert_eq!(st_stop_2.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(st_stop_2.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(st_stop_2.receipt.cost.catalog_estimated_cost_usd, 0.0);

        // Sleep another 70ms in the stopped gap, then restart machine: `status` observing `Running`
        // reopens the cursor (`active=true`) while excluding the stopped gap (`0.0` on resume poll)!
        tokio::time::sleep(Duration::from_millis(70)).await;
        mock.set_machine_restarted("hg-gpu-lifecycle", &vm_id);
        let st_resume = fly.status(&sbx_id).await.expect("resumed status");
        assert_eq!(st_resume.data.state, SandboxState::Running);
        assert_eq!(
            st_resume.receipt.resources.gpu_seconds,
            Some(0.0),
            "reopening status poll must exclude the preceding stopped gap"
        );
        assert!(fly.current_gpu_runtime_state(&sbx_id).unwrap().active);

        // Run for ~35ms after reopen, then stop again and `destroy`: `destroy` after terminal poll
        // must also emit 0.0!
        tokio::time::sleep(Duration::from_millis(35)).await;
        mock.set_machine_state_and_raw_events("hg-gpu-lifecycle", &vm_id, "suspended", vec![]);
        let st_susp = fly.status(&sbx_id).await.expect("suspended status");
        let susp_gpu = st_susp.receipt.resources.gpu_seconds.unwrap();
        assert!(
            (0.05..0.22).contains(&susp_gpu),
            "post-resume ~35ms 2x A10G window should bill ~0.07 GPU-s (excluding 150ms stopped gap), got {susp_gpu}"
        );
        assert!(!fly.current_gpu_runtime_state(&sbx_id).unwrap().active);

        tokio::time::sleep(Duration::from_millis(50)).await;
        let del_after_stop = fly.destroy(&sbx_id).await.expect("destroy stopped VM");
        assert_eq!(del_after_stop.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(del_after_stop.receipt.resources.vcpu_seconds, 0.0);

        // Part 3: Shared-app `cleanup_only` reaper MUST keep retrying machine deletion even after
        // `status()` observes `"stopped"` (setting `runtime_stopped_at` without `reaper_confirmed`)!
        let shared_reap_srv = MockServer::start().await;
        let shared_del_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(wiremock::matchers::path("/v1/apps/hg-shared-reap/machines"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_reap_stopped_01",
                "state": "created"
            })))
            .mount(&shared_reap_srv)
            .await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(
                "/v1/apps/hg-shared-reap/machines/fly_reap_stopped_01/wait",
            ))
            .respond_with(ResponseTemplate::new(504).set_body_string("wait timed out"))
            .mount(&shared_reap_srv)
            .await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(
                "/v1/apps/hg-shared-reap/machines/fly_reap_stopped_01",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_reap_stopped_01",
                "state": "stopped",
                "events": []
            })))
            .mount(&shared_reap_srv)
            .await;
        let del_cnt_hook = Arc::clone(&shared_del_calls);
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path(
                "/v1/apps/hg-shared-reap/machines/fly_reap_stopped_01",
            ))
            .respond_with(move |_req: &Request| {
                let n = del_cnt_hook.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 3 {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
                }
            })
            .mount(&shared_reap_srv)
            .await;

        let shared_fly = make_fly_provider(
            &shared_reap_srv.uri(),
            TEST_FLY_CTRL_TOKEN,
            Some("hg-shared-reap"),
        )
        .with_gpu_enabled(true);
        let shared_err = shared_fly.create(&gpu_req).await.unwrap_err();
        let shared_orphan_id = shared_err
            .receipt()
            .and_then(|r| r.sandbox_id.clone())
            .unwrap();
        assert_eq!(shared_del_calls.load(Ordering::SeqCst), 3);

        // Poll `status()` BEFORE the 500ms reaper fires: `status()` sees `"stopped"` and closes
        // `runtime_stopped_at`, yet `reaper_confirmed` remains `false` so the reaper still deletes!
        let st_orphan = shared_fly.status(&shared_orphan_id).await.unwrap();
        assert_eq!(st_orphan.data.state, SandboxState::Stopped);
        assert!(
            !shared_fly
                .current_gpu_runtime_state(&shared_orphan_id)
                .unwrap()
                .active
        );

        tokio::time::sleep(Duration::from_millis(620)).await;
        assert!(
            shared_del_calls.load(Ordering::SeqCst) >= 4,
            "background reaper must still delete shared-app machine after status() observed stopped"
        );
    }

    #[tokio::test]
    async fn shared_app_ambiguous_create_empty_initial_discovery_retains_cleanup_and_reaps_late_gpu_machine(
    ) {
        use std::sync::atomic::AtomicUsize;
        use wiremock::matchers::{method, path};
        use wiremock::Request as WireRequest;

        // Scenario A: `POST /machines` on a shared app returns `504` while the machine is still
        // materializing upstream. `GET /machines` returns `200 []` across ALL inline discovery
        // attempts, an immediate `status()` poll, AND the first background reaper poll, before
        // returning `fly_late_gpu_01` on the second reaper poll. `best_effort_cleanup` MUST NOT
        // treat `200 []` as `ConfirmedAbsent`; it must retain `cleanup_only` + `FlyPersistedTarget`
        // + active GPU cursor, `status()` must NOT disarm the reaper, and the reaper must discover
        // and force-delete `fly_late_gpu_01` once it materializes!
        let srv_a = MockServer::start().await;
        let list_calls_a = Arc::new(AtomicUsize::new(0));
        let del_calls_a = Arc::new(AtomicUsize::new(0));
        let posted_name_a = Arc::new(Mutex::new(String::new()));

        let name_sink_a = Arc::clone(&posted_name_a);
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-shared-late-a/machines"))
            .respond_with(move |req: &WireRequest| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                *name_sink_a.lock().unwrap() = body["name"].as_str().unwrap().to_string();
                ResponseTemplate::new(504).set_body_string("upstream gateway timeout")
            })
            .mount(&srv_a)
            .await;

        let list_cnt_a = Arc::clone(&list_calls_a);
        let name_ref_a = Arc::clone(&posted_name_a);
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-shared-late-a/machines"))
            .respond_with(move |_req: &WireRequest| {
                let call_idx = list_cnt_a.fetch_add(1, Ordering::SeqCst);
                // Calls 0..=2: inline discovery during `create` (`200 []`)
                // Call 3: `status()` poll while machine is still not visible (`200 []`)
                // Calls 4..=6: premature `destroy()` inline discovery attempts (`200 []`)
                // Call 7: reaper poll #0 (`200 []`)
                // Call 8+: delayed machine `fly_late_gpu_01` materializes!
                if call_idx < 8 {
                    ResponseTemplate::new(200).set_body_json(json!([]))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!([{
                        "id": "fly_late_gpu_01",
                        "name": name_ref_a.lock().unwrap().clone(),
                        "state": "started"
                    }]))
                }
            })
            .mount(&srv_a)
            .await;

        let del_cnt_a = Arc::clone(&del_calls_a);
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-shared-late-a/machines/fly_late_gpu_01"))
            .respond_with(move |_req: &WireRequest| {
                del_cnt_a.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
            })
            .mount(&srv_a)
            .await;

        let fly_a = make_fly_provider(&srv_a.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-shared-late-a"))
            .with_gpu_enabled(true)
            .with_cleanup_policy(3, 5, 4, 60);

        let mut gpu_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        gpu_req.egress = crate::types::EgressPolicy::Full;
        gpu_req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("A10G", 2));

        let create_err_a = fly_a
            .create(&gpu_req)
            .await
            .expect_err("504 POST /machines must fail create");
        let orphan_id_a = create_err_a
            .receipt()
            .and_then(|r| r.sandbox_id.clone())
            .expect("ambiguous shared-app failure receipt carries sandbox_id");
        assert_eq!(
            list_calls_a.load(Ordering::SeqCst),
            3,
            "inline cleanup must retry NotVisibleYet across all 3 attempts"
        );
        assert!(
            fly_a.current_sandbox_resources(&orphan_id_a).is_some(),
            "NotVisibleYet after ambiguous POST /machines must retain cleanup_only session"
        );
        let persisted_a = lookup_fly_persisted_target(&orphan_id_a)
            .expect("FlyPersistedTarget recorded for stateless CLI recovery");
        assert_eq!(persisted_a.app_name, "hg-shared-late-a");
        assert!(!persisted_a.ephemeral_app);
        assert_eq!(persisted_a.machine_id, None);
        assert!(
            fly_a
                .current_gpu_runtime_state(&orphan_id_a)
                .expect("active cursor while late creation is unconfirmed")
                .active
        );

        // `status()` seeing `200 []` returns `SandboxNotFound` WITHOUT disarming the reaper!
        let st_err_a = fly_a.status(&orphan_id_a).await.unwrap_err();
        assert!(matches!(
            st_err_a.config_error,
            Some(ConfigErrorKind::SandboxNotFound { .. })
        ));
        assert!(
            fly_a
                .current_gpu_runtime_state(&orphan_id_a)
                .unwrap()
                .active,
            "status() seeing 200 [] must not freeze cursor or disarm reaper"
        );

        // Premature `destroy()` while `GET /machines` still returns `200 []` (`NotVisibleYet`)
        // MUST fail closed and retain `cleanup_only` recovery state rather than falsely reporting
        // teardown success!
        let early_del_err = fly_a
            .destroy(&orphan_id_a)
            .await
            .expect_err("destroy before delayed machine is visible must fail closed");
        assert_eq!(early_del_err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(early_del_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert!(
            fly_a.current_sandbox_resources(&orphan_id_a).is_some(),
            "failed unconfirmed destroy must retain cleanup_only session"
        );
        assert!(lookup_fly_persisted_target(&orphan_id_a).is_some());

        // Wait for reaper poll #0 (`50ms`, sees `200 []`) + reaper poll #1 (`100ms`, sees `fly_late_gpu_01` and DELETEs)!
        let deadline = Instant::now() + Duration::from_millis(900);
        while del_calls_a.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            del_calls_a.load(Ordering::SeqCst),
            1,
            "background reaper must continue polling past initial 200 [] and delete late-materialized GPU machine"
        );
        assert!(
            !fly_a
                .current_gpu_runtime_state(&orphan_id_a)
                .unwrap()
                .active,
            "confirmed reaper deletion must stop GPU runtime cursor"
        );
        assert_eq!(
            lookup_fly_persisted_target(&orphan_id_a).and_then(|t| t.machine_id),
            Some("fly_late_gpu_01".to_string())
        );
        fly_a
            .destroy(&orphan_id_a)
            .await
            .expect("destroy succeeds cleanly once late machine was discovered/deleted");
        assert!(fly_a.current_sandbox_resources(&orphan_id_a).is_none());

        // Scenario B: Explicit `destroy()` called immediately after `create` failed (when attempt 0
        // of `destroy` STILL sees `200 []` and attempt 1 sees `fly_late_gpu_02`) discovers and
        // deletes the late-materialized machine!
        let srv_b = MockServer::start().await;
        let list_calls_b = Arc::new(AtomicUsize::new(0));
        let del_calls_b = Arc::new(AtomicUsize::new(0));
        let posted_name_b = Arc::new(Mutex::new(String::new()));

        let name_sink_b = Arc::clone(&posted_name_b);
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-shared-late-b/machines"))
            .respond_with(move |req: &WireRequest| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                *name_sink_b.lock().unwrap() = body["name"].as_str().unwrap().to_string();
                ResponseTemplate::new(504).set_body_string("upstream gateway timeout")
            })
            .mount(&srv_b)
            .await;

        let list_cnt_b = Arc::clone(&list_calls_b);
        let name_ref_b = Arc::clone(&posted_name_b);
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-shared-late-b/machines"))
            .respond_with(move |_req: &WireRequest| {
                let call_idx = list_cnt_b.fetch_add(1, Ordering::SeqCst);
                // Calls 0..=2: inline discovery during `create` (`200 []`)
                // Call 3: `destroy()` discovery attempt 0 (`200 []`)
                // Call 4+: `destroy()` discovery attempt 1 finds `fly_late_gpu_02`!
                if call_idx < 4 {
                    ResponseTemplate::new(200).set_body_json(json!([]))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!([{
                        "id": "fly_late_gpu_02",
                        "name": name_ref_b.lock().unwrap().clone(),
                        "state": "started"
                    }]))
                }
            })
            .mount(&srv_b)
            .await;

        let del_cnt_b = Arc::clone(&del_calls_b);
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-shared-late-b/machines/fly_late_gpu_02"))
            .respond_with(move |_req: &WireRequest| {
                del_cnt_b.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
            })
            .mount(&srv_b)
            .await;

        let fly_b = make_fly_provider(&srv_b.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-shared-late-b"))
            .with_gpu_enabled(true)
            .with_cleanup_policy(3, 5, 4, 500);

        let create_err_b = fly_b.create(&gpu_req).await.unwrap_err();
        let orphan_id_b = create_err_b
            .receipt()
            .and_then(|r| r.sandbox_id.clone())
            .unwrap();
        let del_env_b = fly_b
            .destroy(&orphan_id_b)
            .await
            .expect("destroy retries NotVisibleYet and deletes late machine");
        assert_eq!(del_calls_b.load(Ordering::SeqCst), 1);
        assert_eq!(del_env_b.receipt.resources.gpu_count, Some(2));
        assert!(del_env_b.receipt.resources.gpu_seconds.unwrap_or(0.0) > 0.0);
        assert!(fly_b.current_sandbox_resources(&orphan_id_b).is_none());
    }

    #[tokio::test]
    async fn ephemeral_fly_destroy_freezes_gpu_cursor_when_machine_deletes_before_app_delete_fails_and_enforces_cleanup_capacity(
    ) {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::Request as WireRequest;

        // Part 1: Ephemeral-app `destroy` succeeds on Machine `DELETE` (`200 OK`) and fails on
        // App `DELETE` (`503`). The failed `Destroy` receipt settles uptime up to Machine deletion,
        // immediately freezes `runtime_stopped_at` (`active == false`), bumps `generation`, and
        // clears `machine_id` so retrying `destroy` after a 60ms delay emits `0.0` GPU/vCPU seconds!
        let srv = MockServer::start().await;
        let allow_app_del = Arc::new(AtomicBool::new(false));
        let machine_del_cnt = Arc::new(AtomicUsize::new(0));
        let app_del_cnt = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/v1/apps"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "ok": true })))
            .mount(&srv)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/v1/apps/hg-sbx-[a-z0-9]+/machines$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_ephem_partial_m1",
                "state": "started",
                "config": {
                    "guest": {
                        "cpus": 4,
                        "memory_mb": 16384,
                        "gpus": 2,
                        "gpu_kind": "a10"
                    }
                },
                "events": []
            })))
            .mount(&srv)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines/fly_ephem_partial_m1/wait$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&srv)
            .await;

        let m_del_hook = Arc::clone(&machine_del_cnt);
        Mock::given(method("DELETE"))
            .and(path_regex(
                r"^/v1/apps/hg-sbx-[a-z0-9]+/machines/fly_ephem_partial_m1$",
            ))
            .respond_with(move |_req: &WireRequest| {
                m_del_hook.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
            })
            .mount(&srv)
            .await;

        let allow_app_hook = Arc::clone(&allow_app_del);
        let a_del_hook = Arc::clone(&app_del_cnt);
        Mock::given(method("DELETE"))
            .and(path_regex(r"^/v1/apps/hg-sbx-[a-z0-9]+$"))
            .respond_with(move |_req: &WireRequest| {
                a_del_hook.fetch_add(1, Ordering::SeqCst);
                if allow_app_hook.load(Ordering::SeqCst) {
                    ResponseTemplate::new(202)
                } else {
                    ResponseTemplate::new(503).set_body_string("app delete temporarily failing")
                }
            })
            .mount(&srv)
            .await;

        let fly = make_fly_provider(&srv.uri(), TEST_FLY_CTRL_TOKEN, None)
            .with_gpu_enabled(true)
            .with_max_cleanup_sessions(1);
        let mut gpu_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        gpu_req.egress = crate::types::EgressPolicy::Full;
        gpu_req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::new("A10G", 2));

        let created = fly.create(&gpu_req).await.expect("create 2x A10G");
        let sid = created.data.sandbox_id;
        let gen_before = fly.current_gpu_runtime_state(&sid).unwrap().generation;
        tokio::time::sleep(Duration::from_millis(30)).await;

        // First `destroy`: Machine `DELETE` succeeds (`200`), App `DELETE` fails (`503`)!
        let del_err = fly
            .destroy(&sid)
            .await
            .expect_err("app delete 503 must fail destroy");
        assert_eq!(machine_del_cnt.load(Ordering::SeqCst), 1);
        assert_eq!(app_del_cnt.load(Ordering::SeqCst), 1);
        let err_rcpt = del_err.receipt().expect("destroy failure receipt");
        assert!(
            err_rcpt.resources.gpu_seconds.unwrap_or(0.0) >= 0.04,
            "first destroy failure receipt settles pre-machine-delete GPU runtime"
        );

        let snap_after_m_del = fly
            .current_gpu_runtime_state(&sid)
            .expect("session retained for remaining app cleanup");
        assert!(
            !snap_after_m_del.active,
            "confirmed Machine deletion MUST freeze GPU billing cursor before app cleanup"
        );
        assert!(
            snap_after_m_del.generation > gen_before,
            "confirmed Machine deletion MUST advance cursor generation"
        );
        assert_eq!(
            lookup_fly_persisted_target(&sid).and_then(|t| t.machine_id),
            None
        );

        // Because 1 unresolved `cleanup_only` app entry is now pending and `max_cleanup_sessions == 1`,
        // a new `create` MUST fail closed with `QuotaExceeded` rather than evicting `&sid`!
        let cap_err = fly.create(&gpu_req).await.unwrap_err();
        assert_eq!(cap_err.failure_code(), FailureCode::QuotaExceeded);
        assert!(fly.current_sandbox_resources(&sid).is_some());

        // Sleep 60ms while Machine is already gone, then retry `destroy`: App `DELETE` succeeds,
        // Machine `DELETE` is NOT re-sent, and metered GPU/vCPU runtime on retry is strictly `0.0`!
        tokio::time::sleep(Duration::from_millis(60)).await;
        allow_app_del.store(true, Ordering::SeqCst);
        let del_ok = fly
            .destroy(&sid)
            .await
            .expect("retried destroy finishes deleting ephemeral app");
        assert_eq!(
            machine_del_cnt.load(Ordering::SeqCst),
            1,
            "already-deleted Machine must not be deleted again"
        );
        assert_eq!(app_del_cnt.load(Ordering::SeqCst), 2);
        assert_eq!(
            del_ok.receipt.resources.gpu_seconds,
            Some(0.0),
            "post-machine-delete app cleanup retry must charge 0.0 GPU-seconds"
        );
        assert_eq!(del_ok.receipt.resources.vcpu_seconds, 0.0);
        assert!(fly.current_sandbox_resources(&sid).is_none());

        // Part 2: Rehydrating an inactive `GpuRuntimeStateSnapshot` carrying frozen post-create
        // reaper usage (`unbilled_carry_us: 500_000` on `2x A10G`) into a fresh `FlyProvider`
        // preserves the carry in `current_gpu_runtime_state` and settles `~1.0` GPU-s on `destroy`!
        let srv_carry = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-sbx-carry01"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&srv_carry)
            .await;
        let fly_rehydrated =
            make_fly_provider(&srv_carry.uri(), TEST_FLY_CTRL_TOKEN, None).with_gpu_enabled(true);
        stage_fly_hydration_target(
            "sbx_carry_rehydrate_01",
            FlyPersistedTarget {
                app_name: "hg-sbx-carry01".to_string(),
                ephemeral_app: true,
                machine_id: None,
            },
            None,
            true,
        );
        assert!(fly_rehydrated.seed_known_sandbox(
            "sbx_carry_rehydrate_01",
            WorkloadMode::Command,
            &gpu_req.resources,
        ));
        fly_rehydrated.seed_gpu_runtime_state(
            "sbx_carry_rehydrate_01",
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: None,
                settled_runtime_us: 200_000,
                unbilled_carry_us: 500_000,
                ttl_secs: None,
                active: false,
                destroyed: false,
                generation: 1,
                cpu_memory_confirmed: true,
            },
        );
        let snap_rehydrated = fly_rehydrated
            .current_gpu_runtime_state("sbx_carry_rehydrate_01")
            .expect("rehydrated snapshot");
        assert!(!snap_rehydrated.active);
        assert_eq!(snap_rehydrated.unbilled_carry_us, 500_000);
        let carry_del = fly_rehydrated
            .destroy("sbx_carry_rehydrate_01")
            .await
            .expect("destroy settles rehydrated inactive carry");
        assert!(
            (carry_del.receipt.resources.gpu_seconds.unwrap_or(0.0) - 1.0).abs() < 0.05,
            "2x A10G * 0.5s frozen carry must settle ~1.0 GPU-seconds, got {:?}",
            carry_del.receipt.resources.gpu_seconds
        );

        // Part 3: Completed background reaper with attached `ReceiptSink` emits the final
        // `Destroy` receipt and clears unsettled carry so subsequent creates at capacity succeed!
        let srv_bg = MockServer::start().await;
        let bg_del_attempt = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-bg-settle/machines"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_bg_m1",
                "state": "started",
                "config": {
                    "guest": {
                        "cpus": 4,
                        "memory_mb": 16384,
                        "gpus": 1,
                        "gpu_kind": "a10"
                    }
                },
                "events": []
            })))
            .mount(&srv_bg)
            .await;
        let bg_del_hook = Arc::clone(&bg_del_attempt);
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-bg-settle/machines/fly_bg_m1"))
            .respond_with(move |_req: &WireRequest| {
                let idx = bg_del_hook.fetch_add(1, Ordering::SeqCst);
                // Inline attempts 0..2 fail (`503`); background reaper attempt (`idx >= 2`) succeeds!
                if idx < 2 {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
                }
            })
            .mount(&srv_bg)
            .await;

        #[derive(Default)]
        struct RecordingSink(Mutex<Vec<Receipt>>);
        #[async_trait]
        impl ReceiptSink for RecordingSink {
            async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
                self.0.lock().unwrap().push(receipt.clone());
                Ok(())
            }
        }
        let mem_sink = Arc::new(RecordingSink::default());
        let fly_bg = make_fly_provider(&srv_bg.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-bg-settle"))
            .with_gpu_enabled(true)
            .with_cleanup_policy(2, 5, 3, 15)
            .with_max_cleanup_sessions(1);
        fly_bg.attach_background_receipt_sink(Arc::clone(&mem_sink) as Arc<dyn ReceiptSink>);

        // Underprovisioned (`gpus: 1` vs requested `A10G:2`) triggers inline cleanup (503) -> reaper!
        let mismatch_err = fly_bg.create(&gpu_req).await.unwrap_err();
        assert_eq!(
            mismatch_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        let bg_rcpts = mem_sink.0.lock().unwrap().clone();
        assert_eq!(
            bg_rcpts.len(),
            1,
            "completed reaper must emit 1 Destroy settlement receipt to background sink"
        );
        assert_eq!(bg_rcpts[0].operation, SandboxOperation::Destroy);
        assert!(bg_rcpts[0].outcome.ok);
        assert!(bg_rcpts[0].resources.gpu_seconds.unwrap_or(0.0) > 0.0);

        // Because the completed reaper settled carry to 0, a subsequent create is NOT blocked by
        // `QuotaExceeded` (`max_cleanup_sessions == 1`), proving pruning succeeded after settlement!
        let next_err = fly_bg.create(&gpu_req).await.unwrap_err();
        assert_eq!(
            next_err.failure_code(),
            FailureCode::CapabilityUnsatisfied,
            "settled cleanup entry must prune cleanly rather than tripping QuotaExceeded"
        );

        // Part 4: Flaky background sink (e.g. SQLite committed + JSONL failed) replays the EXACT
        // memoized `receipt_id` on retry, and concurrent `status` overlapping a slow reaper sink
        // emission waits on `settlement_gate` and emits `0.0` GPU-s without double-billing!
        struct FlakySlowSink {
            fail_first: AtomicBool,
            attempted_ids: Mutex<Vec<String>>,
            delivered: Mutex<Vec<Receipt>>,
        }
        #[async_trait]
        impl ReceiptSink for FlakySlowSink {
            async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
                self.attempted_ids
                    .lock()
                    .unwrap()
                    .push(receipt.receipt_id.clone());
                tokio::time::sleep(Duration::from_millis(40)).await;
                if self.fail_first.swap(false, Ordering::SeqCst) {
                    return Err(HourglassError::telemetry(FailureCode::InternalError));
                }
                self.delivered.lock().unwrap().push(receipt.clone());
                Ok(())
            }
        }

        let srv_flaky = MockServer::start().await;
        let flaky_del_cnt = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/v1/apps/hg-flaky-sink/machines"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_flaky_m1",
                "state": "started",
                "config": {
                    "guest": {
                        "cpus": 4,
                        "memory_mb": 16384,
                        "gpus": 1,
                        "gpu_kind": "a10"
                    }
                },
                "events": []
            })))
            .mount(&srv_flaky)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/apps/hg-flaky-sink/machines/fly_flaky_m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "fly_flaky_m1",
                "state": "destroyed",
                "config": {
                    "guest": {
                        "cpus": 4,
                        "memory_mb": 16384,
                        "gpus": 1,
                        "gpu_kind": "a10"
                    }
                },
                "events": []
            })))
            .mount(&srv_flaky)
            .await;
        let flaky_del_hook = Arc::clone(&flaky_del_cnt);
        Mock::given(method("DELETE"))
            .and(path("/v1/apps/hg-flaky-sink/machines/fly_flaky_m1"))
            .respond_with(move |_req: &WireRequest| {
                let idx = flaky_del_hook.fetch_add(1, Ordering::SeqCst);
                if idx < 2 {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
                }
            })
            .mount(&srv_flaky)
            .await;

        let flaky_sink = Arc::new(FlakySlowSink {
            fail_first: AtomicBool::new(true),
            attempted_ids: Mutex::new(Vec::new()),
            delivered: Mutex::new(Vec::new()),
        });
        let fly_flaky = Arc::new(
            make_fly_provider(&srv_flaky.uri(), TEST_FLY_CTRL_TOKEN, Some("hg-flaky-sink"))
                .with_gpu_enabled(true)
                .with_cleanup_policy(2, 5, 3, 15)
                .with_max_cleanup_sessions(1),
        );
        fly_flaky.attach_background_receipt_sink(Arc::clone(&flaky_sink) as Arc<dyn ReceiptSink>);

        let flaky_create_err = fly_flaky.create(&gpu_req).await.unwrap_err();
        let flaky_sid = flaky_create_err
            .receipt()
            .and_then(|r| r.sandbox_id.clone())
            .expect("orphan sandbox_id");

        // Poll `status` at t+25ms while the reaper's first `FlakySlowSink::emit` (40ms) is in flight!
        tokio::time::sleep(Duration::from_millis(25)).await;
        let concurrent_st = fly_flaky
            .status(&flaky_sid)
            .await
            .expect("status during in-flight reaper sink emission");
        assert_eq!(
            concurrent_st.receipt.resources.gpu_seconds,
            Some(0.0),
            "status overlapping reaper settlement must charge 0.0 GPU-seconds"
        );

        // Wait for the reaper's failing first `emit` to finish, then trigger create-time replay:
        tokio::time::sleep(Duration::from_millis(45)).await;
        let _ = fly_flaky.create(&gpu_req).await.unwrap_err();
        let attempted = flaky_sink.attempted_ids.lock().unwrap().clone();
        assert!(
            attempted.len() >= 2,
            "expected initial reaper emit + retry replay, got {attempted:?}"
        );
        assert_eq!(
            attempted[0], attempted[1],
            "retried cleanup settlement MUST preserve the exact memoized receipt_id"
        );
        let delivered = flaky_sink.delivered.lock().unwrap().clone();
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].receipt_id, attempted[0]);
    }
}
