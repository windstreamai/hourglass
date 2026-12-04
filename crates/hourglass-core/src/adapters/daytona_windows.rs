//! Daytona Windows cloud sandbox adapter (`https://app.daytona.io/api` + Toolbox runtime proxy).
//!
//! Implements [`SandboxProvider`] for Daytona Windows VM workspaces (`Command` + `Worker` modes,
//! `OsEnvironment::Windows`, `IsolationTier::MicroVm`, `BillingModel::Uptime`,
//! `warm_pool_supported = true`, `snapshot_pause_supported = true`):
//! - Control-plane requests (`POST /sandbox` with `{ snapshot }`, `GET /sandbox/{id}`,
//!   `POST /sandbox/{id}/stop`, `DELETE /sandbox/{id}`) authenticate with
//!   `Authorization: Bearer <DAYTONA_API_KEY>` (shared with `daytona`).
//! - Toolbox requests (`POST /{id}/process/execute`) map `/workspace` strictly to `C:\workspace`
//!   and execute both guest commands and reparse-point-confined file I/O via constant
//!   zero-interpolation UTF-16LE `-EncodedCommand` PowerShell scripts.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::adapters::common::{
    build_provider_receipt, bytes_with_client_deadline, drain_bytes_until, elapsed_ms,
    encode_powershell_utf16le_b64, is_valid_sandbox_id, json_with_client_deadline,
    map_upstream_http_status, normalize_windows_workspace_path, populate_windows_exec_env,
    require_valid_sandbox_id, sanitize_windows_guest_env, send_with_client_deadline,
    validate_exec_argv, WindowsStdinSource, PS_DELETE_FILE_SCRIPT, PS_EXEC_BOOTSTRAP_SCRIPT,
    PS_READ_FILE_SCRIPT, PS_WRITE_FILE_SCRIPT, WINDOWS_MAX_INLINE_PAYLOAD_BYTES,
    WINDOWS_WORKSPACE_ROOT,
};
use crate::config::{
    DaytonaWindowsProviderConfig, PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION,
};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
    ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment,
    OutcomeEnvelope, Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptTimings,
    ResourceSpec, SandboxHandle, SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Daytona Sandboxes (Windows).
pub const PROVIDER_ID: &str = "daytona_windows";

const DEFAULT_WINDOWS_SNAPSHOT: &str = "windows-small";
const MIN_WINDOWS_VCPU: f64 = 1.0;
const MIN_WINDOWS_MEMORY_MB: u64 = 4_096;

const WINDOWS_SNAPSHOT_TIERS: [(&str, ResourceSpec); 4] = [
    (
        "windows-small",
        ResourceSpec {
            vcpu: 1.0,
            memory_mb: 4_096,
            disk_mb: Some(30_720),
            gpu: None,
        },
    ),
    (
        "windows-medium",
        ResourceSpec {
            vcpu: 2.0,
            memory_mb: 8_192,
            disk_mb: Some(61_440),
            gpu: None,
        },
    ),
    (
        "windows-large",
        ResourceSpec {
            vcpu: 4.0,
            memory_mb: 16_384,
            disk_mb: Some(122_880),
            gpu: None,
        },
    ),
    (
        "windows-xlarge",
        ResourceSpec {
            vcpu: 8.0,
            memory_mb: 32_768,
            disk_mb: Some(245_760),
            gpu: None,
        },
    ),
];

const DEFAULT_PROVISION_POLL_ATTEMPTS: usize = 120;
const DEFAULT_PROVISION_POLL_INTERVAL: Duration = Duration::from_millis(500);
const DEFAULT_TEARDOWN_POLL_ATTEMPTS: usize = 50;
const DEFAULT_TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(100);
const DEFAULT_CONTROL_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_PROVISION_DEADLINE: Duration = Duration::from_secs(180);
const DEFAULT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_EXEC_TRANSPORT_OVERHEAD: Duration = Duration::from_secs(10);
const HOURGLASS_MODE_LABEL_KEY: &str = "hourglass.mode";

#[derive(Debug, Clone)]
struct DaytonaWindowsSession {
    mode: Option<WorkloadMode>,
    toolbox_base_url: Option<String>,
    known_tier: Option<ResourceSpec>,
    partial_resources: PartialDaytonaResources,
    observed_resources: Option<ResourceSpec>,
    guest_env: BTreeMap<String, String>,
    accumulated_active_ms: u64,
    active_since: Option<Instant>,
    last_billed_at: Option<Instant>,
    last_disk_billed_at: Option<Instant>,
    paused_at: Option<Instant>,
}

fn duration_ms_between(earlier: Instant, later: Instant) -> u64 {
    u64::try_from(later.saturating_duration_since(earlier).as_millis()).unwrap_or(u64::MAX)
}

fn resolve_metered_daytona_resources(
    observed: Option<&ResourceSpec>,
    partial: &PartialDaytonaResources,
    tier: Option<&ResourceSpec>,
) -> ResourceSpec {
    if let Some(obs) = observed {
        return obs.clone();
    }
    let baseline = default_daytona_windows_resources();
    ResourceSpec {
        vcpu: partial
            .vcpu
            .or_else(|| tier.map(|t| t.vcpu))
            .unwrap_or(baseline.vcpu),
        memory_mb: partial
            .memory_mb
            .or_else(|| tier.map(|t| t.memory_mb))
            .unwrap_or(baseline.memory_mb),
        disk_mb: partial.disk_mb.or_else(|| tier.and_then(|t| t.disk_mb)),
        gpu: None,
    }
}

impl DaytonaWindowsSession {
    fn metered_resources(&self) -> ResourceSpec {
        resolve_metered_daytona_resources(
            self.observed_resources.as_ref(),
            &self.partial_resources,
            self.known_tier.as_ref(),
        )
    }

    fn merge_observation(
        &mut self,
        partial: PartialDaytonaResources,
        upstream_snapshot: Option<&str>,
    ) {
        self.partial_resources.merge_from(partial);
        if let Some(tier) = upstream_snapshot.and_then(known_windows_snapshot_resources) {
            self.known_tier = Some(tier);
        }
        if let Some(resolved) = self
            .partial_resources
            .resolve_with_tier(self.known_tier.as_ref())
        {
            self.observed_resources = Some(resolved);
        }
    }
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
    control_http_timeout: Duration,
    provision_deadline: Duration,
    cleanup_timeout: Duration,
    default_exec_timeout: Duration,
    exec_transport_overhead: Duration,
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
            gpu_models: Vec::new(),
            max_gpus: 0,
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
            provision_poll_attempts: DEFAULT_PROVISION_POLL_ATTEMPTS,
            provision_poll_interval: DEFAULT_PROVISION_POLL_INTERVAL,
            teardown_poll_attempts: DEFAULT_TEARDOWN_POLL_ATTEMPTS,
            teardown_poll_interval: DEFAULT_TEARDOWN_POLL_INTERVAL,
            control_http_timeout: DEFAULT_CONTROL_HTTP_TIMEOUT,
            provision_deadline: DEFAULT_PROVISION_DEADLINE,
            cleanup_timeout: DEFAULT_CLEANUP_TIMEOUT,
            default_exec_timeout: DEFAULT_EXEC_TIMEOUT,
            exec_transport_overhead: DEFAULT_EXEC_TRANSPORT_OVERHEAD,
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the client-side wall-clock HTTP deadlines for control-plane calls,
    /// provisioning convergence, best-effort cleanup, default command execution, and transport overhead.
    pub fn with_http_timeouts(
        mut self,
        control_http_timeout: Duration,
        provision_deadline: Duration,
        cleanup_timeout: Duration,
        default_exec_timeout: Duration,
        exec_transport_overhead: Duration,
    ) -> Self {
        self.control_http_timeout = control_http_timeout.max(Duration::from_millis(1));
        self.provision_deadline = provision_deadline.max(Duration::from_millis(1));
        self.cleanup_timeout = cleanup_timeout.max(Duration::from_millis(1));
        self.default_exec_timeout = default_exec_timeout.max(Duration::from_millis(1));
        self.exec_transport_overhead = exec_transport_overhead;
        self
    }

    fn exec_transport_deadline(&self, requested_timeout_ms: Option<u64>) -> Duration {
        let base = match requested_timeout_ms {
            Some(ms) => Duration::from_millis(ms.max(1)),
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

    fn resolve_snapshot_and_tier<'a>(
        &'a self,
        req: &'a CreateSandboxRequest,
    ) -> Result<(&'a str, Option<ResourceSpec>), ResourceSpec> {
        let baseline = default_daytona_windows_resources();
        let valid_spec = |s: &ResourceSpec| s.vcpu.is_finite() && s.vcpu > 0.0 && s.memory_mb > 0;
        if !valid_spec(&req.resources)
            || req
                .capabilities
                .min_resources
                .as_ref()
                .is_some_and(|m| !valid_spec(m))
        {
            return Err(baseline);
        }

        let stripped = strip_daytona_scheme(&req.image);
        let configured = self
            .config
            .default_snapshot
            .as_deref()
            .map(strip_daytona_scheme)
            .filter(|s| !s.is_empty());

        if (stripped.is_empty() || stripped == "alpine:3.20") && configured.is_none() {
            for (tier_name, tier_spec) in &WINDOWS_SNAPSHOT_TIERS {
                let fits_req = req.resources.fits_within(tier_spec);
                let fits_min = req
                    .capabilities
                    .min_resources
                    .as_ref()
                    .is_none_or(|m| m.fits_within(tier_spec));
                if fits_req && fits_min {
                    return Ok((tier_name, Some(tier_spec.clone())));
                }
            }
            return Err(baseline);
        }

        let explicit = if stripped.is_empty() || stripped == "alpine:3.20" {
            configured.unwrap_or(DEFAULT_WINDOWS_SNAPSHOT)
        } else {
            stripped
        };

        if let Some(tier_spec) = known_windows_snapshot_resources(explicit) {
            let fits_req = req.resources.fits_within(&tier_spec);
            let fits_min = req
                .capabilities
                .min_resources
                .as_ref()
                .is_none_or(|m| m.fits_within(&tier_spec));
            if !fits_req || !fits_min {
                return Err(tier_spec);
            }
            Ok((explicit, Some(tier_spec)))
        } else {
            Ok((explicit, None))
        }
    }

    fn select_and_validate_snapshot<'a>(
        &'a self,
        req: &'a CreateSandboxRequest,
        operation: SandboxOperation,
    ) -> Result<(&'a str, Option<ResourceSpec>), HourglassError> {
        self.resolve_snapshot_and_tier(req)
            .map_err(|metered_resources| {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::CapabilityGate,
                );
                self.attach_failure_receipt(err, None, req.mode, operation, &metered_resources)
            })
    }

    fn record_active_operation_ms(
        &self,
        sandbox_id: &str,
        op_started: Instant,
        op_ms: u64,
        had_session: bool,
    ) -> (u64, u64) {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let Some(session) = guard.get_mut(sandbox_id) else {
            return (op_ms, op_ms);
        };
        if !had_session {
            if session.active_since.is_none() {
                session.active_since = Some(op_started.min(now));
            }
            session.last_billed_at = Some(now);
            session.last_disk_billed_at = Some(now);
            return (op_ms, op_ms);
        }
        let disk_delta = session
            .last_disk_billed_at
            .map(|t| duration_ms_between(t, now))
            .unwrap_or(op_ms);
        if session.last_disk_billed_at.is_none_or(|t| now > t) {
            session.last_disk_billed_at = Some(now);
        }
        let compute_delta = if session.active_since.is_some() {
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
        };
        (compute_delta, disk_delta)
    }

    fn pause_session_on_drain(
        &self,
        sandbox_id: &str,
        drain_ms: u64,
        known_tier: Option<ResourceSpec>,
        partial_resources: PartialDaytonaResources,
        observed: Option<ResourceSpec>,
    ) -> (Option<u64>, u64, u64) {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
            existing.partial_resources.merge_from(partial_resources);
            if known_tier.is_some() {
                existing.known_tier = known_tier;
            }
            if let Some(resolved) = existing
                .partial_resources
                .resolve_with_tier(existing.known_tier.as_ref())
            {
                existing.observed_resources = Some(resolved);
            } else if observed.is_some() {
                existing.observed_resources = observed;
            }
            let disk_billed = existing
                .last_disk_billed_at
                .map(|t| duration_ms_between(t, now))
                .unwrap_or(drain_ms);
            if existing.last_disk_billed_at.is_none_or(|t| now > t) {
                existing.last_disk_billed_at = Some(now);
            }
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
                (Some(existing.accumulated_active_ms), billed, disk_billed)
            } else {
                existing.last_billed_at = None;
                if existing.paused_at.is_none() {
                    existing.paused_at = Some(now);
                }
                (Some(existing.accumulated_active_ms.max(1)), 0, disk_billed)
            }
        } else {
            guard.insert(
                sandbox_id.to_string(),
                DaytonaWindowsSession {
                    mode: Some(WorkloadMode::Worker),
                    toolbox_base_url: None,
                    known_tier,
                    partial_resources,
                    observed_resources: observed,
                    guest_env: BTreeMap::new(),
                    accumulated_active_ms: drain_ms.max(1),
                    active_since: None,
                    last_billed_at: None,
                    last_disk_billed_at: Some(now),
                    paused_at: Some(now),
                },
            );
            (Some(drain_ms.max(1)), drain_ms, drain_ms)
        }
    }

    fn record_draining_session_ms(
        &self,
        sandbox_id: &str,
        drain_ms: u64,
        known_tier: Option<ResourceSpec>,
        partial_resources: PartialDaytonaResources,
        observed: Option<ResourceSpec>,
    ) -> (Option<u64>, u64, u64) {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
            existing.partial_resources.merge_from(partial_resources);
            if known_tier.is_some() {
                existing.known_tier = known_tier;
            }
            if let Some(resolved) = existing
                .partial_resources
                .resolve_with_tier(existing.known_tier.as_ref())
            {
                existing.observed_resources = Some(resolved);
            } else if observed.is_some() {
                existing.observed_resources = observed;
            }
            let disk_billed = existing
                .last_disk_billed_at
                .map(|t| duration_ms_between(t, now))
                .unwrap_or(drain_ms);
            if existing.last_disk_billed_at.is_none_or(|t| now > t) {
                existing.last_disk_billed_at = Some(now);
            }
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
                (Some(active), billed, disk_billed)
            } else {
                existing.paused_at = None;
                existing.active_since = Some(now);
                existing.last_billed_at = Some(now);
                (Some(existing.accumulated_active_ms.max(1)), 0, disk_billed)
            }
        } else {
            guard.insert(
                sandbox_id.to_string(),
                DaytonaWindowsSession {
                    mode: Some(WorkloadMode::Worker),
                    toolbox_base_url: None,
                    known_tier,
                    partial_resources,
                    observed_resources: observed,
                    guest_env: BTreeMap::new(),
                    accumulated_active_ms: 0,
                    active_since: Some(now),
                    last_billed_at: Some(now),
                    last_disk_billed_at: Some(now),
                    paused_at: None,
                },
            );
            (Some(drain_ms.max(1)), drain_ms, drain_ms)
        }
    }

    fn finish_session_teardown_ms(
        &self,
        sandbox_id: &str,
        teardown_ms: u64,
        already_deleted_upstream: bool,
    ) -> (u64, u64) {
        let now = Instant::now();
        let removed = self
            .sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);
        match removed {
            Some(s) => {
                let compute_ms = if s.active_since.is_some() {
                    s.last_billed_at
                        .map(|t| duration_ms_between(t, now))
                        .unwrap_or(teardown_ms)
                } else {
                    0
                };
                let disk_ms = if already_deleted_upstream && s.active_since.is_none() {
                    0
                } else {
                    s.last_disk_billed_at
                        .map(|t| duration_ms_between(t, now))
                        .unwrap_or(teardown_ms)
                };
                (compute_ms, disk_ms)
            }
            None => (teardown_ms, teardown_ms),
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
            if existing.mode.is_some() {
                return Ok(existing);
            }
        }

        let fallback_resources = default_daytona_windows_resources();
        let url = format!("{api_base}/sandbox/{sandbox_id}");
        let (response, deadline_at) = send_with_client_deadline(
            PROVIDER_ID,
            self.http.get(&url).bearer_auth(api_key),
            self.control_http_timeout,
            step,
        )
        .await
        .map_err(|hg_err| {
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
            let _ = drain_bytes_until(response, deadline_at).await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), step);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                operation,
                &fallback_resources,
            ));
        }

        let parsed: DaytonaGetResponse =
            json_with_client_deadline(PROVIDER_ID, response, deadline_at, step)
                .await
                .map_err(|err| {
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
        let known_tier = parsed
            .snapshot
            .as_deref()
            .and_then(known_windows_snapshot_resources);
        let partial_resources = parse_partial_daytona_resources(
            parsed.cpu,
            parsed.memory_mb,
            parsed.memory,
            parsed.disk_mb,
            parsed.disk,
        );
        let observed_resources = partial_resources.resolve_with_tier(known_tier.as_ref());
        let observed_mode = extract_daytona_workload_mode(parsed.labels.as_ref());
        let has_explicit_state = parsed
            .state
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let state = map_daytona_state(parsed.state.as_deref());
        let is_inactive = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        let should_meter = has_explicit_state && !is_inactive;
        let now = Instant::now();
        let recovered = DaytonaWindowsSession {
            mode: observed_mode,
            toolbox_base_url: toolbox_base_url.clone(),
            known_tier: known_tier.clone(),
            partial_resources,
            observed_resources,
            guest_env: BTreeMap::new(),
            accumulated_active_ms: 0,
            active_since: should_meter.then_some(now),
            last_billed_at: should_meter.then_some(now),
            last_disk_billed_at: Some(now),
            paused_at: is_inactive.then_some(now),
        };

        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
            existing.merge_observation(partial_resources, parsed.snapshot.as_deref());
            if existing.toolbox_base_url.is_none() {
                existing.toolbox_base_url = toolbox_base_url;
            }
            if existing.mode.is_none() && observed_mode.is_some() {
                existing.mode = observed_mode;
            }
            return Ok(existing.clone());
        }
        guard.insert(sandbox_id.to_string(), recovered.clone());
        Ok(recovered)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_powershell_io_script(
        &self,
        effective_toolbox: &str,
        sandbox_id: &str,
        api_key: &str,
        script: &str,
        io_env: &BTreeMap<String, String>,
        timeout_secs: u64,
        step: DiagnosticStep,
        operation: SandboxOperation,
        metered_spec: &ResourceSpec,
    ) -> Result<(DaytonaProcessExecResponse, u64), HourglassError> {
        let encoded_ps = encode_powershell_utf16le_b64(script);
        let command =
            format!("powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded_ps}");
        let payload = DaytonaProcessExecRequest {
            command,
            env: io_env,
            timeout: Some(timeout_secs.max(1)),
        };
        let url = format!("{effective_toolbox}/{sandbox_id}/process/execute");
        let io_deadline = Duration::from_secs(timeout_secs.max(1))
            .min(self.control_http_timeout)
            .saturating_add(self.exec_transport_overhead)
            .max(Duration::from_millis(1));
        let started = Instant::now();
        let (response, deadline_at) = send_with_client_deadline(
            PROVIDER_ID,
            self.http.post(&url).bearer_auth(api_key).json(&payload),
            io_deadline,
            step,
        )
        .await
        .map_err(|hg_err| {
            self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                operation,
                metered_spec,
            )
        })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, deadline_at).await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), step);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                operation,
                metered_spec,
            ));
        }

        let parsed: DaytonaProcessExecResponse =
            json_with_client_deadline(PROVIDER_ID, response, deadline_at, step)
                .await
                .map_err(|err| {
                    self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        operation,
                        metered_spec,
                    )
                })?;
        Ok((parsed, elapsed_ms(started).max(1)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_guest_file_chunked(
        &self,
        effective_toolbox: &str,
        sandbox_id: &str,
        api_key: &str,
        guest_path: &str,
        contents: &[u8],
        step: DiagnosticStep,
        operation: SandboxOperation,
        metered_spec: &ResourceSpec,
    ) -> Result<u64, HourglassError> {
        let empty_chunk: [&[u8]; 1] = [&[]];
        let mut chunk_slices: Vec<&[u8]> = Vec::new();
        let chunks: &[&[u8]] = if contents.is_empty() {
            &empty_chunk
        } else {
            chunk_slices.extend(contents.chunks(WINDOWS_MAX_INLINE_PAYLOAD_BYTES));
            &chunk_slices
        };

        let mut total_io_ms = 0u64;
        for (idx, chunk) in chunks.iter().enumerate() {
            let mut io_env = BTreeMap::new();
            io_env.insert("HG_IO_PATH".to_string(), guest_path.to_string());
            io_env.insert("HG_IO_B64".to_string(), BASE64_STANDARD.encode(chunk));
            io_env.insert(
                "HG_IO_MODE".to_string(),
                if idx == 0 {
                    "truncate".to_string()
                } else {
                    "append".to_string()
                },
            );
            let (parsed, chunk_ms) = self
                .run_powershell_io_script(
                    effective_toolbox,
                    sandbox_id,
                    api_key,
                    PS_WRITE_FILE_SCRIPT,
                    &io_env,
                    30,
                    step,
                    operation,
                    metered_spec,
                )
                .await?;
            total_io_ms = total_io_ms.saturating_add(chunk_ms);
            if parsed.exit_code != 0 {
                let err = HourglassError::provider(PROVIDER_ID, FailureCode::FileIoError, step);
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    operation,
                    metered_spec,
                ));
            }
        }
        Ok(total_io_ms.max(1))
    }

    async fn best_effort_delete_guest_file(
        &self,
        effective_toolbox: &str,
        sandbox_id: &str,
        api_key: &str,
        guest_path: &str,
    ) {
        let mut cleanup_env = BTreeMap::new();
        cleanup_env.insert("HG_IO_PATH".to_string(), guest_path.to_string());
        let encoded_ps = encode_powershell_utf16le_b64(PS_DELETE_FILE_SCRIPT);
        let command =
            format!("powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded_ps}");
        let payload = DaytonaProcessExecRequest {
            command,
            env: &cleanup_env,
            timeout: Some(5),
        };
        let url = format!("{effective_toolbox}/{sandbox_id}/process/execute");
        let cleanup_cap = self.cleanup_timeout;
        let _ = tokio::time::timeout(cleanup_cap, async {
            if let Ok((resp, dl)) = send_with_client_deadline(
                PROVIDER_ID,
                self.http.post(&url).bearer_auth(api_key).json(&payload),
                cleanup_cap,
                DiagnosticStep::Exec,
            )
            .await
            {
                let _ = drain_bytes_until(resp, dl).await;
            }
        })
        .await;
    }

    async fn best_effort_cleanup_sandbox(&self, api_base: &str, api_key: &str, sandbox_id: &str) {
        let url = format!("{api_base}/sandbox/{sandbox_id}");
        let cleanup_cap = self.cleanup_timeout;
        let _ = tokio::time::timeout(cleanup_cap, async {
            let Ok((resp, dl)) = send_with_client_deadline(
                PROVIDER_ID,
                self.http.delete(&url).bearer_auth(api_key),
                cleanup_cap,
                DiagnosticStep::Teardown,
            )
            .await
            else {
                return;
            };
            let status = resp.status();
            let _ = drain_bytes_until(resp, dl).await;
            if status == reqwest::StatusCode::NOT_FOUND || !status.is_success() {
                return;
            }

            for attempt in 0..self.teardown_poll_attempts {
                let Ok((check, poll_dl)) = send_with_client_deadline(
                    PROVIDER_ID,
                    self.http.get(&url).bearer_auth(api_key),
                    cleanup_cap,
                    DiagnosticStep::Teardown,
                )
                .await
                else {
                    break;
                };
                if check.status() == reqwest::StatusCode::NOT_FOUND || !check.status().is_success()
                {
                    let _ = drain_bytes_until(check, poll_dl).await;
                    break;
                }
                let Ok(info) = json_with_client_deadline::<DaytonaGetResponse>(
                    PROVIDER_ID,
                    check,
                    poll_dl,
                    DiagnosticStep::Teardown,
                )
                .await
                else {
                    break;
                };
                if matches!(
                    info.state
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .as_deref(),
                    Some("destroyed" | "deleted")
                ) {
                    break;
                }
                if attempt + 1 < self.teardown_poll_attempts {
                    tokio::time::sleep(self.teardown_poll_interval).await;
                }
            }
        })
        .await;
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
        self.make_receipt_with_disk(
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            metered_ms,
            metered_ms,
            timings,
            outcome,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt_with_disk(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        compute_ms: u64,
        disk_ms: u64,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        if compute_ms == disk_ms {
            return build_provider_receipt(
                PROVIDER_ID,
                BillingModel::Uptime,
                self.pricing_catalog.as_ref(),
                sandbox_id,
                mode,
                operation,
                cold_start,
                resources_spec,
                compute_ms,
                timings,
                outcome,
            );
        }
        let safe_id = sandbox_id.filter(|id| is_valid_sandbox_id(id));
        let mut resources = ReceiptResources::from_spec_and_duration_ms(resources_spec, compute_ms);
        resources.disk_gb_seconds = resources_spec
            .disk_mb
            .map(|mb| ((mb as f64) / 1024.0) * ((disk_ms as f64) / 1000.0));
        let cost = self
            .pricing_catalog
            .as_ref()
            .and_then(|cat| cat.build_receipt_cost(PROVIDER_ID, &resources, None).ok())
            .unwrap_or_else(|| ReceiptCost {
                billing_model: BillingModel::Uptime,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            });
        Receipt::new(
            safe_id,
            PROVIDER_ID,
            mode,
            operation,
            cold_start,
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
    labels: BTreeMap<&'static str, &'static str>,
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
    #[serde(default, alias = "snapshotName", alias = "snapshot_name")]
    snapshot: Option<String>,
}

#[derive(Serialize)]
struct DaytonaProcessExecRequest<'a> {
    command: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaytonaProcessExecResponse {
    #[serde(alias = "exit_code")]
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
    #[serde(
        default,
        alias = "error_reason",
        alias = "error",
        alias = "failureReason",
        alias = "failure_reason"
    )]
    error_reason: Option<String>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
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
    #[serde(default, alias = "snapshotName", alias = "snapshot_name")]
    snapshot: Option<String>,
}

fn extract_daytona_workload_mode(
    labels: Option<&BTreeMap<String, String>>,
) -> Option<WorkloadMode> {
    let labels = labels?;
    for (k, v) in labels {
        if k.trim().eq_ignore_ascii_case(HOURGLASS_MODE_LABEL_KEY) {
            match v.trim().to_ascii_lowercase().as_str() {
                "worker" => return Some(WorkloadMode::Worker),
                "command" => return Some(WorkloadMode::Command),
                _ => {}
            }
        }
    }
    None
}

fn default_daytona_windows_resources() -> ResourceSpec {
    ResourceSpec::new(MIN_WINDOWS_VCPU, MIN_WINDOWS_MEMORY_MB)
}

fn strip_daytona_scheme(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("daytona://")
        .map(str::trim)
        .unwrap_or(trimmed)
}

fn known_windows_snapshot_resources(snapshot: &str) -> Option<ResourceSpec> {
    let clean = strip_daytona_scheme(snapshot);
    WINDOWS_SNAPSHOT_TIERS
        .iter()
        .find(|(name, _)| clean.eq_ignore_ascii_case(name))
        .map(|(_, spec)| spec.clone())
}

#[derive(Debug, Default, Clone, Copy)]
struct PartialDaytonaResources {
    vcpu: Option<f64>,
    memory_mb: Option<u64>,
    disk_mb: Option<u64>,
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
    }

    fn resolve_with_tier(&self, tier: Option<&ResourceSpec>) -> Option<ResourceSpec> {
        let vcpu = self.vcpu.or_else(|| tier.map(|t| t.vcpu))?;
        let memory_mb = self.memory_mb.or_else(|| tier.map(|t| t.memory_mb))?;
        let disk_mb = self.disk_mb.or_else(|| tier.and_then(|t| t.disk_mb));
        Some(ResourceSpec {
            vcpu,
            memory_mb,
            disk_mb,
            gpu: None,
        })
    }
}

fn parse_partial_daytona_resources(
    cpu: Option<f64>,
    memory_mb: Option<u64>,
    memory_gib: Option<f64>,
    disk_mb: Option<u64>,
    disk_gib: Option<f64>,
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
    PartialDaytonaResources {
        vcpu: parsed_cpu,
        memory_mb: parsed_mem_mb,
        disk_mb: parsed_disk_mb,
    }
}

fn map_daytona_state(raw: Option<&str>) -> SandboxState {
    match raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("started" | "running") => SandboxState::Running,
        Some("creating" | "starting" | "pending") | None => SandboxState::Pending,
        Some("stopping" | "draining") => SandboxState::Draining,
        Some("stopped" | "archived" | "destroyed" | "deleted") => SandboxState::Stopped,
        _ => SandboxState::Failed,
    }
}

fn classify_daytona_failed_state(
    mode: WorkloadMode,
    raw_state: Option<&str>,
    error_reason: Option<&str>,
) -> FailureCode {
    let has_oom_hint = |raw: &str| {
        let lower = raw.to_ascii_lowercase();
        lower.contains("oom") || lower.contains("out of memory") || lower.contains("out-of-memory")
    };
    let has_image_pull_hint = |raw: &str| {
        let lower = raw.to_ascii_lowercase();
        lower.contains("image pull")
            || lower.contains("pull image")
            || lower.contains("manifest unknown")
            || lower.contains("image not found")
    };
    if raw_state.is_some_and(has_oom_hint) || error_reason.is_some_and(has_oom_hint) {
        FailureCode::OomKilled
    } else if raw_state.is_some_and(|s| s.trim().eq_ignore_ascii_case("build_failed"))
        || error_reason.is_some_and(has_image_pull_hint)
    {
        FailureCode::ImagePullFailed
    } else if mode == WorkloadMode::Worker {
        FailureCode::WorkerEntrypointFailed
    } else {
        FailureCode::Provider5xx
    }
}

fn is_daytona_terminal_error_state(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("error" | "build_failed" | "failed" | "destroyed" | "deleted")
    )
}

fn partial_observation_satisfies_spec(
    requested: &ResourceSpec,
    partial: &PartialDaytonaResources,
) -> bool {
    if let Some(obs_cpu) = partial.vcpu {
        if !requested.vcpu.is_finite() || requested.vcpu > obs_cpu {
            return false;
        }
    }
    if let Some(obs_mem) = partial.memory_mb {
        if requested.memory_mb > obs_mem {
            return false;
        }
    }
    if let (Some(req_disk), Some(obs_disk)) = (requested.disk_mb, partial.disk_mb) {
        if req_disk > obs_disk {
            return false;
        }
    }
    true
}

fn spec_satisfied_by_observed(requested: &ResourceSpec, observed: &ResourceSpec) -> bool {
    if !requested.fits_within(observed) {
        return false;
    }
    if requested.disk_mb.is_some() && observed.disk_mb.is_none() {
        return false;
    }
    true
}

fn post_create_resources_satisfied(
    req: &CreateSandboxRequest,
    observed_resources: Option<&ResourceSpec>,
    partial: &PartialDaytonaResources,
) -> bool {
    if !partial_observation_satisfies_spec(&req.resources, partial)
        || req
            .capabilities
            .min_resources
            .as_ref()
            .is_some_and(|min| !partial_observation_satisfies_spec(min, partial))
    {
        return false;
    }
    match observed_resources {
        Some(obs) => {
            spec_satisfied_by_observed(&req.resources, obs)
                && req
                    .capabilities
                    .min_resources
                    .as_ref()
                    .is_none_or(|min| spec_satisfied_by_observed(min, obs))
        }
        None => {
            let baseline_default = ResourceSpec::default();
            req.capabilities.min_resources.is_none()
                && (req.resources.vcpu <= baseline_default.vcpu || partial.vcpu.is_some())
                && (req.resources.memory_mb <= baseline_default.memory_mb
                    || partial.memory_mb.is_some())
                && (req.resources.disk_mb.is_none() || partial.disk_mb.is_some())
        }
    }
}

#[async_trait]
impl SandboxProvider for DaytonaWindowsProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    fn supports_request(&self, req: &CreateSandboxRequest) -> bool {
        if crate::types::resolve_requested_gpu(req) != Ok(None) {
            return false;
        }
        self.resolve_snapshot_and_tier(req).is_ok()
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let operation = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };
        let baseline_resources = default_daytona_windows_resources();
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
                &baseline_resources,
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
                    &baseline_resources,
                ));
            }
        };

        let (snapshot, mut observed_resources) =
            self.select_and_validate_snapshot(req, operation)?;
        let pre_provision_metered = observed_resources
            .clone()
            .unwrap_or_else(default_daytona_windows_resources);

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
                &pre_provision_metered,
            ));
        }

        let (api_key, api_base, _toolbox_base, target) =
            self.resolve_creds(None, req.mode, operation, &pre_provision_metered)?;

        let sanitized_guest_env = sanitize_windows_guest_env(req.env.expose_for_guest_injection());
        let guest_env_ref = &sanitized_guest_env;
        let mode_label = match req.mode {
            WorkloadMode::Command => "command",
            WorkloadMode::Worker => "worker",
        };
        let payload = DaytonaWindowsCreateRequest {
            snapshot,
            env: guest_env_ref,
            labels: BTreeMap::from([(HOURGLASS_MODE_LABEL_KEY, mode_label)]),
            network_block_all,
            auto_stop_interval: req.ttl_secs.div_ceil(60).max(1),
            target: target.as_deref(),
            entrypoint: (req.mode == WorkloadMode::Worker && !req.entrypoint.is_empty())
                .then_some(req.entrypoint.as_slice()),
        };

        let url = format!("{api_base}/sandbox");
        let started = Instant::now();
        let provision_deadline_at = tokio::time::Instant::now() + self.provision_deadline;
        let (response, create_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http.post(&url).bearer_auth(&api_key).json(&payload),
            self.control_http_timeout.min(self.provision_deadline),
            DiagnosticStep::Provision,
        )
        .await
        .map_err(|hg_err| {
            self.attach_failure_receipt(hg_err, None, req.mode, operation, &pre_provision_metered)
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
                &pre_provision_metered,
            ));
        }

        let created: DaytonaCreateResponse =
            json_with_client_deadline(PROVIDER_ID, response, create_dl, DiagnosticStep::Provision)
                .await
                .map_err(|err| {
                    self.attach_failure_receipt(
                        err,
                        None,
                        req.mode,
                        operation,
                        &pre_provision_metered,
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
                req.mode,
                operation,
                &pre_provision_metered,
            ));
        }

        let mut known_tier = created
            .snapshot
            .as_deref()
            .and_then(known_windows_snapshot_resources)
            .or_else(|| known_windows_snapshot_resources(snapshot));
        let mut observed_partial = parse_partial_daytona_resources(
            created.cpu,
            created.memory_mb,
            created.memory,
            created.disk_mb,
            created.disk,
        );
        observed_resources = observed_partial
            .resolve_with_tier(known_tier.as_ref())
            .or(observed_resources);
        let mut metered_resources = observed_resources
            .clone()
            .unwrap_or_else(default_daytona_windows_resources);

        if !partial_observation_satisfies_spec(&req.resources, &observed_partial)
            || req
                .capabilities
                .min_resources
                .as_ref()
                .is_some_and(|min| !partial_observation_satisfies_spec(min, &observed_partial))
            || observed_resources.as_ref().is_some_and(|obs| {
                !post_create_resources_satisfied(req, Some(obs), &observed_partial)
            })
        {
            self.best_effort_cleanup_sandbox(&api_base, &api_key, &created.id)
                .await;
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(created.id),
                req.mode,
                operation,
                &metered_resources,
            ));
        }

        let mut current_state = created.state;
        let mut session_toolbox = created
            .toolbox_proxy_url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());

        if is_daytona_terminal_error_state(current_state.as_deref()) {
            self.best_effort_cleanup_sandbox(&api_base, &api_key, &created.id)
                .await;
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
                &metered_resources,
            ));
        }

        if map_daytona_state(current_state.as_deref()) != SandboxState::Running {
            let get_url = format!("{api_base}/sandbox/{}", created.id);
            let mut became_running = false;
            for attempt in 0..self.provision_poll_attempts {
                if attempt > 0 {
                    let now_tok = tokio::time::Instant::now();
                    if now_tok >= provision_deadline_at {
                        break;
                    }
                    let sleep_for = self
                        .provision_poll_interval
                        .min(provision_deadline_at.saturating_duration_since(now_tok));
                    tokio::time::sleep(sleep_for).await;
                }
                let now_tok = tokio::time::Instant::now();
                if now_tok >= provision_deadline_at {
                    break;
                }
                let poll_budget = self
                    .control_http_timeout
                    .min(provision_deadline_at.saturating_duration_since(now_tok));
                let (check, poll_dl) = match send_with_client_deadline(
                    PROVIDER_ID,
                    self.http.get(&get_url).bearer_auth(&api_key),
                    poll_budget,
                    DiagnosticStep::Provision,
                )
                .await
                {
                    Ok(pair) => pair,
                    Err(hg_err) => {
                        self.best_effort_cleanup_sandbox(&api_base, &api_key, &created.id)
                            .await;
                        return Err(self.attach_failure_receipt(
                            hg_err,
                            Some(created.id),
                            req.mode,
                            operation,
                            &metered_resources,
                        ));
                    }
                };

                if !check.status().is_success() {
                    let code = check.status().as_u16();
                    let _ = drain_bytes_until(check, poll_dl).await;
                    self.best_effort_cleanup_sandbox(&api_base, &api_key, &created.id)
                        .await;
                    let hg_err = map_upstream_http_status(
                        PROVIDER_ID,
                        code,
                        Some(&created.id),
                        DiagnosticStep::Provision,
                    );
                    return Err(self.attach_failure_receipt(
                        hg_err,
                        Some(created.id),
                        req.mode,
                        operation,
                        &metered_resources,
                    ));
                }

                let info: DaytonaGetResponse = match json_with_client_deadline(
                    PROVIDER_ID,
                    check,
                    poll_dl,
                    DiagnosticStep::Provision,
                )
                .await
                {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        self.best_effort_cleanup_sandbox(&api_base, &api_key, &created.id)
                            .await;
                        return Err(self.attach_failure_receipt(
                            err,
                            Some(created.id),
                            req.mode,
                            operation,
                            &metered_resources,
                        ));
                    }
                };

                observed_partial.merge_from(parse_partial_daytona_resources(
                    info.cpu,
                    info.memory_mb,
                    info.memory,
                    info.disk_mb,
                    info.disk,
                ));
                if let Some(tier) = info
                    .snapshot
                    .as_deref()
                    .and_then(known_windows_snapshot_resources)
                {
                    known_tier = Some(tier);
                }
                if let Some(obs) = observed_partial.resolve_with_tier(known_tier.as_ref()) {
                    metered_resources = obs.clone();
                    observed_resources = Some(obs);
                }

                if session_toolbox.is_none() {
                    session_toolbox = info
                        .toolbox_proxy_url
                        .as_deref()
                        .map(|u| u.trim().trim_end_matches('/').to_string())
                        .filter(|u| !u.is_empty());
                }

                if is_daytona_terminal_error_state(info.state.as_deref()) {
                    self.best_effort_cleanup_sandbox(&api_base, &api_key, &created.id)
                        .await;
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
                        &metered_resources,
                    ));
                }

                if map_daytona_state(info.state.as_deref()) == SandboxState::Running {
                    current_state = info.state;
                    became_running = true;
                    break;
                }
            }

            if !became_running {
                self.best_effort_cleanup_sandbox(&api_base, &api_key, &created.id)
                    .await;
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
                    &metered_resources,
                ));
            }
        }

        if !post_create_resources_satisfied(req, observed_resources.as_ref(), &observed_partial) {
            self.best_effort_cleanup_sandbox(&api_base, &api_key, &created.id)
                .await;
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(created.id),
                req.mode,
                operation,
                &metered_resources,
            ));
        }

        let ready_at = Instant::now();
        let provision_ms = u64::try_from(ready_at.saturating_duration_since(started).as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                created.id.clone(),
                DaytonaWindowsSession {
                    mode: Some(req.mode),
                    toolbox_base_url: session_toolbox,
                    known_tier,
                    partial_resources: observed_partial,
                    observed_resources,
                    guest_env: guest_env_ref.clone(),
                    accumulated_active_ms: 0,
                    active_since: Some(ready_at),
                    last_billed_at: Some(ready_at),
                    last_disk_billed_at: Some(ready_at),
                    paused_at: None,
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
        let had_session = session.is_some();
        let resources_spec = session
            .as_ref()
            .map(DaytonaWindowsSession::metered_resources)
            .unwrap_or_else(default_daytona_windows_resources);
        if let Some(s) = &session {
            if s.mode.is_some() {
                self.require_command_mode(
                    sandbox_id,
                    s.mode,
                    SandboxOperation::Exec,
                    &resources_spec,
                )?;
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
        let session = match session.filter(|s| s.mode.is_some()) {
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
        let metered_spec = session.metered_resources();
        self.require_command_mode(
            sandbox_id,
            session.mode,
            SandboxOperation::Exec,
            &metered_spec,
        )?;

        let effective_toolbox = session.toolbox_base_url.as_deref().unwrap_or(&toolbox_base);
        let started = Instant::now();

        let mut staged_stdin_path: Option<String> = None;
        if let Some(bytes) = req.stdin.as_deref() {
            if bytes.len() > WINDOWS_MAX_INLINE_PAYLOAD_BYTES {
                let temp_filename = format!(".hourglass_stdin_{}.tmp", Uuid::new_v4());
                let temp_guest_path = format!(r"{WINDOWS_WORKSPACE_ROOT}\{temp_filename}");
                if let Err(err) = self
                    .write_guest_file_chunked(
                        effective_toolbox,
                        sandbox_id,
                        &api_key,
                        &temp_guest_path,
                        bytes,
                        DiagnosticStep::Exec,
                        SandboxOperation::Exec,
                        &metered_spec,
                    )
                    .await
                {
                    self.best_effort_delete_guest_file(
                        effective_toolbox,
                        sandbox_id,
                        &api_key,
                        &temp_guest_path,
                    )
                    .await;
                    return Err(err);
                }
                staged_stdin_path = Some(temp_guest_path);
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
        let encoded_ps = encode_powershell_utf16le_b64(PS_EXEC_BOOTSTRAP_SCRIPT);
        let command =
            format!("powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded_ps}");

        let payload = DaytonaProcessExecRequest {
            command,
            env: &merged_env,
            timeout: req.timeout_ms.map(|ms| ms.div_ceil(1000).max(1)),
        };

        let url = format!("{effective_toolbox}/{sandbox_id}/process/execute");
        let exec_deadline = self.exec_transport_deadline(req.timeout_ms);
        let (response, exec_dl) = match send_with_client_deadline(
            PROVIDER_ID,
            self.http.post(&url).bearer_auth(&api_key).json(&payload),
            exec_deadline,
            DiagnosticStep::Exec,
        )
        .await
        {
            Ok(pair) => pair,
            Err(hg_err) => {
                if let Some(ref temp_path) = staged_stdin_path {
                    self.best_effort_delete_guest_file(
                        effective_toolbox,
                        sandbox_id,
                        &api_key,
                        temp_path,
                    )
                    .await;
                }
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    &metered_spec,
                ));
            }
        };

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, exec_dl).await;
            if let Some(ref temp_path) = staged_stdin_path {
                self.best_effort_delete_guest_file(
                    effective_toolbox,
                    sandbox_id,
                    &api_key,
                    temp_path,
                )
                .await;
            }
            let hg_err =
                map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), DiagnosticStep::Exec);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &metered_spec,
            ));
        }

        let parsed: DaytonaProcessExecResponse =
            match json_with_client_deadline(PROVIDER_ID, response, exec_dl, DiagnosticStep::Exec)
                .await
            {
                Ok(p) => p,
                Err(err) => {
                    if let Some(ref temp_path) = staged_stdin_path {
                        self.best_effort_delete_guest_file(
                            effective_toolbox,
                            sandbox_id,
                            &api_key,
                            temp_path,
                        )
                        .await;
                    }
                    return Err(self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::Exec,
                        &metered_spec,
                    ));
                }
            };
        let exec_ms = elapsed_ms(started).max(1);
        let (compute_ms, disk_ms) =
            self.record_active_operation_ms(sandbox_id, started, exec_ms, had_session);

        let output = ExecOutput {
            exit_code: parsed.exit_code,
            stdout: parsed.result.into_bytes(),
            stderr: parsed.stderr.unwrap_or_default().into_bytes(),
        };
        let timings = ReceiptTimings {
            exec_ms: Some(exec_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_disk(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            &metered_spec,
            compute_ms,
            disk_ms,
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
        let had_session = session.is_some();
        let resources_spec = session
            .as_ref()
            .map(DaytonaWindowsSession::metered_resources)
            .unwrap_or_else(default_daytona_windows_resources);
        if let Some(s) = &session {
            if s.mode.is_some() {
                self.require_command_mode(
                    sandbox_id,
                    s.mode,
                    SandboxOperation::WriteFile,
                    &resources_spec,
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
        let session = match session.filter(|s| s.mode.is_some()) {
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
        let metered_spec = session.metered_resources();
        self.require_command_mode(
            sandbox_id,
            session.mode,
            SandboxOperation::WriteFile,
            &metered_spec,
        )?;

        let effective_toolbox = session.toolbox_base_url.as_deref().unwrap_or(&toolbox_base);
        let started = Instant::now();
        let file_io_ms = self
            .write_guest_file_chunked(
                effective_toolbox,
                sandbox_id,
                &api_key,
                &guest_path,
                &req.contents,
                DiagnosticStep::FileIo,
                SandboxOperation::WriteFile,
                &metered_spec,
            )
            .await?;
        let (compute_ms, disk_ms) =
            self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session);
        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_disk(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            false,
            &metered_spec,
            compute_ms,
            disk_ms,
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
        let had_session = session.is_some();
        let resources_spec = session
            .as_ref()
            .map(DaytonaWindowsSession::metered_resources)
            .unwrap_or_else(default_daytona_windows_resources);
        if let Some(s) = &session {
            if s.mode.is_some() {
                self.require_command_mode(
                    sandbox_id,
                    s.mode,
                    SandboxOperation::ReadFile,
                    &resources_spec,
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
        let session = match session.filter(|s| s.mode.is_some()) {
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
        let metered_spec = session.metered_resources();
        self.require_command_mode(
            sandbox_id,
            session.mode,
            SandboxOperation::ReadFile,
            &metered_spec,
        )?;

        let effective_toolbox = session.toolbox_base_url.as_deref().unwrap_or(&toolbox_base);
        let mut io_env = BTreeMap::new();
        io_env.insert("HG_IO_PATH".to_string(), guest_path);
        let started = Instant::now();
        let (parsed, file_io_ms) = self
            .run_powershell_io_script(
                effective_toolbox,
                sandbox_id,
                &api_key,
                PS_READ_FILE_SCRIPT,
                &io_env,
                30,
                DiagnosticStep::FileIo,
                SandboxOperation::ReadFile,
                &metered_spec,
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
                &metered_spec,
            ));
        }

        let trimmed: String = parsed
            .result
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
                &metered_spec,
            )
        })?;
        let (compute_ms, disk_ms) =
            self.record_active_operation_ms(sandbox_id, started, file_io_ms, had_session);
        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_disk(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            false,
            &metered_spec,
            compute_ms,
            disk_ms,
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
        let prelim_metered = session
            .as_ref()
            .map(DaytonaWindowsSession::metered_resources)
            .unwrap_or_else(default_daytona_windows_resources);

        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Status).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    prelim_mode,
                    SandboxOperation::Status,
                    &prelim_metered,
                )
            },
        )?;

        let (api_key, api_base, _, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            prelim_mode,
            SandboxOperation::Status,
            &prelim_metered,
        )?;
        let url = format!("{api_base}/sandbox/{sandbox_id}");
        let (response, status_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http.get(&url).bearer_auth(&api_key),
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
                &prelim_metered,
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
                &prelim_metered,
            ));
        }

        let parsed: DaytonaGetResponse =
            json_with_client_deadline(PROVIDER_ID, response, status_dl, DiagnosticStep::Status)
                .await
                .map_err(|err| {
                    self.attach_failure_receipt(
                        err,
                        Some(sandbox_id.to_string()),
                        prelim_mode,
                        SandboxOperation::Status,
                        &prelim_metered,
                    )
                })?;
        let observed_mode = extract_daytona_workload_mode(parsed.labels.as_ref());
        let parsed_partial = parse_partial_daytona_resources(
            parsed.cpu,
            parsed.memory_mb,
            parsed.memory,
            parsed.disk_mb,
            parsed.disk,
        );
        let parsed_tier = parsed
            .snapshot
            .as_deref()
            .and_then(known_windows_snapshot_resources);
        let recovered_toolbox = parsed
            .toolbox_proxy_url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        let has_explicit_state = parsed
            .state
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let state = map_daytona_state(parsed.state.as_deref());
        let is_inactive = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        let should_start_meter = has_explicit_state && !is_inactive;

        let (resolved_mode, observed, metered_spec, active_ms, compute_ms, disk_ms) = {
            let now = Instant::now();
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get_mut(sandbox_id) {
                existing.merge_observation(parsed_partial, parsed.snapshot.as_deref());
                let resolved_obs = existing.observed_resources.clone();
                let resolved_metered = existing.metered_resources();
                if existing.toolbox_base_url.is_none() {
                    existing.toolbox_base_url = recovered_toolbox;
                }
                if existing.mode.is_none() && observed_mode.is_some() {
                    existing.mode = observed_mode;
                }
                let current_mode = existing.mode;
                let disk_billed = existing
                    .last_disk_billed_at
                    .map(|t| duration_ms_between(t, now))
                    .unwrap_or(0);
                if existing.last_disk_billed_at.is_none_or(|t| now > t) {
                    existing.last_disk_billed_at = Some(now);
                }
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
                    (None, false) if has_explicit_state => {
                        existing.paused_at = None;
                        existing.active_since = Some(now);
                        existing.last_billed_at = Some(now);
                        (existing.accumulated_active_ms.max(1), 0)
                    }
                    (None, _) => (existing.accumulated_active_ms.max(1), 0),
                };
                (
                    current_mode,
                    resolved_obs,
                    resolved_metered,
                    active,
                    billed,
                    disk_billed,
                )
            } else {
                let initial_obs = parsed_partial.resolve_with_tier(parsed_tier.as_ref());
                let initial_metered = resolve_metered_daytona_resources(
                    initial_obs.as_ref(),
                    &parsed_partial,
                    parsed_tier.as_ref(),
                );
                guard.insert(
                    sandbox_id.to_string(),
                    DaytonaWindowsSession {
                        mode: observed_mode,
                        toolbox_base_url: recovered_toolbox,
                        known_tier: parsed_tier,
                        partial_resources: parsed_partial,
                        observed_resources: initial_obs.clone(),
                        guest_env: BTreeMap::new(),
                        accumulated_active_ms: u64::from(is_inactive),
                        active_since: should_start_meter.then_some(now),
                        last_billed_at: should_start_meter.then_some(now),
                        last_disk_billed_at: Some(now),
                        paused_at: is_inactive.then_some(now),
                    },
                );
                (observed_mode, initial_obs, initial_metered, 1, 0, 0)
            }
        };

        let effective_mode = resolved_mode.unwrap_or(WorkloadMode::Command);
        let worker_stopped_with_err = effective_mode == WorkloadMode::Worker
            && state == SandboxState::Stopped
            && parsed
                .error_reason
                .as_deref()
                .map(str::trim)
                .is_some_and(|r| !r.is_empty());
        let state = if worker_stopped_with_err {
            SandboxState::Failed
        } else {
            state
        };
        let failure_code = (state == SandboxState::Failed).then(|| {
            classify_daytona_failed_state(
                effective_mode,
                parsed.state.as_deref(),
                parsed.error_reason.as_deref(),
            )
        });
        let outcome = match failure_code {
            Some(code) => ReceiptOutcome::failure(code, DiagnosticStep::Status),
            None => ReceiptOutcome::success(),
        };
        let status_out = SandboxStatus {
            sandbox_id: parsed.id,
            provider_id: PROVIDER_ID.to_string(),
            mode: effective_mode,
            state,
            exit_code: None,
            active_duration_ms: Some(active_ms),
            failure_code,
            resources: observed,
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            active_duration_ms: Some(active_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_disk(
            Some(sandbox_id.to_string()),
            effective_mode,
            SandboxOperation::Status,
            false,
            &metered_spec,
            compute_ms,
            disk_ms,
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
        let prelim_metered = existing_session
            .as_ref()
            .map(DaytonaWindowsSession::metered_resources)
            .unwrap_or_else(default_daytona_windows_resources);
        if let Some(s) = &existing_session {
            if s.mode.is_some() {
                self.require_worker_mode(sandbox_id, s.mode, &prelim_metered)?;
            }
        }
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Drain).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    &prelim_metered,
                )
            },
        )?;

        let (api_key, api_base, _, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &prelim_metered,
        )?;
        let session = match existing_session.filter(|s| s.mode.is_some()) {
            Some(s) => s,
            None => {
                self.ensure_session(
                    sandbox_id,
                    WorkloadMode::Worker,
                    DiagnosticStep::Drain,
                    SandboxOperation::Drain,
                    &api_key,
                    &api_base,
                )
                .await?
            }
        };
        let metered_spec = session.metered_resources();
        self.require_worker_mode(sandbox_id, session.mode, &metered_spec)?;
        let session = Some(session);
        let observed = session.as_ref().and_then(|s| s.observed_resources.clone());
        let url = format!("{api_base}/sandbox/{sandbox_id}/stop");
        let started = Instant::now();
        let (response, stop_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http.post(&url).bearer_auth(&api_key),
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
                &metered_spec,
            )
        })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, stop_dl).await;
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
                &metered_spec,
            ));
        }
        let stop_bytes =
            bytes_with_client_deadline(PROVIDER_ID, response, stop_dl, DiagnosticStep::Drain)
                .await
                .map_err(|hg_err| {
                    self.attach_failure_receipt(
                        hg_err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Worker,
                        SandboxOperation::Drain,
                        &metered_spec,
                    )
                })?;
        let mut known_tier = session.as_ref().and_then(|s| s.known_tier.clone());
        let mut partial_acc = session
            .as_ref()
            .map(|s| s.partial_resources)
            .unwrap_or_default();
        let mut observed = observed;
        let mut confirmed_inactive = None;
        let mut failed_code = None;
        if !stop_bytes.is_empty() {
            if let Ok(info) = serde_json::from_slice::<DaytonaGetResponse>(&stop_bytes) {
                partial_acc.merge_from(parse_partial_daytona_resources(
                    info.cpu,
                    info.memory_mb,
                    info.memory,
                    info.disk_mb,
                    info.disk,
                ));
                if let Some(t) = info
                    .snapshot
                    .as_deref()
                    .and_then(known_windows_snapshot_resources)
                {
                    known_tier = Some(t);
                }
                observed = partial_acc
                    .resolve_with_tier(known_tier.as_ref())
                    .or(observed);
                if info.state.is_some() {
                    let raw_st = map_daytona_state(info.state.as_deref());
                    let has_err = info
                        .error_reason
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|r| !r.is_empty());
                    let st = if raw_st == SandboxState::Stopped && has_err {
                        SandboxState::Failed
                    } else {
                        raw_st
                    };
                    if matches!(st, SandboxState::Stopped | SandboxState::Failed) {
                        if st == SandboxState::Failed {
                            failed_code = Some(classify_daytona_failed_state(
                                WorkloadMode::Worker,
                                info.state.as_deref(),
                                info.error_reason.as_deref(),
                            ));
                        }
                        confirmed_inactive = Some(st);
                    }
                }
            }
        }

        if confirmed_inactive.is_none() {
            let get_url = format!("{api_base}/sandbox/{sandbox_id}");
            let poll_cap = self.teardown_poll_attempts.clamp(1, 5);
            for attempt in 0..poll_cap {
                let now_tok = tokio::time::Instant::now();
                if now_tok >= stop_dl {
                    break;
                }
                let rem = stop_dl.saturating_duration_since(now_tok);
                let Ok((check, poll_dl)) = send_with_client_deadline(
                    PROVIDER_ID,
                    self.http.get(&get_url).bearer_auth(&api_key),
                    rem,
                    DiagnosticStep::Drain,
                )
                .await
                else {
                    break;
                };
                if check.status() == reqwest::StatusCode::NOT_FOUND {
                    let _ = drain_bytes_until(check, poll_dl).await;
                    confirmed_inactive = Some(SandboxState::Stopped);
                    break;
                }
                if !check.status().is_success() {
                    let _ = drain_bytes_until(check, poll_dl).await;
                    break;
                }
                let Ok(info) = json_with_client_deadline::<DaytonaGetResponse>(
                    PROVIDER_ID,
                    check,
                    poll_dl,
                    DiagnosticStep::Drain,
                )
                .await
                else {
                    break;
                };
                partial_acc.merge_from(parse_partial_daytona_resources(
                    info.cpu,
                    info.memory_mb,
                    info.memory,
                    info.disk_mb,
                    info.disk,
                ));
                if let Some(t) = info
                    .snapshot
                    .as_deref()
                    .and_then(known_windows_snapshot_resources)
                {
                    known_tier = Some(t);
                }
                observed = partial_acc
                    .resolve_with_tier(known_tier.as_ref())
                    .or(observed);
                if info.state.is_some() {
                    let raw_st = map_daytona_state(info.state.as_deref());
                    let has_err = info
                        .error_reason
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|r| !r.is_empty());
                    let st = if raw_st == SandboxState::Stopped && has_err {
                        SandboxState::Failed
                    } else {
                        raw_st
                    };
                    if matches!(st, SandboxState::Stopped | SandboxState::Failed) {
                        if st == SandboxState::Failed {
                            failed_code = Some(classify_daytona_failed_state(
                                WorkloadMode::Worker,
                                info.state.as_deref(),
                                info.error_reason.as_deref(),
                            ));
                        }
                        confirmed_inactive = Some(st);
                        break;
                    }
                }
                if attempt + 1 < poll_cap {
                    let now_sleep = tokio::time::Instant::now();
                    if now_sleep >= stop_dl {
                        break;
                    }
                    tokio::time::sleep(
                        self.teardown_poll_interval
                            .min(stop_dl.saturating_duration_since(now_sleep)),
                    )
                    .await;
                }
            }
        }

        let metered_spec =
            resolve_metered_daytona_resources(observed.as_ref(), &partial_acc, known_tier.as_ref());
        let drain_ms = elapsed_ms(started).max(1);
        let (state, active_duration_ms, compute_ms, disk_ms) = match confirmed_inactive {
            Some(inactive_state) => {
                let (active_ms, billed_ms, disk_billed) = self.pause_session_on_drain(
                    sandbox_id,
                    drain_ms,
                    known_tier,
                    partial_acc,
                    observed.clone(),
                );
                (inactive_state, active_ms, billed_ms, disk_billed)
            }
            None => {
                let (active_ms, billed_ms, disk_billed) = self.record_draining_session_ms(
                    sandbox_id,
                    drain_ms,
                    known_tier,
                    partial_acc,
                    observed.clone(),
                );
                (SandboxState::Draining, active_ms, billed_ms, disk_billed)
            }
        };
        let failure_code = (state == SandboxState::Failed)
            .then(|| failed_code.unwrap_or(FailureCode::WorkerEntrypointFailed));
        let outcome = match failure_code {
            Some(code) => ReceiptOutcome::failure(code, DiagnosticStep::Drain),
            None => ReceiptOutcome::success(),
        };
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state,
            exit_code: None,
            active_duration_ms,
            failure_code,
            resources: observed,
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            drain_ms: Some(drain_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_disk(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            &metered_spec,
            compute_ms,
            disk_ms,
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
            .map(DaytonaWindowsSession::metered_resources)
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
        let mut known_tier = session.as_ref().and_then(|s| s.known_tier.clone());
        let mut partial_acc = session
            .as_ref()
            .map(|s| s.partial_resources)
            .unwrap_or_default();
        let mut cold_pre_delete_inactive = false;
        let mut cold_pre_delete_observed_at: Option<Instant> = None;

        // On cold destroy (no cached session or unknown mode), best-effort probe GET /sandbox/{id}
        // before sending DELETE so immediate 404 teardown polls still preserve Worker/OutOfBand
        // mode, allocated snapshot/VM resources, and stopped compute vs retained-disk billing.
        if session.as_ref().is_none_or(|s| s.mode.is_none()) {
            let probe_cap = self.cleanup_timeout.min(Duration::from_secs(5));
            if let Ok((pre_resp, pre_dl)) = send_with_client_deadline(
                PROVIDER_ID,
                self.http.get(&url).bearer_auth(&api_key),
                probe_cap,
                DiagnosticStep::Teardown,
            )
            .await
            {
                if pre_resp.status().is_success() {
                    if let Ok(info) = json_with_client_deadline::<DaytonaGetResponse>(
                        PROVIDER_ID,
                        pre_resp,
                        pre_dl,
                        DiagnosticStep::Teardown,
                    )
                    .await
                    {
                        cold_pre_delete_observed_at = Some(Instant::now());
                        if resolved_mode.is_none() {
                            if let Some(m) = extract_daytona_workload_mode(info.labels.as_ref()) {
                                resolved_mode = Some(m);
                                mode = m;
                            }
                        }
                        partial_acc.merge_from(parse_partial_daytona_resources(
                            info.cpu,
                            info.memory_mb,
                            info.memory,
                            info.disk_mb,
                            info.disk,
                        ));
                        if let Some(t) = info
                            .snapshot
                            .as_deref()
                            .and_then(known_windows_snapshot_resources)
                        {
                            known_tier = Some(t);
                        }
                        resources_spec = resolve_metered_daytona_resources(
                            partial_acc.resolve_with_tier(known_tier.as_ref()).as_ref(),
                            &partial_acc,
                            known_tier.as_ref(),
                        );
                        let has_explicit_state = info
                            .state
                            .as_deref()
                            .map(str::trim)
                            .is_some_and(|s| !s.is_empty());
                        let pre_state = map_daytona_state(info.state.as_deref());
                        if !has_explicit_state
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

        let started = Instant::now();
        let teardown_deadline_at = tokio::time::Instant::now() + self.provision_deadline;
        let (response, del_dl) = send_with_client_deadline(
            PROVIDER_ID,
            self.http.delete(&url).bearer_auth(&api_key),
            self.control_http_timeout.min(self.provision_deadline),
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

        if response.status() == reqwest::StatusCode::NOT_FOUND && session.is_some() {
            let _ = drain_bytes_until(response, del_dl).await;
            let teardown_ms = elapsed_ms(started).max(1);
            let (compute_ms, disk_ms) =
                self.finish_session_teardown_ms(sandbox_id, teardown_ms, true);
            let timings = ReceiptTimings {
                teardown_ms: Some(teardown_ms),
                ..ReceiptTimings::default()
            };
            let receipt = self.make_receipt_with_disk(
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                false,
                &resources_spec,
                compute_ms,
                disk_ms,
                timings,
                ReceiptOutcome::success(),
            );
            return Ok(OutcomeEnvelope::new((), receipt));
        }

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = drain_bytes_until(response, del_dl).await;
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
        let _ = drain_bytes_until(response, del_dl).await;

        let mut confirmed = false;
        for attempt in 0..self.teardown_poll_attempts {
            let now_tok = tokio::time::Instant::now();
            if now_tok >= teardown_deadline_at {
                break;
            }
            let poll_budget = self
                .control_http_timeout
                .min(teardown_deadline_at.saturating_duration_since(now_tok));
            let (check, poll_dl) = send_with_client_deadline(
                PROVIDER_ID,
                self.http.get(&url).bearer_auth(&api_key),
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

            if check.status() == reqwest::StatusCode::NOT_FOUND {
                let _ = drain_bytes_until(check, poll_dl).await;
                confirmed = true;
                break;
            }
            if !check.status().is_success() {
                let code = check.status().as_u16();
                let _ = drain_bytes_until(check, poll_dl).await;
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

            let info: DaytonaGetResponse =
                json_with_client_deadline(PROVIDER_ID, check, poll_dl, DiagnosticStep::Teardown)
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

            if resolved_mode.is_none() {
                if let Some(m) = extract_daytona_workload_mode(info.labels.as_ref()) {
                    resolved_mode = Some(m);
                    mode = m;
                }
            }
            partial_acc.merge_from(parse_partial_daytona_resources(
                info.cpu,
                info.memory_mb,
                info.memory,
                info.disk_mb,
                info.disk,
            ));
            if let Some(t) = info
                .snapshot
                .as_deref()
                .and_then(known_windows_snapshot_resources)
            {
                known_tier = Some(t);
            }
            resources_spec = resolve_metered_daytona_resources(
                partial_acc.resolve_with_tier(known_tier.as_ref()).as_ref(),
                &partial_acc,
                known_tier.as_ref(),
            );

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
        let (compute_ms, disk_ms) = if session.is_none() && cold_pre_delete_inactive {
            let cold_disk_ms = cold_pre_delete_observed_at
                .map(|t| duration_ms_between(t, Instant::now()))
                .unwrap_or(teardown_ms)
                .max(teardown_ms);
            (0, cold_disk_ms)
        } else {
            self.finish_session_teardown_ms(sandbox_id, teardown_ms, false)
        };

        let timings = ReceiptTimings {
            teardown_ms: Some(teardown_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_disk(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            false,
            &resources_spec,
            compute_ms,
            disk_ms,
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
    use crate::router::SandboxRouter;
    use crate::telemetry::{LocalLedgerSink, ReceiptFilter};
    use crate::traits::{EnvConfigCredentialSource, ReceiptSink};
    use crate::types::{CapabilityRequirements, RoutingStrategySpec};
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
                    assert_eq!(v["labels"]["hourglass.mode"], "worker");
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
                    assert_eq!(v["labels"]["hourglass.mode"], "command");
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

        struct ExecAndIoResponder(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for ExecAndIoResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_DAYTONA_WIN_KEY));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_str = v["command"].as_str().unwrap_or("");
                let prefix = "powershell.exe -NoProfile -NonInteractive -EncodedCommand ";
                let b64 = cmd_str
                    .strip_prefix(prefix)
                    .expect("Daytona Windows must invoke powershell.exe -EncodedCommand");
                let decoded_ps = decode_powershell_utf16le_b64(b64).expect("decode UTF-16LE PS");
                let env_obj = v["env"].as_object().expect("env map");

                if decoded_ps == PS_WRITE_FILE_SCRIPT {
                    assert!(v.get("cwd").is_none());
                    let p = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    assert_eq!(p, r"C:\workspace\conformance.bin");
                    let raw = BASE64_STANDARD
                        .decode(env_obj["HG_IO_B64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    self.0.lock().unwrap().insert(p, raw);
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "result": ""
                    }));
                }
                if decoded_ps == PS_READ_FILE_SCRIPT {
                    assert!(v.get("cwd").is_none());
                    let p = env_obj["HG_IO_PATH"].as_str().unwrap();
                    assert_eq!(p, r"C:\workspace\conformance.bin");
                    return match self.0.lock().unwrap().get(p) {
                        Some(bytes) => ResponseTemplate::new(200).set_body_json(json!({
                            "exitCode": 0,
                            "result": BASE64_STANDARD.encode(bytes)
                        })),
                        None => ResponseTemplate::new(200).set_body_json(json!({
                            "exitCode": 44,
                            "result": ""
                        })),
                    };
                }

                assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                assert!(
                    v.get("cwd").is_none(),
                    "exec must omit outer toolbox cwd so PS_EXEC_BOOTSTRAP_SCRIPT can create C:\\workspace first"
                );
                assert_eq!(v["env"]["HOURGLASS_WORKSPACE"], r"C:\workspace");
                assert_eq!(v["env"]["HG_EXEC_CWD"], r"C:\workspace");
                assert_eq!(v["env"]["HG_EXEC_EXE"], "powershell.exe");
                let parsed_args = parse_command_line_to_argv_w_for_test(
                    v["env"]["HG_EXEC_ARGS_LINE"].as_str().unwrap_or(""),
                );
                assert_eq!(
                    parsed_args,
                    vec![
                        "-NoProfile".to_string(),
                        "-NonInteractive".to_string(),
                        "-Command".to_string(),
                        "[Console]::Write('conformance-ok')".to_string(),
                    ]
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
            .respond_with(ExecAndIoResponder(Arc::clone(&files)))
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
            assert!(r.cost.catalog_estimated_cost_usd >= 0.0);
            if matches!(
                r.operation,
                SandboxOperation::Create | SandboxOperation::SpawnWorker
            ) {
                assert!(r.cost.catalog_estimated_cost_usd > 0.0);
            }
            assert_no_canary_leak(r, TEST_DAYTONA_WIN_KEY, "daytona_windows control key");
        }
        let total_cost: f64 = rcpts
            .iter()
            .map(|r| r.cost.catalog_estimated_cost_usd)
            .sum();
        assert!(total_cost > 0.0);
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

    #[tokio::test]
    async fn daytona_windows_snapshot_tier_selection_bounds_and_custom_resource_honesty() {
        let server = MockServer::start().await;
        let recorded_snapshots: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        struct TierCreateResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for TierCreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let snap = v["snapshot"].as_str().unwrap().to_string();
                self.0.lock().unwrap().push(snap.clone());
                let idx = self.0.lock().unwrap().len();
                if snap == "custom-win-reported" {
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": format!("dtn_tier_{idx}"),
                        "state": "started",
                        "cpu": 6,
                        "memory": 24,
                        "disk": 120
                    }))
                } else {
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": format!("dtn_tier_{idx}"),
                        "state": "started"
                    }))
                }
            }
        }

        struct TierGetResponder;
        impl Respond for TierGetResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap_or("unknown");
                if id == "dtn_tier_4" {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": id,
                        "state": "started",
                        "cpu": 6,
                        "memoryGiB": 24.0,
                        "diskGiB": 120.0
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": id,
                        "state": "started"
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(TierCreateResponder(Arc::clone(&recorded_snapshots)))
            .mount(&server)
            .await;

        for idx in 1..=5 {
            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/dtn_tier_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(TierGetResponder)
                .mount(&server)
                .await;
        }

        struct StdinExecResponder;
        impl Respond for StdinExecResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_str = v["command"].as_str().unwrap_or("");
                let prefix = "powershell.exe -NoProfile -NonInteractive -EncodedCommand ";
                let decoded_ps =
                    decode_powershell_utf16le_b64(cmd_str.strip_prefix(prefix).unwrap()).unwrap();
                if decoded_ps == PS_READ_FILE_SCRIPT {
                    assert_eq!(v["env"]["HG_IO_PATH"], r"C:\workspace\sub\note.txt");
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "result": BASE64_STANDARD.encode(b"canon-ok")
                    }));
                }
                let b64 = v["env"]["HG_EXEC_STDIN_B64"].as_str().expect("stdin b64");
                let decoded = BASE64_STANDARD.decode(b64.as_bytes()).unwrap();
                assert_eq!(decoded, b"hello\x00stdin");
                ResponseTemplate::new(200).set_body_json(json!({
                    "exitCode": 0,
                    "result": "stdin-ok"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_tier_1/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(StdinExecResponder)
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        assert_eq!(provider.max_resources(), None);
        let mut generic_xl = CreateSandboxRequest::command("alpine:3.20");
        generic_xl.resources = ResourceSpec {
            vcpu: 8.0,
            memory_mb: 32_768,
            disk_mb: Some(245_760),
            gpu: None,
        };
        assert!(provider.supports_request(&generic_xl));
        let mut generic_over = CreateSandboxRequest::command("alpine:3.20");
        generic_over.resources = ResourceSpec::new(16.0, 65_536);
        assert!(!provider.supports_request(&generic_over));
        let mut custom_over = CreateSandboxRequest::command("custom-win-reported");
        custom_over.resources = ResourceSpec::new(16.0, 65_536);
        assert!(provider.supports_request(&custom_over));

        // 1. Default image ("alpine:3.20") with 2 vCPU auto-selects "windows-medium".
        let mut med_req = CreateSandboxRequest::command("alpine:3.20");
        med_req.resources = ResourceSpec::new(2.0, 4_096);
        let med = provider.create(&med_req).await.expect("windows-medium");
        assert_eq!(med.receipt.resources.vcpu, 2.0);
        assert_eq!(med.receipt.resources.memory_mb, 8_192);

        // Verify canonical read_file path and stdin base64 wiring on dtn_tier_1.
        let read_res = provider
            .read_file(&med.data.sandbox_id, "sub/./note.txt")
            .await
            .expect("read_file canonical path");
        assert_eq!(read_res.data.path, "/workspace/sub/note.txt");
        assert_eq!(read_res.data.contents, b"canon-ok");

        let mut stdin_exec = ExecRequest::new(["cmd.exe", "/c", "more"]);
        stdin_exec.stdin = Some(b"hello\x00stdin".to_vec());
        let stdin_out = provider
            .exec(&med.data.sandbox_id, &stdin_exec)
            .await
            .expect("exec with stdin");
        assert_eq!(stdin_out.data.stdout_utf8_lossy(), "stdin-ok");

        // 2. Empty image ("") with min_resources = 4 vCPU auto-selects "windows-large".
        let mut lg_req = CreateSandboxRequest::command("");
        lg_req.capabilities = CapabilityRequirements {
            min_resources: Some(ResourceSpec::new(4.0, 8_192)),
            ..CapabilityRequirements::default()
        };
        let lg = provider.create(&lg_req).await.expect("windows-large");
        assert_eq!(lg.receipt.resources.vcpu, 4.0);
        assert_eq!(lg.receipt.resources.memory_mb, 16_384);

        // 3. Requesting 16 vCPU against explicit "windows-small" fails fast with CapabilityUnsatisfied.
        let mut bad_small = CreateSandboxRequest::command("windows-small");
        bad_small.resources = ResourceSpec::new(16.0, 4_096);
        let bad_err = provider.create(&bad_small).await.unwrap_err();
        assert_eq!(bad_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(bad_err.diagnostic_step(), DiagnosticStep::CapabilityGate);
        let bad_rcpt = bad_err.receipt().expect("attached failure receipt");
        assert_eq!(bad_rcpt.resources.vcpu, 1.0);
        assert_eq!(bad_rcpt.resources.memory_mb, 4_096);

        // 4. Custom snapshot with baseline default resources without upstream cpu/memory reports
        //    SandboxStatus.resources == None (never fabricated from caller req.resources!).
        let custom_unreported = CreateSandboxRequest::command("custom-win-unreported");
        let unreported = provider
            .create(&custom_unreported)
            .await
            .expect("custom unreported create");
        assert_eq!(unreported.receipt.resources.vcpu, 1.0);
        assert_eq!(unreported.receipt.resources.memory_mb, 4_096);
        let unreported_status = provider
            .status(&unreported.data.sandbox_id)
            .await
            .expect("custom unreported status");
        assert_eq!(unreported_status.data.resources, None);

        // 5. Custom snapshot with upstream cpu/memory populates SandboxStatus.resources == Some(...).
        let custom_reported = CreateSandboxRequest::command("custom-win-reported");
        let reported = provider
            .create(&custom_reported)
            .await
            .expect("custom reported create");
        assert_eq!(reported.receipt.resources.vcpu, 6.0);
        assert_eq!(reported.receipt.resources.memory_mb, 24_576);
        let reported_status = provider
            .status(&reported.data.sandbox_id)
            .await
            .expect("custom reported status");
        assert_eq!(
            reported_status.data.resources,
            Some(ResourceSpec {
                vcpu: 6.0,
                memory_mb: 24_576,
                disk_mb: Some(122_880),
                gpu: None,
            })
        );

        assert_eq!(
            *recorded_snapshots.lock().unwrap(),
            vec![
                "windows-medium".to_string(),
                "windows-large".to_string(),
                "custom-win-unreported".to_string(),
                "custom-win-reported".to_string(),
            ]
        );

        // 6. Worker-mode sandboxes reject exec / write_file / read_file with UnsupportedWorkloadMode + receipt.
        let worker_req = CreateSandboxRequest::worker(
            "windows-small",
            vec!["powershell.exe".into(), "-Command".into(), "sleep 5".into()],
        );
        let worker = provider
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker");
        let exec_err = provider
            .exec(&worker.data.sandbox_id, &ExecRequest::new(["whoami"]))
            .await
            .unwrap_err();
        assert!(matches!(
            exec_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
        assert!(exec_err.receipt().is_some());

        let write_err = provider
            .write_file(
                &worker.data.sandbox_id,
                &FileWriteRequest {
                    path: "/workspace/x.txt".into(),
                    contents: b"no".to_vec(),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            write_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
        assert!(write_err.receipt().is_some());

        let read_err = provider
            .read_file(&worker.data.sandbox_id, "/workspace/x.txt")
            .await
            .unwrap_err();
        assert!(matches!(
            read_err.config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
        assert!(read_err.receipt().is_some());
    }

    #[tokio::test]
    async fn daytona_windows_status_polling_uses_incremental_uptime_without_cumulative_overbilling()
    {
        let server = MockServer::start().await;
        let deleted = Arc::new(Mutex::new(false));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_win_meter_01",
                "state": "started"
            })))
            .mount(&server)
            .await;

        struct MeterGetResponder(Arc<Mutex<bool>>);
        impl Respond for MeterGetResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                if *self.0.lock().unwrap() {
                    ResponseTemplate::new(404)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_win_meter_01",
                        "state": "started"
                    }))
                }
            }
        }

        struct MeterDeleteResponder(Arc<Mutex<bool>>);
        impl Respond for MeterDeleteResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                *self.0.lock().unwrap() = true;
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_win_meter_01"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(MeterGetResponder(Arc::clone(&deleted)))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_win_meter_01"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(MeterDeleteResponder(Arc::clone(&deleted)))
            .mount(&server)
            .await;

        let provider = Arc::new(daytona_windows_for(&server.uri()));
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
            .create(&CreateSandboxRequest::command("windows-small"), None)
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
    async fn daytona_windows_64kib_exec_stdin_uploads_temp_file_and_bounds_env_vars_under_win32_limit(
    ) {
        const WIN32_MAX_ENV_UTF16_UNITS: usize = 32_767;
        const PAYLOAD_LEN: usize = 64 * 1024;

        let server = MockServer::start().await;
        let uploaded_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let deleted_temp_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_next_exec = Arc::new(Mutex::new(false));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_win_stdin_64k",
                "state": "started"
            })))
            .mount(&server)
            .await;

        struct StdinStagedExecResponder {
            uploaded_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            deleted_temp_paths: Arc<Mutex<Vec<String>>>,
            fail_next_exec: Arc<Mutex<bool>>,
        }
        impl Respond for StdinStagedExecResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_str = v["command"].as_str().unwrap_or("");
                let prefix = "powershell.exe -NoProfile -NonInteractive -EncodedCommand ";
                let b64 = cmd_str.strip_prefix(prefix).expect("EncodedCommand prefix");
                let decoded_ps = decode_powershell_utf16le_b64(b64).expect("decode UTF-16LE PS");
                let env_obj = v["env"].as_object().expect("env map");

                assert!(
                    env_obj.values().all(|val| {
                        val.as_str()
                            .expect("string env val")
                            .encode_utf16()
                            .count()
                            < WIN32_MAX_ENV_UTF16_UNITS
                    }),
                    "every Daytona Windows process/execute env var must stay strictly < 32,767 UTF-16 code units"
                );

                if decoded_ps == PS_WRITE_FILE_SCRIPT {
                    assert!(v.get("cwd").is_none());
                    let target = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    let mode = env_obj
                        .get("HG_IO_MODE")
                        .and_then(|m| m.as_str())
                        .unwrap_or("truncate");
                    let chunk = BASE64_STANDARD
                        .decode(env_obj["HG_IO_B64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let mut store = self.uploaded_files.lock().unwrap();
                    match mode {
                        "truncate" => {
                            store.insert(target, chunk);
                        }
                        "append" => {
                            store.entry(target).or_default().extend_from_slice(&chunk);
                        }
                        other => panic!("unexpected HG_IO_MODE: {other}"),
                    }
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "result": ""
                    }));
                }

                if decoded_ps == PS_DELETE_FILE_SCRIPT {
                    assert!(v.get("cwd").is_none());
                    let target = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    self.uploaded_files.lock().unwrap().remove(&target);
                    self.deleted_temp_paths.lock().unwrap().push(target);
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "result": ""
                    }));
                }

                assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                assert!(
                    !env_obj.contains_key("HG_EXEC_STDIN_B64"),
                    "64 KiB stdin must not set HG_EXEC_STDIN_B64"
                );
                let stdin_path = env_obj["HG_EXEC_STDIN_PATH"]
                    .as_str()
                    .expect("HG_EXEC_STDIN_PATH must be set")
                    .to_string();
                assert!(stdin_path.starts_with(r"C:\workspace\.hourglass_stdin_"));
                assert!(stdin_path.ends_with(".tmp"));

                let mut fail_guard = self.fail_next_exec.lock().unwrap();
                if *fail_guard {
                    *fail_guard = false;
                    return ResponseTemplate::new(502).set_body_string("bad gateway");
                }
                drop(fail_guard);

                let staged_bytes = self
                    .uploaded_files
                    .lock()
                    .unwrap()
                    .remove(&stdin_path)
                    .expect("uploaded 64 KiB stdin file must be present");
                ResponseTemplate::new(200).set_body_json(json!({
                    "exitCode": 0,
                    "result": format!("len={};b0={};blast={}", staged_bytes.len(), staged_bytes[0], staged_bytes[staged_bytes.len() - 1])
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_win_stdin_64k/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(StdinStagedExecResponder {
                uploaded_files: Arc::clone(&uploaded_files),
                deleted_temp_paths: Arc::clone(&deleted_temp_paths),
                fail_next_exec: Arc::clone(&fail_next_exec),
            })
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("windows-small"))
            .await
            .expect("create");
        let sbx_id = &created.data.sandbox_id;

        let payload_64k: Vec<u8> = (0..PAYLOAD_LEN)
            .map(|i| ((i.wrapping_mul(53).wrapping_add(i >> 8)) & 0xFF) as u8)
            .collect();
        assert_eq!(payload_64k.len(), 65_536);

        let mut exec_req = ExecRequest::new(["powershell.exe", "-Command", "read-stdin"]);
        exec_req.stdin = Some(payload_64k.clone());
        let exec_out = provider
            .exec(sbx_id, &exec_req)
            .await
            .expect("64 KiB staged stdin exec");
        assert_eq!(exec_out.data.exit_code, 0);
        assert_eq!(
            exec_out.data.stdout_utf8_lossy(),
            format!(
                "len=65536;b0={};blast={}",
                payload_64k[0],
                payload_64k[payload_64k.len() - 1]
            )
        );
        assert!(uploaded_files.lock().unwrap().is_empty());

        // Upstream 502 on process/execute triggers best-effort PS_DELETE_FILE_SCRIPT cleanup.
        *fail_next_exec.lock().unwrap() = true;
        let err = provider.exec(sbx_id, &exec_req).await.unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(deleted_temp_paths.lock().unwrap().len(), 1);
        assert!(uploaded_files.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn daytona_windows_custom_snapshot_post_create_resource_gate_cleans_up_undersized_and_unreported_vms(
    ) {
        let server = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let deleted_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        struct CustomCreateResponder(Arc<AtomicUsize>);
        impl Respond for CustomCreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let snap = v["snapshot"].as_str().unwrap_or("");
                let seq = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("dtn_custom_gate_{seq}");
                match snap {
                    "org-win-custom" => ResponseTemplate::new(201).set_body_json(json!({
                        "id": id,
                        "state": "started",
                        "cpu": 1.0,
                        "memory": 4.0
                    })),
                    "org-win-delayed-undersized" => {
                        ResponseTemplate::new(201).set_body_json(json!({
                            "id": id,
                            "state": "creating"
                        }))
                    }
                    "org-win-unreported" => ResponseTemplate::new(201).set_body_json(json!({
                        "id": id,
                        "state": "started"
                    })),
                    other => panic!("unexpected snapshot: {other}"),
                }
            }
        }

        struct CustomDeleteResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for CustomDeleteResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap().to_string();
                self.0.lock().unwrap().push(id);
                ResponseTemplate::new(200)
            }
        }

        struct CustomGetResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for CustomGetResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap();
                if self.0.lock().unwrap().iter().any(|d| d == id) {
                    return ResponseTemplate::new(404);
                }
                if id == "dtn_custom_gate_2" {
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "id": id,
                        "state": "started",
                        "cpu": 1.0,
                        "memoryGiB": 4.0
                    }));
                }
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": id,
                    "state": "started"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(CustomCreateResponder(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        for idx in 1..=5 {
            Mock::given(method("DELETE"))
                .and(path(format!("/api/sandbox/dtn_custom_gate_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(CustomDeleteResponder(Arc::clone(&deleted_ids)))
                .mount(&server)
                .await;

            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/dtn_custom_gate_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(CustomGetResponder(Arc::clone(&deleted_ids)))
                .mount(&server)
                .await;
        }

        let provider = daytona_windows_for(&server.uri());

        // 1. Custom snapshot "org-win-custom" returning cpu: 1.0, memory: 4.0 when caller requested
        //    4 vCPU / 16384 MiB -> DELETE /api/sandbox/dtn_custom_gate_1 + CapabilityUnsatisfied.
        let mut undersized_req = CreateSandboxRequest::command("org-win-custom");
        undersized_req.resources = ResourceSpec::new(4.0, 16_384);
        let err1 = provider.create(&undersized_req).await.unwrap_err();
        assert_eq!(err1.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err1.diagnostic_step(), DiagnosticStep::CapabilityGate);
        let rcpt1 = err1.receipt().expect("attached failure receipt");
        assert_eq!(rcpt1.sandbox_id.as_deref(), Some("dtn_custom_gate_1"));
        assert_eq!(rcpt1.resources.vcpu, 1.0);
        assert_eq!(rcpt1.resources.memory_mb, 4_096);
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &["dtn_custom_gate_1"]
        );
        assert_eq!(provider.active_session_count(), 0);

        // 2. Delayed "creating" -> GET returning cpu: 1.0, memoryGiB: 4.0 when caller requested
        //    4 vCPU / 16384 MiB -> DELETE /api/sandbox/dtn_custom_gate_2 + CapabilityUnsatisfied.
        let mut delayed_req = CreateSandboxRequest::command("org-win-delayed-undersized");
        delayed_req.resources = ResourceSpec::new(4.0, 16_384);
        let err2 = provider.create(&delayed_req).await.unwrap_err();
        assert_eq!(err2.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err2.diagnostic_step(), DiagnosticStep::CapabilityGate);
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &["dtn_custom_gate_1", "dtn_custom_gate_2"]
        );
        assert_eq!(provider.active_session_count(), 0);

        // 3. Custom snapshot "org-win-unreported" omitting cpu/memory when caller set
        //    min_resources: Some(ResourceSpec::new(2.0, 8192)) -> DELETE + CapabilityUnsatisfied.
        let mut min_res_req = CreateSandboxRequest::command("org-win-unreported");
        min_res_req.capabilities = CapabilityRequirements {
            min_resources: Some(ResourceSpec::new(2.0, 8_192)),
            ..CapabilityRequirements::default()
        };
        let err3 = provider.create(&min_res_req).await.unwrap_err();
        assert_eq!(err3.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err3.diagnostic_step(), DiagnosticStep::CapabilityGate);
        let rcpt3 = err3.receipt().expect("attached failure receipt");
        assert_eq!(rcpt3.sandbox_id.as_deref(), Some("dtn_custom_gate_3"));
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &[
                "dtn_custom_gate_1",
                "dtn_custom_gate_2",
                "dtn_custom_gate_3"
            ]
        );
        assert_eq!(provider.active_session_count(), 0);

        // 4. Custom snapshot "org-win-unreported" omitting cpu/memory when caller set
        //    elevated resources: ResourceSpec::new(2.0, 8192) -> DELETE + CapabilityUnsatisfied.
        let mut elevated_res_req = CreateSandboxRequest::command("org-win-unreported");
        elevated_res_req.resources = ResourceSpec::new(2.0, 8_192);
        let err4 = provider.create(&elevated_res_req).await.unwrap_err();
        assert_eq!(err4.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err4.diagnostic_step(), DiagnosticStep::CapabilityGate);
        let rcpt4 = err4.receipt().expect("attached failure receipt");
        assert_eq!(rcpt4.sandbox_id.as_deref(), Some("dtn_custom_gate_4"));
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &[
                "dtn_custom_gate_1",
                "dtn_custom_gate_2",
                "dtn_custom_gate_3",
                "dtn_custom_gate_4",
            ]
        );
        assert_eq!(provider.active_session_count(), 0);

        // 5. Custom snapshot "org-win-unreported" omitting cpu/memory when caller set
        //    explicit disk_mb floor -> DELETE + CapabilityUnsatisfied.
        let mut disk_req = CreateSandboxRequest::command("org-win-unreported");
        disk_req.resources.disk_mb = Some(61_440);
        let err5 = provider.create(&disk_req).await.unwrap_err();
        assert_eq!(err5.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err5.diagnostic_step(), DiagnosticStep::CapabilityGate);
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &[
                "dtn_custom_gate_1",
                "dtn_custom_gate_2",
                "dtn_custom_gate_3",
                "dtn_custom_gate_4",
                "dtn_custom_gate_5",
            ]
        );
        assert_eq!(provider.active_session_count(), 0);
    }

    #[tokio::test]
    async fn daytona_windows_drain_freezes_uptime_metering_and_resume_restarts_without_stopped_gap()
    {
        let server = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let states: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));

        struct LifecycleCreateResponder {
            seq: Arc<AtomicUsize>,
            states: Arc<Mutex<BTreeMap<String, String>>>,
        }
        impl Respond for LifecycleCreateResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let idx = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("dtn_win_freeze_{idx}");
                self.states
                    .lock()
                    .unwrap()
                    .insert(id.clone(), "started".to_string());
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": id,
                    "state": "started"
                }))
            }
        }

        struct LifecycleStopResponder(Arc<Mutex<BTreeMap<String, String>>>);
        impl Respond for LifecycleStopResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let segments: Vec<&str> = req.url.path().split('/').collect();
                let id = segments[segments.len() - 2];
                self.0
                    .lock()
                    .unwrap()
                    .insert(id.to_string(), "stopped".to_string());
                ResponseTemplate::new(200)
            }
        }

        struct LifecycleGetResponder(Arc<Mutex<BTreeMap<String, String>>>);
        impl Respond for LifecycleGetResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap();
                match self.0.lock().unwrap().get(id).map(String::as_str) {
                    Some("deleted_404") | None => ResponseTemplate::new(404),
                    Some(st) => ResponseTemplate::new(200).set_body_json(json!({
                        "id": id,
                        "state": st
                    })),
                }
            }
        }

        struct LifecycleDeleteResponder(Arc<Mutex<BTreeMap<String, String>>>);
        impl Respond for LifecycleDeleteResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap();
                self.0
                    .lock()
                    .unwrap()
                    .insert(id.to_string(), "deleted_404".to_string());
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(LifecycleCreateResponder {
                seq: Arc::clone(&create_seq),
                states: Arc::clone(&states),
            })
            .mount(&server)
            .await;

        for idx in 1..=3 {
            Mock::given(method("POST"))
                .and(path(format!("/api/sandbox/dtn_win_freeze_{idx}/stop")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(LifecycleStopResponder(Arc::clone(&states)))
                .mount(&server)
                .await;

            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/dtn_win_freeze_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(LifecycleGetResponder(Arc::clone(&states)))
                .mount(&server)
                .await;

            Mock::given(method("DELETE"))
                .and(path(format!("/api/sandbox/dtn_win_freeze_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(LifecycleDeleteResponder(Arc::clone(&states)))
                .mount(&server)
                .await;
        }

        let provider = Arc::new(daytona_windows_for(&server.uri()));
        let ledger = Arc::new(LocalLedgerSink::in_memory().expect("in-memory ledger"));
        let router = SandboxRouter::builder()
            .provider(provider as Arc<dyn SandboxProvider>)
            .receipt_sink(Arc::clone(&ledger) as Arc<dyn ReceiptSink>)
            .default_strategy(RoutingStrategySpec::Explicit {
                provider: PROVIDER_ID.to_string(),
            })
            .build();

        let worker_req = CreateSandboxRequest::worker(
            "windows-small",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 30".into(),
            ],
        );

        // 1. spawn_worker -> drain -> sleep(60ms) -> status -> sleep(60ms) -> status -> sleep(30ms) -> destroy
        let disk_rate = 0.000_000_03_f64;
        let small_disk_gb = 30.0_f64; // 30_720 MiB
        let spawned1 = router
            .spawn_worker(&worker_req, None)
            .await
            .expect("spawn worker 1");
        let sbx1 = spawned1.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let before_drain_done = Instant::now();
        let drained1 = router.drain(&sbx1).await.expect("drain worker 1");
        assert_eq!(drained1.data.state, SandboxState::Stopped);

        tokio::time::sleep(Duration::from_millis(60)).await;
        let st1 = router.status(&sbx1).await.expect("post-drain status 1");
        tokio::time::sleep(Duration::from_millis(60)).await;
        let st2 = router.status(&sbx1).await.expect("post-drain status 2");
        tokio::time::sleep(Duration::from_millis(30)).await;
        let destroyed1 = router.destroy(&sbx1).await.expect("post-drain destroy");
        let max_stopped_window_secs = before_drain_done.elapsed().as_secs_f64();

        assert_eq!(st1.data.state, SandboxState::Stopped);
        assert_eq!(st2.data.state, SandboxState::Stopped);
        let frozen_active_ms = st1.data.active_duration_ms.expect("status 1 active_ms");
        assert_eq!(
            st2.data.active_duration_ms,
            Some(frozen_active_ms),
            "active_duration_ms must remain frozen while stopped across post-drain status polls"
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
            let disk_gb_secs = rcpt
                .resources
                .disk_gb_seconds
                .expect("windows-small retained disk_gb_seconds");
            assert!(disk_gb_secs > 0.0, "{label} must accrue retained disk");
            assert!(
                rcpt.cost.catalog_estimated_cost_usd > 0.0,
                "{label} must bill retained disk cost"
            );
            assert!(
                (rcpt.cost.catalog_estimated_cost_usd - disk_gb_secs * disk_rate).abs() < 1e-12,
                "{label} cost ({}) must match disk-only charge ({})",
                rcpt.cost.catalog_estimated_cost_usd,
                disk_gb_secs * disk_rate
            );
        }

        // Verify zero duplicate disk billing across `status` and `destroy`:
        // `destroy` must bill only the post-`st2` tail, never re-billing the prior 120ms covered by `st1` + `st2`.
        let st1_disk = st1.receipt.resources.disk_gb_seconds.unwrap();
        let st2_disk = st2.receipt.resources.disk_gb_seconds.unwrap();
        let destroy_disk = destroyed1.receipt.resources.disk_gb_seconds.unwrap();
        assert!(
            destroy_disk < st1_disk + st2_disk,
            "destroy disk ({destroy_disk}) must not duplicate prior status intervals ({st1_disk} + {st2_disk})"
        );
        let total_stopped_disk = st1_disk + st2_disk + destroy_disk;
        assert!(
            total_stopped_disk <= (max_stopped_window_secs + 0.01) * small_disk_gb,
            "summed stopped disk_gb_seconds ({total_stopped_disk}) must fit within single wall-clock window"
        );

        let persisted1 = ledger
            .list_receipts(&ReceiptFilter::new().with_sandbox_id(&sbx1))
            .expect("list sbx1 receipts");
        assert_eq!(persisted1.len(), 5);
        for rcpt in &persisted1[2..] {
            assert_eq!(rcpt.resources.vcpu_seconds, 0.0);
            assert_eq!(rcpt.resources.memory_gb_seconds, 0.0);
            let d = rcpt.resources.disk_gb_seconds.unwrap();
            assert!(d > 0.0);
            assert!((rcpt.cost.catalog_estimated_cost_usd - d * disk_rate).abs() < 1e-12);
        }

        // 2. Resume transition (Stopped -> Running on status) restarts compute clock at resume instant
        //    without billing CPU/RAM across the stopped gap while still accruing stopped disk residency.
        let spawned2 = router
            .spawn_worker(&worker_req, None)
            .await
            .expect("spawn worker 2");
        let sbx2 = spawned2.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(25)).await;
        router.drain(&sbx2).await.expect("drain worker 2");

        tokio::time::sleep(Duration::from_millis(80)).await;
        let stopped_poll = router.status(&sbx2).await.expect("stopped status");
        let paused_active = stopped_poll
            .data
            .active_duration_ms
            .expect("paused active_ms");
        assert_eq!(stopped_poll.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(stopped_poll.receipt.resources.memory_gb_seconds, 0.0);
        let stopped_disk = stopped_poll.receipt.resources.disk_gb_seconds.unwrap();
        assert!(stopped_disk > 0.0);
        assert!(
            (stopped_poll.receipt.cost.catalog_estimated_cost_usd - stopped_disk * disk_rate).abs()
                < 1e-12
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        states
            .lock()
            .unwrap()
            .insert(sbx2.clone(), "started".to_string());

        let resume_poll = router.status(&sbx2).await.expect("resumed status");
        assert_eq!(resume_poll.data.state, SandboxState::Running);
        assert_eq!(resume_poll.data.active_duration_ms, Some(paused_active));
        assert_eq!(resume_poll.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(resume_poll.receipt.resources.memory_gb_seconds, 0.0);
        let resume_boundary_disk = resume_poll.receipt.resources.disk_gb_seconds.unwrap();
        assert!(resume_boundary_disk > 0.0);
        assert!(
            (resume_poll.receipt.cost.catalog_estimated_cost_usd
                - resume_boundary_disk * disk_rate)
                .abs()
                < 1e-12
        );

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
            "resumed active_duration_ms ({resumed_active}) must advance from paused ({paused_active}) without counting the 160ms stopped gap"
        );
        assert!(post_resume_poll.receipt.resources.vcpu_seconds >= 0.03);
        assert!(
            post_resume_poll.receipt.resources.vcpu_seconds < 0.11,
            "post-resume vcpu_seconds ({}) must bill only resumed runtime, not the stopped interval",
            post_resume_poll.receipt.resources.vcpu_seconds
        );
        assert!(post_resume_poll.receipt.cost.catalog_estimated_cost_usd > 0.0);

        router.destroy(&sbx2).await.expect("destroy worker 2");

        // 3. Direct `drain -> retain stopped interval -> destroy` (with no intermediate status poll)
        //    accrues retained disk GB-seconds and cost on destroy while keeping stopped CPU/RAM zero.
        let spawned3 = router
            .spawn_worker(&worker_req, None)
            .await
            .expect("spawn worker 3");
        let sbx3 = spawned3.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(20)).await;
        router.drain(&sbx3).await.expect("drain worker 3");
        tokio::time::sleep(Duration::from_millis(80)).await;
        let destroyed3 = router
            .destroy(&sbx3)
            .await
            .expect("destroy retained stopped worker 3");
        assert_eq!(destroyed3.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(destroyed3.receipt.resources.memory_gb_seconds, 0.0);
        let retained_disk_gb_s = destroyed3
            .receipt
            .resources
            .disk_gb_seconds
            .expect("retained disk_gb_seconds on destroy");
        assert!(
            retained_disk_gb_s >= 0.06 * small_disk_gb,
            "destroy must record retained stopped disk residency ({retained_disk_gb_s} GB-s)"
        );
        assert!(destroyed3.receipt.cost.catalog_estimated_cost_usd > 0.0);
        assert!(
            (destroyed3.receipt.cost.catalog_estimated_cost_usd - retained_disk_gb_s * disk_rate)
                .abs()
                < 1e-12
        );
    }

    #[tokio::test]
    async fn daytona_windows_post_allocation_provision_failures_clean_up_allocated_sandboxes() {
        let server = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let deleted_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        struct FailCreateResponder(Arc<AtomicUsize>);
        impl Respond for FailCreateResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let idx = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("dtn_cleanup_{idx}");
                let initial_state = if idx == 4 { "error" } else { "creating" };
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": id,
                    "state": initial_state
                }))
            }
        }

        struct FailGetResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for FailGetResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap();
                if self.0.lock().unwrap().iter().any(|d| d == id) {
                    return ResponseTemplate::new(404);
                }
                match id {
                    "dtn_cleanup_1" => ResponseTemplate::new(200).set_body_json(json!({
                        "id": id,
                        "state": "creating"
                    })),
                    "dtn_cleanup_2" => {
                        ResponseTemplate::new(502).set_body_string("poll gateway error")
                    }
                    "dtn_cleanup_3" => ResponseTemplate::new(200).set_body_json(json!({
                        "id": id,
                        "state": "build_failed"
                    })),
                    _ => ResponseTemplate::new(404),
                }
            }
        }

        struct FailDeleteResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for FailDeleteResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap().to_string();
                self.0.lock().unwrap().push(id);
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(FailCreateResponder(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        for idx in 1..=4 {
            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/dtn_cleanup_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(FailGetResponder(Arc::clone(&deleted_ids)))
                .mount(&server)
                .await;

            Mock::given(method("DELETE"))
                .and(path(format!("/api/sandbox/dtn_cleanup_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(FailDeleteResponder(Arc::clone(&deleted_ids)))
                .mount(&server)
                .await;
        }

        let provider = daytona_windows_for(&server.uri());
        let req = CreateSandboxRequest::command("windows-small");

        // 1. Poll exhaustion (ProvisionTimeout) cleans up allocated sandbox via DELETE.
        let err_timeout = provider.create(&req).await.unwrap_err();
        assert_eq!(err_timeout.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(err_timeout.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            err_timeout.receipt().unwrap().sandbox_id.as_deref(),
            Some("dtn_cleanup_1")
        );
        assert_eq!(deleted_ids.lock().unwrap().as_slice(), &["dtn_cleanup_1"]);

        // 2. Upstream HTTP 502 during startup poll cleans up allocated sandbox via DELETE.
        let err_poll_502 = provider.create(&req).await.unwrap_err();
        assert_eq!(err_poll_502.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err_poll_502.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &["dtn_cleanup_1", "dtn_cleanup_2"]
        );

        // 3. Terminal "build_failed" observed during poll cleans up allocated sandbox via DELETE.
        let err_poll_term = provider.create(&req).await.unwrap_err();
        assert_eq!(err_poll_term.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err_poll_term.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &["dtn_cleanup_1", "dtn_cleanup_2", "dtn_cleanup_3"]
        );

        // 4. Immediate terminal "error" on POST /sandbox cleans up allocated sandbox via DELETE.
        let err_init_term = provider.create(&req).await.unwrap_err();
        assert_eq!(err_init_term.failure_code(), FailureCode::Provider5xx);
        assert_eq!(err_init_term.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &[
                "dtn_cleanup_1",
                "dtn_cleanup_2",
                "dtn_cleanup_3",
                "dtn_cleanup_4"
            ]
        );
        assert_eq!(provider.active_session_count(), 0);
    }

    #[tokio::test]
    async fn daytona_windows_preserves_partial_resource_observations_and_gates_undersized_fields() {
        let server = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let deleted_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        struct PartialCreateResponder(Arc<AtomicUsize>);
        impl Respond for PartialCreateResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let idx = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("dtn_partial_{idx}");
                let body = match idx {
                    // 1. CPU-only partial observation (`cpu: 1.0` on `windows-medium`, omitting memory/disk):
                    //    must preserve `1.0` vCPU instead of overwriting with `windows-medium`'s `2.0`.
                    1 => json!({
                        "id": id,
                        "state": "started",
                        "snapshot": "windows-medium",
                        "cpu": 1.0
                    }),
                    // 2. Memory-only partial observation (`memoryMb: 2048` on `windows-medium`, omitting cpu/disk):
                    //    must preserve `2048` MiB instead of overwriting with `windows-medium`'s `4096`.
                    2 => json!({
                        "id": id,
                        "state": "started",
                        "snapshot": "windows-medium",
                        "memoryMb": 2_048
                    }),
                    // 3. Disk-only partial observation (`diskMb: 10240` on `windows-medium`, omitting cpu/memory):
                    //    must preserve `10240` MiB instead of overwriting with `windows-medium`'s `61440`.
                    3 => json!({
                        "id": id,
                        "state": "started",
                        "snapshot": "windows-medium",
                        "diskMb": 10_240
                    }),
                    // 4. Custom snapshot with undersized CPU-only observation (`cpu: 0.5`).
                    4 => json!({
                        "id": id,
                        "state": "started",
                        "snapshot": "org-custom-partial",
                        "cpu": 0.5
                    }),
                    // 5. Known `windows-medium` with partial `cpu: 2.0` satisfying `1.0` vCPU / `4096` MiB request.
                    _ => json!({
                        "id": id,
                        "state": "started",
                        "snapshot": "windows-medium",
                        "cpu": 1.5
                    }),
                };
                ResponseTemplate::new(201).set_body_json(body)
            }
        }

        struct PartialDeleteResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for PartialDeleteResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap().to_string();
                self.0.lock().unwrap().push(id);
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(PartialCreateResponder(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        for idx in 1..=5 {
            Mock::given(method("DELETE"))
                .and(path(format!("/api/sandbox/dtn_partial_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(PartialDeleteResponder(Arc::clone(&deleted_ids)))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/dtn_partial_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;
        }

        let provider = daytona_windows_for(&server.uri());

        // 1. CPU-only (`cpu: 1.0` on `windows-medium`) rejected when caller requested `2.0` vCPU;
        //    failure receipt records `1.0` vCPU, not `2.0`.
        let mut cpu_req = CreateSandboxRequest::command("windows-medium");
        cpu_req.resources = ResourceSpec::new(2.0, 2_048);
        let err_cpu = provider.create(&cpu_req).await.unwrap_err();
        assert_eq!(err_cpu.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err_cpu.diagnostic_step(), DiagnosticStep::CapabilityGate);
        assert_eq!(err_cpu.receipt().unwrap().resources.vcpu, 1.0);

        // 2. Memory-only (`memoryMb: 2048` on `windows-medium`) rejected when caller requested `4096` MiB;
        //    failure receipt records `2048` MiB, not `4096`/`8192`.
        let mut mem_req = CreateSandboxRequest::command("windows-medium");
        mem_req.resources = ResourceSpec::new(1.0, 4_096);
        let err_mem = provider.create(&mem_req).await.unwrap_err();
        assert_eq!(err_mem.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err_mem.diagnostic_step(), DiagnosticStep::CapabilityGate);
        assert_eq!(err_mem.receipt().unwrap().resources.memory_mb, 2_048);

        // 3. Disk-only (`diskMb: 10240` on `windows-medium`) rejected when caller requested `20480` MiB disk.
        let mut disk_req = CreateSandboxRequest::command("windows-medium");
        disk_req.resources = ResourceSpec {
            vcpu: 1.0,
            memory_mb: 2_048,
            disk_mb: Some(20_480),
            gpu: None,
        };
        let err_disk = provider.create(&disk_req).await.unwrap_err();
        assert_eq!(err_disk.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err_disk.diagnostic_step(), DiagnosticStep::CapabilityGate);

        // 4. Custom snapshot with undersized CPU-only (`cpu: 0.5`) rejected against default `1.0` vCPU request.
        let err_custom_cpu = provider
            .create(&CreateSandboxRequest::command("org-custom-partial"))
            .await
            .unwrap_err();
        assert_eq!(
            err_custom_cpu.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            err_custom_cpu.diagnostic_step(),
            DiagnosticStep::CapabilityGate
        );

        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &[
                "dtn_partial_1",
                "dtn_partial_2",
                "dtn_partial_3",
                "dtn_partial_4"
            ]
        );

        // 5. Valid partial merge (`cpu: 1.5` on `windows-medium` -> `1.5 vCPU / 8192 MiB / 61440 MiB`) succeeds.
        let mut ok_req = CreateSandboxRequest::command("windows-medium");
        ok_req.resources = ResourceSpec::new(1.0, 8_192);
        let created = provider.create(&ok_req).await.expect("valid partial merge");
        assert_eq!(created.receipt.resources.vcpu, 1.5);
        assert_eq!(created.receipt.resources.memory_mb, 8_192);
    }

    #[tokio::test]
    async fn daytona_windows_transitional_stop_returns_draining_and_meters_until_confirmed_stopped()
    {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new("started".to_string()));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_win_draining_01",
                "state": "started"
            })))
            .mount(&server)
            .await;

        struct TransitionalStop(Arc<Mutex<String>>);
        impl Respond for TransitionalStop {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                // Stop is acknowledged (200 OK), while VM enters transitional "stopping" state.
                *self.0.lock().unwrap() = "stopping".to_string();
                ResponseTemplate::new(200)
            }
        }

        struct TransitionalGet(Arc<Mutex<String>>);
        impl Respond for TransitionalGet {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let st = self.0.lock().unwrap().clone();
                if st == "deleted_404" {
                    ResponseTemplate::new(404)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_win_draining_01",
                        "state": st
                    }))
                }
            }
        }

        struct TransitionalDelete(Arc<Mutex<String>>);
        impl Respond for TransitionalDelete {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                *self.0.lock().unwrap() = "deleted_404".to_string();
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox/dtn_win_draining_01/stop"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(TransitionalStop(Arc::clone(&state)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_win_draining_01"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(TransitionalGet(Arc::clone(&state)))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/api/sandbox/dtn_win_draining_01"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(TransitionalDelete(Arc::clone(&state)))
            .mount(&server)
            .await;

        let provider = Arc::new(daytona_windows_for(&server.uri()));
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
                    "windows-small",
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

        // 1. Stop acknowledged while still "stopping" -> returns Draining and keeps metering active.
        let drained = router.drain(&sbx_id).await.expect("drain transitional");
        assert_eq!(drained.data.state, SandboxState::Draining);
        let drain_active = drained.data.active_duration_ms.expect("draining active_ms");
        assert!(drained.receipt.resources.vcpu_seconds > 0.0);

        // 2. Subsequent poll while still "stopping" continues metering transitional uptime.
        tokio::time::sleep(Duration::from_millis(35)).await;
        let poll_stopping = router.status(&sbx_id).await.expect("status while stopping");
        assert_eq!(poll_stopping.data.state, SandboxState::Draining);
        let stopping_active = poll_stopping
            .data
            .active_duration_ms
            .expect("stopping active_ms");
        assert!(stopping_active > drain_active);
        assert!(poll_stopping.receipt.resources.vcpu_seconds > 0.0);
        assert!(poll_stopping.receipt.cost.catalog_estimated_cost_usd > 0.0);

        // 3. VM finishes stopping -> poll bills final transitional tail and freezes uptime.
        tokio::time::sleep(Duration::from_millis(35)).await;
        *state.lock().unwrap() = "stopped".to_string();
        let poll_stopped_1 = router
            .status(&sbx_id)
            .await
            .expect("first confirmed stopped status");
        assert_eq!(poll_stopped_1.data.state, SandboxState::Stopped);
        let frozen_active = poll_stopped_1
            .data
            .active_duration_ms
            .expect("frozen active_ms");
        assert!(frozen_active > stopping_active);
        assert!(poll_stopped_1.receipt.resources.vcpu_seconds > 0.0);

        // 4. Subsequent stopped poll + destroy bill 0.0 compute delta while accruing retained disk.
        let disk_rate = 0.000_000_03_f64;
        tokio::time::sleep(Duration::from_millis(45)).await;
        let poll_stopped_2 = router.status(&sbx_id).await.expect("second stopped status");
        assert_eq!(poll_stopped_2.data.state, SandboxState::Stopped);
        assert_eq!(poll_stopped_2.data.active_duration_ms, Some(frozen_active));
        assert_eq!(poll_stopped_2.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(poll_stopped_2.receipt.resources.memory_gb_seconds, 0.0);
        let poll_stopped_2_disk = poll_stopped_2.receipt.resources.disk_gb_seconds.unwrap();
        assert!(poll_stopped_2_disk > 0.0);
        assert!(
            (poll_stopped_2.receipt.cost.catalog_estimated_cost_usd
                - poll_stopped_2_disk * disk_rate)
                .abs()
                < 1e-12
        );

        let destroyed = router.destroy(&sbx_id).await.expect("destroy stopped");
        assert_eq!(destroyed.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(destroyed.receipt.resources.memory_gb_seconds, 0.0);
        let destroyed_disk = destroyed.receipt.resources.disk_gb_seconds.unwrap();
        assert!(
            (destroyed.receipt.cost.catalog_estimated_cost_usd - destroyed_disk * disk_rate).abs()
                < 1e-12
        );
    }

    #[tokio::test]
    async fn daytona_windows_file_io_enforces_reparse_point_guarded_scripts_and_maps_junction_exit_to_error(
    ) {
        let server = MockServer::start().await;
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let workspace_root_is_junction = Arc::new(Mutex::new(false));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_win_reparse_01",
                "state": "started"
            })))
            .mount(&server)
            .await;

        struct ReparseIoResponder {
            files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            workspace_root_is_junction: Arc<Mutex<bool>>,
        }
        impl Respond for ReparseIoResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert!(
                    v.get("cwd").is_none(),
                    "file I/O must omit cwd so Toolbox never enters C:\\workspace before ReparsePoint checks"
                );
                let prefix = "powershell.exe -NoProfile -NonInteractive -EncodedCommand ";
                let decoded_ps = decode_powershell_utf16le_b64(
                    v["command"].as_str().unwrap().strip_prefix(prefix).unwrap(),
                )
                .unwrap();
                assert!(decoded_ps.contains("CreateFileW"));
                assert!(decoded_ps.contains("GetFinalPathNameByHandleW"));
                let target = v["env"]["HG_IO_PATH"].as_str().unwrap().to_string();

                if *self.workspace_root_is_junction.lock().unwrap()
                    || target.contains(r"\junction_dir\")
                    || target.ends_with(r"\symlink_file.txt")
                {
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 2,
                        "result": ""
                    }));
                }

                if decoded_ps == PS_WRITE_FILE_SCRIPT {
                    let mode = v["env"]
                        .get("HG_IO_MODE")
                        .and_then(|m| m.as_str())
                        .unwrap_or("truncate");
                    let chunk = BASE64_STANDARD
                        .decode(v["env"]["HG_IO_B64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let mut store = self.files.lock().unwrap();
                    if mode == "append" {
                        store.entry(target).or_default().extend_from_slice(&chunk);
                    } else {
                        store.insert(target, chunk);
                    }
                    ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "result": ""
                    }))
                } else {
                    assert_eq!(decoded_ps, PS_READ_FILE_SCRIPT);
                    match self.files.lock().unwrap().get(&target) {
                        Some(bytes) => ResponseTemplate::new(200).set_body_json(json!({
                            "exitCode": 0,
                            "result": BASE64_STANDARD.encode(bytes)
                        })),
                        None => ResponseTemplate::new(200).set_body_json(json!({
                            "exitCode": 44,
                            "result": ""
                        })),
                    }
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_win_reparse_01/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ReparseIoResponder {
                files: Arc::clone(&files),
                workspace_root_is_junction: Arc::clone(&workspace_root_is_junction),
            })
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("windows-small"))
            .await
            .expect("create");
        let sbx_id = &created.data.sandbox_id;

        // 1. Intermediate directory junction rejected on write and read.
        let w_junc = provider
            .write_file(
                sbx_id,
                &FileWriteRequest {
                    path: "/workspace/junction_dir/escape.txt".to_string(),
                    contents: b"blocked".to_vec(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(w_junc.failure_code(), FailureCode::FileIoError);
        assert_eq!(w_junc.diagnostic_step(), DiagnosticStep::FileIo);

        let r_junc = provider
            .read_file(sbx_id, "/workspace/junction_dir/escape.txt")
            .await
            .unwrap_err();
        assert_eq!(r_junc.failure_code(), FailureCode::FileIoError);

        // 2. Leaf file symlink rejected on write and read.
        let w_sym = provider
            .write_file(
                sbx_id,
                &FileWriteRequest {
                    path: "/workspace/symlink_file.txt".to_string(),
                    contents: b"blocked".to_vec(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(w_sym.failure_code(), FailureCode::FileIoError);

        let r_sym = provider
            .read_file(sbx_id, "/workspace/symlink_file.txt")
            .await
            .unwrap_err();
        assert_eq!(r_sym.failure_code(), FailureCode::FileIoError);

        // 3. Workspace root junction rejected on write and read.
        *workspace_root_is_junction.lock().unwrap() = true;
        let w_root = provider
            .write_file(
                sbx_id,
                &FileWriteRequest {
                    path: "/workspace/safe.txt".to_string(),
                    contents: b"blocked".to_vec(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(w_root.failure_code(), FailureCode::FileIoError);
        let r_root = provider
            .read_file(sbx_id, "/workspace/safe.txt")
            .await
            .unwrap_err();
        assert_eq!(r_root.failure_code(), FailureCode::FileIoError);

        // 4. Normal 40 KiB chunked file write + read succeeds once workspace root is a real directory.
        *workspace_root_is_junction.lock().unwrap() = false;
        let payload_40k: Vec<u8> = (0..40_960).map(|i| (i % 251) as u8).collect();
        provider
            .write_file(
                sbx_id,
                &FileWriteRequest {
                    path: "/workspace/normal/blob.bin".to_string(),
                    contents: payload_40k.clone(),
                },
            )
            .await
            .expect("chunked write");
        let read_ok = provider
            .read_file(sbx_id, "/workspace/normal/blob.bin")
            .await
            .expect("read");
        assert_eq!(read_ok.data.contents, payload_40k);
    }

    #[tokio::test]
    async fn daytona_windows_accumulates_split_partial_resources_across_create_startup_poll_and_status(
    ) {
        let server = MockServer::start().await;
        let get_calls = Arc::new(AtomicUsize::new(0));

        // Create reports ONLY `cpu: 4.0` in `"creating"` state on a custom snapshot.
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_split_custom_01",
                "state": "creating",
                "snapshot": "org-custom-split",
                "cpu": 4.0
            })))
            .mount(&server)
            .await;

        struct SplitGetResponder(Arc<AtomicUsize>);
        impl Respond for SplitGetResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let n = self.0.fetch_add(1, Ordering::SeqCst);
                match n {
                    // Startup poll reports ONLY `memoryMb: 8192` + `state: "started"`.
                    0 => ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_split_custom_01",
                        "state": "started",
                        "snapshot": "org-custom-split",
                        "memoryMb": 8_192
                    })),
                    // Subsequent `status()` reports ONLY `diskMb: 61440`.
                    _ => ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_split_custom_01",
                        "state": "started",
                        "snapshot": "org-custom-split",
                        "diskMb": 61_440
                    })),
                }
            }
        }

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_split_custom_01"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(SplitGetResponder(Arc::clone(&get_calls)))
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let mut req = CreateSandboxRequest::command("org-custom-split");
        req.capabilities = CapabilityRequirements {
            min_resources: Some(ResourceSpec::new(4.0, 8_192)),
            ..CapabilityRequirements::default()
        };

        // 1. Split `cpu: 4.0` (Create) + `memoryMb: 8192` (startup GET) resolves to 4 vCPU / 8192 MiB,
        //    satisfies `min_resources`, and bills 4 vCPU / 8192 MiB on the Create receipt.
        let created = provider
            .create(&req)
            .await
            .expect("split custom observations must satisfy min_resources");
        assert_eq!(created.receipt.resources.vcpu, 4.0);
        assert_eq!(created.receipt.resources.memory_mb, 8_192);
        assert_eq!(created.receipt.resources.disk_gb_seconds, None);

        // 2. Subsequent `status()` reporting only `diskMb: 61440` merges onto session's `4 vCPU / 8192 MiB`.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let st = provider
            .status(&created.data.sandbox_id)
            .await
            .expect("status merges diskMb onto accumulated cpu + memoryMb");
        assert_eq!(
            st.data.resources,
            Some(ResourceSpec {
                vcpu: 4.0,
                memory_mb: 8_192,
                disk_mb: Some(61_440),
                gpu: None,
            })
        );
        assert_eq!(st.receipt.resources.vcpu, 4.0);
        assert_eq!(st.receipt.resources.memory_mb, 8_192);
        assert!(st.receipt.resources.disk_gb_seconds.unwrap_or(0.0) > 0.0);
    }

    #[tokio::test]
    async fn daytona_windows_missing_lifecycle_requires_explicit_running_and_never_resumes_paused_meter(
    ) {
        let server = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let deleted_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let state_2: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(Some("started".to_string())));

        struct MissingStateCreate(Arc<AtomicUsize>);
        impl Respond for MissingStateCreate {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let idx = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                // Both creates omit `state` on POST /sandbox!
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": format!("dtn_missing_lc_{idx}")
                }))
            }
        }

        struct MissingStateDelete(Arc<Mutex<Vec<String>>>);
        impl Respond for MissingStateDelete {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap().to_string();
                self.0.lock().unwrap().push(id);
                ResponseTemplate::new(200)
            }
        }

        struct MissingStateGet1(Arc<Mutex<Vec<String>>>);
        impl Respond for MissingStateGet1 {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                if self
                    .0
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|d| d == "dtn_missing_lc_1")
                {
                    ResponseTemplate::new(404)
                } else {
                    // Omits `state` on startup polls too -> never confirms Running.
                    ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_missing_lc_1"
                    }))
                }
            }
        }

        struct MissingStateGet2 {
            state: Arc<Mutex<Option<String>>>,
            deleted: Arc<Mutex<Vec<String>>>,
        }
        impl Respond for MissingStateGet2 {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                if self
                    .deleted
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|d| d == "dtn_missing_lc_2")
                {
                    return ResponseTemplate::new(404);
                }
                match self.state.lock().unwrap().clone() {
                    Some(st) => ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_missing_lc_2",
                        "state": st
                    })),
                    None => ResponseTemplate::new(200).set_body_json(json!({
                        "id": "dtn_missing_lc_2"
                    })),
                }
            }
        }

        struct StopState2(Arc<Mutex<Option<String>>>);
        impl Respond for StopState2 {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                *self.0.lock().unwrap() = Some("stopped".to_string());
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(MissingStateCreate(Arc::clone(&create_seq)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_missing_lc_1"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(MissingStateGet1(Arc::clone(&deleted_ids)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_missing_lc_2"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(MissingStateGet2 {
                state: Arc::clone(&state_2),
                deleted: Arc::clone(&deleted_ids),
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/sandbox/dtn_missing_lc_2/stop"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(StopState2(Arc::clone(&state_2)))
            .mount(&server)
            .await;

        for idx in 1..=2 {
            Mock::given(method("DELETE"))
                .and(path(format!("/api/sandbox/dtn_missing_lc_{idx}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(MissingStateDelete(Arc::clone(&deleted_ids)))
                .mount(&server)
                .await;
        }

        let provider = daytona_windows_for(&server.uri());
        let worker_req = CreateSandboxRequest::worker(
            "windows-small",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 30".into(),
            ],
        );

        // 1. Missing `state` on both POST /sandbox and GET polls fails closed with ProvisionTimeout + cleanup.
        let err1 = provider.spawn_worker(&worker_req).await.unwrap_err();
        assert_eq!(err1.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(err1.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(
            deleted_ids.lock().unwrap().as_slice(),
            &["dtn_missing_lc_1"]
        );

        // 2. Missing `state` on POST /sandbox polls GET until explicit `"started"`, then after confirmed
        //    stop a `status()` response omitting `state` reports `Pending` and does NOT resume metering.
        let spawned = provider
            .spawn_worker(&worker_req)
            .await
            .expect("explicit started on GET poll succeeds");
        let sbx2 = spawned.data.sandbox_id;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let drained = provider.drain(&sbx2).await.expect("confirmed stop");
        assert_eq!(drained.data.state, SandboxState::Stopped);
        let frozen_active = drained.data.active_duration_ms.expect("frozen active_ms");

        // Upstream status response omits `state` (`None`).
        *state_2.lock().unwrap() = None;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let st_missing_1 = provider
            .status(&sbx2)
            .await
            .expect("status with missing state");
        assert_eq!(st_missing_1.data.state, SandboxState::Pending);
        assert_eq!(st_missing_1.data.active_duration_ms, Some(frozen_active));
        assert_eq!(st_missing_1.receipt.resources.vcpu_seconds, 0.0);

        tokio::time::sleep(Duration::from_millis(40)).await;
        let st_missing_2 = provider
            .status(&sbx2)
            .await
            .expect("second status with missing state");
        assert_eq!(st_missing_2.data.state, SandboxState::Pending);
        assert_eq!(st_missing_2.data.active_duration_ms, Some(frozen_active));
        assert_eq!(st_missing_2.receipt.resources.vcpu_seconds, 0.0);
    }

    #[tokio::test]
    async fn daytona_windows_preserves_embedded_interpreter_source_and_json_literals_while_converting_whole_path_tokens(
    ) {
        type CapturedArgv = (String, Vec<String>);
        let server = MockServer::start().await;
        let captured: Arc<Mutex<Vec<CapturedArgv>>> = Arc::new(Mutex::new(Vec::new()));
        let written_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_argv_preserve_01",
                "state": "started",
                "snapshot": "windows-small"
            })))
            .mount(&server)
            .await;

        struct ArgvCaptureResponder {
            execs: Arc<Mutex<Vec<CapturedArgv>>>,
            writes: Arc<Mutex<Vec<String>>>,
        }
        impl Respond for ArgvCaptureResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let cmd_line = v["command"].as_str().unwrap();
                let ps_tokens = parse_command_line_to_argv_w_for_test(cmd_line);
                let decoded_ps = decode_powershell_utf16le_b64(&ps_tokens[4]).unwrap();
                if let Some(io_path) = v["env"]["HG_IO_PATH"].as_str() {
                    assert_eq!(decoded_ps, PS_WRITE_FILE_SCRIPT);
                    self.writes.lock().unwrap().push(io_path.to_string());
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "result": ""
                    }));
                }
                assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                let exe = v["env"]["HG_EXEC_EXE"].as_str().unwrap().to_string();
                let parsed_args = parse_command_line_to_argv_w_for_test(
                    v["env"]["HG_EXEC_ARGS_LINE"].as_str().unwrap_or(""),
                );
                self.execs.lock().unwrap().push((exe, parsed_args));
                ResponseTemplate::new(200).set_body_json(json!({
                    "exitCode": 0,
                    "result": "argv-ok"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_argv_preserve_01/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ArgvCaptureResponder {
                execs: Arc::clone(&captured),
                writes: Arc::clone(&written_paths),
            })
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("windows-small"))
            .await
            .expect("create daytona_windows");

        provider
            .write_file(
                &created.data.sandbox_id,
                &FileWriteRequest {
                    path: "/workspace/O'Brien;v1&2`note.txt".to_string(),
                    contents: b"hello".to_vec(),
                },
            )
            .await
            .expect("write file with apostrophe, semicolon, ampersand, and backtick");
        provider
            .write_file(
                &created.data.sandbox_id,
                &FileWriteRequest {
                    path: "/workspace/bin'1;2&3`run.cmd".to_string(),
                    contents: b"@echo off\r\n".to_vec(),
                },
            )
            .await
            .expect("write script with special filename chars");

        let py_source = "import pathlib; print('/workspace/O\\'Brien;v1&2`note.txt')";
        let json_literal = r#"{"input":"/workspace/test.txt","tab":"\t","quote":"\"x\""}"#;
        let exec_req = ExecRequest::new([
            "/workspace/bin'1;2&3`run.cmd",
            "-c",
            py_source,
            json_literal,
            "/workspace/data/test.txt",
            "/workspace/O'Brien;v1&2`note.txt",
        ]);
        let out = provider
            .exec(&created.data.sandbox_id, &exec_req)
            .await
            .expect("exec python source + json literal + special-char paths");
        assert_eq!(out.data.stdout_utf8_lossy(), "argv-ok");

        let io_recorded = written_paths.lock().unwrap();
        assert_eq!(
            *io_recorded,
            vec![
                r"C:\workspace\O'Brien;v1&2`note.txt".to_string(),
                r"C:\workspace\bin'1;2&3`run.cmd".to_string(),
            ]
        );

        let recorded = captured.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, io_recorded[1]);
        assert_eq!(
            recorded[0].1,
            vec![
                "-c".to_string(),
                py_source.to_string(),
                json_literal.to_string(),
                r"C:\workspace\data\test.txt".to_string(),
                io_recorded[0].clone(),
            ]
        );
    }

    #[tokio::test]
    async fn daytona_windows_recovers_worker_and_command_modes_across_cold_providers_and_fails_closed_when_unlabelled(
    ) {
        use crate::types::MeasurementVantage;

        type SandboxRecord = (String, Option<BTreeMap<String, String>>);
        let server = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let sandboxes: Arc<Mutex<BTreeMap<String, SandboxRecord>>> =
            Arc::new(Mutex::new(BTreeMap::from([(
                "dtn_unlabelled_ext".to_string(),
                ("started".to_string(), None),
            )])));

        struct ModeCreateResponder {
            seq: Arc<AtomicUsize>,
            sandboxes: Arc<Mutex<BTreeMap<String, SandboxRecord>>>,
        }
        impl Respond for ModeCreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let labels: Option<BTreeMap<String, String>> = v
                    .get("labels")
                    .and_then(|l| serde_json::from_value(l.clone()).ok());
                let idx = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("dtn_mode_rec_{idx}");
                self.sandboxes
                    .lock()
                    .unwrap()
                    .insert(id.clone(), ("started".to_string(), labels.clone()));
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": id,
                    "state": "started",
                    "snapshot": "windows-small",
                    "labels": labels
                }))
            }
        }

        struct ModeGetResponder(Arc<Mutex<BTreeMap<String, SandboxRecord>>>);
        impl Respond for ModeGetResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap_or("");
                let Some((st, labels)) = self.0.lock().unwrap().get(id).cloned() else {
                    return ResponseTemplate::new(404);
                };
                let mut body = json!({
                    "id": id,
                    "state": st,
                    "snapshot": "windows-small"
                });
                if let Some(lbls) = labels {
                    body["labels"] = json!(lbls);
                }
                ResponseTemplate::new(200).set_body_json(body)
            }
        }

        struct ModeStopResponder(Arc<Mutex<BTreeMap<String, SandboxRecord>>>);
        impl Respond for ModeStopResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let segments: Vec<&str> = req.url.path().split('/').collect();
                let id = segments[segments.len() - 2];
                if let Some(entry) = self.0.lock().unwrap().get_mut(id) {
                    entry.0 = "stopped".to_string();
                }
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ModeCreateResponder {
                seq: Arc::clone(&create_seq),
                sandboxes: Arc::clone(&sandboxes),
            })
            .mount(&server)
            .await;

        for id in ["dtn_mode_rec_1", "dtn_mode_rec_2", "dtn_unlabelled_ext"] {
            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/{id}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(ModeGetResponder(Arc::clone(&sandboxes)))
                .mount(&server)
                .await;

            Mock::given(method("POST"))
                .and(path(format!("/api/sandbox/{id}/stop")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(ModeStopResponder(Arc::clone(&sandboxes)))
                .mount(&server)
                .await;
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_mode_rec_2/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exitCode": 0,
                "result": "cmd-ok"
            })))
            .mount(&server)
            .await;

        // 1. Spawn a Worker on `creator`, then verify cold `status`, `exec`, `write_file`,
        //    `read_file`, and `drain` on fresh `DaytonaWindowsProvider` instances!
        let creator = daytona_windows_for(&server.uri());
        let worker_req = CreateSandboxRequest::worker(
            "windows-small",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 30".into(),
            ],
        );
        let worker = creator
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker");
        let worker_id = worker.data.sandbox_id;

        // Cold `status` recovers `WorkloadMode::Worker` + `MeasurementVantage::OutOfBand`.
        let cold_status_provider = daytona_windows_for(&server.uri());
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
        let cold_ops_provider = daytona_windows_for(&server.uri());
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
        let cmd = creator
            .create(&CreateSandboxRequest::command("windows-small"))
            .await
            .expect("create command");
        let cmd_id = cmd.data.sandbox_id;
        assert!(matches!(
            creator.drain(&cmd_id).await.unwrap_err().config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode {
                mode: WorkloadMode::Worker,
                ..
            })
        ));

        let cold_cmd_provider = daytona_windows_for(&server.uri());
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

        // 3. Unlabelled external sandbox (`labels` absent) fails closed on mode-sensitive operations!
        let cold_ext_provider = daytona_windows_for(&server.uri());
        assert!(matches!(
            cold_ext_provider
                .exec("dtn_unlabelled_ext", &ExecRequest::new(["whoami"]))
                .await
                .unwrap_err()
                .config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
        assert!(matches!(
            cold_ext_provider
                .drain("dtn_unlabelled_ext")
                .await
                .unwrap_err()
                .config_error,
            Some(ConfigErrorKind::UnsupportedWorkloadMode { .. })
        ));
    }

    #[tokio::test]
    async fn daytona_windows_empty_file_create_and_nonempty_to_empty_overwrite_roundtrip() {
        let server = MockServer::start().await;
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let write_calls: Arc<Mutex<Vec<(String, String, String)>>> =
            Arc::new(Mutex::new(Vec::new()));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_empty_io_01",
                "state": "started",
                "labels": { "hourglass.mode": "command" }
            })))
            .mount(&server)
            .await;

        struct EmptyIoResponder {
            files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            write_calls: Arc<Mutex<Vec<(String, String, String)>>>,
        }
        impl Respond for EmptyIoResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let b64_script = v["command"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("powershell.exe -NoProfile -NonInteractive -EncodedCommand ")
                    .unwrap();
                let decoded_ps = decode_powershell_utf16le_b64(b64_script).unwrap();
                let env_obj = v["env"].as_object().unwrap();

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
                        "exitCode": 0,
                        "result": ""
                    }))
                } else {
                    assert_eq!(decoded_ps, PS_READ_FILE_SCRIPT);
                    let p = env_obj["HG_IO_PATH"].as_str().unwrap();
                    match self.files.lock().unwrap().get(p) {
                        Some(bytes) => ResponseTemplate::new(200).set_body_json(json!({
                            "exitCode": 0,
                            "result": BASE64_STANDARD.encode(bytes)
                        })),
                        None => ResponseTemplate::new(200).set_body_json(json!({
                            "exitCode": 44,
                            "result": ""
                        })),
                    }
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_empty_io_01/process/execute"))
            .respond_with(EmptyIoResponder {
                files: Arc::clone(&files),
                write_calls: Arc::clone(&write_calls),
            })
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("windows-small"))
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
    async fn daytona_windows_router_allows_explicit_larger_and_custom_snapshots_with_small_default_and_gates_generic_overflow(
    ) {
        use crate::conformance::FakeSandboxProvider;
        use crate::types::{CapabilityDescriptor, EgressCapability, IsolationTier, OsEnvironment};

        let server = MockServer::start().await;
        let recorded_snapshots: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        struct DefaultOverrideCreateResponder(Arc<Mutex<Vec<String>>>);
        impl Respond for DefaultOverrideCreateResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let snap = v["snapshot"].as_str().unwrap().to_string();
                let mut guard = self.0.lock().unwrap();
                guard.push(snap.clone());
                let idx = guard.len();
                if snap == "org-win-16vcpu" {
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": format!("dtn_def_override_{idx}"),
                        "state": "started",
                        "snapshot": snap,
                        "cpu": 16.0,
                        "memory": 64.0
                    }))
                } else {
                    ResponseTemplate::new(201).set_body_json(json!({
                        "id": format!("dtn_def_override_{idx}"),
                        "state": "started",
                        "snapshot": snap
                    }))
                }
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(DefaultOverrideCreateResponder(Arc::clone(
                &recorded_snapshots,
            )))
            .mount(&server)
            .await;

        let mut cfg = HourglassConfig::default();
        cfg.providers.daytona_windows.enabled = true;
        cfg.providers.daytona_windows.default_snapshot = Some("windows-small".to_string());
        cfg.providers.daytona.api_base_url = Some(format!("{}/api", server.uri()));
        cfg.providers.daytona.toolbox_base_url = Some(format!("{}/toolbox", server.uri()));
        cfg.providers.daytona.target = Some("us".to_string());
        let env_map = BTreeMap::from([(
            "DAYTONA_API_KEY".to_string(),
            TEST_DAYTONA_WIN_KEY.to_string(),
        )]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        let daytona_win = Arc::new(
            DaytonaWindowsProvider::with_config(
                creds,
                cfg.providers.daytona_windows,
                PricingCatalog::builtin().ok(),
            )
            .with_provision_poll_policy(2, Duration::from_millis(5)),
        );

        let fallback_caps = CapabilityDescriptor {
            provider_id: "win_fallback".to_string(),
            os_environment: OsEnvironment::Windows,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: false,
            snapshot_pause_supported: false,
            command_mode: true,
            worker_mode: true,
            gpu_models: Vec::new(),
            max_gpus: 0,
        };
        let win_fallback = Arc::new(FakeSandboxProvider::with_capabilities(
            fallback_caps,
            BillingModel::Local,
        ));

        let router = SandboxRouter::builder()
            .provider(Arc::clone(&daytona_win) as Arc<dyn SandboxProvider>)
            .provider(win_fallback as Arc<dyn SandboxProvider>)
            .default_strategy(RoutingStrategySpec::FallbackChain {
                providers: vec![PROVIDER_ID.to_string(), "win_fallback".to_string()],
            })
            .build();

        // 1. Explicit `windows-large` (`4 vCPU / 16 GiB`) succeeds on `daytona_windows` despite `default_snapshot = "windows-small"`.
        let mut explicit_large = CreateSandboxRequest::command("windows-large");
        explicit_large.resources = ResourceSpec::new(4.0, 16_384);
        explicit_large.capabilities.os_environment = Some(OsEnvironment::Windows);
        let large_out = router
            .create(&explicit_large, None)
            .await
            .expect("explicit windows-large must not be clamped by windows-small default");
        assert_eq!(large_out.data.provider_id, PROVIDER_ID);
        assert_eq!(large_out.receipt.resources.vcpu, 4.0);
        assert_eq!(large_out.receipt.resources.memory_mb, 16_384);

        // 2. Explicit custom snapshot (`16 vCPU / 64 GiB`) also passes Stage 1 and verifies post-create resources.
        let mut explicit_custom = CreateSandboxRequest::command("daytona://org-win-16vcpu");
        explicit_custom.resources = ResourceSpec::new(16.0, 65_536);
        explicit_custom.capabilities.os_environment = Some(OsEnvironment::Windows);
        let custom_out = router
            .create(&explicit_custom, None)
            .await
            .expect("explicit custom snapshot > windows-xlarge must pass router gate");
        assert_eq!(custom_out.data.provider_id, PROVIDER_ID);
        assert_eq!(custom_out.receipt.resources.vcpu, 16.0);
        assert_eq!(custom_out.receipt.resources.memory_mb, 65_536);

        // 3. Generic image (`"alpine:3.20"`) with `4 vCPU / 16 GiB` resolves against `default_snapshot = "windows-small"`
        //    (`1 vCPU / 4 GiB`), is filtered out at Stage 1 without hitting Daytona HTTP, and routes to `win_fallback`.
        let mut generic_large = CreateSandboxRequest::command("alpine:3.20");
        generic_large.resources = ResourceSpec::new(4.0, 16_384);
        generic_large.capabilities.os_environment = Some(OsEnvironment::Windows);
        let fallback_out = router
            .create(&generic_large, None)
            .await
            .expect("generic 4 vCPU request must skip windows-small default to win_fallback");
        assert_eq!(fallback_out.data.provider_id, "win_fallback");

        assert_eq!(
            *recorded_snapshots.lock().unwrap(),
            vec!["windows-large".to_string(), "org-win-16vcpu".to_string()]
        );
    }

    #[tokio::test]
    async fn daytona_windows_first_exec_succeeds_on_clean_snapshot_before_workspace_exists() {
        let server = MockServer::start().await;
        let workspace_exists = Arc::new(Mutex::new(false));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_clean_ws_01",
                "state": "started",
                "snapshot": "windows-small",
                "labels": { "hourglass.mode": "command" }
            })))
            .mount(&server)
            .await;

        struct CleanSnapshotToolboxResponder(Arc<Mutex<bool>>);
        impl Respond for CleanSnapshotToolboxResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let mut ws_guard = self.0.lock().unwrap();
                if let Some(outer_cwd) = v.get("cwd").and_then(|c| c.as_str()) {
                    if !*ws_guard && outer_cwd.to_ascii_lowercase().starts_with(r"c:\workspace") {
                        return ResponseTemplate::new(500).set_body_json(json!({
                            "message": format!("The directory name is invalid: {outer_cwd}")
                        }));
                    }
                }
                assert!(
                    v.get("cwd").is_none(),
                    "Daytona Windows toolbox execute must omit outer cwd"
                );
                let b64_script = v["command"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("powershell.exe -NoProfile -NonInteractive -EncodedCommand ")
                    .unwrap();
                let decoded_ps = decode_powershell_utf16le_b64(b64_script).unwrap();
                assert_eq!(decoded_ps, PS_EXEC_BOOTSTRAP_SCRIPT);
                assert!(decoded_ps
                    .contains("[void][System.IO.Directory]::CreateDirectory('C:\\workspace')"));
                *ws_guard = true;
                assert_eq!(v["env"]["HG_EXEC_CWD"], r"C:\workspace");
                ResponseTemplate::new(200).set_body_json(json!({
                    "exitCode": 0,
                    "result": "C:\\workspace\r\n"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_clean_ws_01/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(CleanSnapshotToolboxResponder(Arc::clone(&workspace_exists)))
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("windows-small"))
            .await
            .expect("create clean snapshot");
        assert!(!*workspace_exists.lock().unwrap());

        let out = provider
            .exec(
                &created.data.sandbox_id,
                &ExecRequest::new(["cmd.exe", "/c", "cd"]),
            )
            .await
            .expect("first exec without prior file I/O must succeed on clean snapshot");
        assert_eq!(out.data.exit_code, 0);
        assert_eq!(out.data.stdout_utf8_lossy(), "C:\\workspace\r\n");
        assert!(*workspace_exists.lock().unwrap());
    }

    #[tokio::test]
    async fn daytona_windows_failed_chunked_stdin_staging_deletes_partial_temp_file() {
        const TWO_CHUNK_LEN: usize = 32 * 1024;

        let server = MockServer::start().await;
        let uploaded_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let deleted_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let append_failure_mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("http_502"));

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "dtn_stdin_partial_01",
                "state": "started",
                "snapshot": "windows-small",
                "labels": { "hourglass.mode": "command" }
            })))
            .mount(&server)
            .await;

        struct PartialStdinFailureResponder {
            uploaded_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
            deleted_paths: Arc<Mutex<Vec<String>>>,
            append_failure_mode: Arc<Mutex<&'static str>>,
        }
        impl Respond for PartialStdinFailureResponder {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let b64_script = v["command"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("powershell.exe -NoProfile -NonInteractive -EncodedCommand ")
                    .unwrap();
                let decoded_ps = decode_powershell_utf16le_b64(b64_script).unwrap();
                let env_obj = v["env"].as_object().unwrap();

                if decoded_ps == PS_WRITE_FILE_SCRIPT {
                    let target = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    let mode = env_obj["HG_IO_MODE"].as_str().unwrap();
                    if mode == "truncate" {
                        let chunk = BASE64_STANDARD
                            .decode(env_obj["HG_IO_B64"].as_str().unwrap().as_bytes())
                            .unwrap();
                        self.uploaded_files.lock().unwrap().insert(target, chunk);
                        return ResponseTemplate::new(200).set_body_json(json!({
                            "exitCode": 0,
                            "result": ""
                        }));
                    }
                    assert_eq!(mode, "append");
                    return match *self.append_failure_mode.lock().unwrap() {
                        "http_502" => {
                            ResponseTemplate::new(502).set_body_string("chunk2 gateway error")
                        }
                        "nonzero_exit" => ResponseTemplate::new(200).set_body_json(json!({
                            "exitCode": 1,
                            "result": ""
                        })),
                        other => panic!("unexpected failure mode: {other}"),
                    };
                }

                if decoded_ps == PS_DELETE_FILE_SCRIPT {
                    let target = env_obj["HG_IO_PATH"].as_str().unwrap().to_string();
                    self.uploaded_files.lock().unwrap().remove(&target);
                    self.deleted_paths.lock().unwrap().push(target);
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "exitCode": 0,
                        "result": ""
                    }));
                }

                panic!("PS_EXEC_BOOTSTRAP_SCRIPT must not run after failed stdin staging");
            }
        }

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_stdin_partial_01/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(PartialStdinFailureResponder {
                uploaded_files: Arc::clone(&uploaded_files),
                deleted_paths: Arc::clone(&deleted_paths),
                append_failure_mode: Arc::clone(&append_failure_mode),
            })
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let created = provider
            .create(&CreateSandboxRequest::command("windows-small"))
            .await
            .expect("create");
        let sbx_id = &created.data.sandbox_id;

        let mut exec_req = ExecRequest::new(["powershell.exe", "-Command", "read-stdin"]);
        exec_req.stdin = Some(vec![0xAB; TWO_CHUNK_LEN]);

        // 1. Chunk 1 succeeds (`truncate`), chunk 2 fails with HTTP 502 -> partial temp file is deleted.
        let err_502 = provider.exec(sbx_id, &exec_req).await.unwrap_err();
        assert_eq!(err_502.failure_code(), FailureCode::Provider5xx);
        assert!(
            uploaded_files.lock().unwrap().is_empty(),
            "partial .hourglass_stdin_*.tmp must be removed after chunk 2 HTTP 502"
        );
        assert_eq!(deleted_paths.lock().unwrap().len(), 1);
        assert!(deleted_paths.lock().unwrap()[0].starts_with(r"C:\workspace\.hourglass_stdin_"));

        // 2. Chunk 1 succeeds (`truncate`), chunk 2 fails with guest exitCode != 0 -> partial temp file is deleted.
        *append_failure_mode.lock().unwrap() = "nonzero_exit";
        let err_io = provider.exec(sbx_id, &exec_req).await.unwrap_err();
        assert_eq!(err_io.failure_code(), FailureCode::FileIoError);
        assert!(
            uploaded_files.lock().unwrap().is_empty(),
            "partial .hourglass_stdin_*.tmp must be removed after chunk 2 FileIoError"
        );
        assert_eq!(deleted_paths.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn daytona_windows_cold_worker_destroy_recovers_mode_and_resources_before_immediate_404_delete(
    ) {
        use crate::types::MeasurementVantage;

        type SandboxEntry = (String, String, BTreeMap<String, String>);
        let server = MockServer::start().await;
        let create_seq = Arc::new(AtomicUsize::new(0));
        let sandboxes: Arc<Mutex<BTreeMap<String, SandboxEntry>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        struct ColdDelCreate {
            seq: Arc<AtomicUsize>,
            sandboxes: Arc<Mutex<BTreeMap<String, SandboxEntry>>>,
        }
        impl Respond for ColdDelCreate {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let snap = v["snapshot"].as_str().unwrap().to_string();
                let labels: BTreeMap<String, String> =
                    serde_json::from_value(v["labels"].clone()).unwrap();
                let idx = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("dtn_cold_del_{idx}");
                self.sandboxes.lock().unwrap().insert(
                    id.clone(),
                    ("started".to_string(), snap.clone(), labels.clone()),
                );
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": id,
                    "state": "started",
                    "snapshot": snap,
                    "labels": labels
                }))
            }
        }

        struct ColdDelGet(Arc<Mutex<BTreeMap<String, SandboxEntry>>>);
        impl Respond for ColdDelGet {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap_or("");
                let Some((st, snap, labels)) = self.0.lock().unwrap().get(id).cloned() else {
                    return ResponseTemplate::new(404);
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": id,
                    "state": st,
                    "snapshot": snap,
                    "labels": labels
                }))
            }
        }

        struct ColdDelStop(Arc<Mutex<BTreeMap<String, SandboxEntry>>>);
        impl Respond for ColdDelStop {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let parts: Vec<&str> = req.url.path().split('/').collect();
                let id = parts[parts.len() - 2];
                if let Some(entry) = self.0.lock().unwrap().get_mut(id) {
                    entry.0 = "stopped".to_string();
                }
                ResponseTemplate::new(200)
            }
        }

        struct ColdDelImmediateRemove(Arc<Mutex<BTreeMap<String, SandboxEntry>>>);
        impl Respond for ColdDelImmediateRemove {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let id = req.url.path().rsplit('/').next().unwrap_or("");
                // Immediately erase metadata on DELETE so the very first confirmation GET returns 404!
                if self.0.lock().unwrap().remove(id).is_none() {
                    return ResponseTemplate::new(404);
                }
                ResponseTemplate::new(200)
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ColdDelCreate {
                seq: Arc::clone(&create_seq),
                sandboxes: Arc::clone(&sandboxes),
            })
            .mount(&server)
            .await;

        for id in ["dtn_cold_del_1", "dtn_cold_del_2", "dtn_cold_missing"] {
            Mock::given(method("GET"))
                .and(path(format!("/api/sandbox/{id}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(ColdDelGet(Arc::clone(&sandboxes)))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path(format!("/api/sandbox/{id}/stop")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(ColdDelStop(Arc::clone(&sandboxes)))
                .mount(&server)
                .await;
            Mock::given(method("DELETE"))
                .and(path(format!("/api/sandbox/{id}")))
                .and(bearer_token(TEST_DAYTONA_WIN_KEY))
                .respond_with(ColdDelImmediateRemove(Arc::clone(&sandboxes)))
                .mount(&server)
                .await;
        }

        let creator = daytona_windows_for(&server.uri());
        let mut worker_req = CreateSandboxRequest::worker(
            "windows-large",
            vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 30".into(),
            ],
        );
        worker_req.resources = ResourceSpec::new(4.0, 16_384);

        // 1. Active `windows-large` Worker destroyed from a brand-new cold router (`destroy_on`)
        //    whose DELETE immediately removes the sandbox before the first confirmation GET.
        let w1 = creator
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker 1");
        let cold_router_1 = SandboxRouter::builder()
            .provider(Arc::new(daytona_windows_for(&server.uri())) as Arc<dyn SandboxProvider>)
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

        // 2. Drained/stopped `windows-large` Worker destroyed from a cold provider bills 0.0 compute
        //    delta while preserving Worker/OutOfBand + 4 vCPU / 16 GiB and billing teardown disk residency.
        let w2 = creator
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker 2");
        creator
            .drain(&w2.data.sandbox_id)
            .await
            .expect("drain worker 2");
        let cold_provider_2 = daytona_windows_for(&server.uri());
        let del2 = cold_provider_2
            .destroy(&w2.data.sandbox_id)
            .await
            .expect("cold stopped worker destroy");
        assert_eq!(del2.receipt.mode, WorkloadMode::Worker);
        assert_eq!(
            del2.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        assert_eq!(del2.receipt.resources.vcpu, 4.0);
        assert_eq!(del2.receipt.resources.memory_mb, 16_384);
        assert_eq!(del2.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(del2.receipt.resources.memory_gb_seconds, 0.0);
        let del2_disk = del2.receipt.resources.disk_gb_seconds.unwrap();
        assert!(del2_disk > 0.0);
        assert!(
            (del2.receipt.cost.catalog_estimated_cost_usd - del2_disk * 0.000_000_03).abs() < 1e-12
        );

        // 3. Cold destroy on a non-existent sandbox still returns upstream 404 error.
        let cold_missing = daytona_windows_for(&server.uri());
        let missing_err = cold_missing.destroy("dtn_cold_missing").await.unwrap_err();
        assert_eq!(missing_err.upstream_status, Some(404));
    }

    #[tokio::test]
    async fn daytona_windows_failed_lifecycles_report_failure_code_and_unsuccessful_receipt() {
        let canary = DEFAULT_CANARY_SECRET;
        let server = MockServer::start().await;
        let worker_state: Arc<Mutex<(String, Option<String>)>> =
            Arc::new(Mutex::new(("error".to_string(), None)));
        let cmd_state: Arc<Mutex<(String, Option<String>)>> =
            Arc::new(Mutex::new(("error".to_string(), None)));

        struct FailedWorkerGet(Arc<Mutex<(String, Option<String>)>>);
        impl Respond for FailedWorkerGet {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let (st, reason) = self.0.lock().unwrap().clone();
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "dtn_failed_worker",
                    "state": st,
                    "errorReason": reason,
                    "snapshot": "windows-medium",
                    "labels": {
                        HOURGLASS_MODE_LABEL_KEY: "worker"
                    }
                }))
            }
        }

        struct FailedCmdGet(Arc<Mutex<(String, Option<String>)>>);
        impl Respond for FailedCmdGet {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                let (st, reason) = self.0.lock().unwrap().clone();
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": "dtn_failed_cmd",
                    "state": st,
                    "errorReason": reason,
                    "snapshot": "windows-small",
                    "labels": {
                        HOURGLASS_MODE_LABEL_KEY: "command"
                    }
                }))
            }
        }

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_failed_worker"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(FailedWorkerGet(Arc::clone(&worker_state)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_failed_cmd"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(FailedCmdGet(Arc::clone(&cmd_state)))
            .mount(&server)
            .await;

        let provider = Arc::new(daytona_windows_for(&server.uri()));
        let router = SandboxRouter::builder()
            .provider(Arc::clone(&provider) as Arc<dyn SandboxProvider>)
            .build();

        // 1. Worker in generic `"error"` state -> `SandboxState::Failed`, `WorkerEntrypointFailed`,
        //    and unsuccessful receipt on both provider and router surfaces.
        let worker_err_st = router
            .status_on(PROVIDER_ID, "dtn_failed_worker")
            .await
            .expect("status on failed worker");
        assert_eq!(worker_err_st.data.state, SandboxState::Failed);
        assert_eq!(worker_err_st.data.mode, WorkloadMode::Worker);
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

        // 2. Worker with OOM `errorReason` containing canary secret -> `OomKilled`, scrubbed.
        *worker_state.lock().unwrap() = (
            "error".to_string(),
            Some(format!("guest out of memory ({canary})")),
        );
        let worker_oom_st = provider
            .status("dtn_failed_worker")
            .await
            .expect("status on OOM worker");
        assert_no_canary_leak(&worker_oom_st, canary, "Daytona Windows OOM status");
        assert_eq!(worker_oom_st.data.state, SandboxState::Failed);
        assert_eq!(
            worker_oom_st.data.failure_code,
            Some(FailureCode::OomKilled)
        );
        assert!(!worker_oom_st.receipt.outcome.ok);
        assert_eq!(
            worker_oom_st.receipt.outcome.failure_code,
            Some(FailureCode::OomKilled)
        );

        // 3. Command sandbox in `"error"` -> `Provider5xx`, and `"build_failed"` -> `ImagePullFailed`.
        let cmd_err_st = provider
            .status("dtn_failed_cmd")
            .await
            .expect("status on failed command sandbox");
        assert_eq!(cmd_err_st.data.state, SandboxState::Failed);
        assert_eq!(cmd_err_st.data.failure_code, Some(FailureCode::Provider5xx));
        assert!(!cmd_err_st.receipt.outcome.ok);
        assert_eq!(
            cmd_err_st.receipt.outcome.failure_code,
            Some(FailureCode::Provider5xx)
        );

        *cmd_state.lock().unwrap() = ("build_failed".to_string(), None);
        let cmd_pull_st = provider
            .status("dtn_failed_cmd")
            .await
            .expect("status on build_failed command sandbox");
        assert_eq!(cmd_pull_st.data.state, SandboxState::Failed);
        assert_eq!(
            cmd_pull_st.data.failure_code,
            Some(FailureCode::ImagePullFailed)
        );
        assert!(!cmd_pull_st.receipt.outcome.ok);
        assert_eq!(
            cmd_pull_st.receipt.outcome.failure_code,
            Some(FailureCode::ImagePullFailed)
        );
    }

    #[tokio::test]
    async fn daytona_windows_rejects_incomplete_200_process_execute_responses_across_exec_write_and_read(
    ) {
        let server = MockServer::start().await;
        let exec_body: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(json!({})));

        struct IncompleteExecResponder(Arc<Mutex<serde_json::Value>>);
        impl Respond for IncompleteExecResponder {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "dtn_incomplete_exec",
                "state": "started",
                "snapshot": "windows-small",
                "toolboxProxyUrl": format!("{}/toolbox", server.uri())
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_incomplete_exec/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(IncompleteExecResponder(Arc::clone(&exec_body)))
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let mut create_req = CreateSandboxRequest::command("windows-small");
        create_req.capabilities.os_environment = Some(OsEnvironment::Windows);
        let created = provider
            .create(&create_req)
            .await
            .expect("create command sandbox");
        assert_eq!(created.data.sandbox_id, "dtn_incomplete_exec");

        for bogus in [
            json!({}),
            json!({ "error": "upstream toolbox gateway incomplete", "result": "" }),
        ] {
            *exec_body.lock().unwrap() = bogus;

            let exec_err = provider
                .exec(
                    "dtn_incomplete_exec",
                    &ExecRequest::new(["cmd.exe", "/c", "echo ok"]),
                )
                .await
                .expect_err("incomplete 200 exec response must fail closed");
            assert_eq!(exec_err.failure_code(), FailureCode::Provider5xx);
            let exec_rcpt = exec_err.receipt().expect("exec failure receipt");
            assert!(!exec_rcpt.outcome.ok);
            assert_eq!(
                exec_rcpt.outcome.failure_code,
                Some(FailureCode::Provider5xx)
            );
            assert_eq!(
                exec_rcpt.outcome.diagnostic_step,
                Some(DiagnosticStep::Exec)
            );

            let write_err = provider
                .write_file(
                    "dtn_incomplete_exec",
                    &FileWriteRequest {
                        path: "/workspace/out.txt".to_string(),
                        contents: b"hello".to_vec(),
                    },
                )
                .await
                .expect_err("incomplete 200 write_file response must fail closed");
            assert_eq!(write_err.failure_code(), FailureCode::Provider5xx);
            let write_rcpt = write_err.receipt().expect("write_file failure receipt");
            assert!(!write_rcpt.outcome.ok);
            assert_eq!(
                write_rcpt.outcome.failure_code,
                Some(FailureCode::Provider5xx)
            );
            assert_eq!(
                write_rcpt.outcome.diagnostic_step,
                Some(DiagnosticStep::FileIo)
            );

            let read_err = provider
                .read_file("dtn_incomplete_exec", "/workspace/out.txt")
                .await
                .expect_err("incomplete 200 read_file response must fail closed");
            assert_eq!(read_err.failure_code(), FailureCode::Provider5xx);
            let read_rcpt = read_err.receipt().expect("read_file failure receipt");
            assert!(!read_rcpt.outcome.ok);
            assert_eq!(
                read_rcpt.outcome.failure_code,
                Some(FailureCode::Provider5xx)
            );
            assert_eq!(
                read_rcpt.outcome.diagnostic_step,
                Some(DiagnosticStep::FileIo)
            );
        }
    }

    #[tokio::test]
    async fn daytona_windows_enforces_client_deadlines_on_stalled_provision_polls_bodies_and_cleanup(
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stall server");
        let addr = listener.local_addr().unwrap();
        let base_uri = format!("http://{addr}");
        let cleanup_delete_seen = Arc::new(AtomicUsize::new(0));
        let cleanup_seen_bg = Arc::clone(&cleanup_delete_seen);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let cleanup_counter = Arc::clone(&cleanup_seen_bg);
                let uri_for_body = format!("http://{addr}");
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
                                    if first_line.starts_with("POST /api/sandbox ") {
                                        let is_ready = req_body.contains("windows-medium");
                                        let json_str = serde_json::json!({
                                            "id": if is_ready { "dtn_ready_exec" } else { "dtn_stall_01" },
                                            "state": if is_ready { "started" } else { "creating" },
                                            "snapshot": if is_ready { "windows-medium" } else { "windows-small" },
                                            "toolboxProxyUrl": format!("{uri_for_body}/toolbox")
                                        })
                                        .to_string();
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            json_str.len(),
                                            json_str
                                        );
                                        let _ = stream.write_all(resp.as_bytes()).await;
                                    } else if first_line
                                        .starts_with("GET /api/sandbox/dtn_stall_01")
                                    {
                                        // Send 200 OK headers + partial chunk, then stall mid-body!
                                        let _ = stream
                                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n")
                                            .await;
                                        let _ = stream.flush().await;
                                        tokio::time::sleep(Duration::from_secs(5)).await;
                                    } else if first_line
                                        .starts_with("DELETE /api/sandbox/dtn_stall_01")
                                    {
                                        // Best-effort cleanup receives a connection that stalls headers!
                                        cleanup_counter.fetch_add(1, Ordering::SeqCst);
                                        tokio::time::sleep(Duration::from_secs(5)).await;
                                    } else if first_line
                                        .starts_with("POST /toolbox/dtn_ready_exec/process/execute")
                                    {
                                        if req_body.contains("\"timeout\":1") {
                                            // Stalled body when caller requested short timeout (35ms).
                                            let _ = stream
                                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n")
                                                .await;
                                            let _ = stream.flush().await;
                                            tokio::time::sleep(Duration::from_secs(5)).await;
                                        } else {
                                            // Legitimate command running longer (90ms) than control_http_timeout (50ms)!
                                            tokio::time::sleep(Duration::from_millis(90)).await;
                                            let json_str = r#"{"exitCode":0,"result":"long-ok"}"#;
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

        let provider = daytona_windows_for(&base_uri)
            .with_provision_poll_policy(3, Duration::from_millis(5))
            .with_teardown_poll_policy(3, Duration::from_millis(5))
            .with_http_timeouts(
                Duration::from_millis(50),
                Duration::from_millis(160),
                Duration::from_millis(45),
                Duration::from_millis(50),
                Duration::from_millis(30),
            );

        // 1. Stalled mid-body provision poll + stalled-header cleanup DELETE returns timely ProvisionTimeout + failure receipt.
        let t0 = Instant::now();
        let mut stall_req = CreateSandboxRequest::command("windows-small");
        stall_req.capabilities.os_environment = Some(OsEnvironment::Windows);
        let stall_err = provider
            .create(&stall_req)
            .await
            .expect_err("stalled provision poll must time out");
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "create + bounded cleanup took too long: {:?}",
            t0.elapsed()
        );
        assert_eq!(cleanup_delete_seen.load(Ordering::SeqCst), 1);
        assert_eq!(stall_err.failure_code(), FailureCode::ProvisionTimeout);
        let stall_rcpt = stall_err.receipt().expect("provision timeout receipt");
        assert!(!stall_rcpt.outcome.ok);
        assert_eq!(
            stall_rcpt.outcome.failure_code,
            Some(FailureCode::ProvisionTimeout)
        );

        // 2. Legitimate `exec` (90ms) longer than `control_http_timeout` (50ms) succeeds when `timeout_ms = Some(2_000)`!
        let mut ready_req = CreateSandboxRequest::command("windows-medium");
        ready_req.capabilities.os_environment = Some(OsEnvironment::Windows);
        let ready = provider.create(&ready_req).await.expect("create ready VM");
        let mut long_exec = ExecRequest::new(["cmd.exe", "/c", "echo long"]);
        long_exec.timeout_ms = Some(2_000);
        let long_out = provider
            .exec(&ready.data.sandbox_id, &long_exec)
            .await
            .expect("long exec within requested timeout_ms must not be clipped by control timeout");
        assert_eq!(long_out.data.exit_code, 0);
        assert_eq!(long_out.data.stdout, b"long-ok");

        // 3. Stalled mid-body `exec` with `timeout_ms = Some(35)` fails promptly with `ExecTimeout`!
        let t_exec = Instant::now();
        let mut short_exec = ExecRequest::new(["cmd.exe", "/c", "hang"]);
        short_exec.timeout_ms = Some(35);
        let exec_err = provider
            .exec(&ready.data.sandbox_id, &short_exec)
            .await
            .expect_err("stalled exec body must time out");
        assert!(
            t_exec.elapsed() < Duration::from_millis(700),
            "stalled exec took too long: {:?}",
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
    async fn daytona_windows_rounds_exec_timeout_ms_and_ttl_secs_up_on_boundaries() {
        let server = MockServer::start().await;
        let seen_auto_stop: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_timeouts: Arc<Mutex<Vec<Option<u64>>>> = Arc::new(Mutex::new(Vec::new()));

        struct CreateRecord(Arc<Mutex<Vec<u64>>>);
        impl Respond for CreateRecord {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                self.0
                    .lock()
                    .unwrap()
                    .push(v["autoStopInterval"].as_u64().unwrap());
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": "dtn_timeout_bounds_01",
                    "state": "started",
                    "snapshot": "windows-small"
                }))
            }
        }

        struct ExecTimeoutRecord(Arc<Mutex<Vec<Option<u64>>>>);
        impl Respond for ExecTimeoutRecord {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                self.0
                    .lock()
                    .unwrap()
                    .push(v.get("timeout").and_then(|t| t.as_u64()));
                ResponseTemplate::new(200).set_body_json(json!({
                    "exitCode": 0,
                    "result": "ok"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(CreateRecord(Arc::clone(&seen_auto_stop)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/toolbox/dtn_timeout_bounds_01/process/execute"))
            .and(bearer_token(TEST_DAYTONA_WIN_KEY))
            .respond_with(ExecTimeoutRecord(Arc::clone(&seen_timeouts)))
            .mount(&server)
            .await;

        let provider = daytona_windows_for(&server.uri());
        let mut create_req = CreateSandboxRequest::command("windows-small");
        create_req.ttl_secs = 90;
        let created = provider
            .create(&create_req)
            .await
            .expect("create with 90s ttl");
        assert_eq!(*seen_auto_stop.lock().unwrap(), vec![2]);

        for (timeout_ms, expected_upstream_secs) in [
            (Some(1), Some(1)),
            (Some(1_000), Some(1)),
            (Some(1_001), Some(2)),
            (Some(1_999), Some(2)),
            (Some(2_000), Some(2)),
            (None, None),
        ] {
            let mut exec_req = ExecRequest::new(["cmd.exe", "/c", "echo boundary"]);
            exec_req.timeout_ms = timeout_ms;
            provider
                .exec(&created.data.sandbox_id, &exec_req)
                .await
                .expect("exec boundary");
            assert_eq!(
                seen_timeouts.lock().unwrap().last().copied().flatten(),
                expected_upstream_secs,
                "unexpected upstream timeout seconds for timeout_ms={timeout_ms:?}"
            );
        }
        assert_eq!(seen_timeouts.lock().unwrap().len(), 6);
    }
}
