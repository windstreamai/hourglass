//! Core domain types, capability descriptors, write-only secret environment maps, and receipts.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;

use chrono::{DateTime, Utc};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::error::{DiagnosticStep, FailureCode};

/// Guest runtime operating environment advertised by a sandbox provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsEnvironment {
    Linux,
    #[serde(alias = "darwin")]
    Macos,
    #[serde(alias = "win32")]
    Windows,
    IsolateRuntime,
}

/// Ordered isolation boundary strength from weakest (`Process`) to strongest (`MicroVm`).
///
/// Variant declaration order defines `PartialOrd` / `Ord` for minimum-tier capability gating.
#[derive(Debug, Clone, Copy, PartialOrd, Ord, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IsolationTier {
    #[serde(rename = "process")]
    Process,
    #[serde(rename = "v8_isolate")]
    V8Isolate,
    #[serde(rename = "container")]
    Container,
    #[serde(rename = "gvisor", alias = "g_visor")]
    GVisor,
    #[serde(rename = "micro_vm", alias = "microvm")]
    MicroVm,
}

/// Outbound network posture modes supported by a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressCapability {
    None,
    Allowlist,
    Full,
}

/// Caller-requested outbound network policy for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EgressPolicy {
    #[default]
    None,
    Allowlist(Vec<String>),
    Full,
}

impl EgressPolicy {
    /// Returns the provider [`EgressCapability`] required to satisfy this policy.
    pub fn required_capability(&self) -> EgressCapability {
        match self {
            Self::None => EgressCapability::None,
            Self::Allowlist(_) => EgressCapability::Allowlist,
            Self::Full => EgressCapability::Full,
        }
    }
}

/// Sandbox execution topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadMode {
    /// Imperative in-path RPC (`create`, `exec`, `write_file`, `read_file`, `status`, `destroy`).
    #[default]
    Command,
    /// Outbound daemon/runner host observed across lifecycle transitions (`spawn_worker`, `drain`, `status`, `destroy`).
    Worker,
}

impl WorkloadMode {
    /// Authoritative telemetry vantage point derived from [`WorkloadMode`]
    /// (`Command => InPath`, `Worker => OutOfBand`).
    pub const fn measurement_vantage(self) -> MeasurementVantage {
        match self {
            Self::Command => MeasurementVantage::InPath,
            Self::Worker => MeasurementVantage::OutOfBand,
        }
    }
}

/// Static or queried capability posture advertised by a [`crate::traits::SandboxProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityDescriptor {
    pub provider_id: String,
    pub os_environment: OsEnvironment,
    pub isolation_tier: IsolationTier,
    pub egress_modes: Vec<EgressCapability>,
    pub secret_proxy_supported: bool,
    pub zero_ambient_credentials: bool,
    pub warm_pool_supported: bool,
    pub snapshot_pause_supported: bool,
    pub command_mode: bool,
    pub worker_mode: bool,
}

impl CapabilityDescriptor {
    /// Returns `true` if this provider supports the requested [`WorkloadMode`].
    pub fn supports_mode(&self, mode: WorkloadMode) -> bool {
        match mode {
            WorkloadMode::Command => self.command_mode,
            WorkloadMode::Worker => self.worker_mode,
        }
    }

    /// Returns `true` if this provider supports the requested [`EgressCapability`].
    pub fn supports_egress(&self, capability: EgressCapability) -> bool {
        self.egress_modes.contains(&capability)
    }

    /// Evaluates whether this descriptor satisfies the requested mode, egress policy, and capability floor.
    pub fn satisfies(
        &self,
        reqs: &CapabilityRequirements,
        mode: WorkloadMode,
        egress: &EgressPolicy,
    ) -> bool {
        if !self.supports_mode(mode) {
            return false;
        }
        if !self.supports_egress(egress.required_capability()) {
            return false;
        }
        if let Some(expected_os) = reqs.os_environment {
            if self.os_environment != expected_os {
                return false;
            }
        }
        if let Some(min_tier) = reqs.min_isolation_tier {
            if self.isolation_tier < min_tier {
                return false;
            }
        }
        if reqs.require_secret_proxy && !self.secret_proxy_supported {
            return false;
        }
        if reqs.require_zero_ambient_credentials && !self.zero_ambient_credentials {
            return false;
        }
        if reqs.require_warm_pool && !self.warm_pool_supported {
            return false;
        }
        if reqs.require_snapshot_pause && !self.snapshot_pause_supported {
            return false;
        }
        true
    }
}

/// Requested or ceiling compute resources for a sandbox instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceSpec {
    pub vcpu: f64,
    pub memory_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mb: Option<u64>,
}

impl Default for ResourceSpec {
    fn default() -> Self {
        Self {
            vcpu: 1.0,
            memory_mb: 512,
            disk_mb: None,
        }
    }
}

impl ResourceSpec {
    /// Creates a resource specification with the given vCPU count and RAM in MiB.
    pub fn new(vcpu: f64, memory_mb: u64) -> Self {
        Self {
            vcpu,
            memory_mb,
            disk_mb: None,
        }
    }

    /// Returns `true` if `self` fits within the given `ceiling` specification.
    pub fn fits_within(&self, ceiling: &ResourceSpec) -> bool {
        if self.vcpu <= 0.0 || !self.vcpu.is_finite() || self.memory_mb == 0 {
            return false;
        }
        if self.vcpu > ceiling.vcpu || self.memory_mb > ceiling.memory_mb {
            return false;
        }
        if let (Some(req_disk), Some(max_disk)) = (self.disk_mb, ceiling.disk_mb) {
            if req_disk > max_disk {
                return false;
            }
        }
        true
    }
}

/// Minimum capability posture required by a caller when creating a sandbox.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CapabilityRequirements {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_environment: Option<OsEnvironment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_isolation_tier: Option<IsolationTier>,
    #[serde(default)]
    pub require_secret_proxy: bool,
    #[serde(default)]
    pub require_zero_ambient_credentials: bool,
    #[serde(default)]
    pub require_warm_pool: bool,
    #[serde(default)]
    pub require_snapshot_pause: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_resources: Option<ResourceSpec>,
}

/// Declarative routing strategy configuration used in `hourglass.toml` and per-request overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoutingStrategySpec {
    Explicit {
        provider: String,
    },
    FallbackChain {
        providers: Vec<String>,
    },
    WeightedSplit {
        weights: BTreeMap<String, u32>,
    },
    /// Cost-minimizing routing seam defined in the v0.1.0 contract.
    ///
    /// Remains unwired in v0.1.0 until production `WeightedSplit` receipts validate
    /// `providers.toml` `catalog_estimated_cost_usd` estimates against `provider_reported_cost_usd`.
    Cheapest,
}

impl Default for RoutingStrategySpec {
    fn default() -> Self {
        Self::Explicit {
            provider: "docker".to_string(),
        }
    }
}

const REDACTED_MARKER: &str = "[REDACTED]";

/// Write-only guest environment variable map.
///
/// `Debug` and `Serialize` unconditionally redact values to `"[REDACTED]"` so guest workload
/// tokens can never leak into logs, status payloads, errors, or receipts. Adapters must call
/// [`SecretEnvMap::expose_for_guest_injection`] explicitly when building guest spawn payloads.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretEnvMap {
    inner: BTreeMap<String, String>,
}

impl SecretEnvMap {
    /// Creates an empty [`SecretEnvMap`].
    pub fn new() -> Self {
        Self {
            inner: BTreeMap::new(),
        }
    }

    /// Builds a [`SecretEnvMap`] from key-value pairs.
    pub fn from_pairs<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            inner: iter
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    /// Inserts or overwrites an environment variable for guest injection.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.inner.insert(key.into(), value.into());
    }

    /// Returns the number of environment variables stored.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if no environment variables are set.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns `true` if `key` is present without exposing its value.
    pub fn contains_key(&self, key: &str) -> bool {
        self.inner.contains_key(key)
    }

    /// Iterates over environment variable names without exposing values.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.inner.keys().map(String::as_str)
    }

    /// Explicitly exposes raw `(key, value)` pairs solely for guest container/VM injection.
    ///
    /// Never log, return, or attach the returned map to status or error structures.
    pub fn expose_for_guest_injection(&self) -> &BTreeMap<String, String> {
        &self.inner
    }
}

impl fmt::Debug for SecretEnvMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for key in self.inner.keys() {
            map.entry(key, &REDACTED_MARKER);
        }
        map.finish()
    }
}

impl Serialize for SecretEnvMap {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.inner.len()))?;
        for key in self.inner.keys() {
            map.serialize_entry(key, REDACTED_MARKER)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for SecretEnvMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let inner = BTreeMap::<String, String>::deserialize(deserializer)?;
        Ok(Self { inner })
    }
}

impl From<BTreeMap<String, String>> for SecretEnvMap {
    fn from(inner: BTreeMap<String, String>) -> Self {
        Self { inner }
    }
}

impl From<HashMap<String, String>> for SecretEnvMap {
    fn from(map: HashMap<String, String>) -> Self {
        Self {
            inner: map.into_iter().collect(),
        }
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for SecretEnvMap {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Self::from_pairs(iter)
    }
}

fn default_ttl_secs() -> u64 {
    300
}

/// Request payload for provisioning a `Command` or `Worker` sandbox.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateSandboxRequest {
    #[serde(default)]
    pub mode: WorkloadMode,
    pub image: String,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub env: SecretEnvMap,
    #[serde(default)]
    pub egress: EgressPolicy,
    #[serde(default)]
    pub resources: ResourceSpec,
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_grace_secs: Option<u64>,
    #[serde(default)]
    pub capabilities: CapabilityRequirements,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<RoutingStrategySpec>,
}

impl CreateSandboxRequest {
    /// Convenience constructor for a default `Command`-mode sandbox request.
    pub fn command(image: impl Into<String>) -> Self {
        Self {
            mode: WorkloadMode::Command,
            image: image.into(),
            entrypoint: Vec::new(),
            env: SecretEnvMap::new(),
            egress: EgressPolicy::None,
            resources: ResourceSpec::default(),
            ttl_secs: default_ttl_secs(),
            drain_grace_secs: None,
            capabilities: CapabilityRequirements::default(),
            strategy: None,
        }
    }

    /// Convenience constructor for a `Worker`-mode sandbox request with a long-lived entrypoint.
    pub fn worker(image: impl Into<String>, entrypoint: Vec<String>) -> Self {
        Self {
            mode: WorkloadMode::Worker,
            image: image.into(),
            entrypoint,
            env: SecretEnvMap::new(),
            egress: EgressPolicy::None,
            resources: ResourceSpec::default(),
            ttl_secs: default_ttl_secs(),
            drain_grace_secs: Some(15),
            capabilities: CapabilityRequirements::default(),
            strategy: None,
        }
    }

    /// Generates a new canonical `sbx_<uuid>` sandbox identifier.
    pub fn new_sandbox_id() -> String {
        format!("sbx_{}", Uuid::now_v7().simple())
    }
}

/// Handle returned when a sandbox is provisioned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxHandle {
    pub sandbox_id: String,
    pub provider_id: String,
    pub mode: WorkloadMode,
    pub state: SandboxState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_instance_id: Option<String>,
}

/// Imperative command execution request in `Command` mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: SecretEnvMap,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<Vec<u8>>,
}

impl ExecRequest {
    /// Creates an [`ExecRequest`] from an argument vector.
    pub fn new<I, S>(argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            argv: argv.into_iter().map(Into::into).collect(),
            cwd: None,
            env: SecretEnvMap::new(),
            timeout_ms: None,
            stdin: None,
        }
    }
}

/// Completed output of an imperative `exec` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ExecOutput {
    /// Decodes `stdout` as UTF-8 lossily for display or assertion helpers.
    pub fn stdout_utf8_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.stdout)
    }

    /// Decodes `stderr` as UTF-8 lossily for display or assertion helpers.
    pub fn stderr_utf8_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.stderr)
    }
}

/// Streaming event emitted during incremental `exec` execution (SSE / stream consumers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ExecStreamEvent {
    Stdout { data: Vec<u8> },
    Stderr { data: Vec<u8> },
    Exit { exit_code: i32 },
}

/// Request to write binary-safe contents to a path inside a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteRequest {
    pub path: String,
    pub contents: Vec<u8>,
}

/// Binary-safe contents read from a path inside a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadResponse {
    pub path: String,
    pub contents: Vec<u8>,
}

/// Lifecycle state of a sandbox instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Pending,
    Running,
    Draining,
    Stopped,
    Failed,
}

/// Observed status snapshot of a sandbox without exposing guest `env` or raw upstream errors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxStatus {
    pub sandbox_id: String,
    pub provider_id: String,
    pub mode: WorkloadMode,
    pub state: SandboxState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<FailureCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_memory_mb: Option<u64>,
}

/// Telemetry observation vantage point.
///
/// `InPath` latencies and `OutOfBand` lifecycle durations must never be aggregated without filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementVantage {
    InPath,
    OutOfBand,
}

/// Bounded operation label recorded on a [`Receipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxOperation {
    Create,
    SpawnWorker,
    Exec,
    WriteFile,
    ReadFile,
    Status,
    Drain,
    Destroy,
    RouteGate,
}

/// Per-stage latency measurements in milliseconds for an operation or lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReceiptTimings {
    pub provision_ms: Option<u64>,
    pub exec_ms: Option<u64>,
    pub file_io_ms: Option<u64>,
    pub active_duration_ms: Option<u64>,
    pub drain_ms: Option<u64>,
    pub teardown_ms: Option<u64>,
}

/// Resource allocation and metered resource-seconds recorded on a [`Receipt`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReceiptResources {
    pub vcpu: f64,
    pub memory_mb: u64,
    pub vcpu_seconds: f64,
    pub memory_gb_seconds: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gb_seconds: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_memory_mb: Option<u64>,
}

impl ReceiptResources {
    /// Computes resource-seconds from a [`ResourceSpec`] and active duration in milliseconds.
    pub fn from_spec_and_duration_ms(spec: &ResourceSpec, duration_ms: u64) -> Self {
        let secs = (duration_ms as f64) / 1000.0;
        let memory_gb = (spec.memory_mb as f64) / 1024.0;
        let disk_gb_seconds = spec.disk_mb.map(|mb| ((mb as f64) / 1024.0) * secs);
        Self {
            vcpu: spec.vcpu,
            memory_mb: spec.memory_mb,
            vcpu_seconds: spec.vcpu * secs,
            memory_gb_seconds: memory_gb * secs,
            disk_gb_seconds,
            peak_memory_mb: None,
        }
    }

    /// Attaches an optional observed peak resident/cgroup memory high-water mark in MiB.
    pub fn with_peak_memory_mb(mut self, peak_memory_mb: Option<u64>) -> Self {
        self.peak_memory_mb = peak_memory_mb;
        self
    }
}

impl Default for ReceiptResources {
    fn default() -> Self {
        Self {
            vcpu: 1.0,
            memory_mb: 512,
            vcpu_seconds: 0.0,
            memory_gb_seconds: 0.0,
            disk_gb_seconds: None,
            peak_memory_mb: None,
        }
    }
}

/// Provider cost accounting model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingModel {
    Local,
    Uptime,
    ActiveCpu,
}

/// Dual cost accounting fields separating catalog estimates from provider-reported billing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReceiptCost {
    pub billing_model: BillingModel,
    pub pricing_catalog_version: String,
    pub catalog_estimated_cost_usd: f64,
    pub provider_reported_cost_usd: Option<f64>,
}

/// Scrubbed outcome recorded on a [`Receipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptOutcome {
    pub ok: bool,
    pub failure_code: Option<FailureCode>,
    pub diagnostic_step: Option<DiagnosticStep>,
}

impl ReceiptOutcome {
    /// Successful operation outcome (`ok = true`, no failure code or diagnostic step).
    pub const fn success() -> Self {
        Self {
            ok: true,
            failure_code: None,
            diagnostic_step: None,
        }
    }

    /// Failed operation outcome bounded strictly to closed enums.
    pub const fn failure(code: FailureCode, step: DiagnosticStep) -> Self {
        Self {
            ok: false,
            failure_code: Some(code),
            diagnostic_step: Some(step),
        }
    }
}

/// Standardized, scrubbed cost, latency, and reliability receipt for a sandbox operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub receipt_id: String,
    pub sandbox_id: Option<String>,
    pub provider: String,
    pub mode: WorkloadMode,
    pub operation: SandboxOperation,
    pub measurement_vantage: MeasurementVantage,
    pub cold_start: bool,
    pub timings: ReceiptTimings,
    pub resources: ReceiptResources,
    pub cost: ReceiptCost,
    pub outcome: ReceiptOutcome,
    #[serde(default = "Utc::now")]
    pub timestamp: DateTime<Utc>,
}

impl Receipt {
    /// Generates a new canonical `rcpt_<uuid>` receipt identifier.
    pub fn new_receipt_id() -> String {
        format!("rcpt_{}", Uuid::now_v7().simple())
    }

    /// Authoritative [`Receipt`] constructor that derives `measurement_vantage` strictly from
    /// `mode.measurement_vantage()` (`Command => InPath`, `Worker => OutOfBand`) so `Worker`
    /// adapters can never stamp `InPath`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sandbox_id: Option<String>,
        provider: impl Into<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        timings: ReceiptTimings,
        resources: ReceiptResources,
        cost: ReceiptCost,
        outcome: ReceiptOutcome,
    ) -> Self {
        Self {
            receipt_id: Self::new_receipt_id(),
            sandbox_id,
            provider: provider.into(),
            mode,
            operation,
            measurement_vantage: mode.measurement_vantage(),
            cold_start,
            timings,
            resources,
            cost,
            outcome,
            timestamp: Utc::now(),
        }
    }
}

/// Inline response envelope pairing an operation payload with its scrubbed [`Receipt`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutcomeEnvelope<T> {
    pub data: T,
    pub receipt: Receipt,
}

impl<T> OutcomeEnvelope<T> {
    /// Pairs operation output `data` with its corresponding [`Receipt`].
    pub fn new(data: T, receipt: Receipt) -> Self {
        Self { data, receipt }
    }

    /// Maps the inner data payload while preserving the attached [`Receipt`].
    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> OutcomeEnvelope<U> {
        OutcomeEnvelope {
            data: f(self.data),
            receipt: self.receipt,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolation_tier_total_ordering_matches_security_posture() {
        assert!(IsolationTier::Process < IsolationTier::V8Isolate);
        assert!(IsolationTier::V8Isolate < IsolationTier::Container);
        assert!(IsolationTier::Container < IsolationTier::GVisor);
        assert!(IsolationTier::GVisor < IsolationTier::MicroVm);
    }

    #[test]
    fn secret_env_map_redacts_debug_and_serialize_while_preserving_guest_injection() {
        let canary = "hg_canary_secret_9f8e7d";
        let mut env = SecretEnvMap::new();
        env.insert("WORKER_API_KEY", canary);

        let debug_repr = format!("{env:?}");
        assert!(!debug_repr.contains(canary));
        assert!(debug_repr.contains("[REDACTED]"));

        let json_repr = serde_json::to_string(&env).expect("serialize SecretEnvMap");
        assert!(!json_repr.contains(canary));
        assert_eq!(json_repr, r#"{"WORKER_API_KEY":"[REDACTED]"}"#);

        // Deserialization accepts caller secrets, then immediately redacts on re-serialization.
        let parsed: SecretEnvMap =
            serde_json::from_str(&format!(r#"{{"TOKEN":"{canary}"}}"#)).expect("deserialize env");
        assert!(!format!("{parsed:?}").contains(canary));
        assert!(!serde_json::to_string(&parsed).unwrap().contains(canary));
        assert_eq!(
            parsed
                .expose_for_guest_injection()
                .get("TOKEN")
                .map(String::as_str),
            Some(canary)
        );
    }

    #[test]
    fn sandbox_status_and_receipt_resources_additive_json_backward_compatibility() {
        let minimal_status = SandboxStatus {
            sandbox_id: "sbx_01".to_string(),
            provider_id: "docker".to_string(),
            mode: WorkloadMode::Command,
            state: SandboxState::Running,
            exit_code: None,
            active_duration_ms: None,
            failure_code: None,
            resources: None,
            peak_memory_mb: None,
        };
        let status_json: serde_json::Value =
            serde_json::to_value(&minimal_status).expect("serialize minimal SandboxStatus");
        let status_obj = status_json.as_object().unwrap();
        assert!(!status_obj.contains_key("resources"));
        assert!(!status_obj.contains_key("peak_memory_mb"));

        let legacy_status: SandboxStatus = serde_json::from_str(
            r#"{"sandbox_id":"sbx_legacy","provider_id":"fly","mode":"worker","state":"failed","failure_code":"oom_killed"}"#,
        )
        .expect("deserialize v0.2 SandboxStatus without additive fields");
        assert_eq!(legacy_status.failure_code, Some(FailureCode::OomKilled));
        assert_eq!(legacy_status.resources, None);
        assert_eq!(legacy_status.peak_memory_mb, None);

        let populated_status = SandboxStatus {
            resources: Some(ResourceSpec {
                vcpu: 2.5,
                memory_mb: 2048,
                disk_mb: Some(10240),
            }),
            peak_memory_mb: Some(412),
            ..minimal_status
        };
        let roundtrip: SandboxStatus =
            serde_json::from_str(&serde_json::to_string(&populated_status).unwrap()).unwrap();
        assert_eq!(roundtrip, populated_status);

        let base_res =
            ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(2.0, 1024), 5_000);
        let base_res_val: serde_json::Value = serde_json::to_value(&base_res).unwrap();
        assert!(!base_res_val
            .as_object()
            .unwrap()
            .contains_key("peak_memory_mb"));

        let legacy_res: ReceiptResources = serde_json::from_str(
            r#"{"vcpu":1.0,"memory_mb":512,"vcpu_seconds":2.0,"memory_gb_seconds":1.0}"#,
        )
        .expect("deserialize v0.2 ReceiptResources without peak_memory_mb");
        assert_eq!(legacy_res.peak_memory_mb, None);

        let with_peak = base_res.with_peak_memory_mb(Some(384));
        let with_peak_val: serde_json::Value = serde_json::to_value(&with_peak).unwrap();
        assert_eq!(with_peak_val["peak_memory_mb"], serde_json::json!(384));
    }

    #[test]
    fn os_environment_windows_and_win32_alias_roundtrip_across_json_toml_and_capability_gate() {
        assert_eq!(
            serde_json::to_string(&OsEnvironment::Windows).unwrap(),
            "\"windows\""
        );
        let from_windows: OsEnvironment = serde_json::from_str("\"windows\"").unwrap();
        assert_eq!(from_windows, OsEnvironment::Windows);
        let from_win32: OsEnvironment = serde_json::from_str("\"win32\"").unwrap();
        assert_eq!(from_win32, OsEnvironment::Windows);

        let reqs = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Windows),
            ..CapabilityRequirements::default()
        };
        let toml_text = toml::to_string(&reqs).expect("serialize CapabilityRequirements to TOML");
        assert!(toml_text.contains("os_environment = \"windows\""));
        let parsed_toml: CapabilityRequirements =
            toml::from_str(&toml_text).expect("deserialize windows TOML");
        assert_eq!(parsed_toml.os_environment, Some(OsEnvironment::Windows));

        let alias_toml: CapabilityRequirements =
            toml::from_str("os_environment = \"win32\"\n").expect("deserialize win32 alias TOML");
        assert_eq!(alias_toml.os_environment, Some(OsEnvironment::Windows));

        let win_caps = CapabilityDescriptor {
            provider_id: "namespace_windows".to_string(),
            os_environment: OsEnvironment::Windows,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: true,
        };
        let linux_caps = CapabilityDescriptor {
            provider_id: "docker".to_string(),
            os_environment: OsEnvironment::Linux,
            ..win_caps.clone()
        };

        // Unspecified `os_environment: None` continues to match any OS unless specified.
        assert!(win_caps.satisfies(
            &CapabilityRequirements::default(),
            WorkloadMode::Command,
            &EgressPolicy::None
        ));
        assert!(win_caps.satisfies(&reqs, WorkloadMode::Command, &EgressPolicy::None));
        assert!(!linux_caps.satisfies(&reqs, WorkloadMode::Command, &EgressPolicy::None));
    }
}
