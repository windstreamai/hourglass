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
    #[serde(default)]
    pub gpu_models: Vec<String>,
    #[serde(default)]
    pub max_gpus: u32,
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

    /// Returns `true` if this provider advertises the requested GPU model SKU.
    pub fn supports_gpu_model(&self, model: &str) -> bool {
        if !is_safe_gpu_model_id(model.trim()) {
            return false;
        }
        let wanted = canonicalize_gpu_model(model);
        self.gpu_models
            .iter()
            .any(|candidate| canonicalize_gpu_model(candidate) == wanted)
    }

    /// Evaluates whether this provider's advertised GPU fleet satisfies `gpu`.
    pub fn satisfies_gpu(&self, gpu: &GpuSpec) -> bool {
        self.satisfies_gpu_with_vram_hint(gpu, None)
    }

    /// Evaluates whether this provider satisfies `gpu`, consulting `fallback_vram_gb` when an
    /// advertised custom GPU SKU (or generic local Docker GPU host) is not in the built-in VRAM table.
    pub fn satisfies_gpu_with_vram_hint(
        &self,
        gpu: &GpuSpec,
        fallback_vram_gb: Option<u64>,
    ) -> bool {
        if !gpu.is_valid() || self.max_gpus == 0 || gpu.count > self.max_gpus {
            return false;
        }

        let effective_model_vram = |canonical_model: &str| match (
            known_gpu_model_vram_gb(canonical_model),
            fallback_vram_gb,
        ) {
            (Some(kv), Some(hv)) => Some(kv.min(hv)),
            (Some(kv), None) => Some(kv),
            (None, Some(hv)) => Some(hv),
            (None, None) => None,
        };

        if let Some(ref raw_model) = gpu.model {
            let wanted = canonicalize_gpu_model(raw_model);
            if !self
                .gpu_models
                .iter()
                .any(|m| canonicalize_gpu_model(m) == wanted)
            {
                return false;
            }
            if let Some(req_vram) = gpu.min_vram_gb {
                match effective_model_vram(&wanted) {
                    Some(vram) if vram >= req_vram => {}
                    _ => return false,
                }
            }
            return true;
        }

        if self.gpu_models.is_empty() {
            return match gpu.min_vram_gb {
                Some(req_vram) => fallback_vram_gb.is_some_and(|hv| hv >= req_vram),
                None => true,
            };
        }

        match gpu.min_vram_gb {
            Some(req_vram) => self.gpu_models.iter().any(|m| {
                let canon = canonicalize_gpu_model(m);
                effective_model_vram(&canon).is_some_and(|vram| vram >= req_vram)
            }),
            None => true,
        }
    }

    /// Evaluates whether this provider satisfies `gpu` and also fits within an optional
    /// provider `ceiling` (`max_resources`).
    pub fn satisfies_gpu_within_ceiling(
        &self,
        gpu: &GpuSpec,
        fallback_vram_gb: Option<u64>,
        ceiling: Option<&ResourceSpec>,
    ) -> bool {
        if !self.satisfies_gpu_with_vram_hint(gpu, fallback_vram_gb) {
            return false;
        }
        let Some(ceil) = ceiling else {
            return true;
        };
        if !ceil.vcpu.is_finite() || ceil.vcpu <= 0.0 || ceil.memory_mb == 0 {
            return false;
        }
        if self.gpu_models.is_empty() && gpu.model.is_none() {
            let probe = ResourceSpec {
                vcpu: ceil.vcpu,
                memory_mb: ceil.memory_mb,
                disk_mb: None,
                gpu: Some(GpuSpec {
                    model: None,
                    count: gpu.count,
                    min_vram_gb: gpu.min_vram_gb,
                }),
            };
            return probe.fits_within(ceil);
        }
        self.select_gpu_model_within_ceiling(gpu, fallback_vram_gb, Some(ceil))
            .is_some()
    }

    /// Selects the concrete canonical GPU SKU to allocate for `gpu` (`None` if unsatisfied or if
    /// the provider exposes generic unnamed local GPUs).
    pub fn select_gpu_model(&self, gpu: &GpuSpec) -> Option<String> {
        self.select_gpu_model_within_ceiling(gpu, None, None)
    }

    /// Variant of [`Self::select_gpu_model`] consulting `fallback_vram_gb` for custom/local GPUs.
    pub fn select_gpu_model_with_vram_hint(
        &self,
        gpu: &GpuSpec,
        fallback_vram_gb: Option<u64>,
    ) -> Option<String> {
        self.select_gpu_model_within_ceiling(gpu, fallback_vram_gb, None)
    }

    /// Selects the smallest advertised GPU SKU that satisfies both `gpu` and an optional
    /// provider `ceiling` (`max_resources`).
    pub fn select_gpu_model_within_ceiling(
        &self,
        gpu: &GpuSpec,
        fallback_vram_gb: Option<u64>,
        ceiling: Option<&ResourceSpec>,
    ) -> Option<String> {
        if !self.satisfies_gpu_with_vram_hint(gpu, fallback_vram_gb) {
            return None;
        }

        let fits_ceiling = |candidate_model: Option<&str>| -> bool {
            let Some(ceil) = ceiling else {
                return true;
            };
            if !ceil.vcpu.is_finite() || ceil.vcpu <= 0.0 || ceil.memory_mb == 0 {
                return false;
            }
            let probe = ResourceSpec {
                vcpu: ceil.vcpu,
                memory_mb: ceil.memory_mb,
                disk_mb: None,
                gpu: Some(GpuSpec {
                    model: candidate_model.map(str::to_string),
                    count: gpu.count,
                    min_vram_gb: gpu.min_vram_gb,
                }),
            };
            probe.fits_within(ceil)
        };

        if let Some(ref raw_model) = gpu.model {
            let canon = canonicalize_gpu_model(raw_model);
            return fits_ceiling(Some(&canon)).then_some(canon);
        }
        if self.gpu_models.is_empty() {
            return None;
        }

        let effective_model_vram = |canonical_model: &str| match (
            known_gpu_model_vram_gb(canonical_model),
            fallback_vram_gb,
        ) {
            (Some(kv), Some(hv)) => Some(kv.min(hv)),
            (Some(kv), None) => Some(kv),
            (None, Some(hv)) => Some(hv),
            (None, None) => None,
        };

        let mut best: Option<(u64, usize, String)> = None;
        for (idx, candidate) in self.gpu_models.iter().enumerate() {
            let canon = canonicalize_gpu_model(candidate);
            if !fits_ceiling(Some(&canon)) {
                continue;
            }
            let vram = effective_model_vram(&canon);
            if let Some(req_vram) = gpu.min_vram_gb {
                if !vram.is_some_and(|v| v >= req_vram) {
                    continue;
                }
            }
            let sort_vram = vram.unwrap_or(u64::MAX - 1);
            let replace = match &best {
                None => true,
                Some((best_vram, best_idx, _)) => (sort_vram, idx) < (*best_vram, *best_idx),
            };
            if replace {
                best = Some((sort_vram, idx, canon));
            }
        }
        best.map(|(_, _, model)| model)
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
        if let Some(min_res) = &reqs.min_resources {
            if !min_res.vcpu.is_finite() || min_res.vcpu <= 0.0 || min_res.memory_mb == 0 {
                return false;
            }
            if let Some(ref min_gpu) = min_res.gpu {
                if !min_gpu.is_valid() || self.max_gpus == 0 || min_gpu.count > self.max_gpus {
                    return false;
                }
                if let Some(ref wanted_raw) = min_gpu.model {
                    let wanted = canonicalize_gpu_model(wanted_raw);
                    if !self
                        .gpu_models
                        .iter()
                        .any(|m| canonicalize_gpu_model(m) == wanted)
                    {
                        return false;
                    }
                    if let (Some(req_vram), Some(known_vram)) =
                        (min_gpu.min_vram_gb, known_gpu_model_vram_gb(&wanted))
                    {
                        if known_vram < req_vram {
                            return false;
                        }
                    }
                } else if let Some(req_vram) = min_gpu.min_vram_gb {
                    if !self.gpu_models.is_empty()
                        && self
                            .gpu_models
                            .iter()
                            .all(|m| known_gpu_model_vram_gb(m).is_some_and(|kv| kv < req_vram))
                    {
                        return false;
                    }
                }
            }
        }
        true
    }
}

fn default_gpu_count() -> u32 {
    1
}

/// Returns `true` if `value` is a bounded, safe GPU SKU identifier (`1..=64` ASCII bytes starting
/// with `[A-Za-z0-9]` and containing only `[A-Za-z0-9._-]`).
pub fn is_safe_gpu_model_id(value: &str) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Normalizes common GPU model aliases to Hourglass canonical SKU identifiers.
///
/// Unsafe or malformed strings are returned unchanged so [`GpuSpec::is_valid`] rejects them fail-closed.
pub fn canonicalize_gpu_model(raw: &str) -> String {
    let trimmed = raw.trim();
    if !is_safe_gpu_model_id(trimmed) {
        return raw.to_string();
    }
    let upper = trimmed.to_ascii_uppercase().replace('_', "-");
    match upper.as_str() {
        "T4" | "NVIDIA-T4" | "TESLA-T4" => "T4".to_string(),
        "L4" | "NVIDIA-L4" => "L4".to_string(),
        "A10" | "A10G" | "NVIDIA-A10G" => "A10G".to_string(),
        "RTX3090" | "RTX-3090" | "NVIDIA-RTX-3090" => "RTX-3090".to_string(),
        "RTX4090" | "RTX-4090" | "NVIDIA-RTX-4090" => "RTX-4090".to_string(),
        "V100" | "V100-16GB" | "TESLA-V100-16GB" => "V100-16GB".to_string(),
        "V100-32GB" | "TESLA-V100-32GB" => "V100-32GB".to_string(),
        "A100" | "A100-40GB" | "A100-PCIE-40GB" | "NVIDIA-A100-40GB" => "A100-40GB".to_string(),
        "A40" | "NVIDIA-A40" => "A40".to_string(),
        "L40" | "NVIDIA-L40" => "L40".to_string(),
        "L40S" | "NVIDIA-L40S" => "L40S".to_string(),
        "RTX-6000-ADA" | "RTX6000ADA" => "RTX-6000-ADA".to_string(),
        "A100-80GB" | "A100-SXM4-80GB" | "A100-SXM-80GB" | "NVIDIA-A100-80GB" => {
            "A100-80GB".to_string()
        }
        "H100" | "H100-80GB" | "H100-SXM" | "H100-PCIE" | "NVIDIA-H100" => "H100".to_string(),
        "RTX-PRO-6000" | "RTXPRO6000" | "NVIDIA-RTX-PRO-6000" => "RTX-PRO-6000".to_string(),
        "H200" | "H200-141GB" | "NVIDIA-H200" => "H200".to_string(),
        "MI300X" | "AMD-MI300X" => "MI300X".to_string(),
        "B200" | "B200-192GB" | "NVIDIA-B200" => "B200".to_string(),
        _ => trimmed.to_ascii_uppercase(),
    }
}

/// Returns per-device VRAM in GiB for known datacenter and workstation GPU models.
pub fn known_gpu_model_vram_gb(model: &str) -> Option<u64> {
    if !is_safe_gpu_model_id(model.trim()) {
        return None;
    }
    match canonicalize_gpu_model(model).as_str() {
        "T4" | "V100-16GB" => Some(16),
        "L4" | "A10G" | "RTX-3090" | "RTX-4090" => Some(24),
        "V100-32GB" => Some(32),
        "A100-40GB" => Some(40),
        "A40" | "L40" | "L40S" | "RTX-6000-ADA" => Some(48),
        "A100-80GB" | "H100" => Some(80),
        "RTX-PRO-6000" => Some(96),
        "H200" => Some(141),
        "MI300X" | "B200" => Some(192),
        _ => None,
    }
}

/// Accelerator allocation or floor specification for GPU-capable sandboxes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuSpec {
    /// Canonical GPU SKU identifier (e.g. `"T4"`, `"L4"`, `"A10G"`, `"L40S"`, `"A100-40GB"`,
    /// `"A100-80GB"`, `"H100"`, `"H200"`, `"B200"`). When `None`, any provider GPU meeting
    /// `count` and `min_vram_gb` is eligible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Number of accelerator devices requested (`>= 1`, defaults to `1`).
    #[serde(default = "default_gpu_count")]
    pub count: u32,
    /// Optional per-GPU minimum VRAM floor in GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_vram_gb: Option<u64>,
}

impl Default for GpuSpec {
    fn default() -> Self {
        Self {
            model: None,
            count: 1,
            min_vram_gb: None,
        }
    }
}

impl GpuSpec {
    /// Creates a [`GpuSpec`] requesting `count` devices of `model`.
    pub fn new(model: impl Into<String>, count: u32) -> Self {
        let raw = model.into();
        Self {
            model: Some(canonicalize_gpu_model(&raw)),
            count,
            min_vram_gb: None,
        }
    }

    /// Creates a single-device [`GpuSpec`] (`count = 1`) for `model`.
    pub fn model(model: impl Into<String>) -> Self {
        Self::new(model, 1)
    }

    /// Creates a model-agnostic [`GpuSpec`] requesting `count` devices of any eligible GPU SKU.
    pub const fn any(count: u32) -> Self {
        Self {
            model: None,
            count,
            min_vram_gb: None,
        }
    }

    /// Attaches a per-device minimum VRAM floor in GiB.
    pub const fn with_min_vram_gb(mut self, min_vram_gb: u64) -> Self {
        self.min_vram_gb = Some(min_vram_gb);
        self
    }

    /// Returns `true` if `count >= 1`, `min_vram_gb != Some(0)`, and `model` (if present) is a
    /// safe bounded SKU identifier without whitespace, control bytes, or URL characters.
    pub fn is_valid(&self) -> bool {
        if self.count == 0 {
            return false;
        }
        if self.min_vram_gb == Some(0) {
            return false;
        }
        if let Some(ref model) = self.model {
            let trimmed = model.trim();
            if trimmed != model || !is_safe_gpu_model_id(trimmed) {
                return false;
            }
        }
        true
    }

    /// Returns a copy with `model` normalized via [`canonicalize_gpu_model`].
    pub fn canonicalized(&self) -> Self {
        Self {
            model: self.model.as_deref().map(canonicalize_gpu_model),
            count: self.count,
            min_vram_gb: self.min_vram_gb,
        }
    }
}

/// Bounded unit error returned when a [`CreateSandboxRequest`] carries a malformed or
/// contradictory GPU specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidGpuSpec;

impl fmt::Display for InvalidGpuSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid or contradictory GPU specification")
    }
}

impl std::error::Error for InvalidGpuSpec {}

/// Reconciles `req.resources.gpu` and `req.capabilities.min_resources` GPU floors into a single
/// validated [`GpuSpec`] (`Ok(None)` for CPU-only requests, `Err(InvalidGpuSpec)` for malformed or
/// contradictory GPU specifications).
pub fn resolve_requested_gpu(
    req: &CreateSandboxRequest,
) -> Result<Option<GpuSpec>, InvalidGpuSpec> {
    let res_gpu = req.resources.gpu.as_ref();
    let min_gpu = req
        .capabilities
        .min_resources
        .as_ref()
        .and_then(|m| m.gpu.as_ref());

    let merged = match (res_gpu, min_gpu) {
        (None, None) => return Ok(None),
        (Some(g), None) | (None, Some(g)) => {
            if !g.is_valid() {
                return Err(InvalidGpuSpec);
            }
            g.canonicalized()
        }
        (Some(rg), Some(mg)) => {
            if !rg.is_valid() || !mg.is_valid() {
                return Err(InvalidGpuSpec);
            }
            let rc = rg.canonicalized();
            let mc = mg.canonicalized();
            let model = match (rc.model, mc.model) {
                (Some(a), Some(b)) if a == b => Some(a),
                (Some(_), Some(_)) => return Err(InvalidGpuSpec),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            let min_vram_gb = match (rc.min_vram_gb, mc.min_vram_gb) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            GpuSpec {
                model,
                count: rc.count.max(mc.count),
                min_vram_gb,
            }
        }
    };

    if let (Some(ref model), Some(req_vram)) = (&merged.model, merged.min_vram_gb) {
        if let Some(known_vram) = known_gpu_model_vram_gb(model) {
            if known_vram < req_vram {
                return Err(InvalidGpuSpec);
            }
        }
    }

    Ok(Some(merged))
}

/// Requested or ceiling compute resources for a sandbox instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceSpec {
    pub vcpu: f64,
    pub memory_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<GpuSpec>,
}

impl Default for ResourceSpec {
    fn default() -> Self {
        Self {
            vcpu: 1.0,
            memory_mb: 512,
            disk_mb: None,
            gpu: None,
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
            gpu: None,
        }
    }

    /// Attaches a [`GpuSpec`] accelerator requirement to this [`ResourceSpec`].
    pub fn with_gpu(mut self, gpu: GpuSpec) -> Self {
        self.gpu = Some(gpu);
        self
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
        if let Some(ref req_gpu) = self.gpu {
            if !req_gpu.is_valid() {
                return false;
            }
            if let (Some(ref model), Some(req_vram)) = (&req_gpu.model, req_gpu.min_vram_gb) {
                if let Some(known_vram) = known_gpu_model_vram_gb(model) {
                    if known_vram < req_vram {
                        return false;
                    }
                }
            }
            if let Some(ref max_gpu) = ceiling.gpu {
                if !max_gpu.is_valid() || req_gpu.count > max_gpu.count {
                    return false;
                }
                if let (Some(ref req_model), Some(ref max_model)) = (&req_gpu.model, &max_gpu.model)
                {
                    if canonicalize_gpu_model(req_model) != canonicalize_gpu_model(max_model) {
                        return false;
                    }
                }
                let ceiling_vram = max_gpu
                    .min_vram_gb
                    .or_else(|| max_gpu.model.as_deref().and_then(known_gpu_model_vram_gb));
                if let Some(max_vram) = ceiling_vram {
                    if let Some(req_vram) = req_gpu.min_vram_gb {
                        if req_vram > max_vram {
                            return false;
                        }
                    }
                    if let Some(req_model_vram) =
                        req_gpu.model.as_deref().and_then(known_gpu_model_vram_gb)
                    {
                        if req_model_vram > max_vram {
                            return false;
                        }
                    }
                }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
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
            correlation_id: None,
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
            correlation_id: None,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_seconds: Option<f64>,
}

impl ReceiptResources {
    /// Computes resource-seconds from a [`ResourceSpec`] and active duration in milliseconds.
    pub fn from_spec_and_duration_ms(spec: &ResourceSpec, duration_ms: u64) -> Self {
        Self::from_spec_and_duration_us(spec, duration_ms.saturating_mul(1_000))
    }

    /// Computes resource-seconds from a [`ResourceSpec`] and active duration in microseconds.
    pub fn from_spec_and_duration_us(spec: &ResourceSpec, duration_us: u64) -> Self {
        let secs = (duration_us as f64) / 1_000_000.0;
        let memory_gb = (spec.memory_mb as f64) / 1024.0;
        let disk_gb_seconds = spec.disk_mb.map(|mb| ((mb as f64) / 1024.0) * secs);
        let (gpu_model, gpu_count, gpu_seconds) = match &spec.gpu {
            Some(gpu) if gpu.is_valid() => (
                gpu.model.as_deref().map(canonicalize_gpu_model),
                Some(gpu.count),
                Some((gpu.count as f64) * secs),
            ),
            _ => (None, None, None),
        };
        Self {
            vcpu: spec.vcpu,
            memory_mb: spec.memory_mb,
            vcpu_seconds: spec.vcpu * secs,
            memory_gb_seconds: memory_gb * secs,
            disk_gb_seconds,
            peak_memory_mb: None,
            gpu_model,
            gpu_count,
            gpu_seconds,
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
            gpu_model: None,
            gpu_count: None,
            gpu_seconds: None,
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

/// Detached Ed25519 signature metadata attached to a signed [`Receipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptSignature {
    pub alg: String,
    pub kid: String,
    pub sig: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ReceiptSignature>,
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
            subject_id: None,
            correlation_id: None,
            receipt_sha256: None,
            signature: None,
        }
    }
}

/// Inline response envelope pairing an operation payload with its scrubbed [`Receipt`]
/// and an optional upstream settlement `execution_receipt`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutcomeEnvelope<T> {
    pub data: T,
    pub receipt: Receipt,
    /// Optional Wind Stream Ed25519 BAYG settlement receipt returned by `DELETE /v1/sandboxes/:id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_receipt: Option<serde_json::Value>,
}

impl<T> OutcomeEnvelope<T> {
    /// Pairs operation output `data` with its corresponding [`Receipt`].
    pub fn new(data: T, receipt: Receipt) -> Self {
        Self {
            data,
            receipt,
            execution_receipt: None,
        }
    }

    /// Maps the inner data payload while preserving the attached [`Receipt`] and optional
    /// `execution_receipt`.
    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> OutcomeEnvelope<U> {
        OutcomeEnvelope {
            data: f(self.data),
            receipt: self.receipt,
            execution_receipt: self.execution_receipt,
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
                gpu: Some(GpuSpec::new("H100", 2).with_min_vram_gb(80)),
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
        assert!(!base_res_val.as_object().unwrap().contains_key("gpu_model"));
        assert!(!base_res_val.as_object().unwrap().contains_key("gpu_count"));
        assert!(!base_res_val
            .as_object()
            .unwrap()
            .contains_key("gpu_seconds"));

        let legacy_res: ReceiptResources = serde_json::from_str(
            r#"{"vcpu":1.0,"memory_mb":512,"vcpu_seconds":2.0,"memory_gb_seconds":1.0}"#,
        )
        .expect("deserialize v0.2 ReceiptResources without peak_memory_mb");
        assert_eq!(legacy_res.peak_memory_mb, None);
        assert_eq!(legacy_res.gpu_model, None);
        assert_eq!(legacy_res.gpu_count, None);
        assert_eq!(legacy_res.gpu_seconds, None);

        let with_peak = base_res.with_peak_memory_mb(Some(384));
        let with_peak_val: serde_json::Value = serde_json::to_value(&with_peak).unwrap();
        assert_eq!(with_peak_val["peak_memory_mb"], serde_json::json!(384));

        let gpu_res = ReceiptResources::from_spec_and_duration_ms(
            &ResourceSpec::new(4.0, 16384).with_gpu(GpuSpec::new("h100", 2)),
            2_500,
        );
        assert_eq!(gpu_res.gpu_model.as_deref(), Some("H100"));
        assert_eq!(gpu_res.gpu_count, Some(2));
        assert_eq!(gpu_res.gpu_seconds, Some(5.0));
    }

    #[test]
    fn gpu_spec_capability_selection_and_vram_floor_reconciliation() {
        let modal_caps = CapabilityDescriptor {
            provider_id: "modal".to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::GVisor,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: false,
            command_mode: true,
            worker_mode: true,
            gpu_models: vec![
                "T4".into(),
                "L4".into(),
                "A10G".into(),
                "L40S".into(),
                "A100-40GB".into(),
                "A100-80GB".into(),
                "H100".into(),
                "H200".into(),
                "B200".into(),
            ],
            max_gpus: 8,
        };
        let cpu_caps = CapabilityDescriptor {
            provider_id: "e2b".to_string(),
            gpu_models: Vec::new(),
            max_gpus: 0,
            ..modal_caps.clone()
        };

        assert!(!cpu_caps.satisfies_gpu(&GpuSpec::any(1)));
        assert!(modal_caps.satisfies_gpu(&GpuSpec::model("a100-80gb")));
        assert!(!modal_caps.satisfies_gpu(&GpuSpec::new("H100", 16)));
        assert!(!modal_caps.satisfies_gpu(&GpuSpec::model("T4").with_min_vram_gb(80)));

        // Smallest-VRAM eligible model selection when `model` is omitted:
        assert_eq!(
            modal_caps.select_gpu_model(&GpuSpec::any(1)).as_deref(),
            Some("T4")
        );
        assert_eq!(
            modal_caps
                .select_gpu_model(&GpuSpec::any(1).with_min_vram_gb(40))
                .as_deref(),
            Some("A100-40GB")
        );
        assert_eq!(
            modal_caps
                .select_gpu_model(&GpuSpec::any(2).with_min_vram_gb(80))
                .as_deref(),
            Some("A100-80GB")
        );
        assert_eq!(
            modal_caps
                .select_gpu_model(&GpuSpec::any(1).with_min_vram_gb(150))
                .as_deref(),
            Some("B200")
        );
        assert_eq!(
            modal_caps.select_gpu_model(&GpuSpec::any(1).with_min_vram_gb(256)),
            None
        );

        // Reconcile `req.resources.gpu` + `req.capabilities.min_resources.gpu`:
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        assert_eq!(resolve_requested_gpu(&req), Ok(None));

        req.capabilities.min_resources =
            Some(ResourceSpec::new(4.0, 16_384).with_gpu(GpuSpec::any(2).with_min_vram_gb(80)));
        assert_eq!(
            resolve_requested_gpu(&req),
            Ok(Some(GpuSpec {
                model: None,
                count: 2,
                min_vram_gb: Some(80),
            }))
        );

        req.resources.gpu = Some(GpuSpec::model("T4"));
        assert_eq!(
            resolve_requested_gpu(&req),
            Err(InvalidGpuSpec),
            "T4 (16 GiB) conflicts with 80 GiB min_resources floor"
        );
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
            gpu_models: Vec::new(),
            max_gpus: 0,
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

    #[test]
    fn outcome_envelope_preserves_optional_execution_receipt_through_serde_and_map() {
        let receipt = Receipt::new(
            Some("sbx-dual-1".to_string()),
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Destroy,
            false,
            ReceiptTimings::default(),
            ReceiptResources {
                vcpu: 1.0,
                memory_mb: 512,
                vcpu_seconds: 0.1,
                memory_gb_seconds: 0.05,
                disk_gb_seconds: None,
                peak_memory_mb: None,
                gpu_model: None,
                gpu_count: None,
                gpu_seconds: None,
            },
            ReceiptCost {
                billing_model: BillingModel::Local,
                pricing_catalog_version: "test".to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            ReceiptOutcome::success(),
        );
        let original_receipt_id = receipt.receipt_id.clone();
        let mut envelope = OutcomeEnvelope::new("ok", receipt);
        envelope.execution_receipt = Some(serde_json::json!({
            "receipt_id": "ws-rcpt-1",
            "alg": "Ed25519",
            "sig": "abcd1234",
            "amount_usd": 0.0012
        }));

        let mapped = envelope.map(|label| label.to_uppercase());
        let json = serde_json::to_string(&mapped).expect("serialize dual receipt envelope");
        let parsed: OutcomeEnvelope<String> =
            serde_json::from_str(&json).expect("deserialize dual receipt envelope");
        assert_eq!(parsed.data, "OK");
        assert_eq!(parsed.receipt.receipt_id, original_receipt_id);
        assert_eq!(
            parsed
                .execution_receipt
                .as_ref()
                .and_then(|v| v.get("receipt_id"))
                .and_then(|v| v.as_str()),
            Some("ws-rcpt-1")
        );

        // Plain envelopes without execution_receipt omit the optional field.
        let plain = OutcomeEnvelope::new("ok", parsed.receipt.clone());
        let plain_json = serde_json::to_value(&plain).expect("serialize plain envelope");
        assert!(plain_json.get("execution_receipt").is_none());
    }
}
