//! Configuration loaders and validation for `hourglass.toml` and `providers.toml`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{ConfigErrorKind, HourglassError};
use crate::types::{
    canonicalize_gpu_model, is_safe_gpu_model_id, BillingModel, ReceiptCost, ReceiptResources,
    RoutingStrategySpec,
};

/// Default bundled provider pricing catalog version.
pub const DEFAULT_PRICING_CATALOG_VERSION: &str = "2026.12.4";

const BUILTIN_PROVIDERS_TOML: &str = include_str!("../../../providers.toml");

fn default_bind_addr() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_ledger_path() -> PathBuf {
    PathBuf::from(".hourglass/receipts.db")
}

fn default_true() -> bool {
    true
}

fn default_receipt_signing_key_env() -> String {
    crate::signing::DEFAULT_RECEIPT_SIGNING_KEY_ENV.to_string()
}

fn default_receipt_key_id() -> String {
    crate::signing::DEFAULT_RECEIPT_KEY_ID.to_string()
}

/// Top-level `hourglass.toml` runtime configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourglassConfig {
    #[serde(default)]
    pub default_strategy: RoutingStrategySpec,
    /// Must be `false` in v0.1.0; per-request BYOK header passthrough is deferred to v0.1.1.
    #[serde(default)]
    pub allow_byok: bool,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub providers: ProvidersConfig,
}

impl HourglassConfig {
    /// Parses and validates an `hourglass.toml` configuration string.
    pub fn from_toml_str(raw: &str) -> Result<Self, HourglassError> {
        let cfg: Self = toml::from_str(raw).map_err(|err| {
            let (line, column) = err
                .span()
                .map(|span| line_col_from_offset(raw, span.start))
                .unwrap_or((None, None));
            HourglassError::config(ConfigErrorKind::InvalidTomlSyntax { line, column })
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads and validates an `hourglass.toml` file from disk.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, HourglassError> {
        let raw = std::fs::read_to_string(path.as_ref())
            .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?;
        Self::from_toml_str(&raw)
    }

    /// Enforces v0.1.0 security and routing invariants (`allow_byok == false`, non-empty strategies).
    pub fn validate(&self) -> Result<(), HourglassError> {
        if self.allow_byok {
            return Err(HourglassError::config(
                ConfigErrorKind::ByokUnsupportedInV0_1,
            ));
        }
        match &self.default_strategy {
            RoutingStrategySpec::Explicit { provider } if provider.trim().is_empty() => {
                return Err(HourglassError::config(
                    ConfigErrorKind::InvalidStrategyConfig {
                        detail: "explicit provider must not be empty",
                    },
                ));
            }
            RoutingStrategySpec::FallbackChain { providers } if providers.is_empty() => {
                return Err(HourglassError::config(
                    ConfigErrorKind::InvalidStrategyConfig {
                        detail: "fallback_chain providers list must not be empty",
                    },
                ));
            }
            RoutingStrategySpec::WeightedSplit { weights }
                if weights.is_empty() || weights.values().copied().sum::<u32>() == 0 =>
            {
                return Err(HourglassError::config(
                    ConfigErrorKind::InvalidStrategyConfig {
                        detail: "weighted_split must contain positive total weight",
                    },
                ));
            }
            _ => {}
        }

        let docker_cfg = &self.providers.docker;
        if docker_cfg.max_gpus == Some(0) {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidProviderConfig {
                    provider_id: "docker",
                    detail: "max_gpus must be >= 1 when specified",
                },
            ));
        }
        if docker_cfg.gpu_vram_gb == Some(0) {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidProviderConfig {
                    provider_id: "docker",
                    detail: "gpu_vram_gb must be >= 1 when specified",
                },
            ));
        }
        let mut distinct_docker_skus: Vec<String> = Vec::new();
        for raw_sku in &docker_cfg.gpu_models {
            let trimmed = raw_sku.trim();
            if trimmed != raw_sku || !is_safe_gpu_model_id(trimmed) {
                return Err(HourglassError::config(
                    ConfigErrorKind::InvalidProviderConfig {
                        provider_id: "docker",
                        detail: "gpu_models entries must be valid canonical SKU identifiers",
                    },
                ));
            }
            let canon = canonicalize_gpu_model(trimmed);
            if !distinct_docker_skus.contains(&canon) {
                distinct_docker_skus.push(canon);
            }
        }
        if distinct_docker_skus.len() > 1 {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidProviderConfig {
                    provider_id: "docker",
                    detail: "docker gpu_models must advertise a homogeneous single-SKU pool",
                },
            ));
        }
        if docker_cfg.enable_gpu {
            if let (Some(sku), Some(vram_hint)) =
                (distinct_docker_skus.first(), docker_cfg.gpu_vram_gb)
            {
                if let Some(known_vram) = crate::types::known_gpu_model_vram_gb(sku) {
                    if vram_hint > known_vram {
                        return Err(HourglassError::config(
                            ConfigErrorKind::InvalidProviderConfig {
                                provider_id: "docker",
                                detail: "docker gpu_vram_gb exceeds advertised SKU VRAM",
                            },
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    /// Checks whether a given provider ID is enabled in `[providers]`.
    pub fn is_provider_enabled(&self, provider_id: &str) -> bool {
        match provider_id {
            "docker" => self.providers.docker.enabled,
            "fly" => self.providers.fly.enabled,
            "e2b" => self.providers.e2b.enabled,
            "cloudflare" => self.providers.cloudflare.enabled,
            "modal" => self.providers.modal.enabled,
            "modal_windows" => self.providers.modal_windows.enabled,
            "daytona" => self.providers.daytona.enabled,
            "blaxel" => self.providers.blaxel.enabled,
            "tensorlake" => self.providers.tensorlake.enabled,
            "boat" => self.providers.boat.enabled,
            "namespace" => self.providers.namespace.enabled,
            "smolmachines" => self.providers.smolmachines.enabled,
            "namespace_windows" => self.providers.namespace_windows.enabled,
            "daytona_windows" => self.providers.daytona_windows.enabled,
            other => self
                .providers
                .extra
                .get(other)
                .map(|cfg| cfg.enabled)
                .unwrap_or(false),
        }
    }
}

/// HTTP gateway `[server]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind_addr(),
        }
    }
}

/// Configured `ReceiptSink` backend type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TelemetrySinkKind {
    #[default]
    LocalLedger,
    StdoutJsonl,
    Otel,
    Http,
}

/// `[telemetry]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub sink: TelemetrySinkKind,
    #[serde(default = "default_ledger_path")]
    pub ledger_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jsonl_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_endpoint: Option<String>,
    #[serde(default = "default_receipt_signing_key_env")]
    pub receipt_signing_key_env: String,
    #[serde(default = "default_receipt_key_id")]
    pub receipt_key_id: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            sink: TelemetrySinkKind::LocalLedger,
            ledger_path: default_ledger_path(),
            jsonl_path: None,
            http_endpoint: None,
            receipt_signing_key_env: default_receipt_signing_key_env(),
            receipt_key_id: default_receipt_key_id(),
        }
    }
}

/// `[providers]` configuration table in `hourglass.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProvidersConfig {
    #[serde(default)]
    pub docker: DockerProviderConfig,
    #[serde(default)]
    pub fly: FlyProviderConfig,
    #[serde(default)]
    pub e2b: E2bProviderConfig,
    #[serde(default)]
    pub cloudflare: CloudflareProviderConfig,
    #[serde(default)]
    pub modal: ModalProviderConfig,
    #[serde(default)]
    pub modal_windows: ModalProviderConfig,
    #[serde(default)]
    pub daytona: DaytonaProviderConfig,
    #[serde(default)]
    pub blaxel: BlaxelProviderConfig,
    #[serde(default)]
    pub tensorlake: TensorlakeProviderConfig,
    #[serde(default)]
    pub boat: BoatProviderConfig,
    #[serde(default)]
    pub namespace: NamespaceProviderConfig,
    #[serde(default)]
    pub smolmachines: SmolMachinesProviderConfig,
    #[serde(default)]
    pub namespace_windows: NamespaceWindowsProviderConfig,
    #[serde(default)]
    pub daytona_windows: DaytonaWindowsProviderConfig,
    #[serde(flatten)]
    pub extra: BTreeMap<String, GenericProviderConfig>,
}

/// `[providers.docker]` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerProviderConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Opt-in local NVIDIA GPU passthrough (`docker run --gpus ...`).
    /// Defaults to `false` so macOS and CPU-only hosts fail over cleanly to cloud GPU providers.
    #[serde(default)]
    pub enable_gpu: bool,
    /// Optional GPU model SKUs advertised by this Docker host when `enable_gpu = true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpu_models: Vec<String>,
    /// Optional maximum GPU count exposed by this Docker host when `enable_gpu = true` (defaults to `1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_gpus: Option<u32>,
    /// Optional per-GPU VRAM ceiling in GiB on this Docker host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_vram_gb: Option<u64>,
}

impl Default for DockerProviderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            enable_gpu: false,
            gpu_models: Vec::new(),
            max_gpus: None,
            gpu_vram_gb: None,
        }
    }
}

/// `[providers.fly]` settings (API token resolved via `FLY_API_TOKEN`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FlyProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    /// Opt-in Fly GPU Machine provisioning (`guest.gpus` + `guest.gpu_kind`).
    /// Defaults to `false` because public Fly GPU infrastructure was retired on July 31, 2026.
    #[serde(default)]
    pub enable_gpu: bool,
}

/// `[providers.e2b]` settings (API key resolved via `E2B_API_KEY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct E2bProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_template: Option<String>,
}

/// `[providers.cloudflare]` settings (URL & key resolved via `CLOUDFLARE_SANDBOX_URL` / `CLOUDFLARE_SANDBOX_API_KEY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CloudflareProviderConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// Modal Linux and Windows bridge settings (bridge URL resolved via `MODAL_SANDBOX_URL` or `sandbox_url`; key via `MODAL_SANDBOX_API_KEY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ModalProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
}

/// `[providers.daytona]` settings (API key resolved via `DAYTONA_API_KEY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DaytonaProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolbox_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// `[providers.blaxel]` settings (API key resolved via `BLAXEL_API_KEY`, workspace via `BLAXEL_WORKSPACE` or `workspace`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BlaxelProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// `[providers.tensorlake]` settings (API key resolved via `TENSORLAKE_API_KEY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TensorlakeProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_domain: Option<String>,
}

/// `[providers.boat]` settings (API key resolved via `BOAT_API_KEY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BoatProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_type: Option<String>,
}

/// `[providers.namespace]` settings (token resolved via `NAMESPACE_API_TOKEN`, Apple Silicon macOS cloud VMs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NamespaceProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_arch: Option<String>,
}

/// `[providers.smolmachines]` settings (token resolved via `SMOL_CLOUD_TOKEN`, optional URL override via `SMOL_CLOUD_URL` or `api_base_url`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SmolMachinesProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
}

/// `[providers.namespace_windows]` settings (token resolved via `NAMESPACE_API_TOKEN`, cloud Windows VMs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NamespaceWindowsProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_arch: Option<String>,
}

/// `[providers.daytona_windows]` settings (API key resolved via `DAYTONA_API_KEY`, cloud Windows VMs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DaytonaWindowsProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolbox_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_snapshot: Option<String>,
}

/// Extensible provider entry for custom/future adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GenericProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
}

/// Per-provider rate card entry inside `providers.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderRateCard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub billing_model: BillingModel,
    pub vcpu_per_second_usd: f64,
    pub memory_gb_per_second_usd: f64,
    #[serde(default)]
    pub disk_gb_per_second_usd: f64,
    #[serde(default)]
    pub gpu_per_second_usd: f64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub gpu_rates: BTreeMap<String, f64>,
    #[serde(default)]
    pub base_invocation_usd: f64,
}

impl ProviderRateCard {
    /// Resolves the per-GPU-second USD rate for `model`, checking `gpu_rates` (canonicalized) and
    /// falling back to `gpu_per_second_usd`.
    pub fn gpu_rate_for_model(&self, model: Option<&str>) -> f64 {
        if let Some(raw_model) = model {
            let trimmed = raw_model.trim();
            if is_safe_gpu_model_id(trimmed) {
                let canon = canonicalize_gpu_model(trimmed);
                if let Some(&rate) = self.gpu_rates.get(&canon) {
                    return rate;
                }
                for (key, &rate) in &self.gpu_rates {
                    if canonicalize_gpu_model(key) == canon {
                        return rate;
                    }
                }
            }
        }
        self.gpu_per_second_usd
    }

    /// Validates that all rate coefficients are finite and non-negative.
    pub fn validate(&self, provider_id: &str) -> Result<(), HourglassError> {
        let rates = [
            self.vcpu_per_second_usd,
            self.memory_gb_per_second_usd,
            self.disk_gb_per_second_usd,
            self.gpu_per_second_usd,
            self.base_invocation_usd,
        ];
        if rates.iter().any(|r| !r.is_finite() || *r < 0.0) {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidCatalogRate {
                    provider_id: provider_id.to_string(),
                },
            ));
        }
        for (sku, &rate) in &self.gpu_rates {
            let trimmed = sku.trim();
            if trimmed != sku || !is_safe_gpu_model_id(trimmed) || !rate.is_finite() || rate < 0.0 {
                return Err(HourglassError::config(
                    ConfigErrorKind::InvalidCatalogRate {
                        provider_id: provider_id.to_string(),
                    },
                ));
            }
        }
        if self.billing_model == BillingModel::Local
            && (rates.iter().any(|r| *r > 0.0) || self.gpu_rates.values().any(|r| *r > 0.0))
        {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidCatalogRate {
                    provider_id: provider_id.to_string(),
                },
            ));
        }
        Ok(())
    }

    /// Estimates USD cost for metered resource-seconds under this rate card.
    pub fn estimate_cost_usd(&self, resources: &ReceiptResources) -> f64 {
        if self.billing_model == BillingModel::Local {
            return 0.0;
        }
        let disk_cost = resources.disk_gb_seconds.unwrap_or(0.0) * self.disk_gb_per_second_usd;
        let gpu_cost = resources.gpu_seconds.unwrap_or(0.0)
            * self.gpu_rate_for_model(resources.gpu_model.as_deref());
        self.base_invocation_usd
            + (resources.vcpu_seconds * self.vcpu_per_second_usd)
            + (resources.memory_gb_seconds * self.memory_gb_per_second_usd)
            + disk_cost
            + gpu_cost
    }
}

/// Versioned provider pricing catalog loaded from `providers.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PricingCatalog {
    pub pricing_catalog_version: String,
    pub providers: BTreeMap<String, ProviderRateCard>,
}

impl PricingCatalog {
    /// Loads the embedded workspace `providers.toml` catalog (`2026.12.4`).
    pub fn builtin() -> Result<Self, HourglassError> {
        Self::from_toml_str(BUILTIN_PROVIDERS_TOML)
    }

    /// Parses and validates a `providers.toml` catalog from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self, HourglassError> {
        let catalog: Self = toml::from_str(raw).map_err(|err| {
            let (line, column) = err
                .span()
                .map(|span| line_col_from_offset(raw, span.start))
                .unwrap_or((None, None));
            HourglassError::config(ConfigErrorKind::InvalidTomlSyntax { line, column })
        })?;
        catalog.validate()?;
        Ok(catalog)
    }

    /// Loads and validates a `providers.toml` catalog from a filesystem path.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, HourglassError> {
        let raw = std::fs::read_to_string(path.as_ref())
            .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?;
        Self::from_toml_str(&raw)
    }

    /// Validates catalog version and every provider rate card.
    pub fn validate(&self) -> Result<(), HourglassError> {
        if self.pricing_catalog_version.trim().is_empty() {
            return Err(HourglassError::config(
                ConfigErrorKind::EmptyPricingCatalogVersion,
            ));
        }
        if self.providers.is_empty() {
            return Err(HourglassError::config(
                ConfigErrorKind::EmptyPricingCatalogProviders,
            ));
        }
        for (provider_id, card) in &self.providers {
            card.validate(provider_id)?;
        }
        Ok(())
    }

    /// Builds a [`ReceiptCost`] for `provider_id` and metered `resources`, optionally attaching
    /// `provider_reported_cost_usd`.
    pub fn build_receipt_cost(
        &self,
        provider_id: &str,
        resources: &ReceiptResources,
        provider_reported_cost_usd: Option<f64>,
    ) -> Result<ReceiptCost, HourglassError> {
        let card = self.providers.get(provider_id).ok_or_else(|| {
            HourglassError::config(ConfigErrorKind::UnknownProvider {
                provider_id: provider_id.to_string(),
            })
        })?;
        Ok(ReceiptCost {
            billing_model: card.billing_model,
            pricing_catalog_version: self.pricing_catalog_version.clone(),
            catalog_estimated_cost_usd: card.estimate_cost_usd(resources),
            provider_reported_cost_usd,
        })
    }
}

fn line_col_from_offset(src: &str, byte_offset: usize) -> (Option<usize>, Option<usize>) {
    let prefix = src.get(..byte_offset).unwrap_or(src);
    let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
    let col = prefix
        .rsplit('\n')
        .next()
        .map(|segment| segment.chars().count() + 1);
    (Some(line), col)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::FailureCode;

    #[test]
    fn parses_spec_hourglass_toml_and_rejects_byok_true() {
        let spec_toml = r#"
default_strategy = { type = "explicit", provider = "docker" }
allow_byok = false

[server]
bind = "127.0.0.1:8080"

[telemetry]
sink = "local_ledger"
ledger_path = ".hourglass/receipts.db"

[providers.docker]
enabled = true

[providers.fly]
enabled = true
org_slug = "personal"
region = "sjc"

[providers.e2b]
enabled = true

[providers.cloudflare]
enabled = true
"#;
        let cfg = HourglassConfig::from_toml_str(spec_toml).expect("valid spec hourglass.toml");
        assert!(!cfg.allow_byok);
        assert!(cfg.is_provider_enabled("docker"));
        assert!(cfg.is_provider_enabled("fly"));
        assert!(cfg.is_provider_enabled("e2b"));
        assert!(cfg.is_provider_enabled("cloudflare"));
        assert_eq!(cfg.providers.fly.org_slug.as_deref(), Some("personal"));
        assert_eq!(cfg.providers.fly.region.as_deref(), Some("sjc"));

        let byok_toml = r#"
default_strategy = { type = "explicit", provider = "docker" }
allow_byok = true
"#;
        let err = HourglassConfig::from_toml_str(byok_toml).expect_err("allow_byok = true fails");
        assert_eq!(err.failure_code(), FailureCode::AuthFailed);
        assert_eq!(
            err.config_error,
            Some(ConfigErrorKind::ByokUnsupportedInV0_1)
        );
    }

    #[test]
    fn loads_builtin_providers_toml_catalog_and_estimates_costs() {
        let catalog = PricingCatalog::builtin().expect("valid builtin providers.toml");
        assert_eq!(catalog.pricing_catalog_version, "2026.12.4");
        assert_eq!(
            catalog.providers["docker"].billing_model,
            BillingModel::Local
        );
        assert_eq!(catalog.providers["fly"].billing_model, BillingModel::Uptime);
        assert_eq!(catalog.providers["e2b"].billing_model, BillingModel::Uptime);
        assert_eq!(
            catalog.providers["cloudflare"].billing_model,
            BillingModel::ActiveCpu
        );
        assert_eq!(
            catalog.providers["modal"].billing_model,
            BillingModel::ActiveCpu
        );
        assert_eq!(
            catalog.providers["daytona"].billing_model,
            BillingModel::Uptime
        );
        assert_eq!(
            catalog.providers["blaxel"].billing_model,
            BillingModel::ActiveCpu
        );
        assert_eq!(
            catalog.providers["tensorlake"].billing_model,
            BillingModel::ActiveCpu
        );
        assert_eq!(
            catalog.providers["boat"].billing_model,
            BillingModel::Uptime
        );
        assert_eq!(
            catalog.providers["namespace"].billing_model,
            BillingModel::Uptime
        );
        assert_eq!(
            catalog.providers["smolmachines"].billing_model,
            BillingModel::ActiveCpu
        );
        assert_eq!(
            catalog.providers["namespace_windows"].billing_model,
            BillingModel::Uptime
        );
        assert_eq!(
            catalog.providers["daytona_windows"].billing_model,
            BillingModel::Uptime
        );

        let res = ReceiptResources {
            vcpu: 1.0,
            memory_mb: 1024,
            vcpu_seconds: 10.0,
            memory_gb_seconds: 10.0,
            disk_gb_seconds: Some(10.0),
            peak_memory_mb: None,
            gpu_model: None,
            gpu_count: None,
            gpu_seconds: None,
        };
        let docker_cost = catalog.build_receipt_cost("docker", &res, None).unwrap();
        assert_eq!(docker_cost.catalog_estimated_cost_usd, 0.0);

        let cf_cost = catalog
            .build_receipt_cost("cloudflare", &res, Some(0.00025))
            .unwrap();
        assert!(cf_cost.catalog_estimated_cost_usd > 0.0);
        assert_eq!(cf_cost.provider_reported_cost_usd, Some(0.00025));

        let gpu_res = ReceiptResources {
            gpu_model: Some("H100".to_string()),
            gpu_count: Some(2),
            gpu_seconds: Some(20.0),
            ..res
        };
        let modal_gpu_cost = catalog
            .build_receipt_cost("modal", &gpu_res, None)
            .expect("modal H100 cost");
        assert!(
            modal_gpu_cost.catalog_estimated_cost_usd > 20.0 * 0.00109700,
            "expected modal H100 GPU cost + CPU/memory cost, got {}",
            modal_gpu_cost.catalog_estimated_cost_usd
        );
    }

    #[test]
    fn validates_homogeneous_docker_gpu_config_and_rejects_heterogeneous_or_zero_bounds() {
        let valid_homogeneous = r#"
[providers.docker]
enabled = true
enable_gpu = true
gpu_models = ["rtx-4090", "RTX_4090"]
max_gpus = 2
gpu_vram_gb = 24
"#;
        let cfg = HourglassConfig::from_toml_str(valid_homogeneous)
            .expect("canonical-identical homogeneous Docker GPU SKU must validate");
        assert!(cfg.providers.docker.enable_gpu);

        for invalid_toml in [
            r#"
[providers.docker]
enabled = true
enable_gpu = true
gpu_models = ["RTX-4090", "H100"]
"#,
            r#"
[providers.docker]
enabled = true
enable_gpu = true
gpu_models = ["RTX-4090"]
max_gpus = 0
"#,
            r#"
[providers.docker]
enabled = true
enable_gpu = true
gpu_models = ["RTX-4090"]
gpu_vram_gb = 0
"#,
            r#"
[providers.docker]
enabled = true
enable_gpu = true
gpu_models = ["RTX-4090"]
gpu_vram_gb = 48
"#,
        ] {
            let err = HourglassConfig::from_toml_str(invalid_toml)
                .expect_err("invalid Docker GPU config must fail closed");
            assert!(
                matches!(
                    err.config_error,
                    Some(ConfigErrorKind::InvalidProviderConfig {
                        provider_id: "docker",
                        ..
                    })
                ),
                "expected InvalidProviderConfig for docker, got {err:?}"
            );
        }
    }
}
