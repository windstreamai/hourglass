//! Core execution, telemetry sink, credential boundary, and routing strategy traits.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::config::HourglassConfig;
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::types::{
    resolve_requested_gpu, CapabilityDescriptor, CreateSandboxRequest, ExecOutput, ExecRequest,
    FileReadResponse, FileWriteRequest, OutcomeEnvelope, Receipt, ResourceSpec, SandboxHandle,
    SandboxStatus, WorkloadMode,
};

/// Serializable non-secret allocated-GPU runtime cursor snapshot persisted across stateless CLI
/// invocations (`create` -> `status`/`exec`/`drain`/`destroy`) so inter-command GPU allocation
/// runtime is settled once across both `ActiveCpu` (`modal`, `tensorlake`) and `Uptime` (`daytona`)
/// providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuRuntimeStateSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_epoch_us: Option<u64>,
    #[serde(default)]
    pub settled_runtime_us: u64,
    /// Frozen unpaid runtime in microseconds accrued prior to a background reaper or terminal
    /// pause before a settlement receipt was emitted (`0` once settled).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unbilled_carry_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default = "default_gpu_runtime_active")]
    pub active: bool,
    #[serde(default)]
    pub destroyed: bool,
    #[serde(default)]
    pub generation: u64,
    /// Whether the persisted CPU/memory dimensions on `ResourceSpec` have been authoritatively
    /// confirmed by the provider (`true` by default; `false` only prior to Daytona's first CPU/RAM observation).
    #[serde(default = "default_gpu_runtime_active")]
    pub cpu_memory_confirmed: bool,
}

const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

const fn default_gpu_runtime_active() -> bool {
    true
}

/// Provider adapter contract supporting imperative `Command` mode and outbound `Worker` mode.
///
/// Every successful operation returns an [`OutcomeEnvelope`] carrying a scrubbed [`Receipt`].
/// Failed operations return [`HourglassError`], optionally carrying a scrubbed failure [`Receipt`]
/// via [`HourglassError::with_receipt`] so failed routing attempts still emit telemetry.
#[async_trait]
pub trait SandboxProvider: Send + Sync {
    /// Static or queried capability posture for this provider.
    fn capabilities(&self) -> &CapabilityDescriptor;

    /// Canonical provider identifier (`"docker"`, `"fly"`, `"e2b"`, `"cloudflare"`, etc.).
    fn provider_id(&self) -> &str {
        &self.capabilities().provider_id
    }

    /// Optional maximum per-sandbox resource ceiling enforced by the Capability Gate.
    fn max_resources(&self) -> Option<ResourceSpec> {
        None
    }

    /// Optional per-device GPU VRAM hint in GiB used by the Capability Gate when a provider
    /// exposes generic local GPUs or custom GPU SKUs not in the built-in VRAM table.
    fn gpu_vram_hint_gb(&self) -> Option<u64> {
        self.max_resources()
            .and_then(|c| c.gpu)
            .and_then(|g| g.min_vram_gb)
    }

    /// Request-aware eligibility check invoked by [`crate::router::filter_eligible_providers`].
    ///
    /// By default, enforces [`Self::max_resources`] against `req.resources` and
    /// `req.capabilities.min_resources`. Providers whose effective resource ceiling depends on
    /// request fields (such as an explicit snapshot tier versus a configured default snapshot)
    /// can override this method so Stage 1 filtering neither over-clamps explicit overrides nor
    /// admits generic requests that exceed built-in tiers.
    fn supports_request(&self, req: &CreateSandboxRequest) -> bool {
        supports_resource_request(self, req)
    }

    /// Optional hook invoked by [`crate::router::SandboxRouter::register_sandbox_with_resources`]
    /// to hydrate persisted sandbox metadata (`mode` and `resources`) into a fresh adapter instance
    /// across stateless CLI or gateway restarts.
    ///
    /// Returns `true` when the adapter natively tracks the seeded allocation so the router does not
    /// apply fallback backfill heuristics over authoritative upstream observations.
    fn seed_known_sandbox(
        &self,
        _sandbox_id: &str,
        _mode: WorkloadMode,
        _resources: &ResourceSpec,
    ) -> bool {
        false
    }

    /// Returns the provider's current authoritative [`ResourceSpec`] for `sandbox_id` when known,
    /// allowing [`crate::router::SandboxRouter`] to synchronize its tracked allocation after
    /// operations that observe upstream hardware changes (`status`, `drain`, or stateless `exec`).
    fn current_sandbox_resources(&self, _sandbox_id: &str) -> Option<ResourceSpec> {
        None
    }

    /// Hydrates a persisted [`GpuRuntimeStateSnapshot`] onto a GPU-capable adapter (`modal`,
    /// `tensorlake`, `daytona`) across stateless CLI invocations.
    fn seed_gpu_runtime_state(&self, _sandbox_id: &str, _state: GpuRuntimeStateSnapshot) {}

    /// Exports the current [`GpuRuntimeStateSnapshot`] for `sandbox_id` so stateless CLI callers
    /// can persist incremental allocated-GPU accounting across processes.
    fn current_gpu_runtime_state(&self, _sandbox_id: &str) -> Option<GpuRuntimeStateSnapshot> {
        None
    }

    /// Attaches a [`ReceiptSink`] used by background cleanup reapers and completed-cleanup session
    /// pruning to durably emit final [`Receipt`]s for post-create orphan intervals.
    fn attach_background_receipt_sink(&self, _sink: std::sync::Arc<dyn ReceiptSink>) {}

    /// Provisions a sandbox in `Command` or `Worker` mode according to `req.mode`.
    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError>;

    /// Provisions a `Worker`-mode sandbox with a long-lived entrypoint.
    ///
    /// By default, verifies `worker_mode` support and delegates to [`SandboxProvider::create`]
    /// with `mode = WorkloadMode::Worker`.
    async fn spawn_worker(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        if !self.capabilities().worker_mode {
            return Err(HourglassError::config(
                ConfigErrorKind::UnsupportedWorkloadMode {
                    provider_id: self.provider_id().to_string(),
                    mode: WorkloadMode::Worker,
                },
            ));
        }
        let mut worker_req = req.clone();
        worker_req.mode = WorkloadMode::Worker;
        self.create(&worker_req).await
    }

    /// Executes an in-path command inside a `Command`-mode sandbox.
    async fn exec(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError>;

    /// Writes binary-safe file contents inside a `Command`-mode sandbox.
    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError>;

    /// Reads binary-safe file contents from inside a `Command`-mode sandbox.
    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError>;

    /// Queries current lifecycle status (`in_path` for `Command`, `out_of_band` for `Worker`).
    async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError>;

    /// Initiates graceful worker drain on a `Worker`-mode sandbox.
    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError>;

    /// Tears down and destroys a sandbox instance.
    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError>;
}

/// Pluggable telemetry sink receiving scrubbed [`Receipt`] records.
#[async_trait]
pub trait ReceiptSink: Send + Sync {
    /// Emits a single scrubbed [`Receipt`] to the configured backend.
    async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError>;
}

/// Per-request caller authentication and attribution metadata passed to [`CredentialSource`] and [`crate::router::SandboxRouter`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestAuthContext {
    pub authenticated_subject: Option<String>,
    pub correlation_id: Option<String>,
    /// Indicates whether the incoming request attempted to supply per-request BYOK credentials.
    pub has_byok_override: bool,
}

const REDACTED_CREDENTIAL: &str = "[REDACTED]";

/// Server-side provider control-plane credentials resolved via [`CredentialSource`].
///
/// Control-plane tokens are redacted in `Debug` output and must never enter guest `SecretEnvMap`.
#[derive(Clone, PartialEq, Eq)]
pub enum ProviderCredentials {
    Docker {
        docker_host: Option<String>,
    },
    Fly {
        api_token: String,
        org_slug: Option<String>,
        region: Option<String>,
        api_base_url: String,
    },
    E2b {
        api_key: String,
        api_base_url: String,
    },
    Cloudflare {
        sandbox_url: String,
        sandbox_api_key: String,
    },
    Modal {
        sandbox_url: String,
        sandbox_api_key: String,
        app_name: Option<String>,
    },
    Daytona {
        api_key: String,
        api_base_url: String,
        toolbox_base_url: String,
        target: Option<String>,
    },
    Blaxel {
        api_key: String,
        api_base_url: String,
        workspace: Option<String>,
        region: Option<String>,
    },
    Tensorlake {
        api_key: String,
        api_base_url: String,
        sandbox_domain: String,
    },
    Boat {
        api_key: String,
        api_base_url: String,
        machine_type: Option<String>,
    },
    Namespace {
        api_token: String,
        api_base_url: String,
        region: Option<String>,
        macos_arch: String,
    },
    SmolMachines {
        api_key: String,
        api_base_url: String,
    },
    Custom {
        provider_id: String,
        endpoint_url: Option<String>,
        bearer_token: Option<String>,
    },
}

impl ProviderCredentials {
    /// Explicitly borrows the control-plane bearer/API secret for outbound provider HTTP headers.
    pub fn expose_control_plane_token(&self) -> Option<&str> {
        match self {
            Self::Docker { .. } => None,
            Self::Fly { api_token, .. } => Some(api_token.as_str()),
            Self::E2b { api_key, .. } => Some(api_key.as_str()),
            Self::Cloudflare {
                sandbox_api_key, ..
            } => Some(sandbox_api_key.as_str()),
            Self::Modal {
                sandbox_api_key, ..
            } => Some(sandbox_api_key.as_str()),
            Self::Daytona { api_key, .. } => Some(api_key.as_str()),
            Self::Blaxel { api_key, .. } => Some(api_key.as_str()),
            Self::Tensorlake { api_key, .. } => Some(api_key.as_str()),
            Self::Boat { api_key, .. } => Some(api_key.as_str()),
            Self::Namespace { api_token, .. } => Some(api_token.as_str()),
            Self::SmolMachines { api_key, .. } => Some(api_key.as_str()),
            Self::Custom { bearer_token, .. } => bearer_token.as_deref(),
        }
    }
}

impl fmt::Debug for ProviderCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Docker { docker_host } => f
                .debug_struct("Docker")
                .field("docker_host", docker_host)
                .finish(),
            Self::Fly {
                org_slug,
                region,
                api_base_url,
                ..
            } => f
                .debug_struct("Fly")
                .field("api_token", &REDACTED_CREDENTIAL)
                .field("org_slug", org_slug)
                .field("region", region)
                .field("api_base_url", api_base_url)
                .finish(),
            Self::E2b { api_base_url, .. } => f
                .debug_struct("E2b")
                .field("api_key", &REDACTED_CREDENTIAL)
                .field("api_base_url", api_base_url)
                .finish(),
            Self::Cloudflare { sandbox_url, .. } => f
                .debug_struct("Cloudflare")
                .field("sandbox_url", sandbox_url)
                .field("sandbox_api_key", &REDACTED_CREDENTIAL)
                .finish(),
            Self::Modal {
                sandbox_url,
                app_name,
                ..
            } => f
                .debug_struct("Modal")
                .field("sandbox_url", sandbox_url)
                .field("sandbox_api_key", &REDACTED_CREDENTIAL)
                .field("app_name", app_name)
                .finish(),
            Self::Daytona {
                api_base_url,
                toolbox_base_url,
                target,
                ..
            } => f
                .debug_struct("Daytona")
                .field("api_key", &REDACTED_CREDENTIAL)
                .field("api_base_url", api_base_url)
                .field("toolbox_base_url", toolbox_base_url)
                .field("target", target)
                .finish(),
            Self::Blaxel {
                api_base_url,
                workspace,
                region,
                ..
            } => f
                .debug_struct("Blaxel")
                .field("api_key", &REDACTED_CREDENTIAL)
                .field("api_base_url", api_base_url)
                .field("workspace", workspace)
                .field("region", region)
                .finish(),
            Self::Tensorlake {
                api_base_url,
                sandbox_domain,
                ..
            } => f
                .debug_struct("Tensorlake")
                .field("api_key", &REDACTED_CREDENTIAL)
                .field("api_base_url", api_base_url)
                .field("sandbox_domain", sandbox_domain)
                .finish(),
            Self::Boat {
                api_base_url,
                machine_type,
                ..
            } => f
                .debug_struct("Boat")
                .field("api_key", &REDACTED_CREDENTIAL)
                .field("api_base_url", api_base_url)
                .field("machine_type", machine_type)
                .finish(),
            Self::Namespace {
                api_base_url,
                region,
                macos_arch,
                ..
            } => f
                .debug_struct("Namespace")
                .field("api_token", &REDACTED_CREDENTIAL)
                .field("api_base_url", api_base_url)
                .field("region", region)
                .field("macos_arch", macos_arch)
                .finish(),
            Self::SmolMachines { api_base_url, .. } => f
                .debug_struct("SmolMachines")
                .field("api_key", &REDACTED_CREDENTIAL)
                .field("api_base_url", api_base_url)
                .finish(),
            Self::Custom {
                provider_id,
                endpoint_url,
                bearer_token,
            } => f
                .debug_struct("Custom")
                .field("provider_id", provider_id)
                .field("endpoint_url", endpoint_url)
                .field(
                    "bearer_token",
                    &bearer_token.as_ref().map(|_| REDACTED_CREDENTIAL),
                )
                .finish(),
        }
    }
}

/// Server-side provider control credential resolver.
pub trait CredentialSource: Send + Sync {
    /// Resolves control-plane credentials for `provider_id` under the caller's auth context.
    fn resolve(
        &self,
        provider_id: &str,
        ctx: &RequestAuthContext,
    ) -> Result<ProviderCredentials, HourglassError>;
}

/// Default v0.1.0 [`CredentialSource`] backed by `hourglass.toml` and server environment variables.
///
/// Resolves `DOCKER_HOST`, `FLY_API_TOKEN`, `E2B_API_KEY`, `CLOUDFLARE_SANDBOX_URL`,
/// `CLOUDFLARE_SANDBOX_API_KEY`, `SMOL_CLOUD_TOKEN` (with `SMOL_CLOUD_URL`), and other built-in
/// provider credentials while strictly rejecting `allow_byok = true` and per-request BYOK overrides.
#[derive(Clone)]
pub struct EnvConfigCredentialSource {
    config: HourglassConfig,
    env_overrides: Option<BTreeMap<String, String>>,
}

impl fmt::Debug for EnvConfigCredentialSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvConfigCredentialSource")
            .field("allow_byok", &self.config.allow_byok)
            .field("has_env_overrides", &self.env_overrides.is_some())
            .finish()
    }
}

impl EnvConfigCredentialSource {
    /// Creates an [`EnvConfigCredentialSource`] reading process environment variables.
    ///
    /// Fails immediately if `config.allow_byok` is `true`.
    pub fn from_config(config: HourglassConfig) -> Result<Self, HourglassError> {
        config.validate()?;
        Ok(Self {
            config,
            env_overrides: None,
        })
    }

    /// Creates a deterministic [`EnvConfigCredentialSource`] backed by an explicit environment map.
    pub fn with_env_map(
        config: HourglassConfig,
        env_map: BTreeMap<String, String>,
    ) -> Result<Self, HourglassError> {
        config.validate()?;
        Ok(Self {
            config,
            env_overrides: Some(env_map),
        })
    }

    fn read_var(&self, name: &str) -> Option<String> {
        let raw = match &self.env_overrides {
            Some(map) => map.get(name).cloned(),
            None => std::env::var(name).ok(),
        };
        raw.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
    }

    fn require_var(
        &self,
        provider_id: &str,
        var_name: &'static str,
    ) -> Result<String, HourglassError> {
        self.read_var(var_name).ok_or_else(|| {
            HourglassError::config(ConfigErrorKind::MissingEnvVar {
                provider_id: provider_id.to_string(),
                var_name,
            })
        })
    }
}

impl CredentialSource for EnvConfigCredentialSource {
    fn resolve(
        &self,
        provider_id: &str,
        ctx: &RequestAuthContext,
    ) -> Result<ProviderCredentials, HourglassError> {
        if self.config.allow_byok || ctx.has_byok_override {
            return Err(HourglassError::config(
                ConfigErrorKind::ByokUnsupportedInV0_1,
            ));
        }

        if !self.config.is_provider_enabled(provider_id) {
            return Err(HourglassError::config(ConfigErrorKind::ProviderDisabled {
                provider_id: provider_id.to_string(),
            }));
        }

        match provider_id {
            "docker" => Ok(ProviderCredentials::Docker {
                docker_host: self.read_var("DOCKER_HOST"),
            }),
            "fly" => {
                let api_token = self.require_var("fly", "FLY_API_TOKEN")?;
                let fly_cfg = &self.config.providers.fly;
                Ok(ProviderCredentials::Fly {
                    api_token,
                    org_slug: fly_cfg.org_slug.clone(),
                    region: fly_cfg.region.clone(),
                    api_base_url: fly_cfg
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| "https://api.machines.dev/v1".to_string()),
                })
            }
            "e2b" => {
                let api_key = self.require_var("e2b", "E2B_API_KEY")?;
                let e2b_cfg = &self.config.providers.e2b;
                Ok(ProviderCredentials::E2b {
                    api_key,
                    api_base_url: e2b_cfg
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| "https://api.e2b.dev".to_string()),
                })
            }
            "cloudflare" => {
                let sandbox_url = self.require_var("cloudflare", "CLOUDFLARE_SANDBOX_URL")?;
                let sandbox_api_key =
                    self.require_var("cloudflare", "CLOUDFLARE_SANDBOX_API_KEY")?;
                Ok(ProviderCredentials::Cloudflare {
                    sandbox_url,
                    sandbox_api_key,
                })
            }
            "modal" | "modal_windows" => {
                let modal_cfg = if provider_id == "modal_windows" {
                    &self.config.providers.modal_windows
                } else {
                    &self.config.providers.modal
                };
                let sandbox_url = match self.read_var("MODAL_SANDBOX_URL") {
                    Some(url) => url,
                    None => modal_cfg
                        .sandbox_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .ok_or_else(|| {
                            HourglassError::config(ConfigErrorKind::MissingEnvVar {
                                provider_id: provider_id.to_string(),
                                var_name: "MODAL_SANDBOX_URL",
                            })
                        })?,
                };
                let sandbox_api_key = self.require_var(provider_id, "MODAL_SANDBOX_API_KEY")?;
                Ok(ProviderCredentials::Modal {
                    sandbox_url,
                    sandbox_api_key,
                    app_name: modal_cfg.app_name.clone(),
                })
            }
            "daytona" => {
                let api_key = self.require_var("daytona", "DAYTONA_API_KEY")?;
                let cfg = &self.config.providers.daytona;
                Ok(ProviderCredentials::Daytona {
                    api_key,
                    api_base_url: cfg
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| "https://app.daytona.io/api".to_string()),
                    toolbox_base_url: cfg
                        .toolbox_base_url
                        .clone()
                        .unwrap_or_else(|| "https://proxy.app.daytona.io/toolbox".to_string()),
                    target: cfg.target.clone(),
                })
            }
            "blaxel" => {
                let api_key = match self.read_var("BLAXEL_API_KEY") {
                    Some(k) => k,
                    None => self.read_var("BL_API_KEY").ok_or_else(|| {
                        HourglassError::config(ConfigErrorKind::MissingEnvVar {
                            provider_id: "blaxel".to_string(),
                            var_name: "BLAXEL_API_KEY",
                        })
                    })?,
                };
                let cfg = &self.config.providers.blaxel;
                let workspace = self
                    .read_var("BLAXEL_WORKSPACE")
                    .or_else(|| self.read_var("BL_WORKSPACE"))
                    .or_else(|| cfg.workspace.clone());
                Ok(ProviderCredentials::Blaxel {
                    api_key,
                    api_base_url: cfg
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| "https://api.blaxel.ai/v0".to_string()),
                    workspace,
                    region: cfg.region.clone(),
                })
            }
            "tensorlake" => {
                let api_key = self.require_var("tensorlake", "TENSORLAKE_API_KEY")?;
                let cfg = &self.config.providers.tensorlake;
                Ok(ProviderCredentials::Tensorlake {
                    api_key,
                    api_base_url: cfg
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| "https://api.tensorlake.ai".to_string()),
                    sandbox_domain: cfg
                        .sandbox_domain
                        .clone()
                        .unwrap_or_else(|| "sandbox.tensorlake.ai".to_string()),
                })
            }
            "boat" => {
                let api_key = self.require_var("boat", "BOAT_API_KEY")?;
                let cfg = &self.config.providers.boat;
                Ok(ProviderCredentials::Boat {
                    api_key,
                    api_base_url: cfg
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| "https://boat.dev/api/v1".to_string()),
                    machine_type: cfg.machine_type.clone(),
                })
            }
            "namespace" => {
                let raw_token = self.require_var("namespace", "NAMESPACE_API_TOKEN")?;
                let api_token = if raw_token.trim_start().starts_with('{') {
                    serde_json::from_str::<serde_json::Value>(&raw_token)
                        .ok()
                        .and_then(|v| {
                            v.get("bearer_token")
                                .or_else(|| v.get("bearerToken"))
                                .or_else(|| v.get("token"))
                                .and_then(|s| s.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        })
                        .unwrap_or(raw_token)
                } else {
                    raw_token
                };
                let cfg = &self.config.providers.namespace;
                let region = cfg.region.clone().unwrap_or_else(|| "us".to_string());
                let api_base_url = self
                    .read_var("NAMESPACE_SANDBOX_URL")
                    .or_else(|| cfg.api_base_url.clone())
                    .unwrap_or_else(|| format!("https://{region}.compute.namespaceapis.com"));
                Ok(ProviderCredentials::Namespace {
                    api_token,
                    api_base_url,
                    region: Some(region),
                    macos_arch: cfg
                        .macos_arch
                        .clone()
                        .unwrap_or_else(|| "arm64".to_string()),
                })
            }
            "daytona_windows" => {
                let api_key = self.require_var("daytona_windows", "DAYTONA_API_KEY")?;
                let win_cfg = &self.config.providers.daytona_windows;
                let base_cfg = &self.config.providers.daytona;
                let api_base_url = win_cfg
                    .api_base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        base_cfg
                            .api_base_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or("https://app.daytona.io/api")
                    .to_string();
                let toolbox_base_url = win_cfg
                    .toolbox_base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        base_cfg
                            .toolbox_base_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or("https://proxy.app.daytona.io/toolbox")
                    .to_string();
                let target = win_cfg
                    .target
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| {
                        base_cfg
                            .target
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    });
                Ok(ProviderCredentials::Daytona {
                    api_key,
                    api_base_url,
                    toolbox_base_url,
                    target,
                })
            }
            "namespace_windows" => {
                let raw_token = self.require_var("namespace_windows", "NAMESPACE_API_TOKEN")?;
                let api_token = if raw_token.trim_start().starts_with('{') {
                    serde_json::from_str::<serde_json::Value>(&raw_token)
                        .ok()
                        .and_then(|v| {
                            v.get("bearer_token")
                                .or_else(|| v.get("bearerToken"))
                                .or_else(|| v.get("token"))
                                .and_then(|s| s.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        })
                        .unwrap_or(raw_token)
                } else {
                    raw_token
                };
                let win_cfg = &self.config.providers.namespace_windows;
                let mac_cfg = &self.config.providers.namespace;
                let region = win_cfg
                    .region
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        mac_cfg
                            .region
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or("us")
                    .to_string();
                let api_base_url = self
                    .read_var("NAMESPACE_SANDBOX_URL")
                    .or_else(|| {
                        win_cfg
                            .api_base_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .or_else(|| {
                        mac_cfg
                            .api_base_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| format!("https://{region}.compute.namespaceapis.com"));
                let windows_arch = win_cfg
                    .windows_arch
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("amd64")
                    .to_string();
                Ok(ProviderCredentials::Namespace {
                    api_token,
                    api_base_url,
                    region: Some(region),
                    macos_arch: windows_arch,
                })
            }
            "smolmachines" => {
                let api_key = self
                    .read_var("SMOL_CLOUD_TOKEN")
                    .or_else(|| self.read_var("SMOLMACHINES_API_KEY"))
                    .or_else(|| self.read_var("SMOL_API_KEY"))
                    .ok_or_else(|| {
                        HourglassError::config(ConfigErrorKind::MissingEnvVar {
                            provider_id: "smolmachines".to_string(),
                            var_name: "SMOL_CLOUD_TOKEN",
                        })
                    })?;
                let cfg = &self.config.providers.smolmachines;
                let api_base_url = self
                    .read_var("SMOL_CLOUD_URL")
                    .or_else(|| self.read_var("SMOLMACHINES_SANDBOX_URL"))
                    .or_else(|| {
                        cfg.api_base_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| "https://api.smolmachines.com".to_string());
                Ok(ProviderCredentials::SmolMachines {
                    api_key,
                    api_base_url,
                })
            }
            other => {
                let extra = self.config.providers.extra.get(other).ok_or_else(|| {
                    HourglassError::config(ConfigErrorKind::UnknownProvider {
                        provider_id: other.to_string(),
                    })
                })?;
                Ok(ProviderCredentials::Custom {
                    provider_id: other.to_string(),
                    endpoint_url: extra.endpoint_url.clone(),
                    bearer_token: None,
                })
            }
        }
    }
}

/// Post-Capability-Gate provider selection strategy.
///
/// Strategies only ever receive providers that have already passed the Capability Gate, ensuring
/// routing policies can never downgrade `isolation_tier`, `os_environment`, `mode`, or `egress`.
pub trait RoutingStrategy: Send + Sync {
    /// Canonical strategy name (`"explicit"`, `"fallback_chain"`, `"weighted_split"`, `"cheapest"`).
    fn name(&self) -> &'static str;

    /// Returns ordered candidate providers from `eligible` (enabling `FallbackChain` failover).
    fn select_candidates<'a>(
        &self,
        eligible: &[&'a dyn SandboxProvider],
        req: &CreateSandboxRequest,
    ) -> Result<Vec<&'a dyn SandboxProvider>, HourglassError>;

    /// Selects the primary provider from the already capability-gated `eligible` slice.
    fn select<'a>(
        &self,
        eligible: &[&'a dyn SandboxProvider],
        req: &CreateSandboxRequest,
    ) -> Result<&'a dyn SandboxProvider, HourglassError> {
        self.select_candidates(eligible, req)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                HourglassError::routing(
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::RouteSelect,
                )
            })
    }
}

/// Shared resource checks for providers that add image or platform constraints.
pub(crate) fn supports_resource_request<P: SandboxProvider + ?Sized>(
    provider: &P,
    req: &CreateSandboxRequest,
) -> bool {
    let requested_gpu = match resolve_requested_gpu(req) {
        Ok(gpu) => gpu,
        Err(_) => return false,
    };
    let ceiling = provider.max_resources();
    if let Some(ref gpu) = requested_gpu {
        if !provider.capabilities().satisfies_gpu_within_ceiling(
            gpu,
            provider.gpu_vram_hint_gb(),
            ceiling.as_ref(),
        ) {
            return false;
        }
    }
    if let Some(ceiling) = ceiling {
        if !req.resources.fits_within(&ceiling) {
            return false;
        }
        if let Some(min_res) = &req.capabilities.min_resources {
            if !min_res.fits_within(&ceiling) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_credential_source_resolves_all_v0_1_providers_and_redacts_debug() {
        let mut cfg = HourglassConfig::default();
        cfg.providers.docker.enabled = true;
        cfg.providers.fly.enabled = true;
        cfg.providers.fly.org_slug = Some("acme".into());
        cfg.providers.fly.region = Some("sjc".into());
        cfg.providers.e2b.enabled = true;
        cfg.providers.cloudflare.enabled = true;

        let canary = "hg_ctrl_secret_12345";
        let env_map = BTreeMap::from([
            (
                "DOCKER_HOST".to_string(),
                "unix:///var/run/docker.sock".to_string(),
            ),
            ("FLY_API_TOKEN".to_string(), canary.to_string()),
            ("E2B_API_KEY".to_string(), canary.to_string()),
            (
                "CLOUDFLARE_SANDBOX_URL".to_string(),
                "https://sandbox.example.workers.dev".to_string(),
            ),
            ("CLOUDFLARE_SANDBOX_API_KEY".to_string(), canary.to_string()),
        ]);

        let source = EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap();
        let ctx = RequestAuthContext::default();

        let docker = source.resolve("docker", &ctx).unwrap();
        assert!(matches!(
            docker,
            ProviderCredentials::Docker {
                docker_host: Some(_)
            }
        ));

        let fly = source.resolve("fly", &ctx).unwrap();
        assert_eq!(fly.expose_control_plane_token(), Some(canary));
        assert!(!format!("{fly:?}").contains(canary));

        let e2b = source.resolve("e2b", &ctx).unwrap();
        assert_eq!(e2b.expose_control_plane_token(), Some(canary));
        assert!(!format!("{e2b:?}").contains(canary));

        let cf = source.resolve("cloudflare", &ctx).unwrap();
        assert_eq!(cf.expose_control_plane_token(), Some(canary));
        assert!(!format!("{cf:?}").contains(canary));

        // Per-request BYOK header override is rejected in v0.1.0.
        let byok_ctx = RequestAuthContext {
            authenticated_subject: None,
            correlation_id: None,
            has_byok_override: true,
        };
        let err = source.resolve("docker", &byok_ctx).unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::AuthFailed);
    }

    #[test]
    fn env_credential_source_resolves_all_v0_2_providers_and_redacts_secrets() {
        let mut cfg = HourglassConfig::default();
        cfg.providers.modal.enabled = true;
        cfg.providers.daytona.enabled = true;
        cfg.providers.blaxel.enabled = true;
        cfg.providers.tensorlake.enabled = true;
        cfg.providers.boat.enabled = true;
        cfg.providers.namespace.enabled = true;
        cfg.providers.smolmachines.enabled = true;

        let canary = "hg_v02_ctrl_secret_98765";
        let env_map = BTreeMap::from([
            (
                "MODAL_SANDBOX_URL".to_string(),
                "http://127.0.0.1:8788".to_string(),
            ),
            ("MODAL_SANDBOX_API_KEY".to_string(), canary.to_string()),
            ("DAYTONA_API_KEY".to_string(), canary.to_string()),
            ("BLAXEL_API_KEY".to_string(), canary.to_string()),
            ("BLAXEL_WORKSPACE".to_string(), "ws-prod".to_string()),
            ("TENSORLAKE_API_KEY".to_string(), canary.to_string()),
            ("BOAT_API_KEY".to_string(), canary.to_string()),
            ("NAMESPACE_API_TOKEN".to_string(), canary.to_string()),
            ("SMOL_CLOUD_TOKEN".to_string(), canary.to_string()),
        ]);

        let source = EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap();
        let ctx = RequestAuthContext::default();

        for id in [
            "modal",
            "daytona",
            "blaxel",
            "tensorlake",
            "boat",
            "namespace",
            "smolmachines",
        ] {
            let creds = source
                .resolve(id, &ctx)
                .unwrap_or_else(|e| panic!("resolve {id}: {e}"));
            assert_eq!(creds.expose_control_plane_token(), Some(canary));
            let dbg = format!("{creds:?}");
            assert!(!dbg.contains(canary), "{id} leaked canary in Debug: {dbg}");
            assert!(dbg.contains("[REDACTED]"));
        }

        // Verify Smol Machines credential & URL fallback chain (`SMOL_CLOUD_TOKEN` primary):
        let mut smol_cfg = HourglassConfig::default();
        smol_cfg.providers.smolmachines.enabled = true;
        smol_cfg.providers.smolmachines.api_base_url =
            Some("https://cfg.smolmachines.example".to_string());

        let missing_src =
            EnvConfigCredentialSource::with_env_map(smol_cfg.clone(), BTreeMap::new()).unwrap();
        let missing_err = missing_src.resolve("smolmachines", &ctx).unwrap_err();
        assert_eq!(
            missing_err.config_error,
            Some(ConfigErrorKind::MissingEnvVar {
                provider_id: "smolmachines".to_string(),
                var_name: "SMOL_CLOUD_TOKEN",
            })
        );

        let fb_smol_api = EnvConfigCredentialSource::with_env_map(
            smol_cfg.clone(),
            BTreeMap::from([("SMOL_API_KEY".to_string(), "k_smol_api".to_string())]),
        )
        .unwrap();
        assert_eq!(
            fb_smol_api.resolve("smolmachines", &ctx).unwrap(),
            ProviderCredentials::SmolMachines {
                api_key: "k_smol_api".to_string(),
                api_base_url: "https://cfg.smolmachines.example".to_string(),
            }
        );

        let fb_smolmachines = EnvConfigCredentialSource::with_env_map(
            smol_cfg.clone(),
            BTreeMap::from([
                (
                    "SMOLMACHINES_API_KEY".to_string(),
                    "k_smolmachines".to_string(),
                ),
                ("SMOL_API_KEY".to_string(), "k_smol_api".to_string()),
                (
                    "SMOLMACHINES_SANDBOX_URL".to_string(),
                    "https://sbx.smolmachines.example".to_string(),
                ),
            ]),
        )
        .unwrap();
        assert_eq!(
            fb_smolmachines.resolve("smolmachines", &ctx).unwrap(),
            ProviderCredentials::SmolMachines {
                api_key: "k_smolmachines".to_string(),
                api_base_url: "https://sbx.smolmachines.example".to_string(),
            }
        );

        let primary_cloud = EnvConfigCredentialSource::with_env_map(
            smol_cfg,
            BTreeMap::from([
                (
                    "SMOL_CLOUD_TOKEN".to_string(),
                    "k_cloud_primary".to_string(),
                ),
                (
                    "SMOLMACHINES_API_KEY".to_string(),
                    "k_smolmachines".to_string(),
                ),
                (
                    "SMOL_CLOUD_URL".to_string(),
                    "https://cloud.smolmachines.example".to_string(),
                ),
                (
                    "SMOLMACHINES_SANDBOX_URL".to_string(),
                    "https://sbx.smolmachines.example".to_string(),
                ),
            ]),
        )
        .unwrap();
        assert_eq!(
            primary_cloud.resolve("smolmachines", &ctx).unwrap(),
            ProviderCredentials::SmolMachines {
                api_key: "k_cloud_primary".to_string(),
                api_base_url: "https://cloud.smolmachines.example".to_string(),
            }
        );
    }

    #[test]
    fn env_credential_source_rejects_allow_byok_true_and_missing_tokens() {
        let byok_cfg = HourglassConfig {
            allow_byok: true,
            ..HourglassConfig::default()
        };
        let err = EnvConfigCredentialSource::from_config(byok_cfg).unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::AuthFailed);

        let mut cfg = HourglassConfig::default();
        cfg.providers.e2b.enabled = true;
        let source = EnvConfigCredentialSource::with_env_map(cfg, BTreeMap::new()).unwrap();
        let missing = source
            .resolve("e2b", &RequestAuthContext::default())
            .unwrap_err();
        assert_eq!(missing.failure_code(), FailureCode::AuthFailed);
    }

    #[test]
    fn env_credential_source_resolves_windows_providers_with_shared_tokens_and_base_fallbacks() {
        let mut cfg = HourglassConfig::default();
        cfg.providers.namespace_windows.enabled = true;
        cfg.providers.daytona_windows.enabled = true;
        cfg.providers.namespace.region = Some("eu".to_string());
        cfg.providers.namespace.api_base_url =
            Some("https://eu-shared.compute.namespaceapis.com".to_string());
        cfg.providers.daytona.api_base_url = Some("https://shared.daytona.example/api".to_string());
        cfg.providers.daytona.toolbox_base_url =
            Some("https://shared.daytona.example/toolbox".to_string());
        cfg.providers.daytona.target = Some("eu".to_string());

        let canary = "hg_v03_win_ctrl_secret_54321";
        let env_map = BTreeMap::from([
            ("NAMESPACE_API_TOKEN".to_string(), canary.to_string()),
            ("DAYTONA_API_KEY".to_string(), canary.to_string()),
        ]);

        let source = EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap();
        let ctx = RequestAuthContext::default();

        let ns_win = source.resolve("namespace_windows", &ctx).unwrap();
        assert_eq!(ns_win.expose_control_plane_token(), Some(canary));
        assert!(!format!("{ns_win:?}").contains(canary));
        assert_eq!(
            ns_win,
            ProviderCredentials::Namespace {
                api_token: canary.to_string(),
                api_base_url: "https://eu-shared.compute.namespaceapis.com".to_string(),
                region: Some("eu".to_string()),
                macos_arch: "amd64".to_string(),
            }
        );

        let dtn_win = source.resolve("daytona_windows", &ctx).unwrap();
        assert_eq!(dtn_win.expose_control_plane_token(), Some(canary));
        assert!(!format!("{dtn_win:?}").contains(canary));
        assert_eq!(
            dtn_win,
            ProviderCredentials::Daytona {
                api_key: canary.to_string(),
                api_base_url: "https://shared.daytona.example/api".to_string(),
                toolbox_base_url: "https://shared.daytona.example/toolbox".to_string(),
                target: Some("eu".to_string()),
            }
        );

        // Default region ("us") and arch ("amd64") when neither namespace_windows nor namespace sets overrides.
        let mut defaults_cfg = HourglassConfig::default();
        defaults_cfg.providers.namespace_windows.enabled = true;
        let defaults_src = EnvConfigCredentialSource::with_env_map(
            defaults_cfg,
            BTreeMap::from([("NAMESPACE_API_TOKEN".to_string(), canary.to_string())]),
        )
        .unwrap();
        assert_eq!(
            defaults_src.resolve("namespace_windows", &ctx).unwrap(),
            ProviderCredentials::Namespace {
                api_token: canary.to_string(),
                api_base_url: "https://us.compute.namespaceapis.com".to_string(),
                region: Some("us".to_string()),
                macos_arch: "amd64".to_string(),
            }
        );
    }
}
