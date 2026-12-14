//! E2B microVM sandbox adapter (`https://api.e2b.dev` control plane + `envd` HTTP data plane).
//!
//! Implements [`SandboxProvider`] for E2B Firecracker microVM sandboxes in imperative `Command`
//! mode (`worker_mode = false` in v0.1.0), enforcing two-plane credential isolation:
//! - Control-plane requests (`POST /sandboxes`, `GET /sandboxes/{id}`, `POST /sandboxes/{id}/pause`,
//!   `DELETE /sandboxes/{id}`) authenticate with `X-API-Key: <E2B_API_KEY>` resolved dynamically via
//!   [`CredentialSource`]. `E2B_API_KEY` never enters guest `envVars` or `envd` requests.
//! - Data-plane requests (`POST /process.Process/Start`, `POST /files`, `GET /files`) target the
//!   per-sandbox `envd` endpoint (`https://49983-{sandbox_id}-{client_id}.{client_domain}` or test
//!   override) using Connect-RPC framing (`application/connect+json`), `Authorization: Basic` for
//!   the default `user` account, and `X-Access-Token` when `envdAccessToken` is issued.
//! - All non-2xx upstream HTTP responses and transport failures are mapped to bounded
//!   [`FailureCode`] + [`DiagnosticStep`] values with scrubbed failure [`Receipt`]s; raw upstream
//!   response bodies and credentials are unconditionally discarded.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{E2bProviderConfig, PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, ExecOutput,
    ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment, OutcomeEnvelope,
    Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptTimings, ResourceSpec,
    SandboxHandle, SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for the E2B adapter.
pub const PROVIDER_ID: &str = "e2b";

/// Default E2B REST control-plane base URL.
pub const DEFAULT_E2B_API_BASE_URL: &str = "https://api.e2b.dev";

/// Default E2B sandbox `envd` routing domain (`envd` >= 0.2 routes on `e2b.app` when `domain` is null).
pub const DEFAULT_E2B_CLIENT_DOMAIN: &str = "e2b.app";

/// Default guest username for `envd` Connect-RPC and `/files` operations (`Basic base64("user:")`).
const DEFAULT_ENVD_USER_BASIC_AUTH: &str = "Basic dXNlcjo=";

/// Default E2B microVM template identifier used when a generic OCI image tag is supplied.
pub const DEFAULT_E2B_TEMPLATE_ID: &str = "base";

/// Default port exposed by E2B's in-VM `envd` daemon.
pub const DEFAULT_ENVD_PORT: u16 = 49983;

const REDACTED_MARKER: &str = "[REDACTED]";
const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(60);

/// Per-sandbox `envd` session metadata cached between `create` and `destroy`.
///
/// `envd_access_token` is redacted in `Debug` output and cleared on `destroy`.
#[derive(Clone)]
struct SandboxSessionMeta {
    remote_sandbox_id: String,
    envd_base_url: String,
    envd_access_token: Option<String>,
    resources: ResourceSpec,
    observed_resources: Option<ResourceSpec>,
    created_at: Instant,
}

impl fmt::Debug for SandboxSessionMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxSessionMeta")
            .field("remote_sandbox_id", &self.remote_sandbox_id)
            .field("envd_base_url", &self.envd_base_url)
            .field(
                "envd_access_token",
                &self.envd_access_token.as_ref().map(|_| REDACTED_MARKER),
            )
            .field("resources", &self.resources)
            .finish()
    }
}

/// E2B Firecracker microVM [`SandboxProvider`] implementation (`Command` mode, `BillingModel::Uptime`).
pub struct E2bProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: E2bProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    client_domain: String,
    envd_base_url_override: Option<String>,
    auth_context: RequestAuthContext,
    sessions: RwLock<HashMap<String, SandboxSessionMeta>>,
}

impl fmt::Debug for E2bProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_sessions = self
            .sessions
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        f.debug_struct("E2bProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("default_template", &self.config.default_template)
            .field("client_domain", &self.client_domain)
            .field(
                "has_envd_base_url_override",
                &self.envd_base_url_override.is_some(),
            )
            .field("has_pricing_catalog", &self.pricing_catalog.is_some())
            .field("active_sessions", &active_sessions)
            .finish()
    }
}

impl E2bProvider {
    /// Constructs a new [`E2bProvider`] with the embedded `providers.toml` pricing catalog and
    /// standard E2B `Command`-mode capabilities.
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            E2bProviderConfig {
                enabled: true,
                ..E2bProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Constructs an [`E2bProvider`] with explicit [`E2bProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: E2bProviderConfig,
        pricing_catalog: Option<PricingCatalog>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(DEFAULT_CONTROL_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            capabilities: Self::default_capabilities(),
            credentials,
            http,
            config,
            pricing_catalog,
            client_domain: DEFAULT_E2B_CLIENT_DOMAIN.to_string(),
            envd_base_url_override: None,
            auth_context: RequestAuthContext::default(),
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Returns the static v0.1.0 [`CapabilityDescriptor`] for E2B sandboxes.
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
            worker_mode: false,
            gpu_models: Vec::new(),
            max_gpus: 0,
        }
    }

    /// Overrides the underlying `reqwest::Client`.
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.http = client;
        self
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Overrides the fallback E2B template identifier (defaults to `"base"`).
    pub fn with_default_template(mut self, template_id: impl Into<String>) -> Self {
        self.config.default_template = Some(template_id.into());
        self
    }

    /// Overrides the production `envd` client domain (defaults to `"e2b.dev"`).
    pub fn with_client_domain(mut self, domain: impl Into<String>) -> Self {
        self.client_domain = domain.into();
        self
    }

    /// Overrides the `envd` data-plane base URL (used for deterministic local `wiremock` suites).
    pub fn with_envd_base_url_override(mut self, url: impl Into<String>) -> Self {
        let trimmed = url.into().trim().trim_end_matches('/').to_string();
        self.envd_base_url_override = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    /// Sets the [`RequestAuthContext`] passed to [`CredentialSource::resolve`].
    pub fn with_auth_context(mut self, auth_context: RequestAuthContext) -> Self {
        self.auth_context = auth_context;
        self
    }

    /// Returns the number of currently tracked sandbox sessions in memory.
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Resolves an E2B `templateID` from `req.image`.
    ///
    /// Explicit `e2b://<template>` / `template:<template>` prefixes and bare template identifiers
    /// (e.g. `"code-interpreter-v1"`) are preserved; generic OCI container tags containing `:` or
    /// `/` (e.g. `"ubuntu:24.04"`, `"alpine:3.20"`) or empty strings fall back to
    /// `config.default_template` or `"base"`.
    pub fn resolve_template_id(&self, image: &str) -> String {
        let fallback = self
            .config
            .default_template
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_E2B_TEMPLATE_ID);

        let trimmed = image.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("default")
            || trimmed.eq_ignore_ascii_case("generic")
        {
            return fallback.to_string();
        }

        if let Some(explicit) = trimmed
            .strip_prefix("e2b://")
            .or_else(|| trimmed.strip_prefix("template:"))
        {
            let clean = explicit.trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
            return fallback.to_string();
        }

        if trimmed.contains(':') || trimmed.contains('/') {
            return fallback.to_string();
        }

        trimmed.to_string()
    }

    /// Pauses a running E2B sandbox via `POST {api_base_url}/sandboxes/{id}/pause`
    /// (`snapshot_pause_supported = true`).
    pub async fn pause(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let session = self.get_session(sandbox_id);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();

        if !is_valid_sandbox_id(sandbox_id) {
            return Err(self.sandbox_not_found_error(
                sandbox_id,
                SandboxOperation::Status,
                DiagnosticStep::Status,
                &resources_spec,
            ));
        }

        let remote_id = session
            .as_ref()
            .map(|s| s.remote_sandbox_id.clone())
            .unwrap_or_else(|| sandbox_id.to_string());

        let (api_key, api_base_url) = self.resolve_control_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Status,
            &resources_spec,
        )?;

        let url = format!("{api_base_url}/sandboxes/{remote_id}/pause");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .header("X-API-Key", api_key)
            .send()
            .await
            .map_err(|err| {
                self.map_transport_error(
                    &err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Status,
                    DiagnosticStep::Status,
                    &resources_spec,
                    ReceiptTimings::default(),
                )
            })?;

        let elapsed_ms = elapsed_millis(started);
        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            return Err(self.map_upstream_http_error(
                status_code,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Status,
                DiagnosticStep::Status,
                &resources_spec,
                ReceiptTimings::default(),
            ));
        }
        let _ = response.bytes().await;

        let active_duration_ms = session
            .as_ref()
            .map(|s| elapsed_millis(s.created_at))
            .unwrap_or(elapsed_ms);

        let status = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Command,
            state: SandboxState::Stopped,
            exit_code: None,
            active_duration_ms: Some(active_duration_ms),
            failure_code: None,
            resources: session.as_ref().and_then(|s| s.observed_resources.clone()),
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            active_duration_ms: Some(active_duration_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.build_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Status,
            false,
            &resources_spec,
            active_duration_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status, receipt))
    }

    fn resolve_control_credentials(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(String, String), HourglassError> {
        let safe_id = sandbox_id.filter(|id| is_valid_sandbox_id(id));
        let creds = self
            .credentials
            .resolve(PROVIDER_ID, &self.auth_context)
            .map_err(|err| {
                if err.receipt().is_some() {
                    err
                } else {
                    let outcome = err.to_receipt_outcome();
                    let receipt = self.build_receipt(
                        safe_id.clone(),
                        mode,
                        operation,
                        false,
                        resources_spec,
                        0,
                        ReceiptTimings::default(),
                        outcome,
                    );
                    err.with_receipt(receipt)
                }
            })?;

        match creds {
            ProviderCredentials::E2b {
                api_key,
                api_base_url,
            } => {
                let trimmed_key = api_key.trim().to_string();
                if trimmed_key.is_empty() {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::AuthFailed,
                        DiagnosticStep::Auth,
                    );
                    let receipt = self.build_receipt(
                        safe_id,
                        mode,
                        operation,
                        false,
                        resources_spec,
                        0,
                        ReceiptTimings::default(),
                        err.to_receipt_outcome(),
                    );
                    return Err(err.with_receipt(receipt));
                }
                let base = {
                    let candidate = self
                        .config
                        .api_base_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| api_base_url.trim());
                    let clean = candidate.trim_end_matches('/');
                    if clean.is_empty() {
                        DEFAULT_E2B_API_BASE_URL.to_string()
                    } else {
                        clean.to_string()
                    }
                };
                Ok((trimmed_key, base))
            }
            _ => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::AuthFailed,
                    DiagnosticStep::Auth,
                );
                let receipt = self.build_receipt(
                    safe_id,
                    mode,
                    operation,
                    false,
                    resources_spec,
                    0,
                    ReceiptTimings::default(),
                    err.to_receipt_outcome(),
                );
                Err(err.with_receipt(receipt))
            }
        }
    }

    fn construct_envd_base_url(
        &self,
        remote_sandbox_id: &str,
        client_id: Option<&str>,
        response_domain: Option<&str>,
    ) -> String {
        if let Some(override_url) = &self.envd_base_url_override {
            return override_url.clone();
        }

        let domain = response_domain
            .map(str::trim)
            .filter(|d| is_valid_domain(d))
            .unwrap_or(self.client_domain.as_str());

        let host_id = match client_id.map(str::trim).filter(|c| is_valid_sandbox_id(c)) {
            Some(cid) if !remote_sandbox_id.ends_with(&format!("-{cid}")) => {
                format!("{remote_sandbox_id}-{cid}")
            }
            _ => remote_sandbox_id.to_string(),
        };

        format!("https://{DEFAULT_ENVD_PORT}-{host_id}.{domain}")
    }

    fn apply_envd_auth(
        request: reqwest::RequestBuilder,
        session: &SandboxSessionMeta,
    ) -> reqwest::RequestBuilder {
        let request = request.header(reqwest::header::AUTHORIZATION, DEFAULT_ENVD_USER_BASIC_AUTH);
        if let Some(token) = session
            .envd_access_token
            .as_deref()
            .filter(|t| !t.is_empty())
        {
            request.header("X-Access-Token", token)
        } else {
            request
        }
    }

    fn get_session(&self, sandbox_id: &str) -> Option<SandboxSessionMeta> {
        self.sessions
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    fn require_session(
        &self,
        sandbox_id: &str,
        operation: SandboxOperation,
        step: DiagnosticStep,
    ) -> Result<SandboxSessionMeta, HourglassError> {
        self.get_session(sandbox_id).ok_or_else(|| {
            self.sandbox_not_found_error(sandbox_id, operation, step, &ResourceSpec::default())
        })
    }

    fn sandbox_not_found_error(
        &self,
        sandbox_id: &str,
        operation: SandboxOperation,
        step: DiagnosticStep,
        resources_spec: &ResourceSpec,
    ) -> HourglassError {
        let safe_id = if is_valid_sandbox_id(sandbox_id) {
            sandbox_id.to_string()
        } else {
            "<invalid>".to_string()
        };
        let mut err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
            provider_id: PROVIDER_ID.to_string(),
            sandbox_id: safe_id.clone(),
        });
        err.provider_id = Some(PROVIDER_ID.to_string());
        err.step = step;
        let receipt_id = is_valid_sandbox_id(sandbox_id).then(|| sandbox_id.to_string());
        let receipt = self.build_receipt(
            receipt_id,
            WorkloadMode::Command,
            operation,
            false,
            resources_spec,
            0,
            ReceiptTimings::default(),
            err.to_receipt_outcome(),
        );
        err.with_receipt(receipt)
    }

    fn build_cost(&self, resources: &ReceiptResources) -> ReceiptCost {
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
    fn build_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        metered_duration_ms: u64,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        let safe_sandbox_id = sandbox_id.filter(|id| is_valid_sandbox_id(id));
        let resources =
            ReceiptResources::from_spec_and_duration_ms(resources_spec, metered_duration_ms);
        let cost = self.build_cost(&resources);
        Receipt::new(
            safe_sandbox_id,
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

    #[allow(clippy::too_many_arguments)]
    fn map_upstream_http_error(
        &self,
        status_code: u16,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        step: DiagnosticStep,
        resources_spec: &ResourceSpec,
        timings: ReceiptTimings,
    ) -> HourglassError {
        let base_err = if status_code == 404
            && matches!(step, DiagnosticStep::Status | DiagnosticStep::Teardown)
        {
            let safe_id = sandbox_id
                .as_deref()
                .filter(|id| is_valid_sandbox_id(id))
                .unwrap_or("<unknown>")
                .to_string();
            let mut not_found = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                provider_id: PROVIDER_ID.to_string(),
                sandbox_id: safe_id,
            });
            not_found.provider_id = Some(PROVIDER_ID.to_string());
            not_found.step = step;
            not_found.upstream_status = Some(404);
            not_found
        } else {
            HourglassError::from_upstream_status(PROVIDER_ID, status_code, step)
        };

        let metered_ms = if base_err.failure_code() == FailureCode::ExecTimeout {
            timings.exec_ms.unwrap_or(0)
        } else {
            0
        };
        let receipt = self.build_receipt(
            sandbox_id,
            mode,
            operation,
            false,
            resources_spec,
            metered_ms,
            timings,
            base_err.to_receipt_outcome(),
        );
        base_err.with_receipt(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    fn map_transport_error(
        &self,
        err: &reqwest::Error,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        step: DiagnosticStep,
        resources_spec: &ResourceSpec,
        timings: ReceiptTimings,
    ) -> HourglassError {
        // Deliberately inspect only boolean classification flags on `reqwest::Error`;
        // never format `err` because reqwest error strings may include target URLs/queries.
        let code = if err.is_timeout() {
            match step {
                DiagnosticStep::Exec => FailureCode::ExecTimeout,
                DiagnosticStep::FileIo => FailureCode::FileIoError,
                _ => FailureCode::ProvisionTimeout,
            }
        } else if err.is_connect() {
            FailureCode::NetworkBlocked
        } else {
            match step {
                DiagnosticStep::FileIo => FailureCode::FileIoError,
                _ => FailureCode::InternalError,
            }
        };

        let base_err = HourglassError::provider(PROVIDER_ID, code, step);
        let metered_ms = if code == FailureCode::ExecTimeout {
            timings.exec_ms.unwrap_or(0)
        } else {
            0
        };
        let receipt = self.build_receipt(
            sandbox_id,
            mode,
            operation,
            false,
            resources_spec,
            metered_ms,
            timings,
            base_err.to_receipt_outcome(),
        );
        base_err.with_receipt(receipt)
    }
}

#[async_trait]
impl SandboxProvider for E2bProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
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
            let op = match req.mode {
                WorkloadMode::Command => SandboxOperation::Create,
                WorkloadMode::Worker => SandboxOperation::SpawnWorker,
            };
            let receipt = self.build_receipt(
                None,
                req.mode,
                op,
                false,
                &req.resources,
                0,
                ReceiptTimings::default(),
                err.to_receipt_outcome(),
            );
            return Err(err.with_receipt(receipt));
        }

        crate::adapters::common::resolve_provider_gpu_allocation(
            &self.capabilities,
            BillingModel::Uptime,
            self.pricing_catalog.as_ref(),
            req,
            SandboxOperation::Create,
            None,
        )?;

        let (api_key, api_base_url) = self.resolve_control_credentials(
            None,
            WorkloadMode::Command,
            SandboxOperation::Create,
            &req.resources,
        )?;

        let payload = E2bCreateSandboxWireRequest {
            template_id: self.resolve_template_id(&req.image),
            timeout: req.ttl_secs.max(1),
            // Two-plane credential isolation: populate guest `envVars` strictly from
            // `SecretEnvMap::expose_for_guest_injection()` — never inject `E2B_API_KEY`.
            env_vars: req.env.expose_for_guest_injection().clone(),
            auto_pause: false,
        };

        let url = format!("{api_base_url}/sandboxes");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .header("X-API-Key", api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|err| {
                self.map_transport_error(
                    &err,
                    None,
                    WorkloadMode::Command,
                    SandboxOperation::Create,
                    DiagnosticStep::Provision,
                    &req.resources,
                    ReceiptTimings::default(),
                )
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            // Unconditionally discard upstream response body so echoed guest `envVars`
            // or control-plane secrets can never leak into errors or receipts.
            let _ = response.bytes().await;
            return Err(self.map_upstream_http_error(
                status_code,
                None,
                WorkloadMode::Command,
                SandboxOperation::Create,
                DiagnosticStep::Provision,
                &req.resources,
                ReceiptTimings::default(),
            ));
        }

        let raw_bytes = response.bytes().await.map_err(|err| {
            self.map_transport_error(
                &err,
                None,
                WorkloadMode::Command,
                SandboxOperation::Create,
                DiagnosticStep::Provision,
                &req.resources,
                ReceiptTimings::default(),
            )
        })?;
        let provision_ms = elapsed_millis(started);

        let created: E2bCreateSandboxWireResponse =
            serde_json::from_slice(&raw_bytes).map_err(|_| {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Provision,
                );
                let receipt = self.build_receipt(
                    None,
                    WorkloadMode::Command,
                    SandboxOperation::Create,
                    false,
                    &req.resources,
                    0,
                    ReceiptTimings::default(),
                    err.to_receipt_outcome(),
                );
                err.with_receipt(receipt)
            })?;

        let remote_sandbox_id = created.sandbox_id.trim().to_string();
        if !is_valid_sandbox_id(&remote_sandbox_id) {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            let receipt = self.build_receipt(
                None,
                WorkloadMode::Command,
                SandboxOperation::Create,
                false,
                &req.resources,
                0,
                ReceiptTimings::default(),
                err.to_receipt_outcome(),
            );
            return Err(err.with_receipt(receipt));
        }

        let envd_base_url = self.construct_envd_base_url(
            &remote_sandbox_id,
            created.client_id.as_deref(),
            created.domain.as_deref(),
        );

        let observed_at_create = match (created.cpu_count, created.memory_mb) {
            (Some(vcpu), Some(memory_mb)) if vcpu.is_finite() && vcpu > 0.0 && memory_mb > 0 => {
                Some(ResourceSpec {
                    vcpu,
                    memory_mb,
                    disk_mb: None,
                    gpu: None,
                })
            }
            _ => None,
        };
        let metered_resources = observed_at_create
            .clone()
            .unwrap_or_else(|| req.resources.clone());
        let session = SandboxSessionMeta {
            remote_sandbox_id: remote_sandbox_id.clone(),
            envd_base_url,
            envd_access_token: created
                .envd_access_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            resources: metered_resources.clone(),
            observed_resources: observed_at_create,
            created_at: Instant::now(),
        };

        {
            let mut guard = self
                .sessions
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(remote_sandbox_id.clone(), session);
        }

        let cold_start = created.cold_start.unwrap_or(true);
        let handle = SandboxHandle {
            sandbox_id: remote_sandbox_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Command,
            state: SandboxState::Running,
            provider_instance_id: Some(remote_sandbox_id.clone()),
        };
        let timings = ReceiptTimings {
            provision_ms: Some(provision_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.build_receipt(
            Some(remote_sandbox_id),
            WorkloadMode::Command,
            SandboxOperation::Create,
            cold_start,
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
        let session =
            self.require_session(sandbox_id, SandboxOperation::Exec, DiagnosticStep::Exec)?;

        if req.argv.is_empty() || req.argv[0].is_empty() {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            );
            let receipt = self.build_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                &session.resources,
                0,
                ReceiptTimings::default(),
                err.to_receipt_outcome(),
            );
            return Err(err.with_receipt(receipt));
        }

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
            let receipt = self.build_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                &session.resources,
                0,
                timings,
                err.to_receipt_outcome(),
            );
            return Err(err.with_receipt(receipt));
        }

        let exec_timeout = req
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_EXEC_TIMEOUT);

        let cmd = req.argv[0].clone();
        let args = req.argv[1..].to_vec();
        let envs = req.env.expose_for_guest_injection().clone();
        let stdin_b64 = req
            .stdin
            .as_ref()
            .map(|bytes| BASE64_STANDARD.encode(bytes));

        let payload = EnvdExecWireRequest {
            argv: req.argv.clone(),
            cmd: cmd.clone(),
            args: args.clone(),
            cwd: req.cwd.clone(),
            envs: envs.clone(),
            timeout_ms: req.timeout_ms,
            stdin_b64,
            process: EnvdProcessSpec {
                cmd,
                args,
                cwd: req.cwd.clone(),
                envs,
            },
        };

        let connect_body = encode_connect_envelope(&payload).map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            );
            let receipt = self.build_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                &session.resources,
                0,
                ReceiptTimings::default(),
                err.to_receipt_outcome(),
            );
            err.with_receipt(receipt)
        })?;

        let url = format!("{}/process.Process/Start", session.envd_base_url);
        let started = Instant::now();

        let http_fut = async {
            let builder = Self::apply_envd_auth(self.http.post(&url), &session)
                .timeout(exec_timeout)
                .header(reqwest::header::CONTENT_TYPE, "application/connect+json")
                .header("Connect-Protocol-Version", "1")
                .body(connect_body);
            let response = builder.send().await?;
            let status = response.status();
            let content_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = response.bytes().await?;
            Ok::<(reqwest::StatusCode, Option<String>, bytes::Bytes), reqwest::Error>((
                status,
                content_type,
                body,
            ))
        };

        let (status, content_type, body) = match tokio::time::timeout(exec_timeout, http_fut).await
        {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(req_err)) => {
                let elapsed_ms = elapsed_millis(started);
                let timings = ReceiptTimings {
                    exec_ms: Some(elapsed_ms),
                    ..ReceiptTimings::default()
                };
                return Err(self.map_transport_error(
                    &req_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    DiagnosticStep::Exec,
                    &session.resources,
                    timings,
                ));
            }
            Err(_deadline_elapsed) => {
                let elapsed_ms = elapsed_millis(started);
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::ExecTimeout,
                    DiagnosticStep::Exec,
                );
                let timings = ReceiptTimings {
                    exec_ms: Some(elapsed_ms),
                    ..ReceiptTimings::default()
                };
                let receipt = self.build_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &session.resources,
                    elapsed_ms,
                    timings,
                    err.to_receipt_outcome(),
                );
                return Err(err.with_receipt(receipt));
            }
        };

        let elapsed_ms = elapsed_millis(started);
        if !status.is_success() {
            let timings = ReceiptTimings {
                exec_ms: Some(elapsed_ms),
                ..ReceiptTimings::default()
            };
            return Err(self.map_upstream_http_error(
                status.as_u16(),
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                DiagnosticStep::Exec,
                &session.resources,
                timings,
            ));
        }

        let parsed = parse_envd_exec_response(content_type.as_deref(), &body).map_err(|code| {
            let err = HourglassError::provider(PROVIDER_ID, code, DiagnosticStep::Exec);
            let timings = ReceiptTimings {
                exec_ms: Some(elapsed_ms),
                ..ReceiptTimings::default()
            };
            let receipt = self.build_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                &session.resources,
                elapsed_ms,
                timings,
                err.to_receipt_outcome(),
            );
            err.with_receipt(receipt)
        })?;

        let exec_ms = parsed.reported_exec_ms.unwrap_or(elapsed_ms);
        let timings = ReceiptTimings {
            exec_ms: Some(exec_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.build_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            &session.resources,
            exec_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(parsed.output, receipt))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session_opt = self.get_session(sandbox_id);
        let resources_spec = session_opt
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();

        validate_sandbox_file_path(&req.path).map_err(|mut err| {
            err.provider_id = Some(PROVIDER_ID.to_string());
            let receipt = self.build_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                false,
                &resources_spec,
                0,
                ReceiptTimings::default(),
                err.to_receipt_outcome(),
            );
            err.with_receipt(receipt)
        })?;

        let session = session_opt.ok_or_else(|| {
            self.sandbox_not_found_error(
                sandbox_id,
                SandboxOperation::WriteFile,
                DiagnosticStep::FileIo,
                &resources_spec,
            )
        })?;

        let boundary = format!("hourglass_e2b_{}", Uuid::new_v4().simple());
        let filename = safe_multipart_filename(&req.path);
        let multipart_body = encode_multipart_file_body(&boundary, &filename, &req.contents);
        let content_type = format!("multipart/form-data; boundary={boundary}");

        let url = format!("{}/files", session.envd_base_url);
        let started = Instant::now();
        let response = Self::apply_envd_auth(self.http.post(&url), &session)
            .query(&[("path", req.path.as_str()), ("username", "user")])
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(multipart_body)
            .send()
            .await
            .map_err(|err| {
                self.map_transport_error(
                    &err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    DiagnosticStep::FileIo,
                    &session.resources,
                    ReceiptTimings::default(),
                )
            })?;

        let file_io_ms = elapsed_millis(started);
        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            return Err(self.map_upstream_http_error(
                status_code,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                DiagnosticStep::FileIo,
                &session.resources,
                ReceiptTimings {
                    file_io_ms: Some(file_io_ms),
                    ..ReceiptTimings::default()
                },
            ));
        }
        let _ = response.bytes().await;

        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.build_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            false,
            &session.resources,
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
        let session_opt = self.get_session(sandbox_id);
        let resources_spec = session_opt
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();

        validate_sandbox_file_path(path).map_err(|mut err| {
            err.provider_id = Some(PROVIDER_ID.to_string());
            let receipt = self.build_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                false,
                &resources_spec,
                0,
                ReceiptTimings::default(),
                err.to_receipt_outcome(),
            );
            err.with_receipt(receipt)
        })?;

        let session = session_opt.ok_or_else(|| {
            self.sandbox_not_found_error(
                sandbox_id,
                SandboxOperation::ReadFile,
                DiagnosticStep::FileIo,
                &resources_spec,
            )
        })?;

        let url = format!("{}/files", session.envd_base_url);
        let started = Instant::now();
        let response = Self::apply_envd_auth(self.http.get(&url), &session)
            .query(&[("path", path), ("username", "user")])
            .send()
            .await
            .map_err(|err| {
                self.map_transport_error(
                    &err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    DiagnosticStep::FileIo,
                    &session.resources,
                    ReceiptTimings::default(),
                )
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            let file_io_ms = elapsed_millis(started);
            return Err(self.map_upstream_http_error(
                status_code,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                DiagnosticStep::FileIo,
                &session.resources,
                ReceiptTimings {
                    file_io_ms: Some(file_io_ms),
                    ..ReceiptTimings::default()
                },
            ));
        }

        let contents = response
            .bytes()
            .await
            .map_err(|err| {
                self.map_transport_error(
                    &err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    DiagnosticStep::FileIo,
                    &session.resources,
                    ReceiptTimings::default(),
                )
            })?
            .to_vec();
        let file_io_ms = elapsed_millis(started);

        let timings = ReceiptTimings {
            file_io_ms: Some(file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.build_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            false,
            &session.resources,
            file_io_ms,
            timings,
            ReceiptOutcome::success(),
        );
        let data = FileReadResponse {
            path: path.to_string(),
            contents,
        };
        Ok(OutcomeEnvelope::new(data, receipt))
    }

    async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let session = self.get_session(sandbox_id);
        let fallback_resources = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();

        if !is_valid_sandbox_id(sandbox_id) {
            return Err(self.sandbox_not_found_error(
                sandbox_id,
                SandboxOperation::Status,
                DiagnosticStep::Status,
                &fallback_resources,
            ));
        }

        let remote_id = session
            .as_ref()
            .map(|s| s.remote_sandbox_id.clone())
            .unwrap_or_else(|| sandbox_id.to_string());

        let (api_key, api_base_url) = self.resolve_control_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Status,
            &fallback_resources,
        )?;

        let url = format!("{api_base_url}/sandboxes/{remote_id}");
        let response = self
            .http
            .get(&url)
            .header("X-API-Key", api_key)
            .send()
            .await
            .map_err(|err| {
                self.map_transport_error(
                    &err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Status,
                    DiagnosticStep::Status,
                    &fallback_resources,
                    ReceiptTimings::default(),
                )
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            return Err(self.map_upstream_http_error(
                status_code,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Status,
                DiagnosticStep::Status,
                &fallback_resources,
                ReceiptTimings::default(),
            ));
        }

        let raw_bytes = response.bytes().await.map_err(|err| {
            self.map_transport_error(
                &err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Status,
                DiagnosticStep::Status,
                &fallback_resources,
                ReceiptTimings::default(),
            )
        })?;

        let detail: E2bSandboxDetailWireResponse =
            serde_json::from_slice(&raw_bytes).map_err(|_| {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Status,
                );
                let receipt = self.build_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Status,
                    false,
                    &fallback_resources,
                    0,
                    ReceiptTimings::default(),
                    err.to_receipt_outcome(),
                );
                err.with_receipt(receipt)
            })?;

        let state = map_e2b_sandbox_state(detail.state.as_deref());
        let known_status_resources = match (detail.cpu_count, detail.memory_mb, &session) {
            (Some(vcpu), Some(memory_mb), _) if vcpu.is_finite() && vcpu > 0.0 && memory_mb > 0 => {
                let obs = ResourceSpec {
                    vcpu,
                    memory_mb,
                    disk_mb: None,
                    gpu: None,
                };
                let mut guard = self
                    .sessions
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(existing) = guard.get_mut(sandbox_id) {
                    existing.observed_resources = Some(obs.clone());
                    existing.resources = obs.clone();
                }
                Some(obs)
            }
            (_, _, Some(s)) => s.observed_resources.clone(),
            _ => None,
        };
        let resources_spec = known_status_resources.clone().unwrap_or(fallback_resources);

        let active_duration_ms = detail
            .active_duration_ms
            .or_else(|| {
                detail.started_at.and_then(|started_at| {
                    let delta = Utc::now()
                        .signed_duration_since(started_at)
                        .num_milliseconds();
                    u64::try_from(delta.max(0)).ok()
                })
            })
            .or_else(|| session.as_ref().map(|s| elapsed_millis(s.created_at)))
            .unwrap_or(0);

        let failure_code = if state == SandboxState::Failed {
            Some(FailureCode::InternalError)
        } else {
            None
        };

        let status = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Command,
            state,
            exit_code: detail.exit_code,
            active_duration_ms: Some(active_duration_ms),
            failure_code,
            resources: known_status_resources,
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            active_duration_ms: Some(active_duration_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.build_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Status,
            false,
            &resources_spec,
            active_duration_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
        });
        let receipt = self.build_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            &ResourceSpec::default(),
            0,
            ReceiptTimings::default(),
            err.to_receipt_outcome(),
        );
        Err(err.with_receipt(receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.get_session(sandbox_id);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();

        if !is_valid_sandbox_id(sandbox_id) {
            return Err(self.sandbox_not_found_error(
                sandbox_id,
                SandboxOperation::Destroy,
                DiagnosticStep::Teardown,
                &resources_spec,
            ));
        }

        let remote_id = session
            .as_ref()
            .map(|s| s.remote_sandbox_id.clone())
            .unwrap_or_else(|| sandbox_id.to_string());

        let (api_key, api_base_url) = self.resolve_control_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Destroy,
            &resources_spec,
        )?;

        let url = format!("{api_base_url}/sandboxes/{remote_id}");
        let started = Instant::now();
        let response = self
            .http
            .delete(&url)
            .header("X-API-Key", api_key)
            .send()
            .await
            .map_err(|err| {
                self.map_transport_error(
                    &err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Destroy,
                    DiagnosticStep::Teardown,
                    &resources_spec,
                    ReceiptTimings::default(),
                )
            })?;

        let teardown_ms = elapsed_millis(started);
        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            return Err(self.map_upstream_http_error(
                status_code,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Destroy,
                DiagnosticStep::Teardown,
                &resources_spec,
                ReceiptTimings {
                    teardown_ms: Some(teardown_ms),
                    ..ReceiptTimings::default()
                },
            ));
        }
        let _ = response.bytes().await;

        let removed = {
            let mut guard = self
                .sessions
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(sandbox_id)
        };

        let uptime_ms = removed
            .as_ref()
            .or(session.as_ref())
            .map(|s| elapsed_millis(s.created_at))
            .unwrap_or(teardown_ms);

        let timings = ReceiptTimings {
            active_duration_ms: Some(uptime_ms),
            teardown_ms: Some(teardown_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.build_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Destroy,
            false,
            &resources_spec,
            uptime_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }
}

#[derive(Serialize)]
struct E2bCreateSandboxWireRequest {
    #[serde(rename = "templateID")]
    template_id: String,
    timeout: u64,
    #[serde(rename = "envVars")]
    env_vars: BTreeMap<String, String>,
    #[serde(rename = "autoPause")]
    auto_pause: bool,
}

#[derive(Deserialize)]
struct E2bCreateSandboxWireResponse {
    #[serde(rename = "sandboxID", alias = "sandbox_id", alias = "id")]
    sandbox_id: String,
    #[serde(default, rename = "clientID", alias = "client_id")]
    client_id: Option<String>,
    #[serde(default, rename = "envdAccessToken", alias = "envd_access_token")]
    envd_access_token: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default, rename = "coldStart", alias = "cold_start")]
    cold_start: Option<bool>,
    #[serde(default, rename = "cpuCount", alias = "cpu_count")]
    cpu_count: Option<f64>,
    #[serde(default, rename = "memoryMB", alias = "memory_mb")]
    memory_mb: Option<u64>,
}

#[derive(Deserialize)]
struct E2bSandboxDetailWireResponse {
    #[serde(default, alias = "status")]
    state: Option<String>,
    #[serde(default, rename = "startedAt", alias = "started_at")]
    started_at: Option<DateTime<Utc>>,
    #[serde(default, rename = "cpuCount", alias = "cpu_count")]
    cpu_count: Option<f64>,
    #[serde(default, rename = "memoryMB", alias = "memory_mb")]
    memory_mb: Option<u64>,
    #[serde(default, rename = "exitCode", alias = "exit_code")]
    exit_code: Option<i32>,
    #[serde(default, rename = "activeDurationMs", alias = "active_duration_ms")]
    active_duration_ms: Option<u64>,
}

#[derive(Serialize)]
struct EnvdExecWireRequest {
    argv: Vec<String>,
    cmd: String,
    args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    envs: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin_b64: Option<String>,
    process: EnvdProcessSpec,
}

#[derive(Serialize)]
struct EnvdProcessSpec {
    cmd: String,
    args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    envs: BTreeMap<String, String>,
}

struct ParsedExecResult {
    output: ExecOutput,
    reported_exec_ms: Option<u64>,
}

#[derive(Deserialize)]
struct EnvdExecWireResponse {
    #[serde(default, alias = "exitCode")]
    exit_code: Option<i32>,
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
    #[serde(default, alias = "stdoutB64")]
    stdout_b64: Option<String>,
    #[serde(default, alias = "stderrB64")]
    stderr_b64: Option<String>,
    #[serde(default, alias = "execMs")]
    exec_ms: Option<u64>,
    #[serde(default)]
    event: Option<EnvdProcessEvent>,
    #[serde(default)]
    events: Option<Vec<EnvdConnectFrame>>,
}

#[derive(Deserialize)]
struct EnvdConnectFrame {
    #[serde(default)]
    event: Option<EnvdProcessEvent>,
    #[serde(default)]
    error: Option<EnvdConnectError>,
}

#[derive(Deserialize)]
struct EnvdProcessEvent {
    #[serde(default)]
    data: Option<EnvdDataEvent>,
    #[serde(default)]
    end: Option<EnvdEndEvent>,
}

#[derive(Deserialize)]
struct EnvdDataEvent {
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
}

#[derive(Deserialize)]
struct EnvdEndEvent {
    #[serde(default, rename = "exitCode", alias = "exit_code")]
    exit_code: Option<i32>,
}

#[derive(Deserialize)]
struct EnvdConnectError {
    #[serde(default)]
    code: Option<String>,
}

fn parse_envd_exec_response(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<ParsedExecResult, FailureCode> {
    let is_connect = content_type
        .map(|ct| ct.to_ascii_lowercase().contains("application/connect+json"))
        .unwrap_or(false);

    if is_connect || looks_like_connect_envelope(body) {
        return parse_connect_stream_frames(body);
    }

    if let Ok(single) = serde_json::from_slice::<EnvdExecWireResponse>(body) {
        if let Some(frames) = single.events {
            return fold_connect_frames(frames);
        }
        if let Some(ev) = single.event {
            return fold_connect_frames(vec![EnvdConnectFrame {
                event: Some(ev),
                error: None,
            }]);
        }

        let stdout = match (single.stdout_b64, single.stdout) {
            (Some(b64), _) => BASE64_STANDARD
                .decode(b64.trim())
                .map_err(|_| FailureCode::Provider5xx)?,
            (None, Some(raw)) => raw.into_bytes(),
            (None, None) => Vec::new(),
        };
        let stderr = match (single.stderr_b64, single.stderr) {
            (Some(b64), _) => BASE64_STANDARD
                .decode(b64.trim())
                .map_err(|_| FailureCode::Provider5xx)?,
            (None, Some(raw)) => raw.into_bytes(),
            (None, None) => Vec::new(),
        };

        return Ok(ParsedExecResult {
            output: ExecOutput {
                exit_code: single.exit_code.unwrap_or(0),
                stdout,
                stderr,
            },
            reported_exec_ms: single.exec_ms,
        });
    }

    // Fallback: NDJSON stream of `StartResponse` objects.
    let mut frames = Vec::new();
    for line in body.split(|b| *b == b'\n') {
        let trimmed = trim_ascii_bytes(line);
        if trimmed.is_empty() {
            continue;
        }
        let frame: EnvdConnectFrame =
            serde_json::from_slice(trimmed).map_err(|_| FailureCode::Provider5xx)?;
        frames.push(frame);
    }
    if frames.is_empty() {
        return Err(FailureCode::Provider5xx);
    }
    fold_connect_frames(frames)
}

fn encode_connect_envelope<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    let json = serde_json::to_vec(value)?;
    let len = u32::try_from(json.len()).unwrap_or(u32::MAX);
    let mut framed = Vec::with_capacity(5 + json.len());
    framed.push(0x00);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&json);
    Ok(framed)
}

fn looks_like_connect_envelope(body: &[u8]) -> bool {
    if body.len() < 5 || !matches!(body[0], 0x00 | 0x02) {
        return false;
    }
    let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    5usize.saturating_add(len) <= body.len()
}

fn parse_connect_stream_frames(body: &[u8]) -> Result<ParsedExecResult, FailureCode> {
    let mut offset = 0usize;
    let mut frames = Vec::new();
    while offset < body.len() {
        if body.len() - offset < 5 {
            return Err(FailureCode::Provider5xx);
        }
        let flags = body[offset];
        let frame_len = u32::from_be_bytes([
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
            body[offset + 4],
        ]) as usize;
        offset += 5;
        if body.len() - offset < frame_len {
            return Err(FailureCode::Provider5xx);
        }
        let slice = &body[offset..offset + frame_len];
        offset += frame_len;
        if matches!(flags, 0x00 | 0x02) && !slice.is_empty() {
            let frame: EnvdConnectFrame =
                serde_json::from_slice(slice).map_err(|_| FailureCode::Provider5xx)?;
            frames.push(frame);
        }
    }
    fold_connect_frames(frames)
}

fn fold_connect_frames(frames: Vec<EnvdConnectFrame>) -> Result<ParsedExecResult, FailureCode> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<i32> = None;

    for frame in frames {
        if let Some(err) = frame.error {
            if let Some(code) = err.code.as_deref() {
                return Err(match code {
                    "deadline_exceeded" => FailureCode::ExecTimeout,
                    "unauthenticated" | "permission_denied" => FailureCode::AuthFailed,
                    "resource_exhausted" => FailureCode::QuotaExceeded,
                    _ => FailureCode::Provider5xx,
                });
            }
            return Err(FailureCode::Provider5xx);
        }
        if let Some(ev) = frame.event {
            if let Some(data) = ev.data {
                if let Some(out_b64) = data.stdout {
                    let bytes = BASE64_STANDARD
                        .decode(out_b64.trim())
                        .map_err(|_| FailureCode::Provider5xx)?;
                    stdout.extend_from_slice(&bytes);
                }
                if let Some(err_b64) = data.stderr {
                    let bytes = BASE64_STANDARD
                        .decode(err_b64.trim())
                        .map_err(|_| FailureCode::Provider5xx)?;
                    stderr.extend_from_slice(&bytes);
                }
            }
            if let Some(end) = ev.end {
                exit_code = Some(end.exit_code.unwrap_or(0));
            }
        }
    }

    Ok(ParsedExecResult {
        output: ExecOutput {
            exit_code: exit_code.unwrap_or(0),
            stdout,
            stderr,
        },
        reported_exec_ms: None,
    })
}

fn validate_sandbox_file_path(path: &str) -> Result<(), HourglassError> {
    if path.is_empty()
        || path == "/"
        || !path.starts_with('/')
        || path.contains('\0')
        || path.contains('\\')
        || path.contains('\r')
        || path.contains('\n')
        || path.split('/').any(|segment| segment == "..")
    {
        return Err(HourglassError::config(ConfigErrorKind::InvalidSandboxPath));
    }
    Ok(())
}

fn safe_multipart_filename(path: &str) -> String {
    let candidate = path.rsplit('/').next().unwrap_or("file.bin");
    let sanitized: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if sanitized.is_empty() {
        "file.bin".to_string()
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

fn map_e2b_sandbox_state(raw: Option<&str>) -> SandboxState {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("running") => SandboxState::Running,
        Some("pending") | Some("starting") => SandboxState::Pending,
        Some("draining") => SandboxState::Draining,
        Some("paused") | Some("stopped") | Some("killed") | Some("terminated") => {
            SandboxState::Stopped
        }
        Some("failed") | Some("error") => SandboxState::Failed,
        Some(_) => SandboxState::Running,
    }
}

fn is_valid_sandbox_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 128
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn trim_ascii_bytes(mut slice: &[u8]) -> &[u8] {
    while let Some((first, rest)) = slice.split_first() {
        if first.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = slice.split_last() {
        if last.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use serde_json::{json, Value};
    use wiremock::matchers::{any, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::*;
    use crate::config::HourglassConfig;
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_canary_scrubbing_conformance,
        run_mode_aware_conformance, DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;
    use crate::types::MeasurementVantage;

    const TEST_E2B_API_KEY: &str = "e2b_ctrl_api_key_secret_778899";
    const TEST_ENVD_ACCESS_TOKEN: &str = "envd_access_tok_secret_445566";

    #[derive(Default)]
    struct MockE2bState {
        next_id: AtomicUsize,
        sandboxes: Mutex<BTreeMap<String, MockSandboxRecord>>,
    }

    #[derive(Clone)]
    struct MockSandboxRecord {
        template_id: String,
        state: String,
        files: BTreeMap<String, Vec<u8>>,
        created_env_vars: BTreeMap<String, String>,
    }

    #[derive(Clone)]
    struct StatefulE2bMock {
        state: Arc<MockE2bState>,
        expected_api_key: String,
        issued_envd_token: String,
    }

    impl StatefulE2bMock {
        fn new() -> Self {
            Self {
                state: Arc::new(MockE2bState::default()),
                expected_api_key: TEST_E2B_API_KEY.to_string(),
                issued_envd_token: TEST_ENVD_ACCESS_TOKEN.to_string(),
            }
        }
    }

    impl Respond for StatefulE2bMock {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let req_path = request.url.path();
            let req_method = request.method.as_str();

            // Control-plane routes (`/sandboxes` and `/sandboxes/...`)
            if req_path == "/sandboxes" || req_path.starts_with("/sandboxes/") {
                let api_key = request
                    .headers
                    .get("X-API-Key")
                    .and_then(|v| v.to_str().ok());
                if api_key != Some(self.expected_api_key.as_str()) {
                    return ResponseTemplate::new(401).set_body_json(json!({
                        "code": 401,
                        "message": format!("unauthorized; expected {}", self.expected_api_key)
                    }));
                }

                if req_method == "POST" && req_path == "/sandboxes" {
                    let parsed: Value = match serde_json::from_slice(&request.body) {
                        Ok(v) => v,
                        Err(_) => return ResponseTemplate::new(400),
                    };
                    let template_id = parsed["templateID"]
                        .as_str()
                        .unwrap_or("missing")
                        .to_string();
                    let mut env_vars = BTreeMap::new();
                    if let Some(obj) = parsed["envVars"].as_object() {
                        for (k, v) in obj {
                            if let Some(s) = v.as_str() {
                                env_vars.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                    // Control-plane API key must NEVER appear inside guest `envVars`.
                    assert!(
                        !env_vars
                            .values()
                            .any(|v| v.contains(&self.expected_api_key)),
                        "E2B_API_KEY leaked into guest envVars payload"
                    );

                    let idx = self.state.next_id.fetch_add(1, Ordering::SeqCst) + 1;
                    let sbx_id = format!("sbx_e2b_{idx:04}");
                    self.state.sandboxes.lock().expect("mock lock").insert(
                        sbx_id.clone(),
                        MockSandboxRecord {
                            template_id: template_id.clone(),
                            state: "running".to_string(),
                            files: BTreeMap::new(),
                            created_env_vars: env_vars,
                        },
                    );

                    return ResponseTemplate::new(201).set_body_json(json!({
                        "sandboxID": sbx_id,
                        "templateID": template_id,
                        "clientID": "c1",
                        "envdVersion": "0.2.0",
                        "envdAccessToken": self.issued_envd_token,
                        "domain": "e2b.dev"
                    }));
                }

                if let Some(rest) = req_path.strip_prefix("/sandboxes/") {
                    if let Some(sbx_id) = rest.strip_suffix("/pause") {
                        if req_method == "POST" {
                            let mut guard = self.state.sandboxes.lock().expect("mock lock");
                            if let Some(rec) = guard.get_mut(sbx_id) {
                                rec.state = "paused".to_string();
                                return ResponseTemplate::new(204);
                            }
                            return ResponseTemplate::new(404);
                        }
                    }

                    let sbx_id = rest;
                    if req_method == "GET" {
                        let guard = self.state.sandboxes.lock().expect("mock lock");
                        if let Some(rec) = guard.get(sbx_id) {
                            return ResponseTemplate::new(200).set_body_json(json!({
                                "sandboxID": sbx_id,
                                "templateID": rec.template_id,
                                "clientID": "c1",
                                "startedAt": Utc::now().to_rfc3339(),
                                "cpuCount": 1,
                                "memoryMB": 512,
                                "state": rec.state
                            }));
                        }
                        return ResponseTemplate::new(404);
                    }

                    if req_method == "DELETE" {
                        let mut guard = self.state.sandboxes.lock().expect("mock lock");
                        if guard.remove(sbx_id).is_some() {
                            return ResponseTemplate::new(204);
                        }
                        return ResponseTemplate::new(404);
                    }
                }
            }

            // Data-plane `envd` routes (`/process.Process/Start` and `/files`)
            if req_path == "/process.Process/Start"
                || req_path == "/commands"
                || req_path == "/files"
            {
                // Verify two-plane separation: control-plane `X-API-Key` is NOT sent to guest `envd`,
                // while `X-Access-Token` carries `envdAccessToken` and `Authorization` carries Basic user.
                assert!(
                    request.headers.get("X-API-Key").is_none(),
                    "control-plane X-API-Key must never be sent to guest envd"
                );
                assert_eq!(
                    request
                        .headers
                        .get("Authorization")
                        .and_then(|v| v.to_str().ok()),
                    Some(DEFAULT_ENVD_USER_BASIC_AUTH)
                );
                let access_token = request
                    .headers
                    .get("X-Access-Token")
                    .and_then(|v| v.to_str().ok());
                if access_token != Some(self.issued_envd_token.as_str()) {
                    return ResponseTemplate::new(401).set_body_string(format!(
                        "invalid envd token; expected {}",
                        self.issued_envd_token
                    ));
                }

                if req_method == "POST"
                    && (req_path == "/process.Process/Start" || req_path == "/commands")
                {
                    let payload_bytes = if looks_like_connect_envelope(&request.body) {
                        &request.body[5..]
                    } else {
                        &request.body[..]
                    };
                    let parsed: Value = match serde_json::from_slice(payload_bytes) {
                        Ok(v) => v,
                        Err(_) => return ResponseTemplate::new(400),
                    };
                    if let Some(envs) = parsed["envs"].as_object() {
                        assert!(
                            !envs.values().any(|v| {
                                v.as_str()
                                    .map(|s| s.contains(&self.expected_api_key))
                                    .unwrap_or(false)
                            }),
                            "E2B_API_KEY leaked into exec envs"
                        );
                    }
                    let argv: Vec<String> = parsed["argv"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();

                    let stdout_bytes = simulate_guest_command(&argv);
                    let mut stream_body = encode_connect_envelope(&json!({
                        "event": {
                            "data": {
                                "stdout": BASE64_STANDARD.encode(&stdout_bytes)
                            }
                        }
                    }))
                    .expect("frame 1");
                    stream_body.extend_from_slice(
                        &encode_connect_envelope(&json!({
                            "event": {
                                "end": { "exitCode": 0 }
                            }
                        }))
                        .expect("frame 2"),
                    );
                    return ResponseTemplate::new(200)
                        .insert_header("Content-Type", "application/connect+json")
                        .set_body_bytes(stream_body);
                }

                if req_path == "/files" {
                    let file_path = request
                        .url
                        .query_pairs()
                        .find(|(k, _)| k == "path")
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default();

                    if req_method == "POST" {
                        let content_type = request
                            .headers
                            .get("Content-Type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let extracted =
                            match extract_multipart_file_bytes(content_type, &request.body) {
                                Some(bytes) => bytes,
                                None => return ResponseTemplate::new(400),
                            };
                        let mut guard = self.state.sandboxes.lock().expect("mock lock");
                        if let Some((_, rec)) = guard.iter_mut().next_back() {
                            rec.files.insert(file_path.clone(), extracted);
                            return ResponseTemplate::new(200).set_body_json(json!([
                                { "path": file_path, "type": "file" }
                            ]));
                        }
                        return ResponseTemplate::new(404);
                    }

                    if req_method == "GET" {
                        let guard = self.state.sandboxes.lock().expect("mock lock");
                        if let Some((_, rec)) = guard.iter().next_back() {
                            if let Some(bytes) = rec.files.get(&file_path) {
                                return ResponseTemplate::new(200).set_body_bytes(bytes.clone());
                            }
                        }
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "code": 404,
                            "message": "file not found"
                        }));
                    }
                }
            }

            ResponseTemplate::new(404)
        }
    }

    fn simulate_guest_command(argv: &[String]) -> Vec<u8> {
        if argv.len() >= 3 && argv[1] == "-c" {
            let script = argv[2].trim();
            if let Some(rest) = script.strip_prefix("printf ") {
                return rest
                    .trim_matches('\'')
                    .trim_matches('"')
                    .as_bytes()
                    .to_vec();
            }
            if let Some(rest) = script.strip_prefix("echo ") {
                let mut out = rest
                    .trim_matches('\'')
                    .trim_matches('"')
                    .as_bytes()
                    .to_vec();
                out.push(b'\n');
                return out;
            }
        }
        Vec::new()
    }

    fn extract_multipart_file_bytes(content_type: &str, body: &[u8]) -> Option<Vec<u8>> {
        let boundary = content_type
            .split(';')
            .map(str::trim)
            .find_map(|part| part.strip_prefix("boundary="))?
            .trim_matches('"');
        let header_end_marker = b"\r\n\r\n";
        let header_end = body
            .windows(header_end_marker.len())
            .position(|w| w == header_end_marker)?;
        let content_start = header_end + header_end_marker.len();
        let closing = format!("\r\n--{boundary}--").into_bytes();
        let content_end = body[content_start..]
            .windows(closing.len())
            .position(|w| w == closing.as_slice())?
            + content_start;
        Some(body[content_start..content_end].to_vec())
    }

    fn build_test_provider(api_base_url: &str, envd_base_url: Option<&str>) -> E2bProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.e2b.enabled = true;
        cfg.providers.e2b.api_base_url = Some(api_base_url.to_string());

        let env_map = BTreeMap::from([("E2B_API_KEY".to_string(), TEST_E2B_API_KEY.to_string())]);
        let cred_source = Arc::new(
            EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map)
                .expect("valid credential source"),
        );

        let provider = E2bProvider::with_config(
            cred_source,
            cfg.providers.e2b,
            Some(PricingCatalog::builtin().expect("builtin pricing catalog")),
        );
        match envd_base_url {
            Some(override_url) => provider.with_envd_base_url_override(override_url),
            None => provider,
        }
    }

    #[test]
    fn capabilities_and_template_resolution_match_spec() {
        let provider = build_test_provider("https://api.e2b.dev", None);
        let caps = provider.capabilities();
        assert_eq!(caps.provider_id, "e2b");
        assert_eq!(caps.os_environment, OsEnvironment::Linux);
        assert_eq!(caps.isolation_tier, IsolationTier::MicroVm);
        assert_eq!(caps.egress_modes, vec![EgressCapability::Full]);
        assert!(!caps.secret_proxy_supported);
        assert!(caps.zero_ambient_credentials);
        assert!(caps.warm_pool_supported);
        assert!(caps.snapshot_pause_supported);
        assert!(caps.command_mode);
        assert!(!caps.worker_mode);

        // Generic OCI container tags map to default `"base"` template, while explicit E2B
        // template IDs are preserved.
        assert_eq!(provider.resolve_template_id("ubuntu:24.04"), "base");
        assert_eq!(provider.resolve_template_id("alpine:3.20"), "base");
        assert_eq!(provider.resolve_template_id("ghcr.io/org/img:v1"), "base");
        assert_eq!(provider.resolve_template_id(""), "base");
        assert_eq!(
            provider.resolve_template_id("code-interpreter-v1"),
            "code-interpreter-v1"
        );
        assert_eq!(
            provider.resolve_template_id("e2b://custom-python-312"),
            "custom-python-312"
        );

        // Production envd URL construction without override.
        assert_eq!(
            provider.construct_envd_base_url("sbx_abc123", None, None),
            "https://49983-sbx_abc123.e2b.app"
        );
        assert_eq!(
            provider.construct_envd_base_url("sbx_abc123", Some("c9"), None),
            "https://49983-sbx_abc123-c9.e2b.app"
        );

        // Session metadata Debug output must redact `envd_access_token`.
        let session_meta = SandboxSessionMeta {
            remote_sandbox_id: "sbx_abc123".to_string(),
            envd_base_url: "https://49983-sbx_abc123.e2b.dev".to_string(),
            envd_access_token: Some(TEST_ENVD_ACCESS_TOKEN.to_string()),
            resources: ResourceSpec::default(),
            observed_resources: None,
            created_at: Instant::now(),
        };
        let meta_debug = format!("{session_meta:?}");
        assert!(!meta_debug.contains(TEST_ENVD_ACCESS_TOKEN));
        assert!(meta_debug.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn wiremock_mode_aware_conformance_passes_and_rejects_worker_mode() {
        let server = MockServer::start().await;
        let stateful = StatefulE2bMock::new();
        let shared_state = stateful.state.clone();
        Mock::given(any())
            .respond_with(stateful)
            .mount(&server)
            .await;

        let provider = build_test_provider(&server.uri(), Some(&server.uri()));
        let receipts = run_mode_aware_conformance(&provider, "ubuntu:24.04")
            .await
            .expect("E2B Command-mode conformance and Worker-mode rejection must pass");

        assert_eq!(receipts.len(), 6);
        for rcpt in &receipts {
            assert_eq!(rcpt.provider, "e2b");
            assert_eq!(rcpt.mode, WorkloadMode::Command);
            assert_eq!(rcpt.measurement_vantage, MeasurementVantage::InPath);
            assert_eq!(rcpt.cost.billing_model, BillingModel::Uptime);
            assert_eq!(
                rcpt.cost.pricing_catalog_version,
                crate::DEFAULT_PRICING_CATALOG_VERSION
            );
            assert!(rcpt.outcome.ok);
        }
        assert!(receipts[0].timings.provision_ms.is_some());
        assert!(receipts[1].timings.file_io_ms.is_some());
        assert!(receipts[2].timings.file_io_ms.is_some());
        assert!(receipts[3].timings.exec_ms.is_some());
        assert!(receipts[4].timings.active_duration_ms.is_some());
        assert!(receipts[5].timings.teardown_ms.is_some());
        assert_eq!(provider.active_session_count(), 0);
        assert!(shared_state.sandboxes.lock().expect("mock lock").is_empty());

        // Direct `create(WorkloadMode::Worker)` and `drain(...)` must also reject cleanly
        // with `CapabilityUnsatisfied` (`UnsupportedWorkloadMode`) and attach OutOfBand failure receipts.
        let worker_req = CreateSandboxRequest::worker(
            "ubuntu:24.04",
            vec!["/bin/sh".into(), "-c".into(), "sleep 10".into()],
        );
        let worker_err = provider
            .create(&worker_req)
            .await
            .expect_err("direct Worker create must fail");
        assert_eq!(
            worker_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(worker_err.diagnostic_step(), DiagnosticStep::CapabilityGate);
        assert_eq!(
            worker_err
                .receipt()
                .expect("failure receipt")
                .measurement_vantage,
            MeasurementVantage::OutOfBand
        );

        let drain_err = provider
            .drain("sbx_e2b_0001")
            .await
            .expect_err("drain on Command-only E2B must fail");
        assert_eq!(drain_err.failure_code(), FailureCode::CapabilityUnsatisfied);
    }

    #[tokio::test]
    async fn wiremock_canary_scrubbing_conformance_scrubs_guest_env_and_control_tokens() {
        let healthy_server = MockServer::start().await;
        let healthy_mock = StatefulE2bMock::new();
        let healthy_state = healthy_mock.state.clone();
        Mock::given(any())
            .respond_with(healthy_mock)
            .mount(&healthy_server)
            .await;

        let failing_500_server = MockServer::start().await;
        let toxic_body_500 = format!(
            "{{\"code\":500,\"message\":\"upstream crash: env={DEFAULT_CANARY_SECRET} api_key={TEST_E2B_API_KEY} envd={TEST_ENVD_ACCESS_TOKEN}\"}}"
        );
        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .respond_with(ResponseTemplate::new(500).set_body_string(toxic_body_500))
            .mount(&failing_500_server)
            .await;

        let healthy = build_test_provider(&healthy_server.uri(), Some(&healthy_server.uri()));
        let failing_500 =
            build_test_provider(&failing_500_server.uri(), Some(&failing_500_server.uri()));

        run_canary_scrubbing_conformance(
            &healthy,
            &failing_500,
            "ubuntu:24.04",
            DEFAULT_CANARY_SECRET,
        )
        .await
        .expect("canary scrubbing conformance suite must pass");

        // Also verify HTTP 400 echoing canary + E2B_API_KEY + envdAccessToken never leaks any secret,
        // and verify active session cache redacts `envdAccessToken` in `Debug`.
        let failing_400_server = MockServer::start().await;
        let toxic_body_400 = format!(
            "bad template request; envVars={DEFAULT_CANARY_SECRET}; X-API-Key={TEST_E2B_API_KEY}; token={TEST_ENVD_ACCESS_TOKEN}"
        );
        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .respond_with(ResponseTemplate::new(400).set_body_string(toxic_body_400))
            .mount(&failing_400_server)
            .await;

        let failing_400 =
            build_test_provider(&failing_400_server.uri(), Some(&failing_400_server.uri()));
        let mut req = CreateSandboxRequest::command("code-interpreter-v1");
        req.env.insert("SECRET_CANARY", DEFAULT_CANARY_SECRET);
        let err_400 = failing_400
            .create(&req)
            .await
            .expect_err("400 must return bounded error");
        for secret in [
            DEFAULT_CANARY_SECRET,
            TEST_E2B_API_KEY,
            TEST_ENVD_ACCESS_TOKEN,
        ] {
            assert_error_no_canary_leak(&err_400, secret, "upstream 400 create error");
        }

        // Create a live session on healthy server, inspect `Debug` output of `E2bProvider`, then pause & destroy.
        let created = healthy.create(&req).await.expect("create succeeds");
        let sbx_id = created.data.sandbox_id.clone();
        assert_eq!(healthy.active_session_count(), 1);
        {
            let guard = healthy_state.sandboxes.lock().expect("mock lock");
            let rec = guard.get(&sbx_id).expect("recorded mock sandbox");
            assert_eq!(rec.template_id, "code-interpreter-v1");
            assert_eq!(
                rec.created_env_vars
                    .get("SECRET_CANARY")
                    .map(String::as_str),
                Some(DEFAULT_CANARY_SECRET)
            );
            assert!(!rec.created_env_vars.contains_key("E2B_API_KEY"));
        }
        let provider_debug = format!("{healthy:?}");
        assert!(!provider_debug.contains(TEST_E2B_API_KEY));
        assert!(!provider_debug.contains(TEST_ENVD_ACCESS_TOKEN));
        assert!(!provider_debug.contains(DEFAULT_CANARY_SECRET));

        let paused = healthy.pause(&sbx_id).await.expect("pause succeeds");
        assert_eq!(paused.data.state, SandboxState::Stopped);
        assert_no_canary_leak(&paused, TEST_ENVD_ACCESS_TOKEN, "pause envelope");

        healthy.destroy(&sbx_id).await.expect("destroy succeeds");
        assert_eq!(healthy.active_session_count(), 0);
    }

    #[tokio::test]
    async fn wiremock_429_maps_to_retryable_quota_exceeded_and_401_to_auth_failed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .respond_with(ResponseTemplate::new(429).set_body_json(json!({
                "code": 429,
                "message": format!("rate limit exceeded for key {TEST_E2B_API_KEY}")
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "code": 401,
                "message": format!("invalid key {TEST_E2B_API_KEY}")
            })))
            .mount(&server)
            .await;

        let provider = build_test_provider(&server.uri(), Some(&server.uri()));
        let req = CreateSandboxRequest::command("base");

        let err_429 = provider.create(&req).await.expect_err("429 fails");
        assert_eq!(err_429.failure_code(), FailureCode::QuotaExceeded);
        assert_eq!(err_429.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(err_429.upstream_status, Some(429));
        assert!(err_429.is_retryable());
        assert_error_no_canary_leak(&err_429, TEST_E2B_API_KEY, "429 error");
        let rcpt_429 = err_429.receipt().expect("429 attaches failure receipt");
        assert!(!rcpt_429.outcome.ok);
        assert_eq!(
            rcpt_429.outcome.failure_code,
            Some(FailureCode::QuotaExceeded)
        );
        assert_eq!(rcpt_429.cost.catalog_estimated_cost_usd, 0.0);

        let err_401 = provider.create(&req).await.expect_err("401 fails");
        assert_eq!(err_401.failure_code(), FailureCode::AuthFailed);
        assert!(!err_401.is_retryable());
        assert_error_no_canary_leak(&err_401, TEST_E2B_API_KEY, "401 error");
    }

    #[tokio::test]
    async fn wiremock_exec_timeout_maps_client_deadline_and_504_to_exec_timeout() {
        let ctrl_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sandboxID": "sbx_timeout_01",
                "envdAccessToken": TEST_ENVD_ACCESS_TOKEN
            })))
            .mount(&ctrl_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/sandboxes/sbx_timeout_01"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&ctrl_server)
            .await;

        let envd_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/process.Process/Start"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(250))
                    .set_body_json(json!({ "exit_code": 0, "stdout": "too late" })),
            )
            .up_to_n_times(1)
            .mount(&envd_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/process.Process/Start"))
            .respond_with(ResponseTemplate::new(504).set_body_string("gateway timeout"))
            .mount(&envd_server)
            .await;

        let provider = build_test_provider(&ctrl_server.uri(), Some(&envd_server.uri()));
        let created = provider
            .create(&CreateSandboxRequest::command("base"))
            .await
            .expect("create succeeds");
        let sbx_id = created.data.sandbox_id;

        let mut slow_exec = ExecRequest::new(["/bin/sh", "-c", "sleep 5"]);
        slow_exec.timeout_ms = Some(40);
        let timeout_err = provider
            .exec(&sbx_id, &slow_exec)
            .await
            .expect_err("slow exec must time out");
        assert_eq!(timeout_err.failure_code(), FailureCode::ExecTimeout);
        assert_eq!(timeout_err.diagnostic_step(), DiagnosticStep::Exec);
        assert!(!timeout_err.is_retryable());
        let timeout_rcpt = timeout_err.receipt().expect("timeout receipt");
        assert!(timeout_rcpt.timings.exec_ms.is_some());
        assert_eq!(
            timeout_rcpt.outcome.failure_code,
            Some(FailureCode::ExecTimeout)
        );

        let gateway_exec = ExecRequest::new(["/bin/sh", "-c", "true"]);
        let err_504 = provider
            .exec(&sbx_id, &gateway_exec)
            .await
            .expect_err("504 maps to ExecTimeout");
        assert_eq!(err_504.failure_code(), FailureCode::ExecTimeout);
        assert_eq!(err_504.upstream_status, Some(504));

        provider.destroy(&sbx_id).await.expect("destroy succeeds");
    }

    #[tokio::test]
    async fn wiremock_binary_file_roundtrip_and_strict_path_traversal_rejection() {
        let ctrl_server = MockServer::start().await;
        Mock::given(any())
            .respond_with(StatefulE2bMock::new())
            .mount(&ctrl_server)
            .await;

        let envd_server = MockServer::start().await;
        Mock::given(any())
            .respond_with(StatefulE2bMock::new())
            .mount(&envd_server)
            .await;

        // Share stateful mock across control + envd by mounting on one server first for roundtrip,
        // and inspect request count on a separate envd server for path-traversal rejection.
        let unified = build_test_provider(&ctrl_server.uri(), Some(&ctrl_server.uri()));
        let created = unified
            .create(&CreateSandboxRequest::command("base"))
            .await
            .expect("create succeeds");
        let sbx_id = created.data.sandbox_id;

        // Full 256-byte binary payload including NUL, CRLF, and 0xFF bytes.
        let mut all_bytes: Vec<u8> = (0u8..=255u8).collect();
        all_bytes.extend_from_slice(b"\r\n--fake-boundary--\r\n\x00\xff");

        let write_env = unified
            .write_file(
                &sbx_id,
                &FileWriteRequest {
                    path: "/workspace/nested/binary blob.bin".to_string(),
                    contents: all_bytes.clone(),
                },
            )
            .await
            .expect("binary write_file succeeds");
        assert!(write_env.receipt.timings.file_io_ms.is_some());

        let read_env = unified
            .read_file(&sbx_id, "/workspace/nested/binary blob.bin")
            .await
            .expect("binary read_file succeeds");
        assert_eq!(read_env.data.contents, all_bytes);
        assert!(read_env.receipt.timings.file_io_ms.is_some());

        // Missing file maps 404 -> FileIoError.
        let missing_err = unified
            .read_file(&sbx_id, "/workspace/does_not_exist.bin")
            .await
            .expect_err("missing file must return FileIoError");
        assert_eq!(missing_err.failure_code(), FailureCode::FileIoError);
        assert_eq!(missing_err.diagnostic_step(), DiagnosticStep::FileIo);

        // Path traversal, null bytes, backslashes, relative paths, and root `/` must fail locally
        // BEFORE issuing any HTTP request to `envd`.
        let traversal_provider = build_test_provider(&ctrl_server.uri(), Some(&envd_server.uri()));
        let sbx_traversal = traversal_provider
            .create(&CreateSandboxRequest::command("base"))
            .await
            .expect("create succeeds")
            .data
            .sandbox_id;

        let invalid_paths = [
            "../etc/passwd",
            "/workspace/../etc/passwd",
            "/workspace/sub/../../etc/shadow",
            "/workspace/bad\0null.txt",
            "/workspace\\..\\windows",
            "relative/file.txt",
            "/",
            "",
        ];

        for bad_path in invalid_paths {
            let w_err = traversal_provider
                .write_file(
                    &sbx_traversal,
                    &FileWriteRequest {
                        path: bad_path.to_string(),
                        contents: b"nope".to_vec(),
                    },
                )
                .await
                .expect_err("invalid write path must be rejected");
            assert_eq!(w_err.failure_code(), FailureCode::FileIoError);
            assert_eq!(w_err.diagnostic_step(), DiagnosticStep::FileIo);
            assert!(w_err.receipt().is_some());

            let r_err = traversal_provider
                .read_file(&sbx_traversal, bad_path)
                .await
                .expect_err("invalid read path must be rejected");
            assert_eq!(r_err.failure_code(), FailureCode::FileIoError);
            assert_eq!(r_err.diagnostic_step(), DiagnosticStep::FileIo);
            assert!(r_err.receipt().is_some());
        }

        let envd_requests = envd_server
            .received_requests()
            .await
            .expect("wiremock request recording enabled");
        assert!(
            envd_requests.is_empty(),
            "path traversal / null-byte validation must reject locally with zero envd HTTP calls"
        );

        traversal_provider
            .destroy(&sbx_traversal)
            .await
            .expect("destroy succeeds");
        unified.destroy(&sbx_id).await.expect("destroy succeeds");

        // After destroy, session metadata is purged and subsequent exec fails with SandboxNotFound.
        let post_destroy_err = unified
            .exec(&sbx_id, &ExecRequest::new(["/bin/true"]))
            .await
            .expect_err("exec after destroy must fail");
        assert_eq!(post_destroy_err.failure_code(), FailureCode::Aborted);
    }

    #[tokio::test]
    async fn e2b_create_receipt_meters_and_estimates_cost_from_observed_allocation() {
        let ctrl_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sandboxID": "sbx_e2b_alloc_01",
                "clientID": "cli01",
                "envdAccessToken": TEST_ENVD_ACCESS_TOKEN,
                "coldStart": true,
                "cpuCount": 2.0,
                "memoryMB": 1024
            })))
            .mount(&ctrl_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/sandboxes/sbx_e2b_alloc_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sandboxID": "sbx_e2b_alloc_01",
                "state": "running"
            })))
            .mount(&ctrl_server)
            .await;

        let provider = build_test_provider(&ctrl_server.uri(), None);
        let mut req = CreateSandboxRequest::command("base");
        req.resources = ResourceSpec::new(1.0, 512);

        let created = provider.create(&req).await.expect("create succeeds");
        assert_eq!(created.receipt.resources.vcpu, 2.0);
        assert_eq!(created.receipt.resources.memory_mb, 1024);

        let requested_only_rcpt = provider.build_receipt(
            Some("sbx_e2b_alloc_01".to_string()),
            WorkloadMode::Command,
            SandboxOperation::Create,
            true,
            &req.resources,
            created.receipt.timings.provision_ms.unwrap_or(1),
            created.receipt.timings.clone(),
            ReceiptOutcome::success(),
        );
        assert!(
            created.receipt.cost.catalog_estimated_cost_usd
                > requested_only_rcpt.cost.catalog_estimated_cost_usd
                || created.receipt.timings.provision_ms == Some(0),
            "create receipt cost must reflect observed 2 vCPU / 1024 MiB allocation"
        );

        let status_out = provider
            .status("sbx_e2b_alloc_01")
            .await
            .expect("status retains create allocation");
        assert_eq!(
            status_out.data.resources,
            Some(ResourceSpec::new(2.0, 1024))
        );
        assert_eq!(status_out.receipt.resources.vcpu, 2.0);
        assert_eq!(status_out.receipt.resources.memory_mb, 1024);
    }
}
