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
use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::adapters::common::{
    argv_to_posix_command, build_provider_receipt, elapsed_ms, is_valid_sandbox_id,
    map_reqwest_transport_error, map_upstream_http_status, normalize_workspace_path,
    percent_encode_component, require_valid_sandbox_id, validate_exec_argv,
};
use crate::config::{DaytonaProviderConfig, PricingCatalog};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
    ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment,
    OutcomeEnvelope, Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec, SandboxHandle,
    SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Daytona Sandboxes.
pub const PROVIDER_ID: &str = "daytona";

#[derive(Debug, Clone)]
struct DaytonaSession {
    mode: WorkloadMode,
    toolbox_base_url: Option<String>,
    resources: ResourceSpec,
    created_at: Instant,
}

/// Daytona [`SandboxProvider`] implementation (`Linux`, `Container`, `Uptime`).
pub struct DaytonaProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: DaytonaProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    sessions: RwLock<HashMap<String, DaytonaSession>>,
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
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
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
                self.attach_failure_receipt(err, sandbox_id.clone(), mode, operation, resources_spec)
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
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DaytonaCreateResponse {
    id: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    toolbox_proxy_url: Option<String>,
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
struct DaytonaGetResponse {
    id: String,
    #[serde(default)]
    state: Option<String>,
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

        let (api_key, api_base, _toolbox_base, target) =
            self.resolve_creds(None, req.mode, operation, &req.resources)?;

        let resolved_image = {
            let trimmed = req.image.trim();
            if let Some(explicit) = trimmed.strip_prefix("daytona://") {
                (!explicit.is_empty()).then_some(explicit)
            } else if trimmed.is_empty()
                || (req.mode == WorkloadMode::Command
                    && (trimmed.starts_with("alpine:")
                        || trimmed.starts_with("ubuntu:")
                        || trimmed.starts_with("debian:")
                        || trimmed.starts_with("busybox:")))
            {
                None
            } else {
                Some(trimmed)
            }
        };

        let payload = DaytonaCreateRequest {
            image: resolved_image,
            env: req.env.expose_for_guest_injection(),
            network_block_all,
            auto_stop_interval: (req.ttl_secs / 60).max(1),
            target: target.as_deref(),
            entrypoint: (req.mode == WorkloadMode::Worker && !req.entrypoint.is_empty())
                .then_some(req.entrypoint.as_slice()),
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
                self.attach_failure_receipt(hg_err, None, req.mode, operation, &req.resources)
            })?;

        if !response.status().is_success() {
            let code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(PROVIDER_ID, code, None, DiagnosticStep::Provision);
            return Err(self.attach_failure_receipt(
                hg_err,
                None,
                req.mode,
                operation,
                &req.resources,
            ));
        }

        let created: DaytonaCreateResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &req.resources)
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
                &req.resources,
            ));
        }

        let session_toolbox = created
            .toolbox_proxy_url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());

        let provision_ms = elapsed_ms(started).max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                created.id.clone(),
                DaytonaSession {
                    mode: req.mode,
                    toolbox_base_url: session_toolbox,
                    resources: req.resources.clone(),
                    created_at: Instant::now(),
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
            &req.resources,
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
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();
        if let Some(s) = &session {
            if s.mode != WorkloadMode::Command {
                return Err(HourglassError::config(
                    ConfigErrorKind::UnsupportedWorkloadMode {
                        provider_id: PROVIDER_ID.to_string(),
                        mode: WorkloadMode::Command,
                    },
                ));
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

        let (api_key, _api_base, toolbox_base, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &resources_spec,
        )?;

        let payload = DaytonaProcessExecRequest {
            command: argv_to_posix_command(&req.argv, None),
            cwd: req.cwd.as_deref(),
            env: req.env.expose_for_guest_injection(),
            timeout: req.timeout_ms.map(|ms| (ms / 1000).max(1)),
        };

        let effective_toolbox = session
            .as_ref()
            .and_then(|s| s.toolbox_base_url.as_deref())
            .unwrap_or(&toolbox_base);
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
            let hg_err = map_upstream_http_status(
                PROVIDER_ID,
                code,
                Some(sandbox_id),
                DiagnosticStep::Exec,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
        }

        let parsed: DaytonaProcessExecResponse = response.json().await.map_err(|_| {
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
        let exec_ms = elapsed_ms(started).max(1);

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
            exec_ms,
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
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
            .unwrap_or_default();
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

        let (api_key, _api_base, toolbox_base, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &resources_spec,
        )?;

        let effective_toolbox = session
            .as_ref()
            .and_then(|s| s.toolbox_base_url.as_deref())
            .unwrap_or(&toolbox_base);
        let encoded_path = percent_encode_component(&canonical_path);
        let url = format!("{effective_toolbox}/{sandbox_id}/files/upload?path={encoded_path}");
        let started = Instant::now();
        let response = self
            .http
            .post(&url)
            .bearer_auth(&api_key)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(req.contents.clone())
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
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

        let (api_key, _api_base, toolbox_base, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &resources_spec,
        )?;

        let effective_toolbox = session
            .as_ref()
            .and_then(|s| s.toolbox_base_url.as_deref())
            .unwrap_or(&toolbox_base);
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
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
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

        let contents = response
            .bytes()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources_spec,
                )
            })?
            .to_vec();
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
        let mode = session
            .as_ref()
            .map(|s| s.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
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
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Status);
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
        let active_ms = session
            .as_ref()
            .map(|s| elapsed_ms(s.created_at).max(1))
            .unwrap_or(1);
        let status_out = SandboxStatus {
            sandbox_id: parsed.id,
            provider_id: PROVIDER_ID.to_string(),
            mode,
            state: map_daytona_state(parsed.state.as_deref()),
            exit_code: None,
            active_duration_ms: Some(active_ms),
            failure_code: None,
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
            &resources_spec,
            active_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let resources_spec = self
            .session(sandbox_id)
            .map(|s| s.resources)
            .unwrap_or_default();
        require_valid_sandbox_id(PROVIDER_ID, sandbox_id, DiagnosticStep::Drain).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            )
        })?;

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
                let hg_err =
                    map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::Drain);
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
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state: SandboxState::Stopped,
            exit_code: None,
            active_duration_ms: None,
            failure_code: None,
        };
        let timings = ReceiptTimings {
            drain_ms: Some(drain_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            &resources_spec,
            drain_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let session = self.session(sandbox_id);
        let mode = session
            .as_ref()
            .map(|s| s.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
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
        // Poll until Daytona confirms 404 or terminal state (`destroyed` / `deleted` / `stopped`)
        // before sealing the teardown receipt.
        for _ in 0..30 {
            if let Ok(check) = self.http.get(&url).bearer_auth(&api_key).send().await {
                if check.status() == reqwest::StatusCode::NOT_FOUND {
                    break;
                }
                if let Ok(info) = check.json::<DaytonaGetResponse>().await {
                    if matches!(
                        info.state
                            .as_deref()
                            .map(|s| s.trim().to_ascii_lowercase())
                            .as_deref(),
                        Some("destroyed" | "deleted" | "stopped")
                    ) {
                        break;
                    }
                } else {
                    break;
                }
            } else {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id);

        let teardown_ms = elapsed_ms(started).max(1);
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
            teardown_ms,
            timings,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HourglassConfig;
    use crate::conformance::{
        DEFAULT_CANARY_SECRET, assert_error_no_canary_leak, assert_no_canary_leak,
        run_command_conformance, run_worker_conformance,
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
        let env_map = BTreeMap::from([(
            "DAYTONA_API_KEY".to_string(),
            TEST_DAYTONA_KEY.to_string(),
        )]);
        let creds = Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        DaytonaProvider::with_config(creds, cfg.providers.daytona, PricingCatalog::builtin().ok())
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
                self.0.lock().unwrap().insert(p, req.body.clone());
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
    }
}
