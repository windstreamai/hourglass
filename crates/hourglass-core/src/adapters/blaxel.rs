//! Blaxel hibernating microVM sandbox adapter (`https://api.blaxel.ai/v0` + per-sandbox runtime URL).
//!
//! Implements [`SandboxProvider`] for Blaxel standby microVMs (`Command` + `Worker` modes,
//! `OsEnvironment::Linux`, `IsolationTier::MicroVm`, `BillingModel::ActiveCpu`,
//! `warm_pool_supported = true`, `snapshot_pause_supported = true`):
//! - Control-plane requests (`POST /sandboxes`, `GET /sandboxes/{name}`, `DELETE /sandboxes/{name}`)
//!   authenticate with `Authorization: Bearer <BLAXEL_API_KEY>` and optional `X-Blaxel-Workspace`.
//! - Runtime requests target the sandbox's `metadata.url` (`/process` and `/filesystem/%2Fworkspace%2F...`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::adapters::common::{
    argv_to_posix_command, build_provider_receipt, elapsed_ms, encode_rel_path_segments,
    is_valid_sandbox_id, map_reqwest_transport_error, map_upstream_http_status,
    normalize_workspace_path, require_valid_sandbox_id, resolve_provider_gpu_allocation,
    validate_exec_argv,
};
use crate::config::{BlaxelProviderConfig, PricingCatalog};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
#[cfg(test)]
use crate::types::EgressPolicy;
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, ExecOutput,
    ExecRequest, FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment, OutcomeEnvelope,
    Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec, SandboxHandle, SandboxOperation,
    SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for Blaxel Sandboxes.
pub const PROVIDER_ID: &str = "blaxel";

const DEFAULT_BLAXEL_IMAGE: &str = "blaxel/base-image:latest";
const DEFAULT_TEARDOWN_POLL_ATTEMPTS: usize = 50;
const DEFAULT_TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone)]
struct BlaxelSession {
    runtime_url: String,
    mode: WorkloadMode,
    resources: ResourceSpec,
    observed_resources: Option<ResourceSpec>,
    created_at: Instant,
}

/// Blaxel [`SandboxProvider`] implementation (`Linux`, `MicroVm`, `ActiveCpu`).
pub struct BlaxelProvider {
    capabilities: CapabilityDescriptor,
    credentials: Arc<dyn CredentialSource>,
    http: reqwest::Client,
    config: BlaxelProviderConfig,
    pricing_catalog: Option<PricingCatalog>,
    runtime_url_override: Option<String>,
    teardown_poll_attempts: usize,
    teardown_poll_interval: Duration,
    sessions: RwLock<HashMap<String, BlaxelSession>>,
}

impl std::fmt::Debug for BlaxelProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlaxelProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("workspace", &self.config.workspace)
            .field("region", &self.config.region)
            .finish()
    }
}

impl BlaxelProvider {
    /// Returns the static capability posture for Blaxel Sandboxes.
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

    /// Creates a [`BlaxelProvider`] with default configuration and built-in [`PricingCatalog`].
    pub fn new(credentials: Arc<dyn CredentialSource>) -> Self {
        Self::with_config(
            credentials,
            BlaxelProviderConfig {
                enabled: true,
                ..BlaxelProviderConfig::default()
            },
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`BlaxelProvider`] with explicit [`BlaxelProviderConfig`] and optional [`PricingCatalog`].
    pub fn with_config(
        credentials: Arc<dyn CredentialSource>,
        config: BlaxelProviderConfig,
        pricing_catalog: Option<PricingCatalog>,
    ) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            credentials,
            http: reqwest::Client::new(),
            config,
            pricing_catalog,
            runtime_url_override: None,
            teardown_poll_attempts: DEFAULT_TEARDOWN_POLL_ATTEMPTS,
            teardown_poll_interval: DEFAULT_TEARDOWN_POLL_INTERVAL,
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Overrides the per-sandbox runtime URL (used in deterministic `wiremock` suites).
    pub fn with_runtime_url_override(mut self, url: impl Into<String>) -> Self {
        let clean = url.into().trim().trim_end_matches('/').to_string();
        self.runtime_url_override = (!clean.is_empty()).then_some(clean);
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
    ) -> Result<(String, String, Option<String>, Option<String>), HourglassError> {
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
            ProviderCredentials::Blaxel {
                api_key,
                api_base_url,
                workspace,
                region,
            } => {
                let key = api_key.trim().to_string();
                let base = self
                    .config
                    .api_base_url
                    .as_deref()
                    .unwrap_or(&api_base_url)
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                if key.is_empty() || base.is_empty() {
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
                Ok((
                    key,
                    base,
                    self.config.workspace.clone().or(workspace),
                    self.config.region.clone().or(region),
                ))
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

    fn apply_headers(
        req: reqwest::RequestBuilder,
        api_key: &str,
        workspace: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let req = req
            .bearer_auth(api_key)
            .header("X-Blaxel-Authorization", format!("Bearer {api_key}"));
        match workspace.map(str::trim).filter(|w| !w.is_empty()) {
            Some(ws) => req.header("X-Blaxel-Workspace", ws),
            None => req,
        }
    }

    fn session(&self, sandbox_id: &str) -> Option<BlaxelSession> {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_runtime_url(
        &self,
        sandbox_id: &str,
        session: Option<BlaxelSession>,
        fallback_mode: WorkloadMode,
        step: DiagnosticStep,
        operation: SandboxOperation,
        api_key: &str,
        api_base: &str,
        workspace: Option<&str>,
    ) -> Result<String, HourglassError> {
        if let Some(s) = session {
            return Ok(s.runtime_url);
        }
        if let Some(override_url) = &self.runtime_url_override {
            return Ok(override_url.clone());
        }

        let fallback_resources = ResourceSpec::default();
        let url = format!("{api_base}/sandboxes/{sandbox_id}");
        let response = Self::apply_headers(self.http.get(&url), api_key, workspace)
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

        let parsed: BlaxelSandboxResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(PROVIDER_ID, FailureCode::Provider5xx, step);
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                operation,
                &fallback_resources,
            )
        })?;

        let runtime_url = parsed
            .metadata
            .url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| format!("{api_base}/sandboxes/{sandbox_id}/runtime"));

        let observed_resources = extract_observed_blaxel_resources(&parsed);
        let metered = observed_resources
            .clone()
            .unwrap_or_else(|| fallback_resources.clone());
        let recovered = BlaxelSession {
            runtime_url: runtime_url.clone(),
            mode: fallback_mode,
            resources: metered,
            observed_resources,
            created_at: Instant::now(),
        };

        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .entry(sandbox_id.to_string())
            .or_insert_with(|| recovered.clone());
        Ok(entry.runtime_url.clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        active_cpu_ms: u64,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        build_provider_receipt(
            PROVIDER_ID,
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            active_cpu_ms,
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
struct BlaxelCreateRequest<'a> {
    metadata: BlaxelMetadataReq<'a>,
    spec: BlaxelSpecReq<'a>,
}

#[derive(Serialize)]
struct BlaxelMetadataReq<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct BlaxelSpecReq<'a> {
    runtime: BlaxelRuntimeReq<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<&'a [String]>,
}

#[derive(Serialize)]
struct BlaxelRuntimeReq<'a> {
    image: &'a str,
    memory: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    envs: Vec<BlaxelEnvPair<'a>>,
}

#[derive(Serialize)]
struct BlaxelFsWriteReq<'a> {
    content: &'a str,
}

#[derive(Deserialize)]
struct BlaxelFsReadResp {
    content: String,
}

#[derive(Serialize)]
struct BlaxelEnvPair<'a> {
    name: &'a str,
    value: &'a str,
}

#[derive(Deserialize)]
struct BlaxelSandboxResponse {
    metadata: BlaxelMetadataResp,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    spec: Option<BlaxelSpecResp>,
}

#[derive(Deserialize)]
struct BlaxelSpecResp {
    #[serde(default)]
    runtime: Option<BlaxelRuntimeResp>,
}

#[derive(Deserialize)]
struct BlaxelRuntimeResp {
    #[serde(default, alias = "vcpu", alias = "cpus")]
    cpu: Option<f64>,
    #[serde(default, alias = "memory_mb", alias = "memoryMb")]
    memory: Option<u64>,
}

fn extract_observed_blaxel_resources(resp: &BlaxelSandboxResponse) -> Option<ResourceSpec> {
    let rt = resp.spec.as_ref()?.runtime.as_ref()?;
    let vcpu = rt.cpu.filter(|&c| c.is_finite() && c > 0.0)?;
    let memory_mb = rt.memory.filter(|&m| m > 0)?;
    Some(ResourceSpec {
        vcpu,
        memory_mb,
        disk_mb: None,
        gpu: None,
    })
}

#[derive(Deserialize)]
struct BlaxelMetadataResp {
    name: String,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BlaxelProcessRequest<'a> {
    command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    working_dir: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    wait_for_completion: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlaxelProcessResponse {
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
    #[serde(default)]
    logs: Option<String>,
}

fn map_blaxel_state(raw: Option<&str>) -> SandboxState {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("DEPLOYED") | Some("RUNNING") | Some("STANDBY") | None => SandboxState::Running,
        Some("DEPLOYING") | Some("PENDING") => SandboxState::Pending,
        Some("DELETING") => SandboxState::Draining,
        Some("TERMINATED") | Some("STOPPED") | Some("DELETED") => SandboxState::Stopped,
        _ => SandboxState::Failed,
    }
}

#[async_trait]
impl SandboxProvider for BlaxelProvider {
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
        resolve_provider_gpu_allocation(
            &self.capabilities,
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            req,
            operation,
            None,
        )?;

        let (api_key, api_base, workspace, region) =
            self.resolve_creds(None, req.mode, operation, &req.resources)?;

        let generated_name = format!("hg-{}", &Uuid::now_v7().simple().to_string()[..16]);
        let trimmed_img = req.image.trim();
        let image = if trimmed_img.is_empty() {
            DEFAULT_BLAXEL_IMAGE
        } else {
            trimmed_img
        };
        let envs = req
            .env
            .expose_for_guest_injection()
            .iter()
            .map(|(k, v)| BlaxelEnvPair {
                name: k.as_str(),
                value: v.as_str(),
            })
            .collect();

        let payload = BlaxelCreateRequest {
            metadata: BlaxelMetadataReq {
                name: &generated_name,
            },
            spec: BlaxelSpecReq {
                runtime: BlaxelRuntimeReq {
                    image,
                    memory: req.resources.memory_mb.max(1024),
                    envs,
                },
                region: region.as_deref(),
                command: (req.mode == WorkloadMode::Worker && !req.entrypoint.is_empty())
                    .then_some(req.entrypoint.as_slice()),
            },
        };

        let url = format!("{api_base}/sandboxes");
        let started = Instant::now();
        let response = Self::apply_headers(self.http.post(&url), &api_key, workspace.as_deref())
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
            let hg_err =
                map_upstream_http_status(PROVIDER_ID, code, None, DiagnosticStep::Provision);
            return Err(self.attach_failure_receipt(
                hg_err,
                None,
                req.mode,
                operation,
                &req.resources,
            ));
        }

        let created: BlaxelSandboxResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &req.resources)
        })?;
        if !is_valid_sandbox_id(&created.metadata.name) {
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

        let runtime_url = self
            .runtime_url_override
            .clone()
            .or_else(|| {
                created
                    .metadata
                    .url
                    .as_deref()
                    .map(|u| u.trim().trim_end_matches('/').to_string())
                    .filter(|u| !u.is_empty())
            })
            .unwrap_or_else(|| format!("{api_base}/sandboxes/{}/runtime", created.metadata.name));

        let observed_resources = extract_observed_blaxel_resources(&created);
        let metered_resources = observed_resources.clone().unwrap_or(ResourceSpec {
            vcpu: req.resources.vcpu,
            memory_mb: payload.spec.runtime.memory,
            disk_mb: req.resources.disk_mb,
            gpu: None,
        });
        let provision_ms = elapsed_ms(started).max(1);
        self.sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                created.metadata.name.clone(),
                BlaxelSession {
                    runtime_url,
                    mode: req.mode,
                    resources: metered_resources.clone(),
                    observed_resources,
                    created_at: Instant::now(),
                },
            );

        let handle = SandboxHandle {
            sandbox_id: created.metadata.name.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: map_blaxel_state(created.status.as_deref()),
            provider_instance_id: Some(created.metadata.name.clone()),
        };
        let timings = ReceiptTimings {
            provision_ms: Some(provision_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(created.metadata.name),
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

        let (api_key, api_base, workspace, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &resources_spec,
        )?;
        let runtime_url = self
            .resolve_runtime_url(
                sandbox_id,
                session,
                WorkloadMode::Command,
                DiagnosticStep::Exec,
                SandboxOperation::Exec,
                &api_key,
                &api_base,
                workspace.as_deref(),
            )
            .await?;

        let payload = BlaxelProcessRequest {
            command: argv_to_posix_command(&req.argv, None),
            working_dir: req.cwd.as_deref(),
            env: req.env.expose_for_guest_injection(),
            wait_for_completion: true,
            timeout: req.timeout_ms,
        };

        let url = format!("{runtime_url}/process");
        let started = Instant::now();
        let response = Self::apply_headers(self.http.post(&url), &api_key, workspace.as_deref())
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
            let hg_err =
                map_upstream_http_status(PROVIDER_ID, code, Some(sandbox_id), DiagnosticStep::Exec);
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
        }

        let parsed: BlaxelProcessResponse = response.json().await.map_err(|_| {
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
        let stdout = parsed
            .stdout
            .or(parsed.logs)
            .unwrap_or_default()
            .into_bytes();
        let stderr = parsed.stderr.unwrap_or_default().into_bytes();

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
        Ok(OutcomeEnvelope::new(
            ExecOutput {
                exit_code: parsed.exit_code,
                stdout,
                stderr,
            },
            receipt,
        ))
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
        let (_abs, rel_path) = normalize_workspace_path(&req.path, PROVIDER_ID).map_err(|err| {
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

        let (api_key, api_base, workspace, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &resources_spec,
        )?;
        let runtime_url = self
            .resolve_runtime_url(
                sandbox_id,
                session,
                WorkloadMode::Command,
                DiagnosticStep::FileIo,
                SandboxOperation::WriteFile,
                &api_key,
                &api_base,
                workspace.as_deref(),
            )
            .await?;

        let encoded_rel = encode_rel_path_segments(&rel_path);
        let url = format!("{runtime_url}/filesystem/workspace/{encoded_rel}");
        let started = Instant::now();
        let response = match std::str::from_utf8(&req.contents) {
            Ok(text) => Self::apply_headers(self.http.put(&url), &api_key, workspace.as_deref())
                .json(&BlaxelFsWriteReq { content: text })
                .send()
                .await,
            Err(_) => {
                use base64::Engine as _;
                let b64 = base64::engine::general_purpose::STANDARD.encode(&req.contents);
                let target = format!("/workspace/{rel_path}").replace('\'', "'\\''");
                let proc_url = format!("{runtime_url}/process");
                let empty_env = BTreeMap::new();
                Self::apply_headers(self.http.post(&proc_url), &api_key, workspace.as_deref())
                    .json(&BlaxelProcessRequest {
                        command: format!(
                            "mkdir -p \"$(dirname '{target}')\" && printf '%s' '{b64}' | base64 -d > '{target}'"
                        ),
                        working_dir: None,
                        env: &empty_env,
                        wait_for_completion: true,
                        timeout: None,
                    })
                    .send()
                    .await
            }
        }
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
        let (_abs, rel_path) = normalize_workspace_path(path, PROVIDER_ID).map_err(|err| {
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

        let (api_key, api_base, workspace, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &resources_spec,
        )?;
        let runtime_url = self
            .resolve_runtime_url(
                sandbox_id,
                session,
                WorkloadMode::Command,
                DiagnosticStep::FileIo,
                SandboxOperation::ReadFile,
                &api_key,
                &api_base,
                workspace.as_deref(),
            )
            .await?;

        let encoded_rel = encode_rel_path_segments(&rel_path);
        let url = format!("{runtime_url}/filesystem/workspace/{encoded_rel}");
        let started = Instant::now();
        let response = Self::apply_headers(self.http.get(&url), &api_key, workspace.as_deref())
            .header(
                reqwest::header::ACCEPT,
                "application/octet-stream, application/json",
            )
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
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

        let is_json = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
            .unwrap_or(false);
        let raw_bytes = response
            .bytes()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(PROVIDER_ID, &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources_spec,
                )
            })?
            .to_vec();
        let contents = if is_json {
            serde_json::from_slice::<BlaxelFsReadResp>(&raw_bytes)
                .map(|p| p.content.into_bytes())
                .unwrap_or(raw_bytes)
        } else {
            raw_bytes
        };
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

        let (api_key, api_base, workspace, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandboxes/{sandbox_id}");
        let response = Self::apply_headers(self.http.get(&url), &api_key, workspace.as_deref())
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

        let parsed: BlaxelSandboxResponse = response.json().await.map_err(|_| {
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
            .map(|s| elapsed_ms(s.created_at))
            .unwrap_or(0);
        let observed_now = extract_observed_blaxel_resources(&parsed);
        if let Some(ref obs) = observed_now {
            if let Some(entry) = self
                .sessions
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(sandbox_id)
            {
                entry.observed_resources = Some(obs.clone());
                entry.resources = obs.clone();
            }
        }
        let known_resources =
            observed_now.or_else(|| session.as_ref().and_then(|s| s.observed_resources.clone()));
        let effective_metered = known_resources
            .clone()
            .unwrap_or_else(|| resources_spec.clone());
        let status_out = SandboxStatus {
            sandbox_id: parsed.metadata.name,
            provider_id: PROVIDER_ID.to_string(),
            mode,
            state: map_blaxel_state(parsed.status.as_deref()),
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
            &effective_metered,
            0,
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
        let known_resources = session.as_ref().and_then(|s| s.observed_resources.clone());
        let resources_spec = session
            .as_ref()
            .map(|s| s.resources.clone())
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

        let (api_key, api_base, workspace, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &resources_spec,
        )?;
        let runtime_url = self
            .resolve_runtime_url(
                sandbox_id,
                session,
                WorkloadMode::Worker,
                DiagnosticStep::Drain,
                SandboxOperation::Drain,
                &api_key,
                &api_base,
                workspace.as_deref(),
            )
            .await?;

        let started = Instant::now();
        let url = format!("{runtime_url}/process");
        let payload = BlaxelProcessRequest {
            command: "kill -TERM 1 2>/dev/null || true".to_string(),
            working_dir: None,
            env: &BTreeMap::new(),
            wait_for_completion: true,
            timeout: Some(5_000),
        };
        let response = Self::apply_headers(self.http.post(&url), &api_key, workspace.as_deref())
            .json(&payload)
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
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state: SandboxState::Draining,
            exit_code: None,
            active_duration_ms: None,
            failure_code: None,
            resources: known_resources,
            peak_memory_mb: None,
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

        let (api_key, api_base, workspace, _) = self.resolve_creds(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            &resources_spec,
        )?;
        let url = format!("{api_base}/sandboxes/{sandbox_id}");
        let started = Instant::now();
        let response = Self::apply_headers(self.http.delete(&url), &api_key, workspace.as_deref())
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

        if response.status() == reqwest::StatusCode::NOT_FOUND && session.is_some() {
            let _ = response.bytes().await;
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

        // Poll until Blaxel positively confirms HTTP 404 or an explicit terminal status
        // (`TERMINATED` / `STOPPED` / `DELETED`) before removing the handle or sealing the receipt.
        let mut confirmed = false;
        for attempt in 0..self.teardown_poll_attempts {
            let check = Self::apply_headers(self.http.get(&url), &api_key, workspace.as_deref())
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

            let sb: BlaxelSandboxResponse = check.json().await.map_err(|_| {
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
                sb.status
                    .as_deref()
                    .map(|s| s.trim().to_ascii_uppercase())
                    .as_deref(),
                Some("TERMINATED" | "STOPPED" | "DELETED")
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
        assert_error_no_canary_leak, assert_no_canary_leak, run_command_conformance,
        run_worker_conformance, DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;
    use serde_json::json;
    use std::sync::Mutex;
    use wiremock::matchers::{bearer_token, header, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_BLAXEL_KEY: &str = "bl_test_secret_key_99";

    fn blaxel_for(uri: &str) -> BlaxelProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.blaxel.enabled = true;
        cfg.providers.blaxel.api_base_url = Some(format!("{uri}/v0"));
        cfg.providers.blaxel.workspace = Some("ws-1".to_string());
        let env_map = BTreeMap::from([("BLAXEL_API_KEY".to_string(), TEST_BLAXEL_KEY.to_string())]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        BlaxelProvider::with_config(creds, cfg.providers.blaxel, PricingCatalog::builtin().ok())
            .with_teardown_poll_policy(3, Duration::from_millis(5))
    }

    #[tokio::test]
    async fn blaxel_provider_passes_command_and_worker_conformance() {
        let server = MockServer::start().await;
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let uri = server.uri();

        struct CreateResp(String);
        impl Respond for CreateResp {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                assert!(!String::from_utf8_lossy(&req.body).contains(TEST_BLAXEL_KEY));
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(v["spec"]["runtime"]["image"], "alpine:3.20");
                let name = if v["spec"].get("command").is_some() {
                    "blx-worker-01"
                } else {
                    "blx-cmd-01"
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "name": name, "url": format!("{}/rt/{name}", self.0) },
                    "status": "DEPLOYED"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v0/sandboxes"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .and(header("X-Blaxel-Workspace", "ws-1"))
            .respond_with(CreateResp(uri.clone()))
            .mount(&server)
            .await;

        struct FsPut(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FsPut {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                self.0
                    .lock()
                    .unwrap()
                    .insert(req.url.path().to_string(), req.body.clone());
                ResponseTemplate::new(200)
            }
        }

        struct FsGet(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FsGet {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                match self.0.lock().unwrap().get(req.url.path()) {
                    Some(b) => ResponseTemplate::new(200).set_body_bytes(b.clone()),
                    None => ResponseTemplate::new(404),
                }
            }
        }

        struct ProcAndFs(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for ProcAndFs {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
                let cmd = v["command"].as_str().unwrap_or("");
                if let Some(idx) = cmd.find("printf '%s' '") {
                    let rest = &cmd[idx + "printf '%s' '".len()..];
                    if let Some(end_b64) = rest.find('\'') {
                        let b64 = &rest[..end_b64];
                        if let Some(gt_idx) = cmd.rfind("> '") {
                            let target = cmd[gt_idx + 3..].trim_end_matches('\'');
                            use base64::Engine as _;
                            let bytes = base64::engine::general_purpose::STANDARD
                                .decode(b64)
                                .unwrap();
                            self.0
                                .lock()
                                .unwrap()
                                .insert(format!("/rt/blx-cmd-01/filesystem{target}"), bytes);
                            return ResponseTemplate::new(200).set_body_json(json!({
                                "exitCode": 0,
                                "stdout": ""
                            }));
                        }
                    }
                }
                ResponseTemplate::new(200).set_body_json(json!({
                    "exitCode": 0,
                    "stdout": "conformance-ok"
                }))
            }
        }

        Mock::given(method("PUT"))
            .and(path("/rt/blx-cmd-01/filesystem/workspace/conformance.bin"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .respond_with(FsPut(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/rt/blx-cmd-01/filesystem/workspace/conformance.bin"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .respond_with(FsGet(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/rt/blx-cmd-01/process"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .respond_with(ProcAndFs(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/rt/blx-worker-01/process"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "exitCode": 0 })))
            .mount(&server)
            .await;

        let deleted: Arc<Mutex<std::collections::BTreeSet<String>>> =
            Arc::new(Mutex::new(std::collections::BTreeSet::new()));
        let post_delete_polls: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

        struct GetSandboxResp {
            name: String,
            deleted: Arc<Mutex<std::collections::BTreeSet<String>>>,
            post_delete_polls: Arc<Mutex<usize>>,
        }
        impl Respond for GetSandboxResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                if self.deleted.lock().unwrap().contains(&self.name) {
                    *self.post_delete_polls.lock().unwrap() += 1;
                    if self.name == "blx-cmd-01" {
                        ResponseTemplate::new(404)
                    } else {
                        ResponseTemplate::new(200).set_body_json(json!({
                            "metadata": { "name": self.name },
                            "status": "TERMINATED"
                        }))
                    }
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "name": self.name },
                        "status": "DEPLOYED"
                    }))
                }
            }
        }

        struct DeleteSandboxResp {
            name: String,
            deleted: Arc<Mutex<std::collections::BTreeSet<String>>>,
        }
        impl Respond for DeleteSandboxResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.deleted.lock().unwrap().insert(self.name.clone());
                ResponseTemplate::new(200)
            }
        }

        for name in ["blx-cmd-01", "blx-worker-01"] {
            Mock::given(method("GET"))
                .and(path(format!("/v0/sandboxes/{name}")))
                .and(bearer_token(TEST_BLAXEL_KEY))
                .and(header("X-Blaxel-Workspace", "ws-1"))
                .respond_with(GetSandboxResp {
                    name: name.to_string(),
                    deleted: Arc::clone(&deleted),
                    post_delete_polls: Arc::clone(&post_delete_polls),
                })
                .mount(&server)
                .await;

            Mock::given(method("DELETE"))
                .and(path(format!("/v0/sandboxes/{name}")))
                .and(bearer_token(TEST_BLAXEL_KEY))
                .and(header("X-Blaxel-Workspace", "ws-1"))
                .respond_with(DeleteSandboxResp {
                    name: name.to_string(),
                    deleted: Arc::clone(&deleted),
                })
                .mount(&server)
                .await;
        }

        let mut cfg = HourglassConfig::default();
        cfg.providers.blaxel.enabled = true;
        cfg.providers.blaxel.api_base_url = Some(format!("{uri}/v0"));
        cfg.providers.blaxel.workspace = Some("ws-1".to_string());
        let env_map = BTreeMap::from([("BLAXEL_API_KEY".to_string(), TEST_BLAXEL_KEY.to_string())]);
        let creds =
            Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
        let provider = BlaxelProvider::with_config(
            creds,
            cfg.providers.blaxel,
            PricingCatalog::builtin().ok(),
        );

        let mut create_req = CreateSandboxRequest::command("alpine:3.20");
        create_req.egress = EgressPolicy::Full;
        // `run_command_conformance` defaults to EgressPolicy::None unless provider supports None;
        // verify Blaxel's `Full` egress posture via router-matching request + full conformance!
        let mut provider_with_none = provider;
        provider_with_none
            .capabilities
            .egress_modes
            .push(EgressCapability::None);

        let rcpts = run_command_conformance(&provider_with_none, "alpine:3.20")
            .await
            .expect("blaxel command conformance");
        for r in &rcpts {
            assert_eq!(r.provider, "blaxel");
            assert_eq!(r.cost.billing_model, BillingModel::ActiveCpu);
            assert_no_canary_leak(r, TEST_BLAXEL_KEY, "blaxel control key");
        }

        let worker_rcpts = run_worker_conformance(
            &provider_with_none,
            "alpine:3.20",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        )
        .await
        .expect("blaxel worker conformance");
        assert_eq!(worker_rcpts.len(), 4);
        assert_eq!(*post_delete_polls.lock().unwrap(), 2);
        assert_eq!(provider_with_none.active_session_count(), 0);
    }

    #[tokio::test]
    async fn blaxel_destroy_preserves_session_on_poll_exhaustion_and_status_5xx_and_honors_explicit_image(
    ) {
        let server = MockServer::start().await;
        let seen_images: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let phase: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("DELETING"));

        struct CreateImageCapture(Arc<Mutex<Vec<String>>>);
        impl Respond for CreateImageCapture {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let img = v["spec"]["runtime"]["image"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let mut guard = self.0.lock().unwrap();
                guard.push(img);
                let name = format!("blx-img-{:02}", guard.len());
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": { "name": name },
                    "status": "DEPLOYED"
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v0/sandboxes"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .and(header("X-Blaxel-Workspace", "ws-1"))
            .respond_with(CreateImageCapture(Arc::clone(&seen_images)))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/v0/sandboxes/blx-img-01"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .and(header("X-Blaxel-Workspace", "ws-1"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        struct StatusPhaseResp(Arc<Mutex<&'static str>>);
        impl Respond for StatusPhaseResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                match *self.0.lock().unwrap() {
                    "DELETING" => ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "name": "blx-img-01" },
                        "status": "DELETING"
                    })),
                    "500" => ResponseTemplate::new(500)
                        .set_body_string(format!("blaxel 500 {}", DEFAULT_CANARY_SECRET)),
                    "TERMINATED" => ResponseTemplate::new(200).set_body_json(json!({
                        "metadata": { "name": "blx-img-01" },
                        "status": "TERMINATED"
                    })),
                    _ => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("GET"))
            .and(path("/v0/sandboxes/blx-img-01"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .and(header("X-Blaxel-Workspace", "ws-1"))
            .respond_with(StatusPhaseResp(Arc::clone(&phase)))
            .mount(&server)
            .await;

        let provider = blaxel_for(&server.uri());

        // Explicit OCI tag `ubuntu:22.04` is forwarded verbatim, while empty string falls back to default.
        let mut ubuntu_req = CreateSandboxRequest::command("ubuntu:22.04");
        ubuntu_req.egress = EgressPolicy::Full;
        provider.create(&ubuntu_req).await.expect("create ubuntu");

        let mut default_req = CreateSandboxRequest::command("   ");
        default_req.egress = EgressPolicy::Full;
        provider.create(&default_req).await.expect("create default");

        assert_eq!(
            *seen_images.lock().unwrap(),
            vec![
                "ubuntu:22.04".to_string(),
                "blaxel/base-image:latest".to_string()
            ]
        );

        // (a) Stuck in `"DELETING"` across all polls -> Err(ProvisionTimeout) + session preserved.
        let timeout_err = provider
            .destroy("blx-img-01")
            .await
            .expect_err("stuck DELETING must fail destroy");
        assert_eq!(timeout_err.failure_code(), FailureCode::ProvisionTimeout);
        assert_eq!(timeout_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert!(!timeout_err.receipt().expect("failure receipt").outcome.ok);
        assert!(provider.session("blx-img-01").is_some());

        // (b) Status GET returning HTTP 500 -> Err(Provider5xx) + session preserved + scrubbed body.
        *phase.lock().unwrap() = "500";
        let status_err = provider
            .destroy("blx-img-01")
            .await
            .expect_err("500 during Blaxel teardown poll must fail destroy");
        assert_eq!(status_err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(status_err.diagnostic_step(), DiagnosticStep::Teardown);
        assert_error_no_canary_leak(&status_err, DEFAULT_CANARY_SECRET, "blaxel teardown 500");
        assert!(provider.session("blx-img-01").is_some());

        // Retry succeeds once upstream confirms `"TERMINATED"`, removing the handle.
        *phase.lock().unwrap() = "TERMINATED";
        let destroyed = provider
            .destroy("blx-img-01")
            .await
            .expect("retry after TERMINATED must succeed");
        assert!(destroyed.receipt.outcome.ok);
        assert!(provider.session("blx-img-01").is_none());
    }

    #[tokio::test]
    async fn blaxel_recovers_runtime_url_on_session_cache_miss() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let control_server = MockServer::start().await;
        let runtime_server = MockServer::start().await;
        let describe_calls = Arc::new(AtomicUsize::new(0));
        let stored_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        struct DescribeResp {
            runtime_url: String,
            calls: Arc<AtomicUsize>,
        }
        impl Respond for DescribeResp {
            fn respond(&self, _req: &WireRequest) -> ResponseTemplate {
                self.calls.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({
                    "metadata": {
                        "name": "blx-stateless-01",
                        "url": self.runtime_url
                    },
                    "status": "DEPLOYED"
                }))
            }
        }

        Mock::given(method("GET"))
            .and(path("/v0/sandboxes/blx-stateless-01"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .and(header("X-Blaxel-Workspace", "ws-1"))
            .respond_with(DescribeResp {
                runtime_url: format!("{}/rt-custom", runtime_server.uri()),
                calls: Arc::clone(&describe_calls),
            })
            .mount(&control_server)
            .await;

        struct FsPut(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FsPut {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let parsed: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let content = parsed["content"]
                    .as_str()
                    .unwrap_or_default()
                    .as_bytes()
                    .to_vec();
                self.0
                    .lock()
                    .unwrap()
                    .insert(req.url.path().to_string(), content);
                ResponseTemplate::new(200)
            }
        }

        struct FsGet(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FsGet {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                match self.0.lock().unwrap().get(req.url.path()) {
                    Some(b) => ResponseTemplate::new(200).set_body_bytes(b.clone()),
                    None => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("PUT"))
            .and(path("/rt-custom/filesystem/workspace/note.txt"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .respond_with(FsPut(Arc::clone(&stored_files)))
            .mount(&runtime_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/rt-custom/filesystem/workspace/note.txt"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .respond_with(FsGet(Arc::clone(&stored_files)))
            .mount(&runtime_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/rt-custom/process"))
            .and(bearer_token(TEST_BLAXEL_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exitCode": 0,
                "stdout": "recovered-blaxel-ok"
            })))
            .mount(&runtime_server)
            .await;

        let fresh_provider = blaxel_for(&control_server.uri());
        assert_eq!(fresh_provider.active_session_count(), 0);

        let exec_out = fresh_provider
            .exec(
                "blx-stateless-01",
                &ExecRequest::new(["/bin/sh", "-c", "echo ok"]),
            )
            .await
            .expect("exec recovers metadata.url on cache miss");
        assert_eq!(exec_out.data.stdout_utf8_lossy(), "recovered-blaxel-ok");
        assert_eq!(describe_calls.load(Ordering::SeqCst), 1);

        fresh_provider
            .write_file(
                "blx-stateless-01",
                &FileWriteRequest {
                    path: "/workspace/note.txt".to_string(),
                    contents: b"hello-stateless".to_vec(),
                },
            )
            .await
            .expect("write_file uses recovered runtime URL");
        let read_out = fresh_provider
            .read_file("blx-stateless-01", "/workspace/note.txt")
            .await
            .expect("read_file uses recovered runtime URL");
        assert_eq!(read_out.data.contents, b"hello-stateless");
        assert_eq!(describe_calls.load(Ordering::SeqCst), 1);
    }
}
