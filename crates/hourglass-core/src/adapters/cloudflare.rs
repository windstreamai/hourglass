//! Cloudflare Containers HTTP bridge provider adapter (`bridges/cloudflare-worker/`).
//!
//! Pairs 1:1 with the companion Cloudflare Worker + Durable Object container bridge over `/v1/*`,
//! enforcing two-plane credential isolation (`Authorization: Bearer <CLOUDFLARE_SANDBOX_API_KEY>`
//! never enters guest `env`), active-CPU resource/cost accounting (`BillingModel::ActiveCpu`),
//! SSE incremental `exec_stream` parsing, and scrub-at-construction error handling.

use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use futures::stream::{self, Stream, StreamExt};
use serde::{Deserialize, Serialize};

use crate::adapters::common::resolve_provider_gpu_allocation;
use crate::config::{PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{CredentialSource, ProviderCredentials, RequestAuthContext, SandboxProvider};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
    ExecOutput, ExecRequest, ExecStreamEvent, FileReadResponse, FileWriteRequest, IsolationTier,
    OsEnvironment, OutcomeEnvelope, Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources,
    ReceiptTimings, ResourceSpec, SandboxHandle, SandboxOperation, SandboxState, SandboxStatus,
    WorkloadMode,
};

/// Canonical provider identifier for the Cloudflare Containers adapter.
pub const PROVIDER_ID: &str = "cloudflare";

const WORKSPACE_PREFIX: &str = "/workspace/";
const WORKSPACE_ROOT: &str = "/workspace";
const HEADER_FILE_IO_MS: &str = "x-file-io-ms";
const DEFAULT_HTTP_TIMEOUT_PADDING_MS: u64 = 5_000;

/// Boxed async stream of incremental [`ExecStreamEvent`] frames emitted by [`CloudflareProvider::exec_stream`].
pub type ExecEventStream =
    Pin<Box<dyn Stream<Item = Result<ExecStreamEvent, HourglassError>> + Send>>;

#[derive(Debug, Clone)]
struct TrackedSandbox {
    mode: WorkloadMode,
    resources: ResourceSpec,
    observed_resources: Option<ResourceSpec>,
}

fn sanitize_observed_bridge_resources(raw: Option<ResourceSpec>) -> Option<ResourceSpec> {
    raw.filter(|r| r.vcpu.is_finite() && r.vcpu > 0.0 && r.memory_mb > 0)
        .map(|mut r| {
            r.gpu = None;
            r
        })
}

/// Cloudflare Containers [`SandboxProvider`] talking to the companion Wrangler HTTP Bridge Worker.
#[derive(Clone)]
pub struct CloudflareProvider {
    capabilities: CapabilityDescriptor,
    credential_source: Arc<dyn CredentialSource>,
    client: reqwest::Client,
    pricing_catalog: Option<PricingCatalog>,
    max_resources: Option<ResourceSpec>,
    sandboxes: Arc<Mutex<BTreeMap<String, TrackedSandbox>>>,
}

impl std::fmt::Debug for CloudflareProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("has_pricing_catalog", &self.pricing_catalog.is_some())
            .field("max_resources", &self.max_resources)
            .finish()
    }
}

impl CloudflareProvider {
    /// Returns the static capability posture for Cloudflare Containers (`MicroVm`, `Command` + `Worker`, `ActiveCpu`).
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: true,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: false,
            command_mode: true,
            worker_mode: true,
            gpu_models: Vec::new(),
            max_gpus: 0,
        }
    }

    /// Creates a [`CloudflareProvider`] resolving per-call credentials from `credential_source`
    /// and loading the embedded `providers.toml` [`PricingCatalog`] for active-CPU cost estimation.
    pub fn new(credential_source: Arc<dyn CredentialSource>) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            credential_source,
            client: reqwest::Client::new(),
            pricing_catalog: PricingCatalog::builtin().ok(),
            max_resources: None,
            sandboxes: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Overrides the underlying [`reqwest::Client`] (for custom TLS, pooling, or timeouts).
    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    /// Configures an explicit [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Disables catalog cost estimation (`catalog_estimated_cost_usd` reports `0.0` under `BillingModel::ActiveCpu`).
    pub fn without_pricing_catalog(mut self) -> Self {
        self.pricing_catalog = None;
        self
    }

    /// Sets an optional per-sandbox [`ResourceSpec`] ceiling advertised to the router Capability Gate.
    pub fn with_max_resources(mut self, max_resources: ResourceSpec) -> Self {
        self.max_resources = Some(max_resources);
        self
    }

    /// Probes the unauthenticated `GET {sandbox_url}/health` bridge endpoint.
    pub async fn check_health(&self) -> Result<bool, HourglassError> {
        let (base_url, _api_key) = self.resolve_bridge_credentials(
            None,
            WorkloadMode::Command,
            SandboxOperation::Status,
            &ResourceSpec::default(),
        )?;
        let url = format!("{base_url}/health");
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|err| map_reqwest_error(&err, DiagnosticStep::Status))?;
        if !response.status().is_success() {
            return Err(parse_bridge_http_error(response, DiagnosticStep::Status).await);
        }
        let body: BridgeHealthResponse = response.json().await.map_err(|_| {
            HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
                DiagnosticStep::Status,
            )
        })?;
        Ok(body.ok)
    }

    /// Executes a command inside a `Command`-mode sandbox over Server-Sent Events (`Accept: text/event-stream`),
    /// incrementally yielding decoded [`ExecStreamEvent`] frames (`Stdout`, `Stderr`, `Exit`) and mapping
    /// mid-stream bridge `error` frames into scrubbed [`HourglassError`]s.
    pub async fn exec_stream(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<ExecEventStream, HourglassError> {
        let resources_spec =
            self.ensure_command_sandbox_resources(sandbox_id, DiagnosticStep::Exec)?;
        validate_sandbox_id_segment(sandbox_id, DiagnosticStep::Exec).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            )
        })?;

        if req.argv.is_empty()
            || req.argv[0].is_empty()
            || req.argv.iter().any(|a| a.contains('\0'))
        {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
        }

        let (base_url, api_key) = self.resolve_bridge_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &resources_spec,
        )?;

        let url = format!("{base_url}/v1/sandbox/{sandbox_id}/exec");
        let wire_body = BridgeExecRequest {
            argv: &req.argv,
            cwd: req.cwd.as_deref(),
            env: req.env.expose_for_guest_injection(),
            timeout_ms: req.timeout_ms,
        };

        let mut builder = self
            .client
            .post(&url)
            .bearer_auth(&api_key)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .json(&wire_body);

        if let Some(timeout_ms) = req.timeout_ms {
            builder = builder.timeout(Duration::from_millis(
                timeout_ms.saturating_add(DEFAULT_HTTP_TIMEOUT_PADDING_MS),
            ));
        }

        let response = match builder.send().await {
            Ok(resp) => resp,
            Err(err) => {
                let hg_err = map_reqwest_error(&err, DiagnosticStep::Exec);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    &resources_spec,
                ));
            }
        };

        if !response.status().is_success() {
            let hg_err = parse_bridge_http_error(response, DiagnosticStep::Exec).await;
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
        }

        let initial_state = SseStreamState {
            byte_stream: response.bytes_stream(),
            buffer: Vec::new(),
            pending: VecDeque::new(),
            finished: false,
            sandbox_id: sandbox_id.to_string(),
            resources_spec,
            pricing_catalog: self.pricing_catalog.clone(),
        };

        let event_stream = stream::unfold(initial_state, |mut state| async move {
            loop {
                if let Some(item) = state.pending.pop_front() {
                    return Some((item, state));
                }
                if state.finished {
                    return None;
                }

                match state.byte_stream.next().await {
                    Some(Ok(chunk)) => {
                        state.buffer.extend_from_slice(&chunk);
                        while let Some((idx, delim_len)) = find_sse_delimiter(&state.buffer) {
                            let block: Vec<u8> = state.buffer[..idx].to_vec();
                            state.buffer.drain(..idx + delim_len);
                            match parse_sse_block(
                                &block,
                                &state.sandbox_id,
                                &state.resources_spec,
                                state.pricing_catalog.as_ref(),
                            ) {
                                Ok(Some(parsed)) => {
                                    state.pending.push_back(Ok(parsed.event));
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    state.pending.push_back(Err(err));
                                    state.finished = true;
                                    break;
                                }
                            }
                        }
                    }
                    Some(Err(transport_err)) => {
                        let base_err = map_reqwest_error(&transport_err, DiagnosticStep::Exec);
                        let rcpt = build_cloudflare_receipt(
                            Some(state.sandbox_id.clone()),
                            WorkloadMode::Command,
                            SandboxOperation::Exec,
                            false,
                            ReceiptTimings::default(),
                            &state.resources_spec,
                            0,
                            state.pricing_catalog.as_ref(),
                            base_err.to_receipt_outcome(),
                        );
                        state.finished = true;
                        return Some((Err(base_err.with_receipt(rcpt)), state));
                    }
                    None => {
                        state.finished = true;
                        if state.buffer.iter().any(|b| !b.is_ascii_whitespace()) {
                            let trailing = std::mem::take(&mut state.buffer);
                            match parse_sse_block(
                                &trailing,
                                &state.sandbox_id,
                                &state.resources_spec,
                                state.pricing_catalog.as_ref(),
                            ) {
                                Ok(Some(parsed)) => state.pending.push_back(Ok(parsed.event)),
                                Ok(None) => {}
                                Err(err) => state.pending.push_back(Err(err)),
                            }
                        }
                    }
                }
            }
        });

        Ok(Box::pin(event_stream))
    }

    fn resolve_bridge_credentials(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(String, String), HourglassError> {
        let creds = self
            .credential_source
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
            ProviderCredentials::Cloudflare {
                sandbox_url,
                sandbox_api_key,
            } => {
                let normalized_url = sandbox_url.trim().trim_end_matches('/').to_string();
                let trimmed_key = sandbox_api_key.trim().to_string();
                if normalized_url.is_empty() || trimmed_key.is_empty() {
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
                Ok((normalized_url, trimmed_key))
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

    fn tracked_sandbox(&self, sandbox_id: &str) -> Option<TrackedSandbox> {
        self.sandboxes
            .lock()
            .expect("cloudflare sandbox tracking lock")
            .get(sandbox_id)
            .cloned()
    }

    fn ensure_command_sandbox_resources(
        &self,
        sandbox_id: &str,
        _step: DiagnosticStep,
    ) -> Result<ResourceSpec, HourglassError> {
        if let Some(entry) = self.tracked_sandbox(sandbox_id) {
            if entry.mode != WorkloadMode::Command {
                return Err(HourglassError::config(
                    ConfigErrorKind::UnsupportedWorkloadMode {
                        provider_id: PROVIDER_ID.to_string(),
                        mode: WorkloadMode::Command,
                    },
                ));
            }
            Ok(entry.resources)
        } else {
            Ok(ResourceSpec::default())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        timings: ReceiptTimings,
        resources_spec: &ResourceSpec,
        active_cpu_ms: u64,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        build_cloudflare_receipt(
            sandbox_id,
            mode,
            operation,
            cold_start,
            timings,
            resources_spec,
            active_cpu_ms,
            self.pricing_catalog.as_ref(),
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
            ReceiptTimings::default(),
            resources_spec,
            0,
            outcome,
        );
        err.with_receipt(rcpt)
    }
}

#[async_trait]
impl SandboxProvider for CloudflareProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    fn max_resources(&self) -> Option<ResourceSpec> {
        self.max_resources.clone()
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

        let operation = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };

        let enable_internet = match &req.egress {
            EgressPolicy::None => false,
            EgressPolicy::Full => true,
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

        resolve_provider_gpu_allocation(
            &self.capabilities,
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            req,
            operation,
            None,
        )?;

        if let Some(ceiling) = &self.max_resources {
            if !req.resources.fits_within(ceiling) {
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
        }

        let (base_url, api_key) =
            self.resolve_bridge_credentials(None, req.mode, operation, &req.resources)?;

        let entrypoint_slice = if req.mode == WorkloadMode::Command && req.entrypoint.is_empty() {
            None
        } else {
            Some(req.entrypoint.as_slice())
        };
        let image_opt = if req.image.trim().is_empty() {
            None
        } else {
            Some(req.image.as_str())
        };
        let ttl_seconds = if req.ttl_secs > 0 {
            Some(req.ttl_secs)
        } else {
            None
        };

        // Two-plane credential isolation: ONLY write-only guest `req.env` is serialized here;
        // `api_key` is strictly restricted to the outbound `Authorization: Bearer` header.
        let wire_body = BridgeCreateRequest {
            mode: req.mode,
            image: image_opt,
            entrypoint: entrypoint_slice,
            env: req.env.expose_for_guest_injection(),
            enable_internet,
            ttl_seconds,
            drain_grace_seconds: req.drain_grace_secs,
        };

        let fallback_step = match req.mode {
            WorkloadMode::Command => DiagnosticStep::Provision,
            WorkloadMode::Worker => DiagnosticStep::Provision,
        };

        let url = format!("{base_url}/v1/sandbox");
        let response = match self
            .client
            .post(&url)
            .bearer_auth(&api_key)
            .json(&wire_body)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let hg_err = map_reqwest_error(&err, fallback_step);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    None,
                    req.mode,
                    operation,
                    &req.resources,
                ));
            }
        };

        if !response.status().is_success() {
            let hg_err = parse_bridge_http_error(response, fallback_step).await;
            return Err(self.attach_failure_receipt(
                hg_err,
                None,
                req.mode,
                operation,
                &req.resources,
            ));
        }

        let parsed: BridgeCreateResponse = match response.json().await {
            Ok(body) => body,
            Err(_) => {
                let err =
                    HourglassError::provider(PROVIDER_ID, FailureCode::Provider5xx, fallback_step);
                return Err(self.attach_failure_receipt(
                    err,
                    None,
                    req.mode,
                    operation,
                    &req.resources,
                ));
            }
        };

        let observed_at_create = sanitize_observed_bridge_resources(parsed.resources);
        let metered_resources = observed_at_create
            .clone()
            .unwrap_or_else(|| req.resources.clone());
        self.sandboxes
            .lock()
            .expect("cloudflare sandbox tracking lock")
            .insert(
                parsed.id.clone(),
                TrackedSandbox {
                    mode: req.mode,
                    resources: metered_resources.clone(),
                    observed_resources: observed_at_create,
                },
            );

        let handle = SandboxHandle {
            sandbox_id: parsed.id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: parsed.status,
            provider_instance_id: Some(parsed.id.clone()),
        };

        let timings = ReceiptTimings {
            provision_ms: Some(parsed.provision_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(parsed.id),
            req.mode,
            operation,
            parsed.cold_start,
            timings,
            &metered_resources,
            parsed.provision_ms,
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(handle, receipt))
    }

    async fn exec(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let resources_spec =
            self.ensure_command_sandbox_resources(sandbox_id, DiagnosticStep::Exec)?;
        validate_sandbox_id_segment(sandbox_id, DiagnosticStep::Exec).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            )
        })?;

        if req.argv.is_empty()
            || req.argv[0].is_empty()
            || req.argv.iter().any(|a| a.contains('\0'))
        {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
        }

        let (base_url, api_key) = self.resolve_bridge_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &resources_spec,
        )?;

        let url = format!("{base_url}/v1/sandbox/{sandbox_id}/exec");
        let wire_body = BridgeExecRequest {
            argv: &req.argv,
            cwd: req.cwd.as_deref(),
            env: req.env.expose_for_guest_injection(),
            timeout_ms: req.timeout_ms,
        };

        let mut builder = self
            .client
            .post(&url)
            .bearer_auth(&api_key)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&wire_body);

        if let Some(timeout_ms) = req.timeout_ms {
            builder = builder.timeout(Duration::from_millis(
                timeout_ms.saturating_add(DEFAULT_HTTP_TIMEOUT_PADDING_MS),
            ));
        }

        let response = match builder.send().await {
            Ok(resp) => resp,
            Err(err) => {
                let hg_err = map_reqwest_error(&err, DiagnosticStep::Exec);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    &resources_spec,
                ));
            }
        };

        if !response.status().is_success() {
            let hg_err = parse_bridge_http_error(response, DiagnosticStep::Exec).await;
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                &resources_spec,
            ));
        }

        let parsed: BridgeExecResponse = match response.json().await {
            Ok(body) => body,
            Err(_) => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    &resources_spec,
                ));
            }
        };

        let stdout = BASE64_STANDARD
            .decode(parsed.stdout_b64.as_bytes())
            .map_err(|_| {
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

        let stderr = BASE64_STANDARD
            .decode(parsed.stderr_b64.as_bytes())
            .map_err(|_| {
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

        let output = ExecOutput {
            exit_code: parsed.exit_code,
            stdout,
            stderr,
        };
        let timings = ReceiptTimings {
            exec_ms: Some(parsed.exec_ms),
            ..ReceiptTimings::default()
        };
        // Active-CPU accounting: meter `vcpu_seconds` strictly from active `exec_ms`,
        // never idle wall-clock elapsed since `create`.
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            timings,
            &resources_spec,
            parsed.exec_ms,
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(output, receipt))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let resources_spec =
            self.ensure_command_sandbox_resources(sandbox_id, DiagnosticStep::FileIo)?;

        let rel_path = normalize_workspace_rel_path(&req.path).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            )
        })?;
        validate_sandbox_id_segment(sandbox_id, DiagnosticStep::FileIo).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            )
        })?;

        let (base_url, api_key) = self.resolve_bridge_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &resources_spec,
        )?;

        let encoded_rel = encode_rel_path_segments(&rel_path);
        let url = format!("{base_url}/v1/sandbox/{sandbox_id}/file/{encoded_rel}");

        let response = match self
            .client
            .put(&url)
            .bearer_auth(&api_key)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(req.contents.clone())
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let hg_err = map_reqwest_error(&err, DiagnosticStep::FileIo);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &resources_spec,
                ));
            }
        };

        if !response.status().is_success() {
            let hg_err = parse_bridge_http_error(response, DiagnosticStep::FileIo).await;
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            ));
        }

        let parsed: BridgeFileWriteResponse = match response.json().await {
            Ok(body) => body,
            Err(_) => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::FileIo,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &resources_spec,
                ));
            }
        };

        let timings = ReceiptTimings {
            file_io_ms: Some(parsed.file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            false,
            timings,
            &resources_spec,
            parsed.file_io_ms,
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new((), receipt))
    }

    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let resources_spec =
            self.ensure_command_sandbox_resources(sandbox_id, DiagnosticStep::FileIo)?;

        let rel_path = normalize_workspace_rel_path(path).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &resources_spec,
            )
        })?;
        validate_sandbox_id_segment(sandbox_id, DiagnosticStep::FileIo).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &resources_spec,
            )
        })?;

        let (base_url, api_key) = self.resolve_bridge_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &resources_spec,
        )?;

        let encoded_rel = encode_rel_path_segments(&rel_path);
        let url = format!("{base_url}/v1/sandbox/{sandbox_id}/file/{encoded_rel}");

        let response = match self.client.get(&url).bearer_auth(&api_key).send().await {
            Ok(resp) => resp,
            Err(err) => {
                let hg_err = map_reqwest_error(&err, DiagnosticStep::FileIo);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources_spec,
                ));
            }
        };

        if !response.status().is_success() {
            let mut hg_err = parse_bridge_http_error(response, DiagnosticStep::FileIo).await;
            if hg_err.upstream_status == Some(404) {
                hg_err.code = FailureCode::FileIoError;
                hg_err.step = DiagnosticStep::FileIo;
            }
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &resources_spec,
            ));
        }

        let file_io_ms = response
            .headers()
            .get(HEADER_FILE_IO_MS)
            .and_then(|val| val.to_str().ok())
            .and_then(|raw| raw.trim().parse::<u64>().ok());

        let raw_bytes = match response.bytes().await {
            Ok(bytes) => bytes.to_vec(),
            Err(err) => {
                let hg_err = map_reqwest_error(&err, DiagnosticStep::FileIo);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources_spec,
                ));
            }
        };

        let out = FileReadResponse {
            path: path.to_string(),
            contents: raw_bytes,
        };
        let timings = ReceiptTimings {
            file_io_ms,
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            false,
            timings,
            &resources_spec,
            file_io_ms.unwrap_or(0),
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(out, receipt))
    }

    async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let tracked = self.tracked_sandbox(sandbox_id);
        let fallback_mode = tracked
            .as_ref()
            .map(|t| t.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = tracked
            .as_ref()
            .map(|t| t.resources.clone())
            .unwrap_or_default();

        validate_sandbox_id_segment(sandbox_id, DiagnosticStep::Status).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                SandboxOperation::Status,
                &resources_spec,
            )
        })?;

        let (base_url, api_key) = self.resolve_bridge_credentials(
            Some(sandbox_id.to_string()),
            fallback_mode,
            SandboxOperation::Status,
            &resources_spec,
        )?;

        let url = format!("{base_url}/v1/sandbox/{sandbox_id}");
        let response = match self.client.get(&url).bearer_auth(&api_key).send().await {
            Ok(resp) => resp,
            Err(err) => {
                let hg_err = map_reqwest_error(&err, DiagnosticStep::Status);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    fallback_mode,
                    SandboxOperation::Status,
                    &resources_spec,
                ));
            }
        };

        if !response.status().is_success() {
            let hg_err = parse_bridge_http_error(response, DiagnosticStep::Status).await;
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                SandboxOperation::Status,
                &resources_spec,
            ));
        }

        let parsed: BridgeStatusResponse = match response.json().await {
            Ok(body) => body,
            Err(_) => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Status,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    fallback_mode,
                    SandboxOperation::Status,
                    &resources_spec,
                ));
            }
        };

        let observed_from_status = sanitize_observed_bridge_resources(parsed.resources);
        if let Some(ref obs) = observed_from_status {
            self.sandboxes
                .lock()
                .expect("cloudflare sandbox tracking lock")
                .entry(sandbox_id.to_string())
                .and_modify(|entry| {
                    entry.observed_resources = Some(obs.clone());
                    entry.resources = obs.clone();
                })
                .or_insert_with(|| TrackedSandbox {
                    mode: parsed.mode,
                    resources: obs.clone(),
                    observed_resources: Some(obs.clone()),
                });
        }
        let known_resources = observed_from_status
            .or_else(|| tracked.as_ref().and_then(|t| t.observed_resources.clone()));
        let effective_metered = known_resources
            .clone()
            .unwrap_or_else(|| resources_spec.clone());
        let status_out = SandboxStatus {
            sandbox_id: parsed.id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: parsed.mode,
            state: parsed.status,
            exit_code: parsed.exit_code,
            active_duration_ms: Some(parsed.active_duration_ms),
            failure_code: None,
            resources: known_resources,
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            active_duration_ms: Some(parsed.active_duration_ms),
            ..ReceiptTimings::default()
        };
        // `Receipt::new` stamps `InPath` for `Command` and `OutOfBand` for `Worker` from `parsed.mode`.
        let receipt = self.make_receipt(
            Some(parsed.id),
            parsed.mode,
            SandboxOperation::Status,
            false,
            timings,
            &effective_metered,
            parsed.active_duration_ms,
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let tracked = self.tracked_sandbox(sandbox_id);
        let mut known_resources = tracked.as_ref().and_then(|t| t.observed_resources.clone());
        let resources_spec = tracked.map(|t| t.resources).unwrap_or_default();

        validate_sandbox_id_segment(sandbox_id, DiagnosticStep::Drain).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            )
        })?;

        let (base_url, api_key) = self.resolve_bridge_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &resources_spec,
        )?;

        let url = format!("{base_url}/v1/sandbox/{sandbox_id}/drain");
        let response = match self.client.post(&url).bearer_auth(&api_key).send().await {
            Ok(resp) => resp,
            Err(err) => {
                let hg_err = map_reqwest_error(&err, DiagnosticStep::Drain);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    &resources_spec,
                ));
            }
        };

        if !response.status().is_success() {
            let hg_err = parse_bridge_http_error(response, DiagnosticStep::Drain).await;
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            ));
        }

        let parsed: BridgeDrainResponse = match response.json().await {
            Ok(body) => body,
            Err(_) => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Drain,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    &resources_spec,
                ));
            }
        };

        if let Some(obs) = sanitize_observed_bridge_resources(parsed.resources) {
            self.sandboxes
                .lock()
                .expect("cloudflare sandbox tracking lock")
                .entry(sandbox_id.to_string())
                .and_modify(|entry| {
                    entry.observed_resources = Some(obs.clone());
                    entry.resources = obs.clone();
                })
                .or_insert_with(|| TrackedSandbox {
                    mode: WorkloadMode::Worker,
                    resources: obs.clone(),
                    observed_resources: Some(obs.clone()),
                });
            known_resources = Some(obs);
        }
        let effective_metered = known_resources
            .clone()
            .unwrap_or_else(|| resources_spec.clone());
        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: WorkloadMode::Worker,
            state: parsed.status,
            exit_code: None,
            active_duration_ms: None,
            failure_code: None,
            resources: known_resources,
            peak_memory_mb: None,
        };
        let timings = ReceiptTimings {
            drain_ms: Some(parsed.drain_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            timings,
            &effective_metered,
            parsed.drain_ms,
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let tracked = self.tracked_sandbox(sandbox_id);
        let mode = tracked
            .as_ref()
            .map(|t| t.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = tracked
            .as_ref()
            .map(|t| t.resources.clone())
            .unwrap_or_default();

        validate_sandbox_id_segment(sandbox_id, DiagnosticStep::Teardown).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                &resources_spec,
            )
        })?;

        let (base_url, api_key) = self.resolve_bridge_credentials(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            &resources_spec,
        )?;

        let url = format!("{base_url}/v1/sandbox/{sandbox_id}");
        let response = match self.client.delete(&url).bearer_auth(&api_key).send().await {
            Ok(resp) => resp,
            Err(err) => {
                let hg_err = map_reqwest_error(&err, DiagnosticStep::Teardown);
                return Err(self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                ));
            }
        };

        if !response.status().is_success() {
            let hg_err = parse_bridge_http_error(response, DiagnosticStep::Teardown).await;
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                mode,
                SandboxOperation::Destroy,
                &resources_spec,
            ));
        }

        let parsed: BridgeDestroyResponse = match response.json().await {
            Ok(body) => body,
            Err(_) => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::Provider5xx,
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
        };

        if !parsed.deleted {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::Provider5xx,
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

        self.sandboxes
            .lock()
            .expect("cloudflare sandbox tracking lock")
            .remove(sandbox_id);

        let timings = ReceiptTimings {
            teardown_ms: Some(parsed.teardown_ms),
            ..ReceiptTimings::default()
        };
        // Control-plane teardown / storage cleanup incurs zero active guest CPU seconds.
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            false,
            timings,
            &resources_spec,
            0,
            ReceiptOutcome::success(),
        );

        Ok(OutcomeEnvelope::new((), receipt))
    }
}

#[derive(Serialize)]
struct BridgeCreateRequest<'a> {
    mode: WorkloadMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entrypoint: Option<&'a [String]>,
    env: &'a BTreeMap<String, String>,
    enable_internet: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drain_grace_seconds: Option<u64>,
}

#[derive(Deserialize)]
struct BridgeCreateResponse {
    id: String,
    status: SandboxState,
    cold_start: bool,
    provision_ms: u64,
    #[serde(default)]
    resources: Option<ResourceSpec>,
}

#[derive(Serialize)]
struct BridgeExecRequest<'a> {
    argv: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
struct BridgeExecResponse {
    exit_code: i32,
    stdout_b64: String,
    stderr_b64: String,
    exec_ms: u64,
}

#[derive(Deserialize)]
struct BridgeFileWriteResponse {
    #[allow(dead_code)]
    path: String,
    #[allow(dead_code)]
    bytes_written: usize,
    file_io_ms: u64,
}

#[derive(Deserialize)]
struct BridgeStatusResponse {
    id: String,
    mode: WorkloadMode,
    status: SandboxState,
    #[serde(default)]
    exit_code: Option<i32>,
    active_duration_ms: u64,
    #[serde(default)]
    resources: Option<ResourceSpec>,
}

#[derive(Deserialize)]
struct BridgeDrainResponse {
    status: SandboxState,
    drain_ms: u64,
    #[serde(default)]
    resources: Option<ResourceSpec>,
}

#[derive(Deserialize)]
struct BridgeDestroyResponse {
    deleted: bool,
    teardown_ms: u64,
}

#[derive(Deserialize)]
struct BridgeHealthResponse {
    ok: bool,
}

#[derive(Deserialize)]
struct SseChunkPayload {
    chunk_b64: String,
}

#[derive(Deserialize)]
struct SseExitPayload {
    exit_code: i32,
}

/// Closed wire error code enum matching `bridges/cloudflare-worker/src/types.ts` (`BoundedErrorCode`).
///
/// Deserializes strictly into unit variants (`#[serde(other)] Unknown`) so untrusted upstream strings
/// are never even allocated as `String`s when parsing error responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BridgeErrorCode {
    AuthFailed,
    InvalidRequest,
    NotFound,
    QuotaExceeded,
    CapabilityUnsatisfied,
    ImagePullFailed,
    ProvisionTimeout,
    ExecTimeout,
    FileIoError,
    WorkerNeverReady,
    DrainDeadlineExceeded,
    WorkerEntrypointFailed,
    OomKilled,
    NetworkBlocked,
    Provider5xx,
    Aborted,
    InternalError,
    #[serde(other)]
    Unknown,
}

impl BridgeErrorCode {
    fn into_failure_code(self, step: DiagnosticStep) -> Option<FailureCode> {
        match self {
            Self::AuthFailed => Some(FailureCode::AuthFailed),
            Self::InvalidRequest => match step {
                DiagnosticStep::FileIo => Some(FailureCode::FileIoError),
                DiagnosticStep::WorkerBoot => Some(FailureCode::WorkerEntrypointFailed),
                _ => Some(FailureCode::InternalError),
            },
            Self::NotFound => match step {
                DiagnosticStep::FileIo => Some(FailureCode::FileIoError),
                _ => Some(FailureCode::Aborted),
            },
            Self::QuotaExceeded => Some(FailureCode::QuotaExceeded),
            Self::CapabilityUnsatisfied => Some(FailureCode::CapabilityUnsatisfied),
            Self::ImagePullFailed => Some(FailureCode::ImagePullFailed),
            Self::ProvisionTimeout => Some(FailureCode::ProvisionTimeout),
            Self::ExecTimeout => Some(FailureCode::ExecTimeout),
            Self::FileIoError => Some(FailureCode::FileIoError),
            Self::WorkerNeverReady => Some(FailureCode::WorkerNeverReady),
            Self::DrainDeadlineExceeded => Some(FailureCode::DrainDeadlineExceeded),
            Self::WorkerEntrypointFailed => Some(FailureCode::WorkerEntrypointFailed),
            Self::OomKilled => Some(FailureCode::OomKilled),
            Self::NetworkBlocked => Some(FailureCode::NetworkBlocked),
            Self::Provider5xx => Some(FailureCode::Provider5xx),
            Self::Aborted => Some(FailureCode::Aborted),
            Self::InternalError => Some(FailureCode::InternalError),
            Self::Unknown => None,
        }
    }
}

/// Closed wire diagnostic step enum matching `bridges/cloudflare-worker/src/types.ts` (`DiagnosticStep`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BridgeDiagnosticStep {
    Config,
    Auth,
    Routing,
    RouteSelect,
    CapabilityGate,
    Provision,
    WorkerBoot,
    Status,
    Exec,
    FileIo,
    Drain,
    Teardown,
    Telemetry,
    Internal,
    #[serde(other)]
    Unknown,
}

impl BridgeDiagnosticStep {
    fn into_diagnostic_step(self, fallback: DiagnosticStep) -> DiagnosticStep {
        match self {
            Self::Config => DiagnosticStep::Config,
            Self::Auth => DiagnosticStep::Auth,
            Self::Routing | Self::RouteSelect => DiagnosticStep::RouteSelect,
            Self::CapabilityGate => DiagnosticStep::CapabilityGate,
            Self::Provision => DiagnosticStep::Provision,
            Self::WorkerBoot => DiagnosticStep::WorkerBoot,
            Self::Status => DiagnosticStep::Status,
            Self::Exec => DiagnosticStep::Exec,
            Self::FileIo => DiagnosticStep::FileIo,
            Self::Drain => DiagnosticStep::Drain,
            Self::Teardown => DiagnosticStep::Teardown,
            Self::Telemetry => DiagnosticStep::Telemetry,
            Self::Internal | Self::Unknown => fallback,
        }
    }
}

/// Zero-String scrubbed error envelope parser (`error` string is intentionally ignored).
#[derive(Default, Deserialize)]
struct BridgeErrorEnvelope {
    #[serde(default)]
    code: Option<BridgeErrorCode>,
    #[serde(default)]
    step: Option<BridgeDiagnosticStep>,
}

struct SseStreamState<S> {
    byte_stream: S,
    buffer: Vec<u8>,
    pending: VecDeque<Result<ExecStreamEvent, HourglassError>>,
    finished: bool,
    sandbox_id: String,
    resources_spec: ResourceSpec,
    pricing_catalog: Option<PricingCatalog>,
}

struct ParsedSseEvent {
    event: ExecStreamEvent,
}

#[allow(clippy::too_many_arguments)]
fn build_cloudflare_receipt(
    sandbox_id: Option<String>,
    mode: WorkloadMode,
    operation: SandboxOperation,
    cold_start: bool,
    timings: ReceiptTimings,
    resources_spec: &ResourceSpec,
    active_cpu_ms: u64,
    pricing_catalog: Option<&PricingCatalog>,
    outcome: ReceiptOutcome,
) -> Receipt {
    let resources = ReceiptResources::from_spec_and_duration_ms(resources_spec, active_cpu_ms);
    let cost = match pricing_catalog
        .and_then(|cat| cat.build_receipt_cost(PROVIDER_ID, &resources, None).ok())
    {
        Some(mut built) => {
            built.billing_model = BillingModel::ActiveCpu;
            built
        }
        None => ReceiptCost {
            billing_model: BillingModel::ActiveCpu,
            pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        },
    };

    Receipt::new(
        sandbox_id,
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

async fn parse_bridge_http_error(
    response: reqwest::Response,
    fallback_step: DiagnosticStep,
) -> HourglassError {
    let status_u16 = response.status().as_u16();
    let raw_bytes = response.bytes().await.unwrap_or_default();
    parse_bridge_error_bytes(status_u16, &raw_bytes, fallback_step)
}

fn parse_bridge_error_bytes(
    status_u16: u16,
    raw_bytes: &[u8],
    fallback_step: DiagnosticStep,
) -> HourglassError {
    // Parse strictly into closed unit enums; discard `raw_bytes` immediately without echoing.
    let parsed: BridgeErrorEnvelope = serde_json::from_slice(raw_bytes).unwrap_or_default();
    let resolved_step = parsed
        .step
        .map(|s| s.into_diagnostic_step(fallback_step))
        .unwrap_or(fallback_step);

    let mut err = HourglassError::from_upstream_status(PROVIDER_ID, status_u16, resolved_step);
    if let Some(code) = parsed.code.and_then(|c| c.into_failure_code(resolved_step)) {
        err.code = code;
    }
    err.step = resolved_step;
    err
}

fn map_reqwest_error(err: &reqwest::Error, step: DiagnosticStep) -> HourglassError {
    let code = if err.is_timeout() {
        match step {
            DiagnosticStep::Exec => FailureCode::ExecTimeout,
            DiagnosticStep::FileIo => FailureCode::FileIoError,
            DiagnosticStep::WorkerBoot => FailureCode::WorkerNeverReady,
            DiagnosticStep::Drain => FailureCode::DrainDeadlineExceeded,
            _ => FailureCode::ProvisionTimeout,
        }
    } else if step == DiagnosticStep::FileIo && !err.is_connect() {
        FailureCode::FileIoError
    } else {
        FailureCode::Provider5xx
    };
    HourglassError::provider(PROVIDER_ID, code, step)
}

fn validate_sandbox_id_segment(
    sandbox_id: &str,
    step: DiagnosticStep,
) -> Result<(), HourglassError> {
    if sandbox_id.is_empty()
        || sandbox_id.len() > 128
        || !sandbox_id.as_bytes()[0].is_ascii_alphanumeric()
        || !sandbox_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(HourglassError::provider(
            PROVIDER_ID,
            FailureCode::InternalError,
            step,
        ));
    }
    Ok(())
}

/// Validates and normalizes a workspace file path into a clean relative path under `/workspace/`,
/// rejecting `..`, `.`, empty segments, absolute paths outside `/workspace/`, backslashes,
/// percent-encoded traversal tokens, and null bytes locally before any network call.
fn normalize_workspace_rel_path(raw_path: &str) -> Result<String, HourglassError> {
    let invalid = || {
        HourglassError::provider(
            PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        )
    };

    if raw_path.is_empty() || raw_path.contains('\0') || raw_path.contains('\\') {
        return Err(invalid());
    }

    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%00")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return Err(invalid());
    }

    if raw_path == WORKSPACE_ROOT || raw_path == WORKSPACE_PREFIX {
        return Err(invalid());
    }

    let rel = if let Some(stripped) = raw_path.strip_prefix(WORKSPACE_PREFIX) {
        stripped
    } else if raw_path.starts_with('/') {
        return Err(invalid());
    } else {
        raw_path
    };

    if rel.is_empty() {
        return Err(invalid());
    }

    let mut clean_segments = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(invalid());
        }
        clean_segments.push(seg);
    }

    if clean_segments.is_empty() {
        return Err(invalid());
    }

    Ok(clean_segments.join("/"))
}

fn encode_rel_path_segments(rel_path: &str) -> String {
    rel_path
        .split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn find_sse_delimiter(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

fn parse_sse_block(
    block_bytes: &[u8],
    sandbox_id: &str,
    resources_spec: &ResourceSpec,
    pricing_catalog: Option<&PricingCatalog>,
) -> Result<Option<ParsedSseEvent>, HourglassError> {
    let make_stream_err = |code: FailureCode, step: DiagnosticStep| {
        let base_err = HourglassError::provider(PROVIDER_ID, code, step);
        let rcpt = build_cloudflare_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings::default(),
            resources_spec,
            0,
            pricing_catalog,
            base_err.to_receipt_outcome(),
        );
        base_err.with_receipt(rcpt)
    };

    let text = std::str::from_utf8(block_bytes)
        .map_err(|_| make_stream_err(FailureCode::Provider5xx, DiagnosticStep::Exec))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let mut event_name = "message";
    let mut data_lines = Vec::new();
    for raw_line in trimmed.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event_name = rest.trim();
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }

    if data_lines.is_empty() {
        return Ok(None);
    }
    let payload_json = data_lines.join("\n");

    match event_name {
        "stdout" => {
            let chunk: SseChunkPayload = serde_json::from_str(&payload_json)
                .map_err(|_| make_stream_err(FailureCode::Provider5xx, DiagnosticStep::Exec))?;
            let bytes = BASE64_STANDARD
                .decode(chunk.chunk_b64.as_bytes())
                .map_err(|_| make_stream_err(FailureCode::Provider5xx, DiagnosticStep::Exec))?;
            Ok(Some(ParsedSseEvent {
                event: ExecStreamEvent::Stdout { data: bytes },
            }))
        }
        "stderr" => {
            let chunk: SseChunkPayload = serde_json::from_str(&payload_json)
                .map_err(|_| make_stream_err(FailureCode::Provider5xx, DiagnosticStep::Exec))?;
            let bytes = BASE64_STANDARD
                .decode(chunk.chunk_b64.as_bytes())
                .map_err(|_| make_stream_err(FailureCode::Provider5xx, DiagnosticStep::Exec))?;
            Ok(Some(ParsedSseEvent {
                event: ExecStreamEvent::Stderr { data: bytes },
            }))
        }
        "exit" => {
            let exit_payload: SseExitPayload = serde_json::from_str(&payload_json)
                .map_err(|_| make_stream_err(FailureCode::Provider5xx, DiagnosticStep::Exec))?;
            Ok(Some(ParsedSseEvent {
                event: ExecStreamEvent::Exit {
                    exit_code: exit_payload.exit_code,
                },
            }))
        }
        "error" => {
            let envelope: BridgeErrorEnvelope =
                serde_json::from_str(&payload_json).unwrap_or_default();
            let resolved_step = envelope
                .step
                .map(|s| s.into_diagnostic_step(DiagnosticStep::Exec))
                .unwrap_or(DiagnosticStep::Exec);
            let resolved_code = envelope
                .code
                .and_then(|c| c.into_failure_code(resolved_step))
                .unwrap_or(FailureCode::Provider5xx);
            Err(make_stream_err(resolved_code, resolved_step))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::{json, Value};
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    use super::*;
    use crate::config::HourglassConfig;
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_canary_scrubbing_conformance,
        run_mode_aware_conformance, DEFAULT_CANARY_SECRET,
    };
    use crate::traits::EnvConfigCredentialSource;
    use crate::types::MeasurementVantage;

    const TEST_SANDBOX_API_KEY: &str = "cf_ctrl_plane_secret_token_998877";

    #[derive(Debug, Clone)]
    struct MockBridgeRecord {
        mode: WorkloadMode,
        state: SandboxState,
        files: BTreeMap<String, Vec<u8>>,
        active_duration_ms: u64,
    }

    #[derive(Clone)]
    struct StatefulBridgeResponder {
        expected_api_key: String,
        counter: Arc<AtomicU64>,
        sandboxes: Arc<Mutex<BTreeMap<String, MockBridgeRecord>>>,
        observed_enable_internet: Arc<Mutex<Vec<bool>>>,
        next_cold_start: bool,
        next_provision_ms: u64,
        exec_ms: u64,
        active_duration_ms: u64,
    }

    impl StatefulBridgeResponder {
        fn new(expected_api_key: impl Into<String>) -> Self {
            Self {
                expected_api_key: expected_api_key.into(),
                counter: Arc::new(AtomicU64::new(1)),
                sandboxes: Arc::new(Mutex::new(BTreeMap::new())),
                observed_enable_internet: Arc::new(Mutex::new(Vec::new())),
                next_cold_start: true,
                next_provision_ms: 42,
                exec_ms: 48,
                active_duration_ms: 125,
            }
        }

        #[allow(clippy::result_large_err)]
        fn check_bearer(&self, req: &WireRequest) -> Result<(), ResponseTemplate> {
            let expected_header = format!("Bearer {}", self.expected_api_key);
            let actual = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok());
            if actual != Some(expected_header.as_str()) {
                return Err(ResponseTemplate::new(401).set_body_json(json!({
                    "error": "unauthorized",
                    "code": "auth_failed",
                    "step": "auth",
                })));
            }
            Ok(())
        }

        fn assert_no_control_token_in_guest_env(&self, body_json: &Value) {
            if let Some(env_obj) = body_json.get("env").and_then(Value::as_object) {
                for (k, v) in env_obj {
                    assert_ne!(
                        k, "CLOUDFLARE_SANDBOX_API_KEY",
                        "control-plane key name must never enter guest env"
                    );
                    assert!(
                        !v.as_str()
                            .unwrap_or_default()
                            .contains(&self.expected_api_key),
                        "control-plane bearer token must never enter guest env values"
                    );
                }
            }
        }
    }

    impl Respond for StatefulBridgeResponder {
        fn respond(&self, req: &WireRequest) -> ResponseTemplate {
            let req_path = req.url.path();
            let req_method = req.method.as_str();

            if req_path == "/health" && req_method == "GET" {
                return ResponseTemplate::new(200).set_body_json(json!({ "ok": true }));
            }

            if let Err(unauth) = self.check_bearer(req) {
                return unauth;
            }

            // POST /v1/sandbox
            if req_path == "/v1/sandbox" && req_method == "POST" {
                let payload: Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => {
                        return ResponseTemplate::new(400).set_body_json(json!({
                            "error": "invalid_json",
                            "code": "invalid_request",
                            "step": "provision",
                        }));
                    }
                };
                self.assert_no_control_token_in_guest_env(&payload);

                let mode = match payload.get("mode").and_then(Value::as_str) {
                    Some("command") => WorkloadMode::Command,
                    Some("worker") => WorkloadMode::Worker,
                    _ => {
                        return ResponseTemplate::new(400).set_body_json(json!({
                            "error": "invalid_mode",
                            "code": "invalid_request",
                            "step": "provision",
                        }));
                    }
                };

                let enable_internet = payload
                    .get("enable_internet")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.observed_enable_internet
                    .lock()
                    .unwrap()
                    .push(enable_internet);

                let seq = self.counter.fetch_add(1, Ordering::SeqCst);
                let id = format!("sbx_cf_{seq:04}");
                self.sandboxes.lock().unwrap().insert(
                    id.clone(),
                    MockBridgeRecord {
                        mode,
                        state: SandboxState::Running,
                        files: BTreeMap::new(),
                        active_duration_ms: self.active_duration_ms,
                    },
                );

                return ResponseTemplate::new(201).set_body_json(json!({
                    "id": id,
                    "status": "running",
                    "cold_start": self.next_cold_start,
                    "provision_ms": self.next_provision_ms,
                }));
            }

            let Some(rest) = req_path.strip_prefix("/v1/sandbox/") else {
                return ResponseTemplate::new(404).set_body_json(json!({
                    "error": "not_found",
                    "code": "not_found",
                    "step": "routing",
                }));
            };

            // /v1/sandbox/:id (GET status | DELETE destroy)
            if !rest.contains('/') {
                let sandbox_id = rest;
                if req_method == "GET" {
                    let guard = self.sandboxes.lock().unwrap();
                    let Some(entry) = guard.get(sandbox_id) else {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "error": "not_found",
                            "code": "not_found",
                            "step": "status",
                        }));
                    };
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "id": sandbox_id,
                        "mode": entry.mode,
                        "status": entry.state,
                        "exit_code": Value::Null,
                        "active_duration_ms": entry.active_duration_ms,
                    }));
                }
                if req_method == "DELETE" {
                    let removed = self.sandboxes.lock().unwrap().remove(sandbox_id);
                    if removed.is_none() {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "error": "not_found",
                            "code": "not_found",
                            "step": "teardown",
                        }));
                    }
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "deleted": true,
                        "teardown_ms": 5,
                    }));
                }
            }

            let (sandbox_id, subroute) = rest.split_once('/').unwrap();

            // POST /v1/sandbox/:id/drain
            if subroute == "drain" && req_method == "POST" {
                let mut guard = self.sandboxes.lock().unwrap();
                let Some(entry) = guard.get_mut(sandbox_id) else {
                    return ResponseTemplate::new(404).set_body_json(json!({
                        "error": "not_found",
                        "code": "not_found",
                        "step": "drain",
                    }));
                };
                entry.state = SandboxState::Draining;
                return ResponseTemplate::new(200).set_body_json(json!({
                    "status": "draining",
                    "drain_ms": 7,
                }));
            }

            // POST /v1/sandbox/:id/exec
            if subroute == "exec" && req_method == "POST" {
                {
                    let guard = self.sandboxes.lock().unwrap();
                    if !guard.contains_key(sandbox_id) {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "error": "not_found",
                            "code": "not_found",
                            "step": "exec",
                        }));
                    }
                }

                let payload: Value = serde_json::from_slice(&req.body).unwrap();
                self.assert_no_control_token_in_guest_env(&payload);

                let argv: Vec<String> = payload
                    .get("argv")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();

                let wants_sse = req
                    .headers
                    .get("accept")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.contains("text/event-stream"))
                    .unwrap_or(false);

                let (exit_code, stdout_bytes, stderr_bytes) = simulate_bridge_exec(&argv);

                if wants_sse {
                    if argv.first().map(String::as_str) == Some("stream-timeout-canary") {
                        let chunk_b64 = BASE64_STANDARD.encode(b"partial-before-timeout\n");
                        let sse_body = format!(
                            "event: stdout\r\ndata: {{\"chunk_b64\":\"{chunk_b64}\"}}\r\n\r\nevent: error\r\ndata: {{\"error\":\"timeout {DEFAULT_CANARY_SECRET} {TEST_SANDBOX_API_KEY}\",\"code\":\"exec_timeout\",\"step\":\"exec\"}}\r\n\r\n"
                        );
                        return ResponseTemplate::new(200)
                            .insert_header("content-type", "text/event-stream; charset=utf-8")
                            .set_body_raw(sse_body.into_bytes(), "text/event-stream");
                    }

                    let mut sse = String::new();
                    if !stdout_bytes.is_empty() {
                        let b64 = BASE64_STANDARD.encode(&stdout_bytes);
                        sse.push_str(&format!(
                            "event: stdout\ndata: {{\"chunk_b64\":\"{b64}\"}}\n\n"
                        ));
                    }
                    if !stderr_bytes.is_empty() {
                        let b64 = BASE64_STANDARD.encode(&stderr_bytes);
                        sse.push_str(&format!(
                            "event: stderr\ndata: {{\"chunk_b64\":\"{b64}\"}}\n\n"
                        ));
                    }
                    sse.push_str(&format!(
                        "event: exit\ndata: {{\"exit_code\":{exit_code},\"exec_ms\":{}}}\n\n",
                        self.exec_ms
                    ));
                    return ResponseTemplate::new(200)
                        .insert_header("content-type", "text/event-stream; charset=utf-8")
                        .set_body_raw(sse.into_bytes(), "text/event-stream");
                }

                return ResponseTemplate::new(200).set_body_json(json!({
                    "exit_code": exit_code,
                    "stdout_b64": BASE64_STANDARD.encode(&stdout_bytes),
                    "stderr_b64": BASE64_STANDARD.encode(&stderr_bytes),
                    "exec_ms": self.exec_ms,
                }));
            }

            // PUT | GET /v1/sandbox/:id/file/*
            if let Some(rel_path) = subroute.strip_prefix("file/") {
                let workspace_path = format!("/workspace/{rel_path}");
                if req_method == "PUT" {
                    let mut guard = self.sandboxes.lock().unwrap();
                    let Some(entry) = guard.get_mut(sandbox_id) else {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "error": "not_found",
                            "code": "not_found",
                            "step": "file_io",
                        }));
                    };
                    let bytes = req.body.clone();
                    let len = bytes.len();
                    entry.files.insert(workspace_path.clone(), bytes);
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "path": workspace_path,
                        "bytes_written": len,
                        "file_io_ms": 4,
                    }));
                }
                if req_method == "GET" {
                    let guard = self.sandboxes.lock().unwrap();
                    let Some(entry) = guard.get(sandbox_id) else {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "error": "not_found",
                            "code": "not_found",
                            "step": "file_io",
                        }));
                    };
                    let Some(bytes) = entry.files.get(&workspace_path) else {
                        return ResponseTemplate::new(404).set_body_json(json!({
                            "error": "file_not_found",
                            "code": "not_found",
                            "step": "file_io",
                        }));
                    };
                    return ResponseTemplate::new(200)
                        .insert_header("x-file-io-ms", "3")
                        .set_body_raw(bytes.clone(), "application/octet-stream");
                }
            }

            ResponseTemplate::new(404).set_body_json(json!({
                "error": "not_found",
                "code": "not_found",
                "step": "routing",
            }))
        }
    }

    fn simulate_bridge_exec(argv: &[String]) -> (i32, Vec<u8>, Vec<u8>) {
        if argv.len() >= 3 && argv[1] == "-c" {
            if let Some(quoted) = argv[2]
                .strip_prefix("printf '")
                .and_then(|s| s.strip_suffix('\''))
            {
                return (0, quoted.as_bytes().to_vec(), Vec::new());
            }
        }
        match argv.first().map(String::as_str) {
            Some("warn-and-fail") => (42, b"step-1\n".to_vec(), b"err-line\n".to_vec()),
            Some("echo") => {
                let joined = format!("{}\n", argv[1..].join(" "));
                (0, joined.into_bytes(), Vec::new())
            }
            _ => (0, b"ok".to_vec(), Vec::new()),
        }
    }

    fn make_credential_source(base_url: &str, api_key: &str) -> Arc<dyn CredentialSource> {
        let mut cfg = HourglassConfig::default();
        cfg.providers.cloudflare.enabled = true;
        let env_map = BTreeMap::from([
            ("CLOUDFLARE_SANDBOX_URL".to_string(), base_url.to_string()),
            (
                "CLOUDFLARE_SANDBOX_API_KEY".to_string(),
                api_key.to_string(),
            ),
        ]);
        Arc::new(EnvConfigCredentialSource::with_env_map(cfg, env_map).expect("valid cred source"))
    }

    #[test]
    fn capabilities_match_cloudflare_containers_spec() {
        let cred =
            make_credential_source("https://sandbox.example.workers.dev", TEST_SANDBOX_API_KEY);
        let provider = CloudflareProvider::new(cred);
        let caps = provider.capabilities();

        assert_eq!(caps.provider_id, "cloudflare");
        assert_eq!(caps.os_environment, OsEnvironment::Linux);
        assert_eq!(caps.isolation_tier, IsolationTier::MicroVm);
        assert_eq!(
            caps.egress_modes,
            vec![EgressCapability::None, EgressCapability::Full]
        );
        assert!(caps.secret_proxy_supported);
        assert!(caps.zero_ambient_credentials);
        assert!(caps.warm_pool_supported);
        assert!(!caps.snapshot_pause_supported);
        assert!(caps.command_mode);
        assert!(caps.worker_mode);
        assert!(!format!("{provider:?}").contains(TEST_SANDBOX_API_KEY));
    }

    #[tokio::test]
    async fn passes_mode_aware_conformance_in_both_command_and_worker_modes() {
        let server = MockServer::start().await;
        let bridge = StatefulBridgeResponder::new(TEST_SANDBOX_API_KEY);
        Mock::given(path_regex("^/.*"))
            .respond_with(bridge)
            .mount(&server)
            .await;

        let provider =
            CloudflareProvider::new(make_credential_source(&server.uri(), TEST_SANDBOX_API_KEY));

        assert!(provider.check_health().await.expect("bridge health check"));

        let receipts = run_mode_aware_conformance(&provider, "cloudflare/sandbox:bookworm")
            .await
            .expect("CloudflareProvider must pass full Command + Worker conformance");

        // 6 Command receipts + 4 Worker receipts = 10 total receipts
        assert_eq!(receipts.len(), 10);

        let command_receipts: Vec<&Receipt> = receipts
            .iter()
            .filter(|r| r.mode == WorkloadMode::Command)
            .collect();
        let worker_receipts: Vec<&Receipt> = receipts
            .iter()
            .filter(|r| r.mode == WorkloadMode::Worker)
            .collect();

        assert_eq!(command_receipts.len(), 6);
        assert_eq!(worker_receipts.len(), 4);

        for rcpt in &command_receipts {
            assert_eq!(rcpt.provider, "cloudflare");
            assert_eq!(rcpt.measurement_vantage, MeasurementVantage::InPath);
            assert_eq!(rcpt.cost.billing_model, BillingModel::ActiveCpu);
            assert_no_canary_leak(rcpt, TEST_SANDBOX_API_KEY, "command receipt control token");
        }
        for rcpt in &worker_receipts {
            assert_eq!(rcpt.provider, "cloudflare");
            assert_eq!(rcpt.measurement_vantage, MeasurementVantage::OutOfBand);
            assert_eq!(rcpt.cost.billing_model, BillingModel::ActiveCpu);
            assert_no_canary_leak(rcpt, TEST_SANDBOX_API_KEY, "worker receipt control token");
        }
    }

    #[tokio::test]
    async fn passes_canary_scrubbing_conformance_and_scrubs_hostile_bridge_errors() {
        let healthy_server = MockServer::start().await;
        Mock::given(path_regex("^/.*"))
            .respond_with(StatefulBridgeResponder::new(TEST_SANDBOX_API_KEY))
            .mount(&healthy_server)
            .await;

        let canary = "hg_canary_secret_9f8e7d_cloudflare";
        let failing_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .respond_with(ResponseTemplate::new(502).set_body_json(json!({
                "error": format!("boot crash env={canary} bearer={TEST_SANDBOX_API_KEY}"),
                "code": "image_pull_failed",
                "step": "provision",
                "raw_stack": format!("SECRET={canary}"),
            })))
            .mount(&failing_server)
            .await;

        let healthy_provider = CloudflareProvider::new(make_credential_source(
            &healthy_server.uri(),
            TEST_SANDBOX_API_KEY,
        ));
        let failing_provider = CloudflareProvider::new(make_credential_source(
            &failing_server.uri(),
            TEST_SANDBOX_API_KEY,
        ));

        run_canary_scrubbing_conformance(
            &healthy_provider,
            &failing_provider,
            "cloudflare/sandbox:bookworm",
            canary,
        )
        .await
        .expect("canary scrubbing conformance must pass");

        // Verify structured bridge error mapping + attached failure receipt + non-JSON upstream body scrubbing
        let mut req = CreateSandboxRequest::command("cloudflare/sandbox:bookworm");
        req.env.insert("CANARY", canary);
        let pull_err = failing_provider.create(&req).await.unwrap_err();
        assert_eq!(pull_err.failure_code(), FailureCode::ImagePullFailed);
        assert_eq!(pull_err.diagnostic_step(), DiagnosticStep::Provision);
        assert_eq!(pull_err.upstream_status, Some(502));
        assert!(pull_err.receipt().is_some());
        assert_error_no_canary_leak(&pull_err, canary, "structured 502 image_pull_failed");
        assert_error_no_canary_leak(&pull_err, TEST_SANDBOX_API_KEY, "control token scrub");

        // Plain-text / HTML 503 upstream proxy failure containing canary and control-plane token
        let raw_html_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .respond_with(ResponseTemplate::new(503).set_body_string(format!(
                "<html>worker exception: {canary} / {TEST_SANDBOX_API_KEY}</html>"
            )))
            .mount(&raw_html_server)
            .await;

        let raw_html_provider = CloudflareProvider::new(make_credential_source(
            &raw_html_server.uri(),
            TEST_SANDBOX_API_KEY,
        ));
        let err_503 = raw_html_provider.create(&req).await.unwrap_err();
        assert_eq!(err_503.failure_code(), FailureCode::Provider5xx);
        assert!(err_503.is_retryable());
        assert_error_no_canary_leak(&err_503, canary, "raw 503 html body");
        assert_error_no_canary_leak(&err_503, TEST_SANDBOX_API_KEY, "raw 503 control key");
    }

    #[tokio::test]
    async fn maps_egress_policy_to_enable_internet_and_rejects_allowlist() {
        let server = MockServer::start().await;
        let bridge = StatefulBridgeResponder::new(TEST_SANDBOX_API_KEY);
        let observed = bridge.observed_enable_internet.clone();
        Mock::given(path_regex("^/.*"))
            .respond_with(bridge)
            .mount(&server)
            .await;

        let provider =
            CloudflareProvider::new(make_credential_source(&server.uri(), TEST_SANDBOX_API_KEY));

        let mut none_req = CreateSandboxRequest::command("cloudflare/sandbox:bookworm");
        none_req.egress = EgressPolicy::None;
        let c1 = provider.create(&none_req).await.unwrap();
        assert_eq!(c1.data.state, SandboxState::Running);

        let mut full_req = CreateSandboxRequest::command("cloudflare/sandbox:bookworm");
        full_req.egress = EgressPolicy::Full;
        let c2 = provider.create(&full_req).await.unwrap();
        assert_eq!(c2.data.state, SandboxState::Running);

        assert_eq!(*observed.lock().unwrap(), vec![false, true]);

        // Allowlist is unsupported by Cloudflare Containers and must fail fast before network call
        let mut allow_req = CreateSandboxRequest::command("cloudflare/sandbox:bookworm");
        allow_req.egress = EgressPolicy::Allowlist(vec!["api.openai.com".to_string()]);
        let err = provider.create(&allow_req).await.unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::CapabilityGate);
        assert!(err.receipt().is_some());
        assert_eq!(observed.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn exec_stream_parses_sse_stdout_stderr_exit_and_scrubs_error_frames() {
        let server = MockServer::start().await;
        Mock::given(path_regex("^/.*"))
            .respond_with(StatefulBridgeResponder::new(TEST_SANDBOX_API_KEY))
            .mount(&server)
            .await;

        let provider =
            CloudflareProvider::new(make_credential_source(&server.uri(), TEST_SANDBOX_API_KEY));

        let created = provider
            .create(&CreateSandboxRequest::command(
                "cloudflare/sandbox:bookworm",
            ))
            .await
            .unwrap();
        let sandbox_id = &created.data.sandbox_id;

        // 1. Healthy SSE stream: stdout + stderr + exit
        let stream = provider
            .exec_stream(sandbox_id, &ExecRequest::new(["warn-and-fail"]))
            .await
            .expect("open SSE stream");
        let events: Vec<ExecStreamEvent> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .expect("all SSE frames valid");

        assert_eq!(
            events,
            vec![
                ExecStreamEvent::Stdout {
                    data: b"step-1\n".to_vec(),
                },
                ExecStreamEvent::Stderr {
                    data: b"err-line\n".to_vec(),
                },
                ExecStreamEvent::Exit { exit_code: 42 },
            ]
        );

        // 2. Mid-stream SSE `event: error` frame with CRLF delimiters and canary secret
        let mut err_req = ExecRequest::new(["stream-timeout-canary"]);
        err_req.env.insert("STREAM_CANARY", DEFAULT_CANARY_SECRET);
        let err_stream = provider.exec_stream(sandbox_id, &err_req).await.unwrap();
        let items: Vec<Result<ExecStreamEvent, HourglassError>> = err_stream.collect().await;

        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].as_ref().unwrap(),
            &ExecStreamEvent::Stdout {
                data: b"partial-before-timeout\n".to_vec(),
            }
        );
        let mid_err = items[1].as_ref().unwrap_err();
        assert_eq!(mid_err.failure_code(), FailureCode::ExecTimeout);
        assert_eq!(mid_err.diagnostic_step(), DiagnosticStep::Exec);
        assert!(mid_err.receipt().is_some());
        assert_error_no_canary_leak(mid_err, DEFAULT_CANARY_SECRET, "SSE error frame canary");
        assert_error_no_canary_leak(mid_err, TEST_SANDBOX_API_KEY, "SSE error frame api key");
    }

    #[tokio::test]
    async fn active_cpu_accounting_meters_exec_and_active_duration_not_idle_wall_clock() {
        let server = MockServer::start().await;
        let mut bridge = StatefulBridgeResponder::new(TEST_SANDBOX_API_KEY);
        bridge.next_cold_start = false; // warm pool hit reported by bridge
        bridge.next_provision_ms = 10;
        bridge.exec_ms = 50;
        bridge.active_duration_ms = 125;
        Mock::given(path_regex("^/.*"))
            .respond_with(bridge)
            .mount(&server)
            .await;

        let catalog = PricingCatalog::builtin().expect("builtin providers.toml");
        let provider =
            CloudflareProvider::new(make_credential_source(&server.uri(), TEST_SANDBOX_API_KEY))
                .with_pricing_catalog(catalog.clone());

        let mut create_req = CreateSandboxRequest::command("cloudflare/sandbox:bookworm");
        create_req.resources = ResourceSpec {
            vcpu: 2.0,
            memory_mb: 2048,
            disk_mb: Some(4096),
            gpu: None,
        };

        let created = provider.create(&create_req).await.unwrap();
        assert!(!created.receipt.cold_start);
        assert_eq!(created.receipt.timings.provision_ms, Some(10));
        assert_eq!(created.receipt.cost.billing_model, BillingModel::ActiveCpu);
        assert_eq!(
            created.receipt.cost.pricing_catalog_version,
            crate::DEFAULT_PRICING_CATALOG_VERSION
        );

        // Simulate idle wall-clock time between create and exec; active-CPU accounting must NOT include it.
        tokio::time::sleep(Duration::from_millis(80)).await;

        let exec_env = provider
            .exec(
                &created.data.sandbox_id,
                &ExecRequest::new(["echo", "active-cpu"]),
            )
            .await
            .unwrap();
        assert_eq!(exec_env.receipt.timings.exec_ms, Some(50));
        // 2.0 vCPU * 0.050s = 0.100 vcpu_seconds; 2 GiB * 0.050s = 0.100 memory_gb_seconds; 4 GiB * 0.050s = 0.200 disk_gb_seconds
        assert!((exec_env.receipt.resources.vcpu_seconds - 0.100).abs() < 1e-9);
        assert!((exec_env.receipt.resources.memory_gb_seconds - 0.100).abs() < 1e-9);
        assert!((exec_env.receipt.resources.disk_gb_seconds.unwrap() - 0.200).abs() < 1e-9);

        let expected_exec_cost =
            catalog.providers["cloudflare"].estimate_cost_usd(&exec_env.receipt.resources);
        assert!(expected_exec_cost > 0.0);
        assert!(
            (exec_env.receipt.cost.catalog_estimated_cost_usd - expected_exec_cost).abs() < 1e-12
        );

        let status_env = provider.status(&created.data.sandbox_id).await.unwrap();
        assert_eq!(status_env.receipt.timings.active_duration_ms, Some(125));
        // 2.0 vCPU * 0.125s = 0.250 vcpu_seconds
        assert!((status_env.receipt.resources.vcpu_seconds - 0.250).abs() < 1e-9);

        let destroyed = provider.destroy(&created.data.sandbox_id).await.unwrap();
        assert_eq!(destroyed.receipt.timings.teardown_ms, Some(5));
        assert_eq!(destroyed.receipt.resources.vcpu_seconds, 0.0);
        assert_eq!(destroyed.receipt.cost.catalog_estimated_cost_usd, 0.0);

        // Optional catalog disabled (`without_pricing_catalog`) still stamps ActiveCpu with 0.0 estimate
        let no_cat_provider =
            CloudflareProvider::new(make_credential_source(&server.uri(), TEST_SANDBOX_API_KEY))
                .without_pricing_catalog();
        let created2 = no_cat_provider.create(&create_req).await.unwrap();
        assert_eq!(created2.receipt.cost.billing_model, BillingModel::ActiveCpu);
        assert_eq!(created2.receipt.cost.catalog_estimated_cost_usd, 0.0);
    }

    #[tokio::test]
    async fn rejects_invalid_paths_locally_before_network_and_maps_read_404_to_file_io_error() {
        let server = MockServer::start().await;
        Mock::given(path_regex("^/.*"))
            .respond_with(StatefulBridgeResponder::new(TEST_SANDBOX_API_KEY))
            .mount(&server)
            .await;

        let provider =
            CloudflareProvider::new(make_credential_source(&server.uri(), TEST_SANDBOX_API_KEY));
        let created = provider
            .create(&CreateSandboxRequest::command(
                "cloudflare/sandbox:bookworm",
            ))
            .await
            .unwrap();
        let sandbox_id = &created.data.sandbox_id;

        let before_reqs = server.received_requests().await.unwrap().len();

        let bad_paths = [
            "",
            "/workspace",
            "/workspace/",
            "../secret.txt",
            "/workspace/../etc/passwd",
            "/etc/passwd",
            "nested/../../outside",
            "nested/./file.txt",
            "bad\0file.txt",
            "dir\\escape.txt",
            "%2e%2e/etc/passwd",
        ];

        for bad in bad_paths {
            let w_err = provider
                .write_file(
                    sandbox_id,
                    &FileWriteRequest {
                        path: bad.to_string(),
                        contents: vec![1, 2, 3],
                    },
                )
                .await
                .expect_err("bad write_file path must fail locally");
            assert_eq!(w_err.failure_code(), FailureCode::FileIoError);
            assert_eq!(w_err.diagnostic_step(), DiagnosticStep::FileIo);
            assert!(w_err.receipt().is_some());

            let r_err = provider
                .read_file(sandbox_id, bad)
                .await
                .expect_err("bad read_file path must fail locally");
            assert_eq!(r_err.failure_code(), FailureCode::FileIoError);
            assert_eq!(r_err.diagnostic_step(), DiagnosticStep::FileIo);
            assert!(r_err.receipt().is_some());
        }

        // Zero network calls were made for any invalid path
        let after_bad_reqs = server.received_requests().await.unwrap().len();
        assert_eq!(before_reqs, after_bad_reqs);

        // Relative workspace path without leading `/workspace/` works seamlessly
        provider
            .write_file(
                sandbox_id,
                &FileWriteRequest {
                    path: "rel/sub/check.bin".to_string(),
                    contents: vec![0, 255, 128],
                },
            )
            .await
            .expect("relative workspace write");
        let read_rel = provider
            .read_file(sandbox_id, "/workspace/rel/sub/check.bin")
            .await
            .expect("canonical workspace read");
        assert_eq!(read_rel.data.contents, vec![0, 255, 128]);
        assert_eq!(read_rel.receipt.timings.file_io_ms, Some(3));

        // Missing file 404 maps to FailureCode::FileIoError
        let missing_err = provider
            .read_file(sandbox_id, "/workspace/does_not_exist.txt")
            .await
            .expect_err("missing file must fail");
        assert_eq!(missing_err.failure_code(), FailureCode::FileIoError);
        assert_eq!(missing_err.diagnostic_step(), DiagnosticStep::FileIo);
        assert_eq!(missing_err.upstream_status, Some(404));
        assert!(missing_err.receipt().is_some());
    }

    #[tokio::test]
    async fn covers_command_and_worker_failure_code_families_and_mode_guards() {
        use crate::error::FailureFamily;

        // 1. Worker-family failures: `worker_never_ready`, `worker_entrypoint_failed`, `drain_deadline_exceeded`
        {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/sandbox"))
                .respond_with(ResponseTemplate::new(502).set_body_json(json!({
                    "error": "worker_never_ready",
                    "code": "worker_never_ready",
                    "step": "provision",
                })))
                .mount(&server)
                .await;

            let provider = CloudflareProvider::new(make_credential_source(
                &server.uri(),
                TEST_SANDBOX_API_KEY,
            ));
            let worker_req = CreateSandboxRequest::worker(
                "cloudflare/sandbox-worker:latest",
                vec!["node".into(), "runner.mjs".into()],
            );
            let err = provider.spawn_worker(&worker_req).await.unwrap_err();
            assert_eq!(err.failure_code(), FailureCode::WorkerNeverReady);
            assert_eq!(err.failure_code().family(), FailureFamily::Worker);
            let rcpt = err.receipt().expect("worker failure receipt attached");
            assert_eq!(rcpt.mode, WorkloadMode::Worker);
            assert_eq!(rcpt.measurement_vantage, MeasurementVantage::OutOfBand);
            assert_eq!(
                rcpt.outcome.failure_code,
                Some(FailureCode::WorkerNeverReady)
            );
        }

        {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/sandbox"))
                .respond_with(ResponseTemplate::new(502).set_body_json(json!({
                    "error": "worker_entrypoint_failed",
                    "code": "worker_entrypoint_failed",
                    "step": "worker_boot",
                })))
                .mount(&server)
                .await;

            let provider = CloudflareProvider::new(make_credential_source(
                &server.uri(),
                TEST_SANDBOX_API_KEY,
            ));
            let worker_req = CreateSandboxRequest::worker(
                "cloudflare/sandbox-worker:latest",
                vec!["/nonexistent-bin".into()],
            );
            let err = provider.spawn_worker(&worker_req).await.unwrap_err();
            assert_eq!(err.failure_code(), FailureCode::WorkerEntrypointFailed);
            assert_eq!(err.failure_code().family(), FailureFamily::Worker);
            assert_eq!(err.diagnostic_step(), DiagnosticStep::WorkerBoot);
            let rcpt = err.receipt().expect("worker entrypoint failure receipt");
            assert_eq!(rcpt.measurement_vantage, MeasurementVantage::OutOfBand);
        }

        {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/sandbox/sbx_worker_drain/drain"))
                .respond_with(ResponseTemplate::new(504).set_body_json(json!({
                    "error": "drain_deadline_exceeded",
                    "code": "drain_deadline_exceeded",
                    "step": "drain",
                })))
                .mount(&server)
                .await;

            let provider = CloudflareProvider::new(make_credential_source(
                &server.uri(),
                TEST_SANDBOX_API_KEY,
            ));
            let err = provider.drain("sbx_worker_drain").await.unwrap_err();
            assert_eq!(err.failure_code(), FailureCode::DrainDeadlineExceeded);
            assert_eq!(err.failure_code().family(), FailureFamily::Worker);
            assert_eq!(err.diagnostic_step(), DiagnosticStep::Drain);
            let rcpt = err.receipt().expect("drain failure receipt");
            assert_eq!(rcpt.measurement_vantage, MeasurementVantage::OutOfBand);
        }

        // 2. Command-family failures (`exec_timeout`, `file_io_error`) + Worker sandbox rejects Command RPCs cleanly
        {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/sandbox/sbx_cmd_timeout/exec"))
                .respond_with(ResponseTemplate::new(504).set_body_json(json!({
                    "error": "exec_timeout",
                    "code": "exec_timeout",
                    "step": "exec",
                })))
                .mount(&server)
                .await;
            Mock::given(path_regex("^/.*"))
                .respond_with(StatefulBridgeResponder::new(TEST_SANDBOX_API_KEY))
                .mount(&server)
                .await;

            let provider = CloudflareProvider::new(make_credential_source(
                &server.uri(),
                TEST_SANDBOX_API_KEY,
            ));

            let exec_err = provider
                .exec("sbx_cmd_timeout", &ExecRequest::new(["sleep", "60"]))
                .await
                .unwrap_err();
            assert_eq!(exec_err.failure_code(), FailureCode::ExecTimeout);
            assert_eq!(exec_err.failure_code().family(), FailureFamily::Command);
            let exec_rcpt = exec_err.receipt().expect("exec timeout receipt");
            assert_eq!(exec_rcpt.measurement_vantage, MeasurementVantage::InPath);

            // Spawn a Worker-mode sandbox and verify imperative Command operations fail cleanly without panicking
            let worker_spawned = provider
                .spawn_worker(&CreateSandboxRequest::worker(
                    "cloudflare/sandbox-worker:latest",
                    vec!["node".into(), "daemon.mjs".into()],
                ))
                .await
                .unwrap();
            let wid = &worker_spawned.data.sandbox_id;

            let mode_err = provider
                .exec(wid, &ExecRequest::new(["echo", "nope"]))
                .await
                .unwrap_err();
            assert_eq!(mode_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        }
    }

    #[tokio::test]
    async fn cloudflare_create_and_drain_meter_and_retain_observed_allocations() {
        let server = MockServer::start().await;

        // 1. Create requests 1 vCPU / 512 MiB, upstream allocates 2 vCPU / 1024 MiB.
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "sbx_cf_create_obs",
                "status": "running",
                "cold_start": true,
                "provision_ms": 200,
                "resources": {
                    "vcpu": 2.0,
                    "memory_mb": 1024,
                    "disk_mb": 8192
                }
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        // 2. Second spawn_worker omits resources on create; drain is the first operation to report
        //    observed 4 vCPU / 2048 MiB, followed by a status response omitting resources.
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "sbx_cf_drain_obs",
                "status": "running",
                "cold_start": true,
                "provision_ms": 150
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sbx_cf_drain_obs/drain"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "draining",
                "drain_ms": 500,
                "resources": {
                    "vcpu": 4.0,
                    "memory_mb": 2048
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/sandbox/sbx_cf_drain_obs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sbx_cf_drain_obs",
                "mode": "worker",
                "status": "stopped",
                "exit_code": 0,
                "active_duration_ms": 900
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sbx_cf_drain_obs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "deleted": true,
                "teardown_ms": 100
            })))
            .mount(&server)
            .await;

        let provider =
            CloudflareProvider::new(make_credential_source(&server.uri(), TEST_SANDBOX_API_KEY));

        let mut create_req = CreateSandboxRequest::command("cloudflare/sandbox:latest");
        create_req.resources = ResourceSpec::new(1.0, 512);
        let created = provider
            .create(&create_req)
            .await
            .expect("create with observed allocation");
        assert_eq!(created.receipt.resources.vcpu, 2.0);
        assert_eq!(created.receipt.resources.memory_mb, 1024);

        let requested_only_rcpt = provider.make_receipt(
            Some("sbx_cf_create_obs".to_string()),
            WorkloadMode::Command,
            SandboxOperation::Create,
            true,
            created.receipt.timings.clone(),
            &create_req.resources,
            200,
            ReceiptOutcome::success(),
        );
        assert!(
            created.receipt.cost.catalog_estimated_cost_usd
                > requested_only_rcpt.cost.catalog_estimated_cost_usd,
            "create receipt cost must reflect observed 2 vCPU / 1024 MiB allocation"
        );

        let mut worker_req = CreateSandboxRequest::worker(
            "cloudflare/sandbox-worker:latest",
            vec!["node".into(), "worker.mjs".into()],
        );
        worker_req.resources = ResourceSpec::new(1.0, 512);
        provider
            .spawn_worker(&worker_req)
            .await
            .expect("spawn worker without create resources");

        let drained = provider
            .drain("sbx_cf_drain_obs")
            .await
            .expect("drain observes allocation");
        assert_eq!(drained.data.resources, Some(ResourceSpec::new(4.0, 2048)));
        assert_eq!(drained.receipt.resources.vcpu, 4.0);
        assert_eq!(drained.receipt.resources.memory_mb, 2048);

        let status_after = provider
            .status("sbx_cf_drain_obs")
            .await
            .expect("subsequent status without resources retains drain observation");
        assert_eq!(
            status_after.data.resources,
            Some(ResourceSpec::new(4.0, 2048))
        );
        assert_eq!(status_after.receipt.resources.vcpu, 4.0);
        assert_eq!(status_after.receipt.resources.memory_mb, 2048);

        let destroyed = provider
            .destroy("sbx_cf_drain_obs")
            .await
            .expect("destroy meters retained drain allocation");
        assert_eq!(destroyed.receipt.resources.vcpu, 4.0);
        assert_eq!(destroyed.receipt.resources.memory_mb, 2048);
    }
}
