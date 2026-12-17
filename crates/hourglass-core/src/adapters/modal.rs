//! Modal Linux gVisor and Windows microVM adapters sharing one HTTP/SSE transport.
//! The two operating systems have separate bridge routes, capabilities and rates.
//! The bridge key is used only for bearer authentication, never as guest environment.

use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use futures::stream::{self, Stream, StreamExt};
use serde::{Deserialize, Serialize};

use crate::adapters::common::{
    build_provider_receipt, build_provider_receipt_with_gpu_duration_us, encode_rel_path_segments,
    format_colon_gpu_spec, is_valid_sandbox_id, map_reqwest_transport_error,
    map_upstream_http_status, normalize_posix_workdir, normalize_windows_workspace_cwd,
    normalize_windows_workspace_path, normalize_workspace_path, require_valid_sandbox_id,
    resolve_provider_gpu_allocation_with_ceiling, rewrite_windows_workspace_arg,
    validate_exec_argv, GpuRuntimeCursor,
};
use crate::config::PricingCatalog;
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{
    CredentialSource, GpuRuntimeStateSnapshot, ProviderCredentials, RequestAuthContext,
    SandboxProvider,
};
use crate::types::{
    BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
    ExecOutput, ExecRequest, ExecStreamEvent, FileReadResponse, FileWriteRequest, IsolationTier,
    OsEnvironment, OutcomeEnvelope, Receipt, ReceiptOutcome, ReceiptTimings, ResourceSpec,
    SandboxHandle, SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

/// Canonical provider identifier for the Modal Sandboxes adapter.
pub const PROVIDER_ID: &str = "modal";
/// Separate routing identity for the Windows Server x64 microVM.
pub const WINDOWS_PROVIDER_ID: &str = "modal_windows";
/// Only this named Windows base image has been qualified.
pub const WINDOWS_IMAGE: &str = "modal/base/windows-server:latest";

const HEADER_FILE_IO_MS: &str = "x-file-io-ms";
const DEFAULT_HTTP_TIMEOUT_PADDING_MS: u64 = 5_000;

/// Boxed async stream of incremental [`ExecStreamEvent`] frames emitted by [`ModalProvider::exec_stream`].
pub type ModalExecEventStream =
    Pin<Box<dyn Stream<Item = Result<ExecStreamEvent, HourglassError>> + Send>>;

#[derive(Debug, Clone)]
struct TrackedModalSandbox {
    mode: WorkloadMode,
    resources: ResourceSpec,
    gpu_cursor: GpuRuntimeCursor,
}

const MAX_CLOSED_GPU_CURSORS: usize = 4_096;

/// Modal [`SandboxProvider`] communicating with `bridges/modal-node/`.
#[derive(Clone)]
pub struct ModalProvider {
    capabilities: CapabilityDescriptor,
    credential_source: Arc<dyn CredentialSource>,
    client: reqwest::Client,
    pricing_catalog: Option<PricingCatalog>,
    max_resources: Option<ResourceSpec>,
    sandboxes: Arc<Mutex<BTreeMap<String, TrackedModalSandbox>>>,
    closed_gpu_cursors: Arc<Mutex<BTreeMap<String, GpuRuntimeCursor>>>,
}

impl std::fmt::Debug for ModalProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModalProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("has_pricing_catalog", &self.pricing_catalog.is_some())
            .field("max_resources", &self.max_resources)
            .finish()
    }
}

impl ModalProvider {
    /// Returns the static capability posture for Modal Sandboxes (`Linux`, `GVisor`, `Command` + `Worker`, `ActiveCpu`, GPU SKUs `T4..B200`).
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::GVisor,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: true,
            gpu_models: vec![
                "T4".to_string(),
                "L4".to_string(),
                "A10G".to_string(),
                "L40S".to_string(),
                "A100-40GB".to_string(),
                "A100-80GB".to_string(),
                "H100".to_string(),
                "H200".to_string(),
                "B200".to_string(),
            ],
            max_gpus: 8,
        }
    }

    /// Creates a [`ModalProvider`] backed by `credential_source` and the built-in [`PricingCatalog`].
    pub fn new(credential_source: Arc<dyn CredentialSource>) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            credential_source,
            client: reqwest::Client::new(),
            pricing_catalog: PricingCatalog::builtin().ok(),
            max_resources: None,
            sandboxes: Arc::new(Mutex::new(BTreeMap::new())),
            closed_gpu_cursors: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Overrides the underlying [`reqwest::Client`].
    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    /// Overrides the [`PricingCatalog`] used to compute `catalog_estimated_cost_usd`.
    pub fn with_pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self
    }

    /// Sets an optional per-sandbox [`ResourceSpec`] ceiling advertised to the router Capability Gate.
    pub fn with_max_resources(mut self, max_resources: ResourceSpec) -> Self {
        self.max_resources = Some(max_resources);
        self
    }

    /// Windows Server x64 supports command sandboxes only.
    pub fn windows_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: WINDOWS_PROVIDER_ID.to_owned(),
            os_environment: OsEnvironment::Windows,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: false,
            snapshot_pause_supported: false,
            command_mode: true,
            worker_mode: false,
            gpu_models: vec![],
            max_gpus: 0,
        }
    }

    /// Uses a distinct endpoint so a Linux-only bridge cannot accept Windows requests.
    pub fn new_windows(credential_source: Arc<dyn CredentialSource>) -> Self {
        Self {
            capabilities: Self::windows_capabilities(),
            ..Self::new(credential_source)
        }
    }

    fn windows(&self) -> bool {
        self.capabilities.os_environment == OsEnvironment::Windows
    }

    fn file_path(&self, raw: &str) -> Result<String, HourglassError> {
        if self.windows() {
            let (canonical, _) = normalize_windows_workspace_path(raw, self.provider_id())?;
            Ok(canonical.trim_start_matches("/workspace/").to_owned())
        } else {
            normalize_workspace_path(raw, self.provider_id()).map(|(_, rel)| rel)
        }
    }

    /// Executes a command over SSE (`Accept: text/event-stream`), yielding incremental [`ExecStreamEvent`] frames.
    pub async fn exec_stream(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<ModalExecEventStream, HourglassError> {
        let resources_spec = self.ensure_command_resources(sandbox_id)?;
        let op_generation = self.current_gpu_generation(sandbox_id);
        let (response, _started) = self
            .send_modal_exec_request(
                sandbox_id,
                req,
                &resources_spec,
                op_generation,
                "text/event-stream",
            )
            .await?;

        let state = ModalSseState {
            provider_id: self.provider_id().to_owned(),
            byte_stream: response.bytes_stream(),
            buffer: Vec::new(),
            pending: VecDeque::new(),
            finished: false,
            sandbox_id: sandbox_id.to_string(),
            resources_spec,
            pricing_catalog: self.pricing_catalog.clone(),
        };

        let stream = stream::unfold(state, |mut st| async move {
            loop {
                if let Some(item) = st.pending.pop_front() {
                    return Some((item, st));
                }
                if st.finished {
                    return None;
                }
                match st.byte_stream.next().await {
                    Some(Ok(chunk)) => {
                        st.buffer.extend_from_slice(&chunk);
                        while let Some((idx, delim_len)) = find_sse_delim(&st.buffer) {
                            let block = st.buffer[..idx].to_vec();
                            st.buffer.drain(..idx + delim_len);
                            match parse_modal_sse_block(
                                &st.provider_id,
                                &block,
                                &st.sandbox_id,
                                &st.resources_spec,
                                st.pricing_catalog.as_ref(),
                            ) {
                                Ok(Some(ev)) => st.pending.push_back(Ok(ev)),
                                Ok(None) => {}
                                Err(err) => {
                                    st.pending.push_back(Err(err));
                                    st.finished = true;
                                    break;
                                }
                            }
                        }
                    }
                    Some(Err(transport_err)) => {
                        let base_err = map_reqwest_transport_error(
                            &st.provider_id,
                            &transport_err,
                            DiagnosticStep::Exec,
                        );
                        let rcpt = build_provider_receipt(
                            &st.provider_id,
                            BillingModel::ActiveCpu,
                            st.pricing_catalog.as_ref(),
                            Some(st.sandbox_id.clone()),
                            WorkloadMode::Command,
                            SandboxOperation::Exec,
                            false,
                            &st.resources_spec,
                            0,
                            ReceiptTimings::default(),
                            base_err.to_receipt_outcome(),
                        );
                        st.finished = true;
                        return Some((Err(base_err.with_receipt(rcpt)), st));
                    }
                    None => {
                        st.finished = true;
                    }
                }
            }
        });

        Ok(Box::pin(stream))
    }

    async fn send_modal_exec_request(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
        resources_spec: &ResourceSpec,
        op_generation: Option<u64>,
        accept: &'static str,
    ) -> Result<(reqwest::Response, std::time::Instant), HourglassError> {
        require_valid_sandbox_id(self.provider_id(), sandbox_id, DiagnosticStep::Exec).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    resources_spec,
                )
            },
        )?;
        validate_exec_argv(self.provider_id(), &req.argv).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                resources_spec,
            )
        })?;
        if req.timeout_ms == Some(0) {
            let err = HourglassError::provider(
                self.provider_id(),
                FailureCode::ExecTimeout,
                DiagnosticStep::Exec,
            );
            let rcpt = self.make_receipt(
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                ReceiptTimings {
                    exec_ms: Some(0),
                    ..ReceiptTimings::default()
                },
                resources_spec,
                0,
                err.to_receipt_outcome(),
            );
            return Err(err.with_receipt(rcpt));
        }

        let (base_url, api_key, _app) = self.resolve_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            resources_spec,
        )?;

        let normalized_cwd = match req.cwd.as_deref() {
            None | Some("") => None,
            Some(raw) if self.windows() => {
                let (canonical_posix, _) = normalize_windows_workspace_cwd(raw, self.provider_id())
                    .map_err(|err| {
                        self.attach_failure_receipt(
                            err,
                            Some(sandbox_id.to_string()),
                            WorkloadMode::Command,
                            SandboxOperation::Exec,
                            resources_spec,
                        )
                    })?;
                Some(canonical_posix)
            }
            Some(raw) => normalize_posix_workdir(raw, self.provider_id()).map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    resources_spec,
                )
            })?,
        };
        let url = format!("{base_url}/{sandbox_id}/exec");
        let windows_argv = self.windows().then(|| {
            req.argv
                .iter()
                .map(|arg| rewrite_windows_workspace_arg(arg))
                .collect::<Vec<_>>()
        });
        let wire_body = ModalBridgeExecRequest {
            argv: windows_argv.as_deref().unwrap_or(&req.argv),
            stdin_b64: req
                .stdin
                .as_ref()
                .map(|bytes| BASE64_STANDARD.encode(bytes)),
            cwd: normalized_cwd.as_deref(),
            env: req.env.expose_for_guest_injection(),
            timeout_ms: req.timeout_ms,
        };

        let mut builder = self
            .client
            .post(&url)
            .bearer_auth(&api_key)
            .header(reqwest::header::ACCEPT, accept)
            .json(&wire_body);

        if let Some(timeout_ms) = req.timeout_ms {
            builder = builder.timeout(Duration::from_millis(
                timeout_ms.saturating_add(DEFAULT_HTTP_TIMEOUT_PADDING_MS),
            ));
        }

        let pre_exec_origin = self.capture_pre_exec_origin(sandbox_id);
        let started = std::time::Instant::now();
        let response = match builder.send().await {
            Ok(resp) => resp,
            Err(err) => {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let hg_err =
                    map_reqwest_transport_error(self.provider_id(), &err, DiagnosticStep::Exec);
                if err.is_connect() {
                    return Err(self.attach_failure_receipt(
                        hg_err,
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::Exec,
                        resources_spec,
                    ));
                }
                let stopped_ms = self
                    .probe_stopped_duration_ms(&base_url, &api_key, sandbox_id)
                    .await;
                return Err(self.attach_metered_exec_failure_receipt(
                    hg_err,
                    sandbox_id,
                    resources_spec,
                    op_generation,
                    elapsed_ms,
                    stopped_ms,
                    None,
                    pre_exec_origin,
                ));
            }
        };

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let err_bytes = response.bytes().await.unwrap_or_default();
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let hg_err = map_upstream_http_status(
                self.provider_id(),
                status_code,
                Some(sandbox_id),
                DiagnosticStep::Exec,
            );
            if status_code >= 500 {
                let parsed_meta =
                    serde_json::from_slice::<ModalBridgeErrorMeta>(&err_bytes).unwrap_or_default();
                let stopped_ms = if parsed_meta.sandbox_stopped {
                    Some(parsed_meta.active_duration_ms.unwrap_or(0))
                } else {
                    self.probe_stopped_duration_ms(&base_url, &api_key, sandbox_id)
                        .await
                };
                return Err(self.attach_metered_exec_failure_receipt(
                    hg_err,
                    sandbox_id,
                    resources_spec,
                    op_generation,
                    elapsed_ms,
                    stopped_ms,
                    parsed_meta.exec_ms,
                    pre_exec_origin,
                ));
            }
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                resources_spec,
            ));
        }

        Ok((response, started))
    }

    async fn probe_stopped_duration_ms(
        &self,
        base_url: &str,
        api_key: &str,
        sandbox_id: &str,
    ) -> Option<u64> {
        let url = format!("{base_url}/{sandbox_id}");
        let resp = self
            .client
            .get(&url)
            .bearer_auth(api_key)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            let _ = resp.bytes().await;
            return None;
        }
        let parsed: ModalBridgeStatusResponse = resp.json().await.ok()?;
        matches!(parsed.status, SandboxState::Stopped | SandboxState::Failed)
            .then_some(parsed.active_duration_ms)
    }

    fn capture_pre_exec_origin(&self, sandbox_id: &str) -> (bool, Option<u64>, Option<u64>) {
        let now = Instant::now();
        if let Some(entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(sandbox_id)
        {
            if !entry.gpu_cursor.is_active() {
                return (false, None, entry.gpu_cursor.ttl_ms());
            }
            return (
                true,
                entry.gpu_cursor.elapsed_since_created_ms(now),
                entry.gpu_cursor.ttl_ms(),
            );
        }
        if self
            .closed_gpu_cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(sandbox_id)
        {
            return (false, None, None);
        }
        (true, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_metered_exec_failure_receipt(
        &self,
        err: HourglassError,
        sandbox_id: &str,
        resources_spec: &ResourceSpec,
        op_generation: Option<u64>,
        elapsed_ms: u64,
        stopped_active_ms: Option<u64>,
        bridge_reported_exec_ms: Option<u64>,
        pre_exec_origin: (bool, Option<u64>, Option<u64>),
    ) -> HourglassError {
        let gpu_us = match stopped_active_ms {
            Some(stop_ms) => {
                self.settle_gpu_status_us(sandbox_id, op_generation, SandboxState::Stopped, stop_ms)
            }
            None => self.settle_gpu_operation_us(sandbox_id, op_generation, elapsed_ms),
        };
        let (was_active_before, pre_exec_elapsed_ms, tracked_ttl_ms) = pre_exec_origin;
        let (active_cpu_ms, timing_exec_ms) = match stopped_active_ms {
            Some(stop_ms) => {
                let effective_stop_ms = match tracked_ttl_ms {
                    Some(ttl_ms) => stop_ms.min(ttl_ms),
                    None => stop_ms,
                };
                let overlap_ms = if !was_active_before {
                    0
                } else if let Some(bridge_ms) = bridge_reported_exec_ms {
                    bridge_ms.min(effective_stop_ms)
                } else {
                    match pre_exec_elapsed_ms {
                        Some(pre_ms) => effective_stop_ms.saturating_sub(pre_ms).min(elapsed_ms),
                        None => 0,
                    }
                };
                (overlap_ms, overlap_ms)
            }
            None => {
                let metered = bridge_reported_exec_ms.unwrap_or(elapsed_ms);
                (metered, elapsed_ms.max(metered))
            }
        };
        let rcpt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(timing_exec_ms),
                ..ReceiptTimings::default()
            },
            resources_spec,
            active_cpu_ms,
            gpu_us,
            err.to_receipt_outcome(),
        );
        err.with_receipt(rcpt)
    }

    fn resolve_credentials(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<(String, String, Option<String>), HourglassError> {
        let creds = self
            .credential_source
            .resolve(self.provider_id(), &RequestAuthContext::default())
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
            ProviderCredentials::Modal {
                sandbox_url,
                sandbox_api_key,
                app_name,
            } => {
                let url = sandbox_url.trim().trim_end_matches('/').to_string();
                let key = sandbox_api_key.trim().to_string();
                if url.is_empty() || key.is_empty() {
                    let err = HourglassError::provider(
                        self.provider_id(),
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
                let path = if self.windows() {
                    "/v1/windows/sandbox"
                } else {
                    "/v1/sandbox"
                };
                Ok((format!("{url}{path}"), key, app_name))
            }
            _ => {
                let err = HourglassError::provider(
                    self.provider_id(),
                    FailureCode::AuthFailed,
                    DiagnosticStep::Auth,
                );
                Err(self.attach_failure_receipt(err, sandbox_id, mode, operation, resources_spec))
            }
        }
    }

    fn tracked(&self, sandbox_id: &str) -> Option<TrackedModalSandbox> {
        self.sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    // A stateless CLI invocation can lack the original create receipt. Its
    // estimate must still respect the Windows reservation floors.
    fn reservation(&self, mut spec: ResourceSpec) -> ResourceSpec {
        if self.windows() {
            spec.memory_mb = spec.memory_mb.max(2048);
            spec.vcpu = spec.vcpu.max(0.125);
        }
        spec
    }

    fn ensure_command_resources(&self, sandbox_id: &str) -> Result<ResourceSpec, HourglassError> {
        if let Some(entry) = self.tracked(sandbox_id) {
            if entry.mode != WorkloadMode::Command {
                return Err(HourglassError::config(
                    ConfigErrorKind::UnsupportedWorkloadMode {
                        provider_id: self.provider_id().to_string(),
                        mode: WorkloadMode::Command,
                    },
                ));
            }
            Ok(entry.resources)
        } else {
            Ok(self.reservation(ResourceSpec::default()))
        }
    }

    /// Returns the current allocated-GPU runtime generation for `sandbox_id`, if tracked.
    pub fn current_gpu_generation(&self, sandbox_id: &str) -> Option<u64> {
        if let Some(entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
        {
            return Some(entry.gpu_cursor.generation());
        }
        self.closed_gpu_cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sandbox_id)
            .map(|c| c.generation())
    }

    /// Atomically settles incremental allocated-GPU seconds for an SSE `exec_stream` lifecycle.
    pub fn settle_stream_gpu_seconds(
        &self,
        sandbox_id: &str,
        spec: &ResourceSpec,
        reported_exec_ms: u64,
    ) -> Option<f64> {
        self.settle_stream_gpu_seconds_for_generation(sandbox_id, None, spec, reported_exec_ms)
    }

    /// Generation-bound variant of [`Self::settle_stream_gpu_seconds`].
    pub fn settle_stream_gpu_seconds_for_generation(
        &self,
        sandbox_id: &str,
        expected_generation: Option<u64>,
        spec: &ResourceSpec,
        reported_exec_ms: u64,
    ) -> Option<f64> {
        let gpu = spec.gpu.as_ref().filter(|g| g.is_valid())?;
        let gpu_us =
            self.settle_gpu_operation_us(sandbox_id, expected_generation, reported_exec_ms);
        Some((gpu.count as f64) * ((gpu_us as f64) / 1_000_000.0))
    }

    fn settle_gpu_operation_us(
        &self,
        sandbox_id: &str,
        expected_generation: Option<u64>,
        reported_op_ms: u64,
    ) -> u64 {
        let now = Instant::now();
        if let Some(entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(sandbox_id)
        {
            return entry.gpu_cursor.settle_operation_us(
                expected_generation,
                reported_op_ms,
                false,
                now,
            );
        }
        if let Some(closed) = self
            .closed_gpu_cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(sandbox_id)
        {
            return closed.settle_operation_us(expected_generation, reported_op_ms, false, now);
        }
        reported_op_ms.saturating_mul(1_000)
    }

    fn settle_gpu_status_us(
        &self,
        sandbox_id: &str,
        expected_generation: Option<u64>,
        state: SandboxState,
        active_duration_ms: u64,
    ) -> u64 {
        let now = Instant::now();
        let is_terminal = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        let stop_ms = is_terminal.then_some(active_duration_ms);
        if let Some(entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(sandbox_id)
        {
            return entry
                .gpu_cursor
                .settle_status_us(expected_generation, state, stop_ms, now);
        }
        0
    }

    fn settle_gpu_drain_us(
        &self,
        sandbox_id: &str,
        expected_generation: Option<u64>,
        state: SandboxState,
        drain_ms: u64,
    ) -> u64 {
        let now = Instant::now();
        let is_terminal = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        if let Some(entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(sandbox_id)
        {
            return entry.gpu_cursor.settle_operation_us(
                expected_generation,
                drain_ms,
                is_terminal,
                now,
            );
        }
        if let Some(closed) = self
            .closed_gpu_cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(sandbox_id)
        {
            return closed.settle_operation_us(expected_generation, drain_ms, is_terminal, now);
        }
        drain_ms.saturating_mul(1_000)
    }

    fn settle_gpu_teardown_us(
        &self,
        sandbox_id: &str,
        teardown_ms: u64,
        active_duration_ms: Option<u64>,
    ) -> u64 {
        let now = Instant::now();
        if let Some(mut entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_id)
        {
            let delta = entry
                .gpu_cursor
                .settle_teardown_us(teardown_ms, active_duration_ms, now);
            let mut closed = self
                .closed_gpu_cursors
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if closed.len() >= MAX_CLOSED_GPU_CURSORS {
                if let Some(oldest_key) = closed.keys().next().cloned() {
                    closed.remove(&oldest_key);
                }
            }
            closed.insert(sandbox_id.to_string(), entry.gpu_cursor);
            return delta;
        }
        if self
            .closed_gpu_cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(sandbox_id)
        {
            return 0;
        }
        teardown_ms.saturating_mul(1_000)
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
        self.make_receipt_with_gpu_us(
            sandbox_id,
            mode,
            operation,
            cold_start,
            timings,
            resources_spec,
            active_cpu_ms,
            active_cpu_ms.saturating_mul(1_000),
            outcome,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt_with_gpu_us(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        timings: ReceiptTimings,
        resources_spec: &ResourceSpec,
        active_cpu_ms: u64,
        gpu_us: u64,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        build_provider_receipt_with_gpu_duration_us(
            self.provider_id(),
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            active_cpu_ms,
            gpu_us,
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
            ReceiptTimings::default(),
            resources_spec,
            0,
            outcome,
        );
        err.with_receipt(rcpt)
    }
}

#[async_trait]
impl SandboxProvider for ModalProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    fn max_resources(&self) -> Option<ResourceSpec> {
        self.max_resources.clone()
    }

    fn supports_request(&self, req: &CreateSandboxRequest) -> bool {
        if !crate::traits::supports_resource_request(self, req) {
            return false;
        }
        if !self.windows() {
            return true;
        }

        // Reject incompatible images and allocations before the router ranks providers.
        let valid = |spec: &ResourceSpec| {
            spec.vcpu.is_finite()
                && spec.vcpu > 0.0
                && spec.memory_mb > 0
                && spec.disk_mb.is_none_or(|mb| mb <= 512 * 1024)
                && spec.gpu.is_none()
        };
        req.entrypoint.is_empty()
            && matches!(req.image.as_str(), "" | WINDOWS_IMAGE)
            && valid(&req.resources)
            && req.capabilities.min_resources.as_ref().is_none_or(valid)
            && self
                .max_resources
                .as_ref()
                .is_none_or(|limit| limit.memory_mb >= 2048 && limit.vcpu >= 0.125)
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
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard
                .entry(sandbox_id.to_string())
                .or_insert_with(|| TrackedModalSandbox {
                    mode,
                    resources: self.reservation(resources.clone()),
                    gpu_cursor: GpuRuntimeCursor::seeded(),
                });
        }
        true
    }

    fn seed_gpu_runtime_state(&self, sandbox_id: &str, state: GpuRuntimeStateSnapshot) {
        if let Ok(mut guard) = self.sandboxes.lock() {
            if let Some(entry) = guard.get_mut(sandbox_id) {
                entry.gpu_cursor = GpuRuntimeCursor::from_snapshot(state, Instant::now());
            }
        }
    }

    fn current_gpu_runtime_state(&self, sandbox_id: &str) -> Option<GpuRuntimeStateSnapshot> {
        if let Some(snap) = self
            .sandboxes
            .lock()
            .ok()?
            .get(sandbox_id)
            .map(|entry| entry.gpu_cursor.snapshot())
        {
            return Some(snap);
        }
        self.closed_gpu_cursors
            .lock()
            .ok()?
            .get(sandbox_id)
            .map(|cursor| cursor.snapshot())
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let operation = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };

        let enable_internet = match &req.egress {
            EgressPolicy::None => false,
            EgressPolicy::Full => true,
            EgressPolicy::Allowlist(_) => {
                let err = HourglassError::provider(
                    self.provider_id(),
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
            || (self.windows() && !self.supports_request(req))
        {
            let err = HourglassError::provider(
                self.provider_id(),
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

        let vram_hint = self
            .max_resources
            .as_ref()
            .and_then(|c| c.gpu.as_ref())
            .and_then(|g| g.min_vram_gb);
        let allocated_gpu = resolve_provider_gpu_allocation_with_ceiling(
            &self.capabilities,
            BillingModel::ActiveCpu,
            self.pricing_catalog.as_ref(),
            req,
            operation,
            vram_hint,
            self.max_resources.as_ref(),
        )?;

        let mut allocated_resources = self.reservation(req.resources.clone());
        allocated_resources.gpu = allocated_gpu.clone();
        if self.windows() {
            if let Some(min) = &req.capabilities.min_resources {
                allocated_resources.vcpu = allocated_resources.vcpu.max(min.vcpu);
                allocated_resources.memory_mb = allocated_resources.memory_mb.max(min.memory_mb);
            }
        }

        if let Some(ceiling) = &self.max_resources {
            if !allocated_resources.fits_within(ceiling)
                || req
                    .capabilities
                    .min_resources
                    .as_ref()
                    .is_some_and(|m| !m.fits_within(ceiling))
            {
                let err = HourglassError::provider(
                    self.provider_id(),
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::CapabilityGate,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    None,
                    req.mode,
                    operation,
                    &allocated_resources,
                ));
            }
        }

        let (base_url, api_key, app_name) =
            self.resolve_credentials(None, req.mode, operation, &allocated_resources)?;

        let entrypoint = if req.mode == WorkloadMode::Command && req.entrypoint.is_empty() {
            None
        } else {
            Some(req.entrypoint.as_slice())
        };
        let image = if self.windows() {
            Some(WINDOWS_IMAGE)
        } else if req.image.trim().is_empty() {
            None
        } else {
            Some(req.image.as_str())
        };
        let gpu_wire = allocated_gpu.as_ref().and_then(format_colon_gpu_spec);

        let wire_body = ModalBridgeCreateRequest {
            mode: req.mode,
            app_name: app_name.as_deref(),
            image,
            entrypoint,
            env: req.env.expose_for_guest_injection(),
            enable_internet,
            vcpu: allocated_resources.vcpu,
            memory_mb: allocated_resources.memory_mb,
            gpu: gpu_wire.as_deref(),
            ttl_seconds: (req.ttl_secs > 0).then_some(req.ttl_secs),
            drain_grace_seconds: req.drain_grace_secs,
        };

        let url = base_url;
        let response = self
            .client
            .post(&url)
            .bearer_auth(&api_key)
            .json(&wire_body)
            .send()
            .await
            .map_err(|err| {
                let hg_err = map_reqwest_transport_error(
                    self.provider_id(),
                    &err,
                    DiagnosticStep::Provision,
                );
                self.attach_failure_receipt(hg_err, None, req.mode, operation, &allocated_resources)
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                self.provider_id(),
                status_code,
                None,
                DiagnosticStep::Provision,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                None,
                req.mode,
                operation,
                &allocated_resources,
            ));
        }

        let parsed: ModalBridgeCreateResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                self.provider_id(),
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            self.attach_failure_receipt(err, None, req.mode, operation, &allocated_resources)
        })?;

        if !is_valid_sandbox_id(&parsed.id) {
            let err = HourglassError::provider(
                self.provider_id(),
                FailureCode::Provider5xx,
                DiagnosticStep::Provision,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                operation,
                &allocated_resources,
            ));
        }
        let now = Instant::now();
        self.closed_gpu_cursors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&parsed.id);
        self.sandboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                parsed.id.clone(),
                TrackedModalSandbox {
                    mode: req.mode,
                    resources: allocated_resources.clone(),
                    gpu_cursor: GpuRuntimeCursor::from_provisioned(
                        parsed.status,
                        req.ttl_secs,
                        now,
                    ),
                },
            );

        let handle = SandboxHandle {
            sandbox_id: parsed.id.clone(),
            provider_id: self.provider_id().to_string(),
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
            &allocated_resources,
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
        let resources_spec = self.ensure_command_resources(sandbox_id)?;
        let op_generation = self.current_gpu_generation(sandbox_id);
        let (response, started) = self
            .send_modal_exec_request(
                sandbox_id,
                req,
                &resources_spec,
                op_generation,
                "application/json",
            )
            .await?;

        let parsed: ModalBridgeExecResponse = match response.json().await {
            Ok(p) => p,
            Err(_) => {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let err = HourglassError::provider(
                    self.provider_id(),
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                );
                return Err(self.attach_metered_exec_failure_receipt(
                    err,
                    sandbox_id,
                    &resources_spec,
                    op_generation,
                    elapsed_ms,
                    None,
                    None,
                    (true, None, None),
                ));
            }
        };

        let stdout = BASE64_STANDARD
            .decode(parsed.stdout_b64.as_bytes())
            .map_err(|_| {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let err = HourglassError::provider(
                    self.provider_id(),
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                );
                self.attach_metered_exec_failure_receipt(
                    err,
                    sandbox_id,
                    &resources_spec,
                    op_generation,
                    elapsed_ms,
                    None,
                    None,
                    (true, None, None),
                )
            })?;
        let stderr = BASE64_STANDARD
            .decode(parsed.stderr_b64.as_bytes())
            .map_err(|_| {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let err = HourglassError::provider(
                    self.provider_id(),
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                );
                self.attach_metered_exec_failure_receipt(
                    err,
                    sandbox_id,
                    &resources_spec,
                    op_generation,
                    elapsed_ms,
                    None,
                    None,
                    (true, None, None),
                )
            })?;

        let gpu_us = self.settle_gpu_operation_us(sandbox_id, op_generation, parsed.exec_ms);
        let output = ExecOutput {
            exit_code: parsed.exit_code,
            stdout,
            stderr,
        };
        let timings = ReceiptTimings {
            exec_ms: Some(parsed.exec_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            timings,
            &resources_spec,
            parsed.exec_ms,
            gpu_us,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(output, receipt))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let resources_spec = self.ensure_command_resources(sandbox_id)?;
        let rel_path = self.file_path(&req.path).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            )
        })?;
        require_valid_sandbox_id(self.provider_id(), sandbox_id, DiagnosticStep::FileIo).map_err(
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

        let (base_url, api_key, _app) = self.resolve_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &resources_spec,
        )?;

        let encoded_rel = encode_rel_path_segments(&rel_path);
        let url = format!("{base_url}/{sandbox_id}/file/{encoded_rel}");
        let op_generation = self.current_gpu_generation(sandbox_id);
        let response = self
            .client
            .put(&url)
            .bearer_auth(&api_key)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(req.contents.clone())
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(self.provider_id(), &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    &resources_spec,
                )
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                self.provider_id(),
                status_code,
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

        let parsed: ModalBridgeFileWriteResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                self.provider_id(),
                FailureCode::Provider5xx,
                DiagnosticStep::FileIo,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::WriteFile,
                &resources_spec,
            )
        })?;

        let gpu_us = self.settle_gpu_operation_us(sandbox_id, op_generation, parsed.file_io_ms);
        let timings = ReceiptTimings {
            file_io_ms: Some(parsed.file_io_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            false,
            timings,
            &resources_spec,
            parsed.file_io_ms,
            gpu_us,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }

    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let resources_spec = self.ensure_command_resources(sandbox_id)?;
        let rel_path = self.file_path(path).map_err(|err| {
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::ReadFile,
                &resources_spec,
            )
        })?;
        require_valid_sandbox_id(self.provider_id(), sandbox_id, DiagnosticStep::FileIo).map_err(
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

        let (base_url, api_key, _app) = self.resolve_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &resources_spec,
        )?;

        let encoded_rel = encode_rel_path_segments(&rel_path);
        let url = format!("{base_url}/{sandbox_id}/file/{encoded_rel}");
        let op_generation = self.current_gpu_generation(sandbox_id);
        let response = self
            .client
            .get(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(self.provider_id(), &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources_spec,
                )
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                self.provider_id(),
                status_code,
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

        let file_io_ms = response
            .headers()
            .get(HEADER_FILE_IO_MS)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let contents = response
            .bytes()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(self.provider_id(), &err, DiagnosticStep::FileIo);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    &resources_spec,
                )
            })?
            .to_vec();

        let io_ms = file_io_ms.unwrap_or(0);
        let gpu_us = self.settle_gpu_operation_us(sandbox_id, op_generation, io_ms);
        let timings = ReceiptTimings {
            file_io_ms,
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            false,
            timings,
            &resources_spec,
            io_ms,
            gpu_us,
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
        let tracked = self.tracked(sandbox_id);
        let pre_get_generation = tracked.as_ref().map(|t| t.gpu_cursor.generation());
        let fallback_mode = tracked
            .as_ref()
            .map(|t| t.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = tracked
            .as_ref()
            .map(|t| t.resources.clone())
            .unwrap_or_else(|| self.reservation(ResourceSpec::default()));

        require_valid_sandbox_id(self.provider_id(), sandbox_id, DiagnosticStep::Status).map_err(
            |err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    fallback_mode,
                    SandboxOperation::Status,
                    &resources_spec,
                )
            },
        )?;

        let (base_url, api_key, _app) = self.resolve_credentials(
            Some(sandbox_id.to_string()),
            fallback_mode,
            SandboxOperation::Status,
            &resources_spec,
        )?;

        let url = format!("{base_url}/{sandbox_id}");
        let response = self
            .client
            .get(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(self.provider_id(), &err, DiagnosticStep::Status);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    fallback_mode,
                    SandboxOperation::Status,
                    &resources_spec,
                )
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                self.provider_id(),
                status_code,
                Some(sandbox_id),
                DiagnosticStep::Status,
            );
            return Err(self.attach_failure_receipt(
                hg_err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                SandboxOperation::Status,
                &resources_spec,
            ));
        }

        let parsed: ModalBridgeStatusResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                self.provider_id(),
                FailureCode::Provider5xx,
                DiagnosticStep::Status,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                SandboxOperation::Status,
                &resources_spec,
            )
        })?;

        let known_resources = tracked.as_ref().map(|t| t.resources.clone());
        let status_out = SandboxStatus {
            sandbox_id: parsed.id.clone(),
            provider_id: self.provider_id().to_string(),
            mode: parsed.mode,
            state: parsed.status,
            exit_code: parsed.exit_code,
            active_duration_ms: Some(parsed.active_duration_ms),
            failure_code: None,
            resources: known_resources,
            peak_memory_mb: None,
        };
        let gpu_us = self.settle_gpu_status_us(
            sandbox_id,
            pre_get_generation,
            parsed.status,
            parsed.active_duration_ms,
        );
        let timings = ReceiptTimings {
            active_duration_ms: Some(parsed.active_duration_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(parsed.id),
            parsed.mode,
            SandboxOperation::Status,
            false,
            timings,
            &resources_spec,
            0,
            gpu_us,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let known_resources = self.tracked(sandbox_id).map(|t| t.resources);
        let resources_spec = known_resources
            .clone()
            .unwrap_or_else(|| self.reservation(ResourceSpec::default()));

        if !self.capabilities.worker_mode {
            let err = HourglassError::provider(
                self.provider_id(),
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_owned()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            ));
        }
        require_valid_sandbox_id(self.provider_id(), sandbox_id, DiagnosticStep::Drain).map_err(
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

        let (base_url, api_key, _app) = self.resolve_credentials(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &resources_spec,
        )?;

        let url = format!("{base_url}/{sandbox_id}/drain");
        let op_generation = self.current_gpu_generation(sandbox_id);
        let response = self
            .client
            .post(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(self.provider_id(), &err, DiagnosticStep::Drain);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    &resources_spec,
                )
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                self.provider_id(),
                status_code,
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

        let parsed: ModalBridgeDrainResponse = response.json().await.map_err(|_| {
            let err = HourglassError::provider(
                self.provider_id(),
                FailureCode::Provider5xx,
                DiagnosticStep::Drain,
            );
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                WorkloadMode::Worker,
                SandboxOperation::Drain,
                &resources_spec,
            )
        })?;

        let status_out = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: self.provider_id().to_string(),
            mode: WorkloadMode::Worker,
            state: parsed.status,
            exit_code: None,
            active_duration_ms: None,
            failure_code: None,
            resources: known_resources,
            peak_memory_mb: None,
        };
        let gpu_us =
            self.settle_gpu_drain_us(sandbox_id, op_generation, parsed.status, parsed.drain_ms);
        let timings = ReceiptTimings {
            drain_ms: Some(parsed.drain_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            timings,
            &resources_spec,
            parsed.drain_ms,
            gpu_us,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status_out, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let tracked = self.tracked(sandbox_id);
        let mode = tracked
            .as_ref()
            .map(|t| t.mode)
            .unwrap_or(WorkloadMode::Command);
        let resources_spec = tracked
            .as_ref()
            .map(|t| t.resources.clone())
            .unwrap_or_else(|| self.reservation(ResourceSpec::default()));

        require_valid_sandbox_id(self.provider_id(), sandbox_id, DiagnosticStep::Teardown)
            .map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                )
            })?;

        let (base_url, api_key, _app) = self.resolve_credentials(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            &resources_spec,
        )?;

        let url = format!("{base_url}/{sandbox_id}");
        let response = self
            .client
            .delete(&url)
            .bearer_auth(&api_key)
            .send()
            .await
            .map_err(|err| {
                let hg_err =
                    map_reqwest_transport_error(self.provider_id(), &err, DiagnosticStep::Teardown);
                self.attach_failure_receipt(
                    hg_err,
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    &resources_spec,
                )
            })?;

        if !response.status().is_success() {
            let status_code = response.status().as_u16();
            let _ = response.bytes().await;
            let hg_err = map_upstream_http_status(
                self.provider_id(),
                status_code,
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

        let parsed = response
            .json::<ModalBridgeDestroyResponse>()
            .await
            .unwrap_or_default();
        if self.windows() && !parsed.destroyed {
            let err = HourglassError::provider(
                self.provider_id(),
                FailureCode::Provider5xx,
                DiagnosticStep::Teardown,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_owned()),
                mode,
                SandboxOperation::Destroy,
                &resources_spec,
            ));
        }
        let gpu_us =
            self.settle_gpu_teardown_us(sandbox_id, parsed.teardown_ms, parsed.active_duration_ms);

        let timings = ReceiptTimings {
            teardown_ms: Some(parsed.teardown_ms),
            ..ReceiptTimings::default()
        };
        let receipt = self.make_receipt_with_gpu_us(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            false,
            timings,
            &resources_spec,
            parsed.teardown_ms,
            gpu_us,
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }
}

#[derive(Serialize)]
struct ModalBridgeCreateRequest<'a> {
    mode: WorkloadMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entrypoint: Option<&'a [String]>,
    env: &'a BTreeMap<String, String>,
    enable_internet: bool,
    vcpu: f64,
    memory_mb: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drain_grace_seconds: Option<u64>,
}

#[derive(Deserialize)]
struct ModalBridgeCreateResponse {
    id: String,
    status: SandboxState,
    #[serde(default)]
    cold_start: bool,
    #[serde(default)]
    provision_ms: u64,
}

#[derive(Serialize)]
struct ModalBridgeExecRequest<'a> {
    argv: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
struct ModalBridgeExecResponse {
    exit_code: i32,
    stdout_b64: String,
    stderr_b64: String,
    #[serde(default)]
    exec_ms: u64,
}

#[derive(Deserialize)]
struct ModalBridgeFileWriteResponse {
    #[serde(default)]
    file_io_ms: u64,
}

#[derive(Deserialize)]
struct ModalBridgeStatusResponse {
    id: String,
    mode: WorkloadMode,
    status: SandboxState,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    active_duration_ms: u64,
}

#[derive(Deserialize)]
struct ModalBridgeDrainResponse {
    status: SandboxState,
    #[serde(default)]
    drain_ms: u64,
}

#[derive(Deserialize, Default)]
struct ModalBridgeDestroyResponse {
    #[serde(default)]
    destroyed: bool,
    #[serde(default)]
    teardown_ms: u64,
    #[serde(default)]
    active_duration_ms: Option<u64>,
}

#[derive(Deserialize, Default)]
struct ModalBridgeErrorMeta {
    #[serde(default)]
    sandbox_stopped: bool,
    #[serde(default)]
    active_duration_ms: Option<u64>,
    #[serde(default)]
    exec_ms: Option<u64>,
}

struct ModalSseState<S> {
    provider_id: String,
    byte_stream: S,
    buffer: Vec<u8>,
    pending: VecDeque<Result<ExecStreamEvent, HourglassError>>,
    finished: bool,
    sandbox_id: String,
    resources_spec: ResourceSpec,
    pricing_catalog: Option<PricingCatalog>,
}

fn find_sse_delim(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len().saturating_sub(1) {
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
    }
    None
}

#[derive(Deserialize)]
struct SseChunkPayload {
    data_b64: String,
}

#[derive(Deserialize)]
struct SseExitPayload {
    exit_code: i32,
}

fn parse_modal_sse_block(
    provider_id: &str,
    block: &[u8],
    sandbox_id: &str,
    resources_spec: &ResourceSpec,
    catalog: Option<&PricingCatalog>,
) -> Result<Option<ExecStreamEvent>, HourglassError> {
    let Ok(text) = std::str::from_utf8(block) else {
        let err =
            HourglassError::provider(provider_id, FailureCode::Provider5xx, DiagnosticStep::Exec);
        let rcpt = build_provider_receipt(
            provider_id,
            BillingModel::ActiveCpu,
            catalog,
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            resources_spec,
            0,
            ReceiptTimings::default(),
            err.to_receipt_outcome(),
        );
        return Err(err.with_receipt(rcpt));
    };

    let mut event_name: Option<&str> = None;
    let mut data_lines: Vec<&str> = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event_name = Some(rest.trim());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        }
    }

    let Some(ev) = event_name else {
        return Ok(None);
    };
    let joined = data_lines.join("\n");
    match ev {
        "stdout" => {
            let chunk: SseChunkPayload = serde_json::from_str(&joined).map_err(|_| {
                HourglassError::provider(
                    provider_id,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                )
            })?;
            let bytes = BASE64_STANDARD
                .decode(chunk.data_b64.as_bytes())
                .map_err(|_| {
                    HourglassError::provider(
                        provider_id,
                        FailureCode::Provider5xx,
                        DiagnosticStep::Exec,
                    )
                })?;
            Ok(Some(ExecStreamEvent::Stdout { data: bytes }))
        }
        "stderr" => {
            let chunk: SseChunkPayload = serde_json::from_str(&joined).map_err(|_| {
                HourglassError::provider(
                    provider_id,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                )
            })?;
            let bytes = BASE64_STANDARD
                .decode(chunk.data_b64.as_bytes())
                .map_err(|_| {
                    HourglassError::provider(
                        provider_id,
                        FailureCode::Provider5xx,
                        DiagnosticStep::Exec,
                    )
                })?;
            Ok(Some(ExecStreamEvent::Stderr { data: bytes }))
        }
        "exit" => {
            let exit: SseExitPayload = serde_json::from_str(&joined).map_err(|_| {
                HourglassError::provider(
                    provider_id,
                    FailureCode::Provider5xx,
                    DiagnosticStep::Exec,
                )
            })?;
            Ok(Some(ExecStreamEvent::Exit {
                exit_code: exit.exit_code,
            }))
        }
        "error" => {
            let err = HourglassError::provider(
                provider_id,
                FailureCode::Provider5xx,
                DiagnosticStep::Exec,
            );
            let rcpt = build_provider_receipt(
                provider_id,
                BillingModel::ActiveCpu,
                catalog,
                Some(sandbox_id.to_string()),
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                resources_spec,
                0,
                ReceiptTimings::default(),
                err.to_receipt_outcome(),
            );
            Err(err.with_receipt(rcpt))
        }
        _ => Ok(None),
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
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

    const TEST_MODAL_API_KEY: &str = "hg_modal_bridge_secret_key_77";

    fn modal_provider_for(server_uri: &str) -> ModalProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.modal.enabled = true;
        let env_map = BTreeMap::from([
            ("MODAL_SANDBOX_URL".to_string(), server_uri.to_string()),
            (
                "MODAL_SANDBOX_API_KEY".to_string(),
                TEST_MODAL_API_KEY.to_string(),
            ),
        ]);
        let creds = Arc::new(EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap());
        ModalProvider::new(creds)
    }

    async fn conformance_server(route: &str) -> MockServer {
        let server = MockServer::start().await;
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));

        struct CreateResponder;
        impl Respond for CreateResponder {
            fn respond(&self, request: &WireRequest) -> ResponseTemplate {
                let body_str = String::from_utf8_lossy(&request.body);
                assert!(!body_str.contains(TEST_MODAL_API_KEY));
                let v: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let id = if v["mode"] == "worker" {
                    "sb_modal_worker_01"
                } else {
                    "sb_modal_cmd_01"
                };
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": id,
                    "status": "running",
                    "cold_start": false,
                    "provision_ms": 18
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path(route))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(CreateResponder)
            .mount(&server)
            .await;

        struct FilePutResponder(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FilePutResponder {
            fn respond(&self, request: &WireRequest) -> ResponseTemplate {
                self.0
                    .lock()
                    .unwrap()
                    .insert(request.url.path().to_string(), request.body.clone());
                ResponseTemplate::new(200).set_body_json(json!({ "file_io_ms": 6 }))
            }
        }

        struct FileGetResponder(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
        impl Respond for FileGetResponder {
            fn respond(&self, request: &WireRequest) -> ResponseTemplate {
                match self.0.lock().unwrap().get(request.url.path()) {
                    Some(bytes) => ResponseTemplate::new(200)
                        .insert_header("x-file-io-ms", "4")
                        .set_body_bytes(bytes.clone()),
                    None => ResponseTemplate::new(404),
                }
            }
        }

        Mock::given(method("PUT"))
            .and(path(format!(
                "{route}/sb_modal_cmd_01/file/conformance.bin"
            )))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(FilePutResponder(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(format!(
                "{route}/sb_modal_cmd_01/file/conformance.bin"
            )))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(FileGetResponder(Arc::clone(&files)))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(format!("{route}/sb_modal_cmd_01/exec")))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exit_code": 0,
                "stdout_b64": BASE64_STANDARD.encode(b"conformance-ok"),
                "stderr_b64": "",
                "exec_ms": 12
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(format!("{route}/sb_modal_cmd_01")))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sb_modal_cmd_01",
                "mode": "command",
                "status": "running",
                "active_duration_ms": 40
            })))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path(format!("{route}/sb_modal_cmd_01")))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "destroyed": true, "teardown_ms": 250 })),
            )
            .mount(&server)
            .await;

        if route == "/v1/windows/sandbox" {
            return server;
        }
        Mock::given(method("GET"))
            .and(path(format!("{route}/sb_modal_worker_01")))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sb_modal_worker_01",
                "mode": "worker",
                "status": "running",
                "active_duration_ms": 100
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(format!("{route}/sb_modal_worker_01/drain")))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "stopped",
                "drain_ms": 15
            })))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path(format!("{route}/sb_modal_worker_01")))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "teardown_ms": 20 })))
            .mount(&server)
            .await;

        server
    }

    fn windows_provider_for(server_uri: &str) -> ModalProvider {
        let mut cfg = HourglassConfig::default();
        cfg.providers.modal_windows.enabled = true;
        cfg.providers.modal_windows.sandbox_url = Some(server_uri.to_owned());
        let env = BTreeMap::from([(
            "MODAL_SANDBOX_API_KEY".to_owned(),
            TEST_MODAL_API_KEY.to_owned(),
        )]);
        ModalProvider::new_windows(Arc::new(
            EnvConfigCredentialSource::with_env_map(cfg, env).unwrap(),
        ))
    }

    #[tokio::test]
    async fn windows_command_conformance_and_secret_scrubbing() {
        use crate::conformance::{run_canary_scrubbing_conformance, run_mode_aware_conformance};
        let route = "/v1/windows/sandbox";
        let server = conformance_server(route).await;
        let provider = windows_provider_for(&server.uri());
        let receipts = run_mode_aware_conformance(&provider, "").await.unwrap();
        for receipt in receipts {
            assert_eq!(receipt.provider, WINDOWS_PROVIDER_ID);
            assert_eq!(receipt.cost.billing_model, BillingModel::ActiveCpu);
            assert_eq!(receipt.resources.memory_mb, 2048);
            assert_no_canary_leak(&receipt, TEST_MODAL_API_KEY, "Windows bridge key");
        }
        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["image"], WINDOWS_IMAGE);
        assert_eq!(body["enable_internet"], false);
        assert_eq!(body["memory_mb"], 2048);
        assert!(body.get("entrypoint").is_none() && body.get("gpu").is_none());
        let failed = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(500).set_body_string(DEFAULT_CANARY_SECRET))
            .expect(1)
            .mount(&failed)
            .await;
        run_canary_scrubbing_conformance(
            &provider,
            &windows_provider_for(&failed.uri()),
            WINDOWS_IMAGE,
            DEFAULT_CANARY_SECRET,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn windows_forwards_binary_and_empty_stdin_to_bridge() {
        let server = conformance_server("/v1/windows/sandbox").await;
        let provider = windows_provider_for(&server.uri());
        for input in [Some(vec![0, 255]), Some(vec![]), None] {
            let mut request = ExecRequest::new(["cmd.exe", "/c", "more"]);
            request.stdin = input;
            provider.exec("sb_modal_cmd_01", &request).await.unwrap();
        }
        let bodies: Vec<serde_json::Value> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|req| serde_json::from_slice(&req.body).unwrap())
            .collect();
        assert_eq!(bodies[0]["stdin_b64"], "AP8=");
        assert_eq!(bodies[1]["stdin_b64"], "");
        assert!(bodies[2].get("stdin_b64").is_none());
    }

    #[tokio::test]
    async fn windows_stateless_receipts_keep_the_memory_floor_and_persisted_allocations() {
        let server = conformance_server("/v1/windows/sandbox").await;
        let id = "sb_modal_cmd_01";
        let provider = windows_provider_for(&server.uri());
        let exec = provider
            .exec(id, &ExecRequest::new(["cmd.exe", "/c", "ver"]))
            .await
            .unwrap();
        let status = provider.status(id).await.unwrap();
        let destroyed = provider.destroy(id).await.unwrap();
        for receipt in [exec.receipt, status.receipt, destroyed.receipt] {
            assert_eq!(receipt.resources.memory_mb, 2048);
        }
        let restored = windows_provider_for(&server.uri());
        assert!(restored.seed_known_sandbox(
            id,
            WorkloadMode::Command,
            &ResourceSpec::new(1.0, 4096)
        ));
        assert_eq!(
            restored
                .status(id)
                .await
                .unwrap()
                .receipt
                .resources
                .memory_mb,
            4096
        );
    }

    #[tokio::test]
    async fn windows_rejects_unsupported_requests_and_unconfirmed_teardown() {
        let server = MockServer::start().await;
        let provider = windows_provider_for(&server.uri());
        let mut gpu = CreateSandboxRequest::command("");
        gpu.resources.gpu = Some(crate::types::GpuSpec::new("T4", 1));
        let mut entry = CreateSandboxRequest::command("");
        entry.entrypoint = vec!["cmd.exe".into()];
        let mut disk = CreateSandboxRequest::command("");
        disk.resources.disk_mb = Some(512 * 1024 + 1);
        let mut linux = CreateSandboxRequest::command("");
        linux.capabilities.os_environment = Some(OsEnvironment::Linux);
        for req in [
            gpu,
            entry,
            disk,
            linux,
            CreateSandboxRequest::command("alpine:3.20"),
        ] {
            assert!(crate::router::filter_eligible_providers(&[&provider], &req).is_empty());
            assert_eq!(
                provider.create(&req).await.unwrap_err().failure_code(),
                FailureCode::CapabilityUnsatisfied
            );
        }
        let small = provider
            .clone()
            .with_max_resources(ResourceSpec::new(1.0, 1024));
        assert_eq!(
            small
                .create(&CreateSandboxRequest::command(""))
                .await
                .unwrap_err()
                .failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        for bad in ["NUL.txt", "x:stream", r"..\secret", "trailing."] {
            assert_eq!(
                provider
                    .read_file("sb-win", bad)
                    .await
                    .unwrap_err()
                    .failure_code(),
                FailureCode::FileIoError
            );
        }
        assert_eq!(
            provider.drain("sb-win").await.unwrap_err().failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        Mock::given(method("DELETE"))
            .and(path("/v1/windows/sandbox/sb-win"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"destroyed": false})))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            provider.destroy("sb-win").await.unwrap_err().failure_code(),
            FailureCode::Provider5xx
        );
    }

    #[tokio::test]
    async fn windows_and_linux_normalize_cwd_for_bridge_and_reject_unsafe_paths() {
        let win_server = conformance_server("/v1/windows/sandbox").await;
        let win_provider = windows_provider_for(&win_server.uri());
        for raw_cwd in [".", "./sub/", "/workspace/sub/", r"C:\workspace\sub"] {
            let mut req = ExecRequest::new(["powershell.exe", "-Command", "Get-Location"]);
            req.cwd = Some(raw_cwd.to_string());
            win_provider.exec("sb_modal_cmd_01", &req).await.unwrap();
        }
        let win_cwds: Vec<String> = win_server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|req| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                body["cwd"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(
            win_cwds,
            vec![
                "/workspace",
                "/workspace/sub",
                "/workspace/sub",
                "/workspace/sub"
            ]
        );
        for bad_cwd in ["../Windows", r"C:\Windows", "CON"] {
            let mut req = ExecRequest::new(["cmd.exe"]);
            req.cwd = Some(bad_cwd.to_string());
            assert_eq!(
                win_provider
                    .exec("sb_modal_cmd_01", &req)
                    .await
                    .unwrap_err()
                    .failure_code(),
                FailureCode::FileIoError
            );
        }

        let lin_server = conformance_server("/v1/sandbox").await;
        let lin_provider = modal_provider_for(&lin_server.uri());
        for raw_cwd in [".", "./sub/", "/workspace/sub/", "/tmp"] {
            let mut req = ExecRequest::new(["pwd"]);
            req.cwd = Some(raw_cwd.to_string());
            lin_provider.exec("sb_modal_cmd_01", &req).await.unwrap();
        }
        let lin_cwds: Vec<String> = lin_server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|req| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                body["cwd"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(
            lin_cwds,
            vec!["/workspace", "/workspace/sub", "/workspace/sub", "/tmp"]
        );
    }

    #[tokio::test]
    async fn modal_provider_passes_command_and_worker_conformance_without_leaking_secrets() {
        let server = conformance_server("/v1/sandbox").await;
        let provider = modal_provider_for(&server.uri());
        assert_eq!(
            provider.capabilities().isolation_tier,
            IsolationTier::GVisor
        );

        let cmd_rcpts = run_command_conformance(&provider, "alpine:3.20")
            .await
            .expect("modal command conformance");
        for rcpt in &cmd_rcpts {
            assert_eq!(rcpt.provider, "modal");
            assert_eq!(rcpt.cost.billing_model, BillingModel::ActiveCpu);
            assert_no_canary_leak(rcpt, TEST_MODAL_API_KEY, "modal control key check");
        }

        let worker_rcpts = run_worker_conformance(
            &provider,
            "alpine:3.20",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        )
        .await
        .expect("modal worker conformance");
        assert_eq!(worker_rcpts.len(), 4);
    }

    #[tokio::test]
    async fn modal_provider_scrubs_upstream_500_echoing_canary() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .respond_with(ResponseTemplate::new(500).set_body_string(format!(
                "fatal modal error env={} key={}",
                DEFAULT_CANARY_SECRET, TEST_MODAL_API_KEY
            )))
            .mount(&server)
            .await;

        let provider = modal_provider_for(&server.uri());
        let mut req = CreateSandboxRequest::command("alpine:3.20");
        req.env.insert("SECRET", DEFAULT_CANARY_SECRET);
        let err = provider.create(&req).await.unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::Provider5xx);
        assert_error_no_canary_leak(&err, DEFAULT_CANARY_SECRET, "modal 500 guest canary");
        assert_error_no_canary_leak(&err, TEST_MODAL_API_KEY, "modal 500 api key");
    }

    #[tokio::test]
    async fn modal_provider_wires_gpu_spec_status_and_metered_gpu_seconds_receipts() {
        let server = MockServer::start().await;

        struct GpuCreateResponder;
        impl Respond for GpuCreateResponder {
            fn respond(&self, request: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(v["gpu"], json!("H100:2"));
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": "sb_modal_gpu_01",
                    "status": "running",
                    "cold_start": true,
                    "provision_ms": 500
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(GpuCreateResponder)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_gpu_01/exec"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "exit_code": 0,
                "stdout_b64": BASE64_STANDARD.encode(b"NVIDIA H100 80GB HBM3\n"),
                "stderr_b64": "",
                "exec_ms": 2000
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/sandbox/sb_modal_gpu_01"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sb_modal_gpu_01",
                "mode": "command",
                "status": "running",
                "active_duration_ms": 2500
            })))
            .mount(&server)
            .await;

        let provider = modal_provider_for(&server.uri());
        let mut req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.resources =
            ResourceSpec::new(8.0, 32_768).with_gpu(crate::types::GpuSpec::new("h100", 2));

        let created = provider.create(&req).await.expect("create modal 2x H100");
        assert_eq!(created.receipt.resources.gpu_model.as_deref(), Some("H100"));
        assert_eq!(created.receipt.resources.gpu_count, Some(2));
        assert_eq!(created.receipt.resources.gpu_seconds, Some(1.0));
        assert!(created.receipt.cost.catalog_estimated_cost_usd > 0.001);

        let exec_env = provider
            .exec("sb_modal_gpu_01", &ExecRequest::new(["nvidia-smi"]))
            .await
            .expect("exec on modal GPU sandbox");
        assert_eq!(
            exec_env.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert_eq!(exec_env.receipt.resources.gpu_count, Some(2));
        assert_eq!(exec_env.receipt.resources.gpu_seconds, Some(4.0));

        let st = provider
            .status("sb_modal_gpu_01")
            .await
            .expect("status on modal GPU sandbox");
        assert_eq!(
            st.data
                .resources
                .as_ref()
                .and_then(|r| r.gpu.as_ref())
                .and_then(|g| g.model.as_deref()),
            Some("H100")
        );
        assert_eq!(st.receipt.resources.gpu_seconds, Some(0.0));
        assert_eq!(st.receipt.cost.catalog_estimated_cost_usd, 0.0);

        // Unsupported GPU SKU on direct provider call fails closed at CapabilityGate.
        let mut unsupported = req.clone();
        unsupported.resources.gpu = Some(crate::types::GpuSpec::model("MI300X"));
        let err = provider.create(&unsupported).await.unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::CapabilityGate);
    }

    #[tokio::test]
    async fn modal_provider_selects_ceiling_compatible_gpu_sku_for_any_model_requests() {
        let server = MockServer::start().await;

        struct CeilingGpuCreateResponder;
        impl Respond for CeilingGpuCreateResponder {
            fn respond(&self, request: &WireRequest) -> ResponseTemplate {
                let v: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(
                    v["gpu"],
                    json!("H100"),
                    "any-GPU request under H100 max_resources ceiling must select H100 instead of T4"
                );
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": "sb_modal_ceiling_h100",
                    "status": "running",
                    "cold_start": true,
                    "provision_ms": 200
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(CeilingGpuCreateResponder)
            .mount(&server)
            .await;

        let capped_provider = modal_provider_for(&server.uri()).with_max_resources(
            ResourceSpec::new(16.0, 65_536).with_gpu(crate::types::GpuSpec::new("H100", 2)),
        );

        let mut any_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        any_req.resources = ResourceSpec::new(4.0, 16_384).with_gpu(crate::types::GpuSpec::any(1));
        assert!(capped_provider.supports_request(&any_req));

        let created = capped_provider
            .create(&any_req)
            .await
            .expect("create any-GPU sandbox under H100 ceiling");
        assert_eq!(created.receipt.resources.gpu_model.as_deref(), Some("H100"));
        assert_eq!(created.receipt.resources.gpu_count, Some(1));

        // Requesting T4 explicitly must be rejected by the H100-only ceiling.
        let mut t4_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        t4_req.resources =
            ResourceSpec::new(4.0, 16_384).with_gpu(crate::types::GpuSpec::new("T4", 1));
        assert!(!capped_provider.supports_request(&t4_req));
        let err = capped_provider.create(&t4_req).await.unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);

        // Delayed HTTP 500 on non-streaming `exec` meters elapsed GPU-seconds, while pre-exec
        // validation errors (`argv: []`) preserve 0.0 GPU-seconds.
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_ceiling_h100/exec"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(
                ResponseTemplate::new(500)
                    .set_delay(Duration::from_millis(60))
                    .set_body_string("gpu crash"),
            )
            .mount(&server)
            .await;

        let val_err = capped_provider
            .exec(
                "sb_modal_ceiling_h100",
                &ExecRequest::new(Vec::<String>::new()),
            )
            .await
            .unwrap_err();
        assert_eq!(val_err.receipt().unwrap().resources.gpu_seconds, Some(0.0));

        let exec_500_err = capped_provider
            .exec("sb_modal_ceiling_h100", &ExecRequest::new(["nvidia-smi"]))
            .await
            .unwrap_err();
        let rcpt_500 = exec_500_err.receipt().unwrap();
        assert!(rcpt_500.timings.exec_ms.unwrap_or(0) >= 50);
        assert_eq!(rcpt_500.resources.gpu_model.as_deref(), Some("H100"));
        assert!(rcpt_500.resources.gpu_seconds.unwrap_or(0.0) >= 0.05);
        assert!(rcpt_500.cost.catalog_estimated_cost_usd > 0.0);
    }

    #[tokio::test]
    async fn modal_gpu_worker_and_command_settle_allocated_gpu_runtime_without_exec_overlap() {
        let server = MockServer::start().await;

        struct CreateByMode;
        impl Respond for CreateByMode {
            fn respond(&self, req: &WireRequest) -> ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let id = if body["mode"] == json!("worker") {
                    "sb_modal_gpu_worker_01"
                } else {
                    "sb_modal_gpu_cmd_01"
                };
                ResponseTemplate::new(201).set_body_json(json!({
                    "id": id,
                    "status": "running",
                    "cold_start": true,
                    "provision_ms": 1
                }))
            }
        }

        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(CreateByMode)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/sandbox/sb_modal_gpu_worker_01"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sb_modal_gpu_worker_01",
                "mode": "worker",
                "status": "running",
                "exit_code": null,
                "active_duration_ms": 60
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_gpu_worker_01/drain"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "draining",
                "drain_ms": 1
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_gpu_worker_01"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "destroyed": true,
                "teardown_ms": 1
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_gpu_cmd_01/exec"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(30))
                    .set_body_json(json!({
                        "exit_code": 0,
                        "stdout_b64": BASE64_STANDARD.encode("ok\n"),
                        "stderr_b64": "",
                        "exec_ms": 25
                    })),
            )
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_gpu_cmd_01"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "destroyed": true,
                "teardown_ms": 1
            })))
            .mount(&server)
            .await;

        let provider = modal_provider_for(&server.uri());

        // 1. Worker GPU training runtime is settled across `status`, `drain`, and `destroy` even
        //    when `provision_ms`, `drain_ms`, and `teardown_ms` are each 1ms and CPU stays ActiveCpu.
        let mut worker_req = CreateSandboxRequest::worker(
            "nvidia/cuda:12.6.0-base-ubuntu24.04",
            vec!["python".into(), "train.py".into()],
        );
        worker_req.resources =
            ResourceSpec::new(8.0, 32_768).with_gpu(crate::types::GpuSpec::new("H100", 2));
        provider.spawn_worker(&worker_req).await.unwrap();

        tokio::time::sleep(Duration::from_millis(45)).await;
        let st = provider.status("sb_modal_gpu_worker_01").await.unwrap();
        assert_eq!(st.receipt.resources.vcpu_seconds, 0.0);
        assert!(
            st.receipt.resources.gpu_seconds.unwrap() >= 0.08,
            "worker status must settle >=45ms of 2x H100 runtime, got {:?}",
            st.receipt.resources.gpu_seconds
        );
        assert!(st.receipt.cost.catalog_estimated_cost_usd > 0.0);

        tokio::time::sleep(Duration::from_millis(30)).await;
        let dr = provider.drain("sb_modal_gpu_worker_01").await.unwrap();
        assert!(dr.receipt.resources.gpu_seconds.unwrap() >= 0.05);

        tokio::time::sleep(Duration::from_millis(25)).await;
        let dead = provider.destroy("sb_modal_gpu_worker_01").await.unwrap();
        assert_eq!(dead.receipt.resources.vcpu_seconds, 8.0 * 0.001);
        assert!(dead.receipt.resources.gpu_seconds.unwrap() >= 0.04);

        // 2. Command GPU runtime settles idle/background AND concurrent `exec` + `status`
        //    intervals atomically without double-counting, and respects authoritative stop duration.
        Mock::given(method("GET"))
            .and(path("/v1/sandbox/sb_modal_gpu_cmd_01"))
            .and(bearer_token(TEST_MODAL_API_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sb_modal_gpu_cmd_01",
                "mode": "command",
                "status": "running",
                "exit_code": null,
                "active_duration_ms": 40
            })))
            .mount(&server)
            .await;

        let mut cmd_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        cmd_req.resources =
            ResourceSpec::new(4.0, 16_384).with_gpu(crate::types::GpuSpec::new("H100", 2));
        let cmd_started = Instant::now();
        provider.create(&cmd_req).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Run a 30ms `exec` concurrently with a mid-flight `status` poll at +15ms!
        let p_exec = provider.clone();
        let p_status = provider.clone();
        let exec_req = ExecRequest::new(["nvidia-smi"]);
        let (ex, mid_st) =
            tokio::join!(p_exec.exec("sb_modal_gpu_cmd_01", &exec_req), async move {
                tokio::time::sleep(Duration::from_millis(15)).await;
                p_status.status("sb_modal_gpu_cmd_01").await
            });
        let ex = ex.unwrap();
        let mid_st = mid_st.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let cmd_dead = provider.destroy("sb_modal_gpu_cmd_01").await.unwrap();
        let total_wall_s = cmd_started.elapsed().as_secs_f64();
        let billed_gpu_s = ex.receipt.resources.gpu_seconds.unwrap()
            + mid_st.receipt.resources.gpu_seconds.unwrap()
            + cmd_dead.receipt.resources.gpu_seconds.unwrap();
        assert!(
            billed_gpu_s >= 0.13,
            "expected >=0.13s across 2x H100 command lifetime, got {billed_gpu_s}"
        );
        assert!(
            billed_gpu_s <= 2.0 * total_wall_s + 0.015,
            "concurrent exec + status + destroy GPU-seconds ({billed_gpu_s}) must never exceed 2 * wall ({})",
            2.0 * total_wall_s
        );

        // 3. Authoritative stop bound: a sandbox that exited after 20ms (`active_duration_ms: 20`)
        //    polled or destroyed after 90ms never charges post-termination GPU time.
        let stop_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "sb_modal_stopped_cap",
                "status": "running",
                "cold_start": false,
                "provision_ms": 1
            })))
            .mount(&stop_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_stopped_cap"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "destroyed": true,
                "teardown_ms": 1,
                "active_duration_ms": 20
            })))
            .mount(&stop_server)
            .await;
        let stop_provider = modal_provider_for(&stop_server.uri());
        stop_provider.create(&cmd_req).await.unwrap();
        tokio::time::sleep(Duration::from_millis(90)).await;
        let capped_dead = stop_provider.destroy("sb_modal_stopped_cap").await.unwrap();
        let capped_gpu_s = capped_dead.receipt.resources.gpu_seconds.unwrap();
        assert!(
            capped_gpu_s <= 0.045,
            "2x H100 sandbox exited at 20ms and destroyed at 90ms must bound settlement to <=0.04s, got {capped_gpu_s}"
        );

        // 4. In-flight `exec` completing AFTER `destroy` encounters the closed tombstone cursor
        //    and emits `0.0` GPU-seconds (never falling back to full `exec_ms` or reopening).
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_late_exec/exec"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(60))
                    .set_body_json(json!({
                        "exit_code": 137,
                        "stdout_b64": "",
                        "stderr_b64": "",
                        "exec_ms": 60
                    })),
            )
            .mount(&stop_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_late_exec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "destroyed": true,
                "teardown_ms": 1
            })))
            .mount(&stop_server)
            .await;
        assert!(stop_provider.seed_known_sandbox(
            "sb_modal_late_exec",
            WorkloadMode::Command,
            &cmd_req.resources
        ));
        stop_provider.seed_gpu_runtime_state(
            "sb_modal_late_exec",
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: Some(crate::adapters::common::unix_now_us()),
                settled_runtime_us: 0,
                unbilled_carry_us: 0,
                ttl_secs: Some(300),
                active: true,
                destroyed: false,
                generation: 0,
                cpu_memory_confirmed: true,
            },
        );
        let p_late_exec = stop_provider.clone();
        let p_early_del = stop_provider.clone();
        let late_req = ExecRequest::new(["sleep", "5"]);
        let (late_ex, early_del) = tokio::join!(
            p_late_exec.exec("sb_modal_late_exec", &late_req),
            async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                p_early_del.destroy("sb_modal_late_exec").await
            }
        );
        let late_ex = late_ex.unwrap();
        let early_del = early_del.unwrap();
        assert!(early_del.receipt.resources.gpu_seconds.unwrap() >= 0.03);
        assert_eq!(
            late_ex.receipt.resources.gpu_seconds,
            Some(0.0),
            "late in-flight exec finishing after destroy must emit 0.0 GPU-seconds"
        );

        // 5. Failed `exec` (502) on an already-stopped Modal sandbox bounds GPU settlement at the
        //    bridge's frozen `active_duration_ms` (and closes the cursor so subsequent polls emit 0).
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_stopped_exec/exec"))
            .respond_with(ResponseTemplate::new(502).set_body_json(json!({
                "error": "provider_5xx",
                "failure_code": "provider_5xx",
                "diagnostic_step": "exec",
                "sandbox_stopped": true,
                "active_duration_ms": 15
            })))
            .mount(&stop_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/sandbox/sb_modal_stopped_exec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sb_modal_stopped_exec",
                "mode": "command",
                "status": "stopped",
                "exit_code": 1,
                "active_duration_ms": 15
            })))
            .mount(&stop_server)
            .await;
        assert!(stop_provider.seed_known_sandbox(
            "sb_modal_stopped_exec",
            WorkloadMode::Command,
            &cmd_req.resources
        ));
        stop_provider.seed_gpu_runtime_state(
            "sb_modal_stopped_exec",
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: Some(
                    crate::adapters::common::unix_now_us().saturating_sub(2_000_000),
                ),
                settled_runtime_us: 0,
                unbilled_carry_us: 0,
                ttl_secs: Some(300),
                active: true,
                destroyed: false,
                generation: 0,
                cpu_memory_confirmed: true,
            },
        );
        let stopped_exec_err = stop_provider
            .exec("sb_modal_stopped_exec", &ExecRequest::new(["nvidia-smi"]))
            .await
            .expect_err("exec on stopped sandbox must fail");
        let stopped_exec_rcpt = stopped_exec_err.receipt().unwrap();
        let stopped_gpu_s = stopped_exec_rcpt.resources.gpu_seconds.unwrap();
        assert!(
            (0.029..=0.031).contains(&stopped_gpu_s),
            "2x H100 stopped at 15ms and exec'd at 2s must settle ~0.03 GPU-s (not 4.0s), got {stopped_gpu_s}"
        );
        assert_eq!(stopped_exec_rcpt.resources.vcpu_seconds, 0.0);
        let follow_st = stop_provider
            .status("sb_modal_stopped_exec")
            .await
            .expect("follow-up status on closed cursor");
        assert_eq!(follow_st.receipt.resources.gpu_seconds, Some(0.0));

        // 6. Mid-execution sandbox termination (`sandbox_stopped: true` + `exec_ms: 85`) meters
        //    the 85ms executed CPU/memory overlap instead of zeroing it, while a subsequent exec
        //    against the now-closed cursor meters 0.0 CPU/memory/GPU!
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_mid_exec_stop/exec"))
            .respond_with(
                ResponseTemplate::new(502)
                    .set_delay(Duration::from_millis(85))
                    .set_body_json(json!({
                        "error": "provider_5xx",
                        "failure_code": "provider_5xx",
                        "diagnostic_step": "exec",
                        "sandbox_stopped": true,
                        "active_duration_ms": 110,
                        "exec_ms": 85
                    })),
            )
            .mount(&stop_server)
            .await;
        assert!(stop_provider.seed_known_sandbox(
            "sb_modal_mid_exec_stop",
            WorkloadMode::Command,
            &cmd_req.resources
        ));
        stop_provider.seed_gpu_runtime_state(
            "sb_modal_mid_exec_stop",
            GpuRuntimeStateSnapshot {
                created_at_epoch_us: Some(
                    crate::adapters::common::unix_now_us().saturating_sub(25_000),
                ),
                settled_runtime_us: 0,
                unbilled_carry_us: 0,
                ttl_secs: Some(300),
                active: true,
                destroyed: false,
                generation: 0,
                cpu_memory_confirmed: true,
            },
        );
        let mid_stop_err = stop_provider
            .exec("sb_modal_mid_exec_stop", &ExecRequest::new(["sleep", "5"]))
            .await
            .expect_err("mid-exec stop returns Err");
        let mid_stop_rcpt = mid_stop_err.receipt().unwrap();
        assert!(
            (mid_stop_rcpt.resources.vcpu_seconds - (4.0 * 0.085)).abs() < 1e-9,
            "expected 4 vCPU * 0.085s = 0.34 vcpu_seconds on mid-exec stop, got {}",
            mid_stop_rcpt.resources.vcpu_seconds
        );
        assert!(
            mid_stop_rcpt.resources.memory_gb_seconds > 0.0,
            "mid-exec stop must meter memory residency overlap"
        );
        assert_eq!(mid_stop_rcpt.timings.exec_ms, Some(85));
        assert!(mid_stop_rcpt.resources.gpu_seconds.unwrap() >= 0.20);

        let after_mid_stop_err = stop_provider
            .exec(
                "sb_modal_mid_exec_stop",
                &ExecRequest::new(["echo", "dead"]),
            )
            .await
            .expect_err("second exec on closed cursor fails");
        let after_mid_stop_rcpt = after_mid_stop_err.receipt().unwrap();
        assert_eq!(after_mid_stop_rcpt.resources.vcpu_seconds, 0.0);
        assert_eq!(after_mid_stop_rcpt.resources.memory_gb_seconds, 0.0);
        assert_eq!(after_mid_stop_rcpt.resources.gpu_seconds, Some(0.0));
    }
}
