//! Shared `GatewayService` core backing both the Axum HTTP/SSE gateway and Wave 3b's `hourglass mcp`.

use std::collections::HashMap;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use futures::future::BoxFuture;
use futures::stream::{self, Stream, StreamExt};
use hourglass_core::adapters::blaxel::BlaxelProvider;
use hourglass_core::adapters::boat::BoatProvider;
use hourglass_core::adapters::cloudflare::{CloudflareProvider, ExecEventStream};
use hourglass_core::adapters::daytona::DaytonaProvider;
use hourglass_core::adapters::daytona_windows::DaytonaWindowsProvider;
use hourglass_core::adapters::docker::DockerProvider;
use hourglass_core::adapters::e2b::E2bProvider;
use hourglass_core::adapters::fly::FlyProvider;
use hourglass_core::adapters::modal::ModalProvider;
use hourglass_core::adapters::namespace::NamespaceProvider;
use hourglass_core::adapters::namespace_windows::NamespaceWindowsProvider;
use hourglass_core::adapters::smolmachines::SmolMachinesProvider;
use hourglass_core::adapters::tensorlake::TensorlakeProvider;
use hourglass_core::router::{SandboxAttribution, SandboxRouter};
use hourglass_core::telemetry::{
    sink_from_config, LocalLedgerSink, ProviderBenchmarkSummary, ReceiptFilter,
};
use hourglass_core::{
    BillingModel, CapabilityDescriptor, CapabilityRequirements, ConfigErrorKind,
    CreateSandboxRequest, DiagnosticStep, EgressPolicy, EnvConfigCredentialSource, ExecOutput,
    ExecRequest, ExecStreamEvent, FailureCode, FileWriteRequest, HourglassConfig, HourglassError,
    OutcomeEnvelope, PricingCatalog, ProviderRateCard, Receipt, ReceiptCost, ReceiptOutcome,
    ReceiptResources, ReceiptSigner, ReceiptSink, ReceiptTimings, RequestAuthContext, ResourceSpec,
    RoutingStrategySpec, SandboxHandle, SandboxOperation, SandboxProvider, SandboxStatus,
    SecretEnvMap, TelemetrySinkKind, WorkloadMode,
};
use serde::{Deserialize, Serialize};

use crate::error::ApiErrorResponse;
use crate::server_version;

const GATEWAY_PROVIDER_ID: &str = "gateway";

fn default_ttl_secs() -> u64 {
    300
}

/// Unauthenticated `GET /health` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub version: String,
}

impl Default for HealthResponse {
    fn default() -> Self {
        Self {
            ok: true,
            version: server_version().to_string(),
        }
    }
}

/// Registered provider entry returned by [`GatewayService::list_providers`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub provider_id: String,
    pub capabilities: CapabilityDescriptor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_card: Option<ProviderRateCard>,
}

/// Response payload for `GET /v1/providers` and MCP provider discovery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvidersListResponse {
    pub pricing_catalog_version: String,
    pub default_strategy: RoutingStrategySpec,
    pub providers: Vec<ProviderInfo>,
}

/// API request payload for `POST /v1/sandboxes` and MCP sandbox creation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateSandboxApiRequest {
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

impl CreateSandboxApiRequest {
    /// Convenience constructor for a default `Command`-mode sandbox creation request.
    pub fn command(image: impl Into<String>) -> Self {
        Self::from(CreateSandboxRequest::command(image))
    }

    /// Convenience constructor for a `Worker`-mode sandbox creation request.
    pub fn worker(image: impl Into<String>, entrypoint: Vec<String>) -> Self {
        Self::from(CreateSandboxRequest::worker(image, entrypoint))
    }

    /// Converts this API payload into a core [`CreateSandboxRequest`].
    pub fn into_core_request(self) -> CreateSandboxRequest {
        CreateSandboxRequest {
            mode: self.mode,
            image: self.image,
            entrypoint: self.entrypoint,
            env: self.env,
            egress: self.egress,
            resources: self.resources,
            ttl_secs: self.ttl_secs,
            drain_grace_secs: self.drain_grace_secs,
            capabilities: self.capabilities,
            strategy: self.strategy,
            correlation_id: self.correlation_id,
        }
    }
}

impl From<CreateSandboxRequest> for CreateSandboxApiRequest {
    fn from(req: CreateSandboxRequest) -> Self {
        Self {
            mode: req.mode,
            image: req.image,
            entrypoint: req.entrypoint,
            env: req.env,
            egress: req.egress,
            resources: req.resources,
            ttl_secs: req.ttl_secs,
            drain_grace_secs: req.drain_grace_secs,
            capabilities: req.capabilities,
            strategy: req.strategy,
            correlation_id: req.correlation_id,
        }
    }
}

impl From<CreateSandboxApiRequest> for CreateSandboxRequest {
    fn from(req: CreateSandboxApiRequest) -> Self {
        req.into_core_request()
    }
}

/// Acknowledgement payload returned inside `OutcomeEnvelope<FileWriteAck>` for file writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteAck {
    pub path: String,
    pub bytes_written: usize,
}

/// Base64-encoded binary file payload returned inside `OutcomeEnvelope<FileReadApiResponse>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadApiResponse {
    pub path: String,
    pub contents_b64: String,
    pub size_bytes: usize,
}

impl FileReadApiResponse {
    /// Decodes `contents_b64` back into raw file bytes.
    pub fn decode_contents(&self) -> Result<Vec<u8>, base64::DecodeError> {
        BASE64_STANDARD.decode(self.contents_b64.as_bytes())
    }
}

/// Acknowledgement payload returned inside `OutcomeEnvelope<DestroyAck>` for sandbox teardown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestroyAck {
    pub sandbox_id: String,
    pub destroyed: bool,
}

/// Aggregated benchmark and telemetry statistics returned by `GET /v1/stats` and MCP stats queries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatsResponse {
    pub sink: TelemetrySinkKind,
    pub ledger_active: bool,
    pub summaries: Vec<ProviderBenchmarkSummary>,
}

/// SSE `stdout` / `stderr` chunk payload emitted during streaming `exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecStreamChunkPayload {
    pub data_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl ExecStreamChunkPayload {
    /// Encodes raw stream bytes as base64, attaching `text` when valid UTF-8.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            data_b64: BASE64_STANDARD.encode(bytes),
            text: std::str::from_utf8(bytes).ok().map(str::to_string),
        }
    }
}

/// SSE `exit` event payload emitted during streaming `exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecStreamExitPayload {
    pub exit_code: i32,
}

/// Incremental SSE event frame emitted by [`GatewayService::exec_sandbox_stream`].
#[derive(Debug, Clone, PartialEq)]
pub enum ExecSseFrame {
    Stdout(ExecStreamChunkPayload),
    Stderr(ExecStreamChunkPayload),
    Exit(ExecStreamExitPayload),
    Receipt(Receipt),
    Error(ApiErrorResponse),
}

/// Optional provider streaming hook enabling true unbuffered `ExecStreamEvent` delivery over SSE.
///
/// Automatically wired for [`CloudflareProvider`] (`CloudflareProvider::exec_stream`) and
/// extensible for custom/test streaming backends via [`GatewayService::with_streaming_backend`].
pub trait StreamingExecBackend: Send + Sync {
    /// Starts an incremental command execution stream without buffering full output in memory.
    fn exec_stream<'a>(
        &'a self,
        sandbox_id: &'a str,
        req: &'a ExecRequest,
    ) -> BoxFuture<'a, Result<ExecEventStream, HourglassError>>;

    /// Optional allocated-GPU runtime generation token captured before starting `exec_stream`.
    fn current_gpu_generation(&self, _sandbox_id: &str) -> Option<u64> {
        None
    }

    /// Atomically settles incremental allocated-GPU seconds for `sandbox_id` upon stream
    /// completion, error, or client disconnect.
    fn settle_allocated_gpu_seconds(
        &self,
        _sandbox_id: &str,
        _expected_generation: Option<u64>,
        spec: &ResourceSpec,
        fallback_exec_ms: u64,
    ) -> Option<f64> {
        spec.gpu
            .as_ref()
            .filter(|g| g.is_valid())
            .map(|g| (g.count as f64) * ((fallback_exec_ms as f64) / 1000.0))
    }
}

impl StreamingExecBackend for CloudflareProvider {
    fn exec_stream<'a>(
        &'a self,
        sandbox_id: &'a str,
        req: &'a ExecRequest,
    ) -> BoxFuture<'a, Result<ExecEventStream, HourglassError>> {
        Box::pin(async move { CloudflareProvider::exec_stream(self, sandbox_id, req).await })
    }
}

impl StreamingExecBackend for ModalProvider {
    fn exec_stream<'a>(
        &'a self,
        sandbox_id: &'a str,
        req: &'a ExecRequest,
    ) -> BoxFuture<'a, Result<ExecEventStream, HourglassError>> {
        Box::pin(async move { ModalProvider::exec_stream(self, sandbox_id, req).await })
    }

    fn current_gpu_generation(&self, sandbox_id: &str) -> Option<u64> {
        ModalProvider::current_gpu_generation(self, sandbox_id)
    }

    fn settle_allocated_gpu_seconds(
        &self,
        sandbox_id: &str,
        expected_generation: Option<u64>,
        spec: &ResourceSpec,
        fallback_exec_ms: u64,
    ) -> Option<f64> {
        self.settle_stream_gpu_seconds_for_generation(
            sandbox_id,
            expected_generation,
            spec,
            fallback_exec_ms,
        )
    }
}

/// Shared Hourglass gateway service orchestrating providers, capability-gated routing,
/// telemetry sinks, and ledger queries across both HTTP/SSE and MCP surfaces.
pub struct GatewayService {
    config: HourglassConfig,
    catalog: PricingCatalog,
    router: Arc<SandboxRouter>,
    sink: Arc<dyn ReceiptSink>,
    ledger: Option<Arc<LocalLedgerSink>>,
    streaming_backends: HashMap<String, Arc<dyn StreamingExecBackend>>,
}

impl fmt::Debug for GatewayService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayService")
            .field("router", &self.router)
            .field("sink_kind", &self.config.telemetry.sink)
            .field("ledger_active", &self.ledger.is_some())
            .field(
                "streaming_backends",
                &self.streaming_backends.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl GatewayService {
    /// Assembles a production [`GatewayService`] from [`HourglassConfig`] and [`PricingCatalog`].
    ///
    /// Wires [`EnvConfigCredentialSource`], opens [`LocalLedgerSink`] when
    /// `TelemetrySinkKind::LocalLedger` is configured (or delegates to [`sink_from_config`] for
    /// stateless sinks), and registers enabled v0.1.0 adapters (`docker`, `fly`, `e2b`, `cloudflare`).
    pub fn from_config(
        config: HourglassConfig,
        catalog: PricingCatalog,
    ) -> Result<Self, HourglassError> {
        config.validate()?;
        catalog.validate()?;

        let credential_source: Arc<dyn hourglass_core::CredentialSource> =
            Arc::new(EnvConfigCredentialSource::from_config(config.clone())?);

        let (sink, ledger): (Arc<dyn ReceiptSink>, Option<Arc<LocalLedgerSink>>) =
            match config.telemetry.sink {
                TelemetrySinkKind::LocalLedger => {
                    let opened = Arc::new(LocalLedgerSink::open_with_jsonl(
                        &config.telemetry.ledger_path,
                        config.telemetry.jsonl_path.as_deref(),
                    )?);
                    let sink_arc = Arc::clone(&opened) as Arc<dyn ReceiptSink>;
                    (sink_arc, Some(opened))
                }
                _ => (sink_from_config(&config.telemetry)?, None),
            };

        let mut providers: Vec<Arc<dyn SandboxProvider>> = Vec::new();
        let mut streaming_backends: HashMap<String, Arc<dyn StreamingExecBackend>> = HashMap::new();

        if config.providers.docker.enabled {
            let docker =
                DockerProvider::with_catalog(Arc::clone(&credential_source), catalog.clone())
                    .with_docker_config(&config.providers.docker);
            providers.push(Arc::new(docker));
        }

        if config.providers.fly.enabled {
            let fly =
                FlyProvider::new(Arc::clone(&credential_source), config.providers.fly.clone())
                    .with_pricing_catalog(catalog.clone());
            providers.push(Arc::new(fly));
        }

        if config.providers.e2b.enabled {
            let e2b = E2bProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.e2b.clone(),
                Some(catalog.clone()),
            );
            providers.push(Arc::new(e2b));
        }

        if config.providers.cloudflare.enabled {
            let cf = Arc::new(
                CloudflareProvider::new(Arc::clone(&credential_source))
                    .with_pricing_catalog(catalog.clone()),
            );
            let cf_provider = Arc::clone(&cf) as Arc<dyn SandboxProvider>;
            let cf_stream: Arc<dyn StreamingExecBackend> = cf;
            providers.push(cf_provider);
            streaming_backends.insert("cloudflare".to_string(), cf_stream);
        }

        let mut register_modal = |provider: ModalProvider| {
            let modal = Arc::new(provider.with_pricing_catalog(catalog.clone()));
            providers.push(Arc::clone(&modal) as Arc<dyn SandboxProvider>);
            streaming_backends.insert(modal.capabilities().provider_id.clone(), modal);
        };
        if config.providers.modal.enabled {
            register_modal(ModalProvider::new(Arc::clone(&credential_source)));
        }
        if config.providers.modal_windows.enabled {
            register_modal(ModalProvider::new_windows(Arc::clone(&credential_source)));
        }

        if config.providers.daytona.enabled {
            providers.push(Arc::new(DaytonaProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.daytona.clone(),
                Some(catalog.clone()),
            )));
        }

        if config.providers.blaxel.enabled {
            providers.push(Arc::new(BlaxelProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.blaxel.clone(),
                Some(catalog.clone()),
            )));
        }

        if config.providers.tensorlake.enabled {
            providers.push(Arc::new(TensorlakeProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.tensorlake.clone(),
                Some(catalog.clone()),
            )));
        }

        if config.providers.boat.enabled {
            providers.push(Arc::new(BoatProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.boat.clone(),
                Some(catalog.clone()),
            )));
        }

        if config.providers.namespace.enabled {
            providers.push(Arc::new(NamespaceProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.namespace.clone(),
                Some(catalog.clone()),
            )));
        }

        if config.providers.smolmachines.enabled {
            providers.push(Arc::new(SmolMachinesProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.smolmachines.clone(),
                Some(catalog.clone()),
            )));
        }

        if config.providers.namespace_windows.enabled {
            providers.push(Arc::new(NamespaceWindowsProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.namespace_windows.clone(),
                Some(catalog.clone()),
            )));
        }

        if config.providers.daytona_windows.enabled {
            providers.push(Arc::new(DaytonaWindowsProvider::with_config(
                Arc::clone(&credential_source),
                config.providers.daytona_windows.clone(),
                Some(catalog.clone()),
            )));
        }

        let signer = ReceiptSigner::from_telemetry_config(&config.telemetry)?.map(Arc::new);
        let router = Arc::new(SandboxRouter::new_with_signer(
            providers,
            Arc::clone(&sink),
            Some(catalog.clone()),
            config.default_strategy.clone(),
            signer,
        ));

        Ok(Self {
            config,
            catalog,
            router,
            sink,
            ledger,
            streaming_backends,
        })
    }

    /// Deterministic constructor accepting custom [`SandboxProvider`] backends, [`ReceiptSink`],
    /// and optional [`LocalLedgerSink`] handle.
    pub fn with_custom(
        config: HourglassConfig,
        catalog: PricingCatalog,
        providers: Vec<Arc<dyn SandboxProvider>>,
        sink: Arc<dyn ReceiptSink>,
        ledger: Option<Arc<LocalLedgerSink>>,
    ) -> Result<Self, HourglassError> {
        Self::with_custom_and_signer(config, catalog, providers, sink, ledger, None)
    }

    /// Deterministic constructor accepting custom [`SandboxProvider`] backends, [`ReceiptSink`],
    /// optional [`LocalLedgerSink`], and optional [`ReceiptSigner`].
    pub fn with_custom_and_signer(
        config: HourglassConfig,
        catalog: PricingCatalog,
        providers: Vec<Arc<dyn SandboxProvider>>,
        sink: Arc<dyn ReceiptSink>,
        ledger: Option<Arc<LocalLedgerSink>>,
        signer: Option<Arc<ReceiptSigner>>,
    ) -> Result<Self, HourglassError> {
        config.validate()?;
        catalog.validate()?;

        let router = Arc::new(SandboxRouter::new_with_signer(
            providers,
            Arc::clone(&sink),
            Some(catalog.clone()),
            config.default_strategy.clone(),
            signer,
        ));

        Ok(Self {
            config,
            catalog,
            router,
            sink,
            ledger,
            streaming_backends: HashMap::new(),
        })
    }

    /// Convenience deterministic constructor wiring a shared [`LocalLedgerSink`] as both the
    /// router's [`ReceiptSink`] and `/v1/stats` query store.
    pub fn with_ledger_and_providers(
        config: HourglassConfig,
        catalog: PricingCatalog,
        providers: Vec<Arc<dyn SandboxProvider>>,
        ledger: Arc<LocalLedgerSink>,
    ) -> Result<Self, HourglassError> {
        let sink = Arc::clone(&ledger) as Arc<dyn ReceiptSink>;
        Self::with_custom(config, catalog, providers, sink, Some(ledger))
    }

    /// Convenience deterministic constructor wiring a shared [`LocalLedgerSink`] and [`ReceiptSigner`].
    pub fn with_ledger_providers_and_signer(
        config: HourglassConfig,
        catalog: PricingCatalog,
        providers: Vec<Arc<dyn SandboxProvider>>,
        ledger: Arc<LocalLedgerSink>,
        signer: Arc<ReceiptSigner>,
    ) -> Result<Self, HourglassError> {
        let sink = Arc::clone(&ledger) as Arc<dyn ReceiptSink>;
        Self::with_custom_and_signer(config, catalog, providers, sink, Some(ledger), Some(signer))
    }

    /// Registers a [`StreamingExecBackend`] for `provider_id` (used for unbuffered SSE `exec`).
    pub fn with_streaming_backend(
        mut self,
        provider_id: impl Into<String>,
        backend: Arc<dyn StreamingExecBackend>,
    ) -> Self {
        self.streaming_backends.insert(provider_id.into(), backend);
        self
    }

    /// Borrows the underlying [`SandboxRouter`].
    pub fn router(&self) -> &SandboxRouter {
        &self.router
    }

    /// Borrows the gateway [`HourglassConfig`].
    pub fn config(&self) -> &HourglassConfig {
        &self.config
    }

    /// Borrows the active [`PricingCatalog`].
    pub fn pricing_catalog(&self) -> &PricingCatalog {
        &self.catalog
    }

    /// Borrows the optional [`LocalLedgerSink`] handle when `local_ledger` telemetry is active.
    pub fn ledger(&self) -> Option<&Arc<LocalLedgerSink>> {
        self.ledger.as_ref()
    }

    /// Returns registered provider capability descriptors, rate cards, and catalog metadata.
    pub fn list_providers(&self) -> ProvidersListResponse {
        let providers = self
            .router
            .providers()
            .iter()
            .map(|provider| {
                let caps = provider.capabilities().clone();
                let rate_card = self.catalog.providers.get(&caps.provider_id).cloned();
                ProviderInfo {
                    provider_id: caps.provider_id.clone(),
                    capabilities: caps,
                    rate_card,
                }
            })
            .collect();

        ProvidersListResponse {
            pricing_catalog_version: self.catalog.pricing_catalog_version.clone(),
            default_strategy: self.router.default_strategy().clone(),
            providers,
        }
    }

    /// Provisions a `Command` or `Worker` sandbox through the Capability Gate and routing strategy.
    ///
    /// Rejects per-request BYOK credential overrides (`ctx.has_byok_override == true`) with
    /// `FailureCode::AuthFailed` and emits a scrubbed failure [`Receipt`].
    pub async fn create_sandbox(
        &self,
        req: CreateSandboxApiRequest,
        ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let core_req = req.into_core_request();
        if self.config.allow_byok || ctx.has_byok_override {
            let op = match core_req.mode {
                WorkloadMode::Command => SandboxOperation::Create,
                WorkloadMode::Worker => SandboxOperation::SpawnWorker,
            };
            return Err(self
                .emit_byok_rejection(None, core_req.mode, op, &core_req.resources, ctx)
                .await);
        }

        let strategy_override = core_req.strategy.as_ref();
        match core_req.mode {
            WorkloadMode::Command => {
                self.router
                    .create_with_auth(&core_req, strategy_override, ctx)
                    .await
            }
            WorkloadMode::Worker => {
                self.router
                    .spawn_worker_with_auth(&core_req, strategy_override, ctx)
                    .await
            }
        }
    }

    /// Queries the current lifecycle status of `id`.
    pub async fn get_sandbox_status(
        &self,
        id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        self.get_sandbox_status_with_auth(id, &RequestAuthContext::default())
            .await
    }

    /// Queries the current lifecycle status of `id` under `ctx` with strict tenant isolation.
    pub async fn get_sandbox_status_with_auth(
        &self,
        id: &str,
        ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        if self.router.owner_provider_id(id).is_none() {
            if let Some(provider_id) = self.find_unregistered_cleanup_owner(id) {
                self.hydrate_cleanup_attribution(id);
                return self.router.status_on_with_auth(&provider_id, id, ctx).await;
            }
        }
        self.router.status_with_auth(id, ctx).await
    }

    /// Executes an imperative `Command`-mode process inside sandbox `id`.
    pub async fn exec_sandbox(
        &self,
        id: &str,
        req: ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        self.exec_sandbox_with_auth(id, req, &RequestAuthContext::default())
            .await
    }

    /// Executes an imperative `Command`-mode process inside sandbox `id` under `ctx`.
    pub async fn exec_sandbox_with_auth(
        &self,
        id: &str,
        req: ExecRequest,
        ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        self.router.exec_with_auth(id, &req, ctx).await
    }

    /// Executes a command inside sandbox `id` as a true unbuffered async stream of [`ExecSseFrame`]s.
    pub async fn exec_sandbox_stream(
        &self,
        id: &str,
        req: ExecRequest,
    ) -> Result<Pin<Box<dyn Stream<Item = ExecSseFrame> + Send>>, HourglassError> {
        self.exec_sandbox_stream_with_auth(id, req, &RequestAuthContext::default())
            .await
    }

    /// Executes a command inside sandbox `id` as a true unbuffered async stream of [`ExecSseFrame`]s,
    /// enforcing strict tenant isolation, attribution threading, and receipt signing.
    pub async fn exec_sandbox_stream_with_auth(
        &self,
        id: &str,
        req: ExecRequest,
        ctx: &RequestAuthContext,
    ) -> Result<Pin<Box<dyn Stream<Item = ExecSseFrame> + Send>>, HourglassError> {
        let (provider_id, effective_attr) = match self.router.authorize_sandbox_access(id, ctx) {
            Ok(authorized) => authorized,
            Err(err) => {
                return Err(self.router.record_exec_access_failure(id, ctx, err).await);
            }
        };

        if let Some(streaming_backend) = self.streaming_backends.get(&provider_id).cloned() {
            let tracked_spec = self.router.sandbox_resources(id).unwrap_or_default();
            let stream_gpu_generation = streaming_backend.current_gpu_generation(id);
            let started = Instant::now();
            let event_stream = match streaming_backend.exec_stream(id, &req).await {
                Ok(stream) => stream,
                Err(err) => {
                    let elapsed_ms = started.elapsed().as_millis() as u64;
                    let pre_header_exec_ms = match err.receipt().and_then(|r| r.timings.exec_ms) {
                        Some(adapter_ms) => adapter_ms,
                        None if err.receipt().is_none()
                            && err.config_error.is_none()
                            && err.diagnostic_step() == DiagnosticStep::Exec
                            && matches!(
                                err.failure_code(),
                                FailureCode::ExecTimeout | FailureCode::Provider5xx
                            ) =>
                        {
                            elapsed_ms
                        }
                        None => 0,
                    };
                    return Err(self
                        .emit_stream_failure_receipt(
                            err,
                            id,
                            &provider_id,
                            stream_gpu_generation,
                            &tracked_spec,
                            pre_header_exec_ms,
                            &effective_attr,
                        )
                        .await);
                }
            };

            let sink = Arc::clone(&self.sink);
            let signer = self.router.receipt_signer().cloned();
            let catalog = self.catalog.clone();
            let sandbox_id_owned = id.to_string();
            let provider_id_owned = provider_id;

            let (tx, rx) = tokio::sync::mpsc::channel::<ExecSseFrame>(1);
            tokio::spawn(async move {
                let mut stream = event_stream;
                let mut had_error = false;
                let mut saw_exit = false;
                let mut client_disconnected = false;

                loop {
                    let next_item = tokio::select! {
                        biased;
                        _ = tx.closed() => {
                            client_disconnected = true;
                            break;
                        }
                        item = stream.next() => item,
                    };
                    let Some(next_item) = next_item else {
                        break;
                    };
                    match next_item {
                        Ok(ExecStreamEvent::Stdout { data }) => {
                            let payload = ExecStreamChunkPayload::from_bytes(&data);
                            if tx.send(ExecSseFrame::Stdout(payload)).await.is_err() {
                                client_disconnected = true;
                                break;
                            }
                        }
                        Ok(ExecStreamEvent::Stderr { data }) => {
                            let payload = ExecStreamChunkPayload::from_bytes(&data);
                            if tx.send(ExecSseFrame::Stderr(payload)).await.is_err() {
                                client_disconnected = true;
                                break;
                            }
                        }
                        Ok(ExecStreamEvent::Exit { exit_code }) => {
                            saw_exit = true;
                            if tx
                                .send(ExecSseFrame::Exit(ExecStreamExitPayload { exit_code }))
                                .await
                                .is_err()
                            {
                                client_disconnected = true;
                                break;
                            }
                        }
                        Err(mut hg_err) => {
                            had_error = true;
                            let exec_ms = started.elapsed().as_millis() as u64;
                            let gpu_seconds_override = streaming_backend
                                .settle_allocated_gpu_seconds(
                                    &sandbox_id_owned,
                                    stream_gpu_generation,
                                    &tracked_spec,
                                    exec_ms,
                                );
                            let mut rcpt = enrich_gateway_stream_error_receipt(
                                hg_err.receipt(),
                                &catalog,
                                &provider_id_owned,
                                &sandbox_id_owned,
                                &tracked_spec,
                                exec_ms,
                                gpu_seconds_override,
                                hg_err.to_receipt_outcome(),
                                &effective_attr,
                            );
                            if let Some(ref s) = signer {
                                let _ = s.sign_receipt(&mut rcpt);
                            }
                            let _ = sink.emit(&rcpt).await;
                            hg_err = hg_err.with_receipt(rcpt);
                            let _ = tx
                                .send(ExecSseFrame::Error(ApiErrorResponse::from_hourglass_error(
                                    &hg_err,
                                )))
                                .await;
                            break;
                        }
                    }
                }

                drop(stream);

                if !had_error {
                    let exec_ms = started.elapsed().as_millis() as u64;
                    let gpu_seconds_override = streaming_backend.settle_allocated_gpu_seconds(
                        &sandbox_id_owned,
                        stream_gpu_generation,
                        &tracked_spec,
                        exec_ms,
                    );
                    let outcome = if client_disconnected && !saw_exit {
                        ReceiptOutcome::failure(FailureCode::InternalError, DiagnosticStep::Exec)
                    } else {
                        ReceiptOutcome::success()
                    };
                    let mut receipt = build_gateway_exec_receipt(
                        &catalog,
                        &provider_id_owned,
                        &sandbox_id_owned,
                        &tracked_spec,
                        exec_ms,
                        gpu_seconds_override,
                        outcome,
                        &effective_attr,
                    );
                    if let Some(ref s) = signer {
                        let _ = s.sign_receipt(&mut receipt);
                    }
                    let _ = sink.emit(&receipt).await;
                    if !client_disconnected {
                        let _ = tx.send(ExecSseFrame::Receipt(receipt)).await;
                    }
                }
            });

            let out_stream = stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|frame| (frame, rx))
            });
            return Ok(Box::pin(out_stream));
        }

        // Non-streaming provider fallback: execute via SandboxRouter (emitting receipt) and stream
        // stdout, stderr, exit, and receipt SSE events in order.
        let envelope = self.router.exec_with_auth(id, &req, ctx).await?;
        let mut frames = Vec::with_capacity(4);
        if !envelope.data.stdout.is_empty() {
            frames.push(ExecSseFrame::Stdout(ExecStreamChunkPayload::from_bytes(
                &envelope.data.stdout,
            )));
        }
        if !envelope.data.stderr.is_empty() {
            frames.push(ExecSseFrame::Stderr(ExecStreamChunkPayload::from_bytes(
                &envelope.data.stderr,
            )));
        }
        frames.push(ExecSseFrame::Exit(ExecStreamExitPayload {
            exit_code: envelope.data.exit_code,
        }));
        frames.push(ExecSseFrame::Receipt(envelope.receipt));
        Ok(Box::pin(stream::iter(frames)))
    }

    /// Writes binary-safe file bytes into sandbox `id` and returns `OutcomeEnvelope<FileWriteAck>`.
    pub async fn write_sandbox_file(
        &self,
        id: &str,
        req: FileWriteRequest,
    ) -> Result<OutcomeEnvelope<FileWriteAck>, HourglassError> {
        self.write_sandbox_file_with_auth(id, req, &RequestAuthContext::default())
            .await
    }

    /// Writes binary-safe file bytes into sandbox `id` under `ctx` with strict tenant isolation.
    pub async fn write_sandbox_file_with_auth(
        &self,
        id: &str,
        req: FileWriteRequest,
        ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<FileWriteAck>, HourglassError> {
        let path = req.path.clone();
        let bytes_written = req.contents.len();
        let outcome = self.router.write_file_with_auth(id, &req, ctx).await?;
        Ok(outcome.map(|()| FileWriteAck {
            path,
            bytes_written,
        }))
    }

    /// Reads binary-safe file bytes from `path` inside sandbox `id` and encodes them as base64.
    pub async fn read_sandbox_file(
        &self,
        id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadApiResponse>, HourglassError> {
        self.read_sandbox_file_with_auth(id, path, &RequestAuthContext::default())
            .await
    }

    /// Reads binary-safe file bytes from `path` inside sandbox `id` under `ctx`.
    pub async fn read_sandbox_file_with_auth(
        &self,
        id: &str,
        path: &str,
        ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<FileReadApiResponse>, HourglassError> {
        let outcome = self.router.read_file_with_auth(id, path, ctx).await?;
        Ok(outcome.map(|resp| {
            let size_bytes = resp.contents.len();
            let contents_b64 = BASE64_STANDARD.encode(&resp.contents);
            FileReadApiResponse {
                path: resp.path,
                contents_b64,
                size_bytes,
            }
        }))
    }

    /// Triggers graceful drain on a `Worker`-mode sandbox `id`.
    pub async fn drain_sandbox(
        &self,
        id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        self.drain_sandbox_with_auth(id, &RequestAuthContext::default())
            .await
    }

    /// Triggers graceful drain on a `Worker`-mode sandbox `id` under `ctx`.
    pub async fn drain_sandbox_with_auth(
        &self,
        id: &str,
        ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        if self.router.owner_provider_id(id).is_none() {
            if let Some(provider_id) = self.find_unregistered_cleanup_owner(id) {
                self.hydrate_cleanup_attribution(id);
                return self.router.drain_on_with_auth(&provider_id, id, ctx).await;
            }
        }
        self.router.drain_with_auth(id, ctx).await
    }

    /// Destroys sandbox `id` and removes it from active router tracking.
    pub async fn destroy_sandbox(
        &self,
        id: &str,
    ) -> Result<OutcomeEnvelope<DestroyAck>, HourglassError> {
        self.destroy_sandbox_with_auth(id, &RequestAuthContext::default())
            .await
    }

    /// Destroys sandbox `id` under `ctx` with strict tenant isolation.
    pub async fn destroy_sandbox_with_auth(
        &self,
        id: &str,
        ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<DestroyAck>, HourglassError> {
        let sandbox_id = id.to_string();
        let outcome = if self.router.owner_provider_id(id).is_none() {
            if let Some(provider_id) = self.find_unregistered_cleanup_owner(id) {
                self.hydrate_cleanup_attribution(id);
                self.router
                    .destroy_on_with_auth(&provider_id, id, ctx)
                    .await?
            } else {
                self.router.destroy_with_auth(id, ctx).await?
            }
        } else {
            self.router.destroy_with_auth(id, ctx).await?
        };
        Ok(outcome.map(|()| DestroyAck {
            sandbox_id,
            destroyed: true,
        }))
    }

    fn hydrate_cleanup_attribution(&self, id: &str) {
        if self.router.sandbox_attribution(id).is_some() {
            return;
        }
        let Some(ledger) = &self.ledger else {
            return;
        };
        if let Ok(Some((subject_id, correlation_id))) = ledger.latest_sandbox_attribution(id) {
            self.router.hydrate_sandbox_attribution(
                id,
                SandboxAttribution {
                    subject_id: Some(subject_id),
                    correlation_id,
                },
            );
        }
    }

    fn find_unregistered_cleanup_owner(&self, id: &str) -> Option<String> {
        self.router
            .providers()
            .iter()
            .find(|p| {
                p.current_gpu_runtime_state(id)
                    .is_some_and(|state| !state.destroyed)
                    || p.current_sandbox_resources(id).is_some()
            })
            .map(|p| p.provider_id().to_string())
    }

    /// Queries per-`(provider, mode, measurement_vantage)` benchmark summaries from the active
    /// [`LocalLedgerSink`] (returning `ledger_active = false` and an empty list on stateless sinks).
    pub fn query_stats(&self, filter: &ReceiptFilter) -> Result<StatsResponse, HourglassError> {
        match &self.ledger {
            Some(ledger) => {
                let summaries = ledger.summarize_by_provider(filter)?;
                Ok(StatsResponse {
                    sink: self.config.telemetry.sink,
                    ledger_active: true,
                    summaries,
                })
            }
            None => Ok(StatsResponse {
                sink: self.config.telemetry.sink,
                ledger_active: false,
                summaries: Vec::new(),
            }),
        }
    }

    /// Queries per-`(provider, mode, measurement_vantage)` benchmark summaries scoped strictly
    /// to `ctx.authenticated_subject` (or `subject_id IS NULL` when unattributed) so neither
    /// cross-tenant nor unscoped HTTP callers can read another tenant's metrics via `/v1/stats`.
    pub fn query_stats_with_auth(
        &self,
        filter: &ReceiptFilter,
        ctx: &RequestAuthContext,
    ) -> Result<StatsResponse, HourglassError> {
        let mut effective_filter = filter.clone();
        if let Some(ref subject) = ctx.authenticated_subject {
            if subject != subject.trim()
                || !hourglass_core::telemetry::is_safe_receipt_identifier(subject, true)
            {
                return Err(HourglassError::config(
                    hourglass_core::ConfigErrorKind::InvalidReceiptIdentifier,
                ));
            }
            effective_filter.subject_id = Some(subject.clone());
            effective_filter.unscoped_only = false;
        } else {
            effective_filter.subject_id = None;
            effective_filter.unscoped_only = true;
        }
        self.query_stats(&effective_filter)
    }

    /// Enforces `allow_byok == false` and rejects per-request BYOK headers on any `/v1/*` route.
    pub async fn ensure_no_byok(
        &self,
        ctx: &RequestAuthContext,
        sandbox_id: Option<&str>,
        operation: SandboxOperation,
    ) -> Result<(), HourglassError> {
        if self.config.allow_byok || ctx.has_byok_override {
            return Err(self
                .emit_byok_rejection(
                    sandbox_id,
                    WorkloadMode::Command,
                    operation,
                    &ResourceSpec::default(),
                    ctx,
                )
                .await);
        }
        Ok(())
    }

    /// Records and returns a scrubbed `AuthFailed` error when gateway Bearer authentication fails.
    pub async fn record_gateway_auth_failure(&self) -> HourglassError {
        let err = HourglassError::provider(
            GATEWAY_PROVIDER_ID,
            FailureCode::AuthFailed,
            DiagnosticStep::Auth,
        );
        let mut receipt = self.build_gateway_failure_receipt(
            None,
            GATEWAY_PROVIDER_ID,
            WorkloadMode::Command,
            SandboxOperation::RouteGate,
            &ResourceSpec::default(),
            err.to_receipt_outcome(),
            &SandboxAttribution::default(),
        );
        let _ = self.router.sign_receipt(&mut receipt);
        let _ = self.sink.emit(&receipt).await;
        err.with_receipt(receipt)
    }

    async fn emit_byok_rejection(
        &self,
        sandbox_id: Option<&str>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
        ctx: &RequestAuthContext,
    ) -> HourglassError {
        let err = HourglassError::config(ConfigErrorKind::ByokUnsupportedInV0_1);
        let attr = SandboxAttribution {
            subject_id: ctx
                .authenticated_subject
                .as_deref()
                .filter(|v| hourglass_core::telemetry::is_safe_receipt_identifier(v, true))
                .map(str::to_string),
            correlation_id: ctx
                .correlation_id
                .as_deref()
                .filter(|v| hourglass_core::telemetry::is_safe_receipt_identifier(v, true))
                .map(str::to_string),
        };
        let mut receipt = self.build_gateway_failure_receipt(
            sandbox_id,
            GATEWAY_PROVIDER_ID,
            mode,
            operation,
            resources_spec,
            err.to_receipt_outcome(),
            &attr,
        );
        let _ = self.router.sign_receipt(&mut receipt);
        let _ = self.sink.emit(&receipt).await;
        err.with_receipt(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    async fn emit_stream_failure_receipt(
        &self,
        err: HourglassError,
        sandbox_id: &str,
        provider_id: &str,
        expected_generation: Option<u64>,
        spec: &ResourceSpec,
        elapsed_exec_ms: u64,
        attribution: &SandboxAttribution,
    ) -> HourglassError {
        // When `err` does not already carry an adapter-settled GPU receipt (e.g. a custom test
        // backend returning a bare error after `elapsed_exec_ms > 0`), settle via the backend if
        // metered; otherwise preserve the adapter's attached `gpu_seconds`.
        let gpu_seconds_override = match err.receipt() {
            Some(ex) if ex.timings.exec_ms.is_some() || elapsed_exec_ms == 0 => {
                ex.resources.gpu_seconds
            }
            _ if elapsed_exec_ms > 0 => self.streaming_backends.get(provider_id).and_then(|b| {
                b.settle_allocated_gpu_seconds(
                    sandbox_id,
                    expected_generation,
                    spec,
                    elapsed_exec_ms,
                )
            }),
            _ => None,
        };
        let mut receipt = enrich_gateway_stream_error_receipt(
            err.receipt(),
            &self.catalog,
            provider_id,
            sandbox_id,
            spec,
            elapsed_exec_ms,
            gpu_seconds_override,
            err.to_receipt_outcome(),
            attribution,
        );
        let _ = self.router.sign_receipt(&mut receipt);
        let _ = self.sink.emit(&receipt).await;
        err.with_receipt(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_gateway_failure_receipt(
        &self,
        sandbox_id: Option<&str>,
        provider_id: &str,
        mode: WorkloadMode,
        operation: SandboxOperation,
        spec: &ResourceSpec,
        outcome: ReceiptOutcome,
        attribution: &SandboxAttribution,
    ) -> Receipt {
        let safe_sandbox_id = sandbox_id
            .filter(|id| hourglass_core::telemetry::is_safe_receipt_identifier(id, true))
            .map(str::to_string);
        let (gpu_model, gpu_count, gpu_seconds) = match &spec.gpu {
            Some(gpu) if gpu.is_valid() => (
                gpu.model
                    .as_deref()
                    .map(hourglass_core::canonicalize_gpu_model),
                Some(gpu.count),
                Some(0.0),
            ),
            _ => (None, None, None),
        };
        let resources = ReceiptResources {
            vcpu: if spec.vcpu.is_finite() && spec.vcpu > 0.0 {
                spec.vcpu
            } else {
                1.0
            },
            memory_mb: if spec.memory_mb > 0 {
                spec.memory_mb
            } else {
                512
            },
            vcpu_seconds: 0.0,
            memory_gb_seconds: 0.0,
            disk_gb_seconds: None,
            peak_memory_mb: None,
            gpu_model,
            gpu_count,
            gpu_seconds,
        };
        let billing_model = self
            .catalog
            .providers
            .get(provider_id)
            .map(|c| c.billing_model)
            .unwrap_or(BillingModel::Local);
        let mut receipt = Receipt::new(
            safe_sandbox_id,
            provider_id,
            mode,
            operation,
            false,
            ReceiptTimings::default(),
            resources,
            ReceiptCost {
                billing_model,
                pricing_catalog_version: self.catalog.pricing_catalog_version.clone(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            outcome,
        );
        receipt.subject_id = attribution.subject_id.clone();
        receipt.correlation_id = attribution.correlation_id.clone();
        receipt
    }
}

#[allow(clippy::too_many_arguments)]
fn enrich_gateway_stream_error_receipt(
    existing: Option<&Receipt>,
    catalog: &PricingCatalog,
    provider_id: &str,
    sandbox_id: &str,
    tracked_spec: &ResourceSpec,
    elapsed_exec_ms: u64,
    gpu_seconds_override: Option<f64>,
    outcome: ReceiptOutcome,
    attribution: &SandboxAttribution,
) -> Receipt {
    let Some(ex) = existing else {
        return build_gateway_exec_receipt(
            catalog,
            provider_id,
            sandbox_id,
            tracked_spec,
            elapsed_exec_ms,
            gpu_seconds_override,
            outcome,
            attribution,
        );
    };

    let timing_exec_ms = ex.timings.exec_ms.unwrap_or(elapsed_exec_ms);

    // When the adapter already attached `timings.exec_ms` (e.g. Modal pre-header 502 on an
    // already-stopped sandbox where `vcpu_seconds == 0.0` while `exec_ms > 0`), preserve the
    // adapter's metered compute duration rather than re-inflating CPU/memory from request latency.
    let mut resources = if ex.timings.exec_ms.is_some() {
        let adapter_active_secs = if ex.resources.vcpu.is_finite() && ex.resources.vcpu > 0.0 {
            (ex.resources.vcpu_seconds / ex.resources.vcpu).max(0.0)
        } else {
            0.0
        };
        let memory_gb = (tracked_spec.memory_mb as f64) / 1024.0;
        let disk_gb_seconds = tracked_spec
            .disk_mb
            .map(|mb| ((mb as f64) / 1024.0) * adapter_active_secs)
            .or(ex.resources.disk_gb_seconds);
        let (gpu_model, gpu_count, default_gpu_secs) = match &tracked_spec.gpu {
            Some(gpu) if gpu.is_valid() => (
                gpu.model
                    .as_deref()
                    .map(hourglass_core::canonicalize_gpu_model),
                Some(gpu.count),
                Some((gpu.count as f64) * adapter_active_secs),
            ),
            _ => (
                ex.resources.gpu_model.clone(),
                ex.resources.gpu_count,
                ex.resources.gpu_seconds,
            ),
        };
        ReceiptResources {
            vcpu: tracked_spec.vcpu,
            memory_mb: tracked_spec.memory_mb,
            vcpu_seconds: tracked_spec.vcpu * adapter_active_secs,
            memory_gb_seconds: memory_gb * adapter_active_secs,
            disk_gb_seconds,
            peak_memory_mb: ex.resources.peak_memory_mb,
            gpu_model,
            gpu_count,
            gpu_seconds: gpu_seconds_override
                .or(ex.resources.gpu_seconds)
                .or(default_gpu_secs),
        }
    } else {
        let mut r = ReceiptResources::from_spec_and_duration_ms(tracked_spec, timing_exec_ms)
            .with_peak_memory_mb(ex.resources.peak_memory_mb);
        if let Some(gpu_secs) = gpu_seconds_override {
            if r.gpu_count.is_some() {
                r.gpu_seconds = Some(gpu_secs);
            }
        }
        r
    };
    if resources.gpu_count.is_none() {
        resources.gpu_seconds = None;
    }

    let provider_reported_cost_usd = ex
        .cost
        .provider_reported_cost_usd
        .filter(|v| v.is_finite() && *v >= 0.0);
    let cost = catalog
        .build_receipt_cost(provider_id, &resources, provider_reported_cost_usd)
        .unwrap_or(ReceiptCost {
            billing_model: BillingModel::Local,
            pricing_catalog_version: catalog.pricing_catalog_version.clone(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd,
        });
    let safe_sandbox_id = hourglass_core::telemetry::is_safe_receipt_identifier(sandbox_id, true)
        .then(|| sandbox_id.to_string());
    let safe_provider = if hourglass_core::telemetry::is_safe_receipt_identifier(provider_id, false)
    {
        provider_id
    } else {
        GATEWAY_PROVIDER_ID
    };
    let mut rcpt = Receipt::new(
        safe_sandbox_id,
        safe_provider,
        WorkloadMode::Command,
        SandboxOperation::Exec,
        false,
        ReceiptTimings {
            exec_ms: Some(timing_exec_ms),
            ..ReceiptTimings::default()
        },
        resources,
        cost,
        outcome,
    );
    if hourglass_core::telemetry::is_safe_receipt_identifier(&ex.receipt_id, true) {
        rcpt.receipt_id = ex.receipt_id.clone();
    }
    rcpt.subject_id = attribution.subject_id.clone();
    rcpt.correlation_id = attribution.correlation_id.clone();
    rcpt
}

#[allow(clippy::too_many_arguments)]
fn build_gateway_exec_receipt(
    catalog: &PricingCatalog,
    provider_id: &str,
    sandbox_id: &str,
    spec: &ResourceSpec,
    exec_ms: u64,
    gpu_seconds_override: Option<f64>,
    outcome: ReceiptOutcome,
    attribution: &SandboxAttribution,
) -> Receipt {
    let mut resources = ReceiptResources::from_spec_and_duration_ms(spec, exec_ms);
    if let Some(gpu_secs) = gpu_seconds_override {
        if resources.gpu_count.is_some() {
            resources.gpu_seconds = Some(gpu_secs);
        }
    }
    let cost = catalog
        .build_receipt_cost(provider_id, &resources, None)
        .unwrap_or(ReceiptCost {
            billing_model: BillingModel::Local,
            pricing_catalog_version: catalog.pricing_catalog_version.clone(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        });
    let safe_sandbox_id = hourglass_core::telemetry::is_safe_receipt_identifier(sandbox_id, true)
        .then(|| sandbox_id.to_string());
    let safe_provider = if hourglass_core::telemetry::is_safe_receipt_identifier(provider_id, false)
    {
        provider_id
    } else {
        GATEWAY_PROVIDER_ID
    };
    let mut receipt = Receipt::new(
        safe_sandbox_id,
        safe_provider,
        WorkloadMode::Command,
        SandboxOperation::Exec,
        false,
        ReceiptTimings {
            exec_ms: Some(exec_ms),
            ..ReceiptTimings::default()
        },
        resources,
        cost,
        outcome,
    );
    receipt.subject_id = attribution.subject_id.clone();
    receipt.correlation_id = attribution.correlation_id.clone();
    receipt
}
