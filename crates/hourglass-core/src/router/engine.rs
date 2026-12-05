//! High-level `SandboxRouter` orchestrator enforcing the Capability Gate, executing routing
//! strategies and retryable failover, tracking sandbox ownership, and emitting scrubbed receipts.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use crate::config::{PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::router::filter_eligible_providers;
use crate::router::strategies::strategy_from_spec;
use crate::telemetry::NoopReceiptSink;
use crate::traits::{GpuRuntimeStateSnapshot, ReceiptSink, SandboxProvider};
use crate::types::{
    canonicalize_gpu_model, is_safe_gpu_model_id, resolve_requested_gpu, BillingModel,
    CapabilityDescriptor, CreateSandboxRequest, ExecOutput, ExecRequest, FileReadResponse,
    FileWriteRequest, GpuSpec, OutcomeEnvelope, Receipt, ReceiptCost, ReceiptOutcome,
    ReceiptResources, ReceiptTimings, ResourceSpec, RoutingStrategySpec, SandboxHandle,
    SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

const ROUTER_GATE_PROVIDER_ID: &str = "router";

#[derive(Debug, Clone)]
struct ActiveSandboxEntry {
    provider_id: String,
    mode: WorkloadMode,
    resources: ResourceSpec,
    adapter_tracks_resources: bool,
}

/// Builder for configuring and constructing a [`SandboxRouter`].
pub struct SandboxRouterBuilder {
    providers: Vec<Arc<dyn SandboxProvider>>,
    sink: Option<Arc<dyn ReceiptSink>>,
    pricing_catalog: Option<PricingCatalog>,
    use_builtin_catalog: bool,
    default_strategy: RoutingStrategySpec,
}

impl Default for SandboxRouterBuilder {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            sink: None,
            pricing_catalog: None,
            use_builtin_catalog: true,
            default_strategy: RoutingStrategySpec::default(),
        }
    }
}

impl fmt::Debug for SandboxRouterBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let provider_ids: Vec<&str> = self.providers.iter().map(|p| p.provider_id()).collect();
        f.debug_struct("SandboxRouterBuilder")
            .field("providers", &provider_ids)
            .field("has_sink", &self.sink.is_some())
            .field("has_pricing_catalog", &self.pricing_catalog.is_some())
            .field("default_strategy", &self.default_strategy)
            .finish()
    }
}

impl SandboxRouterBuilder {
    /// Registers a single [`SandboxProvider`] backend.
    pub fn provider(mut self, provider: Arc<dyn SandboxProvider>) -> Self {
        self.providers.push(provider);
        self
    }

    /// Registers multiple [`SandboxProvider`] backends in iteration order.
    pub fn providers<I>(mut self, providers: I) -> Self
    where
        I: IntoIterator<Item = Arc<dyn SandboxProvider>>,
    {
        self.providers.extend(providers);
        self
    }

    /// Configures the [`ReceiptSink`] receiving all operation receipts.
    pub fn receipt_sink(mut self, sink: Arc<dyn ReceiptSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Configures an explicit [`PricingCatalog`] for `catalog_estimated_cost_usd` enrichment.
    pub fn pricing_catalog(mut self, catalog: PricingCatalog) -> Self {
        self.pricing_catalog = Some(catalog);
        self.use_builtin_catalog = false;
        self
    }

    /// Disables automatic loading of the embedded `providers.toml` [`PricingCatalog`].
    pub fn without_pricing_catalog(mut self) -> Self {
        self.pricing_catalog = None;
        self.use_builtin_catalog = false;
        self
    }

    /// Sets the default [`RoutingStrategySpec`] used when requests omit an override.
    pub fn default_strategy(mut self, strategy: RoutingStrategySpec) -> Self {
        self.default_strategy = strategy;
        self
    }

    /// Finalizes and builds the [`SandboxRouter`].
    pub fn build(self) -> SandboxRouter {
        let sink = self.sink.unwrap_or_else(|| Arc::new(NoopReceiptSink));
        let catalog = if let Some(explicit) = self.pricing_catalog {
            Some(explicit)
        } else if self.use_builtin_catalog {
            PricingCatalog::builtin().ok()
        } else {
            None
        };
        SandboxRouter::new(self.providers, sink, catalog, self.default_strategy)
    }
}

/// Capability-gated multi-provider sandbox router and lifecycle orchestrator.
///
/// Enforces the two-stage routing invariant (`filter_eligible_providers` -> `RoutingStrategy`),
/// executes retryable failover for `FallbackChain`, tracks active `sandbox_id -> provider_id`
/// ownership, enriches catalog cost estimates, and emits scrubbed [`Receipt`]s for every operation.
pub struct SandboxRouter {
    providers: Vec<Arc<dyn SandboxProvider>>,
    providers_by_id: HashMap<String, Arc<dyn SandboxProvider>>,
    sink: Arc<dyn ReceiptSink>,
    pricing_catalog: Option<PricingCatalog>,
    default_strategy: RoutingStrategySpec,
    sandbox_owners: RwLock<HashMap<String, String>>,
    sandbox_metadata: RwLock<HashMap<String, ActiveSandboxEntry>>,
}

impl fmt::Debug for SandboxRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let provider_ids: Vec<&str> = self.providers.iter().map(|p| p.provider_id()).collect();
        let active_count = self
            .sandbox_owners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        f.debug_struct("SandboxRouter")
            .field("providers", &provider_ids)
            .field("default_strategy", &self.default_strategy)
            .field(
                "pricing_catalog_version",
                &self
                    .pricing_catalog
                    .as_ref()
                    .map(|c| c.pricing_catalog_version.as_str()),
            )
            .field("active_sandboxes", &active_count)
            .finish()
    }
}

impl SandboxRouter {
    /// Creates a new [`SandboxRouter`] with explicit providers, telemetry sink, optional pricing
    /// catalog, and default routing strategy.
    pub fn new(
        providers: Vec<Arc<dyn SandboxProvider>>,
        sink: Arc<dyn ReceiptSink>,
        pricing_catalog: Option<PricingCatalog>,
        default_strategy: RoutingStrategySpec,
    ) -> Self {
        let mut deduped = Vec::with_capacity(providers.len());
        let mut by_id = HashMap::with_capacity(providers.len());
        for provider in providers {
            provider.attach_background_receipt_sink(Arc::clone(&sink));
            let id = provider.provider_id().to_string();
            if let Some(existing_idx) = deduped
                .iter()
                .position(|existing: &Arc<dyn SandboxProvider>| existing.provider_id() == id)
            {
                deduped[existing_idx] = Arc::clone(&provider);
            } else {
                deduped.push(Arc::clone(&provider));
            }
            by_id.insert(id, provider);
        }

        Self {
            providers: deduped,
            providers_by_id: by_id,
            sink,
            pricing_catalog,
            default_strategy,
            sandbox_owners: RwLock::new(HashMap::new()),
            sandbox_metadata: RwLock::new(HashMap::new()),
        }
    }

    /// Creates a [`SandboxRouter`] using [`NoopReceiptSink`], the builtin `providers.toml`
    /// [`PricingCatalog`], and [`RoutingStrategySpec::default`].
    pub fn with_defaults(providers: Vec<Arc<dyn SandboxProvider>>) -> Self {
        Self::builder().providers(providers).build()
    }

    /// Starts a fluent [`SandboxRouterBuilder`].
    pub fn builder() -> SandboxRouterBuilder {
        SandboxRouterBuilder::default()
    }

    /// Returns all registered provider backends in registration order.
    pub fn providers(&self) -> &[Arc<dyn SandboxProvider>] {
        &self.providers
    }

    /// Looks up a registered provider backend by `provider_id`.
    pub fn provider(&self, provider_id: &str) -> Option<&Arc<dyn SandboxProvider>> {
        self.providers_by_id.get(provider_id)
    }

    /// Returns capability descriptors for all registered providers.
    pub fn capability_descriptors(&self) -> Vec<CapabilityDescriptor> {
        self.providers
            .iter()
            .map(|p| p.capabilities().clone())
            .collect()
    }

    /// Runs the Capability Gate against registered providers for `req`.
    pub fn eligible_providers(&self, req: &CreateSandboxRequest) -> Vec<&dyn SandboxProvider> {
        let refs: Vec<&dyn SandboxProvider> = self.providers.iter().map(Arc::as_ref).collect();
        filter_eligible_providers(&refs, req)
    }

    /// Borrows the router's default [`RoutingStrategySpec`].
    pub fn default_strategy(&self) -> &RoutingStrategySpec {
        &self.default_strategy
    }

    /// Borrows the configured [`PricingCatalog`], if any.
    pub fn pricing_catalog(&self) -> Option<&PricingCatalog> {
        self.pricing_catalog.as_ref()
    }

    /// Borrows the configured [`ReceiptSink`].
    pub fn receipt_sink(&self) -> &Arc<dyn ReceiptSink> {
        &self.sink
    }

    /// Returns the `provider_id` owning `sandbox_id`, if currently active.
    pub fn owner_provider_id(&self, sandbox_id: &str) -> Option<String> {
        self.sandbox_owners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    /// Returns a snapshot of the active `sandbox_id -> provider_id` ownership map.
    pub fn active_sandboxes(&self) -> HashMap<String, String> {
        self.sandbox_owners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Returns the tracked [`ResourceSpec`] for `sandbox_id` if currently active in the router.
    pub fn sandbox_resources(&self, sandbox_id: &str) -> Option<ResourceSpec> {
        self.sandbox_metadata
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .map(|entry| entry.resources.clone())
    }

    /// Explicitly registers or re-attaches a `(sandbox_id, provider_id)` binding in the router's
    /// ownership table (e.g. for stateless CLI or gateway recovery).
    pub fn register_sandbox(
        &self,
        sandbox_id: impl Into<String>,
        provider_id: impl Into<String>,
        mode: WorkloadMode,
    ) {
        let sandbox_id = sandbox_id.into();
        let provider_id = provider_id.into();
        self.record_sandbox_owner_internal(
            &sandbox_id,
            &provider_id,
            mode,
            ResourceSpec::default(),
            true,
        );
    }

    /// Explicitly registers or re-attaches a `(sandbox_id, provider_id, mode, resources)` binding
    /// in the router's ownership table (and seeds the owning adapter) so stateless cross-process
    /// operations preserve GPU and CPU/memory specs.
    pub fn register_sandbox_with_resources(
        &self,
        sandbox_id: impl Into<String>,
        provider_id: impl Into<String>,
        mode: WorkloadMode,
        resources: ResourceSpec,
    ) {
        let sandbox_id = sandbox_id.into();
        let provider_id = provider_id.into();
        let adapter_tracks = self
            .providers_by_id
            .get(&provider_id)
            .is_some_and(|provider| provider.seed_known_sandbox(&sandbox_id, mode, &resources));
        self.record_sandbox_owner_internal(
            &sandbox_id,
            &provider_id,
            mode,
            resources,
            adapter_tracks,
        );
    }

    /// Seeds persisted allocated-GPU runtime accounting state onto the provider owning `sandbox_id`.
    pub fn seed_sandbox_gpu_runtime_state(&self, sandbox_id: &str, state: GpuRuntimeStateSnapshot) {
        if let Some(provider_id) = self.owner_provider_id(sandbox_id) {
            if let Some(provider) = self.providers_by_id.get(&provider_id) {
                provider.seed_gpu_runtime_state(sandbox_id, state);
            }
        }
    }

    /// Reads the current allocated-GPU runtime accounting snapshot from the provider owning `sandbox_id`.
    pub fn sandbox_gpu_runtime_state(&self, sandbox_id: &str) -> Option<GpuRuntimeStateSnapshot> {
        let provider_id = self.owner_provider_id(sandbox_id)?;
        let provider = self.providers_by_id.get(&provider_id)?;
        provider.current_gpu_runtime_state(sandbox_id)
    }

    /// Provisions a sandbox through the two-stage Capability Gate + `RoutingStrategy` pipeline.
    ///
    /// Precedence for routing strategy selection:
    /// 1. `strategy_override` argument
    /// 2. `req.strategy` field
    /// 3. `self.default_strategy`
    pub async fn create(
        &self,
        req: &CreateSandboxRequest,
        strategy_override: Option<&RoutingStrategySpec>,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        self.provision_internal(req, strategy_override, false).await
    }

    /// Provisions a `Worker`-mode sandbox (`WorkloadMode::Worker`) through the Capability Gate +
    /// `RoutingStrategy` pipeline.
    pub async fn spawn_worker(
        &self,
        req: &CreateSandboxRequest,
        strategy_override: Option<&RoutingStrategySpec>,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let mut worker_req = req.clone();
        worker_req.mode = WorkloadMode::Worker;
        self.provision_internal(&worker_req, strategy_override, true)
            .await
    }

    /// Executes an imperative command on the provider owning `sandbox_id`.
    pub async fn exec(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let entry = match self.lookup_active_sandbox(sandbox_id) {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        WorkloadMode::Command,
                        SandboxOperation::Exec,
                        &ResourceSpec::default(),
                        false,
                    )
                    .await);
            }
        };
        self.exec_with_entry(&entry.provider_id, sandbox_id, req, &entry)
            .await
    }

    /// Executes an imperative command using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn exec_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let entry = self.entry_or_default(provider_id, sandbox_id, WorkloadMode::Command);
        self.exec_with_entry(provider_id, sandbox_id, req, &entry)
            .await
    }

    /// Writes binary-safe file contents inside the sandbox identified by `sandbox_id`.
    pub async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let entry = match self.lookup_active_sandbox(sandbox_id) {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        WorkloadMode::Command,
                        SandboxOperation::WriteFile,
                        &ResourceSpec::default(),
                        false,
                    )
                    .await);
            }
        };
        self.write_file_with_entry(&entry.provider_id, sandbox_id, req, &entry)
            .await
    }

    /// Writes binary-safe file contents using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn write_file_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let entry = self.entry_or_default(provider_id, sandbox_id, WorkloadMode::Command);
        self.write_file_with_entry(provider_id, sandbox_id, req, &entry)
            .await
    }

    /// Reads binary-safe file contents from inside the sandbox identified by `sandbox_id`.
    pub async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let entry = match self.lookup_active_sandbox(sandbox_id) {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        WorkloadMode::Command,
                        SandboxOperation::ReadFile,
                        &ResourceSpec::default(),
                        false,
                    )
                    .await);
            }
        };
        self.read_file_with_entry(&entry.provider_id, sandbox_id, path, &entry)
            .await
    }

    /// Reads binary-safe file contents using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn read_file_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let entry = self.entry_or_default(provider_id, sandbox_id, WorkloadMode::Command);
        self.read_file_with_entry(provider_id, sandbox_id, path, &entry)
            .await
    }

    /// Queries lifecycle status of `sandbox_id` on its owning provider.
    pub async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let entry = match self.lookup_active_sandbox(sandbox_id) {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        WorkloadMode::Command,
                        SandboxOperation::Status,
                        &ResourceSpec::default(),
                        false,
                    )
                    .await);
            }
        };
        self.status_with_entry(&entry.provider_id, sandbox_id, &entry)
            .await
    }

    /// Queries lifecycle status using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn status_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let entry = self.entry_or_default(provider_id, sandbox_id, WorkloadMode::Command);
        self.status_with_entry(provider_id, sandbox_id, &entry)
            .await
    }

    /// Initiates graceful `Worker` drain on the provider owning `sandbox_id`.
    pub async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let entry = match self.lookup_active_sandbox(sandbox_id) {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        WorkloadMode::Worker,
                        SandboxOperation::Drain,
                        &ResourceSpec::default(),
                        false,
                    )
                    .await);
            }
        };
        self.drain_with_entry(&entry.provider_id, sandbox_id, &entry)
            .await
    }

    /// Initiates graceful `Worker` drain using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn drain_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let entry = self.entry_or_default(provider_id, sandbox_id, WorkloadMode::Worker);
        self.drain_with_entry(provider_id, sandbox_id, &entry).await
    }

    /// Destroys `sandbox_id` on its owning provider and removes it from the active registry.
    pub async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let entry = match self.lookup_active_sandbox(sandbox_id) {
            Ok(entry) => entry,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        WorkloadMode::Command,
                        SandboxOperation::Destroy,
                        &ResourceSpec::default(),
                        false,
                    )
                    .await);
            }
        };
        self.destroy_with_entry(&entry.provider_id, sandbox_id, &entry)
            .await
    }

    /// Destroys a sandbox using an explicit `(provider_id, sandbox_id)` pair and cleans up any
    /// active registry entry for `sandbox_id`.
    pub async fn destroy_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let entry = self.entry_or_default(provider_id, sandbox_id, WorkloadMode::Command);
        self.destroy_with_entry(provider_id, sandbox_id, &entry)
            .await
    }

    async fn provision_internal(
        &self,
        req: &CreateSandboxRequest,
        strategy_override: Option<&RoutingStrategySpec>,
        use_spawn_worker_method: bool,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let provider_refs: Vec<&dyn SandboxProvider> =
            self.providers.iter().map(Arc::as_ref).collect();

        let mut effective_req_resources = req.resources.clone();
        if let Ok(Some(gpu)) = resolve_requested_gpu(req) {
            effective_req_resources.gpu = Some(gpu);
        }

        // Stage 1: Capability Gate security boundary.
        let eligible = filter_eligible_providers(&provider_refs, req);
        if eligible.is_empty() {
            let err = HourglassError::routing(
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self
                .emit_and_attach_failure(
                    err,
                    None,
                    ROUTER_GATE_PROVIDER_ID,
                    req.mode,
                    SandboxOperation::RouteGate,
                    &effective_req_resources,
                    false,
                )
                .await);
        }

        // Stage 2: Post-gate RoutingStrategy candidate selection.
        let effective_spec = strategy_override
            .or(req.strategy.as_ref())
            .unwrap_or(&self.default_strategy);

        let strategy = match strategy_from_spec(effective_spec) {
            Ok(strategy) => strategy,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        None,
                        ROUTER_GATE_PROVIDER_ID,
                        req.mode,
                        SandboxOperation::RouteGate,
                        &effective_req_resources,
                        false,
                    )
                    .await);
            }
        };

        let candidates = match strategy.select_candidates(&eligible, req) {
            Ok(candidates) if !candidates.is_empty() => candidates,
            Ok(_) => {
                let err = HourglassError::routing(
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::RouteSelect,
                );
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        None,
                        ROUTER_GATE_PROVIDER_ID,
                        req.mode,
                        SandboxOperation::RouteGate,
                        &effective_req_resources,
                        false,
                    )
                    .await);
            }
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        None,
                        ROUTER_GATE_PROVIDER_ID,
                        req.mode,
                        SandboxOperation::RouteGate,
                        &effective_req_resources,
                        false,
                    )
                    .await);
            }
        };

        let allow_failover = matches!(effective_spec, RoutingStrategySpec::FallbackChain { .. });
        let attempt_slice = if allow_failover {
            candidates.as_slice()
        } else {
            &candidates[..1]
        };

        let op = if use_spawn_worker_method || req.mode == WorkloadMode::Worker {
            SandboxOperation::SpawnWorker
        } else {
            SandboxOperation::Create
        };

        let mut last_error: Option<HourglassError> = None;

        // Stage 3 & 4: Execute candidate attempts, emitting scrubbed receipts for every failed
        // attempt and enriching + emitting the winning receipt on success.
        for candidate in attempt_slice {
            let candidate_id = candidate.provider_id();
            let attempt_result = if use_spawn_worker_method || req.mode == WorkloadMode::Worker {
                candidate.spawn_worker(req).await
            } else {
                candidate.create(req).await
            };

            match attempt_result {
                Ok(mut envelope) => {
                    envelope.data.provider_id = candidate_id.to_string();
                    let mut tracked_resources = effective_req_resources.clone();
                    if envelope.receipt.resources.vcpu.is_finite()
                        && envelope.receipt.resources.vcpu > 0.0
                    {
                        tracked_resources.vcpu = envelope.receipt.resources.vcpu;
                    }
                    if envelope.receipt.resources.memory_mb > 0 {
                        tracked_resources.memory_mb = envelope.receipt.resources.memory_mb;
                    }
                    if let Some(gpu_count) = envelope.receipt.resources.gpu_count.filter(|&c| c > 0)
                    {
                        tracked_resources.gpu = Some(GpuSpec {
                            model: envelope
                                .receipt
                                .resources
                                .gpu_model
                                .as_deref()
                                .map(str::trim)
                                .filter(|m| is_safe_gpu_model_id(m))
                                .map(canonicalize_gpu_model),
                            count: gpu_count,
                            min_vram_gb: tracked_resources.gpu.as_ref().and_then(|g| g.min_vram_gb),
                        });
                    }
                    self.record_sandbox_owner(
                        &envelope.data.sandbox_id,
                        candidate_id,
                        envelope.data.mode,
                        tracked_resources,
                    );
                    envelope.receipt = self.prepare_success_receipt(
                        envelope.receipt,
                        Some(&envelope.data.sandbox_id),
                        candidate_id,
                        envelope.data.mode,
                        None,
                    );
                    self.sink.emit(&envelope.receipt).await?;
                    return Ok(envelope);
                }
                Err(err) => {
                    let retryable = err.failure_code().is_retryable();
                    let enriched_err = self
                        .emit_and_attach_failure(
                            err,
                            None,
                            candidate_id,
                            req.mode,
                            op,
                            &effective_req_resources,
                            false,
                        )
                        .await;

                    if !allow_failover || !retryable {
                        return Err(enriched_err);
                    }
                    last_error = Some(enriched_err);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            HourglassError::routing(
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::RouteSelect,
            )
        }))
    }

    async fn exec_with_entry(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        req: &ExecRequest,
        entry: &ActiveSandboxEntry,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let provider = match self.require_provider(provider_id) {
            Ok(p) => p,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        entry.mode,
                        SandboxOperation::Exec,
                        &entry.resources,
                        !entry.adapter_tracks_resources,
                    )
                    .await);
            }
        };

        match provider.exec(sandbox_id, req).await {
            Ok(mut envelope) => {
                let synced =
                    self.sync_tracked_sandbox_resources(provider.as_ref(), sandbox_id, None);
                let fallback_spec = (!entry.adapter_tracks_resources && synced.is_none())
                    .then_some(&entry.resources);
                envelope.receipt = self.prepare_success_receipt(
                    envelope.receipt,
                    Some(sandbox_id),
                    provider.provider_id(),
                    WorkloadMode::Command,
                    fallback_spec,
                );
                self.sink.emit(&envelope.receipt).await?;
                Ok(envelope)
            }
            Err(err) => {
                let synced =
                    self.sync_tracked_sandbox_resources(provider.as_ref(), sandbox_id, None);
                let effective_spec = synced.as_ref().unwrap_or(&entry.resources);
                let allow_gpu_backfill = !entry.adapter_tracks_resources && synced.is_none();
                Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        provider.provider_id(),
                        entry.mode,
                        SandboxOperation::Exec,
                        effective_spec,
                        allow_gpu_backfill,
                    )
                    .await)
            }
        }
    }

    async fn write_file_with_entry(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        req: &FileWriteRequest,
        entry: &ActiveSandboxEntry,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let provider = match self.require_provider(provider_id) {
            Ok(p) => p,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        entry.mode,
                        SandboxOperation::WriteFile,
                        &entry.resources,
                        !entry.adapter_tracks_resources,
                    )
                    .await);
            }
        };

        match provider.write_file(sandbox_id, req).await {
            Ok(mut envelope) => {
                let synced =
                    self.sync_tracked_sandbox_resources(provider.as_ref(), sandbox_id, None);
                let fallback_spec = (!entry.adapter_tracks_resources && synced.is_none())
                    .then_some(&entry.resources);
                envelope.receipt = self.prepare_success_receipt(
                    envelope.receipt,
                    Some(sandbox_id),
                    provider.provider_id(),
                    WorkloadMode::Command,
                    fallback_spec,
                );
                self.sink.emit(&envelope.receipt).await?;
                Ok(envelope)
            }
            Err(err) => {
                let synced =
                    self.sync_tracked_sandbox_resources(provider.as_ref(), sandbox_id, None);
                let effective_spec = synced.as_ref().unwrap_or(&entry.resources);
                let allow_gpu_backfill = !entry.adapter_tracks_resources && synced.is_none();
                Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        provider.provider_id(),
                        entry.mode,
                        SandboxOperation::WriteFile,
                        effective_spec,
                        allow_gpu_backfill,
                    )
                    .await)
            }
        }
    }

    async fn read_file_with_entry(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        path: &str,
        entry: &ActiveSandboxEntry,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let provider = match self.require_provider(provider_id) {
            Ok(p) => p,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        entry.mode,
                        SandboxOperation::ReadFile,
                        &entry.resources,
                        !entry.adapter_tracks_resources,
                    )
                    .await);
            }
        };

        match provider.read_file(sandbox_id, path).await {
            Ok(mut envelope) => {
                let synced =
                    self.sync_tracked_sandbox_resources(provider.as_ref(), sandbox_id, None);
                let fallback_spec = (!entry.adapter_tracks_resources && synced.is_none())
                    .then_some(&entry.resources);
                envelope.receipt = self.prepare_success_receipt(
                    envelope.receipt,
                    Some(sandbox_id),
                    provider.provider_id(),
                    WorkloadMode::Command,
                    fallback_spec,
                );
                self.sink.emit(&envelope.receipt).await?;
                Ok(envelope)
            }
            Err(err) => {
                let synced =
                    self.sync_tracked_sandbox_resources(provider.as_ref(), sandbox_id, None);
                let effective_spec = synced.as_ref().unwrap_or(&entry.resources);
                let allow_gpu_backfill = !entry.adapter_tracks_resources && synced.is_none();
                Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        provider.provider_id(),
                        entry.mode,
                        SandboxOperation::ReadFile,
                        effective_spec,
                        allow_gpu_backfill,
                    )
                    .await)
            }
        }
    }

    async fn status_with_entry(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        entry: &ActiveSandboxEntry,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let provider = match self.require_provider(provider_id) {
            Ok(p) => p,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        entry.mode,
                        SandboxOperation::Status,
                        &entry.resources,
                        !entry.adapter_tracks_resources,
                    )
                    .await);
            }
        };

        match provider.status(sandbox_id).await {
            Ok(mut envelope) => {
                let synced = self.sync_tracked_sandbox_resources(
                    provider.as_ref(),
                    sandbox_id,
                    envelope.data.resources.as_ref(),
                );
                let fallback_spec = (!entry.adapter_tracks_resources && synced.is_none())
                    .then_some(&entry.resources);
                envelope.receipt = self.prepare_status_receipt(
                    envelope.receipt,
                    &envelope.data,
                    Some(sandbox_id),
                    provider.provider_id(),
                    DiagnosticStep::Status,
                    fallback_spec,
                );
                self.sink.emit(&envelope.receipt).await?;
                Ok(envelope)
            }
            Err(err) => {
                let synced =
                    self.sync_tracked_sandbox_resources(provider.as_ref(), sandbox_id, None);
                let effective_spec = synced.as_ref().unwrap_or(&entry.resources);
                let allow_gpu_backfill = !entry.adapter_tracks_resources && synced.is_none();
                Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        provider.provider_id(),
                        entry.mode,
                        SandboxOperation::Status,
                        effective_spec,
                        allow_gpu_backfill,
                    )
                    .await)
            }
        }
    }

    async fn drain_with_entry(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        entry: &ActiveSandboxEntry,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let provider = match self.require_provider(provider_id) {
            Ok(p) => p,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        WorkloadMode::Worker,
                        SandboxOperation::Drain,
                        &entry.resources,
                        !entry.adapter_tracks_resources,
                    )
                    .await);
            }
        };

        match provider.drain(sandbox_id).await {
            Ok(mut envelope) => {
                let synced = self.sync_tracked_sandbox_resources(
                    provider.as_ref(),
                    sandbox_id,
                    envelope.data.resources.as_ref(),
                );
                let fallback_spec = (!entry.adapter_tracks_resources && synced.is_none())
                    .then_some(&entry.resources);
                envelope.receipt = self.prepare_status_receipt(
                    envelope.receipt,
                    &envelope.data,
                    Some(sandbox_id),
                    provider.provider_id(),
                    DiagnosticStep::Drain,
                    fallback_spec,
                );
                self.sink.emit(&envelope.receipt).await?;
                Ok(envelope)
            }
            Err(err) => {
                let synced =
                    self.sync_tracked_sandbox_resources(provider.as_ref(), sandbox_id, None);
                let effective_spec = synced.as_ref().unwrap_or(&entry.resources);
                let allow_gpu_backfill = !entry.adapter_tracks_resources && synced.is_none();
                Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        provider.provider_id(),
                        WorkloadMode::Worker,
                        SandboxOperation::Drain,
                        effective_spec,
                        allow_gpu_backfill,
                    )
                    .await)
            }
        }
    }

    async fn destroy_with_entry(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        entry: &ActiveSandboxEntry,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let provider = match self.require_provider(provider_id) {
            Ok(p) => p,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        Some(sandbox_id),
                        ROUTER_GATE_PROVIDER_ID,
                        entry.mode,
                        SandboxOperation::Destroy,
                        &entry.resources,
                        !entry.adapter_tracks_resources,
                    )
                    .await);
            }
        };

        match provider.destroy(sandbox_id).await {
            Ok(mut envelope) => {
                self.remove_sandbox_owner(sandbox_id);
                let mode = envelope.receipt.mode;
                let fallback_spec = (!entry.adapter_tracks_resources).then_some(&entry.resources);
                envelope.receipt = self.prepare_success_receipt(
                    envelope.receipt,
                    Some(sandbox_id),
                    provider.provider_id(),
                    mode,
                    fallback_spec,
                );
                self.sink.emit(&envelope.receipt).await?;
                Ok(envelope)
            }
            Err(err) => Err(self
                .emit_and_attach_failure(
                    err,
                    Some(sandbox_id),
                    provider.provider_id(),
                    entry.mode,
                    SandboxOperation::Destroy,
                    &entry.resources,
                    !entry.adapter_tracks_resources,
                )
                .await),
        }
    }

    fn record_sandbox_owner(
        &self,
        sandbox_id: &str,
        provider_id: &str,
        mode: WorkloadMode,
        resources: ResourceSpec,
    ) {
        self.record_sandbox_owner_internal(sandbox_id, provider_id, mode, resources, true);
    }

    fn record_sandbox_owner_internal(
        &self,
        sandbox_id: &str,
        provider_id: &str,
        mode: WorkloadMode,
        resources: ResourceSpec,
        adapter_tracks_resources: bool,
    ) {
        self.sandbox_owners
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(sandbox_id.to_string(), provider_id.to_string());
        self.sandbox_metadata
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                sandbox_id.to_string(),
                ActiveSandboxEntry {
                    provider_id: provider_id.to_string(),
                    mode,
                    resources,
                    adapter_tracks_resources,
                },
            );
    }

    fn sync_tracked_sandbox_resources(
        &self,
        provider: &dyn SandboxProvider,
        sandbox_id: &str,
        status_resources: Option<&ResourceSpec>,
    ) -> Option<ResourceSpec> {
        let observed = status_resources
            .cloned()
            .or_else(|| provider.current_sandbox_resources(sandbox_id))?;
        let mut guard = self
            .sandbox_metadata
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = guard.get_mut(sandbox_id) {
            existing.resources = observed.clone();
            existing.adapter_tracks_resources = true;
        }
        Some(observed)
    }

    fn remove_sandbox_owner(&self, sandbox_id: &str) {
        self.sandbox_owners
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sandbox_id);
        self.sandbox_metadata
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sandbox_id);
    }

    fn lookup_active_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<ActiveSandboxEntry, HourglassError> {
        if let Some(entry) = self
            .sandbox_metadata
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .cloned()
        {
            return Ok(entry);
        }

        if let Some(provider_id) = self
            .sandbox_owners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .cloned()
        {
            return Ok(ActiveSandboxEntry {
                provider_id,
                mode: WorkloadMode::Command,
                resources: ResourceSpec::default(),
                adapter_tracks_resources: true,
            });
        }

        Err(HourglassError::config(ConfigErrorKind::SandboxNotFound {
            provider_id: ROUTER_GATE_PROVIDER_ID.to_string(),
            sandbox_id: sanitize_identifier(sandbox_id).unwrap_or_else(|| "unknown".to_string()),
        }))
    }

    fn entry_or_default(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        fallback_mode: WorkloadMode,
    ) -> ActiveSandboxEntry {
        self.sandbox_metadata
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .cloned()
            .unwrap_or_else(|| ActiveSandboxEntry {
                provider_id: provider_id.to_string(),
                mode: fallback_mode,
                resources: ResourceSpec::default(),
                adapter_tracks_resources: true,
            })
    }

    fn require_provider(
        &self,
        provider_id: &str,
    ) -> Result<Arc<dyn SandboxProvider>, HourglassError> {
        self.providers_by_id
            .get(provider_id)
            .cloned()
            .ok_or_else(|| {
                HourglassError::config(ConfigErrorKind::UnknownProvider {
                    provider_id: sanitize_identifier(provider_id)
                        .unwrap_or_else(|| "unknown".to_string()),
                })
            })
    }

    fn catalog_version_str(&self) -> &str {
        self.pricing_catalog
            .as_ref()
            .map(|c| c.pricing_catalog_version.as_str())
            .unwrap_or(DEFAULT_PRICING_CATALOG_VERSION)
    }

    fn billing_model_for(&self, provider_id: &str, default_model: BillingModel) -> BillingModel {
        self.pricing_catalog
            .as_ref()
            .and_then(|cat| cat.providers.get(provider_id))
            .map(|card| card.billing_model)
            .unwrap_or(default_model)
    }

    fn enrich_receipt_from_fallback_spec(
        &self,
        receipt: &mut Receipt,
        fallback_spec: Option<&ResourceSpec>,
    ) -> bool {
        receipt.resources.gpu_model = receipt
            .resources
            .gpu_model
            .as_deref()
            .map(str::trim)
            .filter(|m| is_safe_gpu_model_id(m))
            .map(canonicalize_gpu_model);
        if receipt.resources.gpu_count == Some(0) {
            receipt.resources.gpu_count = None;
        }
        if receipt
            .resources
            .gpu_seconds
            .is_some_and(|s| !s.is_finite() || s < 0.0)
        {
            receipt.resources.gpu_seconds = None;
        }

        let Some(gpu) = fallback_spec
            .and_then(|spec| spec.gpu.as_ref())
            .filter(|gpu| gpu.is_valid())
        else {
            return false;
        };

        let metered_secs = if receipt.resources.vcpu.is_finite()
            && receipt.resources.vcpu > 0.0
            && receipt.resources.vcpu_seconds.is_finite()
            && receipt.resources.vcpu_seconds > 0.0
        {
            receipt.resources.vcpu_seconds / receipt.resources.vcpu
        } else if receipt.operation != SandboxOperation::Status
            && (receipt.outcome.ok
                || receipt.outcome.failure_code == Some(FailureCode::ExecTimeout))
        {
            receipt
                .timings
                .exec_ms
                .or(receipt.timings.file_io_ms)
                .or(receipt.timings.drain_ms)
                .or(receipt.timings.teardown_ms)
                .unwrap_or(0) as f64
                / 1000.0
        } else {
            0.0
        };

        let mut changed = false;
        if receipt.resources.gpu_count.is_none() {
            receipt.resources.gpu_count = Some(gpu.count);
            changed = true;
        }
        if receipt.resources.gpu_model.is_none() {
            if let Some(ref model) = gpu.model {
                receipt.resources.gpu_model = Some(canonicalize_gpu_model(model));
                changed = true;
            }
        }
        if receipt.resources.gpu_seconds.is_none() {
            let eff_count = receipt.resources.gpu_count.unwrap_or(gpu.count);
            receipt.resources.gpu_seconds = Some((eff_count as f64) * metered_secs);
            if metered_secs > 0.0 {
                changed = true;
            }
        }

        changed
    }

    fn prepare_success_receipt(
        &self,
        mut receipt: Receipt,
        sandbox_id_fallback: Option<&str>,
        canonical_provider_id: &str,
        expected_mode: WorkloadMode,
        fallback_spec: Option<&ResourceSpec>,
    ) -> Receipt {
        if sanitize_identifier(&receipt.receipt_id).is_none() {
            receipt.receipt_id = Receipt::new_receipt_id();
        }
        receipt.provider = sanitize_identifier(canonical_provider_id)
            .unwrap_or_else(|| ROUTER_GATE_PROVIDER_ID.to_string());
        receipt.sandbox_id = receipt
            .sandbox_id
            .as_deref()
            .and_then(sanitize_identifier)
            .or_else(|| sandbox_id_fallback.and_then(sanitize_identifier));
        receipt.mode = expected_mode;
        receipt.measurement_vantage = receipt.mode.measurement_vantage();
        receipt.outcome = ReceiptOutcome::success();

        let changed = self.enrich_receipt_from_fallback_spec(&mut receipt, fallback_spec);

        sanitize_cost_numbers(&mut receipt.cost);

        if let Some(catalog) = &self.pricing_catalog {
            receipt.cost.pricing_catalog_version = catalog.pricing_catalog_version.clone();
            if let Some(card) = catalog.providers.get(&receipt.provider) {
                receipt.cost.billing_model = card.billing_model;
                if receipt.cost.catalog_estimated_cost_usd == 0.0 || changed {
                    receipt.cost.catalog_estimated_cost_usd =
                        card.estimate_cost_usd(&receipt.resources);
                }
            }
        } else if receipt.cost.pricing_catalog_version.trim().is_empty() {
            receipt.cost.pricing_catalog_version = DEFAULT_PRICING_CATALOG_VERSION.to_string();
        }

        receipt
    }

    fn prepare_status_receipt(
        &self,
        receipt: Receipt,
        status: &SandboxStatus,
        sandbox_id_fallback: Option<&str>,
        canonical_provider_id: &str,
        default_step: DiagnosticStep,
        fallback_spec: Option<&ResourceSpec>,
    ) -> Receipt {
        let prior_step = receipt.outcome.diagnostic_step;
        let prior_code = receipt.outcome.failure_code;
        let effective_fallback = if status.resources.is_some() {
            None
        } else {
            fallback_spec
        };
        let mut prepared = self.prepare_success_receipt(
            receipt,
            sandbox_id_fallback,
            canonical_provider_id,
            status.mode,
            effective_fallback,
        );
        if status.state == SandboxState::Failed {
            if let Some(code) = status.failure_code.or(prior_code) {
                prepared.outcome =
                    ReceiptOutcome::failure(code, prior_step.unwrap_or(default_step));
            }
        }
        prepared
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_failure_receipt(
        &self,
        err: &HourglassError,
        sandbox_id: Option<&str>,
        provider_id: &str,
        mode: WorkloadMode,
        operation: SandboxOperation,
        spec: &ResourceSpec,
        allow_gpu_backfill: bool,
    ) -> Receipt {
        let safe_provider =
            sanitize_identifier(provider_id).unwrap_or_else(|| ROUTER_GATE_PROVIDER_ID.to_string());
        let safe_sandbox_id = sandbox_id.and_then(sanitize_identifier);
        let outcome = err.to_receipt_outcome();

        if let Some(existing) = err.receipt() {
            let mut receipt = existing.clone();
            if sanitize_identifier(&receipt.receipt_id).is_none() {
                receipt.receipt_id = Receipt::new_receipt_id();
            }
            receipt.provider = safe_provider.clone();
            receipt.sandbox_id = receipt
                .sandbox_id
                .as_deref()
                .and_then(sanitize_identifier)
                .or(safe_sandbox_id);
            receipt.measurement_vantage = receipt.mode.measurement_vantage();
            receipt.outcome = outcome;
            let changed = self.enrich_receipt_from_fallback_spec(
                &mut receipt,
                allow_gpu_backfill.then_some(spec),
            );
            sanitize_cost_numbers(&mut receipt.cost);
            receipt.cost.pricing_catalog_version = self.catalog_version_str().to_string();
            receipt.cost.billing_model =
                self.billing_model_for(&safe_provider, receipt.cost.billing_model);
            if changed
                && (receipt.resources.vcpu_seconds > 0.0
                    || receipt.resources.gpu_seconds.is_some_and(|s| s > 0.0))
            {
                if let Some(card) = self
                    .pricing_catalog
                    .as_ref()
                    .and_then(|cat| cat.providers.get(&safe_provider))
                {
                    receipt.cost.catalog_estimated_cost_usd =
                        card.estimate_cost_usd(&receipt.resources);
                }
            }
            return receipt;
        }

        let (gpu_model, gpu_count, gpu_seconds) = match &spec.gpu {
            Some(gpu) if gpu.is_valid() => (
                gpu.model.as_deref().map(canonicalize_gpu_model),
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

        Receipt::new(
            safe_sandbox_id,
            safe_provider.clone(),
            mode,
            operation,
            false,
            ReceiptTimings::default(),
            resources,
            ReceiptCost {
                billing_model: self.billing_model_for(&safe_provider, BillingModel::Local),
                pricing_catalog_version: self.catalog_version_str().to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            outcome,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn emit_and_attach_failure(
        &self,
        err: HourglassError,
        sandbox_id: Option<&str>,
        provider_id: &str,
        mode: WorkloadMode,
        operation: SandboxOperation,
        spec: &ResourceSpec,
        allow_gpu_backfill: bool,
    ) -> HourglassError {
        let receipt = self.prepare_failure_receipt(
            &err,
            sandbox_id,
            provider_id,
            mode,
            operation,
            spec,
            allow_gpu_backfill,
        );
        if let Err(sink_err) = self.sink.emit(&receipt).await {
            tracing::warn!(
                sink_code = %sink_err.failure_code(),
                "failed to emit failure receipt to ReceiptSink"
            );
        }
        err.with_receipt(receipt)
    }
}

fn sanitize_identifier(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn sanitize_cost_numbers(cost: &mut ReceiptCost) {
    if !cost.catalog_estimated_cost_usd.is_finite() || cost.catalog_estimated_cost_usd < 0.0 {
        cost.catalog_estimated_cost_usd = 0.0;
    }
    if let Some(reported) = cost.provider_reported_cost_usd {
        if !reported.is_finite() || reported < 0.0 {
            cost.provider_reported_cost_usd = None;
        }
    }
}
