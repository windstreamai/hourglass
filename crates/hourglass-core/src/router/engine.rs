//! High-level `SandboxRouter` orchestrator enforcing the Capability Gate, executing routing
//! strategies and retryable failover, tracking sandbox ownership, and emitting scrubbed receipts.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;

use crate::config::{PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::router::filter_eligible_providers;
use crate::router::strategies::strategy_from_spec;
use crate::signing::ReceiptSigner;
use crate::telemetry::{is_safe_receipt_identifier, NoopReceiptSink};
use crate::traits::{GpuRuntimeStateSnapshot, ReceiptSink, RequestAuthContext, SandboxProvider};
use crate::types::{
    canonicalize_gpu_model, is_safe_gpu_model_id, resolve_requested_gpu, BillingModel,
    CapabilityDescriptor, CreateSandboxRequest, ExecOutput, ExecRequest, FileReadResponse,
    FileWriteRequest, GpuSpec, OutcomeEnvelope, Receipt, ReceiptCost, ReceiptOutcome,
    ReceiptResources, ReceiptTimings, ResourceSpec, RoutingStrategySpec, SandboxHandle,
    SandboxOperation, SandboxState, SandboxStatus, WorkloadMode,
};

const ROUTER_GATE_PROVIDER_ID: &str = "router";

/// Upper bound on destroyed sandbox attribution tombstones retained in RAM for late TTL reaper
/// receipts and post-destroy cleanup settlement. Active sandboxes are never evicted.
const MAX_RETAINED_ATTRIBUTION_TOMBSTONES: usize = 16_384;

/// Scrubbed tenant and request-correlation attribution associated with a sandbox lifecycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxAttribution {
    pub subject_id: Option<String>,
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone)]
struct ActiveSandboxEntry {
    provider_id: String,
    mode: WorkloadMode,
    resources: ResourceSpec,
    adapter_tracks_resources: bool,
    attribution: SandboxAttribution,
}

/// Wrapper [`ReceiptSink`] attached to providers for background TTL reapers and cleanup
/// settlements so asynchronous receipts inherit tracked `(subject_id, correlation_id)` and
/// Ed25519 signatures before reaching the downstream sink.
struct RouterBackgroundReceiptSink {
    inner: Arc<dyn ReceiptSink>,
    attribution: Arc<RwLock<HashMap<String, SandboxAttribution>>>,
    signer: Option<Arc<ReceiptSigner>>,
}

#[async_trait]
impl ReceiptSink for RouterBackgroundReceiptSink {
    async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        let mut enriched = receipt.clone();
        if let Some(ref sandbox_id) = enriched.sandbox_id {
            if let Some(attr) = self
                .attribution
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(sandbox_id)
                .cloned()
            {
                if enriched.subject_id.is_none() {
                    enriched.subject_id = attr.subject_id;
                }
                if enriched.correlation_id.is_none() {
                    enriched.correlation_id = attr.correlation_id;
                }
            }
        }
        if let Some(ref signer) = self.signer {
            if enriched.signature.is_none() {
                signer.sign_receipt(&mut enriched)?;
            }
        }
        self.inner.emit(&enriched).await
    }
}

/// Builder for configuring and constructing a [`SandboxRouter`].
pub struct SandboxRouterBuilder {
    providers: Vec<Arc<dyn SandboxProvider>>,
    sink: Option<Arc<dyn ReceiptSink>>,
    signer: Option<Arc<ReceiptSigner>>,
    pricing_catalog: Option<PricingCatalog>,
    use_builtin_catalog: bool,
    default_strategy: RoutingStrategySpec,
}

impl Default for SandboxRouterBuilder {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            sink: None,
            signer: None,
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
            .field("has_signer", &self.signer.is_some())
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

    /// Configures an Ed25519 [`ReceiptSigner`] applied to every emitted and returned receipt.
    pub fn receipt_signer(mut self, signer: Arc<ReceiptSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Configures an optional Ed25519 [`ReceiptSigner`].
    pub fn optional_receipt_signer(mut self, signer: Option<Arc<ReceiptSigner>>) -> Self {
        self.signer = signer;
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
        SandboxRouter::new_with_signer(
            self.providers,
            sink,
            catalog,
            self.default_strategy,
            self.signer,
        )
    }
}

/// Capability-gated multi-provider sandbox router and lifecycle orchestrator.
///
/// Enforces the two-stage routing invariant (`filter_eligible_providers` -> `RoutingStrategy`),
/// executes retryable failover for `FallbackChain`, tracks active `sandbox_id -> provider_id`
/// ownership and tenant attribution, enriches catalog cost estimates, optionally signs receipts
/// with Ed25519, and emits scrubbed [`Receipt`]s for every operation.
pub struct SandboxRouter {
    providers: Vec<Arc<dyn SandboxProvider>>,
    providers_by_id: HashMap<String, Arc<dyn SandboxProvider>>,
    sink: Arc<dyn ReceiptSink>,
    signer: Option<Arc<ReceiptSigner>>,
    pricing_catalog: Option<PricingCatalog>,
    default_strategy: RoutingStrategySpec,
    sandbox_owners: RwLock<HashMap<String, String>>,
    sandbox_metadata: RwLock<HashMap<String, ActiveSandboxEntry>>,
    sandbox_attribution: Arc<RwLock<HashMap<String, SandboxAttribution>>>,
    attribution_tombstones: Mutex<VecDeque<String>>,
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
            .field("has_signer", &self.signer.is_some())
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
    /// catalog, and default routing strategy (without receipt signing).
    pub fn new(
        providers: Vec<Arc<dyn SandboxProvider>>,
        sink: Arc<dyn ReceiptSink>,
        pricing_catalog: Option<PricingCatalog>,
        default_strategy: RoutingStrategySpec,
    ) -> Self {
        Self::new_with_signer(providers, sink, pricing_catalog, default_strategy, None)
    }

    /// Creates a new [`SandboxRouter`] with an optional Ed25519 [`ReceiptSigner`].
    pub fn new_with_signer(
        providers: Vec<Arc<dyn SandboxProvider>>,
        sink: Arc<dyn ReceiptSink>,
        pricing_catalog: Option<PricingCatalog>,
        default_strategy: RoutingStrategySpec,
        signer: Option<Arc<ReceiptSigner>>,
    ) -> Self {
        let sandbox_attribution = Arc::new(RwLock::new(HashMap::new()));
        let bg_sink: Arc<dyn ReceiptSink> = Arc::new(RouterBackgroundReceiptSink {
            inner: Arc::clone(&sink),
            attribution: Arc::clone(&sandbox_attribution),
            signer: signer.clone(),
        });

        let mut deduped = Vec::with_capacity(providers.len());
        let mut by_id = HashMap::with_capacity(providers.len());
        for provider in providers {
            provider.attach_background_receipt_sink(Arc::clone(&bg_sink));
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
            signer,
            pricing_catalog,
            default_strategy,
            sandbox_owners: RwLock::new(HashMap::new()),
            sandbox_metadata: RwLock::new(HashMap::new()),
            sandbox_attribution,
            attribution_tombstones: Mutex::new(VecDeque::new()),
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

    /// Borrows the configured [`ReceiptSigner`], if receipt signing is enabled.
    pub fn receipt_signer(&self) -> Option<&Arc<ReceiptSigner>> {
        self.signer.as_ref()
    }

    /// Signs `receipt` in-place when this router has a configured [`ReceiptSigner`].
    pub fn sign_receipt(&self, receipt: &mut Receipt) -> Result<(), HourglassError> {
        if let Some(ref signer) = self.signer {
            signer.sign_receipt(receipt)?;
        }
        Ok(())
    }

    /// Returns the tracked [`SandboxAttribution`] (`subject_id`, `correlation_id`) for `sandbox_id`.
    pub fn sandbox_attribution(&self, sandbox_id: &str) -> Option<SandboxAttribution> {
        self.sandbox_attribution
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .cloned()
    }

    /// Hydrates persisted [`SandboxAttribution`] (e.g. from SQLite after a gateway restart) when
    /// no in-memory attribution entry is currently tracked for `sandbox_id`.
    pub fn hydrate_sandbox_attribution(&self, sandbox_id: &str, attribution: SandboxAttribution) {
        if attribution.subject_id.is_none() && attribution.correlation_id.is_none() {
            return;
        }
        let inserted = {
            let mut guard = self
                .sandbox_attribution
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if guard.contains_key(sandbox_id) {
                false
            } else {
                guard.insert(sandbox_id.to_string(), attribution);
                true
            }
        };
        if inserted {
            self.retain_attribution_tombstone(sandbox_id);
        }
    }

    /// Verifies that `auth_ctx` is authorized to access active sandbox `sandbox_id` (enforcing
    /// strict tenant isolation when the sandbox was created with a `subject_id`), returning its
    /// owning `provider_id` and effective [`SandboxAttribution`].
    pub fn authorize_sandbox_access(
        &self,
        sandbox_id: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<(String, SandboxAttribution), HourglassError> {
        let caller_attr = validate_auth_context_attribution(auth_ctx)?;
        let entry = self.lookup_active_sandbox_for_auth(sandbox_id, &caller_attr)?;
        let effective_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        Ok((entry.provider_id, effective_attr))
    }

    /// Emits and attaches a scrubbed, signed failure receipt for a rejected `exec` authorization
    /// check without re-performing the sandbox lookup (avoiding TOCTOU races).
    pub async fn record_exec_access_failure(
        &self,
        sandbox_id: &str,
        auth_ctx: &RequestAuthContext,
        err: HourglassError,
    ) -> HourglassError {
        let attr = validate_auth_context_attribution(auth_ctx).unwrap_or_default();
        self.emit_and_attach_failure(
            err,
            Some(sandbox_id),
            ROUTER_GATE_PROVIDER_ID,
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &ResourceSpec::default(),
            false,
            &attr,
        )
        .await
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
            SandboxAttribution::default(),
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
            SandboxAttribution::default(),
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
        self.create_with_auth(req, strategy_override, &RequestAuthContext::default())
            .await
    }

    /// Provisions a sandbox with explicit caller [`RequestAuthContext`] attribution and tenant ownership.
    pub async fn create_with_auth(
        &self,
        req: &CreateSandboxRequest,
        strategy_override: Option<&RoutingStrategySpec>,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        self.provision_internal(req, strategy_override, false, auth_ctx)
            .await
    }

    /// Provisions a `Worker`-mode sandbox (`WorkloadMode::Worker`) through the Capability Gate +
    /// `RoutingStrategy` pipeline.
    pub async fn spawn_worker(
        &self,
        req: &CreateSandboxRequest,
        strategy_override: Option<&RoutingStrategySpec>,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        self.spawn_worker_with_auth(req, strategy_override, &RequestAuthContext::default())
            .await
    }

    /// Provisions a `Worker`-mode sandbox with explicit caller [`RequestAuthContext`] attribution.
    pub async fn spawn_worker_with_auth(
        &self,
        req: &CreateSandboxRequest,
        strategy_override: Option<&RoutingStrategySpec>,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let mut worker_req = req.clone();
        worker_req.mode = WorkloadMode::Worker;
        self.provision_internal(&worker_req, strategy_override, true, auth_ctx)
            .await
    }

    /// Executes an imperative command on the provider owning `sandbox_id`.
    pub async fn exec(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        self.exec_with_auth(sandbox_id, req, &RequestAuthContext::default())
            .await
    }

    /// Executes an imperative command with strict tenant isolation and receipt attribution.
    pub async fn exec_with_auth(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.lookup_active_sandbox_for_auth(sandbox_id, &caller_attr) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.exec_with_entry(&entry.provider_id, sandbox_id, req, &entry, &op_attr)
            .await
    }

    /// Executes an imperative command using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn exec_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        self.exec_on_with_auth(provider_id, sandbox_id, req, &RequestAuthContext::default())
            .await
    }

    /// Executes an imperative command on an explicit provider with tenant isolation and attribution.
    pub async fn exec_on_with_auth(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        req: &ExecRequest,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.entry_or_default_for_auth(
            provider_id,
            sandbox_id,
            WorkloadMode::Command,
            &caller_attr,
        ) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.exec_with_entry(provider_id, sandbox_id, req, &entry, &op_attr)
            .await
    }

    /// Writes binary-safe file contents inside the sandbox identified by `sandbox_id`.
    pub async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        self.write_file_with_auth(sandbox_id, req, &RequestAuthContext::default())
            .await
    }

    /// Writes binary-safe file contents with strict tenant isolation and receipt attribution.
    pub async fn write_file_with_auth(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.lookup_active_sandbox_for_auth(sandbox_id, &caller_attr) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.write_file_with_entry(&entry.provider_id, sandbox_id, req, &entry, &op_attr)
            .await
    }

    /// Writes binary-safe file contents using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn write_file_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        self.write_file_on_with_auth(provider_id, sandbox_id, req, &RequestAuthContext::default())
            .await
    }

    /// Writes binary-safe file contents on an explicit provider with tenant isolation and attribution.
    pub async fn write_file_on_with_auth(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        req: &FileWriteRequest,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.entry_or_default_for_auth(
            provider_id,
            sandbox_id,
            WorkloadMode::Command,
            &caller_attr,
        ) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.write_file_with_entry(provider_id, sandbox_id, req, &entry, &op_attr)
            .await
    }

    /// Reads binary-safe file contents from inside the sandbox identified by `sandbox_id`.
    pub async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        self.read_file_with_auth(sandbox_id, path, &RequestAuthContext::default())
            .await
    }

    /// Reads binary-safe file contents with strict tenant isolation and receipt attribution.
    pub async fn read_file_with_auth(
        &self,
        sandbox_id: &str,
        path: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.lookup_active_sandbox_for_auth(sandbox_id, &caller_attr) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.read_file_with_entry(&entry.provider_id, sandbox_id, path, &entry, &op_attr)
            .await
    }

    /// Reads binary-safe file contents using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn read_file_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        self.read_file_on_with_auth(
            provider_id,
            sandbox_id,
            path,
            &RequestAuthContext::default(),
        )
        .await
    }

    /// Reads binary-safe file contents on an explicit provider with tenant isolation and attribution.
    pub async fn read_file_on_with_auth(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        path: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.entry_or_default_for_auth(
            provider_id,
            sandbox_id,
            WorkloadMode::Command,
            &caller_attr,
        ) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.read_file_with_entry(provider_id, sandbox_id, path, &entry, &op_attr)
            .await
    }

    /// Queries lifecycle status of `sandbox_id` on its owning provider.
    pub async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        self.status_with_auth(sandbox_id, &RequestAuthContext::default())
            .await
    }

    /// Queries lifecycle status with strict tenant isolation and receipt attribution.
    pub async fn status_with_auth(
        &self,
        sandbox_id: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.lookup_active_sandbox_for_auth(sandbox_id, &caller_attr) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.status_with_entry(&entry.provider_id, sandbox_id, &entry, &op_attr)
            .await
    }

    /// Queries lifecycle status using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn status_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        self.status_on_with_auth(provider_id, sandbox_id, &RequestAuthContext::default())
            .await
    }

    /// Queries lifecycle status on an explicit provider with tenant isolation and attribution.
    pub async fn status_on_with_auth(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.entry_or_default_for_auth(
            provider_id,
            sandbox_id,
            WorkloadMode::Command,
            &caller_attr,
        ) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.status_with_entry(provider_id, sandbox_id, &entry, &op_attr)
            .await
    }

    /// Initiates graceful `Worker` drain on the provider owning `sandbox_id`.
    pub async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        self.drain_with_auth(sandbox_id, &RequestAuthContext::default())
            .await
    }

    /// Initiates graceful `Worker` drain with strict tenant isolation and receipt attribution.
    pub async fn drain_with_auth(
        &self,
        sandbox_id: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.lookup_active_sandbox_for_auth(sandbox_id, &caller_attr) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.drain_with_entry(&entry.provider_id, sandbox_id, &entry, &op_attr)
            .await
    }

    /// Initiates graceful `Worker` drain using an explicit `(provider_id, sandbox_id)` pair.
    pub async fn drain_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        self.drain_on_with_auth(provider_id, sandbox_id, &RequestAuthContext::default())
            .await
    }

    /// Initiates graceful `Worker` drain on an explicit provider with tenant isolation and attribution.
    pub async fn drain_on_with_auth(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.entry_or_default_for_auth(
            provider_id,
            sandbox_id,
            WorkloadMode::Worker,
            &caller_attr,
        ) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.drain_with_entry(provider_id, sandbox_id, &entry, &op_attr)
            .await
    }

    /// Destroys `sandbox_id` on its owning provider and removes it from the active registry.
    pub async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        self.destroy_with_auth(sandbox_id, &RequestAuthContext::default())
            .await
    }

    /// Destroys `sandbox_id` with strict tenant isolation and receipt attribution.
    pub async fn destroy_with_auth(
        &self,
        sandbox_id: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.lookup_active_sandbox_for_auth(sandbox_id, &caller_attr) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.destroy_with_entry(&entry.provider_id, sandbox_id, &entry, &op_attr)
            .await
    }

    /// Destroys a sandbox using an explicit `(provider_id, sandbox_id)` pair and cleans up any
    /// active registry entry for `sandbox_id`.
    pub async fn destroy_on(
        &self,
        provider_id: &str,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        self.destroy_on_with_auth(provider_id, sandbox_id, &RequestAuthContext::default())
            .await
    }

    /// Destroys a sandbox on an explicit provider with strict tenant isolation and attribution.
    pub async fn destroy_on_with_auth(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let caller_attr = match validate_auth_context_attribution(auth_ctx) {
            Ok(attr) => attr,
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
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };
        let entry = match self.entry_or_default_for_auth(
            provider_id,
            sandbox_id,
            WorkloadMode::Command,
            &caller_attr,
        ) {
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
                        &caller_attr,
                    )
                    .await);
            }
        };
        let op_attr = merge_operation_attribution(&entry.attribution, &caller_attr);
        self.destroy_with_entry(provider_id, sandbox_id, &entry, &op_attr)
            .await
    }

    async fn provision_internal(
        &self,
        req: &CreateSandboxRequest,
        strategy_override: Option<&RoutingStrategySpec>,
        use_spawn_worker_method: bool,
        auth_ctx: &RequestAuthContext,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let provider_refs: Vec<&dyn SandboxProvider> =
            self.providers.iter().map(Arc::as_ref).collect();

        let mut effective_req_resources = req.resources.clone();
        if let Ok(Some(gpu)) = resolve_requested_gpu(req) {
            effective_req_resources.gpu = Some(gpu);
        }

        let op = if use_spawn_worker_method || req.mode == WorkloadMode::Worker {
            SandboxOperation::SpawnWorker
        } else {
            SandboxOperation::Create
        };

        let attribution = match resolve_create_attribution(auth_ctx, req) {
            Ok(attr) => attr,
            Err(err) => {
                return Err(self
                    .emit_and_attach_failure(
                        err,
                        None,
                        ROUTER_GATE_PROVIDER_ID,
                        req.mode,
                        op,
                        &effective_req_resources,
                        false,
                        &SandboxAttribution::default(),
                    )
                    .await);
            }
        };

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
                    &attribution,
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
                        &attribution,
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
                        &attribution,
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
                        &attribution,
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

        let mut last_error: Option<HourglassError> = None;

        // Stage 3 & 4: Execute candidate attempts, emitting scrubbed receipts for every failed
        // attempt and enriching + signing + emitting the winning receipt on success.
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
                    self.record_sandbox_owner_internal(
                        &envelope.data.sandbox_id,
                        candidate_id,
                        envelope.data.mode,
                        tracked_resources,
                        true,
                        attribution.clone(),
                    );
                    let receipt = self.prepare_success_receipt(
                        envelope.receipt,
                        Some(&envelope.data.sandbox_id),
                        candidate_id,
                        envelope.data.mode,
                        None,
                        &attribution,
                    );
                    envelope.receipt = self.finalize_and_emit_success(receipt).await?;
                    return Ok(envelope);
                }
                Err(err) => {
                    if let Some(orphan_id) = err
                        .receipt()
                        .and_then(|r| r.sandbox_id.as_deref())
                        .and_then(sanitize_identifier)
                    {
                        self.record_sandbox_attribution(&orphan_id, attribution.clone());
                    }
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
                            &attribution,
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
        attribution: &SandboxAttribution,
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
                        attribution,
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
                let receipt = self.prepare_success_receipt(
                    envelope.receipt,
                    Some(sandbox_id),
                    provider.provider_id(),
                    WorkloadMode::Command,
                    fallback_spec,
                    attribution,
                );
                envelope.receipt = self.finalize_and_emit_success(receipt).await?;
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
                        attribution,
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
        attribution: &SandboxAttribution,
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
                        attribution,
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
                let receipt = self.prepare_success_receipt(
                    envelope.receipt,
                    Some(sandbox_id),
                    provider.provider_id(),
                    WorkloadMode::Command,
                    fallback_spec,
                    attribution,
                );
                envelope.receipt = self.finalize_and_emit_success(receipt).await?;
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
                        attribution,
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
        attribution: &SandboxAttribution,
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
                        attribution,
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
                let receipt = self.prepare_success_receipt(
                    envelope.receipt,
                    Some(sandbox_id),
                    provider.provider_id(),
                    WorkloadMode::Command,
                    fallback_spec,
                    attribution,
                );
                envelope.receipt = self.finalize_and_emit_success(receipt).await?;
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
                        attribution,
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
        attribution: &SandboxAttribution,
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
                        attribution,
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
                let receipt = self.prepare_status_receipt(
                    envelope.receipt,
                    &envelope.data,
                    Some(sandbox_id),
                    provider.provider_id(),
                    DiagnosticStep::Status,
                    fallback_spec,
                    attribution,
                );
                envelope.receipt = self.finalize_and_emit_success(receipt).await?;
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
                        attribution,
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
        attribution: &SandboxAttribution,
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
                        attribution,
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
                let receipt = self.prepare_status_receipt(
                    envelope.receipt,
                    &envelope.data,
                    Some(sandbox_id),
                    provider.provider_id(),
                    DiagnosticStep::Drain,
                    fallback_spec,
                    attribution,
                );
                envelope.receipt = self.finalize_and_emit_success(receipt).await?;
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
                        attribution,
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
        attribution: &SandboxAttribution,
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
                        attribution,
                    )
                    .await);
            }
        };

        match provider.destroy(sandbox_id).await {
            Ok(mut envelope) => {
                self.remove_sandbox_owner(sandbox_id);
                let mode = envelope.receipt.mode;
                let fallback_spec = (!entry.adapter_tracks_resources).then_some(&entry.resources);
                let receipt = self.prepare_success_receipt(
                    envelope.receipt,
                    Some(sandbox_id),
                    provider.provider_id(),
                    mode,
                    fallback_spec,
                    attribution,
                );
                envelope.receipt = self.finalize_and_emit_success(receipt).await?;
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
                    attribution,
                )
                .await),
        }
    }

    fn record_sandbox_attribution(&self, sandbox_id: &str, attribution: SandboxAttribution) {
        let mut guard = self
            .sandbox_attribution
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if attribution.subject_id.is_some() || attribution.correlation_id.is_some() {
            guard.insert(sandbox_id.to_string(), attribution);
        } else {
            guard.remove(sandbox_id);
        }
    }

    fn record_sandbox_owner_internal(
        &self,
        sandbox_id: &str,
        provider_id: &str,
        mode: WorkloadMode,
        resources: ResourceSpec,
        adapter_tracks_resources: bool,
        attribution: SandboxAttribution,
    ) {
        self.record_sandbox_attribution(sandbox_id, attribution.clone());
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
                    attribution,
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
        self.retain_attribution_tombstone(sandbox_id);
    }

    fn retain_attribution_tombstone(&self, sandbox_id: &str) {
        let mut evicted = Vec::new();
        {
            let mut tombstones = self
                .attribution_tombstones
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            tombstones.push_back(sandbox_id.to_string());
            while tombstones.len() > MAX_RETAINED_ATTRIBUTION_TOMBSTONES {
                if let Some(oldest) = tombstones.pop_front() {
                    evicted.push(oldest);
                }
            }
        }
        if !evicted.is_empty() {
            let owners = self
                .sandbox_owners
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let mut attr = self
                .sandbox_attribution
                .write()
                .unwrap_or_else(|p| p.into_inner());
            for old_id in evicted {
                if !owners.contains_key(&old_id) {
                    attr.remove(&old_id);
                }
            }
        }
    }

    fn lookup_active_sandbox_for_auth(
        &self,
        sandbox_id: &str,
        caller_attr: &SandboxAttribution,
    ) -> Result<ActiveSandboxEntry, HourglassError> {
        let entry = if let Some(entry) = self
            .sandbox_metadata
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .cloned()
        {
            entry
        } else if let Some(provider_id) = self
            .sandbox_owners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .cloned()
        {
            let attr = self.sandbox_attribution(sandbox_id).unwrap_or_default();
            ActiveSandboxEntry {
                provider_id,
                mode: WorkloadMode::Command,
                resources: ResourceSpec::default(),
                adapter_tracks_resources: true,
                attribution: attr,
            }
        } else {
            return Err(sandbox_not_found_error(sandbox_id));
        };

        enforce_tenant_isolation(
            sandbox_id,
            entry.attribution.subject_id.as_deref(),
            caller_attr.subject_id.as_deref(),
        )?;
        Ok(entry)
    }

    fn entry_or_default_for_auth(
        &self,
        provider_id: &str,
        sandbox_id: &str,
        fallback_mode: WorkloadMode,
        caller_attr: &SandboxAttribution,
    ) -> Result<ActiveSandboxEntry, HourglassError> {
        let entry = self
            .sandbox_metadata
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(sandbox_id)
            .cloned()
            .unwrap_or_else(|| {
                let persisted_attr = self.sandbox_attribution(sandbox_id).unwrap_or_default();
                ActiveSandboxEntry {
                    provider_id: provider_id.to_string(),
                    mode: fallback_mode,
                    resources: ResourceSpec::default(),
                    adapter_tracks_resources: true,
                    attribution: persisted_attr,
                }
            });

        enforce_tenant_isolation(
            sandbox_id,
            entry.attribution.subject_id.as_deref(),
            caller_attr.subject_id.as_deref(),
        )?;
        Ok(entry)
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
                    provider_id: sanitize_provider_identifier(provider_id)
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

    async fn finalize_and_emit_success(
        &self,
        mut receipt: Receipt,
    ) -> Result<Receipt, HourglassError> {
        self.sign_receipt(&mut receipt)?;
        self.sink.emit(&receipt).await?;
        Ok(receipt)
    }

    fn prepare_success_receipt(
        &self,
        mut receipt: Receipt,
        sandbox_id_fallback: Option<&str>,
        canonical_provider_id: &str,
        expected_mode: WorkloadMode,
        fallback_spec: Option<&ResourceSpec>,
        attribution: &SandboxAttribution,
    ) -> Receipt {
        if sanitize_identifier(&receipt.receipt_id).is_none() {
            receipt.receipt_id = Receipt::new_receipt_id();
        }
        receipt.provider = sanitize_provider_identifier(canonical_provider_id)
            .unwrap_or_else(|| ROUTER_GATE_PROVIDER_ID.to_string());
        receipt.sandbox_id = receipt
            .sandbox_id
            .as_deref()
            .and_then(sanitize_identifier)
            .or_else(|| sandbox_id_fallback.and_then(sanitize_identifier));
        receipt.mode = expected_mode;
        receipt.measurement_vantage = receipt.mode.measurement_vantage();
        receipt.outcome = ReceiptOutcome::success();
        receipt.subject_id = attribution.subject_id.clone();
        receipt.correlation_id = attribution.correlation_id.clone();
        receipt.receipt_sha256 = None;
        receipt.signature = None;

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

    #[allow(clippy::too_many_arguments)]
    fn prepare_status_receipt(
        &self,
        receipt: Receipt,
        status: &SandboxStatus,
        sandbox_id_fallback: Option<&str>,
        canonical_provider_id: &str,
        default_step: DiagnosticStep,
        fallback_spec: Option<&ResourceSpec>,
        attribution: &SandboxAttribution,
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
            attribution,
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
        attribution: &SandboxAttribution,
    ) -> Receipt {
        let safe_provider = sanitize_provider_identifier(provider_id)
            .unwrap_or_else(|| ROUTER_GATE_PROVIDER_ID.to_string());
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
            receipt.subject_id = attribution.subject_id.clone();
            receipt.correlation_id = attribution.correlation_id.clone();
            receipt.receipt_sha256 = None;
            receipt.signature = None;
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

        let mut receipt = Receipt::new(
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
        );
        receipt.subject_id = attribution.subject_id.clone();
        receipt.correlation_id = attribution.correlation_id.clone();
        receipt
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
        attribution: &SandboxAttribution,
    ) -> HourglassError {
        let mut receipt = self.prepare_failure_receipt(
            &err,
            sandbox_id,
            provider_id,
            mode,
            operation,
            spec,
            allow_gpu_backfill,
            attribution,
        );
        if let Err(sign_err) = self.sign_receipt(&mut receipt) {
            tracing::warn!(
                sign_code = %sign_err.failure_code(),
                "failed to sign failure receipt"
            );
        }
        if let Err(sink_err) = self.sink.emit(&receipt).await {
            tracing::warn!(
                sink_code = %sink_err.failure_code(),
                "failed to emit failure receipt to ReceiptSink"
            );
        }
        err.with_receipt(receipt)
    }
}

fn sandbox_not_found_error(sandbox_id: &str) -> HourglassError {
    HourglassError::config(ConfigErrorKind::SandboxNotFound {
        provider_id: ROUTER_GATE_PROVIDER_ID.to_string(),
        sandbox_id: sanitize_identifier(sandbox_id).unwrap_or_else(|| "unknown".to_string()),
    })
}

fn validate_optional_attribution_id(raw: Option<&str>) -> Result<Option<String>, HourglassError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val != val.trim() || !is_safe_receipt_identifier(val, true) {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptIdentifier,
        ));
    }
    Ok(Some(val.to_string()))
}

fn validate_auth_context_attribution(
    auth_ctx: &RequestAuthContext,
) -> Result<SandboxAttribution, HourglassError> {
    let subject_id = validate_optional_attribution_id(auth_ctx.authenticated_subject.as_deref())?;
    let correlation_id = validate_optional_attribution_id(auth_ctx.correlation_id.as_deref())?;
    Ok(SandboxAttribution {
        subject_id,
        correlation_id,
    })
}

fn resolve_create_attribution(
    auth_ctx: &RequestAuthContext,
    req: &CreateSandboxRequest,
) -> Result<SandboxAttribution, HourglassError> {
    let caller = validate_auth_context_attribution(auth_ctx)?;
    let req_corr = validate_optional_attribution_id(req.correlation_id.as_deref())?;
    Ok(SandboxAttribution {
        subject_id: caller.subject_id,
        correlation_id: caller.correlation_id.or(req_corr),
    })
}

fn merge_operation_attribution(
    sandbox_attr: &SandboxAttribution,
    caller_attr: &SandboxAttribution,
) -> SandboxAttribution {
    SandboxAttribution {
        subject_id: sandbox_attr
            .subject_id
            .clone()
            .or_else(|| caller_attr.subject_id.clone()),
        correlation_id: caller_attr
            .correlation_id
            .clone()
            .or_else(|| sandbox_attr.correlation_id.clone()),
    }
}

fn enforce_tenant_isolation(
    sandbox_id: &str,
    owner_subject: Option<&str>,
    caller_subject: Option<&str>,
) -> Result<(), HourglassError> {
    if owner_subject != caller_subject {
        return Err(sandbox_not_found_error(sandbox_id));
    }
    Ok(())
}

fn sanitize_identifier(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if is_safe_receipt_identifier(trimmed, true) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn sanitize_provider_identifier(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if is_safe_receipt_identifier(trimmed, false) {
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
