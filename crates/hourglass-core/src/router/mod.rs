//! Capability Gate, post-gate routing strategies, and `SandboxRouter` orchestrator (Wave 2 Lane 2).

pub mod engine;
pub mod strategies;

pub use engine::{SandboxAttribution, SandboxRouter, SandboxRouterBuilder};
pub use strategies::{
    strategy_from_spec, CheapestStrategy, ExplicitStrategy, FallbackChainStrategy,
    WeightedSplitStrategy,
};

use crate::traits::SandboxProvider;
use crate::types::{resolve_requested_gpu, CreateSandboxRequest};

/// Pure first-stage Capability Gate filtering providers that satisfy `req.mode`, `req.egress`,
/// `req.capabilities`, accelerator requirements, and resource ceilings.
///
/// `RoutingStrategy` implementations only operate over the returned slice so routing policies
/// can never downgrade isolation tier, OS environment, workload mode, egress posture, GPU posture,
/// or resource ceilings.
pub fn filter_eligible_providers<'a>(
    providers: &[&'a dyn SandboxProvider],
    req: &CreateSandboxRequest,
) -> Vec<&'a dyn SandboxProvider> {
    if !req.resources.vcpu.is_finite() || req.resources.vcpu <= 0.0 || req.resources.memory_mb == 0
    {
        return Vec::new();
    }
    if let Some(min_res) = &req.capabilities.min_resources {
        if !min_res.vcpu.is_finite() || min_res.vcpu <= 0.0 || min_res.memory_mb == 0 {
            return Vec::new();
        }
    }
    let requested_gpu = match resolve_requested_gpu(req) {
        Ok(gpu) => gpu,
        Err(_) => return Vec::new(),
    };

    providers
        .iter()
        .copied()
        .filter(|provider| {
            let caps = provider.capabilities();
            if !caps.satisfies(&req.capabilities, req.mode, &req.egress) {
                return false;
            }
            if let Some(ref gpu) = requested_gpu {
                if !caps.satisfies_gpu_with_vram_hint(gpu, provider.gpu_vram_hint_gb()) {
                    return false;
                }
            }
            provider.supports_request(req)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;

    use super::*;
    use crate::config::{PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION};
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, FakeFailureInjection,
        FakeSandboxProvider, DEFAULT_CANARY_SECRET,
    };
    use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
    use crate::traits::{ReceiptSink, RoutingStrategy, SandboxProvider};
    use crate::types::{
        BillingModel, CapabilityDescriptor, CreateSandboxRequest, EgressCapability, EgressPolicy,
        ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest, GpuSpec, IsolationTier,
        MeasurementVantage, OsEnvironment, OutcomeEnvelope, Receipt, ResourceSpec,
        RoutingStrategySpec, SandboxHandle, SandboxOperation, SandboxState, SandboxStatus,
        WorkloadMode,
    };

    /// Thread-safe in-memory [`ReceiptSink`] capturing every emitted [`Receipt`] in emission order.
    #[derive(Default)]
    struct RecordingReceiptSink {
        receipts: Mutex<Vec<Receipt>>,
    }

    impl RecordingReceiptSink {
        fn snapshot(&self) -> Vec<Receipt> {
            self.receipts.lock().expect("receipts lock").clone()
        }

        fn len(&self) -> usize {
            self.receipts.lock().expect("receipts lock").len()
        }
    }

    #[async_trait]
    impl ReceiptSink for RecordingReceiptSink {
        async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
            self.receipts
                .lock()
                .expect("receipts lock")
                .push(receipt.clone());
            Ok(())
        }
    }

    /// Deterministic mock wrapper around [`FakeSandboxProvider`] adding call counters, optional
    /// `max_resources` ceilings, and optional custom `HourglassError` injection (including errors
    /// without pre-attached receipts).
    struct InstrumentedProvider {
        inner: FakeSandboxProvider,
        ceiling: Option<ResourceSpec>,
        direct_error: Option<HourglassError>,
        create_calls: AtomicUsize,
        spawn_worker_calls: AtomicUsize,
    }

    impl InstrumentedProvider {
        fn new(inner: FakeSandboxProvider) -> Self {
            Self {
                inner,
                ceiling: None,
                direct_error: None,
                create_calls: AtomicUsize::new(0),
                spawn_worker_calls: AtomicUsize::new(0),
            }
        }

        fn with_ceiling(mut self, ceiling: ResourceSpec) -> Self {
            self.ceiling = Some(ceiling);
            self
        }

        fn with_direct_error(mut self, err: HourglassError) -> Self {
            self.direct_error = Some(err);
            self
        }

        fn total_provision_calls(&self) -> usize {
            self.create_calls.load(Ordering::SeqCst)
                + self.spawn_worker_calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl SandboxProvider for InstrumentedProvider {
        fn capabilities(&self) -> &CapabilityDescriptor {
            self.inner.capabilities()
        }

        fn max_resources(&self) -> Option<ResourceSpec> {
            self.ceiling.clone()
        }

        async fn create(
            &self,
            req: &CreateSandboxRequest,
        ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
            self.create_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(err) = &self.direct_error {
                return Err(err.clone());
            }
            self.inner.create(req).await
        }

        async fn spawn_worker(
            &self,
            req: &CreateSandboxRequest,
        ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
            self.spawn_worker_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(err) = &self.direct_error {
                return Err(err.clone());
            }
            self.inner.spawn_worker(req).await
        }

        async fn exec(
            &self,
            sandbox_id: &str,
            req: &ExecRequest,
        ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
            self.inner.exec(sandbox_id, req).await
        }

        async fn write_file(
            &self,
            sandbox_id: &str,
            req: &FileWriteRequest,
        ) -> Result<OutcomeEnvelope<()>, HourglassError> {
            self.inner.write_file(sandbox_id, req).await
        }

        async fn read_file(
            &self,
            sandbox_id: &str,
            path: &str,
        ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
            self.inner.read_file(sandbox_id, path).await
        }

        async fn status(
            &self,
            sandbox_id: &str,
        ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
            self.inner.status(sandbox_id).await
        }

        async fn drain(
            &self,
            sandbox_id: &str,
        ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
            self.inner.drain(sandbox_id).await
        }

        async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
            self.inner.destroy(sandbox_id).await
        }
    }

    fn make_caps(
        provider_id: &str,
        os_environment: OsEnvironment,
        isolation_tier: IsolationTier,
        egress_modes: Vec<EgressCapability>,
        command_mode: bool,
        worker_mode: bool,
    ) -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: provider_id.to_string(),
            os_environment,
            isolation_tier,
            egress_modes,
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: false,
            snapshot_pause_supported: false,
            command_mode,
            worker_mode,
            gpu_models: Vec::new(),
            max_gpus: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_gpu_caps(
        provider_id: &str,
        os_environment: OsEnvironment,
        isolation_tier: IsolationTier,
        egress_modes: Vec<EgressCapability>,
        command_mode: bool,
        worker_mode: bool,
        gpu_models: Vec<&str>,
        max_gpus: u32,
    ) -> CapabilityDescriptor {
        CapabilityDescriptor {
            gpu_models: gpu_models.into_iter().map(str::to_string).collect(),
            max_gpus,
            ..make_caps(
                provider_id,
                os_environment,
                isolation_tier,
                egress_modes,
                command_mode,
                worker_mode,
            )
        }
    }

    #[tokio::test]
    async fn capability_gate_blocks_ineligible_providers_across_all_strategies() {
        // 1. Container local provider: fails MicroVm floor & small resource ceiling
        let docker = Arc::new(
            InstrumentedProvider::new(FakeSandboxProvider::with_capabilities(
                make_caps(
                    "docker",
                    OsEnvironment::Linux,
                    IsolationTier::Container,
                    vec![EgressCapability::None, EgressCapability::Full],
                    true,
                    true,
                ),
                BillingModel::Local,
            ))
            .with_ceiling(ResourceSpec {
                vcpu: 2.0,
                memory_mb: 2048,
                disk_mb: Some(4096),
                gpu: None,
            }),
        );

        // 2. IsolateRuntime provider: fails OsEnvironment::Linux requirement
        let isolate = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::with_capabilities(
                make_caps(
                    "isolate",
                    OsEnvironment::IsolateRuntime,
                    IsolationTier::V8Isolate,
                    vec![EgressCapability::None],
                    true,
                    false,
                ),
                BillingModel::ActiveCpu,
            ),
        ));

        // 3. E2B MicroVm Command-only provider without Allowlist egress: fails Worker mode & Allowlist egress
        let e2b = Arc::new(
            InstrumentedProvider::new(FakeSandboxProvider::with_capabilities(
                make_caps(
                    "e2b",
                    OsEnvironment::Linux,
                    IsolationTier::MicroVm,
                    vec![EgressCapability::None, EgressCapability::Full],
                    true,
                    false,
                ),
                BillingModel::Uptime,
            ))
            .with_ceiling(ResourceSpec {
                vcpu: 2.0,
                memory_mb: 4096,
                disk_mb: Some(8192),
                gpu: None,
            }),
        );

        // 4. Fly MicroVm provider supporting Linux, Worker, Allowlist, and 8 vCPU / 16 GiB ceiling
        let fly = Arc::new(
            InstrumentedProvider::new(FakeSandboxProvider::with_capabilities(
                make_caps(
                    "fly",
                    OsEnvironment::Linux,
                    IsolationTier::MicroVm,
                    vec![
                        EgressCapability::None,
                        EgressCapability::Allowlist,
                        EgressCapability::Full,
                    ],
                    true,
                    true,
                ),
                BillingModel::Uptime,
            ))
            .with_ceiling(ResourceSpec {
                vcpu: 8.0,
                memory_mb: 16384,
                disk_mb: Some(32768),
                gpu: None,
            }),
        );

        let sink = Arc::new(RecordingReceiptSink::default());
        let router = SandboxRouter::builder()
            .providers([
                Arc::clone(&docker) as Arc<dyn SandboxProvider>,
                Arc::clone(&isolate) as Arc<dyn SandboxProvider>,
                Arc::clone(&e2b) as Arc<dyn SandboxProvider>,
                Arc::clone(&fly) as Arc<dyn SandboxProvider>,
            ])
            .receipt_sink(Arc::clone(&sink) as Arc<dyn ReceiptSink>)
            .build();

        // Check individual gate dimensions:
        // (a) min_isolation_tier = MicroVm -> excludes docker & isolate
        let mut tier_req = CreateSandboxRequest::command("alpine:3.20");
        tier_req.capabilities.min_isolation_tier = Some(IsolationTier::MicroVm);
        let eligible_ids: Vec<&str> = router
            .eligible_providers(&tier_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(eligible_ids, vec!["e2b", "fly"]);

        // (b) os_environment = IsolateRuntime -> only isolate passes
        let mut os_req = CreateSandboxRequest::command("worker.js");
        os_req.capabilities.os_environment = Some(OsEnvironment::IsolateRuntime);
        let os_ids: Vec<&str> = router
            .eligible_providers(&os_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(os_ids, vec!["isolate"]);

        // (c) WorkloadMode::Worker -> excludes isolate and e2b (worker_mode = false)
        let worker_req = CreateSandboxRequest::worker("alpine:3.20", vec!["/bin/sh".into()]);
        let worker_ids: Vec<&str> = router
            .eligible_providers(&worker_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(worker_ids, vec!["docker", "fly"]);

        // (d) EgressPolicy::Allowlist -> only fly advertises EgressCapability::Allowlist
        let mut egress_req = CreateSandboxRequest::command("alpine:3.20");
        egress_req.egress = EgressPolicy::Allowlist(vec!["api.openai.com".into()]);
        let egress_ids: Vec<&str> = router
            .eligible_providers(&egress_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(egress_ids, vec!["fly"]);

        // (e) max_resources -> requesting 4 vCPU excludes docker (max 2) & e2b (max 2)
        let mut res_req = CreateSandboxRequest::command("alpine:3.20");
        res_req.capabilities.os_environment = Some(OsEnvironment::Linux);
        res_req.resources = ResourceSpec {
            vcpu: 4.0,
            memory_mb: 8192,
            disk_mb: Some(16384),
            gpu: None,
        };
        let res_ids: Vec<&str> = router
            .eligible_providers(&res_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(res_ids, vec!["fly"]);

        // Verify NONE of Explicit, FallbackChain, or WeightedSplit can ever route to ineligible
        // providers (`docker`, `isolate`, `e2b`) on a strict MicroVm + Worker + Allowlist + 4 vCPU request:
        let mut strict_req = CreateSandboxRequest::worker("alpine:3.20", vec!["runner".into()]);
        strict_req.capabilities.os_environment = Some(OsEnvironment::Linux);
        strict_req.capabilities.min_isolation_tier = Some(IsolationTier::MicroVm);
        strict_req.egress = EgressPolicy::Allowlist(vec!["registry.npmjs.org".into()]);
        strict_req.resources = ResourceSpec::new(4.0, 8192);

        // 1. Explicit targeting ineligible `docker` MUST fail at RouteSelect and never touch `docker`
        let explicit_ineligible = RoutingStrategySpec::Explicit {
            provider: "docker".into(),
        };
        let err = router
            .create(&strict_req, Some(&explicit_ineligible))
            .await
            .expect_err("Explicit must never bypass Capability Gate");
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::RouteSelect);
        assert_eq!(docker.total_provision_calls(), 0);

        // 2. FallbackChain containing only ineligible providers MUST fail at RouteSelect
        let chain_ineligible = RoutingStrategySpec::FallbackChain {
            providers: vec!["docker".into(), "isolate".into(), "e2b".into()],
        };
        let err = router
            .create(&strict_req, Some(&chain_ineligible))
            .await
            .expect_err("FallbackChain must fail if no chain member passed Capability Gate");
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::RouteSelect);

        // 3. WeightedSplit containing only ineligible providers MUST fail at RouteSelect
        let split_ineligible = RoutingStrategySpec::WeightedSplit {
            weights: BTreeMap::from([
                ("docker".to_string(), 50),
                ("isolate".to_string(), 25),
                ("e2b".to_string(), 25),
            ]),
        };
        let err = router
            .create(&strict_req, Some(&split_ineligible))
            .await
            .expect_err("WeightedSplit must fail if no weighted member passed Capability Gate");
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::RouteSelect);

        // 4. FallbackChain `[docker, e2b, fly]` skips ineligible `docker` & `e2b` and routes to `fly`
        let chain_mixed = RoutingStrategySpec::FallbackChain {
            providers: vec!["docker".into(), "e2b".into(), "fly".into()],
        };
        let created = router
            .create(&strict_req, Some(&chain_mixed))
            .await
            .expect("fly satisfies all capability requirements");
        assert_eq!(created.data.provider_id, "fly");
        assert_eq!(docker.total_provision_calls(), 0);
        assert_eq!(isolate.total_provision_calls(), 0);
        assert_eq!(e2b.total_provision_calls(), 0);
        assert_eq!(fly.total_provision_calls(), 1);

        // 5. Impossible resource request (64 vCPU > fly's 8 vCPU ceiling) fails at CapabilityGate
        let mut impossible_req = strict_req.clone();
        impossible_req.resources = ResourceSpec::new(64.0, 65536);
        let gate_err = router
            .create(&impossible_req, Some(&chain_mixed))
            .await
            .expect_err("impossible resource request must fail at CapabilityGate");
        assert_eq!(gate_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(gate_err.diagnostic_step(), DiagnosticStep::CapabilityGate);

        // Verify all 4 failed gate/route attempts + 1 winning attempt emitted scrubbed receipts (5 total)
        let recorded = sink.snapshot();
        assert_eq!(recorded.len(), 5);
        assert_eq!(recorded[4].operation, SandboxOperation::RouteGate);
        assert!(!recorded[4].outcome.ok);
        assert_eq!(
            recorded[4].outcome.failure_code,
            Some(FailureCode::CapabilityUnsatisfied)
        );
        assert_eq!(
            recorded[4].outcome.diagnostic_step,
            Some(DiagnosticStep::CapabilityGate)
        );
    }

    #[tokio::test]
    async fn fallback_chain_fails_over_on_retryable_errors_and_halts_on_auth_failed() {
        let catalog = PricingCatalog::builtin().expect("builtin pricing catalog");

        // Case 1: Primary (`fly`) fails with 429 QuotaExceeded -> emits receipt #1 -> fails over
        // to secondary (`cloudflare`) -> succeeds and emits enriched receipt #2.
        let fly_quota = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::new("fly").with_failure_injection(FakeFailureInjection {
                status_code: 429,
                step: DiagnosticStep::Provision,
                raw_upstream_body: "rate limit exceeded".into(),
            }),
        ));
        let cf_ok = Arc::new(InstrumentedProvider::new(FakeSandboxProvider::new(
            "cloudflare",
        )));
        let sink_quota = Arc::new(RecordingReceiptSink::default());

        let chain_spec = RoutingStrategySpec::FallbackChain {
            providers: vec!["fly".into(), "cloudflare".into()],
        };
        let router_quota = SandboxRouter::builder()
            .providers([
                Arc::clone(&fly_quota) as Arc<dyn SandboxProvider>,
                Arc::clone(&cf_ok) as Arc<dyn SandboxProvider>,
            ])
            .receipt_sink(Arc::clone(&sink_quota) as Arc<dyn ReceiptSink>)
            .pricing_catalog(catalog.clone())
            .default_strategy(chain_spec.clone())
            .build();

        let req = CreateSandboxRequest::command("alpine:3.20");
        let won = router_quota
            .create(&req, None)
            .await
            .expect("QuotaExceeded on primary must fail over to secondary");
        assert_eq!(won.data.provider_id, "cloudflare");
        assert_eq!(fly_quota.total_provision_calls(), 1);
        assert_eq!(cf_ok.total_provision_calls(), 1);

        let receipts = sink_quota.snapshot();
        assert_eq!(receipts.len(), 2);
        assert_eq!(receipts[0].provider, "fly");
        assert!(!receipts[0].outcome.ok);
        assert_eq!(
            receipts[0].outcome.failure_code,
            Some(FailureCode::QuotaExceeded)
        );
        assert_eq!(
            receipts[0].cost.pricing_catalog_version,
            DEFAULT_PRICING_CATALOG_VERSION
        );
        assert_eq!(receipts[1].provider, "cloudflare");
        assert!(receipts[1].outcome.ok);
        assert!(receipts[1].cost.catalog_estimated_cost_usd > 0.0);
        assert_eq!(receipts[1].cost.billing_model, BillingModel::ActiveCpu);

        // Case 2: Primary (`e2b`) fails with 503 Provider5xx -> fails over to `docker` -> succeeds.
        let e2b_503 = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::new("e2b").with_failure_injection(FakeFailureInjection {
                status_code: 503,
                step: DiagnosticStep::Provision,
                raw_upstream_body: "upstream 503 unavailable".into(),
            }),
        ));
        let docker_ok = Arc::new(InstrumentedProvider::new(FakeSandboxProvider::new(
            "docker",
        )));
        let sink_503 = Arc::new(RecordingReceiptSink::default());
        let router_503 = SandboxRouter::builder()
            .providers([
                Arc::clone(&e2b_503) as Arc<dyn SandboxProvider>,
                Arc::clone(&docker_ok) as Arc<dyn SandboxProvider>,
            ])
            .receipt_sink(Arc::clone(&sink_503) as Arc<dyn ReceiptSink>)
            .pricing_catalog(catalog.clone())
            .default_strategy(RoutingStrategySpec::FallbackChain {
                providers: vec!["e2b".into(), "docker".into()],
            })
            .build();

        let won_503 = router_503
            .create(&req, None)
            .await
            .expect("Provider5xx on primary must fail over to secondary");
        assert_eq!(won_503.data.provider_id, "docker");
        assert_eq!(sink_503.len(), 2);
        assert_eq!(
            sink_503.snapshot()[0].outcome.failure_code,
            Some(FailureCode::Provider5xx)
        );

        // Case 3: Non-retryable `AuthFailed` (401) MUST stop immediately without calling secondary!
        let fly_auth_fail = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::new("fly").with_failure_injection(FakeFailureInjection {
                status_code: 401,
                step: DiagnosticStep::Auth,
                raw_upstream_body: "invalid api token".into(),
            }),
        ));
        let cf_untouched = Arc::new(InstrumentedProvider::new(FakeSandboxProvider::new(
            "cloudflare",
        )));
        let sink_auth = Arc::new(RecordingReceiptSink::default());
        let router_auth = SandboxRouter::builder()
            .providers([
                Arc::clone(&fly_auth_fail) as Arc<dyn SandboxProvider>,
                Arc::clone(&cf_untouched) as Arc<dyn SandboxProvider>,
            ])
            .receipt_sink(Arc::clone(&sink_auth) as Arc<dyn ReceiptSink>)
            .pricing_catalog(catalog.clone())
            .default_strategy(chain_spec)
            .build();

        let auth_err = router_auth
            .create(&req, None)
            .await
            .expect_err("AuthFailed must NOT fail over");
        assert_eq!(auth_err.failure_code(), FailureCode::AuthFailed);
        assert_eq!(fly_auth_fail.total_provision_calls(), 1);
        assert_eq!(
            cf_untouched.total_provision_calls(),
            0,
            "secondary provider must never be invoked after non-retryable AuthFailed"
        );
        assert_eq!(sink_auth.len(), 1);
        assert_eq!(
            sink_auth.snapshot()[0].outcome.failure_code,
            Some(FailureCode::AuthFailed)
        );

        // Case 4: Non-retryable error without pre-attached receipt (`ImagePullFailed`) synthesizes
        // a catalog-stamped failure receipt and halts without failing over.
        let fly_img_fail = Arc::new(
            InstrumentedProvider::new(FakeSandboxProvider::new("fly")).with_direct_error(
                HourglassError::provider(
                    "fly",
                    FailureCode::ImagePullFailed,
                    DiagnosticStep::Provision,
                ),
            ),
        );
        let docker_untouched = Arc::new(InstrumentedProvider::new(FakeSandboxProvider::new(
            "docker",
        )));
        let sink_img = Arc::new(RecordingReceiptSink::default());
        let router_img = SandboxRouter::builder()
            .providers([
                Arc::clone(&fly_img_fail) as Arc<dyn SandboxProvider>,
                Arc::clone(&docker_untouched) as Arc<dyn SandboxProvider>,
            ])
            .receipt_sink(Arc::clone(&sink_img) as Arc<dyn ReceiptSink>)
            .pricing_catalog(catalog)
            .default_strategy(RoutingStrategySpec::FallbackChain {
                providers: vec!["fly".into(), "docker".into()],
            })
            .build();

        let img_err = router_img
            .create(&req, None)
            .await
            .expect_err("ImagePullFailed is non-retryable per error.rs contract");
        assert_eq!(img_err.failure_code(), FailureCode::ImagePullFailed);
        assert_eq!(docker_untouched.total_provision_calls(), 0);
        assert_eq!(sink_img.len(), 1);
        let synthesized = &sink_img.snapshot()[0];
        assert_eq!(synthesized.provider, "fly");
        assert_eq!(
            synthesized.cost.pricing_catalog_version,
            DEFAULT_PRICING_CATALOG_VERSION
        );

        // Case 5: `Explicit` makes a single attempt and does NOT fail over even on `QuotaExceeded`.
        let fly_explicit_429 = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::new("fly").with_failure_injection(FakeFailureInjection {
                status_code: 429,
                step: DiagnosticStep::Provision,
                raw_upstream_body: "quota".into(),
            }),
        ));
        let docker_spare = Arc::new(InstrumentedProvider::new(FakeSandboxProvider::new(
            "docker",
        )));
        let router_explicit = SandboxRouter::with_defaults(vec![
            Arc::clone(&fly_explicit_429) as Arc<dyn SandboxProvider>,
            Arc::clone(&docker_spare) as Arc<dyn SandboxProvider>,
        ]);
        let exp_err = router_explicit
            .create(
                &req,
                Some(&RoutingStrategySpec::Explicit {
                    provider: "fly".into(),
                }),
            )
            .await
            .expect_err("Explicit must not fail over");
        assert_eq!(exp_err.failure_code(), FailureCode::QuotaExceeded);
        assert_eq!(docker_spare.total_provision_calls(), 0);
    }

    #[tokio::test]
    async fn weighted_split_distribution_validation_and_subset_renormalization() {
        // 1. Weight validation: empty map and zero weights are rejected.
        assert!(WeightedSplitStrategy::new(BTreeMap::new()).is_err());
        assert!(WeightedSplitStrategy::new(BTreeMap::from([
            ("docker".to_string(), 90),
            ("fly".to_string(), 0),
        ]))
        .is_err());
        assert!(WeightedSplitStrategy::new(BTreeMap::from([(String::new(), 10)])).is_err());

        // 2. Deterministic seeded 90/10 distribution over 1,000 calls.
        let docker = FakeSandboxProvider::with_capabilities(
            make_caps(
                "docker",
                OsEnvironment::Linux,
                IsolationTier::Container,
                vec![EgressCapability::None, EgressCapability::Full],
                true,
                true,
            ),
            BillingModel::Local,
        );
        let fly = FakeSandboxProvider::with_capabilities(
            make_caps(
                "fly",
                OsEnvironment::Linux,
                IsolationTier::MicroVm,
                vec![EgressCapability::None, EgressCapability::Full],
                true,
                true,
            ),
            BillingModel::Uptime,
        );
        let cloudflare = FakeSandboxProvider::with_capabilities(
            make_caps(
                "cloudflare",
                OsEnvironment::Linux,
                IsolationTier::MicroVm,
                vec![EgressCapability::None, EgressCapability::Full],
                true,
                true,
            ),
            BillingModel::ActiveCpu,
        );

        let eligible_two: Vec<&dyn SandboxProvider> = vec![&fly, &cloudflare];
        let req = CreateSandboxRequest::command("alpine:3.20");

        let seeded = WeightedSplitStrategy::with_seed(
            BTreeMap::from([("fly".to_string(), 90), ("cloudflare".to_string(), 10)]),
            20_261_128,
        )
        .expect("valid 90/10 seeded strategy");

        let mut fly_hits = 0usize;
        let mut cf_hits = 0usize;
        for _ in 0..1_000 {
            let candidates = seeded
                .select_candidates(&eligible_two, &req)
                .expect("90/10 select_candidates");
            assert_eq!(candidates.len(), 2);
            assert_ne!(candidates[0].provider_id(), candidates[1].provider_id());
            match candidates[0].provider_id() {
                "fly" => fly_hits += 1,
                "cloudflare" => cf_hits += 1,
                other => panic!("unexpected provider {other}"),
            }
        }
        assert_eq!(fly_hits + cf_hits, 1_000);
        assert!(
            (860..=940).contains(&fly_hits),
            "expected ~900 fly selections on 90/10 split, got {fly_hits}"
        );
        assert!(
            (60..=140).contains(&cf_hits),
            "expected ~100 cloudflare selections on 90/10 split, got {cf_hits}"
        );

        // 3. Atomic round-robin 90/10 hits exact 900 / 100 over 1,000 calls.
        let rr = WeightedSplitStrategy::round_robin(BTreeMap::from([
            ("fly".to_string(), 90),
            ("cloudflare".to_string(), 10),
        ]))
        .expect("valid round-robin strategy");
        let mut rr_fly = 0usize;
        for _ in 0..1_000 {
            if rr.select(&eligible_two, &req).unwrap().provider_id() == "fly" {
                rr_fly += 1;
            }
        }
        assert_eq!(rr_fly, 900);

        // 4. Subset re-normalization when `docker` (weight 80, Container) fails `MicroVm` gate:
        // remaining weights `fly: 15` and `cloudflare: 5` re-normalize cleanly to 75% / 25%!
        let all_providers: Vec<&dyn SandboxProvider> = vec![&docker, &fly, &cloudflare];
        let mut microvm_req = CreateSandboxRequest::command("alpine:3.20");
        microvm_req.capabilities.min_isolation_tier = Some(IsolationTier::MicroVm);
        let gated_microvm = filter_eligible_providers(&all_providers, &microvm_req);
        assert_eq!(gated_microvm.len(), 2);

        let subset_seeded = WeightedSplitStrategy::with_seed(
            BTreeMap::from([
                ("docker".to_string(), 80),
                ("fly".to_string(), 15),
                ("cloudflare".to_string(), 5),
            ]),
            42,
        )
        .expect("valid 80/15/5 strategy");

        let mut renorm_docker = 0usize;
        let mut renorm_fly = 0usize;
        let mut renorm_cf = 0usize;
        for _ in 0..1_000 {
            let candidates = subset_seeded
                .select_candidates(&gated_microvm, &microvm_req)
                .expect("subset select_candidates");
            assert_eq!(candidates.len(), 2);
            for c in &candidates {
                assert_ne!(c.provider_id(), "docker");
            }
            match candidates[0].provider_id() {
                "docker" => renorm_docker += 1,
                "fly" => renorm_fly += 1,
                "cloudflare" => renorm_cf += 1,
                other => panic!("unexpected provider {other}"),
            }
        }
        assert_eq!(renorm_docker, 0);
        assert!(
            (690..=810).contains(&renorm_fly),
            "expected ~750 fly selections after 15/(15+5) subset renormalization, got {renorm_fly}"
        );
        assert!(
            (190..=310).contains(&renorm_cf),
            "expected ~250 cloudflare selections after 5/(15+5) renormalization, got {renorm_cf}"
        );

        // 5. End-to-end 90/10 statistical distribution through `SandboxRouter::create` over 1,000 calls.
        let router_fly = Arc::new(InstrumentedProvider::new(FakeSandboxProvider::new("fly")));
        let router_cf = Arc::new(InstrumentedProvider::new(FakeSandboxProvider::new(
            "cloudflare",
        )));
        let split_spec = RoutingStrategySpec::WeightedSplit {
            weights: BTreeMap::from([("fly".to_string(), 90), ("cloudflare".to_string(), 10)]),
        };
        let router = SandboxRouter::builder()
            .providers([
                Arc::clone(&router_fly) as Arc<dyn SandboxProvider>,
                Arc::clone(&router_cf) as Arc<dyn SandboxProvider>,
            ])
            .default_strategy(split_spec)
            .build();

        for _ in 0..1_000 {
            router
                .create(&req, None)
                .await
                .expect("router weighted_split create");
        }
        let router_fly_calls = router_fly.total_provision_calls();
        let router_cf_calls = router_cf.total_provision_calls();
        assert_eq!(router_fly_calls + router_cf_calls, 1_000);
        assert!(
            (840..=960).contains(&router_fly_calls),
            "expected ~900 router fly calls on 90/10 split, got {router_fly_calls}"
        );
        assert!(
            (40..=160).contains(&router_cf_calls),
            "expected ~100 router cloudflare calls on 90/10 split, got {router_cf_calls}"
        );
    }

    #[tokio::test]
    async fn cheapest_strategy_is_cleanly_rejected_in_v0_1_0() {
        let spec_err = match strategy_from_spec(&RoutingStrategySpec::Cheapest) {
            Ok(_) => panic!("RoutingStrategySpec::Cheapest must be rejected in v0.1.0"),
            Err(err) => err,
        };
        assert_eq!(spec_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(spec_err.diagnostic_step(), DiagnosticStep::RouteSelect);
        assert!(matches!(
            spec_err.config_error,
            Some(ConfigErrorKind::InvalidStrategyConfig { .. })
        ));

        let docker = FakeSandboxProvider::new("docker");
        let eligible: Vec<&dyn SandboxProvider> = vec![&docker];
        let req = CreateSandboxRequest::command("alpine:3.20");
        let Err(direct_err) = CheapestStrategy.select(&eligible, &req) else {
            panic!("CheapestStrategy::select must reject");
        };
        assert_eq!(
            direct_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        let Err(candidates_err) = CheapestStrategy.select_candidates(&eligible, &req) else {
            panic!("CheapestStrategy::select_candidates must reject");
        };
        assert_eq!(
            candidates_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );

        let sink = Arc::new(RecordingReceiptSink::default());
        let router = SandboxRouter::builder()
            .provider(Arc::new(FakeSandboxProvider::new("docker")))
            .receipt_sink(Arc::clone(&sink) as Arc<dyn ReceiptSink>)
            .build();

        let router_err = router
            .create(&req, Some(&RoutingStrategySpec::Cheapest))
            .await
            .expect_err("SandboxRouter must reject Cheapest strategy");
        assert_eq!(
            router_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(router_err.diagnostic_step(), DiagnosticStep::RouteSelect);
        assert_eq!(sink.len(), 1);
        assert_eq!(sink.snapshot()[0].operation, SandboxOperation::RouteGate);
        assert!(!sink.snapshot()[0].outcome.ok);
    }

    #[tokio::test]
    async fn router_full_lifecycles_registry_cleanup_and_canary_secret_scrubbing() {
        let canary = DEFAULT_CANARY_SECRET;

        let failing_primary = Arc::new(FakeSandboxProvider::new("fly").with_failure_injection(
            FakeFailureInjection {
                status_code: 502,
                step: DiagnosticStep::Provision,
                raw_upstream_body: format!(
                    r#"{{"upstream_error":"container crash with env={canary} and token={canary}"}}"#
                ),
            },
        ));
        let healthy_docker = Arc::new(FakeSandboxProvider::new("docker"));
        let healthy_cf = Arc::new(FakeSandboxProvider::new("cloudflare"));
        let sink = Arc::new(RecordingReceiptSink::default());

        let router = SandboxRouter::builder()
            .providers([
                failing_primary as Arc<dyn SandboxProvider>,
                Arc::clone(&healthy_docker) as Arc<dyn SandboxProvider>,
                Arc::clone(&healthy_cf) as Arc<dyn SandboxProvider>,
            ])
            .receipt_sink(Arc::clone(&sink) as Arc<dyn ReceiptSink>)
            .default_strategy(RoutingStrategySpec::FallbackChain {
                providers: vec!["fly".into(), "cloudflare".into()],
            })
            .build();

        // 1. Command lifecycle with canary in guest env + upstream 502 error body on `fly`
        // failing over to `cloudflare`.
        let mut cmd_req = CreateSandboxRequest::command("alpine:3.20");
        cmd_req.env.insert("AGENT_SECRET_TOKEN", canary);
        assert_no_canary_leak(&cmd_req, canary, "router create request");

        let created = router
            .create(&cmd_req, None)
            .await
            .expect("failover create succeeds on cloudflare");
        assert_no_canary_leak(&created, canary, "router create envelope");
        assert_eq!(created.data.provider_id, "cloudflare");
        let sbx_id = created.data.sandbox_id.clone();
        assert_eq!(
            router.owner_provider_id(&sbx_id).as_deref(),
            Some("cloudflare")
        );

        let write_env = router
            .write_file(
                &sbx_id,
                &FileWriteRequest {
                    path: "/workspace/hello.txt".into(),
                    contents: b"router-ok".to_vec(),
                },
            )
            .await
            .expect("router write_file");
        assert_no_canary_leak(&write_env, canary, "router write_file envelope");

        let read_env = router
            .read_file(&sbx_id, "/workspace/hello.txt")
            .await
            .expect("router read_file");
        assert_eq!(read_env.data.contents, b"router-ok");
        assert_no_canary_leak(&read_env, canary, "router read_file envelope");

        // Also verify explicit `(provider_id, sandbox_id)` lookup (`read_file_on`).
        let read_explicit = router
            .read_file_on("cloudflare", &sbx_id, "/workspace/hello.txt")
            .await
            .expect("router read_file_on");
        assert_eq!(read_explicit.data.contents, b"router-ok");

        let mut exec_req = ExecRequest::new(["/bin/sh", "-c", "printf 'exec-ok'"]);
        exec_req.env.insert("EXEC_CANARY_SECRET", canary);
        let exec_env = router.exec(&sbx_id, &exec_req).await.expect("router exec");
        assert_eq!(exec_env.data.stdout_utf8_lossy(), "exec-ok");
        assert_eq!(
            exec_env.receipt.measurement_vantage,
            MeasurementVantage::InPath
        );
        assert_no_canary_leak(&exec_env, canary, "router exec envelope");

        let status_env = router.status(&sbx_id).await.expect("router status");
        assert_eq!(status_env.data.state, SandboxState::Running);
        assert_no_canary_leak(&status_env, canary, "router status envelope");

        let destroy_env = router.destroy(&sbx_id).await.expect("router destroy");
        assert_no_canary_leak(&destroy_env, canary, "router destroy envelope");
        assert!(
            router.owner_provider_id(&sbx_id).is_none(),
            "sandbox_id must be removed from router registry upon destroy"
        );

        // Subsequent status after destroy fails with SandboxNotFound and emits a failure receipt.
        let post_destroy_err = router
            .status(&sbx_id)
            .await
            .expect_err("destroyed sandbox must not remain routable");
        assert_eq!(post_destroy_err.failure_code(), FailureCode::Aborted);
        assert_error_no_canary_leak(&post_destroy_err, canary, "post-destroy status error");

        // 2. Worker lifecycle (`spawn_worker` -> `status` -> `drain` -> `destroy`) verifying
        // OutOfBand vantage and canary redaction.
        let mut worker_req = CreateSandboxRequest::worker(
            "alpine:3.20",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        );
        worker_req.env.insert("WORKER_DAEMON_SECRET", canary);

        let spawned = router
            .spawn_worker(
                &worker_req,
                Some(&RoutingStrategySpec::Explicit {
                    provider: "docker".into(),
                }),
            )
            .await
            .expect("router spawn_worker on docker");
        assert_eq!(spawned.data.mode, WorkloadMode::Worker);
        assert_eq!(
            spawned.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        assert_no_canary_leak(&spawned, canary, "router spawn_worker envelope");
        let worker_id = spawned.data.sandbox_id.clone();

        let worker_status = router.status(&worker_id).await.expect("worker status");
        assert_eq!(
            worker_status.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        let drained = router.drain(&worker_id).await.expect("worker drain");
        assert_eq!(drained.data.state, SandboxState::Draining);
        assert_eq!(
            drained.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        let worker_destroyed = router.destroy(&worker_id).await.expect("worker destroy");
        assert_eq!(
            worker_destroyed.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        assert!(router.owner_provider_id(&worker_id).is_none());

        // 3. Terminal upstream error containing canary on Explicit `fly` call.
        let terminal_err = router
            .create(
                &cmd_req,
                Some(&RoutingStrategySpec::Explicit {
                    provider: "fly".into(),
                }),
            )
            .await
            .expect_err("explicit fly must return upstream 502 error");
        assert_eq!(terminal_err.failure_code(), FailureCode::Provider5xx);
        assert_error_no_canary_leak(&terminal_err, canary, "router terminal upstream failure");

        // 4. Verify EVERY receipt emitted to `ReceiptSink` across all operations is 100% canary-free
        // and satisfies mode -> measurement_vantage invariants.
        let all_receipts = sink.snapshot();
        assert!(all_receipts.len() >= 13);
        for (idx, rcpt) in all_receipts.iter().enumerate() {
            assert_no_canary_leak(rcpt, canary, &format!("emitted sink receipt #{idx}"));
            assert_eq!(
                rcpt.measurement_vantage,
                rcpt.mode.measurement_vantage(),
                "receipt #{idx} measurement_vantage mismatch"
            );
            assert!(!rcpt.cost.pricing_catalog_version.is_empty());
        }
    }

    #[test]
    fn explicit_and_fallback_chain_validation_ordering_and_deduplication() {
        assert!(ExplicitStrategy::try_new("").is_err());
        assert!(ExplicitStrategy::try_new("   ").is_err());
        assert!(FallbackChainStrategy::try_new(Vec::new()).is_err());
        assert!(FallbackChainStrategy::try_new(vec!["docker".into(), " ".into()]).is_err());

        let docker = FakeSandboxProvider::new("docker");
        let fly = FakeSandboxProvider::new("fly");
        let cloudflare = FakeSandboxProvider::new("cloudflare");
        let eligible: Vec<&dyn SandboxProvider> = vec![&docker, &fly, &cloudflare];
        let req = CreateSandboxRequest::command("alpine:3.20");

        let explicit = ExplicitStrategy::new("fly");
        assert_eq!(explicit.name(), "explicit");
        assert_eq!(
            explicit.select(&eligible, &req).unwrap().provider_id(),
            "fly"
        );

        let chain = FallbackChainStrategy::new(vec![
            "cloudflare".into(),
            "docker".into(),
            "cloudflare".into(),
        ]);
        assert_eq!(chain.name(), "fallback_chain");
        let candidates = chain.select_candidates(&eligible, &req).unwrap();
        let ids: Vec<&str> = candidates.into_iter().map(|p| p.provider_id()).collect();
        assert_eq!(ids, vec!["cloudflare", "docker"]);
    }

    #[tokio::test]
    async fn router_strategy_precedence_and_explicit_provider_lifecycle_methods() {
        let docker = Arc::new(FakeSandboxProvider::new("docker"));
        let fly = Arc::new(FakeSandboxProvider::new("fly"));
        let cloudflare = Arc::new(FakeSandboxProvider::new("cloudflare"));
        let sink = Arc::new(RecordingReceiptSink::default());

        let router = SandboxRouter::builder()
            .providers([
                docker as Arc<dyn SandboxProvider>,
                fly as Arc<dyn SandboxProvider>,
                cloudflare as Arc<dyn SandboxProvider>,
            ])
            .receipt_sink(Arc::clone(&sink) as Arc<dyn ReceiptSink>)
            .default_strategy(RoutingStrategySpec::Explicit {
                provider: "docker".into(),
            })
            .build();

        assert_eq!(router.capability_descriptors().len(), 3);

        // 1. Default strategy routes to `docker`.
        let base_req = CreateSandboxRequest::command("alpine:3.20");
        let c1 = router.create(&base_req, None).await.unwrap();
        assert_eq!(c1.data.provider_id, "docker");

        // 2. `req.strategy` overrides `default_strategy` (`fly`).
        let mut req_with_strat = CreateSandboxRequest::command("alpine:3.20");
        req_with_strat.strategy = Some(RoutingStrategySpec::Explicit {
            provider: "fly".into(),
        });
        let c2 = router.create(&req_with_strat, None).await.unwrap();
        assert_eq!(c2.data.provider_id, "fly");

        // 3. Explicit `strategy_override` argument overrides `req.strategy` (`cloudflare`).
        let c3 = router
            .create(
                &req_with_strat,
                Some(&RoutingStrategySpec::Explicit {
                    provider: "cloudflare".into(),
                }),
            )
            .await
            .unwrap();
        assert_eq!(c3.data.provider_id, "cloudflare");
        assert_eq!(router.active_sandboxes().len(), 3);

        // 4. Explicit `(provider_id, sandbox_id)` methods (`*_on`) + `UnknownProvider` error receipt.
        router
            .write_file_on(
                "cloudflare",
                &c3.data.sandbox_id,
                &FileWriteRequest {
                    path: "/workspace/item.txt".into(),
                    contents: b"explicit-provider".to_vec(),
                },
            )
            .await
            .unwrap();
        let exec_out = router
            .exec_on(
                "cloudflare",
                &c3.data.sandbox_id,
                &ExecRequest::new(["/bin/sh", "-c", "printf 'ok'"]),
            )
            .await
            .unwrap();
        assert_eq!(exec_out.data.stdout_utf8_lossy(), "ok");
        let st = router
            .status_on("cloudflare", &c3.data.sandbox_id)
            .await
            .unwrap();
        assert_eq!(st.data.state, SandboxState::Running);
        router
            .destroy_on("cloudflare", &c3.data.sandbox_id)
            .await
            .unwrap();
        assert_eq!(router.active_sandboxes().len(), 2);

        let unknown_err = router
            .status_on("nonexistent_provider", &c1.data.sandbox_id)
            .await
            .expect_err("unknown provider must fail");
        assert_eq!(
            unknown_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert!(unknown_err.receipt().is_some());
    }

    #[tokio::test]
    async fn gpu_capability_gate_skips_cpu_only_providers_and_fails_over_across_gpu_fleets() {
        let catalog = PricingCatalog::builtin().expect("builtin pricing catalog");

        let docker_cpu = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::with_capabilities(
                make_caps(
                    "docker",
                    OsEnvironment::Linux,
                    IsolationTier::Container,
                    vec![EgressCapability::None, EgressCapability::Full],
                    true,
                    true,
                ),
                BillingModel::Local,
            ),
        ));
        let e2b_cpu = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::with_capabilities(
                make_caps(
                    "e2b",
                    OsEnvironment::Linux,
                    IsolationTier::MicroVm,
                    vec![EgressCapability::None, EgressCapability::Full],
                    true,
                    false,
                ),
                BillingModel::Uptime,
            ),
        ));
        let modal_scarce = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::with_capabilities(
                make_gpu_caps(
                    "modal",
                    OsEnvironment::Linux,
                    IsolationTier::GVisor,
                    vec![EgressCapability::None, EgressCapability::Full],
                    true,
                    true,
                    vec!["T4", "L4", "A10G", "A100-40GB", "A100-80GB", "H100", "B200"],
                    8,
                ),
                BillingModel::ActiveCpu,
            )
            .with_failure_injection(FakeFailureInjection {
                status_code: 429,
                step: DiagnosticStep::Provision,
                raw_upstream_body: format!("H100 pool exhausted {DEFAULT_CANARY_SECRET}"),
            }),
        ));
        let tensorlake_gpu = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::with_capabilities(
                make_gpu_caps(
                    "tensorlake",
                    OsEnvironment::Linux,
                    IsolationTier::GVisor,
                    vec![EgressCapability::None, EgressCapability::Full],
                    true,
                    true,
                    vec!["T4", "L4", "A10G", "A100-40GB", "A100-80GB", "H100"],
                    8,
                ),
                BillingModel::ActiveCpu,
            ),
        ));
        let daytona_mid_gpu = Arc::new(InstrumentedProvider::new(
            FakeSandboxProvider::with_capabilities(
                make_gpu_caps(
                    "daytona",
                    OsEnvironment::Linux,
                    IsolationTier::Container,
                    vec![EgressCapability::None, EgressCapability::Full],
                    true,
                    true,
                    vec!["T4", "L4", "A10G"],
                    2,
                ),
                BillingModel::Uptime,
            ),
        ));

        let sink = Arc::new(RecordingReceiptSink::default());
        let router = SandboxRouter::builder()
            .providers([
                Arc::clone(&docker_cpu) as Arc<dyn SandboxProvider>,
                Arc::clone(&e2b_cpu) as Arc<dyn SandboxProvider>,
                Arc::clone(&modal_scarce) as Arc<dyn SandboxProvider>,
                Arc::clone(&tensorlake_gpu) as Arc<dyn SandboxProvider>,
                Arc::clone(&daytona_mid_gpu) as Arc<dyn SandboxProvider>,
            ])
            .receipt_sink(Arc::clone(&sink) as Arc<dyn ReceiptSink>)
            .pricing_catalog(catalog)
            .build();

        // 1. Requesting 2x H100 (or min_vram_gb = 80) excludes CPU-only (`docker`, `e2b`) and
        //    24 GiB-max `daytona`, leaving only `modal` and `tensorlake`.
        let mut h100_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        h100_req.resources = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("h100", 2));
        let eligible_ids: Vec<&str> = router
            .eligible_providers(&h100_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(eligible_ids, vec!["modal", "tensorlake"]);

        // 2. Explicit targeting CPU-only `e2b` fails at RouteSelect with zero calls to `e2b`.
        let cpu_err = router
            .create(
                &h100_req,
                Some(&RoutingStrategySpec::Explicit {
                    provider: "e2b".into(),
                }),
            )
            .await
            .expect_err("CPU-only provider must never receive GPU request");
        assert_eq!(cpu_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(cpu_err.diagnostic_step(), DiagnosticStep::RouteSelect);
        assert_eq!(e2b_cpu.total_provision_calls(), 0);

        // 3. FallbackChain `[docker, e2b, daytona, modal, tensorlake]` skips `docker`, `e2b`,
        //    and `daytona` at Capability Gate, hits `modal` (429 scarcity), and fails over to `tensorlake`!
        let chain = RoutingStrategySpec::FallbackChain {
            providers: vec![
                "docker".into(),
                "e2b".into(),
                "daytona".into(),
                "modal".into(),
                "tensorlake".into(),
            ],
        };
        let created = router
            .create(&h100_req, Some(&chain))
            .await
            .expect("H100 scarcity on modal must fail over to tensorlake");
        assert_eq!(created.data.provider_id, "tensorlake");
        assert_eq!(docker_cpu.total_provision_calls(), 0);
        assert_eq!(e2b_cpu.total_provision_calls(), 0);
        assert_eq!(daytona_mid_gpu.total_provision_calls(), 0);
        assert_eq!(modal_scarce.total_provision_calls(), 1);
        assert_eq!(tensorlake_gpu.total_provision_calls(), 1);
        assert_eq!(created.receipt.resources.gpu_model.as_deref(), Some("H100"));
        assert_eq!(created.receipt.resources.gpu_count, Some(2));
        assert!(created.receipt.resources.gpu_seconds.unwrap() > 0.0);
        assert!(created.receipt.cost.catalog_estimated_cost_usd > 0.0);

        // 4. Requesting B200 with min_vram_gb = 192 only matches `modal`; requesting 16x B200 (> max_gpus=8)
        //    fails at Stage 1 CapabilityGate.
        let mut impossible_gpu_req = h100_req.clone();
        impossible_gpu_req.resources.gpu = Some(GpuSpec::new("B200", 16));
        let gate_err = router
            .create(&impossible_gpu_req, Some(&chain))
            .await
            .expect_err("16 GPUs > max_gpus=8 must fail at CapabilityGate");
        assert_eq!(gate_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(gate_err.diagnostic_step(), DiagnosticStep::CapabilityGate);
        let gate_rcpt = gate_err.receipt().expect("attached RouteGate receipt");
        assert_eq!(gate_rcpt.resources.gpu_model.as_deref(), Some("B200"));
        assert_eq!(gate_rcpt.resources.gpu_count, Some(16));
        assert_eq!(gate_rcpt.resources.gpu_seconds, Some(0.0));

        // 5. Malformed GPU spec (`count == 0` or unsafe model) fails closed at CapabilityGate and scrubs model.
        let mut bad_gpu_req = CreateSandboxRequest::command("alpine:3.20");
        bad_gpu_req.resources.gpu = Some(GpuSpec {
            model: Some(format!("https://evil.example?leak={DEFAULT_CANARY_SECRET}")),
            count: 1,
            min_vram_gb: None,
        });
        let bad_err = router
            .create(&bad_gpu_req, Some(&chain))
            .await
            .expect_err("poisoned GPU model must fail closed");
        assert_error_no_canary_leak(&bad_err, DEFAULT_CANARY_SECRET, "poisoned GPU model gate");
        assert_eq!(bad_err.receipt().unwrap().resources.gpu_model, None);
    }

    struct BgReaperProvider {
        inner: FakeSandboxProvider,
        bg_sink: std::sync::RwLock<Option<Arc<dyn ReceiptSink>>>,
        exec_calls: AtomicUsize,
        write_calls: AtomicUsize,
        read_calls: AtomicUsize,
        status_calls: AtomicUsize,
        drain_calls: AtomicUsize,
        destroy_calls: AtomicUsize,
    }

    impl BgReaperProvider {
        fn new(id: &str) -> Self {
            Self {
                inner: FakeSandboxProvider::new(id),
                bg_sink: std::sync::RwLock::new(None),
                exec_calls: AtomicUsize::new(0),
                write_calls: AtomicUsize::new(0),
                read_calls: AtomicUsize::new(0),
                status_calls: AtomicUsize::new(0),
                drain_calls: AtomicUsize::new(0),
                destroy_calls: AtomicUsize::new(0),
            }
        }

        async fn emit_simulated_ttl_reaper(&self, sandbox_id: &str) {
            let sink = self.bg_sink.read().unwrap().clone().expect("bg sink");
            let rcpt = Receipt::new(
                Some(sandbox_id.to_string()),
                self.inner.provider_id(),
                WorkloadMode::Command,
                SandboxOperation::Destroy,
                false,
                crate::types::ReceiptTimings {
                    teardown_ms: Some(12),
                    ..crate::types::ReceiptTimings::default()
                },
                crate::types::ReceiptResources::default(),
                crate::types::ReceiptCost {
                    billing_model: crate::types::BillingModel::Local,
                    pricing_catalog_version: crate::DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                    catalog_estimated_cost_usd: 0.0,
                    provider_reported_cost_usd: None,
                },
                crate::types::ReceiptOutcome::success(),
            );
            sink.emit(&rcpt).await.expect("emit background reaper");
        }
    }

    #[async_trait]
    impl SandboxProvider for BgReaperProvider {
        fn capabilities(&self) -> &CapabilityDescriptor {
            self.inner.capabilities()
        }

        fn attach_background_receipt_sink(&self, sink: Arc<dyn ReceiptSink>) {
            *self.bg_sink.write().unwrap() = Some(sink);
        }

        async fn create(
            &self,
            req: &CreateSandboxRequest,
        ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
            self.inner.create(req).await
        }

        async fn exec(
            &self,
            sandbox_id: &str,
            req: &ExecRequest,
        ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
            self.exec_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.exec(sandbox_id, req).await
        }

        async fn write_file(
            &self,
            sandbox_id: &str,
            req: &FileWriteRequest,
        ) -> Result<OutcomeEnvelope<()>, HourglassError> {
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.write_file(sandbox_id, req).await
        }

        async fn read_file(
            &self,
            sandbox_id: &str,
            path: &str,
        ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
            self.read_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.read_file(sandbox_id, path).await
        }

        async fn status(
            &self,
            sandbox_id: &str,
        ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
            self.status_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.status(sandbox_id).await
        }

        async fn drain(
            &self,
            sandbox_id: &str,
        ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
            self.drain_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.drain(sandbox_id).await
        }

        async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
            self.destroy_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.destroy(sandbox_id).await
        }
    }

    #[tokio::test]
    async fn router_enforces_strict_tenant_isolation_attribution_and_ed25519_signing() {
        let sink = Arc::new(RecordingReceiptSink::default());
        let signer = Arc::new(crate::ReceiptSigner::generate_ephemeral("hg-router-v1").unwrap());
        let pub_pem = signer.public_key_pem().unwrap();
        let provider = Arc::new(BgReaperProvider::new("docker"));

        let router = SandboxRouter::builder()
            .provider(Arc::clone(&provider) as Arc<dyn SandboxProvider>)
            .receipt_sink(Arc::clone(&sink) as Arc<dyn ReceiptSink>)
            .receipt_signer(Arc::clone(&signer))
            .build();

        let tenant_a = crate::RequestAuthContext {
            authenticated_subject: Some("org:acme:user:alice".to_string()),
            correlation_id: Some("corr-alice-create".to_string()),
            has_byok_override: false,
        };
        let tenant_b = crate::RequestAuthContext {
            authenticated_subject: Some("org:other:user:bob".to_string()),
            correlation_id: Some("corr-bob-probe".to_string()),
            has_byok_override: false,
        };
        let unattributed = crate::RequestAuthContext::default();

        // 1. Create sandbox as tenant A.
        let req = CreateSandboxRequest::command("alpine:3.20");
        let created = router
            .create_with_auth(&req, None, &tenant_a)
            .await
            .expect("create for tenant A");
        let sbx_id = created.data.sandbox_id.clone();
        assert_eq!(
            created.receipt.subject_id.as_deref(),
            Some("org:acme:user:alice")
        );
        assert_eq!(
            created.receipt.correlation_id.as_deref(),
            Some("corr-alice-create")
        );
        crate::verify_receipt_signature(&created.receipt, &pub_pem).expect("signed create receipt");

        // 2. Cross-tenant (tenant B) AND unattributed callers MUST fail closed with 404 SandboxNotFound
        //    on EVERY operation without calling the provider or leaking tenant A's attribution!
        for attacker in [&tenant_b, &unattributed] {
            let e_exec = router
                .exec_with_auth(&sbx_id, &ExecRequest::new(["echo", "hi"]), attacker)
                .await
                .expect_err("cross-tenant exec must 404");
            assert!(matches!(
                e_exec.config_error,
                Some(ConfigErrorKind::SandboxNotFound { .. })
            ));
            let exec_rcpt = e_exec.receipt().expect("signed failure receipt");
            assert_eq!(exec_rcpt.provider, "router");
            assert_eq!(exec_rcpt.subject_id, attacker.authenticated_subject);
            assert_eq!(exec_rcpt.correlation_id, attacker.correlation_id);
            crate::verify_receipt_signature(exec_rcpt, &pub_pem).unwrap();

            let e_write = router
                .write_file_with_auth(
                    &sbx_id,
                    &FileWriteRequest {
                        path: "/workspace/a.txt".to_string(),
                        contents: b"nope".to_vec(),
                    },
                    attacker,
                )
                .await
                .expect_err("cross-tenant write_file must 404");
            assert!(matches!(
                e_write.config_error,
                Some(ConfigErrorKind::SandboxNotFound { .. })
            ));

            let e_read = router
                .read_file_with_auth(&sbx_id, "/workspace/a.txt", attacker)
                .await
                .expect_err("cross-tenant read_file must 404");
            assert!(matches!(
                e_read.config_error,
                Some(ConfigErrorKind::SandboxNotFound { .. })
            ));

            let e_status = router
                .status_with_auth(&sbx_id, attacker)
                .await
                .expect_err("cross-tenant status must 404");
            assert!(matches!(
                e_status.config_error,
                Some(ConfigErrorKind::SandboxNotFound { .. })
            ));

            let e_drain = router
                .drain_with_auth(&sbx_id, attacker)
                .await
                .expect_err("cross-tenant drain must 404");
            assert!(matches!(
                e_drain.config_error,
                Some(ConfigErrorKind::SandboxNotFound { .. })
            ));

            let e_destroy = router
                .destroy_with_auth(&sbx_id, attacker)
                .await
                .expect_err("cross-tenant destroy must 404");
            assert!(matches!(
                e_destroy.config_error,
                Some(ConfigErrorKind::SandboxNotFound { .. })
            ));
        }

        // Provider must have received ZERO calls from cross-tenant probes!
        assert_eq!(provider.exec_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.write_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.read_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.status_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.drain_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.destroy_calls.load(Ordering::SeqCst), 0);

        // 3. Owner (tenant A) succeeds; inherits creation correlation_id when omitted, and overrides when supplied.
        let tenant_a_no_corr = crate::RequestAuthContext {
            authenticated_subject: Some("org:acme:user:alice".to_string()),
            correlation_id: None,
            has_byok_override: false,
        };
        let exec_ok = router
            .exec_with_auth(
                &sbx_id,
                &ExecRequest::new(["echo", "ok"]),
                &tenant_a_no_corr,
            )
            .await
            .expect("owner exec succeeds");
        assert_eq!(
            exec_ok.receipt.subject_id.as_deref(),
            Some("org:acme:user:alice")
        );
        assert_eq!(
            exec_ok.receipt.correlation_id.as_deref(),
            Some("corr-alice-create")
        );
        crate::verify_receipt_signature(&exec_ok.receipt, &pub_pem).unwrap();

        let tenant_a_custom_corr = crate::RequestAuthContext {
            authenticated_subject: Some("org:acme:user:alice".to_string()),
            correlation_id: Some("corr-alice-status-2".to_string()),
            has_byok_override: false,
        };
        let status_ok = router
            .status_with_auth(&sbx_id, &tenant_a_custom_corr)
            .await
            .expect("owner status succeeds");
        assert_eq!(
            status_ok.receipt.correlation_id.as_deref(),
            Some("corr-alice-status-2")
        );
        crate::verify_receipt_signature(&status_ok.receipt, &pub_pem).unwrap();

        // 4. Background TTL reaper receipt inherits attribution AND Ed25519 signature automatically!
        provider.emit_simulated_ttl_reaper(&sbx_id).await;
        let all_receipts = sink.snapshot();
        let reaper_rcpt = all_receipts.last().expect("reaper receipt in sink");
        assert_eq!(reaper_rcpt.operation, SandboxOperation::Destroy);
        assert_eq!(
            reaper_rcpt.subject_id.as_deref(),
            Some("org:acme:user:alice")
        );
        assert_eq!(
            reaper_rcpt.correlation_id.as_deref(),
            Some("corr-alice-create")
        );
        crate::verify_receipt_signature(reaper_rcpt, &pub_pem)
            .expect("background reaper receipt must be signed");

        // 5. Destroy as owner succeeds; cleanup settlement on explicit provider still blocks tenant B!
        let destroy_ok = router
            .destroy_with_auth(&sbx_id, &tenant_a_no_corr)
            .await
            .expect("owner destroy succeeds");
        crate::verify_receipt_signature(&destroy_ok.receipt, &pub_pem).unwrap();

        let cleanup_blocked = router
            .status_on_with_auth("docker", &sbx_id, &tenant_b)
            .await
            .expect_err("cleanup settlement must still enforce tenant isolation");
        assert!(matches!(
            cleanup_blocked.config_error,
            Some(ConfigErrorKind::SandboxNotFound { .. })
        ));

        // 6. Default single-tenant OSS mode (`subject_id: None`) preserves 100% existing behavior.
        let mut req_with_body_corr = CreateSandboxRequest::command("alpine:3.20");
        req_with_body_corr.correlation_id = Some("body-corr-1".to_string());
        let open_created = router
            .create(&req_with_body_corr, None)
            .await
            .expect("default OSS create");
        assert_eq!(open_created.receipt.subject_id, None);
        assert_eq!(
            open_created.receipt.correlation_id.as_deref(),
            Some("body-corr-1")
        );
        let open_exec = router
            .exec(&open_created.data.sandbox_id, &ExecRequest::new(["true"]))
            .await
            .expect("default OSS exec");
        assert_eq!(open_exec.receipt.subject_id, None);
        assert_eq!(
            open_exec.receipt.correlation_id.as_deref(),
            Some("body-corr-1")
        );

        // 7. Scoped tenant B MUST NOT access an unscoped sandbox (`subject_id: None`).
        let scoped_probe = router
            .exec_with_auth(
                &open_created.data.sandbox_id,
                &ExecRequest::new(["echo", "probe"]),
                &tenant_b,
            )
            .await
            .expect_err("scoped caller must be rejected on unscoped sandbox");
        assert!(matches!(
            scoped_probe.config_error,
            Some(ConfigErrorKind::SandboxNotFound { .. })
        ));

        // 8. Re-registering a previously tenant-owned sandbox ID without attribution clears stale attribution.
        assert!(router.sandbox_attribution(&sbx_id).is_some());
        router.register_sandbox(&sbx_id, "docker", WorkloadMode::Command);
        assert!(router.sandbox_attribution(&sbx_id).is_none());

        // Every single receipt persisted to the sink must verify with Ed25519!
        for rcpt in sink.snapshot() {
            crate::verify_receipt_signature(&rcpt, &pub_pem)
                .expect("every sink receipt must have valid Ed25519 signature");
        }
    }
}
