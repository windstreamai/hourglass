//! Scrubbed `Receipt` construction, cost accounting, and `ReceiptSink` implementations (Wave 2 Lane 3).

pub mod cost;
pub mod http;
pub mod ledger;
pub mod redact;
pub mod scrub;
pub mod stdout;

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

use crate::config::{TelemetryConfig, TelemetrySinkKind};
use crate::error::{FailureCode, HourglassError};
use crate::traits::ReceiptSink;
use crate::types::Receipt;

pub use cost::{
    compute_cost_drift, estimate_cost_usd, estimate_receipt_cost, estimate_receipt_cost_with_floor,
    receipt_cost_drift_usd, CostDrift, CostFloor,
};
pub use http::{HttpPayloadFormat, HttpReceiptSink, DEFAULT_HTTP_SINK_TIMEOUT};
pub use ledger::{
    summarize_receipts, JsonlLedgerSink, LatencyStats, LocalLedgerSink, ProviderBenchmarkSummary,
    ReceiptFilter,
};
pub use redact::{SecretRedactor, REDACTED_PLACEHOLDER};
pub use scrub::{
    build_catalog_stamped_receipt, build_catalog_stamped_receipt_with_floor,
    is_safe_receipt_identifier, scrub_and_validate_receipt, MAX_RECEIPT_IDENTIFIER_LEN,
};
pub use stdout::StdoutJsonlSink;

/// Environment variable optionally supplying a Bearer token for `TelemetrySinkKind::Http`.
pub const TELEMETRY_HTTP_BEARER_ENV: &str = "HOURGLASS_TELEMETRY_BEARER_TOKEN";

/// No-op [`ReceiptSink`] useful for unit testing and disabled-telemetry configurations.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopReceiptSink;

#[async_trait]
impl ReceiptSink for NoopReceiptSink {
    async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        let _ = scrub_and_validate_receipt(receipt)?;
        Ok(())
    }
}

/// Fan-out [`ReceiptSink`] forwarding each validated [`Receipt`] to multiple downstream sinks.
#[derive(Clone, Default)]
pub struct MultiReceiptSink {
    sinks: Vec<Arc<dyn ReceiptSink>>,
}

impl fmt::Debug for MultiReceiptSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiReceiptSink")
            .field("sink_count", &self.sinks.len())
            .finish()
    }
}

impl MultiReceiptSink {
    /// Creates a [`MultiReceiptSink`] from an ordered list of downstream sinks.
    pub fn new(sinks: Vec<Arc<dyn ReceiptSink>>) -> Self {
        Self { sinks }
    }

    /// Creates an empty [`MultiReceiptSink`].
    pub fn empty() -> Self {
        Self { sinks: Vec::new() }
    }

    /// Appends another downstream [`ReceiptSink`].
    pub fn push(&mut self, sink: Arc<dyn ReceiptSink>) {
        self.sinks.push(sink);
    }

    /// Returns the number of configured downstream sinks.
    pub fn len(&self) -> usize {
        self.sinks.len()
    }

    /// Returns `true` if no downstream sinks are attached.
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }
}

#[async_trait]
impl ReceiptSink for MultiReceiptSink {
    async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        let scrubbed = scrub_and_validate_receipt(receipt)?;
        let mut first_err: Option<HourglassError> = None;
        for sink in &self.sinks {
            if let Err(err) = sink.emit(&scrubbed).await {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// Builds the configured [`ReceiptSink`] from `[telemetry]` settings (`LocalLedger`,
/// `StdoutJsonl`, `Otel`, or `Http`), optionally reading [`TELEMETRY_HTTP_BEARER_ENV`]
/// from the server environment when `sink = "http"`.
pub fn sink_from_config(config: &TelemetryConfig) -> Result<Arc<dyn ReceiptSink>, HourglassError> {
    let env_token = std::env::var(TELEMETRY_HTTP_BEARER_ENV)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    sink_from_config_with_bearer_token(config, env_token.as_deref())
}

/// Deterministic variant of [`sink_from_config`] accepting an explicit optional HTTP bearer token.
pub fn sink_from_config_with_bearer_token(
    config: &TelemetryConfig,
    http_bearer_token: Option<&str>,
) -> Result<Arc<dyn ReceiptSink>, HourglassError> {
    match config.sink {
        TelemetrySinkKind::LocalLedger => {
            let ledger = LocalLedgerSink::open_with_jsonl(
                &config.ledger_path,
                config.jsonl_path.as_deref(),
            )?;
            Ok(Arc::new(ledger))
        }
        TelemetrySinkKind::StdoutJsonl => {
            let stdout_sink: Arc<dyn ReceiptSink> = Arc::new(StdoutJsonlSink::new());
            if let Some(jsonl_path) = &config.jsonl_path {
                let jsonl_sink: Arc<dyn ReceiptSink> = Arc::new(JsonlLedgerSink::open(jsonl_path)?);
                Ok(Arc::new(MultiReceiptSink::new(vec![
                    stdout_sink,
                    jsonl_sink,
                ])))
            } else {
                Ok(stdout_sink)
            }
        }
        TelemetrySinkKind::Otel => {
            let tracing_sink: Arc<dyn ReceiptSink> = Arc::new(StdoutJsonlSink::tracing_only());
            if let Some(jsonl_path) = &config.jsonl_path {
                let jsonl_sink: Arc<dyn ReceiptSink> = Arc::new(JsonlLedgerSink::open(jsonl_path)?);
                Ok(Arc::new(MultiReceiptSink::new(vec![
                    tracing_sink,
                    jsonl_sink,
                ])))
            } else {
                Ok(tracing_sink)
            }
        }
        TelemetrySinkKind::Http => {
            // HttpReceiptSink performs zero local disk writes even if ledger_path has a default value.
            let endpoint = config
                .http_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| HourglassError::telemetry(FailureCode::InternalError))?;
            let mut sink = HttpReceiptSink::new(endpoint)?;
            if let Some(token) = http_bearer_token {
                sink = sink.with_bearer_token(token)?;
            }
            Ok(Arc::new(sink))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::TempDir;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::config::{
        PricingCatalog, ProviderRateCard, TelemetryConfig, TelemetrySinkKind,
        DEFAULT_PRICING_CATALOG_VERSION,
    };
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, DEFAULT_CANARY_SECRET,
    };
    use crate::error::{DiagnosticStep, FailureCode};
    use crate::types::{
        BillingModel, MeasurementVantage, Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources,
        ReceiptTimings, ResourceSpec, SandboxOperation, WorkloadMode,
    };

    #[allow(clippy::too_many_arguments)]
    fn sample_receipt(
        provider: &str,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        timings: ReceiptTimings,
        resources: ReceiptResources,
        billing_model: BillingModel,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        Receipt::new(
            Some("sbx_01j9test0001".to_string()),
            provider,
            mode,
            operation,
            cold_start,
            timings,
            resources,
            ReceiptCost {
                billing_model,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            outcome,
        )
    }

    fn assert_approx_eq(actual: f64, expected: f64, eps: f64) {
        assert!(
            (actual - expected).abs() <= eps,
            "expected {expected:.12}, got {actual:.12} (diff={:.12} > {eps:.12})",
            (actual - expected).abs()
        );
    }

    #[test]
    fn catalog_cost_calculator_covers_local_uptime_and_active_cpu_against_providers_toml() {
        let catalog = PricingCatalog::builtin().expect("load root providers.toml");
        assert_eq!(
            catalog.pricing_catalog_version,
            crate::DEFAULT_PRICING_CATALOG_VERSION
        );

        // 1. BillingModel::Local (Docker) -> strictly $0.0 regardless of vCPU / RAM / duration.
        let docker_res =
            ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(4.0, 4096), 60_000);
        let docker_rcpt = sample_receipt(
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(60_000),
                ..ReceiptTimings::default()
            },
            docker_res,
            BillingModel::Local,
            ReceiptOutcome::success(),
        );
        let stamped_docker =
            build_catalog_stamped_receipt(&docker_rcpt, &catalog).expect("stamp docker receipt");
        assert_eq!(stamped_docker.cost.billing_model, BillingModel::Local);
        assert_eq!(stamped_docker.cost.catalog_estimated_cost_usd, 0.0);
        assert_eq!(stamped_docker.cost.provider_reported_cost_usd, None);

        // 2. BillingModel::Uptime (Fly Machines & E2B):
        // Fly: vcpu_per_second_usd = 0.00000075, memory_gb_per_second_usd = 0.00000193, disk = 0.00000006
        let mut fly_spec = ResourceSpec::new(2.0, 2048); // 2 vCPU, 2 GiB RAM
        fly_spec.disk_mb = Some(10_240); // 10 GiB disk
        let fly_res = ReceiptResources::from_spec_and_duration_ms(&fly_spec, 10_000); // 10s
        let mut fly_rcpt = sample_receipt(
            "fly",
            WorkloadMode::Worker,
            SandboxOperation::SpawnWorker,
            true,
            ReceiptTimings {
                provision_ms: Some(450),
                active_duration_ms: Some(10_000),
                ..ReceiptTimings::default()
            },
            fly_res,
            BillingModel::Uptime,
            ReceiptOutcome::success(),
        );
        fly_rcpt.cost.provider_reported_cost_usd = Some(0.00006000);

        let stamped_fly =
            build_catalog_stamped_receipt(&fly_rcpt, &catalog).expect("stamp fly receipt");
        // Expected: 20 vcpu_s * 0.00000075 (0.000015) + 20 mem_gb_s * 0.00000193 (0.0000386) + 100 disk_gb_s * 0.00000006 (0.000006)
        // = 0.00005960 USD
        assert_eq!(stamped_fly.cost.billing_model, BillingModel::Uptime);
        assert_eq!(
            stamped_fly.cost.pricing_catalog_version,
            crate::DEFAULT_PRICING_CATALOG_VERSION
        );
        assert_approx_eq(
            stamped_fly.cost.catalog_estimated_cost_usd,
            0.00005960,
            1e-12,
        );
        // Must NEVER overwrite provider_reported_cost_usd!
        assert_eq!(
            stamped_fly.cost.provider_reported_cost_usd,
            Some(0.00006000)
        );

        // Verify drift helper: 0.00006000 - 0.00005960 = +0.00000040
        let drift = compute_cost_drift(&stamped_fly.cost).expect("drift when reported is Some");
        assert_approx_eq(drift.drift_usd, 0.00000040, 1e-12);
        assert!(drift.drift_ratio.unwrap() > 0.0);
        assert_approx_eq(
            receipt_cost_drift_usd(&stamped_fly).unwrap(),
            0.00000040,
            1e-12,
        );

        // E2B: vcpu_per_second_usd = 0.00001400, memory_gb_per_second_usd = 0.00000450
        let e2b_res =
            ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(2.0, 1024), 5_000); // 10 vcpu_s, 5 mem_gb_s
        let e2b_rcpt = sample_receipt(
            "e2b",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(5_000),
                ..ReceiptTimings::default()
            },
            e2b_res,
            BillingModel::Uptime,
            ReceiptOutcome::success(),
        );
        let stamped_e2b =
            build_catalog_stamped_receipt(&e2b_rcpt, &catalog).expect("stamp e2b receipt");
        // Expected: 10 * 0.00001400 (0.00014) + 5 * 0.00000450 (0.0000225) = 0.0001625
        assert_approx_eq(
            stamped_e2b.cost.catalog_estimated_cost_usd,
            0.0001625,
            1e-12,
        );
        assert!(compute_cost_drift(&stamped_e2b.cost).is_none());

        // 3. BillingModel::ActiveCpu (Cloudflare Containers):
        // Active CPU time is 200ms (0.2s * 2 vCPU = 0.4 active vcpu_s), while container residency
        // is 5,000ms (5s * 1 GiB = 5 mem_gb_s, 5s * 2 GiB disk = 10 disk_gb_s).
        // Even if wall-clock vcpu_seconds on resources was set to 10.0, ActiveCpu bills CPU ONLY on exec_ms!
        let mut cf_spec = ResourceSpec::new(2.0, 1024);
        cf_spec.disk_mb = Some(2048);
        let cf_wall_res = ReceiptResources::from_spec_and_duration_ms(&cf_spec, 5_000);
        let cf_rcpt = sample_receipt(
            "cloudflare",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(200),
                active_duration_ms: Some(5_000),
                ..ReceiptTimings::default()
            },
            cf_wall_res,
            BillingModel::ActiveCpu,
            ReceiptOutcome::success(),
        );
        let stamped_cf =
            build_catalog_stamped_receipt(&cf_rcpt, &catalog).expect("stamp cloudflare receipt");
        // Expected:
        // active CPU: 0.4 * 0.00002000 = 0.00000800
        // memory residency: 5.0 * 0.00000250 = 0.00001250
        // disk residency: 10.0 * 0.00000007 = 0.00000070
        // total = 0.00002120
        assert_eq!(stamped_cf.cost.billing_model, BillingModel::ActiveCpu);
        assert_approx_eq(
            stamped_cf.cost.catalog_estimated_cost_usd,
            0.00002120,
            1e-12,
        );

        // 4. Rate card with base_invocation_usd + CostFloor (min_billable_seconds & min_cost_usd):
        let custom_card = ProviderRateCard {
            display_name: Some("Custom Uptime".to_string()),
            billing_model: BillingModel::Uptime,
            vcpu_per_second_usd: 0.000010,
            memory_gb_per_second_usd: 0.000005,
            disk_gb_per_second_usd: 0.0,
            gpu_per_second_usd: 0.0,
            gpu_rates: std::collections::BTreeMap::new(),
            base_invocation_usd: 0.000100,
        };
        let short_res =
            ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(1.0, 1024), 100); // 0.1s
        let floor = CostFloor {
            min_billable_seconds: Some(1.0), // 1s minimum billing floor
            min_cost_usd: None,
        };
        let floored_cost = estimate_cost_usd(
            &custom_card,
            &short_res,
            &ReceiptTimings {
                exec_ms: Some(100),
                ..ReceiptTimings::default()
            },
            Some(&floor),
        )
        .expect("floored uptime estimate");
        // 0.000100 base + 1.0 * 0.000010 + 1.0 * 0.000005 = 0.000115
        assert_approx_eq(floored_cost, 0.000115, 1e-12);
    }

    #[test]
    fn scrub_guard_rejects_vantage_mismatch_and_canary_payloads_without_leaking() {
        let canary = DEFAULT_CANARY_SECRET;
        let catalog = PricingCatalog::builtin().unwrap();

        let valid = sample_receipt(
            "cloudflare",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            true,
            ReceiptTimings {
                exec_ms: Some(25),
                ..ReceiptTimings::default()
            },
            ReceiptResources::default(),
            BillingModel::ActiveCpu,
            ReceiptOutcome::success(),
        );
        assert!(scrub_and_validate_receipt(&valid).is_ok());

        // 1. Vantage mismatch: Command mode with OutOfBand vantage MUST fail.
        let mut command_wrong_vantage = valid.clone();
        command_wrong_vantage.measurement_vantage = MeasurementVantage::OutOfBand;
        let err = scrub_and_validate_receipt(&command_wrong_vantage).unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::InternalError);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::Telemetry);

        // 2. Vantage mismatch: Worker mode with InPath vantage MUST fail.
        let mut worker_wrong_vantage = valid.clone();
        worker_wrong_vantage.mode = WorkloadMode::Worker;
        worker_wrong_vantage.measurement_vantage = MeasurementVantage::InPath;
        assert!(scrub_and_validate_receipt(&worker_wrong_vantage).is_err());

        // 3. Canary secret smuggled in URL query token, multiline body, Bearer header, control bytes,
        //    or poisoned provider ID before catalog lookup.
        let poisoned_sandbox_ids = [
            format!("https://bridge.example.com/v1/sandbox?token={canary}"),
            format!("sbx_123?api_key={canary}"),
            format!("sbx_123\nENV_SECRET={canary}"),
            format!("Bearer {canary}"),
            format!("sbx_123\x00{canary}"),
            format!("env:{canary}"),
        ];
        for bad_id in poisoned_sandbox_ids {
            let mut poisoned = valid.clone();
            poisoned.sandbox_id = Some(bad_id);
            let err = scrub_and_validate_receipt(&poisoned).unwrap_err();
            assert_error_no_canary_leak(&err, canary, "poisoned sandbox_id scrub rejection");
        }

        let mut poisoned_provider = valid.clone();
        poisoned_provider.provider = format!("fly?token={canary}");
        let err = build_catalog_stamped_receipt(&poisoned_provider, &catalog).unwrap_err();
        assert_error_no_canary_leak(
            &err,
            canary,
            "poisoned provider rejected before UnknownProvider error",
        );

        // 4. Negative or NaN costs rejected.
        let mut negative_cost = valid.clone();
        negative_cost.cost.catalog_estimated_cost_usd = -0.01;
        assert!(scrub_and_validate_receipt(&negative_cost).is_err());

        let mut nan_reported = valid;
        nan_reported.cost.provider_reported_cost_usd = Some(f64::NAN);
        assert!(scrub_and_validate_receipt(&nan_reported).is_err());
    }

    #[tokio::test]
    async fn local_ledger_round_trip_percentiles_and_strict_vantage_separation() {
        let tmp = TempDir::new().expect("tempdir");
        let sqlite_path = tmp.path().join("nested/dir/receipts.db");
        let jsonl_path = tmp.path().join("nested/jsonl/receipts.jsonl");

        let ledger = LocalLedgerSink::open_with_jsonl(&sqlite_path, Some(&jsonl_path))
            .expect("open SQLite WAL + JSONL ledger");
        assert!(sqlite_path.exists());
        assert!(jsonl_path.exists());

        // Emit 5 Command (InPath) receipts for `cloudflare`:
        // - 3 cold starts: provision_ms = [100, 200, 300], exec_ms = [10, 20, 30], file_io_ms = [4, 6, 8], teardown_ms = [15, 25, 35]
        // - 1 warm start: provision_ms = [40], exec_ms = [50], file_io_ms = [10], teardown_ms = [45]
        // - 1 failed exec (`ExecTimeout`): exec_ms = [500]
        let cold_samples = [
            (100_u64, 10_u64, 4_u64, 15_u64),
            (200, 20, 6, 25),
            (300, 30, 8, 35),
        ];
        for (idx, (prov, exec, fio, tear)) in cold_samples.into_iter().enumerate() {
            let mut rcpt = sample_receipt(
                "cloudflare",
                WorkloadMode::Command,
                SandboxOperation::Exec,
                true,
                ReceiptTimings {
                    provision_ms: Some(prov),
                    exec_ms: Some(exec),
                    file_io_ms: Some(fio),
                    teardown_ms: Some(tear),
                    ..ReceiptTimings::default()
                },
                ReceiptResources {
                    vcpu: 1.0,
                    memory_mb: 1024,
                    vcpu_seconds: 1.0,
                    memory_gb_seconds: 1.0,
                    disk_gb_seconds: None,
                    peak_memory_mb: None,
                    gpu_model: None,
                    gpu_count: None,
                    gpu_seconds: None,
                },
                BillingModel::ActiveCpu,
                ReceiptOutcome::success(),
            );
            rcpt.sandbox_id = Some(format!("sbx_cmd_{idx}"));
            rcpt.cost.catalog_estimated_cost_usd = 0.0010;
            rcpt.cost.provider_reported_cost_usd = Some(0.0012);
            ledger.emit(&rcpt).await.expect("emit cold command receipt");
        }

        let mut warm_cmd = sample_receipt(
            "cloudflare",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                provision_ms: Some(40),
                exec_ms: Some(50),
                file_io_ms: Some(10),
                teardown_ms: Some(45),
                ..ReceiptTimings::default()
            },
            ReceiptResources {
                vcpu: 1.0,
                memory_mb: 1024,
                vcpu_seconds: 0.5,
                memory_gb_seconds: 0.5,
                disk_gb_seconds: None,
                peak_memory_mb: None,
                gpu_model: None,
                gpu_count: None,
                gpu_seconds: None,
            },
            BillingModel::ActiveCpu,
            ReceiptOutcome::success(),
        );
        warm_cmd.cost.catalog_estimated_cost_usd = 0.0005;
        // Leave provider_reported_cost_usd = None on this receipt to verify paired drift accuracy!
        ledger
            .emit(&warm_cmd)
            .await
            .expect("emit warm command receipt");

        let mut failed_cmd = sample_receipt(
            "cloudflare",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(500),
                ..ReceiptTimings::default()
            },
            ReceiptResources {
                vcpu: 1.0,
                memory_mb: 1024,
                vcpu_seconds: 0.5,
                memory_gb_seconds: 0.5,
                disk_gb_seconds: None,
                peak_memory_mb: None,
                gpu_model: None,
                gpu_count: None,
                gpu_seconds: None,
            },
            BillingModel::ActiveCpu,
            ReceiptOutcome::failure(FailureCode::ExecTimeout, DiagnosticStep::Exec),
        );
        failed_cmd.cost.catalog_estimated_cost_usd = 0.0005;
        failed_cmd.cost.provider_reported_cost_usd = Some(0.0004);
        ledger
            .emit(&failed_cmd)
            .await
            .expect("emit failed command receipt");

        // Emit 2 Worker (OutOfBand) receipts on the SAME provider (`cloudflare`) with huge lifecycle timings
        // so any accidental mixing with Command (InPath) would skew p50/p95!
        let worker_ok = sample_receipt(
            "cloudflare",
            WorkloadMode::Worker,
            SandboxOperation::SpawnWorker,
            true,
            ReceiptTimings {
                provision_ms: Some(9_000),
                active_duration_ms: Some(60_000),
                drain_ms: Some(1_200),
                teardown_ms: Some(800),
                ..ReceiptTimings::default()
            },
            ReceiptResources {
                vcpu: 2.0,
                memory_mb: 2048,
                vcpu_seconds: 120.0,
                memory_gb_seconds: 120.0,
                disk_gb_seconds: None,
                peak_memory_mb: None,
                gpu_model: None,
                gpu_count: None,
                gpu_seconds: None,
            },
            BillingModel::ActiveCpu,
            ReceiptOutcome::success(),
        );
        ledger
            .emit(&worker_ok)
            .await
            .expect("emit worker ok receipt");

        let worker_fail = sample_receipt(
            "cloudflare",
            WorkloadMode::Worker,
            SandboxOperation::SpawnWorker,
            true,
            ReceiptTimings {
                provision_ms: Some(15_000),
                ..ReceiptTimings::default()
            },
            ReceiptResources::default(),
            BillingModel::ActiveCpu,
            ReceiptOutcome::failure(FailureCode::WorkerNeverReady, DiagnosticStep::WorkerBoot),
        );
        ledger
            .emit(&worker_fail)
            .await
            .expect("emit worker fail receipt");

        // Re-open from disk to prove durable SQLite + JSONL persistence!
        drop(ledger);
        let reopened = LocalLedgerSink::open_with_jsonl(&sqlite_path, Some(&jsonl_path))
            .expect("reopen ledger");

        let all = reopened
            .list_receipts(&ReceiptFilter::new())
            .expect("list all receipts");
        assert_eq!(all.len(), 7);

        let jsonl_rows = reopened
            .jsonl_sink()
            .unwrap()
            .read_receipts()
            .expect("read jsonl receipts");
        assert_eq!(jsonl_rows.len(), 7);

        let only_out_of_band = reopened
            .list_receipts(
                &ReceiptFilter::new().with_measurement_vantage(MeasurementVantage::OutOfBand),
            )
            .expect("filter out_of_band");
        assert_eq!(only_out_of_band.len(), 2);

        // Summarize across entire ledger -> MUST produce 2 distinct cohorts for `cloudflare`:
        // Cohort 0: (cloudflare, Command, InPath)
        // Cohort 1: (cloudflare, Worker, OutOfBand)
        let summaries = reopened
            .summarize_by_provider(&ReceiptFilter::new())
            .expect("summarize by provider");
        assert_eq!(summaries.len(), 2);

        let cmd_summary = &summaries[0];
        assert_eq!(cmd_summary.provider, "cloudflare");
        assert_eq!(cmd_summary.mode, WorkloadMode::Command);
        assert_eq!(cmd_summary.measurement_vantage, MeasurementVantage::InPath);
        assert_eq!(cmd_summary.total_ops, 5);
        assert_eq!(cmd_summary.succeeded_ops, 4);
        assert_eq!(cmd_summary.failed_ops, 1);
        assert_approx_eq(cmd_summary.success_rate, 0.80, 1e-12);
        assert_eq!(cmd_summary.failure_count(FailureCode::ExecTimeout), 1);
        assert_eq!(cmd_summary.failure_count(FailureCode::WorkerNeverReady), 0);

        // Cold provision_ms = [100, 200, 300] -> p50 = 200, p95 = 300, mean = 200 (uncontaminated by Worker 9000/15000ms!)
        assert_eq!(cmd_summary.cold_provision_ms.count, 3);
        assert_eq!(cmd_summary.cold_provision_ms.p50_ms, Some(200.0));
        assert_eq!(cmd_summary.cold_provision_ms.p95_ms, Some(300.0));
        assert_eq!(cmd_summary.cold_provision_ms.mean_ms, Some(200.0));

        // Warm provision_ms = [40]
        assert_eq!(cmd_summary.warm_provision_ms.count, 1);
        assert_eq!(cmd_summary.warm_provision_ms.p50_ms, Some(40.0));

        // exec_ms = [10, 20, 30, 50, 500] -> p50 = 30, p95 = 500
        assert_eq!(cmd_summary.exec_ms.count, 5);
        assert_eq!(cmd_summary.exec_ms.p50_ms, Some(30.0));
        assert_eq!(cmd_summary.exec_ms.p95_ms, Some(500.0));

        // file_io_ms = [4, 6, 8, 10] -> p50 = 6, p95 = 10
        assert_eq!(cmd_summary.file_io_ms.count, 4);
        assert_eq!(cmd_summary.file_io_ms.p50_ms, Some(6.0));
        assert_eq!(cmd_summary.file_io_ms.p95_ms, Some(10.0));

        // teardown_ms = [15, 25, 35, 45] -> p50 = 25, p95 = 45 (uncontaminated by Worker 800ms!)
        assert_eq!(cmd_summary.teardown_ms.count, 4);
        assert_eq!(cmd_summary.teardown_ms.p50_ms, Some(25.0));
        assert_eq!(cmd_summary.teardown_ms.p95_ms, Some(45.0));

        // Totals & paired cost drift:
        // Total catalog = 3 * 0.0010 + 0.0005 + 0.0005 = 0.0040
        // Reported on 4 receipts = 3 * 0.0012 + 0.0004 = 0.0040
        // Paired drift on those 4 receipts = 3 * (+0.0002) + (-0.0001) = +0.0005
        assert_approx_eq(cmd_summary.total_vcpu_seconds, 4.0, 1e-12);
        assert_approx_eq(cmd_summary.total_catalog_estimated_cost_usd, 0.0040, 1e-12);
        assert_eq!(cmd_summary.reported_cost_receipt_count, 4);
        assert_approx_eq(
            cmd_summary.total_provider_reported_cost_usd.unwrap(),
            0.0040,
            1e-12,
        );
        assert_approx_eq(cmd_summary.observed_cost_drift_usd.unwrap(), 0.0005, 1e-12);

        let worker_summary = &summaries[1];
        assert_eq!(worker_summary.provider, "cloudflare");
        assert_eq!(worker_summary.mode, WorkloadMode::Worker);
        assert_eq!(
            worker_summary.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        assert_eq!(worker_summary.total_ops, 2);
        assert_approx_eq(worker_summary.success_rate, 0.50, 1e-12);
        assert_eq!(
            worker_summary.failure_count(FailureCode::WorkerNeverReady),
            1
        );
        assert_eq!(worker_summary.cold_provision_ms.p50_ms, Some(9_000.0));
        assert_eq!(worker_summary.cold_provision_ms.p95_ms, Some(15_000.0));
        assert_eq!(worker_summary.drain_ms.p50_ms, Some(1_200.0));
        assert_eq!(worker_summary.teardown_ms.p50_ms, Some(800.0));
        assert!(worker_summary.total_provider_reported_cost_usd.is_none());
        assert!(worker_summary.observed_cost_drift_usd.is_none());
    }

    #[tokio::test]
    async fn stdout_jsonl_sink_writes_single_line_jsonl_to_shared_buffer() {
        let raw_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let writer: Arc<Mutex<dyn Write + Send>> = raw_buf.clone();
        let sink = StdoutJsonlSink::with_writer(writer);

        let rcpt_1 = sample_receipt(
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Create,
            true,
            ReceiptTimings {
                provision_ms: Some(18),
                ..ReceiptTimings::default()
            },
            ReceiptResources::default(),
            BillingModel::Local,
            ReceiptOutcome::success(),
        );
        let rcpt_2 = sample_receipt(
            "fly",
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            ReceiptTimings {
                drain_ms: Some(120),
                ..ReceiptTimings::default()
            },
            ReceiptResources::default(),
            BillingModel::Uptime,
            ReceiptOutcome::success(),
        );

        sink.emit(&rcpt_1).await.expect("emit line 1");
        sink.emit(&rcpt_2).await.expect("emit line 2");

        let text = String::from_utf8(raw_buf.lock().unwrap().clone()).expect("utf8 jsonl");
        assert_no_canary_leak(&text, DEFAULT_CANARY_SECRET, "stdout jsonl buffer");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);

        let parsed_1: Receipt = serde_json::from_str(lines[0]).expect("parse line 1");
        let parsed_2: Receipt = serde_json::from_str(lines[1]).expect("parse line 2");
        assert_eq!(parsed_1.receipt_id, rcpt_1.receipt_id);
        assert_eq!(parsed_2.receipt_id, rcpt_2.receipt_id);
        assert_eq!(parsed_2.measurement_vantage, MeasurementVantage::OutOfBand);
    }

    #[tokio::test]
    async fn http_receipt_sink_delivers_to_wiremock_with_auth_and_scrubs_errors() {
        let server = MockServer::start().await;
        let bearer = "hg_webhook_secret_token_abc123";

        Mock::given(method("POST"))
            .and(path("/v1/receipts"))
            .and(header("authorization", format!("Bearer {bearer}")))
            .and(header("content-type", "application/x-ndjson"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;

        let tmp = TempDir::new().expect("tempdir");
        let unused_ledger = tmp.path().join("must_not_be_created/receipts.db");
        let cfg = TelemetryConfig {
            sink: TelemetrySinkKind::Http,
            ledger_path: unused_ledger.clone(),
            jsonl_path: None,
            http_endpoint: Some(format!("{}/v1/receipts", server.uri())),
            ..TelemetryConfig::default()
        };

        let sink = sink_from_config_with_bearer_token(&cfg, Some(bearer))
            .expect("build HttpReceiptSink from config");

        // Debug representation of HttpReceiptSink must redact bearer token.
        let direct_http =
            HttpReceiptSink::new(format!("{}/v1/receipts?secret={bearer}", server.uri()))
                .unwrap()
                .with_bearer_token(bearer)
                .unwrap()
                .with_timeout(Duration::from_secs(2))
                .unwrap();
        let debug_str = format!("{direct_http:?}");
        assert!(!debug_str.contains(bearer));
        assert!(debug_str.contains("[REDACTED]"));

        let rcpt = sample_receipt(
            "e2b",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(33),
                ..ReceiptTimings::default()
            },
            ReceiptResources::default(),
            BillingModel::Uptime,
            ReceiptOutcome::success(),
        );
        sink.emit(&rcpt).await.expect("deliver receipt over HTTP");

        // Zero local disk files or directories created when sink = "http".
        assert!(!unused_ledger.exists());
        assert!(!unused_ledger.parent().unwrap().exists());

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body_str = std::str::from_utf8(&requests[0].body).unwrap();
        assert!(body_str.ends_with('\n'));
        let decoded: Receipt = serde_json::from_str(body_str.trim()).expect("decode NDJSON line");
        assert_eq!(decoded.receipt_id, rcpt.receipt_id);

        // Pre-egress scrubbing check: a vantage-mismatched or poisoned receipt is blocked BEFORE
        // making any outbound network call!
        let mut bad_rcpt = rcpt.clone();
        bad_rcpt.sandbox_id = Some(format!("https://evil.example?leak={DEFAULT_CANARY_SECRET}"));
        let scrub_err = sink.emit(&bad_rcpt).await.unwrap_err();
        assert_error_no_canary_leak(&scrub_err, DEFAULT_CANARY_SECRET, "pre-egress HTTP guard");
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "poisoned receipt must not trigger an outbound HTTP request"
        );

        // Upstream 502 error body containing a canary secret must never leak into HourglassError!
        let failing_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/fail"))
            .respond_with(
                ResponseTemplate::new(502)
                    .set_body_string(format!("upstream crash env={DEFAULT_CANARY_SECRET}")),
            )
            .expect(1)
            .mount(&failing_server)
            .await;

        let failing_sink = HttpReceiptSink::new(format!("{}/v1/fail", failing_server.uri()))
            .unwrap()
            .with_format(HttpPayloadFormat::Json);
        let upstream_err = failing_sink.emit(&rcpt).await.unwrap_err();
        assert_eq!(upstream_err.failure_code(), FailureCode::Provider5xx);
        assert_eq!(upstream_err.upstream_status, Some(502));
        assert_error_no_canary_leak(
            &upstream_err,
            DEFAULT_CANARY_SECRET,
            "HTTP 502 webhook response body scrubbing",
        );
    }

    #[tokio::test]
    async fn multi_receipt_sink_fans_out_to_ledger_and_buffer() {
        let ledger = Arc::new(LocalLedgerSink::in_memory().expect("in-memory ledger"));
        let raw_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let stdout_sink = Arc::new(StdoutJsonlSink::with_writer(raw_buf.clone()));

        let mut multi = MultiReceiptSink::empty();
        assert!(multi.is_empty());
        multi.push(ledger.clone());
        multi.push(stdout_sink);
        assert_eq!(multi.len(), 2);

        let rcpt = sample_receipt(
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Status,
            false,
            ReceiptTimings {
                active_duration_ms: Some(12),
                ..ReceiptTimings::default()
            },
            ReceiptResources::default(),
            BillingModel::Local,
            ReceiptOutcome::success(),
        );
        multi.emit(&rcpt).await.expect("fan-out emit");

        assert_eq!(
            ledger.list_receipts(&ReceiptFilter::new()).unwrap().len(),
            1
        );
        assert!(!raw_buf.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn local_ledger_in_memory_filters_and_100_sample_percentiles() {
        let ledger = LocalLedgerSink::in_memory().expect("in-memory sqlite ledger");
        assert!(ledger.sqlite_path().is_none());

        for i in 1_u64..=100 {
            let mut rcpt = sample_receipt(
                "fly",
                WorkloadMode::Command,
                SandboxOperation::Exec,
                false,
                ReceiptTimings {
                    exec_ms: Some(i),
                    ..ReceiptTimings::default()
                },
                ReceiptResources::default(),
                BillingModel::Uptime,
                ReceiptOutcome::success(),
            );
            rcpt.sandbox_id = Some(format!("sbx_fly_{i}"));
            ledger.emit(&rcpt).await.unwrap();
        }

        let docker_create = sample_receipt(
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Create,
            true,
            ReceiptTimings {
                provision_ms: Some(12),
                ..ReceiptTimings::default()
            },
            ReceiptResources::default(),
            BillingModel::Local,
            ReceiptOutcome::success(),
        );
        ledger.emit(&docker_create).await.unwrap();

        assert_eq!(
            ledger
                .list_receipts(&ReceiptFilter::new().with_provider("fly"))
                .unwrap()
                .len(),
            100
        );
        assert_eq!(
            ledger
                .list_receipts(&ReceiptFilter::new().with_operation(SandboxOperation::Create))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            ledger
                .list_receipts(&ReceiptFilter::new().with_sandbox_id("sbx_fly_42"))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            ledger
                .list_receipts(&ReceiptFilter::new().with_mode(WorkloadMode::Worker))
                .unwrap()
                .len(),
            0
        );

        let fly_summaries = ledger
            .summarize_by_provider(&ReceiptFilter::new().with_provider("fly"))
            .unwrap();
        assert_eq!(fly_summaries.len(), 1);
        assert_eq!(fly_summaries[0].exec_ms.count, 100);
        assert_eq!(fly_summaries[0].exec_ms.p50_ms, Some(50.0));
        assert_eq!(fly_summaries[0].exec_ms.p95_ms, Some(95.0));
        assert_approx_eq(fly_summaries[0].exec_ms.mean_ms.unwrap(), 50.5, 1e-12);
    }

    #[tokio::test]
    async fn http_receipt_sink_emit_batch_ndjson_and_status_classification() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/batch"))
            .and(header("content-type", "application/x-ndjson"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let sink = HttpReceiptSink::new(format!("{}/v1/batch", server.uri())).unwrap();
        let batch = vec![
            sample_receipt(
                "docker",
                WorkloadMode::Command,
                SandboxOperation::Create,
                true,
                ReceiptTimings::default(),
                ReceiptResources::default(),
                BillingModel::Local,
                ReceiptOutcome::success(),
            ),
            sample_receipt(
                "fly",
                WorkloadMode::Worker,
                SandboxOperation::SpawnWorker,
                true,
                ReceiptTimings::default(),
                ReceiptResources::default(),
                BillingModel::Uptime,
                ReceiptOutcome::success(),
            ),
        ];
        sink.emit_batch(&batch).await.expect("emit NDJSON batch");

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        let body = std::str::from_utf8(&reqs[0].body).unwrap();
        assert_eq!(body.lines().count(), 2);

        // Verify 401 -> AuthFailed and 429 -> QuotaExceeded without body leakage.
        Mock::given(method("POST"))
            .and(path("/v1/unauth"))
            .respond_with(ResponseTemplate::new(401).set_body_string(DEFAULT_CANARY_SECRET))
            .mount(&server)
            .await;
        let unauth_sink = HttpReceiptSink::new(format!("{}/v1/unauth", server.uri())).unwrap();
        let err_401 = unauth_sink.emit(&batch[0]).await.unwrap_err();
        assert_eq!(err_401.failure_code(), FailureCode::AuthFailed);
        assert_error_no_canary_leak(&err_401, DEFAULT_CANARY_SECRET, "HTTP 401 scrubbing");
    }

    #[tokio::test]
    async fn sink_from_config_wires_all_sink_kinds_and_noop_scrubs() {
        let tmp = TempDir::new().expect("tempdir");

        // 1. LocalLedger
        let ledger_cfg = TelemetryConfig {
            sink: TelemetrySinkKind::LocalLedger,
            ledger_path: tmp.path().join("cfg/receipts.db"),
            jsonl_path: Some(tmp.path().join("cfg/receipts.jsonl")),
            http_endpoint: None,
            ..TelemetryConfig::default()
        };
        let s_ledger = sink_from_config(&ledger_cfg).expect("local_ledger from config");

        // 2. Otel (tracing_only + optional jsonl)
        let otel_cfg = TelemetryConfig {
            sink: TelemetrySinkKind::Otel,
            ledger_path: tmp.path().join("unused.db"),
            jsonl_path: Some(tmp.path().join("cfg/otel.jsonl")),
            http_endpoint: None,
            ..TelemetryConfig::default()
        };
        let s_otel = sink_from_config(&otel_cfg).expect("otel from config");

        let rcpt = sample_receipt(
            "cloudflare",
            WorkloadMode::Worker,
            SandboxOperation::Status,
            false,
            ReceiptTimings {
                active_duration_ms: Some(2_000),
                ..ReceiptTimings::default()
            },
            ReceiptResources {
                vcpu: 1.0,
                memory_mb: 1024,
                vcpu_seconds: 0.0,
                memory_gb_seconds: 0.0,
                disk_gb_seconds: None,
                peak_memory_mb: None,
                gpu_model: None,
                gpu_count: None,
                gpu_seconds: None,
            },
            BillingModel::ActiveCpu,
            ReceiptOutcome::success(),
        );
        let catalog = PricingCatalog::builtin().unwrap();
        let stamped = build_catalog_stamped_receipt_with_floor(
            &rcpt,
            &catalog,
            Some(&CostFloor {
                min_billable_seconds: None,
                min_cost_usd: Some(0.000500),
            }),
        )
        .unwrap();
        assert_approx_eq(stamped.cost.catalog_estimated_cost_usd, 0.000500, 1e-12);

        s_ledger.emit(&stamped).await.unwrap();
        s_otel.emit(&stamped).await.unwrap();
        assert!(!tmp.path().join("unused.db").exists());

        // 3. Http without endpoint must fail cleanly.
        let bad_http_cfg = TelemetryConfig {
            sink: TelemetrySinkKind::Http,
            ledger_path: tmp.path().join("unused2.db"),
            jsonl_path: None,
            http_endpoint: None,
            ..TelemetryConfig::default()
        };
        assert!(sink_from_config(&bad_http_cfg).is_err());

        // 4. NoopReceiptSink still enforces scrub_and_validate_receipt.
        let mut invalid = stamped;
        invalid.measurement_vantage = MeasurementVantage::InPath; // mismatches Worker
        assert!(NoopReceiptSink.emit(&invalid).await.is_err());
    }

    #[tokio::test]
    async fn local_ledger_sink_upgrades_v0_2_schema_and_summarizes_max_peak_memory_mb() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let sqlite_path = tmp.path().join("legacy_v0_2.db");

        // 1. Seed a SQLite database using the exact v0.2.0 CREATE TABLE schema (without `peak_memory_mb`).
        {
            let raw_conn = rusqlite::Connection::open(&sqlite_path).expect("open raw v0.2 db");
            raw_conn
                .execute_batch(
                    r#"
                    CREATE TABLE receipts (
                        receipt_id TEXT PRIMARY KEY NOT NULL,
                        sandbox_id TEXT,
                        provider TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        measurement_vantage TEXT NOT NULL,
                        cold_start INTEGER NOT NULL,
                        ok INTEGER NOT NULL,
                        failure_code TEXT,
                        diagnostic_step TEXT,
                        provision_ms INTEGER,
                        exec_ms INTEGER,
                        file_io_ms INTEGER,
                        active_duration_ms INTEGER,
                        drain_ms INTEGER,
                        teardown_ms INTEGER,
                        vcpu_seconds REAL NOT NULL,
                        memory_gb_seconds REAL NOT NULL,
                        catalog_estimated_cost_usd REAL NOT NULL,
                        provider_reported_cost_usd REAL,
                        timestamp_rfc3339 TEXT NOT NULL,
                        receipt_json TEXT NOT NULL
                    );
                    "#,
                )
                .expect("create v0.2 receipts table");

            let legacy_rcpt = sample_receipt(
                "docker",
                WorkloadMode::Command,
                SandboxOperation::Create,
                true,
                ReceiptTimings {
                    provision_ms: Some(25),
                    ..ReceiptTimings::default()
                },
                ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(2.0, 1024), 25),
                BillingModel::Local,
                ReceiptOutcome::success(),
            );
            let legacy_json = serde_json::to_string(&legacy_rcpt).unwrap();
            assert!(!legacy_json.contains("peak_memory_mb"));

            raw_conn
                .execute(
                    r#"
                    INSERT INTO receipts (
                        receipt_id, sandbox_id, provider, mode, operation, measurement_vantage,
                        cold_start, ok, failure_code, diagnostic_step, provision_ms, exec_ms,
                        file_io_ms, active_duration_ms, drain_ms, teardown_ms, vcpu_seconds,
                        memory_gb_seconds, catalog_estimated_cost_usd, provider_reported_cost_usd,
                        timestamp_rfc3339, receipt_json
                    ) VALUES (
                        ?1, ?2, ?3, 'command', 'create', 'in_path',
                        1, 1, NULL, NULL, 25, NULL,
                        NULL, NULL, NULL, NULL, 0.05,
                        0.025, 0.0, NULL,
                        ?4, ?5
                    )
                    "#,
                    rusqlite::params![
                        legacy_rcpt.receipt_id,
                        legacy_rcpt.sandbox_id,
                        legacy_rcpt.provider,
                        legacy_rcpt.timestamp.to_rfc3339(),
                        legacy_json,
                    ],
                )
                .expect("insert v0.2 receipt");
        }

        // 2. Open via LocalLedgerSink -> runs idempotent `ALTER TABLE receipts ADD COLUMN peak_memory_mb INTEGER`.
        let ledger =
            LocalLedgerSink::open(&sqlite_path).expect("upgrade v0.2 ledger automatically");
        let existing = ledger
            .list_receipts(&ReceiptFilter::new())
            .expect("list pre-existing v0.2 receipt");
        assert_eq!(existing.len(), 1);
        assert_eq!(existing[0].resources.peak_memory_mb, None);

        // 3. Record new receipts with peak_memory_mb across cohorts, plus a provider without peak_memory_mb.
        let rcpt_cmd_low = sample_receipt(
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(15),
                ..ReceiptTimings::default()
            },
            ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(2.0, 1024), 15)
                .with_peak_memory_mb(Some(192)),
            BillingModel::Local,
            ReceiptOutcome::success(),
        );
        let rcpt_cmd_high = sample_receipt(
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Destroy,
            false,
            ReceiptTimings {
                teardown_ms: Some(10),
                ..ReceiptTimings::default()
            },
            ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(2.0, 1024), 10)
                .with_peak_memory_mb(Some(348)),
            BillingModel::Local,
            ReceiptOutcome::success(),
        );
        let high_id = rcpt_cmd_high.receipt_id.clone();

        let rcpt_worker = sample_receipt(
            "docker",
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            ReceiptTimings {
                drain_ms: Some(30),
                ..ReceiptTimings::default()
            },
            ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(4.0, 2048), 30)
                .with_peak_memory_mb(Some(780)),
            BillingModel::Local,
            ReceiptOutcome::success(),
        );

        let rcpt_fly_none = sample_receipt(
            "fly",
            WorkloadMode::Command,
            SandboxOperation::Status,
            false,
            ReceiptTimings {
                active_duration_ms: Some(50),
                ..ReceiptTimings::default()
            },
            ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(1.0, 512), 50),
            BillingModel::Uptime,
            ReceiptOutcome::success(),
        );

        for r in [&rcpt_cmd_low, &rcpt_cmd_high, &rcpt_worker, &rcpt_fly_none] {
            ledger.emit(r).await.expect("emit receipt after migration");
        }
        drop(ledger);

        // 4. Re-open upgraded database to verify idempotent re-initialization and SQLite column persistence.
        let reopened = LocalLedgerSink::open(&sqlite_path).expect("reopen upgraded ledger");
        {
            let raw_conn = rusqlite::Connection::open(&sqlite_path).unwrap();
            let stored_col: Option<i64> = raw_conn
                .query_row(
                    "SELECT peak_memory_mb FROM receipts WHERE receipt_id = ?1",
                    rusqlite::params![high_id],
                    |row| row.get(0),
                )
                .expect("query peak_memory_mb column");
            assert_eq!(stored_col.and_then(|v| u64::try_from(v).ok()), Some(348));
        }

        let summaries = reopened
            .summarize_by_provider(&ReceiptFilter::new())
            .expect("summarize cohorts");
        assert_eq!(summaries.len(), 3);

        let docker_cmd = summaries
            .iter()
            .find(|s| s.provider == "docker" && s.mode == WorkloadMode::Command)
            .unwrap();
        assert_eq!(docker_cmd.total_ops, 3);
        assert_eq!(docker_cmd.max_peak_memory_mb, Some(348));

        let docker_worker = summaries
            .iter()
            .find(|s| s.provider == "docker" && s.mode == WorkloadMode::Worker)
            .unwrap();
        assert_eq!(docker_worker.max_peak_memory_mb, Some(780));

        let fly_cmd = summaries
            .iter()
            .find(|s| s.provider == "fly" && s.mode == WorkloadMode::Command)
            .unwrap();
        assert_eq!(fly_cmd.max_peak_memory_mb, None);
        let fly_json = serde_json::to_value(fly_cmd).unwrap();
        assert!(fly_json.get("max_peak_memory_mb").is_none());

        // 5. Concurrent legacy v0.2 opens must serialize migration cleanly without failing on
        //    `duplicate column name: peak_memory_mb`.
        let concurrent_path = tmp.path().join("legacy_v0_2_concurrent.db");
        {
            let raw_conn =
                rusqlite::Connection::open(&concurrent_path).expect("open concurrent v0.2 db");
            raw_conn
                .execute_batch(
                    r#"
                    PRAGMA journal_mode = WAL;
                    CREATE TABLE receipts (
                        receipt_id TEXT PRIMARY KEY NOT NULL,
                        sandbox_id TEXT,
                        provider TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        measurement_vantage TEXT NOT NULL,
                        cold_start INTEGER NOT NULL,
                        ok INTEGER NOT NULL,
                        failure_code TEXT,
                        diagnostic_step TEXT,
                        provision_ms INTEGER,
                        exec_ms INTEGER,
                        file_io_ms INTEGER,
                        active_duration_ms INTEGER,
                        drain_ms INTEGER,
                        teardown_ms INTEGER,
                        vcpu_seconds REAL NOT NULL,
                        memory_gb_seconds REAL NOT NULL,
                        catalog_estimated_cost_usd REAL NOT NULL,
                        provider_reported_cost_usd REAL,
                        timestamp_rfc3339 TEXT NOT NULL,
                        receipt_json TEXT NOT NULL
                    );
                    "#,
                )
                .expect("create concurrent v0.2 schema");
        }

        let thread_count = 8;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);
        for _ in 0..thread_count {
            let b = std::sync::Arc::clone(&barrier);
            let p = concurrent_path.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                LocalLedgerSink::open(&p).expect("concurrent v0.2 ledger open must succeed")
            }));
        }
        for h in handles {
            let sink = h.join().expect("migration thread panicked");
            assert_eq!(sink.list_receipts(&ReceiptFilter::new()).unwrap().len(), 0);
        }
    }

    #[tokio::test]
    async fn local_ledger_sink_upgrades_v0_3_schema_and_summarizes_gpu_seconds_and_rates() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let sqlite_path = tmp.path().join("legacy_v0_3.db");
        let catalog = PricingCatalog::builtin().expect("builtin pricing catalog");

        // 1. Seed a SQLite database using the exact v0.3.0 schema (with `peak_memory_mb`, without GPU columns).
        {
            let raw_conn = rusqlite::Connection::open(&sqlite_path).expect("open raw v0.3 db");
            raw_conn
                .execute_batch(
                    r#"
                    CREATE TABLE receipts (
                        receipt_id TEXT PRIMARY KEY NOT NULL,
                        sandbox_id TEXT,
                        provider TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        measurement_vantage TEXT NOT NULL,
                        cold_start INTEGER NOT NULL,
                        ok INTEGER NOT NULL,
                        failure_code TEXT,
                        diagnostic_step TEXT,
                        provision_ms INTEGER,
                        exec_ms INTEGER,
                        file_io_ms INTEGER,
                        active_duration_ms INTEGER,
                        drain_ms INTEGER,
                        teardown_ms INTEGER,
                        vcpu_seconds REAL NOT NULL,
                        memory_gb_seconds REAL NOT NULL,
                        peak_memory_mb INTEGER,
                        catalog_estimated_cost_usd REAL NOT NULL,
                        provider_reported_cost_usd REAL,
                        timestamp_rfc3339 TEXT NOT NULL,
                        receipt_json TEXT NOT NULL
                    );
                    "#,
                )
                .expect("create v0.3 receipts table");

            let legacy_rcpt = sample_receipt(
                "modal",
                WorkloadMode::Command,
                SandboxOperation::Create,
                true,
                ReceiptTimings {
                    provision_ms: Some(120),
                    ..ReceiptTimings::default()
                },
                ReceiptResources::from_spec_and_duration_ms(&ResourceSpec::new(2.0, 2048), 120)
                    .with_peak_memory_mb(Some(256)),
                BillingModel::ActiveCpu,
                ReceiptOutcome::success(),
            );
            let legacy_json = serde_json::to_string(&legacy_rcpt).unwrap();
            assert!(!legacy_json.contains("gpu_seconds"));

            raw_conn
                .execute(
                    r#"
                    INSERT INTO receipts (
                        receipt_id, sandbox_id, provider, mode, operation, measurement_vantage,
                        cold_start, ok, failure_code, diagnostic_step, provision_ms, exec_ms,
                        file_io_ms, active_duration_ms, drain_ms, teardown_ms, vcpu_seconds,
                        memory_gb_seconds, peak_memory_mb, catalog_estimated_cost_usd,
                        provider_reported_cost_usd, timestamp_rfc3339, receipt_json
                    ) VALUES (
                        ?1, ?2, ?3, 'command', 'create', 'in_path',
                        1, 1, NULL, NULL, 120, NULL,
                        NULL, NULL, NULL, NULL, 0.24,
                        0.24, 256, 0.0,
                        NULL, ?4, ?5
                    )
                    "#,
                    rusqlite::params![
                        legacy_rcpt.receipt_id,
                        legacy_rcpt.sandbox_id,
                        legacy_rcpt.provider,
                        legacy_rcpt.timestamp.to_rfc3339(),
                        legacy_json,
                    ],
                )
                .expect("insert v0.3 receipt");
        }

        // 2. Open via LocalLedgerSink -> runs idempotent migration adding `gpu_model`, `gpu_count`, `gpu_seconds`.
        let ledger =
            LocalLedgerSink::open(&sqlite_path).expect("upgrade v0.3 ledger automatically");

        let gpu_spec =
            ResourceSpec::new(4.0, 16_384).with_gpu(crate::types::GpuSpec::new("H100", 2));
        let gpu_exec_raw = sample_receipt(
            "modal",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(2_000),
                ..ReceiptTimings::default()
            },
            ReceiptResources::from_spec_and_duration_ms(&gpu_spec, 2_000),
            BillingModel::ActiveCpu,
            ReceiptOutcome::success(),
        );
        let gpu_exec = build_catalog_stamped_receipt(&gpu_exec_raw, &catalog)
            .expect("stamp modal H100 exec receipt");
        let gpu_exec_id = gpu_exec.receipt_id.clone();

        // 2x H100 for 2.0s = 4.0 gpu_seconds * $0.00109700 + 8.0 vcpu_s * $0.00001310 + 32.0 mem_gb_s * $0.00000222
        let expected_cost = (4.0 * 0.00109700) + (8.0 * 0.00001310) + (32.0 * 0.00000222);
        assert_approx_eq(
            gpu_exec.cost.catalog_estimated_cost_usd,
            expected_cost,
            1e-12,
        );
        assert_approx_eq(
            catalog.providers["modal"].estimate_cost_usd(&gpu_exec.resources),
            expected_cost,
            1e-12,
        );

        ledger
            .emit(&gpu_exec)
            .await
            .expect("persist GPU receipt after v0.4 migration");
        drop(ledger);

        // 3. Verify SQLite GPU columns and cohort aggregation (`total_gpu_seconds`).
        {
            let raw_conn = rusqlite::Connection::open(&sqlite_path).unwrap();
            let (model, count, secs): (Option<String>, Option<i64>, Option<f64>) = raw_conn
                .query_row(
                    "SELECT gpu_model, gpu_count, gpu_seconds FROM receipts WHERE receipt_id = ?1",
                    rusqlite::params![gpu_exec_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .expect("query v0.4 GPU columns");
            assert_eq!(model.as_deref(), Some("H100"));
            assert_eq!(count, Some(2));
            assert_eq!(secs, Some(4.0));
        }

        let reopened = LocalLedgerSink::open(&sqlite_path).expect("reopen v0.4 ledger");
        let summaries = reopened
            .summarize_by_provider(&ReceiptFilter::new().with_provider("modal"))
            .expect("summarize modal cohort");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].total_ops, 2);
        assert_eq!(summaries[0].max_peak_memory_mb, Some(256));
        assert_eq!(summaries[0].total_gpu_seconds, Some(4.0));

        // 4. Scrub guard rejects unsafe `gpu_model`, `gpu_count = 0`, and negative `gpu_seconds`.
        let mut bad_model = gpu_exec.clone();
        bad_model.resources.gpu_model = Some(format!("https://evil?{DEFAULT_CANARY_SECRET}"));
        let err = scrub_and_validate_receipt(&bad_model).unwrap_err();
        assert_error_no_canary_leak(&err, DEFAULT_CANARY_SECRET, "poisoned gpu_model");

        let mut zero_count = gpu_exec.clone();
        zero_count.resources.gpu_count = Some(0);
        assert!(scrub_and_validate_receipt(&zero_count).is_err());

        let mut neg_secs = gpu_exec;
        neg_secs.resources.gpu_seconds = Some(-1.0);
        assert!(scrub_and_validate_receipt(&neg_secs).is_err());
    }
}
