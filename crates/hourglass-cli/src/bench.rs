//! Reproducible cross-provider sandbox benchmark runner (`hourglass bench`).
//!
//! Executes standardized end-to-end trials per provider in `Command` (`InPath`) or `Worker`
//! (`OutOfBand`) mode, persists every operation [`Receipt`] into [`LocalLedgerSink`], and renders
//! both `--format markdown` and `--format json` directly from
//! [`LocalLedgerSink::summarize_by_provider`].

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Args;
use hourglass_core::router::SandboxRouter;
use hourglass_core::telemetry::{LocalLedgerSink, ReceiptFilter};
use hourglass_core::{
    BillingModel, ConfigErrorKind, CreateSandboxRequest, DiagnosticStep, EgressCapability,
    EgressPolicy, ExecRequest, FailureCode, FileWriteRequest, GpuSpec, HourglassConfig,
    HourglassError, OsEnvironment, PricingCatalog, Receipt, ReceiptCost, ReceiptOutcome,
    ReceiptResources, ReceiptSink, ReceiptTimings, RoutingStrategySpec, SandboxOperation,
    SandboxProvider, TelemetrySinkKind, WorkloadMode, DEFAULT_PRICING_CATALOG_VERSION,
};

use crate::commands::{
    build_cli_providers, combine_ledger_with_configured_sink, parse_cli_gpu_flags,
    CANONICAL_PROVIDER_IDS,
};
use crate::format::{format_benchmark_summaries, CliWorkloadMode, TableOutputFormat};

/// Standardized 1 KiB payload size written & verified during `Command`-mode benchmark trials.
pub const BENCH_PAYLOAD_BYTES: usize = 1024;

/// Guest path inside `/workspace` used for `Command`-mode file I/O benchmarking.
pub const BENCH_GUEST_FILE_PATH: &str = "/workspace/hourglass-bench-1kib.bin";

/// Arguments for `hourglass bench`.
#[derive(Debug, Clone, Args, PartialEq, Eq)]
pub struct BenchCommandArgs {
    /// Comma-separated provider IDs to benchmark (defaults to enabled providers or `"docker"`).
    #[arg(long, value_delimiter = ',', value_name = "CSV")]
    pub providers: Option<Vec<String>>,

    /// Number of end-to-end benchmark iterations per provider.
    #[arg(long, default_value_t = 3, value_name = "N")]
    pub iterations: usize,

    /// Workload topology to benchmark (`command` or `worker`).
    #[arg(long, value_enum, default_value_t = CliWorkloadMode::Command)]
    pub mode: CliWorkloadMode,

    /// Container OCI image or microVM template identifier.
    #[arg(long, default_value = "alpine:3.20", value_name = "IMAGE")]
    pub image: String,

    /// Optional SQLite ledger path override (or `:memory:`).
    #[arg(long, value_name = "PATH")]
    pub ledger: Option<String>,

    /// Output format (`markdown` table or `json`).
    #[arg(long, value_enum, default_value_t = TableOutputFormat::Markdown)]
    pub format: TableOutputFormat,

    /// Optional file path where the rendered benchmark report is also written.
    #[arg(long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Optional GPU accelerator request (`<MODEL>`, `<MODEL>:<COUNT>`, `:<COUNT>`, or `<COUNT>`, e.g. `H100`, `A10G:2`).
    #[arg(long, value_name = "SPEC")]
    pub gpu: Option<String>,

    /// Optional per-GPU minimum VRAM floor in GiB (implies 1 GPU when `--gpu` is omitted).
    #[arg(long, value_name = "GIB")]
    pub min_vram_gb: Option<u64>,
}

impl Default for BenchCommandArgs {
    fn default() -> Self {
        Self {
            providers: None,
            iterations: 3,
            mode: CliWorkloadMode::Command,
            image: "alpine:3.20".to_string(),
            ledger: None,
            format: TableOutputFormat::Markdown,
            output: None,
            gpu: None,
            min_vram_gb: None,
        }
    }
}

/// Resolves the ordered list of target provider IDs for `hourglass bench`.
pub fn resolve_bench_provider_ids(
    args: &BenchCommandArgs,
    config: &HourglassConfig,
) -> Vec<String> {
    if let Some(explicit) = &args.providers {
        let mut deduped = Vec::new();
        for raw in explicit {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !deduped.iter().any(|existing| existing == trimmed) {
                deduped.push(trimmed.to_string());
            }
        }
        if !deduped.is_empty() {
            return deduped;
        }
    }

    let mut enabled: Vec<String> = CANONICAL_PROVIDER_IDS
        .iter()
        .copied()
        .filter(|id| config.is_provider_enabled(id))
        .map(str::to_string)
        .collect();

    for (extra_id, extra_cfg) in &config.providers.extra {
        if extra_cfg.enabled && !enabled.iter().any(|existing| existing == extra_id) {
            enabled.push(extra_id.clone());
        }
    }

    if enabled.is_empty() {
        vec!["docker".to_string()]
    } else {
        enabled
    }
}

/// Generates the deterministic 1 KiB binary payload used by `Command`-mode file I/O trials.
pub fn build_bench_payload_1kib() -> Vec<u8> {
    (0..BENCH_PAYLOAD_BYTES)
        .map(|idx| (idx % 251) as u8)
        .collect()
}

/// Runs `hourglass bench` against configured providers and persists receipts into [`LocalLedgerSink`].
pub async fn run_bench(
    args: &BenchCommandArgs,
    config: &HourglassConfig,
    catalog: &PricingCatalog,
) -> Result<String, HourglassError> {
    config.validate()?;
    if args.iterations == 0 {
        return Err(HourglassError::routing(
            FailureCode::InternalError,
            DiagnosticStep::Config,
        ));
    }

    let target_ids = resolve_bench_provider_ids(args, config);
    let ledger = if let Some(override_path) = args.ledger.as_deref() {
        Arc::new(LocalLedgerSink::open(override_path)?)
    } else if config.telemetry.sink == TelemetrySinkKind::LocalLedger {
        Arc::new(LocalLedgerSink::open_with_jsonl(
            &config.telemetry.ledger_path,
            config.telemetry.jsonl_path.as_deref(),
        )?)
    } else {
        Arc::new(LocalLedgerSink::in_memory()?)
    };

    let sink = combine_ledger_with_configured_sink(&ledger, config, args.ledger.is_some());
    let providers = build_cli_providers(config, catalog, &target_ids, None)?;

    run_bench_with_providers_and_sink(args, &target_ids, catalog, ledger, sink, providers).await
}

/// Deterministic entry point executing `hourglass bench` against caller-supplied [`SandboxProvider`]s.
pub async fn run_bench_with_providers(
    args: &BenchCommandArgs,
    catalog: &PricingCatalog,
    ledger: Arc<LocalLedgerSink>,
    providers: Vec<Arc<dyn SandboxProvider>>,
) -> Result<String, HourglassError> {
    if args.iterations == 0 {
        return Err(HourglassError::routing(
            FailureCode::InternalError,
            DiagnosticStep::Config,
        ));
    }
    let target_ids: Vec<String> = match &args.providers {
        Some(explicit) if explicit.iter().any(|s| !s.trim().is_empty()) => explicit
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => providers
            .iter()
            .map(|p| p.provider_id().to_string())
            .collect(),
    };
    let sink: Arc<dyn ReceiptSink> = Arc::clone(&ledger) as Arc<dyn ReceiptSink>;
    run_bench_with_providers_and_sink(args, &target_ids, catalog, ledger, sink, providers).await
}

async fn run_bench_with_providers_and_sink(
    args: &BenchCommandArgs,
    target_ids: &[String],
    catalog: &PricingCatalog,
    ledger: Arc<LocalLedgerSink>,
    sink: Arc<dyn ReceiptSink>,
    providers: Vec<Arc<dyn SandboxProvider>>,
) -> Result<String, HourglassError> {
    let requested_gpu = parse_cli_gpu_flags(args.gpu.as_deref(), args.min_vram_gb)?;

    let router = SandboxRouter::builder()
        .providers(providers)
        .receipt_sink(Arc::clone(&sink))
        .pricing_catalog(catalog.clone())
        .build();

    for provider_id in target_ids {
        if router.provider(provider_id).is_none() {
            return Err(HourglassError::config(ConfigErrorKind::UnknownProvider {
                provider_id: provider_id.clone(),
            }));
        }
    }

    let mode = WorkloadMode::from(args.mode);
    let payload_1kib = build_bench_payload_1kib();
    debug_assert_eq!(payload_1kib.len(), BENCH_PAYLOAD_BYTES);

    for provider_id in target_ids {
        let egress = preferred_bench_egress(&router, provider_id);
        let explicit = RoutingStrategySpec::Explicit {
            provider: provider_id.clone(),
        };

        for _ in 0..args.iterations {
            match mode {
                WorkloadMode::Command => {
                    run_command_trial(
                        &router,
                        &sink,
                        catalog,
                        provider_id,
                        &args.image,
                        &egress,
                        requested_gpu.as_ref(),
                        &explicit,
                        &payload_1kib,
                    )
                    .await?;
                }
                WorkloadMode::Worker => {
                    run_worker_trial(
                        &router,
                        provider_id,
                        &args.image,
                        &egress,
                        requested_gpu.as_ref(),
                        &explicit,
                    )
                    .await;
                }
            }
        }
    }

    // MANDATORY INVARIANT: Render both `--format markdown` and `--format json` directly from
    // `LocalLedgerSink::summarize_by_provider`, preserving strict `(provider, mode, measurement_vantage)`
    // separation.
    let mut summaries = ledger.summarize_by_provider(&ReceiptFilter::new().with_mode(mode))?;
    summaries.retain(|s| {
        target_ids.iter().any(|target| target == &s.provider) || s.provider == "router"
    });

    let rendered = format_benchmark_summaries(&summaries, catalog, args.format)?;
    if let Some(output_path) = &args.output {
        write_report_file(output_path, &rendered)?;
    }

    Ok(rendered)
}

#[allow(clippy::too_many_arguments)]
async fn run_command_trial(
    router: &SandboxRouter,
    sink: &Arc<dyn ReceiptSink>,
    catalog: &PricingCatalog,
    provider_id: &str,
    image: &str,
    egress: &EgressPolicy,
    requested_gpu: Option<&GpuSpec>,
    explicit: &RoutingStrategySpec,
    payload_1kib: &[u8],
) -> Result<(), HourglassError> {
    let effective_image = resolve_bench_image(router, provider_id, image);
    let mut create_req = CreateSandboxRequest::command(effective_image);
    create_req.egress = egress.clone();
    create_req.resources.gpu = requested_gpu.cloned();

    let created = match router.create(&create_req, Some(explicit)).await {
        Ok(env) => env,
        Err(_) => return Ok(()),
    };
    let sandbox_id = created.data.sandbox_id;

    let write_req = FileWriteRequest {
        path: BENCH_GUEST_FILE_PATH.to_string(),
        contents: payload_1kib.to_vec(),
    };

    if router.write_file(&sandbox_id, &write_req).await.is_ok() {
        if let Ok(read_env) = router.read_file(&sandbox_id, BENCH_GUEST_FILE_PATH).await {
            if read_env.data.contents != payload_1kib {
                let verify_fail = build_verification_failure_receipt(
                    &sandbox_id,
                    provider_id,
                    catalog,
                    SandboxOperation::ReadFile,
                    FailureCode::FileIoError,
                    DiagnosticStep::FileIo,
                );
                sink.emit(&verify_fail).await?;
            } else {
                let exec_req = if is_windows_provider(router, provider_id) {
                    ExecRequest::new(["cmd.exe", "/c", "echo ok"])
                } else {
                    ExecRequest::new(["sh", "-lc", "echo ok"])
                };
                if let Ok(exec_env) = router.exec(&sandbox_id, &exec_req).await {
                    let stdout_trimmed = exec_env.data.stdout_utf8_lossy();
                    let bad_stdout =
                        !exec_env.data.stdout.is_empty() && stdout_trimmed.trim() != "ok";
                    if exec_env.data.exit_code != 0 || bad_stdout {
                        let exec_fail = build_verification_failure_receipt(
                            &sandbox_id,
                            provider_id,
                            catalog,
                            SandboxOperation::Exec,
                            FailureCode::InternalError,
                            DiagnosticStep::Exec,
                        );
                        sink.emit(&exec_fail).await?;
                    }
                }
            }
        }
    }

    let _ = router.destroy(&sandbox_id).await;
    Ok(())
}

async fn run_worker_trial(
    router: &SandboxRouter,
    provider_id: &str,
    image: &str,
    egress: &EgressPolicy,
    requested_gpu: Option<&GpuSpec>,
    explicit: &RoutingStrategySpec,
) {
    let entrypoint = if is_windows_provider(router, provider_id) {
        vec![
            "powershell.exe".to_string(),
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            "Start-Sleep -Seconds 30".to_string(),
        ]
    } else {
        vec!["sh".to_string(), "-lc".to_string(), "sleep 30".to_string()]
    };
    let effective_image = resolve_bench_image(router, provider_id, image);
    let mut worker_req = CreateSandboxRequest::worker(effective_image, entrypoint);
    worker_req.egress = egress.clone();
    worker_req.resources.gpu = requested_gpu.cloned();
    worker_req.drain_grace_secs = Some(5);

    let spawned = match router.spawn_worker(&worker_req, Some(explicit)).await {
        Ok(env) => env,
        Err(_) => return,
    };
    let sandbox_id = spawned.data.sandbox_id;

    if router.status(&sandbox_id).await.is_ok() {
        let _ = router.drain(&sandbox_id).await;
    }
    let _ = router.destroy(&sandbox_id).await;
}

const DEFAULT_BENCH_IMAGE: &str = "alpine:3.20";

fn resolve_bench_image(router: &SandboxRouter, provider_id: &str, image: &str) -> String {
    let trimmed = image.trim();
    if is_windows_provider(router, provider_id)
        && (trimmed.is_empty() || trimmed.eq_ignore_ascii_case(DEFAULT_BENCH_IMAGE))
    {
        String::new()
    } else {
        image.to_string()
    }
}

fn is_windows_provider(router: &SandboxRouter, provider_id: &str) -> bool {
    router
        .provider(provider_id)
        .is_some_and(|p| p.capabilities().os_environment == OsEnvironment::Windows)
}

fn preferred_bench_egress(router: &SandboxRouter, provider_id: &str) -> EgressPolicy {
    if let Some(provider) = router.provider(provider_id) {
        let caps = provider.capabilities();
        if caps.supports_egress(EgressCapability::None) {
            return EgressPolicy::None;
        }
        if caps.supports_egress(EgressCapability::Full) {
            return EgressPolicy::Full;
        }
    }
    EgressPolicy::None
}

fn build_verification_failure_receipt(
    sandbox_id: &str,
    provider_id: &str,
    catalog: &PricingCatalog,
    operation: SandboxOperation,
    code: FailureCode,
    step: DiagnosticStep,
) -> Receipt {
    let billing_model = catalog
        .providers
        .get(provider_id)
        .map(|card| card.billing_model)
        .unwrap_or(BillingModel::Local);
    Receipt::new(
        Some(sandbox_id.to_string()),
        provider_id,
        WorkloadMode::Command,
        operation,
        false,
        ReceiptTimings::default(),
        ReceiptResources::default(),
        ReceiptCost {
            billing_model,
            pricing_catalog_version: if catalog.pricing_catalog_version.is_empty() {
                DEFAULT_PRICING_CATALOG_VERSION.to_string()
            } else {
                catalog.pricing_catalog_version.clone()
            },
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        },
        ReceiptOutcome::failure(code, step),
    )
}

fn write_report_file(path: &Path, rendered: &str) -> Result<(), HourglassError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?;
        }
    }
    let mut with_newline = hourglass_core::SecretRedactor::from_env().redact(rendered);
    if !with_newline.ends_with('\n') {
        with_newline.push('\n');
    }
    fs::write(path, with_newline).map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))
}
