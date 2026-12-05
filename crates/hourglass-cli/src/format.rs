//! Markdown and JSON formatters shared across `hourglass bench`, `hourglass stats`,
//! `hourglass providers`, and `hourglass sandbox`.

use clap::ValueEnum;
use hourglass_core::telemetry::{LatencyStats, ProviderBenchmarkSummary};
use hourglass_core::{
    BillingModel, CapabilityDescriptor, DiagnosticStep, EgressCapability, FailureCode,
    HourglassError, IsolationTier, MeasurementVantage, OsEnvironment, OutcomeEnvelope,
    PricingCatalog, ProviderRateCard, WorkloadMode,
};
use serde::{Deserialize, Serialize};

/// Table output format shared by `hourglass bench`, `hourglass stats`, and `hourglass providers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableOutputFormat {
    #[default]
    Markdown,
    Json,
}

/// Envelope output format for imperative `hourglass sandbox` lifecycle subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeOutputFormat {
    #[default]
    Pretty,
    Json,
}

/// CLI workload mode selector mapping 1:1 to [`WorkloadMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliWorkloadMode {
    #[default]
    Command,
    Worker,
}

impl From<CliWorkloadMode> for WorkloadMode {
    fn from(value: CliWorkloadMode) -> Self {
        match value {
            CliWorkloadMode::Command => Self::Command,
            CliWorkloadMode::Worker => Self::Worker,
        }
    }
}

impl From<WorkloadMode> for CliWorkloadMode {
    fn from(value: WorkloadMode) -> Self {
        match value {
            WorkloadMode::Command => Self::Command,
            WorkloadMode::Worker => Self::Worker,
        }
    }
}

/// Provider capability, configuration status, and rate-card entry rendered by `hourglass providers`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderRosterEntry {
    pub provider_id: String,
    pub display_name: String,
    pub enabled: bool,
    pub configured: bool,
    pub capabilities: CapabilityDescriptor,
    pub billing_model: BillingModel,
    pub rate_card: ProviderRateCard,
}

/// Top-level JSON report produced by `hourglass providers --format json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvidersReportJson {
    pub pricing_catalog_version: String,
    pub providers: Vec<ProviderRosterEntry>,
}

/// Enriched row rendered directly from [`ProviderBenchmarkSummary`] + [`PricingCatalog`].
///
/// Flattens the ledger's [`ProviderBenchmarkSummary`] verbatim (preserving strict
/// `(provider, mode, measurement_vantage)` cohort separation) while attaching the catalog's
/// `billing_model` and top-level dual cost aliases.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkSummaryRow {
    #[serde(flatten)]
    pub summary: ProviderBenchmarkSummary,
    pub billing_model: Option<BillingModel>,
    pub catalog_estimated_cost_usd: f64,
    pub provider_reported_cost_usd: Option<f64>,
}

/// Top-level JSON report produced by `hourglass bench --format json` and `hourglass stats --format json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkReportJson {
    pub pricing_catalog_version: String,
    pub summaries: Vec<BenchmarkSummaryRow>,
}

impl BenchmarkReportJson {
    /// Builds a [`BenchmarkReportJson`] directly from `LocalLedgerSink::summarize_by_provider` output.
    pub fn from_summaries(
        summaries: &[ProviderBenchmarkSummary],
        catalog: &PricingCatalog,
    ) -> Self {
        let rows = summaries
            .iter()
            .map(|summary| {
                let billing_model = catalog
                    .providers
                    .get(&summary.provider)
                    .map(|card| card.billing_model);
                BenchmarkSummaryRow {
                    summary: summary.clone(),
                    billing_model,
                    catalog_estimated_cost_usd: summary.total_catalog_estimated_cost_usd,
                    provider_reported_cost_usd: summary.total_provider_reported_cost_usd,
                }
            })
            .collect();

        Self {
            pricing_catalog_version: catalog.pricing_catalog_version.clone(),
            summaries: rows,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColumnAlign {
    Left,
    Right,
}

fn render_aligned_markdown_table(
    headers: &[&str],
    alignments: &[ColumnAlign],
    rows: &[Vec<String>],
) -> String {
    debug_assert_eq!(headers.len(), alignments.len());

    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count().max(3)).collect();

    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(idx) {
                *w = (*w).max(cell.chars().count());
            }
        }
    }

    let mut out = String::new();

    // Header row
    out.push('|');
    for (idx, header) in headers.iter().enumerate() {
        let width = widths[idx];
        out.push(' ');
        out.push_str(&pad_cell(header, width, alignments[idx]));
        out.push_str(" |");
    }
    out.push('\n');

    // Alignment rule row
    out.push('|');
    for (idx, align) in alignments.iter().enumerate() {
        let width = widths[idx];
        out.push(' ');
        match align {
            ColumnAlign::Left => {
                out.push(':');
                for _ in 0..width.saturating_sub(1) {
                    out.push('-');
                }
            }
            ColumnAlign::Right => {
                for _ in 0..width.saturating_sub(1) {
                    out.push('-');
                }
                out.push(':');
            }
        }
        out.push_str(" |");
    }
    out.push('\n');

    // Data rows
    for row in rows {
        out.push('|');
        for (idx, align) in alignments.iter().enumerate() {
            let width = widths[idx];
            let cell = row.get(idx).map(String::as_str).unwrap_or("");
            out.push(' ');
            out.push_str(&pad_cell(cell, width, *align));
            out.push_str(" |");
        }
        out.push('\n');
    }

    out.trim_end_matches('\n').to_string()
}

fn pad_cell(text: &str, width: usize, align: ColumnAlign) -> String {
    let char_len = text.chars().count();
    let pad = width.saturating_sub(char_len);
    match align {
        ColumnAlign::Left => format!("{text}{}", " ".repeat(pad)),
        ColumnAlign::Right => format!("{}{text}", " ".repeat(pad)),
    }
}

fn format_mode(mode: WorkloadMode) -> &'static str {
    match mode {
        WorkloadMode::Command => "command",
        WorkloadMode::Worker => "worker",
    }
}

fn format_vantage(vantage: MeasurementVantage) -> &'static str {
    match vantage {
        MeasurementVantage::InPath => "in_path",
        MeasurementVantage::OutOfBand => "out_of_band",
    }
}

fn format_billing_model(model: BillingModel) -> &'static str {
    match model {
        BillingModel::Local => "local",
        BillingModel::Uptime => "uptime",
        BillingModel::ActiveCpu => "active_cpu",
    }
}

fn format_os_environment(os: OsEnvironment) -> &'static str {
    match os {
        OsEnvironment::Linux => "linux",
        OsEnvironment::Macos => "macos",
        OsEnvironment::Windows => "windows",
        OsEnvironment::IsolateRuntime => "isolate_runtime",
    }
}

fn format_isolation_tier(tier: IsolationTier) -> &'static str {
    match tier {
        IsolationTier::Process => "process",
        IsolationTier::V8Isolate => "v8_isolate",
        IsolationTier::Container => "container",
        IsolationTier::GVisor => "gvisor",
        IsolationTier::MicroVm => "micro_vm",
    }
}

fn format_egress_capability(cap: EgressCapability) -> &'static str {
    match cap {
        EgressCapability::None => "none",
        EgressCapability::Allowlist => "allowlist",
        EgressCapability::Full => "full",
    }
}

fn format_bool_yes_no(val: bool) -> &'static str {
    if val {
        "yes"
    } else {
        "no"
    }
}

fn format_p50_p95(stats: &LatencyStats) -> String {
    match (stats.p50_ms, stats.p95_ms) {
        (Some(p50), Some(p95)) => format!("{p50:.1} / {p95:.1} ms"),
        _ => "n/a".to_string(),
    }
}

fn format_usd(amount: f64) -> String {
    format!("${amount:.6}")
}

fn format_rate_usd(amount: f64) -> String {
    format!("${amount:.8}")
}

/// Renders `hourglass providers` in Markdown or JSON.
pub fn format_providers_report(
    report: &ProvidersReportJson,
    format: TableOutputFormat,
) -> Result<String, HourglassError> {
    match format {
        TableOutputFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError)),
        TableOutputFormat::Markdown => {
            let headers = [
                "Provider",
                "Enabled",
                "Configured",
                "OS",
                "Isolation",
                "Cmd",
                "Worker",
                "GPUs",
                "Egress",
                "Secret Proxy",
                "Billing",
                "vCPU/s (USD)",
                "Mem GiB/s (USD)",
                "Disk GiB/s (USD)",
                "GPU/s (USD)",
                "Base/Inv (USD)",
            ];
            let alignments = [
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
            ];

            let rows: Vec<Vec<String>> = report
                .providers
                .iter()
                .map(|entry| {
                    let egress = if entry.capabilities.egress_modes.is_empty() {
                        "none".to_string()
                    } else {
                        entry
                            .capabilities
                            .egress_modes
                            .iter()
                            .copied()
                            .map(format_egress_capability)
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    let gpus = if entry.capabilities.max_gpus == 0 {
                        "none".to_string()
                    } else if entry.capabilities.gpu_models.is_empty() {
                        format!("up to {} (any)", entry.capabilities.max_gpus)
                    } else {
                        format!(
                            "up to {} ({})",
                            entry.capabilities.max_gpus,
                            entry.capabilities.gpu_models.join(", ")
                        )
                    };

                    vec![
                        format!("{} ({})", entry.provider_id, entry.display_name),
                        format_bool_yes_no(entry.enabled).to_string(),
                        format_bool_yes_no(entry.configured).to_string(),
                        format_os_environment(entry.capabilities.os_environment).to_string(),
                        format_isolation_tier(entry.capabilities.isolation_tier).to_string(),
                        format_bool_yes_no(entry.capabilities.command_mode).to_string(),
                        format_bool_yes_no(entry.capabilities.worker_mode).to_string(),
                        gpus,
                        egress,
                        format_bool_yes_no(entry.capabilities.secret_proxy_supported).to_string(),
                        format_billing_model(entry.billing_model).to_string(),
                        format_rate_usd(entry.rate_card.vcpu_per_second_usd),
                        format_rate_usd(entry.rate_card.memory_gb_per_second_usd),
                        format_rate_usd(entry.rate_card.disk_gb_per_second_usd),
                        format_rate_usd(entry.rate_card.gpu_per_second_usd),
                        format_rate_usd(entry.rate_card.base_invocation_usd),
                    ]
                })
                .collect();

            let table = render_aligned_markdown_table(&headers, &alignments, &rows);
            Ok(format!(
                "{table}\n\n_Pricing catalog version: `{}`_",
                report.pricing_catalog_version
            ))
        }
    }
}

/// Renders `Vec<ProviderBenchmarkSummary>` from `LocalLedgerSink::summarize_by_provider` in
/// Markdown or JSON.
///
/// Used identically by both `hourglass bench` and `hourglass stats` to guarantee strict
/// `(provider, mode, measurement_vantage)` separation and parity across surfaces.
pub fn format_benchmark_summaries(
    summaries: &[ProviderBenchmarkSummary],
    catalog: &PricingCatalog,
    format: TableOutputFormat,
) -> Result<String, HourglassError> {
    let report = BenchmarkReportJson::from_summaries(summaries, catalog);

    match format {
        TableOutputFormat::Json => serde_json::to_string_pretty(&report)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError)),
        TableOutputFormat::Markdown => {
            let headers = [
                "Provider",
                "Mode",
                "Vantage",
                "Billing",
                "Success",
                "Cold Prov p50/p95",
                "Warm Prov p50/p95",
                "Exec p50/p95",
                "File I/O p50/p95",
                "Drain p50/p95",
                "Teardown p50/p95",
                "GPU-s",
                "Catalog Est. (USD)",
                "Provider Rep. (USD)",
            ];
            let alignments = [
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Left,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
                ColumnAlign::Right,
            ];

            let rows: Vec<Vec<String>> = report
                .summaries
                .iter()
                .map(|row| {
                    let s = &row.summary;
                    let billing = row
                        .billing_model
                        .map(format_billing_model)
                        .unwrap_or("n/a")
                        .to_string();
                    let success = format!(
                        "{:.1}% ({}/{})",
                        s.success_rate * 100.0,
                        s.succeeded_ops,
                        s.total_ops
                    );
                    let gpu_secs = s
                        .total_gpu_seconds
                        .map(|g| format!("{g:.2}"))
                        .unwrap_or_else(|| "n/a".to_string());
                    let reported = row
                        .provider_reported_cost_usd
                        .map(format_usd)
                        .unwrap_or_else(|| "n/a".to_string());

                    vec![
                        s.provider.clone(),
                        format_mode(s.mode).to_string(),
                        format_vantage(s.measurement_vantage).to_string(),
                        billing,
                        success,
                        format_p50_p95(&s.cold_provision_ms),
                        format_p50_p95(&s.warm_provision_ms),
                        format_p50_p95(&s.exec_ms),
                        format_p50_p95(&s.file_io_ms),
                        format_p50_p95(&s.drain_ms),
                        format_p50_p95(&s.teardown_ms),
                        gpu_secs,
                        format_usd(row.catalog_estimated_cost_usd),
                        reported,
                    ]
                })
                .collect();

            let table = render_aligned_markdown_table(&headers, &alignments, &rows);
            if report.summaries.is_empty() {
                Ok(format!(
                    "{table}\n\n_No receipts matched the requested filter (catalog `{}`)._",
                    report.pricing_catalog_version
                ))
            } else {
                Ok(format!(
                    "{table}\n\n_Pricing catalog `{}` — cohorts strictly separated by `(provider, mode, measurement_vantage)`._",
                    report.pricing_catalog_version
                ))
            }
        }
    }
}

/// Formats an imperative `{ data, receipt }` [`OutcomeEnvelope`] in `pretty` or compact `json` mode.
pub fn format_outcome_envelope<T: Serialize>(
    envelope: &OutcomeEnvelope<T>,
    format: EnvelopeOutputFormat,
) -> Result<String, HourglassError> {
    match format {
        EnvelopeOutputFormat::Pretty => serde_json::to_string_pretty(envelope).map_err(|_| {
            HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Telemetry)
        }),
        EnvelopeOutputFormat::Json => serde_json::to_string(envelope).map_err(|_| {
            HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Telemetry)
        }),
    }
}
