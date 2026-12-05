//! Receipt ledger statistics query command (`hourglass stats`).
//!
//! Queries [`LocalLedgerSink::summarize_by_provider`] and renders using the exact same
//! [`crate::format::format_benchmark_summaries`] Markdown/JSON formatter as `hourglass bench`.

use std::path::Path;

use clap::Args;
use hourglass_core::telemetry::{LocalLedgerSink, ReceiptFilter};
use hourglass_core::{
    HourglassConfig, HourglassError, PricingCatalog, TelemetrySinkKind, WorkloadMode,
};

use crate::format::{format_benchmark_summaries, CliWorkloadMode, TableOutputFormat};

/// Arguments for `hourglass stats`.
#[derive(Debug, Clone, Args, Default, PartialEq, Eq)]
pub struct StatsCommandArgs {
    /// Optional SQLite ledger path override (defaults to `[telemetry].ledger_path` in `hourglass.toml`).
    #[arg(long, value_name = "PATH")]
    pub ledger: Option<String>,

    /// Optional provider ID filter (`docker`, `fly`, `e2b`, `cloudflare`).
    #[arg(long, value_name = "ID")]
    pub provider: Option<String>,

    /// Optional workload mode filter (`command` or `worker`).
    #[arg(long, value_enum)]
    pub mode: Option<CliWorkloadMode>,

    /// Output format (`markdown` table or `json`).
    #[arg(long, value_enum, default_value_t = TableOutputFormat::Markdown)]
    pub format: TableOutputFormat,
}

/// Runs `hourglass stats` against the configured or overridden SQLite [`LocalLedgerSink`].
pub fn run_stats(
    args: &StatsCommandArgs,
    config: &HourglassConfig,
    catalog: &PricingCatalog,
) -> Result<String, HourglassError> {
    config.validate()?;
    let (ledger_path, jsonl_path) = match args.ledger.as_deref() {
        Some(override_str) => (Path::new(override_str), None),
        None => (
            config.telemetry.ledger_path.as_path(),
            if config.telemetry.sink == TelemetrySinkKind::LocalLedger {
                config.telemetry.jsonl_path.as_deref()
            } else {
                None
            },
        ),
    };
    let ledger = LocalLedgerSink::open_with_jsonl(ledger_path, jsonl_path)?;
    if let Some(store) =
        crate::commands::CliSandboxStateStore::from_ledger_and_jsonl_path(ledger_path, jsonl_path)
    {
        store.replay_pending_receipts_into_ledger(&ledger)?;
    }
    run_stats_from_ledger(args, &ledger, catalog)
}

/// Queries `ledger.summarize_by_provider(&filter)` and renders via [`format_benchmark_summaries`].
pub fn run_stats_from_ledger(
    args: &StatsCommandArgs,
    ledger: &LocalLedgerSink,
    catalog: &PricingCatalog,
) -> Result<String, HourglassError> {
    let mut filter = ReceiptFilter::new();
    if let Some(provider_id) = args
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        filter = filter.with_provider(provider_id);
    }
    if let Some(mode) = args.mode {
        filter = filter.with_mode(WorkloadMode::from(mode));
    }

    let summaries = ledger.summarize_by_provider(&filter)?;
    format_benchmark_summaries(&summaries, catalog, args.format)
}
