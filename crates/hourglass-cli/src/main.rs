//! `hourglass` CLI entrypoint (`serve`, `bench`, `stats`, `providers`, `sandbox`, `mcp`).
//!
//! `hourglass mcp` lives in `crates/hourglass-cli/src/mcp.rs` as a subcommand projecting
//! `hourglass-server` and `hourglass-core` operations over stdio JSON-RPC.

pub mod bench;
pub mod commands;
pub mod format;
pub mod mcp;
pub mod remote;
pub mod stats;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use hourglass_core::{HourglassError, PricingCatalog, SecretRedactor};

/// Top-level `hourglass` CLI parser.
#[derive(Debug, Parser)]
#[command(name = "hourglass", version, about = "OpenRouter for Sandboxes")]
pub struct Cli {
    /// Optional path to `hourglass.toml` (loads `./hourglass.toml` if present, else built-in defaults).
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Optional remote Hourglass HTTP gateway base URL (`HOURGLASS_URL` or `HOURGLASS_GATEWAY_URL`).
    #[arg(long, global = true, env = "HOURGLASS_GATEWAY_URL", value_name = "URL")]
    pub gateway_url: Option<String>,

    /// Skip the read-only macOS Keychain fallback when resolving `WINDSTREAM_API_KEY`.
    #[arg(long, global = true, default_value_t = false)]
    pub no_keychain: bool,

    /// macOS Keychain service name to inspect for `windstream-api-key` (default: `hourglass`).
    #[arg(
        long,
        global = true,
        default_value = remote::DEFAULT_KEYCHAIN_SERVICE,
        value_name = "SERVICE"
    )]
    pub keychain_service: String,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Top-level `hourglass` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start the HTTP/SSE gateway (`hourglass serve`).
    Serve(commands::ServeCommandArgs),
    /// Run reproducible cross-provider sandbox benchmarks.
    Bench(bench::BenchCommandArgs),
    /// Query latency, cost, and reliability statistics from the receipt ledger.
    Stats(stats::StatsCommandArgs),
    /// List configured sandbox providers, capability descriptors, and rate cards.
    Providers(commands::ProvidersCommandArgs),
    /// Imperative sandbox lifecycle commands (`create`, `exec`, `write-file`, `read-file`, `status`, `drain`, `destroy`).
    Sandbox(commands::SandboxCommandArgs),
    /// Verify an Ed25519 signed receipt JSON file offline.
    VerifyReceipt(remote::VerifyReceiptCommandArgs),
    /// Start the thin stdio MCP JSON-RPC projection over `hourglass-server` / `hourglass-core`.
    Mcp(mcp::McpCommandArgs),
}

fn init_stderr_tracing(default_directive: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_directive));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn run_cli(cli: Cli) -> Result<Option<String>, HourglassError> {
    let Some(command) = cli.command else {
        let mut cmd = Cli::command();
        let _ = cmd.print_help();
        println!();
        return Ok(None);
    };

    match command {
        Commands::Mcp(args) => {
            init_stderr_tracing("warn");
            let config = commands::load_runtime_config(cli.config.as_deref())?;
            let catalog = PricingCatalog::builtin()?;
            mcp::run_mcp_stdio_with_config(args, config, catalog).await?;
            Ok(None)
        }
        Commands::Serve(args) => {
            init_stderr_tracing("info");
            let mut config = commands::load_runtime_config(cli.config.as_deref())?;
            let catalog = PricingCatalog::builtin()?;
            if let Some(bind) = args.bind {
                config.server.bind = bind;
            }
            tracing::info!(
                bind = %config.server.bind,
                version = hourglass_server::server_version(),
                "starting hourglass HTTP/SSE gateway"
            );
            hourglass_server::serve(config, catalog).await?;
            Ok(None)
        }
        Commands::Providers(args) => {
            let catalog = PricingCatalog::builtin()?;
            let resolve_opts = remote::RemoteResolveOptions {
                no_keychain: cli.no_keychain,
                keychain_service: Some(cli.keychain_service.clone()),
            };
            if let Some(remote_cfg) = remote::RemoteGatewayConfig::resolve_with_options(
                cli.gateway_url.as_deref(),
                &resolve_opts,
            )? {
                let out = remote::run_remote_providers(&args, remote_cfg, &catalog).await?;
                return Ok(Some(out));
            }
            let config = commands::load_runtime_config(cli.config.as_deref())?;
            let out = commands::run_providers(&args, &config, &catalog)?;
            Ok(Some(out))
        }
        Commands::Bench(args) => {
            let config = commands::load_runtime_config(cli.config.as_deref())?;
            let catalog = PricingCatalog::builtin()?;
            let out = bench::run_bench(&args, &config, &catalog).await?;
            Ok(Some(out))
        }
        Commands::Stats(args) => {
            let config = commands::load_runtime_config(cli.config.as_deref())?;
            let catalog = PricingCatalog::builtin()?;
            let out = stats::run_stats(&args, &config, &catalog)?;
            Ok(Some(out))
        }
        Commands::Sandbox(args) => {
            let resolve_opts = remote::RemoteResolveOptions {
                no_keychain: cli.no_keychain,
                keychain_service: Some(cli.keychain_service.clone()),
            };
            if let Some(remote_cfg) = remote::RemoteGatewayConfig::resolve_with_options(
                cli.gateway_url.as_deref(),
                &resolve_opts,
            )? {
                let out = remote::run_remote_sandbox_command(&args, remote_cfg).await?;
                return Ok(Some(out));
            }
            let config = commands::load_runtime_config(cli.config.as_deref())?;
            let catalog = PricingCatalog::builtin()?;
            let out = commands::run_sandbox_command(&args, &config, &catalog).await?;
            Ok(Some(out))
        }
        Commands::VerifyReceipt(args) => {
            let out = remote::run_verify_receipt(&args)?;
            Ok(Some(out))
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(Some(output)) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            let redactor = SecretRedactor::from_env();
            if let Ok(raw_json) = serde_json::to_string(&err) {
                eprintln!("{}", redactor.redact(&raw_json));
            } else {
                eprintln!("{}", redactor.redact(&err.to_string()));
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use clap::{CommandFactory, Parser};
    use hourglass_core::adapters::docker::{
        DockerCommandFailure, DockerExecResult, DockerExecSpec, DockerInspectResult, DockerRunSpec,
        DockerRuntime,
    };
    use hourglass_core::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, DEFAULT_CANARY_SECRET,
    };
    use hourglass_core::router::SandboxRouter;
    use hourglass_core::telemetry::{LocalLedgerSink, ReceiptFilter};
    use hourglass_core::{
        BillingModel, CapabilityDescriptor, CreateSandboxRequest, CredentialSource, DiagnosticStep,
        EgressCapability, EnvConfigCredentialSource, ExecOutput, ExecRequest, FailureCode,
        FileReadResponse, FileWriteRequest, HourglassConfig, HourglassError, IsolationTier,
        MeasurementVantage, OsEnvironment, OutcomeEnvelope, PricingCatalog, Receipt, ReceiptCost,
        ReceiptOutcome, ReceiptResources, ReceiptSink, ReceiptTimings, ResourceSpec, SandboxHandle,
        SandboxOperation, SandboxProvider, SandboxState, SandboxStatus, TelemetrySinkKind,
        WorkloadMode, DEFAULT_PRICING_CATALOG_VERSION,
    };
    use tempfile::TempDir;

    use super::{Cli, Commands};
    use crate::bench::{run_bench_with_providers, BenchCommandArgs};
    use crate::commands::{
        build_providers_report, run_sandbox_with_router, CliDestroyAck, CliExecOutputData,
        CliFileReadData, CliFileWriteAck, CliIsolationTier, CliOsEnvironment, CliSandboxStateStore,
        SandboxCommandArgs, SandboxSubcommand, StatelessCliDockerProvider,
    };
    use crate::format::{
        format_benchmark_summaries, format_providers_report, BenchmarkReportJson, CliWorkloadMode,
        EnvelopeOutputFormat, TableOutputFormat,
    };
    use crate::stats::{run_stats_from_ledger, StatsCommandArgs};

    #[test]
    fn cli_clap_parses_all_subcommands_and_global_flags_cleanly() {
        Cli::command().debug_assert();

        // 1. `mcp`
        let parsed_mcp = Cli::try_parse_from(["hourglass", "mcp"]).expect("parse `hourglass mcp`");
        assert!(matches!(parsed_mcp.command, Some(Commands::Mcp(_))));

        // 2. `serve` with global `--config` and `--bind`
        let parsed_serve = Cli::try_parse_from([
            "hourglass",
            "--config",
            "hourglass.example.toml",
            "serve",
            "--bind",
            "0.0.0.0:9090",
        ])
        .expect("parse `hourglass serve`");
        assert_eq!(
            parsed_serve.config.as_deref(),
            Some(Path::new("hourglass.example.toml"))
        );
        match parsed_serve.command {
            Some(Commands::Serve(args)) => assert_eq!(args.bind.as_deref(), Some("0.0.0.0:9090")),
            other => panic!("expected Serve, got {other:?}"),
        }

        // 3. `providers`
        let parsed_providers = Cli::try_parse_from(["hourglass", "providers", "--format", "json"])
            .expect("parse `hourglass providers`");
        match parsed_providers.command {
            Some(Commands::Providers(args)) => assert_eq!(args.format, TableOutputFormat::Json),
            other => panic!("expected Providers, got {other:?}"),
        }

        // 4. `bench` with CSV `--providers`, `--iterations`, `--mode`, `--image`, `--ledger`, `--format`, `--output`
        let parsed_bench = Cli::try_parse_from([
            "hourglass",
            "bench",
            "--providers",
            "docker,cloudflare,fly",
            "--iterations",
            "5",
            "--mode",
            "worker",
            "--image",
            "ubuntu:24.04",
            "--ledger",
            ":memory:",
            "--format",
            "markdown",
            "--output",
            "/tmp/bench-report.md",
        ])
        .expect("parse `hourglass bench`");
        match parsed_bench.command {
            Some(Commands::Bench(args)) => {
                assert_eq!(
                    args.providers,
                    Some(vec![
                        "docker".to_string(),
                        "cloudflare".to_string(),
                        "fly".to_string()
                    ])
                );
                assert_eq!(args.iterations, 5);
                assert_eq!(args.mode, CliWorkloadMode::Worker);
                assert_eq!(args.image, "ubuntu:24.04");
                assert_eq!(args.ledger.as_deref(), Some(":memory:"));
                assert_eq!(args.format, TableOutputFormat::Markdown);
                assert_eq!(
                    args.output.as_deref(),
                    Some(Path::new("/tmp/bench-report.md"))
                );
            }
            other => panic!("expected Bench, got {other:?}"),
        }

        // 5. `stats`
        let parsed_stats = Cli::try_parse_from([
            "hourglass",
            "stats",
            "--ledger",
            ".hourglass/receipts.db",
            "--provider",
            "cloudflare",
            "--mode",
            "command",
            "--format",
            "json",
        ])
        .expect("parse `hourglass stats`");
        match parsed_stats.command {
            Some(Commands::Stats(args)) => {
                assert_eq!(args.ledger.as_deref(), Some(".hourglass/receipts.db"));
                assert_eq!(args.provider.as_deref(), Some("cloudflare"));
                assert_eq!(args.mode, Some(CliWorkloadMode::Command));
                assert_eq!(args.format, TableOutputFormat::Json);
            }
            other => panic!("expected Stats, got {other:?}"),
        }

        // 6. `sandbox create|exec|write-file|read-file|status|drain|destroy`
        let parsed_create = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "create",
            "--provider",
            "docker",
            "--mode",
            "command",
            "--image",
            "alpine:3.20",
            "--env",
            "WORKLOAD_KEY=val1",
            "--min-isolation",
            "container",
        ])
        .expect("parse `sandbox create`");
        match parsed_create.command {
            Some(Commands::Sandbox(sbx)) => {
                assert_eq!(sbx.format, EnvelopeOutputFormat::Json);
                match sbx.action {
                    SandboxSubcommand::Create(c) => {
                        assert_eq!(c.provider.as_deref(), Some("docker"));
                        assert_eq!(c.min_isolation, Some(CliIsolationTier::Container));
                        assert_eq!(c.env_vars, vec!["WORKLOAD_KEY=val1".to_string()]);
                    }
                    other => panic!("expected SandboxSubcommand::Create, got {other:?}"),
                }
            }
            other => panic!("expected Sandbox, got {other:?}"),
        }

        let parsed_win_create = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "create",
            "--os",
            "windows",
            "--min-isolation",
            "micro-vm",
        ])
        .expect("parse `sandbox create --os windows`");
        match parsed_win_create.command {
            Some(Commands::Sandbox(SandboxCommandArgs {
                action: SandboxSubcommand::Create(c),
                ..
            })) => {
                assert!(
                    c.image.is_empty(),
                    "each Windows adapter selects its own default image"
                );
                assert_eq!(c.os, Some(CliOsEnvironment::Windows));
                assert_eq!(OsEnvironment::from(c.os.unwrap()), OsEnvironment::Windows);
            }
            other => panic!("expected Sandbox Create, got {other:?}"),
        }

        let parsed_exec = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "exec",
            "--provider",
            "docker",
            "sbx_01jtest",
            "--",
            "sh",
            "-lc",
            "echo ok",
        ])
        .expect("parse `sandbox exec`");
        match parsed_exec.command {
            Some(Commands::Sandbox(SandboxCommandArgs {
                action: SandboxSubcommand::Exec(exec_args),
                ..
            })) => {
                assert_eq!(exec_args.sandbox_id, "sbx_01jtest");
                assert_eq!(exec_args.provider.as_deref(), Some("docker"));
                assert_eq!(exec_args.argv, vec!["sh", "-lc", "echo ok"]);
            }
            other => panic!("expected Sandbox Exec, got {other:?}"),
        }

        let parsed_write = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "write-file",
            "--provider",
            "cloudflare",
            "sbx_01jtest",
            "--path",
            "/workspace/hello.txt",
            "--contents",
            "hello world",
        ])
        .expect("parse `sandbox write-file`");
        assert!(matches!(
            parsed_write.command,
            Some(Commands::Sandbox(SandboxCommandArgs {
                action: SandboxSubcommand::WriteFile(_),
                ..
            }))
        ));

        let parsed_read = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "read-file",
            "sbx_01jtest",
            "--path",
            "/workspace/hello.txt",
        ])
        .expect("parse `sandbox read-file`");
        assert!(matches!(
            parsed_read.command,
            Some(Commands::Sandbox(SandboxCommandArgs {
                action: SandboxSubcommand::ReadFile(_),
                ..
            }))
        ));

        for sub in ["status", "drain", "destroy"] {
            let parsed = Cli::try_parse_from([
                "hourglass",
                "sandbox",
                sub,
                "--provider",
                "docker",
                "sbx_01jtest",
            ])
            .unwrap_or_else(|e| panic!("failed to parse `sandbox {sub}`: {e}"));
            assert!(matches!(parsed.command, Some(Commands::Sandbox(_))));
        }

        // 7. `verify-receipt` and global `--gateway-url`
        let parsed_verify = Cli::try_parse_from([
            "hourglass",
            "verify-receipt",
            "receipt.json",
            "--public-key",
            "pub.pem",
        ])
        .expect("parse `verify-receipt`");
        match parsed_verify.command {
            Some(Commands::VerifyReceipt(args)) => {
                assert_eq!(args.file.as_path(), Path::new("receipt.json"));
                assert_eq!(args.public_key, "pub.pem");
            }
            other => panic!("expected VerifyReceipt, got {other:?}"),
        }

        let parsed_remote = Cli::try_parse_from([
            "hourglass",
            "--gateway-url",
            "https://sandbox.example.com",
            "providers",
            "--format",
            "json",
        ])
        .expect("parse `--gateway-url providers`");
        assert_eq!(
            parsed_remote.gateway_url.as_deref(),
            Some("https://sandbox.example.com")
        );
        assert!(matches!(
            parsed_remote.command,
            Some(Commands::Providers(_))
        ));
    }

    #[test]
    fn hourglass_example_toml_parses_validates_and_runs_zero_cloud_key_by_default() {
        let cfg = HourglassConfig::from_path("../../hourglass.example.toml")
            .expect("`hourglass.example.toml` must parse and validate cleanly");

        assert!(!cfg.allow_byok);
        assert!(cfg.is_provider_enabled("docker"));
        assert!(!cfg.is_provider_enabled("fly"));
        assert!(!cfg.is_provider_enabled("e2b"));
        assert!(!cfg.is_provider_enabled("cloudflare"));
        assert!(!cfg.is_provider_enabled("namespace_windows"));
        assert!(!cfg.is_provider_enabled("daytona_windows"));
        assert!(!cfg.is_provider_enabled("modal_windows"));
        assert_eq!(cfg.server.bind, "127.0.0.1:8080");
        assert_eq!(cfg.telemetry.sink, TelemetrySinkKind::LocalLedger);
        assert_eq!(
            cfg.telemetry.ledger_path,
            Path::new(".hourglass/receipts.db")
        );

        // Verify required plain-English explanatory notes exist and zero internal coupling appears.
        let raw = std::fs::read_to_string("../../hourglass.example.toml")
            .expect("read hourglass.example.toml");
        for expected_doc in [
            "allow_byok = false",
            "v0.1.1",
            "local_ledger",
            "stdout_jsonl",
            "HOURGLASS_TELEMETRY_BEARER_TOKEN",
            "bridges/cloudflare-worker/",
            "CLOUDFLARE_SANDBOX_URL",
            "CLOUDFLARE_SANDBOX_API_KEY",
            "active_cpu",
        ] {
            assert!(
                raw.contains(expected_doc),
                "hourglass.example.toml missing expected comment/setting `{expected_doc}`"
            );
        }
    }

    #[test]
    fn providers_command_formats_all_four_providers_and_never_leaks_credentials() {
        let cfg = HourglassConfig::from_path("../../hourglass.example.toml").unwrap();
        let catalog = PricingCatalog::builtin().unwrap();
        let canary = DEFAULT_CANARY_SECRET;

        let env_map = BTreeMap::from([
            ("FLY_API_TOKEN".to_string(), canary.to_string()),
            (
                "CLOUDFLARE_SANDBOX_URL".to_string(),
                "https://bridge.example.workers.dev".to_string(),
            ),
            ("CLOUDFLARE_SANDBOX_API_KEY".to_string(), canary.to_string()),
        ]);

        let report = build_providers_report(&cfg, &catalog, Some(env_map)).unwrap();
        assert_eq!(report.providers.len(), 14);
        let windows = &report.providers[13];
        assert_eq!(windows.provider_id, "modal_windows");
        assert!(!windows.enabled);
        assert_eq!(windows.capabilities.os_environment, OsEnvironment::Windows);
        assert_eq!(windows.capabilities.isolation_tier, IsolationTier::MicroVm);
        assert!(windows.capabilities.command_mode && !windows.capabilities.worker_mode);
        assert_eq!(windows.billing_model, BillingModel::ActiveCpu);
        assert_eq!(report.providers[10].provider_id, "smolmachines");
        assert!(!report.providers[10].enabled);
        assert!(!report.providers[10].configured);
        assert!(report.providers[10].capabilities.secret_proxy_supported);
        assert!(report.providers[10].capabilities.snapshot_pause_supported);
        assert_eq!(report.providers[10].billing_model, BillingModel::ActiveCpu);
        assert_eq!(report.providers[11].provider_id, "namespace_windows");
        assert_eq!(
            report.providers[11].capabilities.os_environment,
            OsEnvironment::Windows
        );
        assert_eq!(report.providers[11].billing_model, BillingModel::Uptime);
        assert_eq!(report.providers[12].provider_id, "daytona_windows");
        assert_eq!(
            report.providers[12].capabilities.os_environment,
            OsEnvironment::Windows
        );
        assert_eq!(
            report.providers[12].capabilities.isolation_tier,
            IsolationTier::MicroVm
        );
        assert_eq!(report.providers[12].billing_model, BillingModel::Uptime);
        assert_eq!(report.providers[0].provider_id, "docker");
        assert!(report.providers[0].enabled);
        assert!(report.providers[0].configured);

        assert_eq!(report.providers[1].provider_id, "fly");
        assert!(!report.providers[1].enabled);
        assert!(report.providers[1].configured);

        assert_eq!(report.providers[2].provider_id, "e2b");
        assert!(!report.providers[2].enabled);
        assert!(!report.providers[2].configured);
        assert!(!report.providers[2].capabilities.worker_mode);

        assert_eq!(report.providers[3].provider_id, "cloudflare");
        assert!(!report.providers[3].enabled);
        assert!(report.providers[3].configured);
        assert!(report.providers[3].capabilities.secret_proxy_supported);
        assert_eq!(report.providers[3].billing_model, BillingModel::ActiveCpu);

        assert_eq!(report.providers[4].provider_id, "modal");
        assert_eq!(
            report.providers[4].capabilities.isolation_tier,
            IsolationTier::GVisor
        );
        assert_eq!(report.providers[9].provider_id, "namespace");
        assert_eq!(
            report.providers[9].capabilities.os_environment,
            OsEnvironment::Macos
        );

        let md = format_providers_report(&report, TableOutputFormat::Markdown).unwrap();
        let json = format_providers_report(&report, TableOutputFormat::Json).unwrap();
        assert!(!md.contains(canary));
        assert!(!json.contains(canary));
        assert!(md.contains("docker"));
        assert!(md.contains("cloudflare"));
        assert!(md.contains("active_cpu"));
        assert!(md.contains("micro_vm"));
    }

    /// Deterministic benchmark provider producing predictable cold/warm latencies, dual costs,
    /// optional failure injection, and canary-tainted simulated upstream diagnostics.
    struct DeterministicBenchProvider {
        capabilities: CapabilityDescriptor,
        billing_model: BillingModel,
        cold_provision_ms: u64,
        warm_provision_ms: u64,
        exec_ms: u64,
        file_io_ms: u64,
        drain_ms: u64,
        teardown_ms: u64,
        reported_cost_per_op: Option<f64>,
        fail_exec_on_call: Option<usize>,
        canary: String,
        provision_calls: AtomicUsize,
        exec_calls: AtomicUsize,
        files: Mutex<BTreeMap<(String, String), Vec<u8>>>,
        modes: Mutex<BTreeMap<String, WorkloadMode>>,
    }

    impl DeterministicBenchProvider {
        #[allow(clippy::too_many_arguments)]
        fn new(
            capabilities: CapabilityDescriptor,
            billing_model: BillingModel,
            cold_provision_ms: u64,
            warm_provision_ms: u64,
            exec_ms: u64,
            file_io_ms: u64,
            drain_ms: u64,
            teardown_ms: u64,
            reported_cost_per_op: Option<f64>,
            fail_exec_on_call: Option<usize>,
            canary: &str,
        ) -> Self {
            Self {
                capabilities,
                billing_model,
                cold_provision_ms,
                warm_provision_ms,
                exec_ms,
                file_io_ms,
                drain_ms,
                teardown_ms,
                reported_cost_per_op,
                fail_exec_on_call,
                canary: canary.to_string(),
                provision_calls: AtomicUsize::new(0),
                exec_calls: AtomicUsize::new(0),
                files: Mutex::new(BTreeMap::new()),
                modes: Mutex::new(BTreeMap::new()),
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn make_receipt(
            &self,
            sandbox_id: Option<String>,
            mode: WorkloadMode,
            op: SandboxOperation,
            cold_start: bool,
            duration_ms: u64,
            timings: ReceiptTimings,
            outcome: ReceiptOutcome,
        ) -> Receipt {
            let spec = ResourceSpec::new(1.0, 1024);
            let resources = ReceiptResources::from_spec_and_duration_ms(&spec, duration_ms);
            Receipt::new(
                sandbox_id,
                self.capabilities.provider_id.clone(),
                mode,
                op,
                cold_start,
                timings,
                resources,
                ReceiptCost {
                    billing_model: self.billing_model,
                    pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                    catalog_estimated_cost_usd: 0.0,
                    provider_reported_cost_usd: self.reported_cost_per_op,
                },
                outcome,
            )
        }
    }

    type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

    impl SandboxProvider for DeterministicBenchProvider {
        fn capabilities(&self) -> &CapabilityDescriptor {
            &self.capabilities
        }

        fn create<'life0, 'life1, 'async_trait>(
            &'life0 self,
            req: &'life1 CreateSandboxRequest,
        ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxHandle>, HourglassError>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let _guest_env = req.env.expose_for_guest_injection();
                let call_idx = self.provision_calls.fetch_add(1, Ordering::SeqCst);
                let cold_start = call_idx == 0;
                let prov_ms = if cold_start {
                    self.cold_provision_ms
                } else {
                    self.warm_provision_ms
                };
                let op = match req.mode {
                    WorkloadMode::Command => SandboxOperation::Create,
                    WorkloadMode::Worker => SandboxOperation::SpawnWorker,
                };

                let sandbox_id = CreateSandboxRequest::new_sandbox_id();
                self.modes
                    .lock()
                    .unwrap()
                    .insert(sandbox_id.clone(), req.mode);

                let handle = SandboxHandle {
                    sandbox_id: sandbox_id.clone(),
                    provider_id: self.capabilities.provider_id.clone(),
                    mode: req.mode,
                    state: SandboxState::Running,
                    provider_instance_id: Some(format!("inst_{call_idx}")),
                };
                let rcpt = self.make_receipt(
                    Some(sandbox_id),
                    req.mode,
                    op,
                    cold_start,
                    prov_ms,
                    ReceiptTimings {
                        provision_ms: Some(prov_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new(handle, rcpt))
            })
        }

        fn exec<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            sandbox_id: &'life1 str,
            _req: &'life2 ExecRequest,
        ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<ExecOutput>, HourglassError>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let call_num = self.exec_calls.fetch_add(1, Ordering::SeqCst) + 1;
                if self.fail_exec_on_call == Some(call_num) {
                    let _tainted_upstream_body = format!("exec timed out with env={}", self.canary);
                    let err = HourglassError::from_upstream_status(
                        &self.capabilities.provider_id,
                        504,
                        DiagnosticStep::Exec,
                    );
                    let rcpt = self.make_receipt(
                        Some(sandbox_id.to_string()),
                        WorkloadMode::Command,
                        SandboxOperation::Exec,
                        false,
                        self.exec_ms,
                        ReceiptTimings {
                            exec_ms: Some(self.exec_ms),
                            ..ReceiptTimings::default()
                        },
                        err.to_receipt_outcome(),
                    );
                    return Err(err.with_receipt(rcpt));
                }

                let out = ExecOutput {
                    exit_code: 0,
                    stdout: b"ok\n".to_vec(),
                    stderr: Vec::new(),
                };
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    self.exec_ms,
                    ReceiptTimings {
                        exec_ms: Some(self.exec_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new(out, rcpt))
            })
        }

        fn write_file<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            sandbox_id: &'life1 str,
            req: &'life2 FileWriteRequest,
        ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<()>, HourglassError>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.files.lock().unwrap().insert(
                    (sandbox_id.to_string(), req.path.clone()),
                    req.contents.clone(),
                );
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    false,
                    self.file_io_ms,
                    ReceiptTimings {
                        file_io_ms: Some(self.file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new((), rcpt))
            })
        }

        fn read_file<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            sandbox_id: &'life1 str,
            path: &'life2 str,
        ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<FileReadResponse>, HourglassError>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let contents = self
                    .files
                    .lock()
                    .unwrap()
                    .get(&(sandbox_id.to_string(), path.to_string()))
                    .cloned()
                    .unwrap_or_default();
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    self.file_io_ms,
                    ReceiptTimings {
                        file_io_ms: Some(self.file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new(
                    FileReadResponse {
                        path: path.to_string(),
                        contents,
                    },
                    rcpt,
                ))
            })
        }

        fn status<'life0, 'life1, 'async_trait>(
            &'life0 self,
            sandbox_id: &'life1 str,
        ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxStatus>, HourglassError>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let mode = self
                    .modes
                    .lock()
                    .unwrap()
                    .get(sandbox_id)
                    .copied()
                    .unwrap_or(WorkloadMode::Command);
                let status = SandboxStatus {
                    sandbox_id: sandbox_id.to_string(),
                    provider_id: self.capabilities.provider_id.clone(),
                    mode,
                    state: SandboxState::Running,
                    exit_code: None,
                    active_duration_ms: Some(100),
                    failure_code: None,
                    resources: Some(ResourceSpec::default()),
                    peak_memory_mb: None,
                };
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Status,
                    false,
                    100,
                    ReceiptTimings {
                        active_duration_ms: Some(100),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new(status, rcpt))
            })
        }

        fn drain<'life0, 'life1, 'async_trait>(
            &'life0 self,
            sandbox_id: &'life1 str,
        ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxStatus>, HourglassError>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let status = SandboxStatus {
                    sandbox_id: sandbox_id.to_string(),
                    provider_id: self.capabilities.provider_id.clone(),
                    mode: WorkloadMode::Worker,
                    state: SandboxState::Draining,
                    exit_code: None,
                    active_duration_ms: Some(120),
                    failure_code: None,
                    resources: Some(ResourceSpec::default()),
                    peak_memory_mb: None,
                };
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    false,
                    self.drain_ms,
                    ReceiptTimings {
                        drain_ms: Some(self.drain_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new(status, rcpt))
            })
        }

        fn destroy<'life0, 'life1, 'async_trait>(
            &'life0 self,
            sandbox_id: &'life1 str,
        ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<()>, HourglassError>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let mode = self
                    .modes
                    .lock()
                    .unwrap()
                    .remove(sandbox_id)
                    .unwrap_or(WorkloadMode::Command);
                let rcpt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    mode,
                    SandboxOperation::Destroy,
                    false,
                    self.teardown_ms,
                    ReceiptTimings {
                        teardown_ms: Some(self.teardown_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new((), rcpt))
            })
        }
    }

    #[tokio::test]
    async fn bench_and_stats_render_identically_from_provider_benchmark_summary_with_strict_vantage_separation(
    ) {
        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("bench.db");
        let md_out_path = tmp.path().join("reports/bench.md");
        let canary = DEFAULT_CANARY_SECRET;
        let catalog = PricingCatalog::builtin().expect("builtin catalog");

        let docker_mock = Arc::new(DeterministicBenchProvider::new(
            CapabilityDescriptor {
                provider_id: "docker".to_string(),
                os_environment: OsEnvironment::Linux,
                isolation_tier: IsolationTier::Container,
                egress_modes: vec![EgressCapability::None, EgressCapability::Full],
                secret_proxy_supported: false,
                zero_ambient_credentials: true,
                warm_pool_supported: false,
                snapshot_pause_supported: false,
                command_mode: true,
                worker_mode: true,
                gpu_models: Vec::new(),
                max_gpus: 0,
            },
            BillingModel::Local,
            45,
            18,
            6,
            3,
            12,
            8,
            None,
            None,
            canary,
        ));

        let cloudflare_mock = Arc::new(DeterministicBenchProvider::new(
            CapabilityDescriptor {
                provider_id: "cloudflare".to_string(),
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
            },
            BillingModel::ActiveCpu,
            280,
            35,
            22,
            9,
            95,
            30,
            Some(0.000012),
            Some(2), // Inject one ExecTimeout with canary on iteration #2!
            canary,
        ));

        let fly_mock = Arc::new(DeterministicBenchProvider::new(
            CapabilityDescriptor {
                provider_id: "fly".to_string(),
                os_environment: OsEnvironment::Linux,
                isolation_tier: IsolationTier::MicroVm,
                egress_modes: vec![EgressCapability::Full], // Tests EgressCapability::Full auto-selection!
                secret_proxy_supported: false,
                zero_ambient_credentials: true,
                warm_pool_supported: true,
                snapshot_pause_supported: true,
                command_mode: true,
                worker_mode: true,
                gpu_models: Vec::new(),
                max_gpus: 0,
            },
            BillingModel::Uptime,
            620,
            190,
            38,
            15,
            210,
            75,
            None,
            None,
            canary,
        ));

        let providers: Vec<Arc<dyn SandboxProvider>> = vec![docker_mock, cloudflare_mock, fly_mock];
        let ledger = Arc::new(LocalLedgerSink::open(&ledger_path).expect("open sqlite ledger"));

        // 1. Run `bench` in `Command` (`InPath`) mode across all 3 providers (3 iterations each)
        let cmd_bench_md = run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["docker".into(), "cloudflare".into(), "fly".into()]),
                iterations: 3,
                mode: CliWorkloadMode::Command,
                image: "alpine:3.20".into(),
                ledger: None,
                format: TableOutputFormat::Markdown,
                output: Some(md_out_path.clone()),
                gpu: None,
                min_vram_gb: None,
            },
            &catalog,
            Arc::clone(&ledger),
            providers.clone(),
        )
        .await
        .expect("run command bench");

        let written_md = std::fs::read_to_string(&md_out_path).expect("read --output file");
        assert_eq!(written_md.trim_end_matches('\n'), cmd_bench_md);

        // 2. Run `bench` in `Worker` (`OutOfBand`) mode into the SAME SQLite ledger with huge drain/teardown!
        let worker_bench_json = run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["cloudflare".into(), "fly".into()]),
                iterations: 2,
                mode: CliWorkloadMode::Worker,
                image: "alpine:3.20".into(),
                ledger: None,
                format: TableOutputFormat::Json,
                output: None,
                gpu: None,
                min_vram_gb: None,
            },
            &catalog,
            Arc::clone(&ledger),
            providers,
        )
        .await
        .expect("run worker bench");

        // 3. Re-open ledger from disk via `stats` and verify 100% identical rendering to
        //    `LocalLedgerSink::summarize_by_provider` across BOTH Markdown and JSON!
        let reopened = LocalLedgerSink::open(&ledger_path).expect("reopen sqlite ledger");

        let stats_cmd_md = run_stats_from_ledger(
            &StatsCommandArgs {
                ledger: None,
                provider: None,
                mode: Some(CliWorkloadMode::Command),
                format: TableOutputFormat::Markdown,
            },
            &reopened,
            &catalog,
        )
        .expect("stats command markdown");
        assert_eq!(stats_cmd_md, cmd_bench_md);

        let stats_worker_json = run_stats_from_ledger(
            &StatsCommandArgs {
                ledger: None,
                provider: None,
                mode: Some(CliWorkloadMode::Worker),
                format: TableOutputFormat::Json,
            },
            &reopened,
            &catalog,
        )
        .expect("stats worker json");
        assert_eq!(stats_worker_json, worker_bench_json);

        // 4. Unfiltered `stats` across the whole ledger MUST keep `InPath` and `OutOfBand` strictly separated!
        let raw_summaries = reopened
            .summarize_by_provider(&ReceiptFilter::new())
            .expect("raw summarize_by_provider");
        // Expected 5 cohorts:
        // (cloudflare, command, in_path), (cloudflare, worker, out_of_band),
        // (docker, command, in_path),
        // (fly, command, in_path), (fly, worker, out_of_band)
        assert_eq!(raw_summaries.len(), 5);

        let all_md = run_stats_from_ledger(
            &StatsCommandArgs {
                ledger: None,
                provider: None,
                mode: None,
                format: TableOutputFormat::Markdown,
            },
            &reopened,
            &catalog,
        )
        .expect("all stats markdown");
        let all_json = run_stats_from_ledger(
            &StatsCommandArgs {
                ledger: None,
                provider: None,
                mode: None,
                format: TableOutputFormat::Json,
            },
            &reopened,
            &catalog,
        )
        .expect("all stats json");

        assert_eq!(
            all_md,
            format_benchmark_summaries(&raw_summaries, &catalog, TableOutputFormat::Markdown)
                .unwrap()
        );
        assert_eq!(
            all_json,
            format_benchmark_summaries(&raw_summaries, &catalog, TableOutputFormat::Json).unwrap()
        );

        let parsed_report: BenchmarkReportJson =
            serde_json::from_str(&all_json).expect("parse BenchmarkReportJson");
        assert_eq!(
            parsed_report.pricing_catalog_version,
            hourglass_core::DEFAULT_PRICING_CATALOG_VERSION
        );
        assert_eq!(parsed_report.summaries.len(), 5);

        // Verify strict `(provider, mode, measurement_vantage)` separation on `cloudflare`:
        let cf_cmd = parsed_report
            .summaries
            .iter()
            .find(|r| r.summary.provider == "cloudflare" && r.summary.mode == WorkloadMode::Command)
            .expect("cloudflare command cohort");
        let cf_worker = parsed_report
            .summaries
            .iter()
            .find(|r| r.summary.provider == "cloudflare" && r.summary.mode == WorkloadMode::Worker)
            .expect("cloudflare worker cohort");

        assert_eq!(
            cf_cmd.summary.measurement_vantage,
            MeasurementVantage::InPath
        );
        assert_eq!(cf_cmd.billing_model, Some(BillingModel::ActiveCpu));
        assert_eq!(cf_cmd.summary.total_ops, 15);
        assert_eq!(cf_cmd.summary.succeeded_ops, 14);
        assert_eq!(cf_cmd.summary.failed_ops, 1);
        assert_eq!(cf_cmd.summary.failure_count(FailureCode::ExecTimeout), 1);
        // Cold start #1 = 280ms; Warm starts #2 & #3 = 35ms (uncontaminated by Worker!)
        assert_eq!(cf_cmd.summary.cold_provision_ms.p50_ms, Some(280.0));
        assert_eq!(cf_cmd.summary.warm_provision_ms.p50_ms, Some(35.0));
        assert_eq!(cf_cmd.summary.exec_ms.p50_ms, Some(22.0));
        assert_eq!(cf_cmd.summary.file_io_ms.p50_ms, Some(9.0));
        assert_eq!(cf_cmd.summary.drain_ms.count, 0);
        assert_eq!(cf_cmd.summary.teardown_ms.p50_ms, Some(30.0));
        assert!(cf_cmd.catalog_estimated_cost_usd > 0.0);
        assert!(cf_cmd.provider_reported_cost_usd.unwrap() > 0.0);

        assert_eq!(
            cf_worker.summary.measurement_vantage,
            MeasurementVantage::OutOfBand
        );
        assert_eq!(cf_worker.summary.total_ops, 8); // 2 trials * (spawn + status + drain + destroy)
        assert_eq!(cf_worker.summary.exec_ms.count, 0);
        assert_eq!(cf_worker.summary.drain_ms.p50_ms, Some(95.0));

        // Zero canary secret leakage across Markdown, JSON, and every persisted ledger receipt!
        assert!(!all_md.contains(canary));
        assert!(!all_json.contains(canary));
        println!(
            "\n--- SAMPLE BENCHMARK MARKDOWN ---\n{all_md}\n---------------------------------"
        );
        for rcpt in reopened.list_receipts(&ReceiptFilter::new()).unwrap() {
            assert_no_canary_leak(&rcpt, canary, "persisted benchmark receipt");
        }
    }

    #[tokio::test]
    async fn empty_ledger_stats_byok_config_rejection_and_unknown_provider_bench_errors_behave_cleanly(
    ) {
        let tmp = TempDir::new().expect("tempdir");
        let catalog = PricingCatalog::builtin().unwrap();

        // 1. Empty `:memory:` ledger renders clean Markdown and empty JSON summaries array.
        let empty_ledger = LocalLedgerSink::in_memory().unwrap();
        let empty_md = run_stats_from_ledger(
            &StatsCommandArgs {
                ledger: Some(":memory:".into()),
                provider: None,
                mode: None,
                format: TableOutputFormat::Markdown,
            },
            &empty_ledger,
            &catalog,
        )
        .expect("empty stats markdown");
        assert!(empty_md.contains("| Provider"));
        assert!(empty_md.contains("No receipts matched"));

        let empty_json = run_stats_from_ledger(
            &StatsCommandArgs {
                ledger: Some(":memory:".into()),
                provider: None,
                mode: None,
                format: TableOutputFormat::Json,
            },
            &empty_ledger,
            &catalog,
        )
        .expect("empty stats json");
        let parsed_empty: BenchmarkReportJson = serde_json::from_str(&empty_json).unwrap();
        assert!(parsed_empty.summaries.is_empty());

        // 2. `load_runtime_config` rejects `allow_byok = true`.
        let byok_path = tmp.path().join("bad-byok.toml");
        std::fs::write(&byok_path, "allow_byok = true\n").unwrap();
        let byok_err = crate::commands::load_runtime_config(Some(&byok_path))
            .expect_err("allow_byok = true must fail closed");
        assert_eq!(byok_err.failure_code(), FailureCode::AuthFailed);

        // 3. `bench` rejects unknown provider IDs cleanly.
        let mem_arc = Arc::new(LocalLedgerSink::in_memory().unwrap());
        let unknown_err = run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["nonexistent_provider".into()]),
                iterations: 1,
                ..BenchCommandArgs::default()
            },
            &catalog,
            mem_arc,
            Vec::new(),
        )
        .await
        .expect_err("unknown provider must fail");
        assert_eq!(
            unknown_err.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
    }

    #[derive(Default)]
    struct SharedMockDockerEngine {
        containers: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
        next_id: AtomicUsize,
    }

    impl DockerRuntime for SharedMockDockerEngine {
        fn run_container<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _spec: &'life1 DockerRunSpec,
        ) -> BoxFut<'async_trait, Result<(String, u64), DockerCommandFailure>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let id = format!("cid_{:04}", self.next_id.fetch_add(1, Ordering::SeqCst) + 1);
                self.containers
                    .lock()
                    .unwrap()
                    .insert(id.clone(), BTreeMap::new());
                Ok((id, 7))
            })
        }

        fn exec_container<'life0, 'life1, 'async_trait>(
            &'life0 self,
            spec: &'life1 DockerExecSpec,
        ) -> BoxFut<'async_trait, Result<DockerExecResult, DockerCommandFailure>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                if !self
                    .containers
                    .lock()
                    .unwrap()
                    .contains_key(&spec.container_id)
                {
                    return Err(DockerCommandFailure::new(Some(1), "No such container"));
                }
                Ok(DockerExecResult {
                    output: ExecOutput {
                        exit_code: 0,
                        stdout: b"stateless-cli-ok\n".to_vec(),
                        stderr: Vec::new(),
                    },
                    elapsed_ms: 4,
                })
            })
        }

        fn write_file<'life0, 'life1, 'life2, 'life3, 'life4, 'async_trait>(
            &'life0 self,
            _docker_host: &'life1 Option<String>,
            container_id: &'life2 str,
            validated_workspace_path: &'life3 str,
            contents: &'life4 [u8],
            _timeout: Duration,
        ) -> BoxFut<'async_trait, Result<u64, DockerCommandFailure>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            'life4: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let mut guard = self.containers.lock().unwrap();
                let files = guard
                    .get_mut(container_id)
                    .ok_or_else(|| DockerCommandFailure::new(Some(1), "No such container"))?;
                files.insert(validated_workspace_path.to_string(), contents.to_vec());
                Ok(2)
            })
        }

        fn read_file<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _docker_host: &'life1 Option<String>,
            container_id: &'life2 str,
            validated_workspace_path: &'life3 str,
            _timeout: Duration,
        ) -> BoxFut<'async_trait, Result<(Vec<u8>, u64), DockerCommandFailure>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let guard = self.containers.lock().unwrap();
                let files = guard
                    .get(container_id)
                    .ok_or_else(|| DockerCommandFailure::new(Some(1), "No such container"))?;
                let data = files
                    .get(validated_workspace_path)
                    .cloned()
                    .ok_or_else(|| DockerCommandFailure::new(Some(1), "file not found"))?;
                Ok((data, 2))
            })
        }

        fn inspect_container<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _docker_host: &'life1 Option<String>,
            container_id: &'life2 str,
            _timeout: Duration,
        ) -> BoxFut<'async_trait, Result<DockerInspectResult, DockerCommandFailure>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let exists = self.containers.lock().unwrap().contains_key(container_id);
                if !exists {
                    return Err(DockerCommandFailure::new(Some(1), "No such container"));
                }
                Ok(DockerInspectResult {
                    running: true,
                    status: "running".to_string(),
                    oom_killed: false,
                    dead: false,
                    exit_code: 0,
                    active_duration_ms: Some(50),
                })
            })
        }

        fn stop_container<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _docker_host: &'life1 Option<String>,
            container_id: &'life2 str,
            _drain_grace_secs: u64,
            _timeout: Duration,
        ) -> BoxFut<'async_trait, Result<(SandboxState, u64), DockerCommandFailure>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                if !self.containers.lock().unwrap().contains_key(container_id) {
                    return Err(DockerCommandFailure::new(Some(1), "No such container"));
                }
                Ok((SandboxState::Stopped, 5))
            })
        }

        fn remove_container<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _docker_host: &'life1 Option<String>,
            container_id: &'life2 str,
            _timeout: Duration,
        ) -> BoxFut<'async_trait, Result<u64, DockerCommandFailure>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.containers.lock().unwrap().remove(container_id);
                Ok(3)
            })
        }
    }

    #[tokio::test]
    async fn stateless_sandbox_cli_subcommands_work_across_separate_router_invocations_without_leaking_secrets(
    ) {
        let tmp = TempDir::new().expect("tempdir");
        let ledger_path = tmp.path().join("cli.db");
        let state_store =
            CliSandboxStateStore::from_ledger_path(&ledger_path).expect("file state store");
        let engine: Arc<dyn DockerRuntime> = Arc::new(SharedMockDockerEngine::default());
        let catalog = PricingCatalog::builtin().unwrap();
        let canary = DEFAULT_CANARY_SECRET;

        let build_fresh_cli_router = || {
            let creds: Arc<dyn CredentialSource> = Arc::new(
                EnvConfigCredentialSource::from_config(HourglassConfig::default()).unwrap(),
            );
            let provider: Arc<dyn SandboxProvider> =
                Arc::new(StatelessCliDockerProvider::with_runtime(
                    creds,
                    Arc::clone(&engine),
                    Some(catalog.clone()),
                    Some(state_store.clone()),
                ));
            let ledger: Arc<dyn ReceiptSink> =
                Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
            SandboxRouter::builder()
                .provider(provider)
                .receipt_sink(ledger)
                .pricing_catalog(catalog.clone())
                .build()
        };

        // Invocation #1: `hourglass sandbox --format json create --provider docker --env SECRET=<canary>`
        let create_cli = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "create",
            "--provider",
            "docker",
            "--env",
            &format!("GUEST_SECRET={canary}"),
        ])
        .unwrap();
        let Some(Commands::Sandbox(create_args)) = create_cli.command else {
            panic!("expected sandbox create");
        };
        let create_out =
            run_sandbox_with_router(&create_args, &build_fresh_cli_router(), Some(&state_store))
                .await
                .expect("stateless create");
        assert!(!create_out.contains(canary));
        // Also ensure state store file on disk contains zero secrets!
        let state_disk =
            std::fs::read_to_string(tmp.path().join("cli_sandboxes.json")).expect("state file");
        assert!(!state_disk.contains(canary));

        let created_env: OutcomeEnvelope<SandboxHandle> =
            serde_json::from_str(&create_out).expect("parse create OutcomeEnvelope");
        let sandbox_id = created_env.data.sandbox_id;

        // Invocation #2 (brand-new router & provider instance!): `write-file --provider docker`
        let Some(Commands::Sandbox(write_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "pretty",
            "write-file",
            "--provider",
            "docker",
            &sandbox_id,
            "--path",
            "/workspace/note.txt",
            "--contents",
            "cross-process-payload",
        ])
        .unwrap()
        .command
        else {
            panic!("expected write-file");
        };
        let write_out =
            run_sandbox_with_router(&write_args, &build_fresh_cli_router(), Some(&state_store))
                .await
                .expect("stateless write-file");
        let write_env: OutcomeEnvelope<CliFileWriteAck> = serde_json::from_str(&write_out).unwrap();
        assert_eq!(write_env.data.bytes_written, "cross-process-payload".len());

        // Invocation #3 (brand-new router!): `read-file` (without even passing `--provider`, resolved from state_store!)
        let Some(Commands::Sandbox(read_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "read-file",
            &sandbox_id,
            "--path",
            "/workspace/note.txt",
        ])
        .unwrap()
        .command
        else {
            panic!("expected read-file");
        };
        let read_out =
            run_sandbox_with_router(&read_args, &build_fresh_cli_router(), Some(&state_store))
                .await
                .expect("stateless read-file");
        let read_env: OutcomeEnvelope<CliFileReadData> = serde_json::from_str(&read_out).unwrap();
        assert_eq!(
            read_env.data.contents_utf8.as_deref(),
            Some("cross-process-payload")
        );

        // Invocation #4 (brand-new router!): `exec --provider docker <id> -- sh -lc "echo ok"`
        let Some(Commands::Sandbox(exec_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "exec",
            "--provider",
            "docker",
            &sandbox_id,
            "--",
            "sh",
            "-lc",
            "echo ok",
        ])
        .unwrap()
        .command
        else {
            panic!("expected exec");
        };
        let exec_out =
            run_sandbox_with_router(&exec_args, &build_fresh_cli_router(), Some(&state_store))
                .await
                .expect("stateless exec");
        let exec_env: OutcomeEnvelope<CliExecOutputData> = serde_json::from_str(&exec_out).unwrap();
        assert_eq!(exec_env.data.exit_code, 0);
        assert_eq!(exec_env.data.stdout_utf8, "stateless-cli-ok\n");

        // Invocation #5 (brand-new router!): `status`
        let Some(Commands::Sandbox(status_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "status",
            "--provider",
            "docker",
            &sandbox_id,
        ])
        .unwrap()
        .command
        else {
            panic!("expected status");
        };
        let status_out =
            run_sandbox_with_router(&status_args, &build_fresh_cli_router(), Some(&state_store))
                .await
                .expect("stateless status");
        let status_env: OutcomeEnvelope<SandboxStatus> = serde_json::from_str(&status_out).unwrap();
        assert_eq!(status_env.data.state, SandboxState::Running);

        // Path traversal on stateless CLI must fail closed without leaking canary!
        let Some(Commands::Sandbox(bad_path_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "read-file",
            "--provider",
            "docker",
            &sandbox_id,
            "--path",
            "../../etc/passwd",
        ])
        .unwrap()
        .command
        else {
            panic!("expected read-file");
        };
        let traversal_err = run_sandbox_with_router(
            &bad_path_args,
            &build_fresh_cli_router(),
            Some(&state_store),
        )
        .await
        .expect_err("path traversal must fail");
        assert_eq!(traversal_err.failure_code(), FailureCode::FileIoError);
        assert_error_no_canary_leak(&traversal_err, canary, "stateless path traversal rejection");

        // Invocation #6 (brand-new router!): `destroy`
        let Some(Commands::Sandbox(destroy_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "destroy",
            "--provider",
            "docker",
            &sandbox_id,
        ])
        .unwrap()
        .command
        else {
            panic!("expected destroy");
        };
        let destroy_out =
            run_sandbox_with_router(&destroy_args, &build_fresh_cli_router(), Some(&state_store))
                .await
                .expect("stateless destroy");
        let destroy_env: OutcomeEnvelope<CliDestroyAck> =
            serde_json::from_str(&destroy_out).unwrap();
        assert!(destroy_env.data.destroyed);
        assert!(state_store.get(&sandbox_id).is_none());
    }

    #[tokio::test]
    async fn bench_selects_windows_cmd_and_powershell_entrypoints_for_windows_providers() {
        use hourglass_core::conformance::FakeSandboxProvider;

        struct RecordingWindowsBenchProvider {
            inner: FakeSandboxProvider,
            seen_exec_argv: Mutex<Vec<Vec<String>>>,
            seen_worker_entrypoints: Mutex<Vec<Vec<String>>>,
        }

        impl SandboxProvider for RecordingWindowsBenchProvider {
            fn capabilities(&self) -> &CapabilityDescriptor {
                self.inner.capabilities()
            }

            fn create<'life0, 'life1, 'async_trait>(
                &'life0 self,
                req: &'life1 CreateSandboxRequest,
            ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxHandle>, HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if req.mode == WorkloadMode::Worker {
                        self.seen_worker_entrypoints
                            .lock()
                            .unwrap()
                            .push(req.entrypoint.clone());
                    }
                    self.inner.create(req).await
                })
            }

            fn exec<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                sandbox_id: &'life1 str,
                req: &'life2 ExecRequest,
            ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<ExecOutput>, HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    self.seen_exec_argv.lock().unwrap().push(req.argv.clone());
                    self.inner.exec(sandbox_id, req).await
                })
            }

            fn write_file<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                sandbox_id: &'life1 str,
                req: &'life2 FileWriteRequest,
            ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<()>, HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { self.inner.write_file(sandbox_id, req).await })
            }

            fn read_file<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                sandbox_id: &'life1 str,
                path: &'life2 str,
            ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<FileReadResponse>, HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { self.inner.read_file(sandbox_id, path).await })
            }

            fn status<'life0, 'life1, 'async_trait>(
                &'life0 self,
                sandbox_id: &'life1 str,
            ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxStatus>, HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { self.inner.status(sandbox_id).await })
            }

            fn drain<'life0, 'life1, 'async_trait>(
                &'life0 self,
                sandbox_id: &'life1 str,
            ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<SandboxStatus>, HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { self.inner.drain(sandbox_id).await })
            }

            fn destroy<'life0, 'life1, 'async_trait>(
                &'life0 self,
                sandbox_id: &'life1 str,
            ) -> BoxFut<'async_trait, Result<OutcomeEnvelope<()>, HourglassError>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { self.inner.destroy(sandbox_id).await })
            }
        }

        let win_provider = Arc::new(RecordingWindowsBenchProvider {
            inner: FakeSandboxProvider::with_capabilities(
                CapabilityDescriptor {
                    provider_id: "namespace_windows".to_string(),
                    os_environment: OsEnvironment::Windows,
                    isolation_tier: IsolationTier::MicroVm,
                    egress_modes: vec![EgressCapability::None, EgressCapability::Full],
                    secret_proxy_supported: false,
                    zero_ambient_credentials: true,
                    warm_pool_supported: true,
                    snapshot_pause_supported: true,
                    command_mode: true,
                    worker_mode: true,
                    gpu_models: Vec::new(),
                    max_gpus: 0,
                },
                BillingModel::Uptime,
            ),
            seen_exec_argv: Mutex::new(Vec::new()),
            seen_worker_entrypoints: Mutex::new(Vec::new()),
        });

        let catalog = PricingCatalog::builtin().unwrap();
        let ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());
        let providers: Vec<Arc<dyn SandboxProvider>> =
            vec![Arc::clone(&win_provider) as Arc<dyn SandboxProvider>];

        let cmd_json = run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["namespace_windows".into()]),
                iterations: 1,
                mode: CliWorkloadMode::Command,
                image: "windows-small".into(),
                ledger: None,
                format: TableOutputFormat::Json,
                output: None,
                gpu: None,
                min_vram_gb: None,
            },
            &catalog,
            Arc::clone(&ledger),
            providers.clone(),
        )
        .await
        .expect("windows command bench");
        let parsed_cmd: BenchmarkReportJson = serde_json::from_str(&cmd_json).unwrap();
        assert_eq!(parsed_cmd.summaries[0].summary.failed_ops, 0);
        assert_eq!(
            win_provider.seen_exec_argv.lock().unwrap().as_slice(),
            &[vec![
                "cmd.exe".to_string(),
                "/c".to_string(),
                "echo ok".to_string()
            ]]
        );

        run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["namespace_windows".into()]),
                iterations: 1,
                mode: CliWorkloadMode::Worker,
                image: "windows-small".into(),
                ledger: None,
                format: TableOutputFormat::Json,
                output: None,
                gpu: None,
                min_vram_gb: None,
            },
            &catalog,
            Arc::clone(&ledger),
            providers,
        )
        .await
        .expect("windows worker bench");
        assert_eq!(
            win_provider
                .seen_worker_entrypoints
                .lock()
                .unwrap()
                .as_slice(),
            &[vec![
                "powershell.exe".to_string(),
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                "Start-Sleep -Seconds 30".to_string()
            ]]
        );

        // Verify real `NamespaceWindowsProvider` `CreateInstance` wire payloads from `hourglass bench`:
        // 1) Default `BenchCommandArgs` (`image: "alpine:3.20"`) omits `imageRef` so Namespace runs
        //    the native Windows host PowerShell entrypoint rather than requesting a Linux image.
        // 2) Explicit `--image` override is forwarded verbatim in `applications[0].imageRef`.
        let ns_server = wiremock::MockServer::start().await;
        let captured_create_payloads: Arc<Mutex<Vec<serde_json::Value>>> =
            Arc::new(Mutex::new(Vec::new()));
        let ns_destroyed = Arc::new(Mutex::new(false));
        struct CaptureCreate {
            payloads: Arc<Mutex<Vec<serde_json::Value>>>,
            destroyed: Arc<Mutex<bool>>,
        }
        impl wiremock::Respond for CaptureCreate {
            fn respond(&self, req: &wiremock::Request) -> wiremock::ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                *self.destroyed.lock().unwrap() = false;
                self.payloads.lock().unwrap().push(body);
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "metadata": {
                        "instanceId": "nsc_bench_win_worker",
                        "status": "READY",
                        "documentedPurpose": "hourglass ephemeral Windows sandbox [mode=worker]",
                        "shape": { "virtualCpu": 2, "memoryMegabytes": 4_096 },
                        "applications": [
                            { "name": "hourglass-worker", "status": "RUNNING" }
                        ]
                    }
                }))
            }
        }
        struct BenchNsDescribe(Arc<Mutex<bool>>);
        impl wiremock::Respond for BenchNsDescribe {
            fn respond(&self, _req: &wiremock::Request) -> wiremock::ResponseTemplate {
                let st = if *self.0.lock().unwrap() {
                    "DESTROYED"
                } else {
                    "READY"
                };
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "metadata": {
                        "instanceId": "nsc_bench_win_worker",
                        "status": st,
                        "documentedPurpose": "hourglass ephemeral Windows sandbox [mode=worker]",
                        "shape": { "virtualCpu": 2, "memoryMegabytes": 4_096 },
                        "applications": [
                            { "name": "hourglass-worker", "status": "RUNNING" }
                        ]
                    }
                }))
            }
        }
        struct BenchNsDestroy(Arc<Mutex<bool>>);
        impl wiremock::Respond for BenchNsDestroy {
            fn respond(&self, _req: &wiremock::Request) -> wiremock::ResponseTemplate {
                *self.0.lock().unwrap() = true;
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({}))
            }
        }
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/namespace.cloud.compute.v1beta.ComputeService/CreateInstance",
            ))
            .respond_with(CaptureCreate {
                payloads: Arc::clone(&captured_create_payloads),
                destroyed: Arc::clone(&ns_destroyed),
            })
            .mount(&ns_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/namespace.cloud.compute.v1beta.ComputeService/DescribeInstance",
            ))
            .respond_with(BenchNsDescribe(Arc::clone(&ns_destroyed)))
            .mount(&ns_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/namespace.cloud.compute.v1beta.ComputeService/SuspendInstance",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "metadata": {
                        "instanceId": "nsc_bench_win_worker",
                        "status": "SUSPENDED",
                        "documentedPurpose": "hourglass ephemeral Windows sandbox [mode=worker]",
                        "shape": { "virtualCpu": 2, "memoryMegabytes": 4_096 }
                    }
                })),
            )
            .mount(&ns_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/namespace.cloud.compute.v1beta.ComputeService/DestroyInstance",
            ))
            .respond_with(BenchNsDestroy(Arc::clone(&ns_destroyed)))
            .mount(&ns_server)
            .await;

        struct StaticNsCreds(String);
        impl hourglass_core::CredentialSource for StaticNsCreds {
            fn resolve(
                &self,
                _provider_id: &str,
                _ctx: &hourglass_core::RequestAuthContext,
            ) -> Result<hourglass_core::ProviderCredentials, HourglassError> {
                Ok(hourglass_core::ProviderCredentials::Namespace {
                    api_token: "nsc_bench_test_tok".to_string(),
                    api_base_url: self.0.clone(),
                    region: None,
                    macos_arch: "arm64".to_string(),
                })
            }
        }

        let real_ns_win = Arc::new(
            hourglass_core::adapters::namespace_windows::NamespaceWindowsProvider::with_config(
                Arc::new(StaticNsCreds(ns_server.uri())),
                hourglass_core::NamespaceWindowsProviderConfig {
                    enabled: true,
                    api_base_url: Some(ns_server.uri()),
                    region: None,
                    windows_arch: Some("amd64".to_string()),
                },
                Some(catalog.clone()),
            ),
        );
        let real_providers: Vec<Arc<dyn SandboxProvider>> =
            vec![real_ns_win as Arc<dyn SandboxProvider>];

        // Default bench args (`image: "alpine:3.20"`) -> omits `imageRef` on Namespace Windows!
        run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["namespace_windows".into()]),
                iterations: 1,
                mode: CliWorkloadMode::Worker,
                ..BenchCommandArgs::default()
            },
            &catalog,
            Arc::clone(&ledger),
            real_providers.clone(),
        )
        .await
        .expect("default image worker bench on real NamespaceWindowsProvider");

        // Explicit Windows container image override -> preserved in `applications[0].imageRef`!
        let explicit_win_img = "mcr.microsoft.com/windows/nanoserver:ltsc2022";
        run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["namespace_windows".into()]),
                iterations: 1,
                mode: CliWorkloadMode::Worker,
                image: explicit_win_img.into(),
                ..BenchCommandArgs::default()
            },
            &catalog,
            Arc::clone(&ledger),
            real_providers,
        )
        .await
        .expect("explicit image worker bench on real NamespaceWindowsProvider");

        let payloads = captured_create_payloads.lock().unwrap().clone();
        assert_eq!(payloads.len(), 2);
        assert_eq!(payloads[0]["shape"]["os"], "windows");
        assert_eq!(payloads[0]["applications"][0]["command"], "powershell.exe");
        assert!(
            payloads[0]["applications"][0].get("imageRef").is_none(),
            "default alpine:3.20 benchmark must omit Linux imageRef on Namespace Windows"
        );
        assert_eq!(
            payloads[1]["applications"][0]["imageRef"], explicit_win_img,
            "explicit Windows image override must be preserved on Namespace Windows"
        );

        // Verify real `DaytonaWindowsProvider` `POST /api/sandbox` wire payloads from `hourglass bench`:
        // 1) Default `BenchCommandArgs` (`image: "alpine:3.20"`) honors configured
        //    `providers.daytona_windows.default_snapshot` across BOTH `Command` and `Worker` modes.
        // 2) Explicit `--image` override takes precedence over `default_snapshot`.
        let dtn_server = wiremock::MockServer::start().await;
        let captured_dtn_creates: Arc<Mutex<Vec<serde_json::Value>>> =
            Arc::new(Mutex::new(Vec::new()));
        let dtn_destroyed = Arc::new(Mutex::new(false));
        let dtn_stopped = Arc::new(Mutex::new(false));
        let dtn_last_mode = Arc::new(Mutex::new("command".to_string()));
        let dtn_last_file: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

        struct CaptureDaytonaCreate {
            uri: String,
            payloads: Arc<Mutex<Vec<serde_json::Value>>>,
            destroyed: Arc<Mutex<bool>>,
            stopped: Arc<Mutex<bool>>,
            last_mode: Arc<Mutex<String>>,
        }
        impl wiremock::Respond for CaptureDaytonaCreate {
            fn respond(&self, req: &wiremock::Request) -> wiremock::ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                *self.destroyed.lock().unwrap() = false;
                *self.stopped.lock().unwrap() = false;
                if let Some(m) = body
                    .get("labels")
                    .and_then(|l| l.get("hourglass.mode"))
                    .and_then(|v| v.as_str())
                {
                    *self.last_mode.lock().unwrap() = m.to_string();
                }
                let snap = body
                    .get("snapshot")
                    .and_then(|v| v.as_str())
                    .unwrap_or("windows-small")
                    .to_string();
                self.payloads.lock().unwrap().push(body);
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "dtn_bench_win_sbx",
                    "state": "started",
                    "snapshot": snap,
                    "toolboxProxyUrl": format!("{}/toolbox", self.uri)
                }))
            }
        }
        struct BenchDaytonaGet {
            destroyed: Arc<Mutex<bool>>,
            stopped: Arc<Mutex<bool>>,
            last_mode: Arc<Mutex<String>>,
        }
        impl wiremock::Respond for BenchDaytonaGet {
            fn respond(&self, _req: &wiremock::Request) -> wiremock::ResponseTemplate {
                let st = if *self.destroyed.lock().unwrap() {
                    "destroyed"
                } else if *self.stopped.lock().unwrap() {
                    "stopped"
                } else {
                    "started"
                };
                let mode = self.last_mode.lock().unwrap().clone();
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "dtn_bench_win_sbx",
                    "state": st,
                    "snapshot": "custom-win-prep",
                    "labels": { "hourglass.mode": mode }
                }))
            }
        }
        struct BenchDaytonaStop(Arc<Mutex<bool>>);
        impl wiremock::Respond for BenchDaytonaStop {
            fn respond(&self, _req: &wiremock::Request) -> wiremock::ResponseTemplate {
                *self.0.lock().unwrap() = true;
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({}))
            }
        }
        struct BenchDaytonaDelete(Arc<Mutex<bool>>);
        impl wiremock::Respond for BenchDaytonaDelete {
            fn respond(&self, _req: &wiremock::Request) -> wiremock::ResponseTemplate {
                *self.0.lock().unwrap() = true;
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({}))
            }
        }
        struct BenchDaytonaExec(Arc<Mutex<String>>);
        impl wiremock::Respond for BenchDaytonaExec {
            fn respond(&self, req: &wiremock::Request) -> wiremock::ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let env = body.get("env").and_then(|e| e.as_object());
                if let Some(b64) = env
                    .and_then(|e| e.get("HG_IO_B64"))
                    .and_then(|v| v.as_str())
                {
                    *self.0.lock().unwrap() = b64.to_string();
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "exitCode": 0,
                        "result": ""
                    }))
                } else if env.and_then(|e| e.get("HG_IO_PATH")).is_some() {
                    let stored = self.0.lock().unwrap().clone();
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "exitCode": 0,
                        "result": stored
                    }))
                } else {
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "exitCode": 0,
                        "result": "ok\r\n"
                    }))
                }
            }
        }

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/sandbox"))
            .respond_with(CaptureDaytonaCreate {
                uri: dtn_server.uri(),
                payloads: Arc::clone(&captured_dtn_creates),
                destroyed: Arc::clone(&dtn_destroyed),
                stopped: Arc::clone(&dtn_stopped),
                last_mode: Arc::clone(&dtn_last_mode),
            })
            .mount(&dtn_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/sandbox/dtn_bench_win_sbx"))
            .respond_with(BenchDaytonaGet {
                destroyed: Arc::clone(&dtn_destroyed),
                stopped: Arc::clone(&dtn_stopped),
                last_mode: Arc::clone(&dtn_last_mode),
            })
            .mount(&dtn_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/api/sandbox/dtn_bench_win_sbx/stop",
            ))
            .respond_with(BenchDaytonaStop(Arc::clone(&dtn_stopped)))
            .mount(&dtn_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("DELETE"))
            .and(wiremock::matchers::path("/api/sandbox/dtn_bench_win_sbx"))
            .respond_with(BenchDaytonaDelete(Arc::clone(&dtn_destroyed)))
            .mount(&dtn_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path(
                "/toolbox/dtn_bench_win_sbx/process/execute",
            ))
            .respond_with(BenchDaytonaExec(Arc::clone(&dtn_last_file)))
            .mount(&dtn_server)
            .await;

        let mut dtn_cfg = HourglassConfig::default();
        dtn_cfg.providers.daytona_windows = hourglass_core::DaytonaWindowsProviderConfig {
            enabled: true,
            api_base_url: Some(format!("{}/api", dtn_server.uri())),
            toolbox_base_url: Some(format!("{}/toolbox", dtn_server.uri())),
            target: Some("us".to_string()),
            default_snapshot: Some("custom-win-prep".to_string()),
        };
        let dtn_creds = Arc::new(
            hourglass_core::EnvConfigCredentialSource::with_env_map(
                dtn_cfg.clone(),
                BTreeMap::from([(
                    "DAYTONA_API_KEY".to_string(),
                    "dtn_bench_test_key".to_string(),
                )]),
            )
            .unwrap(),
        );
        let real_dtn_win = Arc::new(
            hourglass_core::adapters::daytona_windows::DaytonaWindowsProvider::with_config(
                dtn_creds,
                dtn_cfg.providers.daytona_windows,
                Some(catalog.clone()),
            )
            .with_teardown_poll_policy(1, std::time::Duration::from_millis(1)),
        );
        let dtn_providers: Vec<Arc<dyn SandboxProvider>> =
            vec![real_dtn_win as Arc<dyn SandboxProvider>];

        // 1) Command benchmark with default `--image` honors `default_snapshot = "custom-win-prep"`.
        let dtn_cmd_report_raw = run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["daytona_windows".into()]),
                iterations: 1,
                mode: CliWorkloadMode::Command,
                format: TableOutputFormat::Json,
                ..BenchCommandArgs::default()
            },
            &catalog,
            Arc::clone(&ledger),
            dtn_providers.clone(),
        )
        .await
        .expect("default image command bench on DaytonaWindowsProvider");
        let dtn_cmd_report: BenchmarkReportJson =
            serde_json::from_str(&dtn_cmd_report_raw).unwrap();
        let dtn_cmd_row = dtn_cmd_report
            .summaries
            .iter()
            .find(|r| {
                r.summary.provider == "daytona_windows" && r.summary.mode == WorkloadMode::Command
            })
            .expect("daytona_windows command summary");
        assert_eq!(dtn_cmd_row.summary.failed_ops, 0);

        // 2) Worker benchmark with default `--image` also honors `default_snapshot = "custom-win-prep"`.
        let dtn_worker_report_raw = run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["daytona_windows".into()]),
                iterations: 1,
                mode: CliWorkloadMode::Worker,
                format: TableOutputFormat::Json,
                ..BenchCommandArgs::default()
            },
            &catalog,
            Arc::clone(&ledger),
            dtn_providers.clone(),
        )
        .await
        .expect("default image worker bench on DaytonaWindowsProvider");
        let dtn_worker_report: BenchmarkReportJson =
            serde_json::from_str(&dtn_worker_report_raw).unwrap();
        let dtn_worker_row = dtn_worker_report
            .summaries
            .iter()
            .find(|r| {
                r.summary.provider == "daytona_windows" && r.summary.mode == WorkloadMode::Worker
            })
            .expect("daytona_windows worker summary");
        assert_eq!(dtn_worker_row.summary.failed_ops, 0);

        // 3) Explicit `--image windows-medium` override takes precedence over `default_snapshot`.
        run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["daytona_windows".into()]),
                iterations: 1,
                mode: CliWorkloadMode::Worker,
                image: "windows-medium".into(),
                ..BenchCommandArgs::default()
            },
            &catalog,
            Arc::clone(&ledger),
            dtn_providers,
        )
        .await
        .expect("explicit snapshot worker bench on DaytonaWindowsProvider");

        let dtn_creates = captured_dtn_creates.lock().unwrap().clone();
        assert_eq!(dtn_creates.len(), 3);
        assert_eq!(
            dtn_creates[0]["snapshot"], "custom-win-prep",
            "Command benchmark must honor providers.daytona_windows.default_snapshot"
        );
        assert_eq!(
            dtn_creates[1]["snapshot"], "custom-win-prep",
            "Worker benchmark must honor providers.daytona_windows.default_snapshot"
        );
        assert_eq!(
            dtn_creates[2]["snapshot"], "windows-medium",
            "Explicit --image override must take precedence over default_snapshot"
        );
    }

    #[tokio::test]
    async fn cli_gpu_flags_parse_gate_and_meter_gpu_seconds_across_sandbox_and_bench() {
        use crate::commands::parse_cli_gpu_flags;
        use hourglass_core::conformance::FakeSandboxProvider;
        use hourglass_core::{GpuSpec, RoutingStrategySpec};

        // 1. Validate all supported `--gpu` and `--min-vram-gb` flag forms + fail-closed rejections.
        assert_eq!(parse_cli_gpu_flags(None, None).unwrap(), None);
        assert_eq!(
            parse_cli_gpu_flags(Some("h100"), None).unwrap(),
            Some(GpuSpec::model("H100"))
        );
        assert_eq!(
            parse_cli_gpu_flags(Some("a100_80gb:2"), Some(80)).unwrap(),
            Some(GpuSpec::new("A100-80GB", 2).with_min_vram_gb(80))
        );
        assert_eq!(
            parse_cli_gpu_flags(Some(":4"), Some(24)).unwrap(),
            Some(GpuSpec::any(4).with_min_vram_gb(24))
        );
        assert_eq!(
            parse_cli_gpu_flags(Some("any:2"), None).unwrap(),
            Some(GpuSpec::any(2))
        );
        assert_eq!(
            parse_cli_gpu_flags(Some("3"), None).unwrap(),
            Some(GpuSpec::any(3))
        );
        assert_eq!(
            parse_cli_gpu_flags(None, Some(80)).unwrap(),
            Some(GpuSpec::any(1).with_min_vram_gb(80))
        );

        for bad_gpu in ["", "H100:0", "0", ":0", "H100:abc", "H100:1:2", "bad gpu!"] {
            let err = parse_cli_gpu_flags(Some(bad_gpu), None).unwrap_err();
            assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
        }
        assert_eq!(
            parse_cli_gpu_flags(Some("H100"), Some(0))
                .unwrap_err()
                .failure_code(),
            FailureCode::CapabilityUnsatisfied
        );

        // 2. End-to-end `hourglass sandbox create --gpu H100:2 --min-vram-gb 80` + cross-process
        //    `exec` via `cli_sandboxes.json` preserving `gpu_model`, `gpu_count`, and `gpu_seconds`.
        let tmp = TempDir::new().unwrap();
        let ledger_path = tmp.path().join("gpu_cli.db");
        let state_store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        let catalog = PricingCatalog::builtin().unwrap();

        let cpu_docker: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::new("docker"));
        let gpu_modal: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::with_capabilities(
            CapabilityDescriptor {
                provider_id: "modal".to_string(),
                os_environment: OsEnvironment::Linux,
                isolation_tier: IsolationTier::GVisor,
                egress_modes: vec![EgressCapability::None, EgressCapability::Full],
                secret_proxy_supported: false,
                zero_ambient_credentials: true,
                warm_pool_supported: true,
                snapshot_pause_supported: true,
                command_mode: true,
                worker_mode: true,
                gpu_models: vec!["A10G".to_string(), "H100".to_string()],
                max_gpus: 8,
            },
            BillingModel::ActiveCpu,
        ));

        let build_router = || {
            let sink: Arc<dyn ReceiptSink> = Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
            SandboxRouter::builder()
                .providers(vec![Arc::clone(&cpu_docker), Arc::clone(&gpu_modal)])
                .receipt_sink(sink)
                .pricing_catalog(catalog.clone())
                .default_strategy(RoutingStrategySpec::FallbackChain {
                    providers: vec!["docker".to_string(), "modal".to_string()],
                })
                .build()
        };

        let Some(Commands::Sandbox(create_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "create",
            "--image",
            "nvidia/cuda:12.6.0-base-ubuntu24.04",
            "--gpu",
            "H100:2",
            "--min-vram-gb",
            "80",
        ])
        .unwrap()
        .command
        else {
            panic!("expected sandbox create");
        };

        let create_out = run_sandbox_with_router(&create_args, &build_router(), Some(&state_store))
            .await
            .expect("GPU create routes to modal skipping CPU-only docker");
        let created_env: OutcomeEnvelope<SandboxHandle> =
            serde_json::from_str(&create_out).unwrap();
        assert_eq!(created_env.data.provider_id, "modal");
        assert_eq!(
            created_env.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert_eq!(created_env.receipt.resources.gpu_count, Some(2));
        assert!(created_env.receipt.resources.gpu_seconds.unwrap() > 0.0);

        // Fresh router invocation (`cli_sandboxes.json` recovery) preserves GPU resources!
        let sbx_id = created_env.data.sandbox_id;
        let persisted = state_store.get(&sbx_id).expect("persisted GPU sandbox");
        assert_eq!(
            persisted.resources.gpu,
            Some(GpuSpec::new("H100", 2).with_min_vram_gb(80))
        );

        // 3. `hourglass bench --providers modal --gpu H100:2` aggregates `total_gpu_seconds` & GPU cost.
        let bench_ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());
        let bench_json = run_bench_with_providers(
            &BenchCommandArgs {
                providers: Some(vec!["modal".into()]),
                iterations: 2,
                mode: CliWorkloadMode::Command,
                image: "nvidia/cuda:12.6.0-base-ubuntu24.04".into(),
                ledger: None,
                format: TableOutputFormat::Json,
                output: None,
                gpu: Some("H100:2".into()),
                min_vram_gb: Some(80),
            },
            &catalog,
            Arc::clone(&bench_ledger),
            vec![gpu_modal],
        )
        .await
        .expect("GPU benchmark on modal");

        let parsed_bench: BenchmarkReportJson = serde_json::from_str(&bench_json).unwrap();
        assert_eq!(parsed_bench.summaries.len(), 1);
        let modal_summary = &parsed_bench.summaries[0];
        assert_eq!(modal_summary.summary.provider, "modal");
        assert_eq!(modal_summary.summary.failed_ops, 0);
        assert!(modal_summary.summary.total_gpu_seconds.unwrap() > 0.0);
        assert!(modal_summary.catalog_estimated_cost_usd > 0.0);
    }

    #[tokio::test]
    async fn stateless_cli_recovers_gpu_sku_and_tier_across_fresh_modal_and_daytona_invocations() {
        use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
        use base64::Engine as _;
        use hourglass_core::adapters::daytona::DaytonaProvider;
        use hourglass_core::adapters::modal::ModalProvider;
        use hourglass_core::{CredentialSource, EnvConfigCredentialSource, RoutingStrategySpec};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let tmp = TempDir::new().unwrap();
        let ledger_path = tmp.path().join("stateless_gpu_cli.db");
        let state_store = CliSandboxStateStore::from_ledger_path(&ledger_path).unwrap();
        let catalog = PricingCatalog::builtin().unwrap();

        let modal_srv = MockServer::start().await;
        let dtn_srv = MockServer::start().await;

        // Modal mock: create -> first exec (2000ms ok) -> second exec (500 Provider5xx) -> destroy
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "sb_modal_cli_gpu",
                "status": "running",
                "cold_start": true,
                "provision_ms": 250
            })))
            .mount(&modal_srv)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_cli_gpu/exec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "exit_code": 0,
                "stdout_b64": BASE64_STANDARD.encode(b"modal-gpu-ok"),
                "stderr_b64": "",
                "exec_ms": 2000
            })))
            .up_to_n_times(1)
            .mount(&modal_srv)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox/sb_modal_cli_gpu/exec"))
            .respond_with(ResponseTemplate::new(500).set_body_string("upstream boom"))
            .mount(&modal_srv)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_cli_gpu"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "teardown_ms": 100
            })))
            .mount(&modal_srv)
            .await;

        // Daytona mock: create returns 2x H100, but subsequent stateless `GET /api/sandbox/{id}`
        // omits `gpuType` (returning only `"gpu": 2`, `"cpu": 8.0`, `"memory": 32.0`)!
        let toolbox_url = format!("{}/tbx", dtn_srv.uri());
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "dtn_cli_gpu",
                "state": "started",
                "toolboxProxyUrl": toolbox_url,
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .mount(&dtn_srv)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cli_gpu"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "dtn_cli_gpu",
                "state": "started",
                "toolboxProxyUrl": toolbox_url,
                "cpu": 8.0,
                "memory": 32.0,
                "gpu": 2
            })))
            .mount(&dtn_srv)
            .await;
        Mock::given(method("POST"))
            .and(path("/tbx/dtn_cli_gpu/process/execute"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "exitCode": 0,
                "result": "daytona-gpu-ok"
            })))
            .mount(&dtn_srv)
            .await;

        let build_fresh_router = || {
            let mut cfg = HourglassConfig::default();
            cfg.providers.modal.enabled = true;
            cfg.providers.daytona.enabled = true;
            cfg.providers.daytona.api_base_url = Some(format!("{}/api", dtn_srv.uri()));
            let env_map = BTreeMap::from([
                ("MODAL_SANDBOX_URL".to_string(), modal_srv.uri()),
                (
                    "MODAL_SANDBOX_API_KEY".to_string(),
                    "modal_test_key".to_string(),
                ),
                (
                    "DAYTONA_API_KEY".to_string(),
                    "daytona_test_key".to_string(),
                ),
            ]);
            let creds: Arc<dyn CredentialSource> =
                Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
            let modal: Arc<dyn SandboxProvider> = Arc::new(
                ModalProvider::new(Arc::clone(&creds)).with_pricing_catalog(catalog.clone()),
            );
            let daytona: Arc<dyn SandboxProvider> = Arc::new(DaytonaProvider::with_config(
                creds,
                cfg.providers.daytona,
                Some(catalog.clone()),
            ));
            let sink: Arc<dyn ReceiptSink> = Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
            SandboxRouter::builder()
                .providers(vec![modal, daytona])
                .receipt_sink(sink)
                .pricing_catalog(catalog.clone())
                .default_strategy(RoutingStrategySpec::Explicit {
                    provider: "modal".to_string(),
                })
                .build()
        };

        // --- A. Modal CLI `create` (8 vCPU, 32 GiB, 2x H100) then fresh-process `exec` (ok + failure) & `destroy` ---
        let Some(Commands::Sandbox(modal_create_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "create",
            "--provider",
            "modal",
            "--image",
            "nvidia/cuda:12.6.0-base-ubuntu24.04",
            "--vcpu",
            "8",
            "--memory-mb",
            "32768",
            "--gpu",
            "H100:2",
        ])
        .unwrap()
        .command
        else {
            panic!("expected modal create");
        };
        run_sandbox_with_router(
            &modal_create_args,
            &build_fresh_router(),
            Some(&state_store),
        )
        .await
        .expect("CLI create on Modal");

        let Some(Commands::Sandbox(modal_exec_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "exec",
            "sb_modal_cli_gpu",
            "--",
            "nvidia-smi",
        ])
        .unwrap()
        .command
        else {
            panic!("expected exec");
        };
        let modal_exec_out =
            run_sandbox_with_router(&modal_exec_args, &build_fresh_router(), Some(&state_store))
                .await
                .expect("stateless Modal GPU exec");
        let modal_exec_env: OutcomeEnvelope<serde_json::Value> =
            serde_json::from_str(&modal_exec_out).unwrap();
        assert_eq!(modal_exec_env.receipt.resources.vcpu, 8.0);
        assert_eq!(modal_exec_env.receipt.resources.memory_mb, 32_768);
        assert_eq!(
            modal_exec_env.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert_eq!(modal_exec_env.receipt.resources.gpu_count, Some(2));
        assert_eq!(modal_exec_env.receipt.resources.gpu_seconds, Some(4.0));
        let expected_modal_cost =
            catalog.providers["modal"].estimate_cost_usd(&modal_exec_env.receipt.resources);
        assert!(
            (modal_exec_env.receipt.cost.catalog_estimated_cost_usd - expected_modal_cost).abs()
                < 1e-12
        );
        assert!(expected_modal_cost > 4.0 * 0.00109700);

        // Second stateless Modal exec fails (HTTP 500) -> failure receipt STILL preserves 8 vCPU, 32 GiB, 2x H100!
        let modal_fail_err =
            run_sandbox_with_router(&modal_exec_args, &build_fresh_router(), Some(&state_store))
                .await
                .expect_err("second Modal exec returns 500");
        let fail_rcpt = modal_fail_err.receipt().expect("attached failure receipt");
        assert_eq!(fail_rcpt.resources.vcpu, 8.0);
        assert_eq!(fail_rcpt.resources.memory_mb, 32_768);
        assert_eq!(fail_rcpt.resources.gpu_model.as_deref(), Some("H100"));
        assert_eq!(fail_rcpt.resources.gpu_count, Some(2));

        // --- A2. Stateless Modal CLI `create -> wait -> status -> wait -> destroy` settles inter-command GPU runtime! ---
        let modal_rt_srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "sb_modal_cli_inter_01",
                "status": "running",
                "cold_start": true,
                "provision_ms": 1
            })))
            .mount(&modal_rt_srv)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/sandbox/sb_modal_cli_inter_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "sb_modal_cli_inter_01",
                "mode": "command",
                "status": "running",
                "exit_code": null,
                "active_duration_ms": 40
            })))
            .mount(&modal_rt_srv)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/sandbox/sb_modal_cli_inter_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "destroyed": true,
                "teardown_ms": 1
            })))
            .mount(&modal_rt_srv)
            .await;
        let build_modal_rt_router = || {
            let mut cfg = HourglassConfig::default();
            cfg.providers.modal.enabled = true;
            let env_map = BTreeMap::from([
                ("MODAL_SANDBOX_URL".to_string(), modal_rt_srv.uri()),
                (
                    "MODAL_SANDBOX_API_KEY".to_string(),
                    "modal_test_key".to_string(),
                ),
            ]);
            let creds: Arc<dyn CredentialSource> =
                Arc::new(EnvConfigCredentialSource::with_env_map(cfg, env_map).unwrap());
            let modal: Arc<dyn SandboxProvider> =
                Arc::new(ModalProvider::new(creds).with_pricing_catalog(catalog.clone()));
            let sink: Arc<dyn ReceiptSink> = Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
            SandboxRouter::builder()
                .providers(vec![modal])
                .receipt_sink(sink)
                .pricing_catalog(catalog.clone())
                .default_strategy(RoutingStrategySpec::Explicit {
                    provider: "modal".to_string(),
                })
                .build()
        };
        run_sandbox_with_router(
            &modal_create_args,
            &build_modal_rt_router(),
            Some(&state_store),
        )
        .await
        .expect("stateless Modal inter-command create");
        tokio::time::sleep(Duration::from_millis(40)).await;

        let Some(Commands::Sandbox(modal_inter_status_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "status",
            "sb_modal_cli_inter_01",
        ])
        .unwrap()
        .command
        else {
            panic!("expected status");
        };
        let inter_st_out = run_sandbox_with_router(
            &modal_inter_status_args,
            &build_modal_rt_router(),
            Some(&state_store),
        )
        .await
        .expect("stateless Modal inter-command status");
        let inter_st_env: OutcomeEnvelope<hourglass_core::SandboxStatus> =
            serde_json::from_str(&inter_st_out).unwrap();
        assert_eq!(inter_st_env.receipt.resources.vcpu_seconds, 0.0);
        assert!(
            inter_st_env.receipt.resources.gpu_seconds.unwrap() >= 0.07,
            "fresh CLI status must settle >=40ms of inter-command 2x H100 runtime, got {:?}",
            inter_st_env.receipt.resources.gpu_seconds
        );

        // Runtime also accrues while the previous status response is being persisted/processed.
        // Simulate that delay before preparing the next batch of polls.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let settled_before = state_store
            .get("sb_modal_cli_inter_01")
            .and_then(|rec| rec.gpu_runtime)
            .expect("persisted runtime after initial status")
            .settled_runtime_us;
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Concurrent stateless CLI `status` invocations reconcile via the per-sandbox lock.
        // Their receipts must partition the persisted cursor delta exactly, including runtime
        // since the previous settlement that predates this batch's preparation.
        let r1 = build_modal_rt_router();
        let r2 = build_modal_rt_router();
        let (par_st_1, par_st_2) = tokio::join!(
            run_sandbox_with_router(&modal_inter_status_args, &r1, Some(&state_store)),
            run_sandbox_with_router(&modal_inter_status_args, &r2, Some(&state_store)),
        );
        let par_env_1: OutcomeEnvelope<hourglass_core::SandboxStatus> =
            serde_json::from_str(&par_st_1.unwrap()).unwrap();
        let par_env_2: OutcomeEnvelope<hourglass_core::SandboxStatus> =
            serde_json::from_str(&par_st_2.unwrap()).unwrap();
        let par_sum = par_env_1.receipt.resources.gpu_seconds.unwrap()
            + par_env_2.receipt.resources.gpu_seconds.unwrap();
        let settled_after = state_store
            .get("sb_modal_cli_inter_01")
            .and_then(|rec| rec.gpu_runtime)
            .expect("persisted runtime after concurrent status")
            .settled_runtime_us;
        let expected_gpu_s = 2.0
            * settled_after
                .checked_sub(settled_before)
                .expect("settled runtime must not move backwards") as f64
            / 1_000_000.0;
        assert!(
            par_sum >= 0.15,
            "both idle intervals must be billed, got {par_sum}"
        );
        assert!(
            (par_sum - expected_gpu_s).abs() < 1e-9,
            "parallel stateless CLI status polls must partition 2x H100 runtime ({expected_gpu_s} GPU-s) without double-counting, got {par_sum}"
        );

        tokio::time::sleep(Duration::from_millis(25)).await;
        let Some(Commands::Sandbox(modal_inter_destroy_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "destroy",
            "sb_modal_cli_inter_01",
        ])
        .unwrap()
        .command
        else {
            panic!("expected destroy");
        };
        let inter_del_out = run_sandbox_with_router(
            &modal_inter_destroy_args,
            &build_modal_rt_router(),
            Some(&state_store),
        )
        .await
        .expect("stateless Modal inter-command destroy");
        let inter_del_env: OutcomeEnvelope<serde_json::Value> =
            serde_json::from_str(&inter_del_out).unwrap();
        assert!(
            inter_del_env.receipt.resources.gpu_seconds.unwrap() >= 0.04,
            "fresh CLI destroy must settle >=25ms of remaining inter-command 2x H100 runtime, got {:?}",
            inter_del_env.receipt.resources.gpu_seconds
        );

        // --- B. Daytona CLI `create` (2x H100) then fresh-process `exec` where GET omits `gpuType` ---
        let Some(Commands::Sandbox(dtn_create_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "create",
            "--provider",
            "daytona",
            "--image",
            "nvidia/cuda:12.6.0-base-ubuntu24.04",
            "--vcpu",
            "8",
            "--memory-mb",
            "32768",
            "--gpu",
            "H100:2",
        ])
        .unwrap()
        .command
        else {
            panic!("expected daytona create");
        };
        run_sandbox_with_router(&dtn_create_args, &build_fresh_router(), Some(&state_store))
            .await
            .expect("CLI create on Daytona");

        let Some(Commands::Sandbox(dtn_exec_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "exec",
            "dtn_cli_gpu",
            "--",
            "nvidia-smi",
        ])
        .unwrap()
        .command
        else {
            panic!("expected daytona exec");
        };
        let dtn_exec_out =
            run_sandbox_with_router(&dtn_exec_args, &build_fresh_router(), Some(&state_store))
                .await
                .expect("stateless Daytona GPU exec");
        let dtn_exec_env: OutcomeEnvelope<serde_json::Value> =
            serde_json::from_str(&dtn_exec_out).unwrap();
        assert_eq!(
            dtn_exec_env.receipt.resources.gpu_model.as_deref(),
            Some("H100"),
            "Daytona stateless exec must preserve seeded H100 SKU even when GET omits gpuType"
        );
        assert_eq!(dtn_exec_env.receipt.resources.gpu_count, Some(2));
        let expected_dtn_cost =
            catalog.providers["daytona"].estimate_cost_usd(&dtn_exec_env.receipt.resources);
        assert!(
            (dtn_exec_env.receipt.cost.catalog_estimated_cost_usd - expected_dtn_cost).abs()
                < 1e-12
        );

        // --- C. Partial zero-GPU `status` (`gpu: 0` without CPU/RAM) clears GPU in status receipt,
        //        persists `gpu: None` to `cli_sandboxes.json`, and prevents GPU charges on next `exec`;
        //        subsequent full `1 vCPU / 512 MiB` observation updates tier without default-equality confusion! ---
        let dtn_dyn_srv = MockServer::start().await;
        let dyn_tbx = format!("{}/tbx", dtn_dyn_srv.uri());
        let dyn_get_body = Arc::new(Mutex::new(serde_json::json!({
            "id": "dtn_cli_resize",
            "state": "started",
            "toolboxProxyUrl": dyn_tbx,
            "gpu": 0
        })));
        struct DynDtnGet(Arc<Mutex<serde_json::Value>>);
        impl wiremock::Respond for DynDtnGet {
            fn respond(&self, _req: &wiremock::Request) -> ResponseTemplate {
                ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
            }
        }
        Mock::given(method("POST"))
            .and(path("/api/sandbox"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "dtn_cli_resize",
                "state": "started",
                "toolboxProxyUrl": dyn_tbx,
                "gpu": 2,
                "gpuType": ["H100"]
            })))
            .mount(&dtn_dyn_srv)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/sandbox/dtn_cli_resize"))
            .respond_with(DynDtnGet(Arc::clone(&dyn_get_body)))
            .mount(&dtn_dyn_srv)
            .await;
        Mock::given(method("POST"))
            .and(path("/tbx/dtn_cli_resize/process/execute"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "exitCode": 0,
                "result": "resized-ok"
            })))
            .mount(&dtn_dyn_srv)
            .await;

        let build_dyn_router = || {
            let mut cfg = HourglassConfig::default();
            cfg.providers.daytona.enabled = true;
            cfg.providers.daytona.api_base_url = Some(format!("{}/api", dtn_dyn_srv.uri()));
            let env_map = BTreeMap::from([(
                "DAYTONA_API_KEY".to_string(),
                "daytona_test_key".to_string(),
            )]);
            let creds: Arc<dyn CredentialSource> =
                Arc::new(EnvConfigCredentialSource::with_env_map(cfg.clone(), env_map).unwrap());
            let daytona: Arc<dyn SandboxProvider> = Arc::new(DaytonaProvider::with_config(
                creds,
                cfg.providers.daytona,
                Some(catalog.clone()),
            ));
            let sink: Arc<dyn ReceiptSink> = Arc::new(LocalLedgerSink::open(&ledger_path).unwrap());
            SandboxRouter::builder()
                .providers(vec![daytona])
                .receipt_sink(sink)
                .pricing_catalog(catalog.clone())
                .default_strategy(RoutingStrategySpec::Explicit {
                    provider: "daytona".to_string(),
                })
                .build()
        };

        run_sandbox_with_router(&dtn_create_args, &build_dyn_router(), Some(&state_store))
            .await
            .expect("CLI create dtn_cli_resize");

        // 1) Partial `status` (`gpu: 0`, omitted CPU/RAM): settles the preceding `[create, status]`
        //    2x H100 interval once, clears `data.resources` and `cli_sandboxes.json` `gpu: None`,
        //    and subsequent `status` + `exec` emit `gpu_model: None`.
        let Some(Commands::Sandbox(dtn_status_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "status",
            "dtn_cli_resize",
        ])
        .unwrap()
        .command
        else {
            panic!("expected status");
        };
        let st_partial_out =
            run_sandbox_with_router(&dtn_status_args, &build_dyn_router(), Some(&state_store))
                .await
                .expect("partial zero-GPU status");
        let st_partial_env: OutcomeEnvelope<hourglass_core::SandboxStatus> =
            serde_json::from_str(&st_partial_out).unwrap();
        assert_eq!(st_partial_env.data.resources, None);
        assert_eq!(
            st_partial_env.receipt.resources.gpu_model.as_deref(),
            Some("H100")
        );
        assert!(st_partial_env.receipt.resources.gpu_seconds.unwrap() > 0.0);
        assert_eq!(
            state_store.get("dtn_cli_resize").unwrap().resources.gpu,
            None,
            "cli_sandboxes.json must persist authoritative zero-GPU observation"
        );

        let st_after_zero_out =
            run_sandbox_with_router(&dtn_status_args, &build_dyn_router(), Some(&state_store))
                .await
                .expect("second zero-GPU status");
        let st_after_zero_env: OutcomeEnvelope<hourglass_core::SandboxStatus> =
            serde_json::from_str(&st_after_zero_out).unwrap();
        assert_eq!(st_after_zero_env.receipt.resources.gpu_model, None);
        assert_eq!(st_after_zero_env.receipt.resources.gpu_count, None);
        assert_eq!(st_after_zero_env.receipt.resources.gpu_seconds, None);

        // 2) Next stateless `exec` does NOT resurrect H100 GPU charges!
        let Some(Commands::Sandbox(dtn_resize_exec_args)) = Cli::try_parse_from([
            "hourglass",
            "sandbox",
            "--format",
            "json",
            "exec",
            "dtn_cli_resize",
            "--",
            "echo",
            "ok",
        ])
        .unwrap()
        .command
        else {
            panic!("expected exec");
        };
        let after_zero_exec_out = run_sandbox_with_router(
            &dtn_resize_exec_args,
            &build_dyn_router(),
            Some(&state_store),
        )
        .await
        .expect("exec after zero-GPU status");
        let after_zero_exec_env: OutcomeEnvelope<serde_json::Value> =
            serde_json::from_str(&after_zero_exec_out).unwrap();
        assert_eq!(after_zero_exec_env.receipt.resources.gpu_model, None);
        assert_eq!(after_zero_exec_env.receipt.resources.gpu_count, None);
        assert_eq!(after_zero_exec_env.receipt.resources.gpu_seconds, None);

        // 3) Upstream authoritatively observes `1 vCPU / 512 MiB` (`cpu: 1.0, memory: 0.5`):
        //    status data, status receipt, and subsequent exec receipt must all report `1.0 / 512`!
        *dyn_get_body.lock().unwrap() = serde_json::json!({
            "id": "dtn_cli_resize",
            "state": "started",
            "toolboxProxyUrl": dyn_tbx,
            "cpu": 1.0,
            "memory": 0.5,
            "gpu": 0
        });
        let st_1_512_out =
            run_sandbox_with_router(&dtn_status_args, &build_dyn_router(), Some(&state_store))
                .await
                .expect("status observing 1 vCPU / 512 MiB");
        let st_1_512_env: OutcomeEnvelope<hourglass_core::SandboxStatus> =
            serde_json::from_str(&st_1_512_out).unwrap();
        assert_eq!(
            st_1_512_env.data.resources,
            Some(hourglass_core::ResourceSpec::new(1.0, 512))
        );
        assert_eq!(st_1_512_env.receipt.resources.vcpu, 1.0);
        assert_eq!(st_1_512_env.receipt.resources.memory_mb, 512);

        let exec_1_512_out = run_sandbox_with_router(
            &dtn_resize_exec_args,
            &build_dyn_router(),
            Some(&state_store),
        )
        .await
        .expect("exec after 1 vCPU / 512 MiB observation");
        let exec_1_512_env: OutcomeEnvelope<serde_json::Value> =
            serde_json::from_str(&exec_1_512_out).unwrap();
        assert_eq!(exec_1_512_env.receipt.resources.vcpu, 1.0);
        assert_eq!(exec_1_512_env.receipt.resources.memory_mb, 512);
        assert_eq!(exec_1_512_env.receipt.resources.gpu_count, None);
    }
}
