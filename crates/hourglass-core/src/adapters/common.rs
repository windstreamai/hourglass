//! Shared validation, `/workspace` path confinement, POSIX shell quoting, and scrubbed receipt
//! construction utilities for cloud sandbox provider adapters.

use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;

use crate::config::{PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::types::{
    BillingModel, Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptTimings,
    ResourceSpec, SandboxOperation, WorkloadMode,
};

/// Returns elapsed wall-clock milliseconds (clamped to `u64`).
pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Validates that a sandbox identifier is safe for URL path segments and state lookup.
pub(crate) fn is_valid_sandbox_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Validates `sandbox_id` or returns a scrubbed `SandboxNotFound` / `InternalError` error.
pub(crate) fn require_valid_sandbox_id(
    provider_id: &str,
    sandbox_id: &str,
    step: DiagnosticStep,
) -> Result<(), HourglassError> {
    if is_valid_sandbox_id(sandbox_id) {
        return Ok(());
    }
    let mut err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
        provider_id: provider_id.to_string(),
        sandbox_id: "<invalid>".to_string(),
    });
    err.provider_id = Some(provider_id.to_string());
    err.step = step;
    Err(err)
}

/// Normalizes a caller file path strictly within `/workspace/`, returning `(canonical_abs, relative)`.
///
/// Rejects empty paths, null bytes, trailing slashes, paths outside `/workspace/`, and any `..` segment.
pub(crate) fn normalize_workspace_path(
    raw_path: &str,
    provider_id: &str,
) -> Result<(String, String), HourglassError> {
    if raw_path.is_empty() || raw_path.contains('\0') || raw_path.ends_with('/') {
        let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
        err.provider_id = Some(provider_id.to_string());
        err.code = FailureCode::FileIoError;
        err.step = DiagnosticStep::FileIo;
        return Err(err);
    }

    let relative = if raw_path.starts_with('/') {
        raw_path.strip_prefix("/workspace/").ok_or_else(|| {
            let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
            err.provider_id = Some(provider_id.to_string());
            err.code = FailureCode::FileIoError;
            err.step = DiagnosticStep::FileIo;
            err
        })?
    } else {
        raw_path
    };

    let mut segments = Vec::new();
    for seg in relative.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
            err.provider_id = Some(provider_id.to_string());
            err.code = FailureCode::FileIoError;
            err.step = DiagnosticStep::FileIo;
            return Err(err);
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
        err.provider_id = Some(provider_id.to_string());
        err.code = FailureCode::FileIoError;
        err.step = DiagnosticStep::FileIo;
        return Err(err);
    }

    let joined_rel = segments.join("/");
    Ok((format!("/workspace/{joined_rel}"), joined_rel))
}

/// Percent-encodes each `/` segment of a normalized relative path for URL construction.
pub(crate) fn encode_rel_path_segments(rel_path: &str) -> String {
    rel_path
        .split('/')
        .map(percent_encode_component)
        .collect::<Vec<_>>()
        .join("/")
}

/// Percent-encodes an arbitrary string component (encoding `/`, `%`, spaces, etc.).
pub(crate) fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Validates imperative `exec` `argv` tokens (non-empty binary, no embedded NUL bytes).
pub(crate) fn validate_exec_argv(provider_id: &str, argv: &[String]) -> Result<(), HourglassError> {
    if argv.is_empty() || argv[0].is_empty() || argv.iter().any(|a| a.contains('\0')) {
        return Err(HourglassError::provider(
            provider_id,
            FailureCode::InternalError,
            DiagnosticStep::Exec,
        ));
    }
    Ok(())
}

/// Quotes a single POSIX shell argument safely using single-quote escaping.
pub(crate) fn shell_quote_posix(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
        })
    {
        return arg.to_string();
    }
    let escaped = arg.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

/// Formats an `argv` slice (and optional `cwd`) into a deterministic POSIX `/bin/sh -c` command string
/// for upstream providers whose process APIs accept a single shell string.
pub(crate) fn argv_to_posix_command(argv: &[String], cwd: Option<&str>) -> String {
    let cmd = if argv.len() == 3
        && (argv[0] == "/bin/sh" || argv[0] == "sh")
        && (argv[1] == "-c" || argv[1] == "-lc")
    {
        format!(
            "{} {} {}",
            shell_quote_posix(&argv[0]),
            shell_quote_posix(&argv[1]),
            shell_quote_posix(&argv[2])
        )
    } else {
        argv.iter()
            .map(|s| shell_quote_posix(s))
            .collect::<Vec<_>>()
            .join(" ")
    };

    match cwd.map(str::trim).filter(|c| !c.is_empty()) {
        Some(dir) => format!("cd {} && {}", shell_quote_posix(dir), cmd),
        None => cmd,
    }
}

/// Builds a POSIX-portable binary-safe file write command inside `/workspace` using base64 decoding.
pub(crate) fn build_base64_write_command(
    canonical_workspace_path: &str,
    contents: &[u8],
) -> String {
    let parent = canonical_workspace_path
        .rsplit_once('/')
        .map(|(dir, _)| if dir.is_empty() { "/workspace" } else { dir })
        .unwrap_or("/workspace");
    let quoted_parent = shell_quote_posix(parent);
    let encoded = BASE64_STANDARD.encode(contents);
    format!(
        "(mkdir -p {quoted_parent} 2>/dev/null || (sudo -n mkdir -p {quoted_parent} && sudo -n chmod 777 /workspace {quoted_parent})) && printf '%s' {} | (base64 -d 2>/dev/null || base64 -D) > {}",
        shell_quote_posix(&encoded),
        shell_quote_posix(canonical_workspace_path),
    )
}

/// Builds a POSIX-portable binary-safe file read command emitting standard base64 on stdout.
pub(crate) fn build_base64_read_command(canonical_workspace_path: &str) -> String {
    format!(
        "test -f {} && base64 < {} | tr -d '\\r\\n'",
        shell_quote_posix(canonical_workspace_path),
        shell_quote_posix(canonical_workspace_path),
    )
}

/// Builds a scrubbed [`Receipt`] using either the embedded [`PricingCatalog`] or a fallback billing model.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_provider_receipt(
    provider_id: &str,
    fallback_billing: BillingModel,
    catalog: Option<&PricingCatalog>,
    sandbox_id: Option<String>,
    mode: WorkloadMode,
    operation: SandboxOperation,
    cold_start: bool,
    resources_spec: &ResourceSpec,
    metered_duration_ms: u64,
    timings: ReceiptTimings,
    outcome: ReceiptOutcome,
) -> Receipt {
    build_provider_receipt_with_peak_memory(
        provider_id,
        fallback_billing,
        catalog,
        sandbox_id,
        mode,
        operation,
        cold_start,
        resources_spec,
        metered_duration_ms,
        None,
        timings,
        outcome,
    )
}

/// Variant of [`build_provider_receipt`] attaching an optional observed `peak_memory_mb` high-water mark.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_provider_receipt_with_peak_memory(
    provider_id: &str,
    fallback_billing: BillingModel,
    catalog: Option<&PricingCatalog>,
    sandbox_id: Option<String>,
    mode: WorkloadMode,
    operation: SandboxOperation,
    cold_start: bool,
    resources_spec: &ResourceSpec,
    metered_duration_ms: u64,
    peak_memory_mb: Option<u64>,
    timings: ReceiptTimings,
    outcome: ReceiptOutcome,
) -> Receipt {
    let safe_id = sandbox_id.filter(|id| is_valid_sandbox_id(id));
    let resources =
        ReceiptResources::from_spec_and_duration_ms(resources_spec, metered_duration_ms)
            .with_peak_memory_mb(peak_memory_mb);
    let cost = catalog
        .and_then(|cat| cat.build_receipt_cost(provider_id, &resources, None).ok())
        .unwrap_or_else(|| ReceiptCost {
            billing_model: fallback_billing,
            pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        });

    Receipt::new(
        safe_id,
        provider_id,
        mode,
        operation,
        cold_start,
        timings,
        resources,
        cost,
        outcome,
    )
}

/// Maps a `reqwest::Error` to a scrubbed [`HourglassError`] without formatting URLs, headers, or payloads.
pub(crate) fn map_reqwest_transport_error(
    provider_id: &str,
    err: &reqwest::Error,
    step: DiagnosticStep,
) -> HourglassError {
    let code = if err.is_timeout() {
        match step {
            DiagnosticStep::Exec => FailureCode::ExecTimeout,
            DiagnosticStep::FileIo => FailureCode::FileIoError,
            DiagnosticStep::Drain => FailureCode::DrainDeadlineExceeded,
            _ => FailureCode::ProvisionTimeout,
        }
    } else if err.is_connect() {
        FailureCode::NetworkBlocked
    } else {
        match step {
            DiagnosticStep::FileIo => FailureCode::FileIoError,
            _ => FailureCode::InternalError,
        }
    };
    HourglassError::provider(provider_id, code, step)
}

/// Maps an upstream non-2xx HTTP status code to a scrubbed [`HourglassError`].
pub(crate) fn map_upstream_http_status(
    provider_id: &str,
    status_code: u16,
    sandbox_id: Option<&str>,
    step: DiagnosticStep,
) -> HourglassError {
    if status_code == 404
        && matches!(
            step,
            DiagnosticStep::Status | DiagnosticStep::Drain | DiagnosticStep::Teardown
        )
    {
        let safe_id = sandbox_id
            .filter(|id| is_valid_sandbox_id(id))
            .unwrap_or("<unknown>")
            .to_string();
        let mut not_found = HourglassError::config(ConfigErrorKind::SandboxNotFound {
            provider_id: provider_id.to_string(),
            sandbox_id: safe_id,
        });
        not_found.provider_id = Some(provider_id.to_string());
        not_found.step = step;
        not_found.upstream_status = Some(404);
        return not_found;
    }

    if status_code == 404 && step == DiagnosticStep::FileIo {
        let mut err = HourglassError::provider(provider_id, FailureCode::FileIoError, step);
        err.upstream_status = Some(404);
        return err;
    }

    HourglassError::from_upstream_status(provider_id, status_code, step)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::{
        blaxel::BlaxelProvider, boat::BoatProvider, daytona::DaytonaProvider, modal::ModalProvider,
        namespace::NamespaceProvider, smolmachines::SmolMachinesProvider,
        tensorlake::TensorlakeProvider,
    };
    use crate::config::HourglassConfig;
    use crate::router::filter_eligible_providers;
    use crate::traits::{CredentialSource, EnvConfigCredentialSource, SandboxProvider};
    use crate::types::{
        CapabilityRequirements, CreateSandboxRequest, EgressPolicy, IsolationTier, OsEnvironment,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[test]
    fn workspace_path_confinement_and_posix_quoting_invariants_hold() {
        assert_eq!(
            normalize_workspace_path("/workspace/sub/a.bin", "modal").unwrap(),
            ("/workspace/sub/a.bin".to_string(), "sub/a.bin".to_string())
        );
        assert_eq!(
            normalize_workspace_path("sub/./b.txt", "daytona").unwrap(),
            ("/workspace/sub/b.txt".to_string(), "sub/b.txt".to_string())
        );
        for bad in [
            "",
            "/",
            "/workspace/",
            "/etc/passwd",
            "../etc/passwd",
            "/workspace/../etc/passwd",
            "/workspace/a\0b",
        ] {
            let err = normalize_workspace_path(bad, "boat").unwrap_err();
            assert_eq!(err.failure_code(), FailureCode::FileIoError);
        }

        assert!(is_valid_sandbox_id("sb-01_test:ok.1"));
        assert!(!is_valid_sandbox_id(".."));
        assert!(!is_valid_sandbox_id("sb/../../bad"));

        let quoted = argv_to_posix_command(
            &[
                "/bin/sh".into(),
                "-c".into(),
                "printf 'hi' && echo $HOME".into(),
            ],
            Some("/workspace/dir with space"),
        );
        assert!(quoted.starts_with("cd '/workspace/dir with space' && /bin/sh -c "));
        let expected_b64 = BASE64_STANDARD.encode([0u8, 255, 104, 103]);
        let write_cmd = build_base64_write_command("/workspace/sub/f.bin", &[0, 255, 104, 103]);
        assert!(write_cmd.contains(&expected_b64));
        assert!(build_base64_read_command("/workspace/sub/f.bin").contains("tr -d"));
    }

    #[test]
    fn capability_gate_routes_across_all_v0_2_providers_by_os_isolation_and_egress() {
        let creds: Arc<dyn CredentialSource> = Arc::new(
            EnvConfigCredentialSource::with_env_map(HourglassConfig::default(), BTreeMap::new())
                .unwrap(),
        );
        let modal = ModalProvider::new(Arc::clone(&creds));
        let daytona = DaytonaProvider::new(Arc::clone(&creds));
        let blaxel = BlaxelProvider::new(Arc::clone(&creds));
        let tensorlake = TensorlakeProvider::new(Arc::clone(&creds));
        let boat = BoatProvider::new(Arc::clone(&creds));
        let namespace = NamespaceProvider::new(Arc::clone(&creds));
        let smolmachines = SmolMachinesProvider::new(Arc::clone(&creds));

        let all: [&dyn SandboxProvider; 7] = [
            &modal,
            &daytona,
            &blaxel,
            &tensorlake,
            &boat,
            &namespace,
            &smolmachines,
        ];

        // 1. macOS requirement selects exclusively Namespace Cloud (`OsEnvironment::Macos`).
        let mut macos_req = CreateSandboxRequest::command("macos-sequoia-xcode:latest");
        macos_req.egress = EgressPolicy::Full;
        macos_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Macos),
            ..CapabilityRequirements::default()
        };
        let macos_eligible = filter_eligible_providers(&all, &macos_req);
        assert_eq!(macos_eligible.len(), 1);
        assert_eq!(macos_eligible[0].provider_id(), "namespace");

        // 2. Domain allowlist egress on Linux selects Tensorlake and Smol Machines (`EgressCapability::Allowlist`).
        let mut allowlist_req = CreateSandboxRequest::command("ubuntu:24.04");
        allowlist_req.egress = EgressPolicy::Allowlist(vec!["api.openai.com".to_string()]);
        allowlist_req.capabilities.os_environment = Some(OsEnvironment::Linux);
        let allowlist_ids: Vec<&str> = filter_eligible_providers(&all, &allowlist_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(allowlist_ids, vec!["tensorlake", "smolmachines"]);

        // 3. Secret-substituting egress proxy + MicroVm + snapshot pause selects Smol Machines.
        let mut secret_proxy_req = CreateSandboxRequest::command("alpine:3.20");
        secret_proxy_req.egress = EgressPolicy::Allowlist(vec!["api.anthropic.com".to_string()]);
        secret_proxy_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Linux),
            min_isolation_tier: Some(IsolationTier::MicroVm),
            require_secret_proxy: true,
            require_snapshot_pause: true,
            ..CapabilityRequirements::default()
        };
        let secret_proxy_ids: Vec<&str> = filter_eligible_providers(&all, &secret_proxy_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(secret_proxy_ids, vec!["smolmachines"]);

        // 4. Linux + GVisor floor includes Modal + microVM Linux providers (Blaxel, Tensorlake, Boat, Smol Machines) and excludes Container Daytona + macOS Namespace.
        let mut gvisor_req = CreateSandboxRequest::command("alpine:3.20");
        gvisor_req.egress = EgressPolicy::Full;
        gvisor_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Linux),
            min_isolation_tier: Some(IsolationTier::GVisor),
            ..CapabilityRequirements::default()
        };
        let gvisor_ids: Vec<&str> = filter_eligible_providers(&all, &gvisor_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(
            gvisor_ids,
            vec!["modal", "blaxel", "tensorlake", "boat", "smolmachines"]
        );
    }
}
