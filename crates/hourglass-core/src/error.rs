//! Closed failure taxonomy, bounded diagnostic steps, and scrubbed error types.
//!
//! `HourglassError` never stores or formats raw upstream HTTP response bodies or guest secrets.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::{Receipt, ReceiptOutcome, WorkloadMode};

/// Topology family for [`FailureCode`] reliability benchmarking across `Command` and `Worker` modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureFamily {
    Shared,
    Command,
    Worker,
}

/// Closed failure code taxonomy recorded on receipts and returned by surfaces.
///
/// Spans shared infrastructure failures, imperative `Command`-mode failures, and `Worker`-mode
/// lifecycle failures so reliability benchmarks cover both topologies uniformly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureCode {
    // Shared failure family
    #[serde(rename = "auth_failed")]
    AuthFailed,
    #[serde(rename = "quota_exceeded")]
    QuotaExceeded,
    #[serde(rename = "capability_unsatisfied")]
    CapabilityUnsatisfied,
    #[serde(rename = "image_pull_failed")]
    ImagePullFailed,
    #[serde(rename = "provision_timeout")]
    ProvisionTimeout,
    #[serde(rename = "oom_killed")]
    OomKilled,
    #[serde(rename = "network_blocked")]
    NetworkBlocked,
    #[serde(rename = "provider_5xx")]
    Provider5xx,
    #[serde(rename = "aborted")]
    Aborted,
    #[serde(rename = "internal_error")]
    InternalError,
    // Command-mode failure family
    #[serde(rename = "exec_timeout")]
    ExecTimeout,
    #[serde(rename = "file_io_error")]
    FileIoError,
    // Worker-mode failure family
    #[serde(rename = "worker_never_ready")]
    WorkerNeverReady,
    #[serde(rename = "drain_deadline_exceeded")]
    DrainDeadlineExceeded,
    #[serde(rename = "worker_entrypoint_failed")]
    WorkerEntrypointFailed,
}

impl FailureCode {
    /// Returns the [`FailureFamily`] (`Shared`, `Command`, or `Worker`) for this code.
    pub const fn family(&self) -> FailureFamily {
        match self {
            Self::AuthFailed
            | Self::QuotaExceeded
            | Self::CapabilityUnsatisfied
            | Self::ImagePullFailed
            | Self::ProvisionTimeout
            | Self::OomKilled
            | Self::NetworkBlocked
            | Self::Provider5xx
            | Self::Aborted
            | Self::InternalError => FailureFamily::Shared,
            Self::ExecTimeout | Self::FileIoError => FailureFamily::Command,
            Self::WorkerNeverReady | Self::DrainDeadlineExceeded | Self::WorkerEntrypointFailed => {
                FailureFamily::Worker
            }
        }
    }

    /// Returns `true` if `FallbackChain` may advance to the next eligible provider on this failure.
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::QuotaExceeded | Self::ProvisionTimeout | Self::Provider5xx
        )
    }

    /// Canonical snake_case identifier matching the serialized representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AuthFailed => "auth_failed",
            Self::QuotaExceeded => "quota_exceeded",
            Self::CapabilityUnsatisfied => "capability_unsatisfied",
            Self::ImagePullFailed => "image_pull_failed",
            Self::ProvisionTimeout => "provision_timeout",
            Self::OomKilled => "oom_killed",
            Self::NetworkBlocked => "network_blocked",
            Self::Provider5xx => "provider_5xx",
            Self::Aborted => "aborted",
            Self::InternalError => "internal_error",
            Self::ExecTimeout => "exec_timeout",
            Self::FileIoError => "file_io_error",
            Self::WorkerNeverReady => "worker_never_ready",
            Self::DrainDeadlineExceeded => "drain_deadline_exceeded",
            Self::WorkerEntrypointFailed => "worker_entrypoint_failed",
        }
    }
}

impl std::fmt::Display for FailureCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded lifecycle stage where a failure occurred.
///
/// Represented as a closed enum so raw upstream payloads can never be injected into diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStep {
    Config,
    Auth,
    CapabilityGate,
    RouteSelect,
    Provision,
    WorkerBoot,
    Exec,
    FileIo,
    Status,
    Drain,
    Teardown,
    Telemetry,
}

impl DiagnosticStep {
    /// Canonical snake_case identifier for the diagnostic step.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Auth => "auth",
            Self::CapabilityGate => "capability_gate",
            Self::RouteSelect => "route_select",
            Self::Provision => "provision",
            Self::WorkerBoot => "worker_boot",
            Self::Exec => "exec",
            Self::FileIo => "file_io",
            Self::Status => "status",
            Self::Drain => "drain",
            Self::Teardown => "teardown",
            Self::Telemetry => "telemetry",
        }
    }
}

impl std::fmt::Display for DiagnosticStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded configuration and validation error categories that never echo raw file contents or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Error)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ConfigErrorKind {
    #[error("allow_byok = true is unsupported in v0.1.0; server-side credentials are required")]
    ByokUnsupportedInV0_1,
    #[error("missing required credential environment variable `{var_name}` for provider `{provider_id}`")]
    MissingEnvVar {
        provider_id: String,
        var_name: &'static str,
    },
    #[error("provider `{provider_id}` is disabled or not configured")]
    ProviderDisabled { provider_id: String },
    #[error("unknown provider `{provider_id}`")]
    UnknownProvider { provider_id: String },
    #[error("invalid TOML configuration syntax (line={line:?}, column={column:?})")]
    InvalidTomlSyntax {
        line: Option<usize>,
        column: Option<usize>,
    },
    #[error("unable to read configuration file from disk")]
    IoReadFailed,
    #[error("pricing_catalog_version must not be empty")]
    EmptyPricingCatalogVersion,
    #[error("pricing catalog must define at least one provider")]
    EmptyPricingCatalogProviders,
    #[error("invalid rate value in pricing catalog for provider `{provider_id}`")]
    InvalidCatalogRate { provider_id: String },
    #[error("invalid routing strategy configuration: {detail}")]
    InvalidStrategyConfig { detail: &'static str },
    #[error("invalid `{provider_id}` provider configuration: {detail}")]
    InvalidProviderConfig {
        provider_id: &'static str,
        detail: &'static str,
    },
    #[error("invalid sandbox file path")]
    InvalidSandboxPath,
    #[error("sandbox `{sandbox_id}` was not found on provider `{provider_id}`")]
    SandboxNotFound {
        provider_id: String,
        sandbox_id: String,
    },
    #[error("provider `{provider_id}` does not support `{mode:?}` workload mode")]
    UnsupportedWorkloadMode {
        provider_id: String,
        mode: WorkloadMode,
    },
    #[error("invalid receipt attribution identifier")]
    InvalidReceiptIdentifier,
    #[error("invalid receipt signing or verification key")]
    InvalidSigningKey,
    #[error("invalid or tampered receipt signature")]
    InvalidReceiptSignature,
}

/// Scrubbed error returned across all `hourglass-core` traits and operations.
///
/// By construction, `HourglassError` has no field capable of holding arbitrary upstream response
/// bodies or guest environment values, and can carry an optional scrubbed failure [`Receipt`]
/// so failed attempts still emit telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Error)]
#[error("hourglass error (code={code}, step={step}, provider={provider_id:?}, upstream_status={upstream_status:?})")]
pub struct HourglassError {
    pub code: FailureCode,
    pub step: DiagnosticStep,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_error: Option<ConfigErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_receipt: Option<Box<Receipt>>,
}

impl HourglassError {
    /// Creates a bounded provider error without storing any upstream response body.
    pub fn provider(
        provider_id: impl Into<String>,
        code: FailureCode,
        step: DiagnosticStep,
    ) -> Self {
        Self {
            code,
            step,
            provider_id: Some(provider_id.into()),
            upstream_status: None,
            config_error: None,
            failure_receipt: None,
        }
    }

    /// Maps an upstream HTTP status code to a bounded [`FailureCode`] while discarding the raw body.
    pub fn from_upstream_status(
        provider_id: impl Into<String>,
        status: u16,
        step: DiagnosticStep,
    ) -> Self {
        let code = match status {
            401 | 403 => FailureCode::AuthFailed,
            429 => FailureCode::QuotaExceeded,
            408 | 504 => match step {
                DiagnosticStep::Exec => FailureCode::ExecTimeout,
                DiagnosticStep::FileIo => FailureCode::FileIoError,
                DiagnosticStep::WorkerBoot => FailureCode::WorkerNeverReady,
                DiagnosticStep::Drain => FailureCode::DrainDeadlineExceeded,
                _ => FailureCode::ProvisionTimeout,
            },
            500..=599 => FailureCode::Provider5xx,
            _ => match step {
                DiagnosticStep::FileIo => FailureCode::FileIoError,
                DiagnosticStep::WorkerBoot => FailureCode::WorkerEntrypointFailed,
                _ => FailureCode::InternalError,
            },
        };
        Self {
            code,
            step,
            provider_id: Some(provider_id.into()),
            upstream_status: Some(status),
            config_error: None,
            failure_receipt: None,
        }
    }

    /// Creates a capability-gate or strategy-selection error.
    pub fn routing(code: FailureCode, step: DiagnosticStep) -> Self {
        Self {
            code,
            step,
            provider_id: None,
            upstream_status: None,
            config_error: None,
            failure_receipt: None,
        }
    }

    /// Creates a configuration or credential-boundary error.
    pub fn config(kind: ConfigErrorKind) -> Self {
        let (code, step) = match &kind {
            ConfigErrorKind::ByokUnsupportedInV0_1 | ConfigErrorKind::MissingEnvVar { .. } => {
                (FailureCode::AuthFailed, DiagnosticStep::Auth)
            }
            ConfigErrorKind::ProviderDisabled { .. }
            | ConfigErrorKind::UnsupportedWorkloadMode { .. } => (
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            ),
            ConfigErrorKind::UnknownProvider { .. }
            | ConfigErrorKind::InvalidStrategyConfig { .. } => (
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::RouteSelect,
            ),
            ConfigErrorKind::InvalidSandboxPath => {
                (FailureCode::FileIoError, DiagnosticStep::FileIo)
            }
            ConfigErrorKind::SandboxNotFound { .. } => {
                (FailureCode::Aborted, DiagnosticStep::Status)
            }
            ConfigErrorKind::InvalidReceiptIdentifier => {
                (FailureCode::InternalError, DiagnosticStep::Auth)
            }
            ConfigErrorKind::InvalidSigningKey => {
                (FailureCode::InternalError, DiagnosticStep::Config)
            }
            ConfigErrorKind::InvalidReceiptSignature => {
                (FailureCode::AuthFailed, DiagnosticStep::Telemetry)
            }
            _ => (FailureCode::InternalError, DiagnosticStep::Config),
        };
        Self {
            code,
            step,
            provider_id: None,
            upstream_status: None,
            config_error: Some(kind),
            failure_receipt: None,
        }
    }

    /// Creates a bounded telemetry sink error.
    pub fn telemetry(code: FailureCode) -> Self {
        Self {
            code,
            step: DiagnosticStep::Telemetry,
            provider_id: None,
            upstream_status: None,
            config_error: None,
            failure_receipt: None,
        }
    }

    /// Attaches a scrubbed failure [`Receipt`] so routers and surfaces can emit receipts on failed attempts.
    pub fn with_receipt(mut self, receipt: Receipt) -> Self {
        self.failure_receipt = Some(Box::new(receipt));
        self
    }

    /// Closed failure code for this error.
    pub const fn failure_code(&self) -> FailureCode {
        self.code
    }

    /// Bounded diagnostic step where this error originated.
    pub const fn diagnostic_step(&self) -> DiagnosticStep {
        self.step
    }

    /// Returns `true` if `FallbackChain` should fail over to the next candidate provider.
    pub const fn is_retryable(&self) -> bool {
        self.code.is_retryable()
    }

    /// Borrows the attached failure [`Receipt`], if one was captured for this attempt.
    pub fn receipt(&self) -> Option<&Receipt> {
        self.failure_receipt.as_deref()
    }

    /// Consumes the error and extracts its attached failure [`Receipt`], if present.
    pub fn into_receipt(self) -> Option<Receipt> {
        self.failure_receipt.map(|b| *b)
    }

    /// Converts this error into a bounded [`ReceiptOutcome`].
    pub const fn to_receipt_outcome(&self) -> ReceiptOutcome {
        ReceiptOutcome::failure(self.code, self.step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_code_serialization_matches_spec_enum_verbatim() {
        let cases = [
            (
                FailureCode::AuthFailed,
                "\"auth_failed\"",
                false,
                FailureFamily::Shared,
            ),
            (
                FailureCode::QuotaExceeded,
                "\"quota_exceeded\"",
                true,
                FailureFamily::Shared,
            ),
            (
                FailureCode::CapabilityUnsatisfied,
                "\"capability_unsatisfied\"",
                false,
                FailureFamily::Shared,
            ),
            (
                FailureCode::ImagePullFailed,
                "\"image_pull_failed\"",
                false,
                FailureFamily::Shared,
            ),
            (
                FailureCode::ProvisionTimeout,
                "\"provision_timeout\"",
                true,
                FailureFamily::Shared,
            ),
            (
                FailureCode::OomKilled,
                "\"oom_killed\"",
                false,
                FailureFamily::Shared,
            ),
            (
                FailureCode::NetworkBlocked,
                "\"network_blocked\"",
                false,
                FailureFamily::Shared,
            ),
            (
                FailureCode::Provider5xx,
                "\"provider_5xx\"",
                true,
                FailureFamily::Shared,
            ),
            (
                FailureCode::Aborted,
                "\"aborted\"",
                false,
                FailureFamily::Shared,
            ),
            (
                FailureCode::InternalError,
                "\"internal_error\"",
                false,
                FailureFamily::Shared,
            ),
            (
                FailureCode::ExecTimeout,
                "\"exec_timeout\"",
                false,
                FailureFamily::Command,
            ),
            (
                FailureCode::FileIoError,
                "\"file_io_error\"",
                false,
                FailureFamily::Command,
            ),
            (
                FailureCode::WorkerNeverReady,
                "\"worker_never_ready\"",
                false,
                FailureFamily::Worker,
            ),
            (
                FailureCode::DrainDeadlineExceeded,
                "\"drain_deadline_exceeded\"",
                false,
                FailureFamily::Worker,
            ),
            (
                FailureCode::WorkerEntrypointFailed,
                "\"worker_entrypoint_failed\"",
                false,
                FailureFamily::Worker,
            ),
        ];

        for (variant, expected_json, expected_retryable, expected_family) in cases {
            assert_eq!(serde_json::to_string(&variant).unwrap(), expected_json);
            assert_eq!(variant.is_retryable(), expected_retryable);
            assert_eq!(variant.family(), expected_family);
        }
    }

    #[test]
    fn upstream_status_mapping_discards_body_and_sets_expected_code() {
        let e401 = HourglassError::from_upstream_status("e2b", 401, DiagnosticStep::Auth);
        assert_eq!(e401.failure_code(), FailureCode::AuthFailed);
        assert!(!e401.is_retryable());

        let e429 = HourglassError::from_upstream_status("fly", 429, DiagnosticStep::Provision);
        assert_eq!(e429.failure_code(), FailureCode::QuotaExceeded);
        assert!(e429.is_retryable());

        let e503 =
            HourglassError::from_upstream_status("cloudflare", 503, DiagnosticStep::Provision);
        assert_eq!(e503.failure_code(), FailureCode::Provider5xx);
        assert!(e503.is_retryable());
    }
}
