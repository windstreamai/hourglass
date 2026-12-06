//! Scrubbed HTTP error responses mapping `HourglassError` to bounded JSON payloads and status codes.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use hourglass_core::{
    telemetry::scrub_and_validate_receipt, ConfigErrorKind, DiagnosticStep, FailureCode,
    HourglassError, Receipt,
};
use serde::{Deserialize, Serialize};

/// Scrubbed JSON error body returned across all HTTP error responses and SSE `error` events.
///
/// Contains strictly closed enum codes, a static bounded message, and an optional scrubbed
/// [`Receipt`] — never raw upstream error bodies, request payloads, or credentials.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub error: String,
    pub failure_code: FailureCode,
    pub diagnostic_step: DiagnosticStep,
    pub receipt: Option<Receipt>,
}

impl ApiErrorResponse {
    /// Builds a scrubbed [`ApiErrorResponse`] from an [`HourglassError`].
    pub fn from_hourglass_error(err: &HourglassError) -> Self {
        let scrubbed_receipt = err
            .receipt()
            .and_then(|rcpt| scrub_and_validate_receipt(rcpt).ok());
        Self {
            error: scrubbed_message_for_error(err).to_string(),
            failure_code: err.failure_code(),
            diagnostic_step: err.diagnostic_step(),
            receipt: scrubbed_receipt,
        }
    }

    /// Builds a bounded bad-request error without reflecting any caller input.
    pub fn bad_request(message: &'static str, code: FailureCode, step: DiagnosticStep) -> Self {
        Self {
            error: message.to_string(),
            failure_code: code,
            diagnostic_step: step,
            receipt: None,
        }
    }
}

/// Maps an [`HourglassError`] to its canonical HTTP [`StatusCode`].
pub fn status_code_for_error(err: &HourglassError) -> StatusCode {
    if matches!(
        err.config_error,
        Some(ConfigErrorKind::SandboxNotFound { .. })
    ) || err.upstream_status == Some(404)
    {
        return StatusCode::NOT_FOUND;
    }

    if matches!(
        err.config_error,
        Some(ConfigErrorKind::InvalidSandboxPath | ConfigErrorKind::InvalidReceiptIdentifier)
    ) {
        return StatusCode::BAD_REQUEST;
    }

    match err.failure_code() {
        FailureCode::AuthFailed => StatusCode::UNAUTHORIZED,
        FailureCode::QuotaExceeded => StatusCode::TOO_MANY_REQUESTS,
        FailureCode::CapabilityUnsatisfied
        | FailureCode::ImagePullFailed
        | FailureCode::WorkerEntrypointFailed => StatusCode::UNPROCESSABLE_ENTITY,
        FailureCode::ProvisionTimeout
        | FailureCode::ExecTimeout
        | FailureCode::WorkerNeverReady
        | FailureCode::DrainDeadlineExceeded => StatusCode::GATEWAY_TIMEOUT,
        FailureCode::Provider5xx | FailureCode::NetworkBlocked | FailureCode::OomKilled => {
            StatusCode::BAD_GATEWAY
        }
        FailureCode::FileIoError => StatusCode::BAD_REQUEST,
        FailureCode::Aborted => StatusCode::CONFLICT,
        FailureCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Returns a static, secret-free human-readable description derived solely from closed enum variants.
pub const fn scrubbed_message_for_error(err: &HourglassError) -> &'static str {
    if let Some(cfg_err) = &err.config_error {
        return match cfg_err {
            ConfigErrorKind::ByokUnsupportedInV0_1 => {
                "per-request BYOK credentials are unsupported in v0.1.0"
            }
            ConfigErrorKind::MissingEnvVar { .. } => {
                "server-side provider credential is not configured"
            }
            ConfigErrorKind::ProviderDisabled { .. } => "requested sandbox provider is disabled",
            ConfigErrorKind::UnknownProvider { .. } => "unknown sandbox provider",
            ConfigErrorKind::InvalidStrategyConfig { .. } => {
                "invalid routing strategy configuration"
            }
            ConfigErrorKind::InvalidSandboxPath => "invalid sandbox workspace path",
            ConfigErrorKind::SandboxNotFound { .. } => "sandbox not found",
            ConfigErrorKind::UnsupportedWorkloadMode { .. } => {
                "provider does not support requested workload mode"
            }
            ConfigErrorKind::InvalidReceiptIdentifier => {
                "invalid subject_id or correlation_id identifier"
            }
            ConfigErrorKind::InvalidReceiptSignature => "invalid receipt signature",
            ConfigErrorKind::InvalidTomlSyntax { .. }
            | ConfigErrorKind::IoReadFailed
            | ConfigErrorKind::EmptyPricingCatalogVersion
            | ConfigErrorKind::EmptyPricingCatalogProviders
            | ConfigErrorKind::InvalidCatalogRate { .. }
            | ConfigErrorKind::InvalidProviderConfig { .. }
            | ConfigErrorKind::InvalidSigningKey => "invalid server configuration",
        };
    }

    match err.failure_code() {
        FailureCode::AuthFailed => "authentication failed",
        FailureCode::QuotaExceeded => "provider quota or rate limit exceeded",
        FailureCode::CapabilityUnsatisfied => {
            "no eligible sandbox provider satisfies requested capabilities"
        }
        FailureCode::ImagePullFailed => "sandbox image or template could not be pulled",
        FailureCode::ProvisionTimeout => "sandbox provisioning timed out",
        FailureCode::ExecTimeout => "sandbox command execution timed out",
        FailureCode::OomKilled => "sandbox process terminated due to out-of-memory limit",
        FailureCode::NetworkBlocked => "sandbox network or upstream connection blocked",
        FailureCode::Provider5xx => "upstream sandbox provider returned a server error",
        FailureCode::Aborted => "sandbox operation aborted",
        FailureCode::FileIoError => "sandbox file I/O operation failed",
        FailureCode::WorkerNeverReady => "worker sandbox failed to become ready before deadline",
        FailureCode::DrainDeadlineExceeded => "worker sandbox drain exceeded grace deadline",
        FailureCode::WorkerEntrypointFailed => "worker sandbox entrypoint failed",
        FailureCode::InternalError => "internal sandbox gateway error",
    }
}

/// Axum-compatible error wrapper pairing an HTTP [`StatusCode`] with a scrubbed [`ApiErrorResponse`].
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub body: Box<ApiErrorResponse>,
}

impl ApiError {
    /// Creates an [`ApiError`] with an explicit HTTP status and bounded static message.
    pub fn bad_request(message: &'static str, code: FailureCode, step: DiagnosticStep) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            body: Box::new(ApiErrorResponse::bad_request(message, code, step)),
        }
    }
}

impl From<HourglassError> for ApiError {
    fn from(err: HourglassError) -> Self {
        Self {
            status: status_code_for_error(&err),
            body: Box::new(ApiErrorResponse::from_hourglass_error(&err)),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(*self.body)).into_response()
    }
}
