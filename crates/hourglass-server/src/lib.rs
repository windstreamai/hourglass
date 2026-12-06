//! HTTP/SSE gateway (`hourglass serve`), shared [`GatewayService`], and OpenAPI 3.1 surface.

pub mod auth;
pub mod error;
pub mod openapi;
pub mod routes;
pub mod service;

use std::sync::Arc;

pub use hourglass_core;
use hourglass_core::{FailureCode, HourglassConfig, HourglassError, PricingCatalog};
use tokio::net::TcpListener;

pub use auth::{
    constant_time_verify_digest, extract_request_auth_context,
    extract_request_auth_context_checked, GatewayAuthConfig, GATEWAY_API_KEY_ENV,
    HEADER_HOURGLASS_CORRELATION_ID, HEADER_HOURGLASS_PROVIDER_KEY, HEADER_HOURGLASS_SUBJECT,
    HEADER_PROVIDER_API_KEY,
};
pub use error::{scrubbed_message_for_error, status_code_for_error, ApiError, ApiErrorResponse};
pub use openapi::{build_openapi_document, openapi_json_string};
pub use routes::{build_router, GatewayRouterState};
pub use service::{
    CreateSandboxApiRequest, DestroyAck, ExecSseFrame, ExecStreamChunkPayload,
    ExecStreamExitPayload, FileReadApiResponse, FileWriteAck, GatewayService, HealthResponse,
    ProviderInfo, ProvidersListResponse, StatsResponse, StreamingExecBackend,
};

/// Returns the crate version advertised by the `hourglass` HTTP gateway.
pub const fn server_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Starts the `hourglass` Axum HTTP/SSE gateway bound to `config.server.bind`.
///
/// Resolves gateway Bearer authentication from `HOURGLASS_API_KEY` and provider control-plane
/// credentials via [`hourglass_core::EnvConfigCredentialSource`].
pub async fn serve(config: HourglassConfig, catalog: PricingCatalog) -> Result<(), HourglassError> {
    let auth = GatewayAuthConfig::from_env();
    serve_with_auth(config, catalog, auth).await
}

/// Starts the `hourglass` HTTP/SSE gateway with an explicit [`GatewayAuthConfig`].
pub async fn serve_with_auth(
    config: HourglassConfig,
    catalog: PricingCatalog,
    auth: GatewayAuthConfig,
) -> Result<(), HourglassError> {
    let bind_addr = config.server.bind.clone();
    let service = Arc::new(GatewayService::from_config(config, catalog)?);
    let listener = TcpListener::bind(&bind_addr).await.map_err(|_| {
        HourglassError::routing(
            FailureCode::InternalError,
            hourglass_core::DiagnosticStep::Config,
        )
    })?;
    serve_listener(listener, service, auth).await
}

/// Serves `service` over an already-bound [`TcpListener`] (ideal for ephemeral `:0` integration tests).
pub async fn serve_listener(
    listener: TcpListener,
    service: Arc<GatewayService>,
    auth: GatewayAuthConfig,
) -> Result<(), HourglassError> {
    let router = build_router(service, auth);
    axum::serve(listener, router).await.map_err(|_| {
        HourglassError::routing(
            FailureCode::InternalError,
            hourglass_core::DiagnosticStep::Config,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_version_is_non_empty() {
        assert_eq!(server_version(), "0.5.0");
    }
}
