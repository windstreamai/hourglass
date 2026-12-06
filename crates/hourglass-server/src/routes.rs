//! Axum HTTP and unbuffered Server-Sent Events (SSE) router for `hourglass serve`.

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::{header, request::Parts, HeaderMap, StatusCode};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use futures::stream::StreamExt;
use hourglass_core::telemetry::ReceiptFilter;
use hourglass_core::{
    DiagnosticStep, ExecRequest, FailureCode, FileWriteRequest, RequestAuthContext,
    SandboxOperation, SecretEnvMap,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::auth::{require_v1_auth, GatewayAuthConfig};
use crate::error::ApiError;
use crate::openapi::openapi_json_string;
use crate::service::{
    CreateSandboxApiRequest, ExecSseFrame, GatewayService, HealthResponse, ProvidersListResponse,
    StatsResponse,
};

/// Shared Axum router state pairing [`GatewayService`] with [`GatewayAuthConfig`].
#[derive(Clone, Debug)]
pub struct GatewayRouterState {
    pub service: Arc<GatewayService>,
    pub auth: GatewayAuthConfig,
}

/// Builds the complete Axum [`Router`] serving `/health`, `/openapi.json`, and authenticated `/v1/*`.
pub fn build_router(service: Arc<GatewayService>, auth: GatewayAuthConfig) -> Router {
    let state = GatewayRouterState { service, auth };

    let v1_routes = Router::new()
        .route("/providers", get(list_providers_handler))
        .route("/sandboxes", post(create_sandbox_handler))
        .route(
            "/sandboxes/{id}",
            get(get_sandbox_status_handler).delete(destroy_sandbox_handler),
        )
        .route("/sandboxes/{id}/exec", post(exec_sandbox_handler))
        .route(
            "/sandboxes/{id}/files",
            get(read_sandbox_file_handler).put(write_sandbox_file_handler),
        )
        .route("/sandboxes/{id}/drain", post(drain_sandbox_handler))
        .route("/stats", get(query_stats_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_v1_auth,
        ));

    Router::new()
        .route("/health", get(health_handler))
        .route("/openapi.json", get(openapi_handler))
        .nest("/v1", v1_routes)
        .with_state(state)
}

async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse::default())
}

async fn openapi_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        openapi_json_string(),
    )
}

async fn list_providers_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
) -> Result<Json<ProvidersListResponse>, ApiError> {
    state
        .service
        .ensure_no_byok(&ctx, None, SandboxOperation::RouteGate)
        .await?;
    Ok(Json(state.service.list_providers()))
}

async fn create_sandbox_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
    ScrubbedJson(req): ScrubbedJson<CreateSandboxApiRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let envelope = state.service.create_sandbox(req, &ctx).await?;
    Ok((StatusCode::CREATED, Json(envelope)))
}

async fn get_sandbox_status_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .service
        .ensure_no_byok(&ctx, Some(&id), SandboxOperation::Status)
        .await?;
    let envelope = state
        .service
        .get_sandbox_status_with_auth(&id, &ctx)
        .await?;
    Ok(Json(envelope))
}

/// Wire request body for `POST /v1/sandboxes/{id}/exec` accepting either raw byte array `stdin`
/// or base64-encoded `stdin_b64`.
#[derive(Debug, Clone, Deserialize)]
pub struct ExecHttpRequest {
    pub argv: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: SecretEnvMap,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub stdin: Option<Vec<u8>>,
    #[serde(default)]
    pub stdin_b64: Option<String>,
}

impl ExecHttpRequest {
    fn into_core_request(self) -> Result<ExecRequest, ApiError> {
        let stdin = match (self.stdin, self.stdin_b64) {
            (Some(raw), _) => Some(raw),
            (None, Some(b64)) => {
                let decoded = BASE64_STANDARD.decode(b64.as_bytes()).map_err(|_| {
                    ApiError::bad_request(
                        "invalid base64 stdin payload",
                        FailureCode::InternalError,
                        DiagnosticStep::Exec,
                    )
                })?;
                Some(decoded)
            }
            (None, None) => None,
        };
        Ok(ExecRequest {
            argv: self.argv,
            cwd: self.cwd,
            env: self.env,
            timeout_ms: self.timeout_ms,
            stdin,
        })
    }
}

fn accepts_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            val.split(',')
                .map(|part| part.split(';').next().unwrap_or("").trim())
                .any(|mime| mime.eq_ignore_ascii_case("text/event-stream"))
        })
}

async fn exec_sandbox_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ScrubbedJson(wire_req): ScrubbedJson<ExecHttpRequest>,
) -> Result<Response, ApiError> {
    state
        .service
        .ensure_no_byok(&ctx, Some(&id), SandboxOperation::Exec)
        .await?;
    let req = wire_req.into_core_request()?;

    if accepts_event_stream(&headers) {
        let frame_stream = state
            .service
            .exec_sandbox_stream_with_auth(&id, req, &ctx)
            .await?;
        let sse_stream = frame_stream.map(|frame| -> Result<Event, Infallible> {
            let event = match frame {
                ExecSseFrame::Stdout(chunk) => Event::default()
                    .event("stdout")
                    .data(serde_json::to_string(&chunk).unwrap_or_default()),
                ExecSseFrame::Stderr(chunk) => Event::default()
                    .event("stderr")
                    .data(serde_json::to_string(&chunk).unwrap_or_default()),
                ExecSseFrame::Exit(exit) => Event::default()
                    .event("exit")
                    .data(serde_json::to_string(&exit).unwrap_or_default()),
                ExecSseFrame::Receipt(receipt) => Event::default()
                    .event("receipt")
                    .data(serde_json::to_string(&receipt).unwrap_or_default()),
                ExecSseFrame::Error(err_body) => Event::default()
                    .event("error")
                    .data(serde_json::to_string(&err_body).unwrap_or_default()),
            };
            Ok(event)
        });

        let sse = Sse::new(sse_stream).keep_alive(KeepAlive::default());
        return Ok(sse.into_response());
    }

    let envelope = state.service.exec_sandbox_with_auth(&id, req, &ctx).await?;
    Ok(Json(envelope).into_response())
}

/// Wire request body for `PUT /v1/sandboxes/{id}/files` accepting either `contents_b64` (base64)
/// or `contents` (`Vec<u8>`).
#[derive(Debug, Clone, Deserialize)]
pub struct FileWriteHttpRequest {
    pub path: String,
    #[serde(default)]
    pub contents_b64: Option<String>,
    #[serde(default)]
    pub contents: Option<Vec<u8>>,
}

impl FileWriteHttpRequest {
    fn into_core_request(self) -> Result<FileWriteRequest, ApiError> {
        let contents = match (self.contents_b64, self.contents) {
            (Some(b64), _) => BASE64_STANDARD.decode(b64.as_bytes()).map_err(|_| {
                ApiError::bad_request(
                    "invalid base64 file contents",
                    FailureCode::FileIoError,
                    DiagnosticStep::FileIo,
                )
            })?,
            (None, Some(raw)) => raw,
            (None, None) => {
                return Err(ApiError::bad_request(
                    "missing file contents (provide contents_b64 or contents)",
                    FailureCode::FileIoError,
                    DiagnosticStep::FileIo,
                ));
            }
        };

        Ok(FileWriteRequest {
            path: self.path,
            contents,
        })
    }
}

async fn write_sandbox_file_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Path(id): Path<String>,
    ScrubbedJson(wire_req): ScrubbedJson<FileWriteHttpRequest>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .service
        .ensure_no_byok(&ctx, Some(&id), SandboxOperation::WriteFile)
        .await?;
    let req = wire_req.into_core_request()?;
    let envelope = state
        .service
        .write_sandbox_file_with_auth(&id, req, &ctx)
        .await?;
    Ok(Json(envelope))
}

#[derive(Debug, Clone, Deserialize)]
struct FileReadQuery {
    path: String,
}

async fn read_sandbox_file_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Path(id): Path<String>,
    ScrubbedQuery(query): ScrubbedQuery<FileReadQuery>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .service
        .ensure_no_byok(&ctx, Some(&id), SandboxOperation::ReadFile)
        .await?;
    let envelope = state
        .service
        .read_sandbox_file_with_auth(&id, &query.path, &ctx)
        .await?;
    Ok(Json(envelope))
}

async fn drain_sandbox_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .service
        .ensure_no_byok(&ctx, Some(&id), SandboxOperation::Drain)
        .await?;
    let envelope = state.service.drain_sandbox_with_auth(&id, &ctx).await?;
    Ok(Json(envelope))
}

async fn destroy_sandbox_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .service
        .ensure_no_byok(&ctx, Some(&id), SandboxOperation::Destroy)
        .await?;
    let envelope = state.service.destroy_sandbox_with_auth(&id, &ctx).await?;
    Ok(Json(envelope))
}

async fn query_stats_handler(
    State(state): State<GatewayRouterState>,
    Extension(ctx): Extension<RequestAuthContext>,
    ScrubbedQuery(filter): ScrubbedQuery<ReceiptFilter>,
) -> Result<Json<StatsResponse>, ApiError> {
    state
        .service
        .ensure_no_byok(&ctx, None, SandboxOperation::Status)
        .await?;
    let stats = state.service.query_stats_with_auth(&filter, &ctx)?;
    Ok(Json(stats))
}

/// JSON body extractor that converts deserialization rejections into bounded, secret-scrubbed
/// `400 Bad Request` [`ApiError`] responses without echoing input tokens.
struct ScrubbedJson<T>(T);

impl<S, T> FromRequest<S> for ScrubbedJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(val)) => Ok(Self(val)),
            Err(_rejection) => {
                let _: JsonRejection = _rejection;
                Err(ApiError::bad_request(
                    "invalid JSON request body",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ))
            }
        }
    }
}

/// Query-string extractor that converts query rejections into bounded, secret-scrubbed
/// `400 Bad Request` [`ApiError`] responses without echoing query values.
struct ScrubbedQuery<T>(T);

impl<S, T> FromRequestParts<S> for ScrubbedQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(val)) => Ok(Self(val)),
            Err(_rejection) => {
                let _: QueryRejection = _rejection;
                Err(ApiError::bad_request(
                    "invalid or missing query parameters",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ))
            }
        }
    }
}
