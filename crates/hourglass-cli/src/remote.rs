//! Vendor-neutral remote HTTP gateway client (`--gateway-url` / `HOURGLASS_GATEWAY_URL`) and
//! offline Ed25519 receipt verification (`hourglass verify-receipt`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use clap::Args;
use hourglass_core::telemetry::is_safe_receipt_identifier;
use hourglass_core::{
    verify_receipt_json, BillingModel, CapabilityRequirements, ConfigErrorKind, DiagnosticStep,
    EgressPolicy, ExecOutput, FailureCode, FileReadResponse, HourglassError, OutcomeEnvelope,
    PricingCatalog, ProviderRateCard, ResourceSpec, RoutingStrategySpec, SandboxHandle,
    SandboxOperation, SandboxStatus, WorkloadMode,
};
use hourglass_server::{
    ApiErrorResponse, DestroyAck, FileReadApiResponse, FileWriteAck, ProvidersListResponse,
    GATEWAY_API_KEY_ENV, HEADER_HOURGLASS_CORRELATION_ID, HEADER_HOURGLASS_SUBJECT,
};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, Method, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::commands::{
    build_create_sandbox_request_from_args, parse_cli_secret_env_pairs, ProvidersCommandArgs,
    SandboxCommandArgs, SandboxSubcommand,
};
use crate::commands::{CliDestroyAck, CliExecOutputData, CliFileReadData, CliFileWriteAck};
use crate::format::{
    format_outcome_envelope, format_providers_report, ProviderRosterEntry, ProvidersReportJson,
};

/// Primary authorizing environment variable for Wind Stream Execution Gateway (`WINDSTREAM_API_KEY`).
///
/// Evaluated first: when present, automatically activates remote gateway routing against
/// [`DEFAULT_WINDSTREAM_AI_GATEWAY_URL`] (or the paired `https://ai*.windstream.ai/v1` /
/// `${WIND_HOST}/api/execution/v1` endpoint for [`WINDSTREAM_HOST_ENV`]) unless an explicit
/// `--gateway-url` / `HOURGLASS_GATEWAY_URL` overrides the target.
pub const WINDSTREAM_API_KEY_ENV: &str = "WINDSTREAM_API_KEY";

/// Optional Wind Stream organization selector (`WINDSTREAM_ORGANIZATION_ID`), evaluated before
/// [`GATEWAY_ORGANIZATION_ID_ENV`].
pub const WINDSTREAM_ORGANIZATION_ID_ENV: &str = "WINDSTREAM_ORGANIZATION_ID";

/// Optional Wind Stream deployment host override (`WIND_HOST`), e.g. `https://app.windstream.ai`.
pub const WINDSTREAM_HOST_ENV: &str = "WIND_HOST";

/// Default Wind Stream control-plane host used when [`WINDSTREAM_HOST_ENV`] is unset.
pub const DEFAULT_WINDSTREAM_HOST: &str = "https://app.windstream.ai";

/// Default unified Wind Stream AI & Execution Gateway base URL used when [`WINDSTREAM_API_KEY_ENV`]
/// is set against production (`https://app.windstream.ai`).
pub const DEFAULT_WINDSTREAM_AI_GATEWAY_URL: &str = "https://ai.windstream.ai/v1";

/// Fallback Wind Stream Execution Gateway route path appended to custom/unpaired [`WINDSTREAM_HOST_ENV`] origins.
pub const DEFAULT_WINDSTREAM_GATEWAY_PATH: &str = "/api/execution/v1";

/// Maps a Wind Stream control-plane host (`WIND_HOST`) to its paired Execution Gateway base URL.
///
/// Standard Wind Stream hosts (`app`, `staging`, `dev`) route directly to their unified
/// `https://ai*.windstream.ai/v1` front door; custom or loopback `WIND_HOST` overrides fall back
/// to `${ws_host}/api/execution/v1`.
pub fn default_windstream_gateway_url(ws_host: &str) -> String {
    let trimmed = ws_host.trim().trim_end_matches('/');
    if let Ok(parsed) = Url::parse(trimmed) {
        if parsed.scheme() == "https" && parsed.port().is_none() {
            match parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref() {
                Some("app.windstream.ai") => return DEFAULT_WINDSTREAM_AI_GATEWAY_URL.to_string(),
                Some("staging.windstream.ai") => {
                    return "https://ai-staging.windstream.ai/v1".to_string()
                }
                Some("dev.windstream.ai") => return "https://ai-dev.windstream.ai/v1".to_string(),
                _ => {}
            }
        }
    }
    format!("{trimmed}{DEFAULT_WINDSTREAM_GATEWAY_PATH}")
}

/// Environment variable configuring the remote Hourglass HTTP gateway base URL.
pub const GATEWAY_URL_ENV: &str = "HOURGLASS_GATEWAY_URL";

/// Environment variable configuring the optional `X-Hourglass-Subject` header for remote calls.
pub const GATEWAY_SUBJECT_ENV: &str = "HOURGLASS_SUBJECT";

/// Environment variable configuring the optional `X-Hourglass-Correlation-Id` header for remote calls.
pub const GATEWAY_CORRELATION_ID_ENV: &str = "HOURGLASS_CORRELATION_ID";

/// Environment variable configuring the optional `X-Organization-Id` header for multi-tenant gateways.
pub const GATEWAY_ORGANIZATION_ID_ENV: &str = "HOURGLASS_ORGANIZATION_ID";

/// Vendor-neutral multi-tenant organization header (`X-Organization-Id`).
pub const HEADER_ORGANIZATION_ID: &str = "x-organization-id";

/// Arguments for `hourglass verify-receipt <file> --public-key <pem-or-key-or-path>`.
#[derive(Debug, Clone, Args, PartialEq, Eq)]
pub struct VerifyReceiptCommandArgs {
    /// Path to a receipt JSON file (or `OutcomeEnvelope` JSON file), or `-` to read from stdin.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Ed25519 public key (SPKI PEM, 64-char hex, 32-byte base64/base64url, or path to a key file).
    #[arg(long, value_name = "KEY_OR_PATH", env = "HOURGLASS_RECEIPT_PUBLIC_KEY")]
    pub public_key: String,
}

/// JSON summary printed to stdout when `hourglass verify-receipt` succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct VerifyReceiptSummary {
    pub valid: bool,
    pub receipt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    pub provider: String,
    pub operation: SandboxOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    pub receipt_sha256: String,
    pub alg: String,
    pub key_id: String,
}

/// Executes `hourglass verify-receipt <file> --public-key <pem-or-key-or-path>`.
pub fn run_verify_receipt(args: &VerifyReceiptCommandArgs) -> Result<String, HourglassError> {
    let raw_input = if args.file == Path::new("-") {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?;
        buf
    } else {
        fs::read_to_string(&args.file)
            .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?
    };

    let public_key_material = resolve_public_key_material(&args.public_key)?;
    let target_json = extract_receipt_json_str(&raw_input)?;
    let receipt = verify_receipt_json(&target_json, &public_key_material)?;

    let sig = receipt
        .signature
        .as_ref()
        .ok_or_else(|| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))?;
    let sha = receipt
        .receipt_sha256
        .clone()
        .ok_or_else(|| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))?;

    let summary = VerifyReceiptSummary {
        valid: true,
        receipt_id: receipt.receipt_id,
        sandbox_id: receipt.sandbox_id,
        provider: receipt.provider,
        operation: receipt.operation,
        subject_id: receipt.subject_id,
        correlation_id: receipt.correlation_id,
        receipt_sha256: sha,
        alg: sig.alg.clone(),
        key_id: sig.kid.clone(),
    };

    serde_json::to_string_pretty(&summary)
        .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))
}

fn resolve_public_key_material(raw: &str) -> Result<String, HourglassError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HourglassError::config(ConfigErrorKind::InvalidSigningKey));
    }
    if !trimmed.contains("-----BEGIN") {
        let candidate_path = Path::new(trimmed);
        if candidate_path.is_file() {
            return fs::read_to_string(candidate_path)
                .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed));
        }
    }
    Ok(trimmed.to_string())
}

fn extract_receipt_json_str(raw: &str) -> Result<String, HourglassError> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))?;
    if let Some(obj) = val.as_object() {
        if !obj.contains_key("receipt_id") {
            if let Some(inner) = obj.get("receipt") {
                if inner.is_object() {
                    return serde_json::to_string(inner).map_err(|_| {
                        HourglassError::config(ConfigErrorKind::InvalidReceiptSignature)
                    });
                }
            }
        }
    }
    Ok(raw.to_string())
}

/// Configuration for remote HTTP gateway calls.
///
/// `api_key` is redacted in [`fmt::Debug`] and is strictly loaded from `HOURGLASS_API_KEY`.
#[derive(Clone)]
pub struct RemoteGatewayConfig {
    pub base_url: String,
    pub api_key: Option<String>,
    pub subject: Option<String>,
    pub correlation_id: Option<String>,
    pub organization_id: Option<String>,
}

impl fmt::Debug for RemoteGatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteGatewayConfig")
            .field("base_url", &self.base_url)
            .field("has_api_key", &self.api_key.is_some())
            .field("subject", &self.subject)
            .field("correlation_id", &self.correlation_id)
            .field("organization_id", &self.organization_id)
            .finish()
    }
}

impl RemoteGatewayConfig {
    /// Resolves remote HTTP gateway configuration from an explicit `--gateway-url` /
    /// `HOURGLASS_GATEWAY_URL` or automatically from `WINDSTREAM_API_KEY`.
    ///
    /// Evaluation order:
    /// 1. `WINDSTREAM_API_KEY` is evaluated first:
    ///    - When no explicit `gateway_url` is set, `WINDSTREAM_API_KEY` automatically routes
    ///      commands to [`default_windstream_gateway_url`] (`https://ai.windstream.ai/v1` by
    ///      default, `https://ai-staging.windstream.ai/v1` / `https://ai-dev.windstream.ai/v1`
    ///      for `staging`/`dev`, or `${WIND_HOST}/api/execution/v1` for custom hosts).
    ///    - When an explicit `gateway_url` is set on the Wind Stream origin (`WIND_HOST`,
    ///      `*.windstream.ai`, or loopback `localhost` / `127.0.0.1` / `[::1]`),
    ///      `WINDSTREAM_API_KEY` wins over `HOURGLASS_API_KEY`.
    ///    - When an explicit `gateway_url` points to a third-party / self-hosted origin,
    ///      `WINDSTREAM_API_KEY` is never sent off-origin (`HOURGLASS_API_KEY` is used instead).
    /// 2. `HOURGLASS_API_KEY` fallback for self-hosted `hourglass serve` daemons when
    ///    `--gateway-url` / `HOURGLASS_GATEWAY_URL` is provided.
    pub fn resolve_for_cli(explicit_gateway_url: Option<&str>) -> Option<Self> {
        Self::resolve_from_env_lookup(explicit_gateway_url, |name| std::env::var(name).ok())
    }

    /// Deterministic variant of [`Self::resolve_for_cli`] accepting a custom environment lookup.
    pub fn resolve_from_env_lookup<F>(
        explicit_gateway_url: Option<&str>,
        env_lookup: F,
    ) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let read_non_empty = |name: &str| {
            env_lookup(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let explicit = explicit_gateway_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| read_non_empty(GATEWAY_URL_ENV));

        if let Some(url) = explicit {
            return Some(Self::from_env_lookup(url, env_lookup));
        }

        let ws_key = read_non_empty(WINDSTREAM_API_KEY_ENV)?;
        let ws_host = read_non_empty(WINDSTREAM_HOST_ENV)
            .unwrap_or_else(|| DEFAULT_WINDSTREAM_HOST.to_string());
        let base_url = default_windstream_gateway_url(&ws_host);
        let organization_id = read_non_empty(WINDSTREAM_ORGANIZATION_ID_ENV)
            .or_else(|| read_non_empty(GATEWAY_ORGANIZATION_ID_ENV));
        Some(Self {
            base_url,
            api_key: Some(ws_key),
            subject: read_non_empty(GATEWAY_SUBJECT_ENV),
            correlation_id: read_non_empty(GATEWAY_CORRELATION_ID_ENV),
            organization_id,
        })
    }

    /// Builds a [`RemoteGatewayConfig`] from `gateway_url` and process environment variables,
    /// evaluating `WINDSTREAM_API_KEY` first on Wind Stream / loopback origins and falling back
    /// to `HOURGLASS_API_KEY`.
    pub fn from_env(gateway_url: impl Into<String>) -> Self {
        Self::from_env_lookup(gateway_url, |name| std::env::var(name).ok())
    }

    /// Deterministic variant accepting a custom environment lookup function.
    pub fn from_env_lookup<F>(gateway_url: impl Into<String>, env_lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let read_non_empty = |name: &str| {
            env_lookup(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let base_url = gateway_url.into();
        let ws_host = read_non_empty(WINDSTREAM_HOST_ENV)
            .unwrap_or_else(|| DEFAULT_WINDSTREAM_HOST.to_string());
        let allow_ws_key = is_windstream_or_loopback_target(&base_url, &ws_host);
        let api_key = if allow_ws_key {
            read_non_empty(WINDSTREAM_API_KEY_ENV).or_else(|| read_non_empty(GATEWAY_API_KEY_ENV))
        } else {
            read_non_empty(GATEWAY_API_KEY_ENV)
        };
        let organization_id = if allow_ws_key {
            read_non_empty(WINDSTREAM_ORGANIZATION_ID_ENV)
                .or_else(|| read_non_empty(GATEWAY_ORGANIZATION_ID_ENV))
        } else {
            read_non_empty(GATEWAY_ORGANIZATION_ID_ENV)
        };
        Self {
            base_url,
            api_key,
            subject: read_non_empty(GATEWAY_SUBJECT_ENV),
            correlation_id: read_non_empty(GATEWAY_CORRELATION_ID_ENV),
            organization_id,
        }
    }
}

fn is_windstream_or_loopback_target(gateway_url: &str, ws_host: &str) -> bool {
    let Ok(target) = Url::parse(gateway_url.trim()) else {
        return false;
    };
    if is_loopback_host(&target) {
        return true;
    }
    if let Ok(ws) = Url::parse(ws_host.trim()) {
        if target.origin() == ws.origin() {
            return true;
        }
    }
    target.scheme() == "https"
        && target.host_str().is_some_and(|h| {
            h.eq_ignore_ascii_case("windstream.ai")
                || h.to_ascii_lowercase().ends_with(".windstream.ai")
        })
}

/// Validates a remote gateway URL and enforces HTTPS (or loopback HTTP) whenever `has_api_key` is `true`.
pub fn validate_gateway_url(raw: &str, has_api_key: bool) -> Result<Url, HourglassError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|_| {
        HourglassError::routing(FailureCode::NetworkBlocked, DiagnosticStep::Config)
    })?;

    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(HourglassError::routing(
            FailureCode::NetworkBlocked,
            DiagnosticStep::Config,
        ));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(HourglassError::routing(
            FailureCode::NetworkBlocked,
            DiagnosticStep::Config,
        ));
    }

    if has_api_key && parsed.scheme() != "https" && !is_loopback_host(&parsed) {
        return Err(HourglassError::routing(
            FailureCode::AuthFailed,
            DiagnosticStep::Auth,
        ));
    }

    Ok(parsed)
}

fn is_loopback_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Normalizes a validated gateway base URL by trimming trailing slashes and any single trailing
/// `/v1` segment so both `https://host/api/execution` and `https://host/api/execution/v1` join
/// cleanly with `/v1/...` routes.
pub fn normalize_gateway_base_url(parsed: &Url) -> String {
    let trimmed = parsed.as_str().trim_end_matches('/');
    trimmed
        .strip_suffix("/v1")
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .to_string()
}

/// Vendor-neutral HTTP client targeting an `hourglass serve` gateway.
pub struct RemoteGatewayClient {
    base_url: String,
    client: Client,
    headers: HeaderMap,
}

impl fmt::Debug for RemoteGatewayClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteGatewayClient")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl RemoteGatewayClient {
    /// Constructs and validates a [`RemoteGatewayClient`] from [`RemoteGatewayConfig`].
    pub fn new(config: RemoteGatewayConfig) -> Result<Self, HourglassError> {
        let parsed = validate_gateway_url(&config.base_url, config.api_key.is_some())?;
        let base_url = normalize_gateway_base_url(&parsed);

        let mut headers = HeaderMap::new();
        if let Some(ref api_key) = config.api_key {
            let auth_val = HeaderValue::from_str(&format!("Bearer {api_key}")).map_err(|_| {
                HourglassError::routing(FailureCode::AuthFailed, DiagnosticStep::Auth)
            })?;
            headers.insert(AUTHORIZATION, auth_val);
        }
        if let Some(ref subject) = config.subject {
            if subject != subject.trim() || !is_safe_receipt_identifier(subject, true) {
                return Err(HourglassError::config(
                    ConfigErrorKind::InvalidReceiptIdentifier,
                ));
            }
            let val = HeaderValue::from_str(subject)
                .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptIdentifier))?;
            headers.insert(HEADER_HOURGLASS_SUBJECT, val);
        }
        if let Some(ref correlation_id) = config.correlation_id {
            if correlation_id != correlation_id.trim()
                || !is_safe_receipt_identifier(correlation_id, true)
            {
                return Err(HourglassError::config(
                    ConfigErrorKind::InvalidReceiptIdentifier,
                ));
            }
            let val = HeaderValue::from_str(correlation_id)
                .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptIdentifier))?;
            headers.insert(HEADER_HOURGLASS_CORRELATION_ID, val);
        }
        if let Some(ref organization_id) = config.organization_id {
            if organization_id != organization_id.trim()
                || !is_safe_receipt_identifier(organization_id, true)
            {
                return Err(HourglassError::config(
                    ConfigErrorKind::InvalidReceiptIdentifier,
                ));
            }
            let val = HeaderValue::from_str(organization_id)
                .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptIdentifier))?;
            headers.insert(HEADER_ORGANIZATION_ID, val);
        }

        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| {
                HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Config)
            })?;

        Ok(Self {
            base_url,
            client,
            headers,
        })
    }

    /// Returns the normalized base URL (without trailing `/v1` or `/`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn send_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        body: Option<&Req>,
        step: DiagnosticStep,
    ) -> Result<Resp, HourglassError> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .client
            .request(method, &url)
            .headers(self.headers.clone());
        if let Some(q) = query {
            req = req.query(q);
        }
        if let Some(payload) = body {
            req = req.header(CONTENT_TYPE, "application/json").json(payload);
        }

        let resp = req
            .send()
            .await
            .map_err(|_| HourglassError::routing(FailureCode::NetworkBlocked, step))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| HourglassError::routing(FailureCode::NetworkBlocked, step))?;

        if !status.is_success() {
            return Err(map_remote_error(status, &bytes, step));
        }

        serde_json::from_slice(&bytes)
            .map_err(|_| HourglassError::routing(FailureCode::InternalError, step))
    }

    /// Queries `GET /v1/providers` from the remote gateway.
    pub async fn list_providers(&self) -> Result<ProvidersListResponse, HourglassError> {
        self.send_json::<(), ProvidersListResponse>(
            Method::GET,
            "/v1/providers",
            None,
            None,
            DiagnosticStep::RouteSelect,
        )
        .await
    }

    /// Calls `POST /v1/sandboxes` on the remote gateway.
    pub async fn create_sandbox(
        &self,
        body: &RemoteCreateSandboxBody<'_>,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        self.send_json(
            Method::POST,
            "/v1/sandboxes",
            None,
            Some(body),
            DiagnosticStep::Provision,
        )
        .await
    }

    /// Calls `POST /v1/sandboxes/{id}/exec` on the remote gateway.
    pub async fn exec_sandbox(
        &self,
        sandbox_id: &str,
        body: &RemoteExecBody<'_>,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        validate_remote_sandbox_id(sandbox_id)?;
        let path = format!("/v1/sandboxes/{sandbox_id}/exec");
        self.send_json(Method::POST, &path, None, Some(body), DiagnosticStep::Exec)
            .await
    }

    /// Calls `PUT /v1/sandboxes/{id}/files` on the remote gateway.
    pub async fn write_sandbox_file(
        &self,
        sandbox_id: &str,
        file_path: &str,
        contents: &[u8],
    ) -> Result<OutcomeEnvelope<FileWriteAck>, HourglassError> {
        validate_remote_sandbox_id(sandbox_id)?;
        let path = format!("/v1/sandboxes/{sandbox_id}/files");
        let body = RemoteFileWriteBody {
            path: file_path,
            contents_b64: BASE64_STANDARD.encode(contents),
        };
        self.send_json(
            Method::PUT,
            &path,
            None,
            Some(&body),
            DiagnosticStep::FileIo,
        )
        .await
    }

    /// Calls `GET /v1/sandboxes/{id}/files?path=...` on the remote gateway.
    pub async fn read_sandbox_file(
        &self,
        sandbox_id: &str,
        file_path: &str,
    ) -> Result<OutcomeEnvelope<FileReadApiResponse>, HourglassError> {
        validate_remote_sandbox_id(sandbox_id)?;
        let path = format!("/v1/sandboxes/{sandbox_id}/files");
        self.send_json::<(), OutcomeEnvelope<FileReadApiResponse>>(
            Method::GET,
            &path,
            Some(&[("path", file_path)]),
            None,
            DiagnosticStep::FileIo,
        )
        .await
    }

    /// Calls `GET /v1/sandboxes/{id}` on the remote gateway.
    pub async fn get_sandbox_status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        validate_remote_sandbox_id(sandbox_id)?;
        let path = format!("/v1/sandboxes/{sandbox_id}");
        self.send_json::<(), OutcomeEnvelope<SandboxStatus>>(
            Method::GET,
            &path,
            None,
            None,
            DiagnosticStep::Status,
        )
        .await
    }

    /// Calls `POST /v1/sandboxes/{id}/drain` on the remote gateway.
    pub async fn drain_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        validate_remote_sandbox_id(sandbox_id)?;
        let path = format!("/v1/sandboxes/{sandbox_id}/drain");
        self.send_json::<(), OutcomeEnvelope<SandboxStatus>>(
            Method::POST,
            &path,
            None,
            None,
            DiagnosticStep::Drain,
        )
        .await
    }

    /// Calls `DELETE /v1/sandboxes/{id}` on the remote gateway.
    pub async fn destroy_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<DestroyAck>, HourglassError> {
        validate_remote_sandbox_id(sandbox_id)?;
        let path = format!("/v1/sandboxes/{sandbox_id}");
        self.send_json::<(), OutcomeEnvelope<DestroyAck>>(
            Method::DELETE,
            &path,
            None,
            None,
            DiagnosticStep::Teardown,
        )
        .await
    }
}

/// Wire payload for `POST /v1/sandboxes` that injects write-only guest `env` values without logging.
#[derive(Serialize)]
pub struct RemoteCreateSandboxBody<'a> {
    pub mode: WorkloadMode,
    pub image: &'a str,
    pub entrypoint: &'a [String],
    pub env: &'a BTreeMap<String, String>,
    pub egress: &'a EgressPolicy,
    pub resources: &'a ResourceSpec,
    pub ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drain_grace_secs: Option<u64>,
    pub capabilities: &'a CapabilityRequirements,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<&'a RoutingStrategySpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<&'a str>,
}

/// Wire payload for `POST /v1/sandboxes/{id}/exec` that injects write-only guest `env` values.
#[derive(Serialize)]
pub struct RemoteExecBody<'a> {
    pub argv: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<&'a str>,
    pub env: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Serialize)]
struct RemoteFileWriteBody<'a> {
    path: &'a str,
    contents_b64: String,
}

fn validate_remote_sandbox_id(sandbox_id: &str) -> Result<(), HourglassError> {
    if sandbox_id != sandbox_id.trim()
        || sandbox_id == "."
        || sandbox_id == ".."
        || !is_safe_receipt_identifier(sandbox_id, true)
    {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptIdentifier,
        ));
    }
    Ok(())
}

fn map_remote_error(
    status: StatusCode,
    body: &[u8],
    fallback_step: DiagnosticStep,
) -> HourglassError {
    if let Ok(api_err) = serde_json::from_slice::<ApiErrorResponse>(body) {
        let mut err = if status == StatusCode::NOT_FOUND {
            HourglassError::config(ConfigErrorKind::SandboxNotFound {
                provider_id: "gateway".to_string(),
                sandbox_id: "unknown".to_string(),
            })
        } else {
            HourglassError::routing(api_err.failure_code, api_err.diagnostic_step)
        };
        err.upstream_status = Some(status.as_u16());
        if let Some(rcpt) = api_err.receipt {
            err = err.with_receipt(rcpt);
        }
        return err;
    }

    if status == StatusCode::NOT_FOUND {
        let mut err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
            provider_id: "gateway".to_string(),
            sandbox_id: "unknown".to_string(),
        });
        err.upstream_status = Some(status.as_u16());
        return err;
    }

    HourglassError::from_upstream_status("gateway", status.as_u16(), fallback_step)
}

/// Executes `hourglass providers` against a remote Hourglass HTTP gateway.
pub async fn run_remote_providers(
    args: &ProvidersCommandArgs,
    config: RemoteGatewayConfig,
    catalog: &PricingCatalog,
) -> Result<String, HourglassError> {
    let client = RemoteGatewayClient::new(config)?;
    let resp = client.list_providers().await?;

    let entries: Vec<ProviderRosterEntry> = resp
        .providers
        .into_iter()
        .map(|info| {
            let rate_card = info
                .rate_card
                .or_else(|| catalog.providers.get(&info.provider_id).cloned())
                .unwrap_or(ProviderRateCard {
                    display_name: Some(info.provider_id.clone()),
                    billing_model: BillingModel::Local,
                    vcpu_per_second_usd: 0.0,
                    memory_gb_per_second_usd: 0.0,
                    disk_gb_per_second_usd: 0.0,
                    gpu_per_second_usd: 0.0,
                    gpu_rates: BTreeMap::new(),
                    base_invocation_usd: 0.0,
                });
            let display_name = rate_card
                .display_name
                .clone()
                .unwrap_or_else(|| info.provider_id.clone());
            let billing_model = rate_card.billing_model;
            ProviderRosterEntry {
                provider_id: info.provider_id,
                display_name,
                enabled: true,
                configured: true,
                capabilities: info.capabilities,
                billing_model,
                rate_card,
            }
        })
        .collect();

    let report = ProvidersReportJson {
        pricing_catalog_version: resp.pricing_catalog_version,
        providers: entries,
    };
    format_providers_report(&report, args.format)
}

/// Executes `hourglass sandbox <subcommand>` against a remote Hourglass HTTP gateway.
pub async fn run_remote_sandbox_command(
    args: &SandboxCommandArgs,
    config: RemoteGatewayConfig,
) -> Result<String, HourglassError> {
    let client = RemoteGatewayClient::new(config)?;

    match &args.action {
        SandboxSubcommand::Create(create_args) => {
            let mut req = build_create_sandbox_request_from_args(create_args)?;
            if let Some(ref provider) = create_args.provider {
                req.strategy = Some(RoutingStrategySpec::Explicit {
                    provider: provider.trim().to_string(),
                });
            }
            let body = RemoteCreateSandboxBody {
                mode: req.mode,
                image: &req.image,
                entrypoint: &req.entrypoint,
                env: req.env.expose_for_guest_injection(),
                egress: &req.egress,
                resources: &req.resources,
                ttl_secs: req.ttl_secs,
                drain_grace_secs: req.drain_grace_secs,
                capabilities: &req.capabilities,
                strategy: req.strategy.as_ref(),
                correlation_id: req.correlation_id.as_deref(),
            };
            let envelope = client.create_sandbox(&body).await?;
            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Exec(exec_args) => {
            let env = parse_cli_secret_env_pairs(&exec_args.env_vars)?;
            let body = RemoteExecBody {
                argv: &exec_args.argv,
                cwd: exec_args.cwd.as_deref(),
                env: env.expose_for_guest_injection(),
                timeout_ms: exec_args.timeout_ms,
            };
            let envelope = client.exec_sandbox(&exec_args.sandbox_id, &body).await?;
            let cli_env = envelope.map(CliExecOutputData::from);
            format_outcome_envelope(&cli_env, args.format)
        }
        SandboxSubcommand::WriteFile(write_args) => {
            let contents = match (&write_args.contents, &write_args.input) {
                (Some(text), None) => text.as_bytes().to_vec(),
                (None, Some(host_path)) => fs::read(host_path)
                    .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?,
                _ => {
                    return Err(HourglassError::routing(
                        FailureCode::FileIoError,
                        DiagnosticStep::Config,
                    ));
                }
            };
            let envelope = client
                .write_sandbox_file(&write_args.sandbox_id, &write_args.path, &contents)
                .await?;
            let cli_env = envelope.map(|ack| CliFileWriteAck {
                path: ack.path,
                bytes_written: ack.bytes_written,
            });
            format_outcome_envelope(&cli_env, args.format)
        }
        SandboxSubcommand::ReadFile(read_args) => {
            let envelope = client
                .read_sandbox_file(&read_args.sandbox_id, &read_args.path)
                .await?;
            let decoded = envelope.data.decode_contents().map_err(|_| {
                HourglassError::routing(FailureCode::FileIoError, DiagnosticStep::FileIo)
            })?;
            if let Some(host_out) = &read_args.output {
                if let Some(parent) = host_out.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)
                            .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?;
                    }
                }
                fs::write(host_out, &decoded)
                    .map_err(|_| HourglassError::config(ConfigErrorKind::IoReadFailed))?;
            }
            let cli_env = envelope.map(|resp| {
                CliFileReadData::from(FileReadResponse {
                    path: resp.path,
                    contents: decoded,
                })
            });
            format_outcome_envelope(&cli_env, args.format)
        }
        SandboxSubcommand::Status(target) => {
            let envelope = client.get_sandbox_status(&target.sandbox_id).await?;
            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Drain(target) => {
            let envelope = client.drain_sandbox(&target.sandbox_id).await?;
            format_outcome_envelope(&envelope, args.format)
        }
        SandboxSubcommand::Destroy(target) => {
            let envelope = client.destroy_sandbox(&target.sandbox_id).await?;
            let cli_env = envelope.map(|ack| CliDestroyAck {
                sandbox_id: ack.sandbox_id,
                destroyed: ack.destroyed,
            });
            format_outcome_envelope(&cli_env, args.format)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_url_validation_enforces_https_or_loopback_when_api_key_is_set() {
        // HTTPS always allowed with API key
        assert!(validate_gateway_url("https://sandbox.example.com", true).is_ok());
        // Loopback HTTP allowed with API key
        assert!(validate_gateway_url("http://127.0.0.1:8080", true).is_ok());
        assert!(validate_gateway_url("http://localhost:8080", true).is_ok());
        assert!(validate_gateway_url("http://[::1]:8080", true).is_ok());
        // Cleartext non-loopback HTTP MUST fail closed when API key is set!
        let err = validate_gateway_url("http://sandbox.example.com:8080", true)
            .expect_err("cleartext non-loopback HTTP must reject API key");
        assert_eq!(err.failure_code(), FailureCode::AuthFailed);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::Auth);
        // Cleartext non-loopback HTTP without API key is allowed
        assert!(validate_gateway_url("http://sandbox.example.com:8080", false).is_ok());
        // Embedded credentials, query, or non-HTTP schemes are rejected
        assert!(validate_gateway_url("https://user:pass@sandbox.example.com", true).is_err());
        assert!(validate_gateway_url("https://sandbox.example.com?foo=bar", true).is_err());
        assert!(validate_gateway_url("ftp://sandbox.example.com", false).is_err());

        // Trailing `/v1` normalization prevents `/v1/v1/...` duplication.
        for (input, expected) in [
            (
                "https://host.example/api/execution",
                "https://host.example/api/execution",
            ),
            (
                "https://host.example/api/execution/",
                "https://host.example/api/execution",
            ),
            (
                "https://host.example/api/execution/v1",
                "https://host.example/api/execution",
            ),
            (
                "https://host.example/api/execution/v1/",
                "https://host.example/api/execution",
            ),
            ("http://127.0.0.1:8080/v1", "http://127.0.0.1:8080"),
        ] {
            let parsed = validate_gateway_url(input, true).unwrap();
            assert_eq!(normalize_gateway_base_url(&parsed), expected);
        }
    }

    #[tokio::test]
    async fn remote_gateway_client_normalizes_v1_forwards_org_header_and_refuses_redirects() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock = MockServer::start().await;
        let redirect_target = MockServer::start().await;

        // 1. Trailing `/v1` on base URL resolves to `/api/execution/v1/providers` and sends `X-Organization-Id`.
        Mock::given(method("GET"))
            .and(path("/api/execution/v1/providers"))
            .and(header("authorization", "Bearer hg_secret_key"))
            .and(header("x-organization-id", "org_tenant_42"))
            .and(header("x-hourglass-subject", "usr_7"))
            .and(header("x-hourglass-correlation-id", "corr_7"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "pricing_catalog_version": "2026.12.3",
                "default_strategy": { "type": "explicit", "provider": "docker" },
                "providers": []
            })))
            .expect(1)
            .mount(&mock)
            .await;

        let client = RemoteGatewayClient::new(RemoteGatewayConfig {
            base_url: format!("{}/api/execution/v1", mock.uri()),
            api_key: Some("hg_secret_key".to_string()),
            subject: Some("usr_7".to_string()),
            correlation_id: Some("corr_7".to_string()),
            organization_id: Some("org_tenant_42".to_string()),
        })
        .expect("construct normalized client");
        assert_eq!(client.base_url(), format!("{}/api/execution", mock.uri()));
        let list = client.list_providers().await.expect("list providers");
        assert_eq!(list.pricing_catalog_version, "2026.12.3");

        // 2. Malformed `HOURGLASS_ORGANIZATION_ID` is rejected before sending any HTTP request.
        assert!(RemoteGatewayClient::new(RemoteGatewayConfig {
            base_url: mock.uri(),
            api_key: None,
            subject: None,
            correlation_id: None,
            organization_id: Some("https://evil.example/org".to_string()),
        })
        .is_err());

        // 3. HTTP 3xx redirects are NEVER followed so `Authorization: Bearer ...` cannot leak.
        Mock::given(method("GET"))
            .and(path("/v1/providers"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/stolen", redirect_target.uri())),
            )
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/stolen"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&redirect_target)
            .await;

        let redirect_client = RemoteGatewayClient::new(RemoteGatewayConfig {
            base_url: mock.uri(),
            api_key: Some("hg_secret_key".to_string()),
            subject: None,
            correlation_id: None,
            organization_id: None,
        })
        .unwrap();
        let err = redirect_client
            .list_providers()
            .await
            .expect_err("302 redirect must fail closed");
        assert_eq!(err.upstream_status, Some(302));
    }

    #[test]
    fn verify_receipt_command_validates_standalone_envelope_key_files_and_rejects_tampering() {
        let tmp = tempfile::TempDir::new().unwrap();
        let signer = hourglass_core::ReceiptSigner::generate_ephemeral("cli-verify-v1").unwrap();
        let pub_pem = signer.public_key_pem().unwrap();
        let pub_hex = signer.public_key_hex();
        let pub_pem_path = tmp.path().join("pub.pem");
        fs::write(&pub_pem_path, &pub_pem).unwrap();

        let mut rcpt = hourglass_core::Receipt::new(
            Some("sbx_verify_01".to_string()),
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            hourglass_core::ReceiptTimings {
                exec_ms: Some(42),
                ..hourglass_core::ReceiptTimings::default()
            },
            hourglass_core::ReceiptResources::default(),
            hourglass_core::ReceiptCost {
                billing_model: BillingModel::Local,
                pricing_catalog_version: hourglass_core::DEFAULT_PRICING_CATALOG_VERSION
                    .to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            hourglass_core::ReceiptOutcome::success(),
        );
        rcpt.subject_id = Some("tenant:demo".to_string());
        rcpt.correlation_id = Some("corr-verify-1".to_string());
        signer.sign_receipt(&mut rcpt).unwrap();

        // 1. Standalone receipt JSON verified with inline PEM, hex, and key file path.
        let rcpt_path = tmp.path().join("receipt.json");
        fs::write(&rcpt_path, serde_json::to_string_pretty(&rcpt).unwrap()).unwrap();
        for key_arg in [
            pub_pem.clone(),
            pub_hex.clone(),
            pub_pem_path.to_string_lossy().into_owned(),
        ] {
            let out = run_verify_receipt(&VerifyReceiptCommandArgs {
                file: rcpt_path.clone(),
                public_key: key_arg,
            })
            .expect("verify standalone receipt");
            let summary: VerifyReceiptSummary = serde_json::from_str(&out).unwrap();
            assert!(summary.valid);
            assert_eq!(summary.receipt_id, rcpt.receipt_id);
            assert_eq!(summary.subject_id.as_deref(), Some("tenant:demo"));
            assert_eq!(summary.correlation_id.as_deref(), Some("corr-verify-1"));
            assert_eq!(summary.key_id, "cli-verify-v1");
            assert_eq!(summary.alg, "Ed25519");
        }

        // 2. OutcomeEnvelope JSON is unwrapped and verified seamlessly.
        let env_path = tmp.path().join("envelope.json");
        let env = OutcomeEnvelope::new(
            CliDestroyAck {
                sandbox_id: "sbx_verify_01".to_string(),
                destroyed: true,
            },
            rcpt.clone(),
        );
        fs::write(&env_path, serde_json::to_string_pretty(&env).unwrap()).unwrap();
        let out_env = run_verify_receipt(&VerifyReceiptCommandArgs {
            file: env_path,
            public_key: pub_pem.clone(),
        })
        .expect("verify OutcomeEnvelope receipt");
        let summary_env: VerifyReceiptSummary = serde_json::from_str(&out_env).unwrap();
        assert!(summary_env.valid);

        // 3. Tampered receipt fails cleanly.
        let mut tampered = rcpt;
        tampered.provider = "fly".to_string();
        let tampered_path = tmp.path().join("tampered.json");
        fs::write(&tampered_path, serde_json::to_string(&tampered).unwrap()).unwrap();
        assert!(run_verify_receipt(&VerifyReceiptCommandArgs {
            file: tampered_path,
            public_key: pub_pem,
        })
        .is_err());
    }

    #[tokio::test]
    async fn remote_gateway_cli_executes_providers_and_full_sandbox_lifecycle_with_signed_receipts()
    {
        use std::sync::Arc;

        use hourglass_core::conformance::FakeSandboxProvider;
        use hourglass_core::telemetry::LocalLedgerSink;
        use hourglass_core::{HourglassConfig, SandboxProvider};
        use hourglass_server::{GatewayAuthConfig, GatewayService};
        use tokio::net::TcpListener;

        use crate::commands::{
            CliEgressMode, SandboxCreateArgs, SandboxExecArgs, SandboxReadFileArgs,
            SandboxTargetArgs, SandboxWriteFileArgs,
        };
        use crate::format::{CliWorkloadMode, EnvelopeOutputFormat, TableOutputFormat};

        let signer =
            Arc::new(hourglass_core::ReceiptSigner::generate_ephemeral("gw-cli-v1").unwrap());
        let pub_pem = signer.public_key_pem().unwrap();
        let api_key = "hg_remote_cli_test_bearer_key";

        let provider: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::new("docker"));
        let ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());
        let cfg = HourglassConfig::default();
        let catalog = PricingCatalog::builtin().unwrap();

        let service = Arc::new(
            GatewayService::with_ledger_providers_and_signer(
                cfg,
                catalog.clone(),
                vec![provider],
                ledger,
                signer,
            )
            .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let server_task = tokio::spawn(async move {
            let _ = hourglass_server::serve_listener(
                listener,
                service,
                GatewayAuthConfig::with_bearer_token(api_key),
            )
            .await;
        });

        let remote_cfg = RemoteGatewayConfig {
            base_url,
            api_key: Some(api_key.to_string()),
            subject: Some("cli:tenant:1".to_string()),
            correlation_id: Some("cli-corr-99".to_string()),
            organization_id: Some("org_acme_01".to_string()),
        };

        // 1. Remote `hourglass providers --format json`
        let providers_out = run_remote_providers(
            &ProvidersCommandArgs {
                format: TableOutputFormat::Json,
            },
            remote_cfg.clone(),
            &catalog,
        )
        .await
        .expect("remote providers");
        let providers_report: ProvidersReportJson = serde_json::from_str(&providers_out).unwrap();
        assert_eq!(providers_report.providers.len(), 1);
        assert_eq!(providers_report.providers[0].provider_id, "docker");

        // 2. Remote `sandbox create`
        let create_out = run_remote_sandbox_command(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Create(SandboxCreateArgs {
                    provider: Some("docker".to_string()),
                    mode: CliWorkloadMode::Command,
                    image: "alpine:3.20".to_string(),
                    entrypoint: Vec::new(),
                    env_vars: vec!["GUEST_TOKEN=secret_val_123".to_string()],
                    egress: CliEgressMode::None,
                    egress_allowlist: Vec::new(),
                    vcpu: 1.0,
                    memory_mb: 512,
                    ttl_secs: 300,
                    drain_grace_secs: None,
                    min_isolation: None,
                    os: None,
                    gpu: None,
                    min_vram_gb: None,
                }),
            },
            remote_cfg.clone(),
        )
        .await
        .expect("remote create");
        let created: OutcomeEnvelope<SandboxHandle> = serde_json::from_str(&create_out).unwrap();
        assert_eq!(created.receipt.subject_id.as_deref(), Some("cli:tenant:1"));
        assert_eq!(
            created.receipt.correlation_id.as_deref(),
            Some("cli-corr-99")
        );
        hourglass_core::verify_receipt_signature(&created.receipt, &pub_pem).unwrap();
        let sbx_id = created.data.sandbox_id;

        // 3. Remote `sandbox write-file` & `read-file`
        let write_out = run_remote_sandbox_command(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::WriteFile(SandboxWriteFileArgs {
                    sandbox_id: sbx_id.clone(),
                    provider: None,
                    path: "/workspace/hello.txt".to_string(),
                    contents: Some("hello remote".to_string()),
                    input: None,
                }),
            },
            remote_cfg.clone(),
        )
        .await
        .expect("remote write-file");
        let write_env: OutcomeEnvelope<CliFileWriteAck> = serde_json::from_str(&write_out).unwrap();
        assert_eq!(write_env.data.bytes_written, 12);
        hourglass_core::verify_receipt_signature(&write_env.receipt, &pub_pem).unwrap();

        let read_out = run_remote_sandbox_command(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::ReadFile(SandboxReadFileArgs {
                    sandbox_id: sbx_id.clone(),
                    provider: None,
                    path: "/workspace/hello.txt".to_string(),
                    output: None,
                }),
            },
            remote_cfg.clone(),
        )
        .await
        .expect("remote read-file");
        let read_env: OutcomeEnvelope<CliFileReadData> = serde_json::from_str(&read_out).unwrap();
        assert_eq!(read_env.data.contents_utf8.as_deref(), Some("hello remote"));
        hourglass_core::verify_receipt_signature(&read_env.receipt, &pub_pem).unwrap();

        // 4. Remote `sandbox exec`, `status`, `destroy`
        let exec_out = run_remote_sandbox_command(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Exec(SandboxExecArgs {
                    sandbox_id: sbx_id.clone(),
                    provider: None,
                    cwd: None,
                    env_vars: Vec::new(),
                    timeout_ms: None,
                    argv: vec!["echo".to_string(), "ok".to_string()],
                }),
            },
            remote_cfg.clone(),
        )
        .await
        .expect("remote exec");
        let exec_env: OutcomeEnvelope<CliExecOutputData> = serde_json::from_str(&exec_out).unwrap();
        assert_eq!(exec_env.data.exit_code, 0);
        hourglass_core::verify_receipt_signature(&exec_env.receipt, &pub_pem).unwrap();

        let status_out = run_remote_sandbox_command(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Status(SandboxTargetArgs {
                    sandbox_id: sbx_id.clone(),
                    provider: None,
                }),
            },
            remote_cfg.clone(),
        )
        .await
        .expect("remote status");
        let status_env: OutcomeEnvelope<SandboxStatus> = serde_json::from_str(&status_out).unwrap();
        hourglass_core::verify_receipt_signature(&status_env.receipt, &pub_pem).unwrap();

        let destroy_out = run_remote_sandbox_command(
            &SandboxCommandArgs {
                format: EnvelopeOutputFormat::Json,
                ledger: None,
                action: SandboxSubcommand::Destroy(SandboxTargetArgs {
                    sandbox_id: sbx_id,
                    provider: None,
                }),
            },
            remote_cfg,
        )
        .await
        .expect("remote destroy");
        let destroy_env: OutcomeEnvelope<CliDestroyAck> =
            serde_json::from_str(&destroy_out).unwrap();
        assert!(destroy_env.data.destroyed);
        hourglass_core::verify_receipt_signature(&destroy_env.receipt, &pub_pem).unwrap();

        server_task.abort();
    }

    #[test]
    fn validate_remote_sandbox_id_rejects_dot_segments_and_accepts_safe_ids() {
        assert!(validate_remote_sandbox_id(".").is_err());
        assert!(validate_remote_sandbox_id("..").is_err());
        assert!(validate_remote_sandbox_id("../escape").is_err());
        assert!(validate_remote_sandbox_id(" sbx_1").is_err());
        assert!(validate_remote_sandbox_id("sbx_1+gpu:0").is_ok());
    }

    #[test]
    fn windstream_api_key_is_evaluated_first_auto_activates_gateway_and_never_leaks_off_origin() {
        // 1. WINDSTREAM_API_KEY alone auto-activates unified Wind Stream AI & Execution Gateway
        let auto = RemoteGatewayConfig::resolve_from_env_lookup(None, |k| match k {
            "WINDSTREAM_API_KEY" => Some("ws_primary_123".to_string()),
            "WINDSTREAM_ORGANIZATION_ID" => Some("org_ws_1".to_string()),
            _ => None,
        })
        .expect("WINDSTREAM_API_KEY should auto-activate remote gateway");
        assert_eq!(auto.base_url, "https://ai.windstream.ai/v1");
        assert_eq!(
            normalize_gateway_base_url(&validate_gateway_url(&auto.base_url, true).unwrap()),
            "https://ai.windstream.ai"
        );
        assert_eq!(auto.api_key.as_deref(), Some("ws_primary_123"));
        assert_eq!(auto.organization_id.as_deref(), Some("org_ws_1"));

        // 1b. WIND_HOST maps staging/dev to paired ai-*.windstream.ai/v1 and custom hosts to /api/execution/v1
        let staging = RemoteGatewayConfig::resolve_from_env_lookup(None, |k| match k {
            "WINDSTREAM_API_KEY" => Some("ws_primary_123".to_string()),
            "WIND_HOST" => Some("https://staging.windstream.ai/".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(staging.base_url, "https://ai-staging.windstream.ai/v1");

        let dev = RemoteGatewayConfig::resolve_from_env_lookup(None, |k| match k {
            "WINDSTREAM_API_KEY" => Some("ws_primary_123".to_string()),
            "WIND_HOST" => Some("https://dev.windstream.ai".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(dev.base_url, "https://ai-dev.windstream.ai/v1");

        let custom = RemoteGatewayConfig::resolve_from_env_lookup(None, |k| match k {
            "WINDSTREAM_API_KEY" => Some("ws_primary_123".to_string()),
            "WIND_HOST" => Some("https://custom.enterprise.example/".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            custom.base_url,
            "https://custom.enterprise.example/api/execution/v1"
        );

        // 2. WINDSTREAM_API_KEY wins over HOURGLASS_API_KEY on Wind Stream (ai.* and app.*) & loopback origins
        for target in [
            "https://ai.windstream.ai/v1",
            "https://app.windstream.ai/api/execution/v1",
        ] {
            let precedence =
                RemoteGatewayConfig::resolve_from_env_lookup(Some(target), |k| match k {
                    "WINDSTREAM_API_KEY" => Some("ws_primary_123".to_string()),
                    "HOURGLASS_API_KEY" => Some("hg_fallback_456".to_string()),
                    _ => None,
                })
                .unwrap();
            assert_eq!(precedence.api_key.as_deref(), Some("ws_primary_123"));
        }

        // 3. Off-origin self-hosted gateway never receives ambient WINDSTREAM_API_KEY
        let self_hosted = RemoteGatewayConfig::resolve_from_env_lookup(
            Some("https://sandbox.selfhosted.internal"),
            |k| match k {
                "WINDSTREAM_API_KEY" => Some("ws_primary_123".to_string()),
                "HOURGLASS_API_KEY" => Some("hg_daemon_secret".to_string()),
                _ => None,
            },
        )
        .unwrap();
        assert_eq!(self_hosted.api_key.as_deref(), Some("hg_daemon_secret"));

        let off_origin_no_hg = RemoteGatewayConfig::resolve_from_env_lookup(
            Some("https://sandbox.selfhosted.internal"),
            |k| match k {
                "WINDSTREAM_API_KEY" => Some("ws_primary_123".to_string()),
                _ => None,
            },
        )
        .unwrap();
        assert_eq!(off_origin_no_hg.api_key, None);

        // 4. Neither key nor URL -> None (standalone local mode)
        assert!(RemoteGatewayConfig::resolve_from_env_lookup(None, |_| None).is_none());
    }
}
