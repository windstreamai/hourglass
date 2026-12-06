//! Constant-time Bearer authentication and BYOK passthrough detection for `/v1/*` routes.

use std::fmt;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap};
use axum::middleware::Next;
use axum::response::Response;
use hourglass_core::telemetry::is_safe_receipt_identifier;
use hourglass_core::{DiagnosticStep, FailureCode, RequestAuthContext};
use subtle::ConstantTimeEq;

use crate::error::ApiError;
use crate::routes::GatewayRouterState;

/// Environment variable configuring the optional HTTP gateway Bearer token.
pub const GATEWAY_API_KEY_ENV: &str = "HOURGLASS_API_KEY";

/// Primary header name used by clients attempting per-request BYOK credential passthrough.
pub const HEADER_HOURGLASS_PROVIDER_KEY: &str = "x-hourglass-provider-key";

/// Alternate header name used by clients attempting per-request BYOK credential passthrough.
pub const HEADER_PROVIDER_API_KEY: &str = "x-provider-api-key";

/// Optional scrubbed tenant/caller subject header (`X-Hourglass-Subject`).
pub const HEADER_HOURGLASS_SUBJECT: &str = "x-hourglass-subject";

/// Optional scrubbed request correlation header (`X-Hourglass-Correlation-Id`).
pub const HEADER_HOURGLASS_CORRELATION_ID: &str = "x-hourglass-correlation-id";

/// Gateway authentication configuration enforcing constant-time Bearer token verification.
///
/// Only the SHA-256 digest of the configured secret is retained in memory so neither timing
/// side channels (including secret length) nor `Debug` output can leak the token.
#[derive(Clone, Default)]
pub struct GatewayAuthConfig {
    expected_token_sha256: Option<[u8; 32]>,
}

impl fmt::Debug for GatewayAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayAuthConfig")
            .field(
                "requires_bearer_auth",
                &self.expected_token_sha256.is_some(),
            )
            .finish()
    }
}

impl GatewayAuthConfig {
    /// Creates an unauthenticated gateway configuration (used when `HOURGLASS_API_KEY` is unset).
    pub const fn unauthenticated() -> Self {
        Self {
            expected_token_sha256: None,
        }
    }

    /// Creates a [`GatewayAuthConfig`] enforcing constant-time verification against `token`.
    ///
    /// Empty or whitespace-only strings fall back to unauthenticated mode.
    pub fn with_bearer_token(token: impl AsRef<str>) -> Self {
        let trimmed = token.as_ref().trim();
        if trimmed.is_empty() {
            Self::unauthenticated()
        } else {
            Self {
                expected_token_sha256: Some(sha256(trimmed.as_bytes())),
            }
        }
    }

    /// Reads [`GATEWAY_API_KEY_ENV`] (`HOURGLASS_API_KEY`) from the server process environment.
    pub fn from_env() -> Self {
        match std::env::var(GATEWAY_API_KEY_ENV) {
            Ok(val) => Self::with_bearer_token(val),
            Err(_) => Self::unauthenticated(),
        }
    }

    /// Returns `true` when incoming `/v1/*` requests must present `Authorization: Bearer <token>`.
    pub const fn requires_bearer_auth(&self) -> bool {
        self.expected_token_sha256.is_some()
    }

    /// Verifies an `Authorization` HTTP header value in constant time.
    pub fn verify_authorization_header(&self, raw_header: Option<&str>) -> bool {
        let Some(expected_digest) = &self.expected_token_sha256 else {
            return true;
        };

        let Some(candidate_token) = parse_bearer_token(raw_header) else {
            // Hash an empty slice to keep work uniform even on missing/malformed headers.
            let dummy = sha256(b"");
            let _ = expected_digest.ct_eq(&dummy);
            return false;
        };

        constant_time_verify_digest(expected_digest, candidate_token.as_bytes())
    }
}

fn parse_bearer_token(raw_header: Option<&str>) -> Option<&str> {
    let header_str = raw_header?.trim();
    if header_str.len() <= 7 {
        return None;
    }
    let (scheme, rest) = header_str.split_at(7);
    if !scheme.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// Hashes `candidate` with SHA-256 and compares the 32-byte digest in constant time via
/// [`subtle::ConstantTimeEq`], preventing both byte-prefix and secret-length timing leaks.
pub fn constant_time_verify_digest(expected_sha256: &[u8; 32], candidate: &[u8]) -> bool {
    let actual_sha256 = sha256(candidate);
    bool::from(expected_sha256.ct_eq(&actual_sha256))
}

fn extract_safe_optional_header(
    headers: &HeaderMap,
    header_name: &'static str,
    error_message: &'static str,
) -> Result<Option<String>, ApiError> {
    let mut values = headers.get_all(header_name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::bad_request(
            error_message,
            FailureCode::InternalError,
            DiagnosticStep::Auth,
        ));
    }
    let Ok(raw) = first.to_str() else {
        return Err(ApiError::bad_request(
            error_message,
            FailureCode::InternalError,
            DiagnosticStep::Auth,
        ));
    };
    if raw != raw.trim() || !is_safe_receipt_identifier(raw, true) {
        return Err(ApiError::bad_request(
            error_message,
            FailureCode::InternalError,
            DiagnosticStep::Auth,
        ));
    }
    Ok(Some(raw.to_string()))
}

/// Extracts validated `X-Hourglass-Subject`, `X-Hourglass-Correlation-Id`, and BYOK header flags
/// into [`RequestAuthContext`], rejecting malformed attribution headers with a scrubbed `400 Bad Request`.
pub fn extract_request_auth_context_checked(
    headers: &HeaderMap,
) -> Result<RequestAuthContext, ApiError> {
    let authenticated_subject = extract_safe_optional_header(
        headers,
        HEADER_HOURGLASS_SUBJECT,
        "invalid X-Hourglass-Subject header",
    )?;
    let correlation_id = extract_safe_optional_header(
        headers,
        HEADER_HOURGLASS_CORRELATION_ID,
        "invalid X-Hourglass-Correlation-Id header",
    )?;
    let has_byok_override = headers.contains_key(HEADER_HOURGLASS_PROVIDER_KEY)
        || headers.contains_key(HEADER_PROVIDER_API_KEY);
    Ok(RequestAuthContext {
        authenticated_subject,
        correlation_id,
        has_byok_override,
    })
}

/// Inspects request headers for BYOK override headers without ever reading or storing secret header values.
pub fn extract_request_auth_context(
    headers: &HeaderMap,
    authenticated_subject: Option<String>,
) -> RequestAuthContext {
    let has_byok_override = headers.contains_key(HEADER_HOURGLASS_PROVIDER_KEY)
        || headers.contains_key(HEADER_PROVIDER_API_KEY);
    let header_subject = extract_safe_optional_header(
        headers,
        HEADER_HOURGLASS_SUBJECT,
        "invalid X-Hourglass-Subject header",
    )
    .ok()
    .flatten();
    let correlation_id = extract_safe_optional_header(
        headers,
        HEADER_HOURGLASS_CORRELATION_ID,
        "invalid X-Hourglass-Correlation-Id header",
    )
    .ok()
    .flatten();
    RequestAuthContext {
        authenticated_subject: authenticated_subject.or(header_subject),
        correlation_id,
        has_byok_override,
    }
}

/// Axum middleware protecting all `/v1/*` routes with constant-time Bearer token verification
/// and populating [`RequestAuthContext`] (including validated attribution headers and BYOK
/// header detection) in request extensions.
pub async fn require_v1_auth(
    State(state): State<GatewayRouterState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let auth_header_ok = match request.headers().get(header::AUTHORIZATION) {
        Some(value) => match value.to_str() {
            Ok(raw) => state.auth.verify_authorization_header(Some(raw)),
            Err(_) => state.auth.verify_authorization_header(None),
        },
        None => state.auth.verify_authorization_header(None),
    };

    if !auth_header_ok {
        let err = state.service.record_gateway_auth_failure().await;
        return Err(ApiError::from(err));
    }

    let ctx = extract_request_auth_context_checked(request.headers())?;
    request.extensions_mut().insert(ctx);

    Ok(next.run(request).await)
}

/// Computes a FIPS 180-4 SHA-256 digest using `hourglass_core::signing::sha256_bytes` (`sha2` crate)
/// to normalize arbitrary-length tokens into fixed 32-byte digests prior to `subtle::ConstantTimeEq`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    hourglass_core::signing::sha256_bytes(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        let empty = sha256(b"");
        assert_eq!(
            empty,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );

        let abc = sha256(b"abc");
        assert_eq!(
            abc,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );

        // Two-block FIPS 180-4 test vector (56 bytes -> 2 compression blocks).
        let two_block = sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            two_block,
            [
                0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e,
                0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4,
                0x19, 0xdb, 0x06, 0xc1
            ]
        );
    }

    #[test]
    fn gateway_auth_config_verifies_bearer_and_redacts_debug() {
        let secret = "hg_gateway_secret_token_v1";
        let auth = GatewayAuthConfig::with_bearer_token(secret);
        assert!(auth.requires_bearer_auth());
        assert!(!format!("{auth:?}").contains(secret));

        assert!(auth.verify_authorization_header(Some(&format!("Bearer {secret}"))));
        assert!(auth.verify_authorization_header(Some(&format!("bearer {secret}"))));
        assert!(!auth.verify_authorization_header(None));
        assert!(!auth.verify_authorization_header(Some("")));
        assert!(!auth.verify_authorization_header(Some("Basic dXNlcjpwYXNz")));
        assert!(!auth.verify_authorization_header(Some("Bearer wrong")));
        assert!(!auth.verify_authorization_header(Some(&format!("Bearer {secret}_extra"))));
    }

    #[test]
    fn extract_request_auth_context_prefers_verified_subject_over_header() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HEADER_HOURGLASS_SUBJECT,
            "org:spoofed:user:mallory".parse().unwrap(),
        );
        headers.insert(HEADER_HOURGLASS_CORRELATION_ID, "corr-123".parse().unwrap());

        let ctx = extract_request_auth_context(&headers, Some("org:verified:user:alice".into()));
        assert_eq!(
            ctx.authenticated_subject.as_deref(),
            Some("org:verified:user:alice")
        );
        assert_eq!(ctx.correlation_id.as_deref(), Some("corr-123"));

        let fallback = extract_request_auth_context(&headers, None);
        assert_eq!(
            fallback.authenticated_subject.as_deref(),
            Some("org:spoofed:user:mallory")
        );
    }
}
