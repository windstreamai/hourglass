//! Constant-time Bearer authentication and BYOK passthrough detection for `/v1/*` routes.

use std::fmt;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::Response;
use hourglass_core::RequestAuthContext;
use subtle::ConstantTimeEq;

use crate::error::ApiError;
use crate::routes::GatewayRouterState;

/// Environment variable configuring the optional HTTP gateway Bearer token.
pub const GATEWAY_API_KEY_ENV: &str = "HOURGLASS_API_KEY";

/// Primary header name used by clients attempting per-request BYOK credential passthrough.
pub const HEADER_HOURGLASS_PROVIDER_KEY: &str = "x-hourglass-provider-key";

/// Alternate header name used by clients attempting per-request BYOK credential passthrough.
pub const HEADER_PROVIDER_API_KEY: &str = "x-provider-api-key";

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
            .field("requires_bearer_auth", &self.expected_token_sha256.is_some())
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

/// Inspects request headers for BYOK override headers without ever reading or storing header values.
pub fn extract_request_auth_context(
    headers: &HeaderMap,
    authenticated_subject: Option<String>,
) -> RequestAuthContext {
    let has_byok_override = headers.contains_key(HEADER_HOURGLASS_PROVIDER_KEY)
        || headers.contains_key(HEADER_PROVIDER_API_KEY);
    RequestAuthContext {
        authenticated_subject,
        has_byok_override,
    }
}

/// Axum middleware protecting all `/v1/*` routes with constant-time Bearer token verification
/// and populating [`RequestAuthContext`] (including BYOK header detection) in request extensions.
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

    let subject = state
        .auth
        .requires_bearer_auth()
        .then(|| "gateway_bearer".to_string());
    let ctx = extract_request_auth_context(request.headers(), subject);
    request.extensions_mut().insert(ctx);

    Ok(next.run(request).await)
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation used to normalize arbitrary-length tokens
/// into fixed 32-byte digests prior to `subtle::ConstantTimeEq` comparison.
#[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word_bytes) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([
                word_bytes[0],
                word_bytes[1],
                word_bytes[2],
                word_bytes[3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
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
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99,
                0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95,
                0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
            ]
        );

        let abc = sha256(b"abc");
        assert_eq!(
            abc,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
                0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
                0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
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
}
