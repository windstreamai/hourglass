//! Portable Ed25519 receipt signing and verification with deterministic JSON canonicalization.
//!
//! Wire format contract:
//! 1. Serialize `Receipt` to a JSON object and remove `"receipt_sha256"` and `"signature"`.
//! 2. Canonicalize recursively: object keys sorted lexicographically (UTF-16 code unit order),
//!    compact JSON with zero whitespace, and ECMAScript-compatible finite number formatting
//!    (e.g. `1.0` -> `"1"`, `-0.0` -> `"0"`, fixed notation in `[1e-6, 1e21)`).
//! 3. Compute `receipt_sha256 = hex::encode(Sha256::digest(canonical_body.as_bytes()))` (64
//!    lowercase hex characters).
//! 4. Sign `receipt_sha256.as_bytes()` (the 64 ASCII UTF-8 bytes of the hex digest) with Ed25519
//!    and encode the 64-byte signature using unpadded `base64url` (`URL_SAFE_NO_PAD`).
//! 5. Attach `signature = { "alg": "Ed25519", "kid": <key_id>, "sig": <base64url> }`.

use std::fmt;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::TelemetryConfig;
use crate::error::{ConfigErrorKind, FailureCode, HourglassError};
use crate::telemetry::is_safe_receipt_identifier;
use crate::types::{Receipt, ReceiptSignature};

/// Default environment variable supplying the Ed25519 receipt signing private key.
pub const DEFAULT_RECEIPT_SIGNING_KEY_ENV: &str = "HOURGLASS_RECEIPT_SIGNING_KEY";

/// Environment variable overriding `[telemetry].receipt_key_id`.
pub const RECEIPT_KEY_ID_ENV: &str = "HOURGLASS_RECEIPT_KEY_ID";

/// Default receipt signing key identifier (`signature.kid`).
pub const DEFAULT_RECEIPT_KEY_ID: &str = "hg-receipt-v1";

/// Signature algorithm label recorded in `signature.alg`.
pub const RECEIPT_SIGNATURE_ALG: &str = "Ed25519";

/// Portable Ed25519 receipt signer.
///
/// Private key material is never exposed via [`fmt::Debug`] or error messages.
#[derive(Clone)]
pub struct ReceiptSigner {
    signing_key: SigningKey,
    kid: String,
}

impl fmt::Debug for ReceiptSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptSigner")
            .field("alg", &RECEIPT_SIGNATURE_ALG)
            .field("kid", &self.kid)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl ReceiptSigner {
    /// Constructs a [`ReceiptSigner`] from PKCS#8 PEM, 64-character hex seed, 32-byte
    /// base64/base64url seed, or 48-byte PKCS#8 DER base64/base64url key material.
    pub fn from_key_material(raw: &str, kid: impl Into<String>) -> Result<Self, HourglassError> {
        let kid = kid.into();
        let kid_trimmed = kid.trim();
        if kid_trimmed.is_empty()
            || kid_trimmed != kid
            || !is_safe_receipt_identifier(kid_trimmed, true)
        {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidReceiptIdentifier,
            ));
        }
        let signing_key = parse_ed25519_signing_key(raw)?;
        Ok(Self { signing_key, kid })
    }

    /// Generates an ephemeral Ed25519 keypair (primarily for deterministic tests).
    pub fn generate_ephemeral(kid: impl Into<String>) -> Result<Self, HourglassError> {
        let kid = kid.into();
        let kid_trimmed = kid.trim();
        if kid_trimmed.is_empty()
            || kid_trimmed != kid
            || !is_safe_receipt_identifier(kid_trimmed, true)
        {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidReceiptIdentifier,
            ));
        }
        let signing_key = SigningKey::generate(&mut OsRng);
        Ok(Self { signing_key, kid })
    }

    /// Loads an optional [`ReceiptSigner`] from [`TelemetryConfig`] and process environment
    /// variables (`config.receipt_signing_key_env` and optional `HOURGLASS_RECEIPT_KEY_ID`).
    ///
    /// Returns `Ok(None)` when the signing key environment variable is unset or empty.
    pub fn from_telemetry_config(config: &TelemetryConfig) -> Result<Option<Self>, HourglassError> {
        Self::from_telemetry_config_with_env(config, |name| std::env::var(name).ok())
    }

    /// Deterministic variant of [`Self::from_telemetry_config`] accepting a custom env lookup.
    pub fn from_telemetry_config_with_env<F>(
        config: &TelemetryConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, HourglassError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let env_name = config.receipt_signing_key_env.trim();
        if env_name.is_empty() {
            return Ok(None);
        }
        let Some(raw_key) = env_lookup(env_name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        else {
            return Ok(None);
        };

        let kid = env_lookup(RECEIPT_KEY_ID_ENV)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| config.receipt_key_id.clone());

        Self::from_key_material(&raw_key, kid).map(Some)
    }

    /// Returns the configured key identifier (`signature.kid`).
    pub fn key_id(&self) -> &str {
        &self.kid
    }

    /// Returns the Ed25519 verifying (public) key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Exports the corresponding public key in SPKI PEM format (`-----BEGIN PUBLIC KEY-----`).
    pub fn public_key_pem(&self) -> Result<String, HourglassError> {
        self.signing_key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey))
    }

    /// Exports the 32-byte raw public key as 64 lowercase hexadecimal characters.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Exports the 32-byte raw public key as unpadded base64url.
    pub fn public_key_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Computes `receipt_sha256` over the canonical receipt body and attaches the detached Ed25519
    /// [`ReceiptSignature`] in-place.
    pub fn sign_receipt(&self, receipt: &mut Receipt) -> Result<(), HourglassError> {
        let canonical_body = canonical_receipt_body_json(receipt)?;
        let receipt_sha256 = sha256_hex(canonical_body.as_bytes());
        let signature = self.signing_key.sign(receipt_sha256.as_bytes());
        let sig_b64url = URL_SAFE_NO_PAD.encode(signature.to_bytes());

        receipt.receipt_sha256 = Some(receipt_sha256);
        receipt.signature = Some(ReceiptSignature {
            alg: RECEIPT_SIGNATURE_ALG.to_string(),
            kid: self.kid.clone(),
            sig: sig_b64url,
        });
        Ok(())
    }

    /// Convenience wrapper returning a signed copy of `receipt`.
    pub fn signed_receipt(&self, mut receipt: Receipt) -> Result<Receipt, HourglassError> {
        self.sign_receipt(&mut receipt)?;
        Ok(receipt)
    }
}

/// Canonicalizes a [`serde_json::Value`] into deterministic compact JSON matching ECMAScript
/// `JSON.stringify` with lexicographically sorted object keys.
pub fn canonical_json(value: &Value) -> Result<String, HourglassError> {
    let mut out = String::new();
    write_canonical_json(value, &mut out)?;
    Ok(out)
}

fn receipt_floats_are_finite(receipt: &Receipt) -> bool {
    receipt.resources.vcpu.is_finite()
        && receipt.resources.vcpu_seconds.is_finite()
        && receipt.resources.memory_gb_seconds.is_finite()
        && receipt.resources.disk_gb_seconds.is_none_or(f64::is_finite)
        && receipt.resources.gpu_seconds.is_none_or(f64::is_finite)
        && receipt.cost.catalog_estimated_cost_usd.is_finite()
        && receipt
            .cost
            .provider_reported_cost_usd
            .is_none_or(f64::is_finite)
}

/// Serializes `receipt` to a JSON object, strips `"receipt_sha256"` and `"signature"`, and
/// returns its canonical JSON string.
///
/// Rejects non-finite floating-point fields (`NaN`, `Infinity`, `-Infinity`) fail-closed rather
/// than allowing `serde_json::to_value` to silently coerce them into JSON `null`.
pub fn canonical_receipt_body_json(receipt: &Receipt) -> Result<String, HourglassError> {
    if !receipt_floats_are_finite(receipt) {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }
    let mut val = serde_json::to_value(receipt)
        .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
    let Some(obj) = val.as_object_mut() else {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    };
    obj.remove("receipt_sha256");
    obj.remove("signature");
    canonical_json(&val)
}

/// Verifies `receipt.receipt_sha256` and `receipt.signature` against `public_key_str` (SPKI PEM,
/// 64-character hex, or 32-byte base64/base64url Ed25519 public key).
pub fn verify_receipt_signature(
    receipt: &Receipt,
    public_key_str: &str,
) -> Result<(), HourglassError> {
    if !receipt_floats_are_finite(receipt) {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    }
    let val = serde_json::to_value(receipt)
        .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))?;
    verify_receipt_value(&val, public_key_str)
}

/// Verifies raw receipt JSON against `public_key_str` and returns the parsed [`Receipt`].
///
/// Verification runs directly over the parsed JSON object prior to typed projection so tampering
/// with unknown/extra fields or numeric encodings is caught fail-closed.
pub fn verify_receipt_json(
    raw_json: &str,
    public_key_str: &str,
) -> Result<Receipt, HourglassError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))?;
    verify_receipt_value(&val, public_key_str)?;
    serde_json::from_value(val)
        .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))
}

fn verify_receipt_value(val: &Value, public_key_str: &str) -> Result<(), HourglassError> {
    let verifying_key = parse_ed25519_verifying_key(public_key_str)?;
    let Some(obj) = val.as_object() else {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    };

    let Some(receipt_sha256) = obj.get("receipt_sha256").and_then(Value::as_str) else {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    };
    if receipt_sha256.len() != 64
        || !receipt_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    }

    let Some(sig_obj) = obj.get("signature").and_then(Value::as_object) else {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    };
    if sig_obj.get("alg").and_then(Value::as_str) != Some(RECEIPT_SIGNATURE_ALG) {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    }
    let Some(kid) = sig_obj.get("kid").and_then(Value::as_str) else {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    };
    if kid.is_empty() {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    }
    let Some(sig_str) = sig_obj.get("sig").and_then(Value::as_str) else {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    };
    if sig_str.is_empty()
        || !sig_str
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    }

    let mut body_map = obj.clone();
    body_map.remove("receipt_sha256");
    body_map.remove("signature");
    let canonical_body = canonical_json(&Value::Object(body_map))
        .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))?;
    let expected_sha256 = sha256_hex(canonical_body.as_bytes());

    if !bool::from(expected_sha256.as_bytes().ct_eq(receipt_sha256.as_bytes())) {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_str.as_bytes())
        .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))?;
    if sig_bytes.len() != 64 || URL_SAFE_NO_PAD.encode(&sig_bytes) != sig_str {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidReceiptSignature,
        ));
    }

    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(receipt_sha256.as_bytes(), &signature)
        .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidReceiptSignature))
}

/// Computes a FIPS 180-4 SHA-256 digest over `input` using the audited `sha2` crate.
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

fn sha256_hex(input: &[u8]) -> String {
    hex::encode(sha256_bytes(input))
}

fn write_canonical_json(value: &Value, out: &mut String) -> Result<(), HourglassError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = num.as_f64() {
                format_canonical_f64(f, out)?;
            } else {
                return Err(HourglassError::telemetry(FailureCode::InternalError));
            }
        }
        Value::String(s) => {
            let encoded = serde_json::to_string(s)
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            out.push_str(&encoded);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(key)
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical_json(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Formats a finite `f64` identically to ECMAScript `Number::toString` / `JSON.stringify`
/// (ECMA-262 §6.1.6.1.20 & RFC 8785 JCS):
/// - `0.0` and `-0.0` format as `"0"`.
/// - Integer-valued floats such as `1.0` format as `"1"`.
/// - Values with base-10 exponent in `[-6, 20]` use fixed decimal notation (matching V8 for
///   small receipt cost numbers such as `0.0000596` and `0.000001`).
/// - Values with base-10 exponent `< -6` or `>= 21` use compact scientific notation (`1e-7`, `1e+21`).
fn format_canonical_f64(val: f64, out: &mut String) -> Result<(), HourglassError> {
    if !val.is_finite() {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }
    if val == 0.0 {
        out.push('0');
        return Ok(());
    }

    if val.is_sign_negative() {
        out.push('-');
    }
    let abs_val = val.abs();
    // `serde_json` uses Ryu to emit the shortest exact round-tripping decimal representation.
    let raw = serde_json::to_string(&abs_val)
        .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;

    let (mantissa, base_exp) = match raw.find(['e', 'E']) {
        Some(idx) => {
            let exp = raw[idx + 1..]
                .parse::<i32>()
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            (&raw[..idx], exp)
        }
        None => (raw.as_str(), 0i32),
    };

    let mut raw_digits = Vec::with_capacity(mantissa.len());
    let mut int_len: Option<usize> = None;
    for b in mantissa.bytes() {
        if b == b'.' {
            int_len = Some(raw_digits.len());
        } else if b.is_ascii_digit() {
            raw_digits.push(b);
        }
    }
    let int_len = int_len.unwrap_or(raw_digits.len());

    let Some(first_nz) = raw_digits.iter().position(|&b| b != b'0') else {
        out.push('0');
        return Ok(());
    };
    let last_nz = raw_digits
        .iter()
        .rposition(|&b| b != b'0')
        .unwrap_or(first_nz);
    let digits = &raw_digits[first_nz..=last_nz];
    let digits_str = std::str::from_utf8(digits)
        .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;

    let exp = base_exp + (int_len as i32) - (first_nz as i32) - 1;
    let n = exp + 1;
    let k = digits.len() as i32;

    if k <= n && n <= 21 {
        out.push_str(digits_str);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if n > 0 && n <= 21 {
        let split = n as usize;
        out.push_str(&digits_str[..split]);
        out.push('.');
        out.push_str(&digits_str[split..]);
    } else if n > -6 && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(digits_str);
    } else {
        out.push_str(&digits_str[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits_str[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
            out.push_str(&exp.to_string());
        } else {
            out.push('-');
            out.push_str(&exp.unsigned_abs().to_string());
        }
    }

    Ok(())
}

fn decode_flexible_base64(input: &str) -> Option<Vec<u8>> {
    if !input
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        return None;
    }
    STANDARD
        .decode(input.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(input.as_bytes()))
        .or_else(|_| URL_SAFE.decode(input.as_bytes()))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input.as_bytes()))
        .ok()
}

fn parse_ed25519_signing_key(raw: &str) -> Result<SigningKey, HourglassError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HourglassError::config(ConfigErrorKind::InvalidSigningKey));
    }

    if trimmed.contains("-----BEGIN") {
        let normalized_pem = trimmed.replace("\\n", "\n");
        return SigningKey::from_pkcs8_pem(&normalized_pem)
            .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey));
    }

    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed)
            .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey))?;
        return Ok(SigningKey::from_bytes(&arr));
    }

    if let Some(decoded) = decode_flexible_base64(trimmed) {
        if decoded.len() == 32 {
            let arr: [u8; 32] = decoded
                .try_into()
                .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey))?;
            return Ok(SigningKey::from_bytes(&arr));
        }
        if decoded.len() == 48 {
            if let Ok(key) = SigningKey::from_pkcs8_der(&decoded) {
                return Ok(key);
            }
        }
    }

    Err(HourglassError::config(ConfigErrorKind::InvalidSigningKey))
}

fn parse_ed25519_verifying_key(raw: &str) -> Result<VerifyingKey, HourglassError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HourglassError::config(ConfigErrorKind::InvalidSigningKey));
    }

    if trimmed.contains("-----BEGIN") {
        let normalized_pem = trimmed.replace("\\n", "\n");
        return VerifyingKey::from_public_key_pem(&normalized_pem)
            .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey));
    }

    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed)
            .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey))?;
        return VerifyingKey::from_bytes(&arr)
            .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey));
    }

    if let Some(decoded) = decode_flexible_base64(trimmed) {
        if decoded.len() == 32 {
            let arr: [u8; 32] = decoded
                .try_into()
                .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey))?;
            return VerifyingKey::from_bytes(&arr)
                .map_err(|_| HourglassError::config(ConfigErrorKind::InvalidSigningKey));
        }
        if decoded.len() == 44 {
            if let Ok(key) = VerifyingKey::from_public_key_der(&decoded) {
                return Ok(key);
            }
        }
    }

    Err(HourglassError::config(ConfigErrorKind::InvalidSigningKey))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use serde_json::json;

    use super::*;
    use crate::config::DEFAULT_PRICING_CATALOG_VERSION;
    use crate::types::{
        BillingModel, ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptTimings,
        SandboxOperation, WorkloadMode,
    };

    fn sample_receipt() -> Receipt {
        let mut r = Receipt::new(
            Some("sbx_01sign_test".to_string()),
            "docker",
            WorkloadMode::Command,
            SandboxOperation::Exec,
            false,
            ReceiptTimings {
                exec_ms: Some(125),
                ..ReceiptTimings::default()
            },
            ReceiptResources {
                vcpu: 1.0,
                memory_mb: 512,
                vcpu_seconds: 0.125,
                memory_gb_seconds: 0.0625,
                disk_gb_seconds: None,
                peak_memory_mb: Some(64),
                gpu_model: None,
                gpu_count: None,
                gpu_seconds: None,
            },
            ReceiptCost {
                billing_model: BillingModel::ActiveCpu,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0000596,
                provider_reported_cost_usd: Some(0.0),
            },
            ReceiptOutcome::success(),
        );
        r.subject_id = Some("org:acme:usr:42".to_string());
        r.correlation_id = Some("corr_abc-123".to_string());
        r
    }

    #[test]
    fn canonical_json_matches_v8_number_formatting_and_roundtrips() {
        let cases = [
            (0.0_f64, "0"),
            (-0.0_f64, "0"),
            (1.0_f64, "1"),
            (2.5_f64, "2.5"),
            (100.0_f64, "100"),
            (1e-4_f64, "0.0001"),
            (1e-5_f64, "0.00001"),
            (1e-6_f64, "0.000001"),
            (1e-7_f64, "1e-7"),
            (0.0000596_f64, "0.0000596"),
            (0.00000075_f64, "7.5e-7"),
            (0.00000123_f64, "0.00000123"),
            (1e20_f64, "100000000000000000000"),
            (1e21_f64, "1e+21"),
            (9_007_199_254_740_991.0_f64, "9007199254740991"),
        ];
        for (num, expected) in cases {
            let mut out = String::new();
            format_canonical_f64(num, &mut out).expect("format finite float");
            assert_eq!(out, expected, "mismatch for {num:?}");
        }

        let obj = json!({
            "z": 1.0,
            "a": { "d": 0.0, "b": 0.0000596, "c": 7.5e-7, "e": 1.0625000000000002e-7 },
            "m": [1.0, 2.5, 0.0]
        });
        let canon1 = canonical_json(&obj).expect("canonicalize value");
        assert_eq!(
            canon1,
            r#"{"a":{"b":0.0000596,"c":7.5e-7,"d":0,"e":1.0625000000000002e-7},"m":[1,2.5,0],"z":1}"#
        );

        let reparsed: Value = serde_json::from_str(&canon1).expect("reparse canonical json");
        let canon2 = canonical_json(&reparsed).expect("recanonicalize parsed json");
        assert_eq!(canon1, canon2);
    }

    #[test]
    fn sign_and_verify_supports_all_key_formats_and_detects_tampering() {
        let seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let seed_bytes = hex::decode(seed_hex).unwrap();
        let seed_b64 = STANDARD.encode(&seed_bytes);
        let seed_b64url = URL_SAFE_NO_PAD.encode(&seed_bytes);

        let signer_hex = ReceiptSigner::from_key_material(seed_hex, "hg-test-v1").unwrap();
        let pem_priv = signer_hex
            .signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .to_string();
        let escaped_pem_priv = pem_priv.replace('\n', "\\n");

        let signer_pem = ReceiptSigner::from_key_material(&pem_priv, "hg-test-v1").unwrap();
        let signer_escaped_pem =
            ReceiptSigner::from_key_material(&escaped_pem_priv, "hg-test-v1").unwrap();
        let signer_b64 = ReceiptSigner::from_key_material(&seed_b64, "hg-test-v1").unwrap();
        let signer_b64url = ReceiptSigner::from_key_material(&seed_b64url, "hg-test-v1").unwrap();

        // Debug must never leak private key seed.
        let dbg = format!("{signer_hex:?}");
        assert!(!dbg.contains(seed_hex));
        assert!(dbg.contains("hg-test-v1"));
        assert!(dbg.contains("[REDACTED]"));

        let receipt = sample_receipt();
        let s1 = signer_hex.signed_receipt(receipt.clone()).unwrap();
        let s2 = signer_pem.signed_receipt(receipt.clone()).unwrap();
        let s3 = signer_escaped_pem.signed_receipt(receipt.clone()).unwrap();
        let s4 = signer_b64.signed_receipt(receipt.clone()).unwrap();
        let s5 = signer_b64url.signed_receipt(receipt).unwrap();

        assert_eq!(s1.receipt_sha256, s2.receipt_sha256);
        assert_eq!(s1.signature, s2.signature);
        assert_eq!(s1.signature, s3.signature);
        assert_eq!(s1.signature, s4.signature);
        assert_eq!(s1.signature, s5.signature);

        let pub_pem = signer_hex.public_key_pem().unwrap();
        let pub_hex = signer_hex.public_key_hex();
        let pub_b64url = signer_hex.public_key_base64url();
        let pub_b64 = STANDARD.encode(signer_hex.verifying_key().to_bytes());

        for pub_key in [&pub_pem, &pub_hex, &pub_b64url, &pub_b64] {
            verify_receipt_signature(&s1, pub_key).expect("verify typed receipt");
            let raw_json = serde_json::to_string(&s1).unwrap();
            let parsed = verify_receipt_json(&raw_json, pub_key).expect("verify raw JSON");
            assert_eq!(parsed, s1);
        }

        // Tampering with a receipt field must fail verification.
        let mut tampered = s1.clone();
        tampered.cost.catalog_estimated_cost_usd = 0.0;
        assert!(verify_receipt_signature(&tampered, &pub_pem).is_err());

        // Tampering by injecting an extra unknown JSON property must fail raw JSON verification.
        let mut raw_val = serde_json::to_value(&s1).unwrap();
        raw_val
            .as_object_mut()
            .unwrap()
            .insert("extra".to_string(), json!("tampered"));
        let raw_tampered = serde_json::to_string(&raw_val).unwrap();
        assert!(verify_receipt_json(&raw_tampered, &pub_pem).is_err());

        // Wrong public key must fail verification.
        let other = ReceiptSigner::generate_ephemeral("other-v1").unwrap();
        let other_pub = other.public_key_pem().unwrap();
        assert!(verify_receipt_signature(&s1, &other_pub).is_err());
    }

    #[test]
    fn telemetry_config_loads_optional_signer_and_honors_key_id_override() {
        let cfg = TelemetryConfig::default();
        let none_signer = ReceiptSigner::from_telemetry_config_with_env(&cfg, |_| None).unwrap();
        assert!(none_signer.is_none());

        let seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let signer = ReceiptSigner::from_telemetry_config_with_env(&cfg, |name| match name {
            DEFAULT_RECEIPT_SIGNING_KEY_ENV => Some(seed_hex.to_string()),
            RECEIPT_KEY_ID_ENV => Some("custom-kid-2026".to_string()),
            _ => None,
        })
        .unwrap()
        .expect("configured signer");
        assert_eq!(signer.key_id(), "custom-kid-2026");

        let bad = ReceiptSigner::from_telemetry_config_with_env(&cfg, |name| match name {
            DEFAULT_RECEIPT_SIGNING_KEY_ENV => Some("not-a-valid-key".to_string()),
            _ => None,
        });
        assert!(bad.is_err());
    }

    #[test]
    fn non_finite_receipt_floats_are_rejected_by_canonicalize_sign_and_verify() {
        let signer = ReceiptSigner::generate_ephemeral("hg-finite-v1").unwrap();
        let pub_pem = signer.public_key_pem().unwrap();
        let signed_valid = signer.signed_receipt(sample_receipt()).unwrap();

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut cases = Vec::new();

            let mut r1 = signed_valid.clone();
            r1.resources.vcpu = bad;
            cases.push(r1);

            let mut r2 = signed_valid.clone();
            r2.resources.vcpu_seconds = bad;
            cases.push(r2);

            let mut r3 = signed_valid.clone();
            r3.resources.memory_gb_seconds = bad;
            cases.push(r3);

            let mut r4 = signed_valid.clone();
            r4.resources.disk_gb_seconds = Some(bad);
            cases.push(r4);

            let mut r5 = signed_valid.clone();
            r5.resources.gpu_seconds = Some(bad);
            cases.push(r5);

            let mut r6 = signed_valid.clone();
            r6.cost.catalog_estimated_cost_usd = bad;
            cases.push(r6);

            let mut r7 = signed_valid.clone();
            r7.cost.provider_reported_cost_usd = Some(bad);
            cases.push(r7);

            for mut bad_rcpt in cases {
                assert!(canonical_receipt_body_json(&bad_rcpt).is_err());
                assert!(verify_receipt_signature(&bad_rcpt, &pub_pem).is_err());
                assert!(signer.sign_receipt(&mut bad_rcpt).is_err());
            }
        }
    }
}
