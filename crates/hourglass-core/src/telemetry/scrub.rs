//! Scrub-at-construction validation, egress guard, and catalog-stamped `Receipt` helpers.
//!
//! Enforces two-boundary discipline across all telemetry sinks:
//! 1. `receipt.measurement_vantage == receipt.mode.measurement_vantage()`
//!    (`Command => InPath`, `Worker => OutOfBand`).
//! 2. Identifier fields (`receipt_id`, `sandbox_id`, `provider`, `pricing_catalog_version`)
//!    are bounded ASCII identifiers free of control characters, whitespace/multiline payloads,
//!    URL schemes, query tokens, or key-value secret fragments.
//! 3. `catalog_estimated_cost_usd` and `provider_reported_cost_usd` remain separate, finite,
//!    and non-negative.

use crate::config::PricingCatalog;
use crate::error::{FailureCode, HourglassError};
use crate::telemetry::cost::{estimate_receipt_cost_with_floor, CostFloor};
use crate::types::{canonicalize_gpu_model, is_safe_gpu_model_id, Receipt, ReceiptResources};

/// Maximum length permitted for bounded identifier strings on a [`Receipt`].
pub const MAX_RECEIPT_IDENTIFIER_LEN: usize = 128;

fn normalize_non_negative_f64(value: f64) -> Result<f64, HourglassError> {
    if !value.is_finite() || value < 0.0 {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }
    if value == 0.0 {
        Ok(0.0)
    } else {
        Ok(value)
    }
}

/// Returns `true` if `value` is a non-empty, bounded identifier containing only safe characters
/// (`[A-Za-z0-9._+-]` plus optional single `:` when `allow_colon` is `true`, never URL schemes,
/// query tokens, whitespace, multiline payloads, or control characters).
pub fn is_safe_receipt_identifier(value: &str, allow_colon: bool) -> bool {
    if value.is_empty() || value.len() > MAX_RECEIPT_IDENTIFIER_LEN {
        return false;
    }

    if value.contains("://") {
        return false;
    }

    let lower = value.to_ascii_lowercase();
    for forbidden_prefix in [
        "http:", "https:", "ws:", "wss:", "file:", "data:", "bearer:", "token:", "secret:", "env:",
    ] {
        if lower.starts_with(forbidden_prefix) {
            return false;
        }
    }

    if value.starts_with(':') || value.ends_with(':') {
        return false;
    }

    value.chars().all(|ch| {
        if ch.is_control() || ch.is_whitespace() {
            return false;
        }
        ch.is_ascii_alphanumeric()
            || matches!(ch, '_' | '-' | '.' | '+')
            || (allow_colon && ch == ':')
    })
}

fn validate_resources(resources: &ReceiptResources) -> Result<ReceiptResources, HourglassError> {
    let vcpu = normalize_non_negative_f64(resources.vcpu)?;
    let vcpu_seconds = normalize_non_negative_f64(resources.vcpu_seconds)?;
    let memory_gb_seconds = normalize_non_negative_f64(resources.memory_gb_seconds)?;
    let disk_gb_seconds = match resources.disk_gb_seconds {
        Some(d) => Some(normalize_non_negative_f64(d)?),
        None => None,
    };
    let gpu_model = match &resources.gpu_model {
        Some(raw) => {
            if !is_safe_gpu_model_id(raw) || !is_safe_receipt_identifier(raw, false) {
                return Err(HourglassError::telemetry(FailureCode::InternalError));
            }
            Some(canonicalize_gpu_model(raw))
        }
        None => None,
    };
    let gpu_count = match resources.gpu_count {
        Some(0) => return Err(HourglassError::telemetry(FailureCode::InternalError)),
        Some(c) => Some(c),
        None => None,
    };
    let gpu_seconds = match resources.gpu_seconds {
        Some(gs) => Some(normalize_non_negative_f64(gs)?),
        None => None,
    };

    Ok(ReceiptResources {
        vcpu,
        memory_mb: resources.memory_mb,
        vcpu_seconds,
        memory_gb_seconds,
        disk_gb_seconds,
        peak_memory_mb: resources.peak_memory_mb,
        gpu_model,
        gpu_count,
        gpu_seconds,
    })
}

/// Validates and normalizes a [`Receipt`] before storage or network egress.
///
/// Rejects:
/// - `measurement_vantage` mismatches against `receipt.mode.measurement_vantage()`;
/// - unsafe identifier characters, control bytes, whitespace/newlines, URLs, query parameters,
///   or key-value fragments in `receipt_id`, `sandbox_id`, `provider`, or `pricing_catalog_version`;
/// - inconsistent `ReceiptOutcome` flags (`ok = true` with failure codes, or `ok = false` without a code);
/// - negative, `NaN`, or infinite resource/cost values.
///
/// Never echoes rejected field contents in [`HourglassError`].
pub fn scrub_and_validate_receipt(receipt: &Receipt) -> Result<Receipt, HourglassError> {
    // 1. Authoritative mode -> measurement_vantage invariant.
    if receipt.measurement_vantage != receipt.mode.measurement_vantage() {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }

    // 2. Outcome structural consistency.
    if receipt.outcome.ok {
        if receipt.outcome.failure_code.is_some() || receipt.outcome.diagnostic_step.is_some() {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
    } else if receipt.outcome.failure_code.is_none() {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }

    // 3. Bounded safe identifier checks across every string field on `Receipt`.
    if !is_safe_receipt_identifier(&receipt.receipt_id, true) {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }
    if !is_safe_receipt_identifier(&receipt.provider, false) {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }
    if let Some(sandbox_id) = &receipt.sandbox_id {
        if !is_safe_receipt_identifier(sandbox_id, true) {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
    }
    if !is_safe_receipt_identifier(&receipt.cost.pricing_catalog_version, false) {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }
    if let Some(subject_id) = &receipt.subject_id {
        if !is_safe_receipt_identifier(subject_id, true) {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
    }
    if let Some(correlation_id) = &receipt.correlation_id {
        if !is_safe_receipt_identifier(correlation_id, true) {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
    }
    if let Some(sha) = &receipt.receipt_sha256 {
        if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
    }
    if let Some(sig) = &receipt.signature {
        if sig.alg != "Ed25519"
            || !is_safe_receipt_identifier(&sig.kid, true)
            || sig.sig.is_empty()
            || sig.sig.len() > MAX_RECEIPT_IDENTIFIER_LEN
            || !sig
                .sig
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
    }

    // 4. Separate, finite, non-negative dual cost fields and resource metrics.
    let resources = validate_resources(&receipt.resources)?;
    let catalog_estimated_cost_usd =
        normalize_non_negative_f64(receipt.cost.catalog_estimated_cost_usd)?;
    let provider_reported_cost_usd = match receipt.cost.provider_reported_cost_usd {
        Some(reported) => Some(normalize_non_negative_f64(reported)?),
        None => None,
    };

    let mut clean = receipt.clone();
    clean.resources = resources;
    clean.cost.catalog_estimated_cost_usd = catalog_estimated_cost_usd;
    clean.cost.provider_reported_cost_usd = provider_reported_cost_usd;
    Ok(clean)
}

/// Stamps `billing_model`, `pricing_catalog_version`, and `catalog_estimated_cost_usd` onto a
/// [`Receipt`] from `catalog` without overwriting `provider_reported_cost_usd`.
///
/// Runs [`scrub_and_validate_receipt`] both before catalog lookup (so unsafe `provider` strings
/// never propagate into configuration errors) and after stamping.
pub fn build_catalog_stamped_receipt(
    receipt: &Receipt,
    catalog: &PricingCatalog,
) -> Result<Receipt, HourglassError> {
    build_catalog_stamped_receipt_with_floor(receipt, catalog, None)
}

/// Variant of [`build_catalog_stamped_receipt`] accepting an optional [`CostFloor`].
pub fn build_catalog_stamped_receipt_with_floor(
    receipt: &Receipt,
    catalog: &PricingCatalog,
    floor: Option<&CostFloor>,
) -> Result<Receipt, HourglassError> {
    let mut validated = scrub_and_validate_receipt(receipt)?;
    validated.cost = estimate_receipt_cost_with_floor(&validated, catalog, floor)?;
    scrub_and_validate_receipt(&validated)
}
