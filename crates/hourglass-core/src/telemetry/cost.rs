//! Deterministic catalog cost calculator (`providers.toml`) and dual-cost drift helpers.
//!
//! Supports all three v0.1.0 [`BillingModel`] regimes:
//! - [`BillingModel::Local`]: always `$0.0` (e.g. local Docker Engine).
//! - [`BillingModel::Uptime`]: `vcpu_seconds * vcpu_per_second_usd + memory_gb_seconds * memory_gb_per_second_usd + disk_gb_seconds * disk_gb_per_second_usd + base_invocation_usd`, honoring optional minimum billing floors.
//! - [`BillingModel::ActiveCpu`]: active CPU time derived from `exec_ms` (or `active_duration_ms` / metered `vcpu_seconds`) multiplied by the active vCPU rate, plus memory and disk residency cost and `base_invocation_usd`.

use serde::{Deserialize, Serialize};

use crate::config::{PricingCatalog, ProviderRateCard};
use crate::error::{ConfigErrorKind, FailureCode, HourglassError};
use crate::types::{
    BillingModel, Receipt, ReceiptCost, ReceiptResources, ReceiptTimings, SandboxOperation,
};

/// Optional minimum billing floor applied during catalog cost estimation for providers
/// that enforce minimum billable duration or per-operation minimum charges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CostFloor {
    /// Minimum billable duration in seconds (applied to `Uptime` and residency calculations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_billable_seconds: Option<f64>,
    /// Minimum total estimated charge in USD per operation/sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_cost_usd: Option<f64>,
}

impl CostFloor {
    /// Validates that configured floor bounds are finite and non-negative.
    pub fn validate(&self) -> Result<(), HourglassError> {
        if let Some(secs) = self.min_billable_seconds {
            if !secs.is_finite() || secs < 0.0 {
                return Err(HourglassError::telemetry(FailureCode::InternalError));
            }
        }
        if let Some(min_usd) = self.min_cost_usd {
            if !min_usd.is_finite() || min_usd < 0.0 {
                return Err(HourglassError::telemetry(FailureCode::InternalError));
            }
        }
        Ok(())
    }
}

/// Paired comparison between `provider_reported_cost_usd` and `catalog_estimated_cost_usd`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CostDrift {
    pub catalog_estimated_cost_usd: f64,
    pub provider_reported_cost_usd: f64,
    /// Signed drift: `provider_reported_cost_usd - catalog_estimated_cost_usd`.
    /// Positive means provider billed higher than catalog estimate; negative means lower.
    pub drift_usd: f64,
    /// Relative drift (`drift_usd / catalog_estimated_cost_usd`) when `catalog_estimated_cost_usd > 0.0`.
    pub drift_ratio: Option<f64>,
}

/// Computes cost drift (`provider_reported_cost_usd - catalog_estimated_cost_usd`) when
/// `provider_reported_cost_usd` is populated on `cost`.
pub fn compute_cost_drift(cost: &ReceiptCost) -> Option<CostDrift> {
    let reported = cost.provider_reported_cost_usd?;
    if !reported.is_finite() || !cost.catalog_estimated_cost_usd.is_finite() {
        return None;
    }
    let catalog = cost.catalog_estimated_cost_usd;
    let drift_usd = reported - catalog;
    let drift_ratio = if catalog > 0.0 {
        Some(drift_usd / catalog)
    } else {
        None
    };
    Some(CostDrift {
        catalog_estimated_cost_usd: catalog,
        provider_reported_cost_usd: reported,
        drift_usd,
        drift_ratio,
    })
}

/// Convenience helper returning `provider_reported_cost_usd - catalog_estimated_cost_usd`
/// for a [`Receipt`] when both fields are populated.
pub fn receipt_cost_drift_usd(receipt: &Receipt) -> Option<f64> {
    compute_cost_drift(&receipt.cost).map(|d| d.drift_usd)
}

fn total_stage_duration_secs(timings: &ReceiptTimings) -> Option<f64> {
    if let Some(active_ms) = timings.active_duration_ms {
        return Some((active_ms as f64) / 1000.0);
    }
    let mut sum_ms = 0_u64;
    let mut any = false;
    for stage in [
        timings.provision_ms,
        timings.exec_ms,
        timings.file_io_ms,
        timings.drain_ms,
        timings.teardown_ms,
    ]
    .into_iter()
    .flatten()
    {
        sum_ms = sum_ms.saturating_add(stage);
        any = true;
    }
    any.then_some((sum_ms as f64) / 1000.0)
}

/// Computes `catalog_estimated_cost_usd` for a [`ProviderRateCard`], [`ReceiptResources`], and
/// [`ReceiptTimings`], optionally enforcing a [`CostFloor`].
pub fn estimate_cost_usd(
    card: &ProviderRateCard,
    resources: &ReceiptResources,
    timings: &ReceiptTimings,
    floor: Option<&CostFloor>,
) -> Result<f64, HourglassError> {
    if let Some(f) = floor {
        f.validate()?;
    }

    let rates = [
        card.vcpu_per_second_usd,
        card.memory_gb_per_second_usd,
        card.disk_gb_per_second_usd,
        card.gpu_per_second_usd,
        card.base_invocation_usd,
    ];
    if rates.iter().any(|r| !r.is_finite() || *r < 0.0)
        || card.gpu_rates.values().any(|r| !r.is_finite() || *r < 0.0)
    {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }
    if !resources.vcpu.is_finite()
        || resources.vcpu < 0.0
        || !resources.vcpu_seconds.is_finite()
        || resources.vcpu_seconds < 0.0
        || !resources.memory_gb_seconds.is_finite()
        || resources.memory_gb_seconds < 0.0
        || resources
            .disk_gb_seconds
            .is_some_and(|d| !d.is_finite() || d < 0.0)
        || resources.gpu_count == Some(0)
        || resources
            .gpu_seconds
            .is_some_and(|g| !g.is_finite() || g < 0.0)
    {
        return Err(HourglassError::telemetry(FailureCode::InternalError));
    }

    let min_secs = floor.and_then(|f| f.min_billable_seconds).unwrap_or(0.0);
    let gpu_rate = card.gpu_rate_for_model(resources.gpu_model.as_deref());
    let gpu_count_f = f64::from(resources.gpu_count.unwrap_or(0));

    let raw_cost = match card.billing_model {
        BillingModel::Local => return Ok(0.0),
        BillingModel::Uptime => {
            let observed_secs = total_stage_duration_secs(timings).unwrap_or(0.0);
            let mut vcpu_secs = if resources.vcpu_seconds > 0.0 {
                resources.vcpu_seconds
            } else {
                observed_secs * resources.vcpu
            };
            let memory_gb = (resources.memory_mb as f64) / 1024.0;
            let mut mem_gb_secs = if resources.memory_gb_seconds > 0.0 {
                resources.memory_gb_seconds
            } else {
                observed_secs * memory_gb
            };
            let disk_gb_secs = resources.disk_gb_seconds.unwrap_or(0.0);
            let mut gpu_secs = match resources.gpu_seconds {
                Some(gs) => gs,
                None if gpu_count_f > 0.0 => observed_secs * gpu_count_f,
                None => 0.0,
            };

            if min_secs > 0.0 {
                vcpu_secs = vcpu_secs.max(min_secs * resources.vcpu);
                mem_gb_secs = mem_gb_secs.max(min_secs * memory_gb);
                if gpu_count_f > 0.0 {
                    gpu_secs = gpu_secs.max(min_secs * gpu_count_f);
                }
            }

            card.base_invocation_usd
                + (vcpu_secs * card.vcpu_per_second_usd)
                + (mem_gb_secs * card.memory_gb_per_second_usd)
                + (disk_gb_secs * card.disk_gb_per_second_usd)
                + (gpu_secs * gpu_rate)
        }
        BillingModel::ActiveCpu => {
            // Active CPU billing (e.g. Cloudflare Containers, Modal, Tensorlake):
            // CPU charges strictly follow active execution (`exec_ms` when present, falling back to
            // metered `vcpu_seconds` or `active_duration_ms` for worker lifecycles), while memory,
            // disk, and dedicated GPU devices follow sandbox residency.
            let active_cpu_secs = if let Some(exec_ms) = timings.exec_ms {
                ((exec_ms as f64) / 1000.0) * resources.vcpu
            } else if resources.vcpu_seconds > 0.0 {
                resources.vcpu_seconds
            } else if let Some(active_ms) = timings.active_duration_ms {
                ((active_ms as f64) / 1000.0) * resources.vcpu
            } else {
                0.0
            };

            let residency_secs = total_stage_duration_secs(timings)
                .unwrap_or(0.0)
                .max(min_secs);
            let memory_gb = (resources.memory_mb as f64) / 1024.0;
            let mem_gb_secs = if resources.memory_gb_seconds > 0.0 {
                resources.memory_gb_seconds.max(min_secs * memory_gb)
            } else {
                residency_secs * memory_gb
            };
            let disk_gb_secs = resources.disk_gb_seconds.unwrap_or(0.0);
            let gpu_secs = match resources.gpu_seconds {
                Some(gs) => {
                    if min_secs > 0.0 && gpu_count_f > 0.0 {
                        gs.max(min_secs * gpu_count_f)
                    } else {
                        gs
                    }
                }
                None if gpu_count_f > 0.0 => residency_secs * gpu_count_f,
                None => 0.0,
            };

            card.base_invocation_usd
                + (active_cpu_secs * card.vcpu_per_second_usd)
                + (mem_gb_secs * card.memory_gb_per_second_usd)
                + (disk_gb_secs * card.disk_gb_per_second_usd)
                + (gpu_secs * gpu_rate)
        }
    };

    let floored = match floor.and_then(|f| f.min_cost_usd) {
        Some(min_usd) => raw_cost.max(min_usd),
        None => raw_cost,
    };

    if floored == 0.0 {
        Ok(0.0)
    } else {
        Ok(floored)
    }
}

/// Builds a catalog-estimated [`ReceiptCost`] for `receipt` from `catalog`, preserving any
/// existing `provider_reported_cost_usd` without overwriting it.
pub fn estimate_receipt_cost(
    receipt: &Receipt,
    catalog: &PricingCatalog,
) -> Result<ReceiptCost, HourglassError> {
    estimate_receipt_cost_with_floor(receipt, catalog, None)
}

/// Builds a catalog-estimated [`ReceiptCost`] for `receipt` from `catalog` with an optional
/// [`CostFloor`], preserving `provider_reported_cost_usd`.
pub fn estimate_receipt_cost_with_floor(
    receipt: &Receipt,
    catalog: &PricingCatalog,
    floor: Option<&CostFloor>,
) -> Result<ReceiptCost, HourglassError> {
    let card = catalog.providers.get(&receipt.provider).ok_or_else(|| {
        HourglassError::config(ConfigErrorKind::UnknownProvider {
            provider_id: receipt.provider.clone(),
        })
    })?;

    let zero_timings = ReceiptTimings::default();
    let effective_timings = if (receipt.operation == SandboxOperation::Status
        || (card.billing_model == BillingModel::Uptime
            && (matches!(
                receipt.operation,
                SandboxOperation::Destroy | SandboxOperation::Drain
            ) || receipt.resources.gpu_seconds == Some(0.0))))
        && receipt.resources.vcpu_seconds == 0.0
        && receipt.resources.memory_gb_seconds == 0.0
    {
        &zero_timings
    } else {
        &receipt.timings
    };
    let estimated = estimate_cost_usd(card, &receipt.resources, effective_timings, floor)?;
    Ok(ReceiptCost {
        billing_model: card.billing_model,
        pricing_catalog_version: catalog.pricing_catalog_version.clone(),
        catalog_estimated_cost_usd: estimated,
        provider_reported_cost_usd: receipt.cost.provider_reported_cost_usd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_PRICING_CATALOG_VERSION;
    use crate::types::{ReceiptOutcome, ResourceSpec, WorkloadMode};

    #[test]
    fn zero_delta_status_receipt_is_not_reinflated_from_cumulative_active_duration_ms() {
        let catalog = PricingCatalog::builtin().expect("builtin pricing catalog");
        let spec = ResourceSpec::new(2.0, 4_096);
        let zero_resources = ReceiptResources::from_spec_and_duration_ms(&spec, 0);
        let status_receipt = Receipt::new(
            Some("sbx_status_zero_delta".to_string()),
            "daytona_windows",
            WorkloadMode::Command,
            SandboxOperation::Status,
            false,
            ReceiptTimings {
                active_duration_ms: Some(45_000),
                ..ReceiptTimings::default()
            },
            zero_resources,
            ReceiptCost {
                billing_model: BillingModel::Uptime,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            ReceiptOutcome::success(),
        );

        let cost = estimate_receipt_cost(&status_receipt, &catalog).expect("estimate status cost");
        assert_eq!(cost.catalog_estimated_cost_usd, 0.0);
    }

    #[test]
    fn zero_delta_uptime_destroy_and_drain_receipts_are_not_reinflated_from_stage_timings() {
        let catalog = PricingCatalog::builtin().expect("builtin pricing catalog");
        let mut dtn_spec = ResourceSpec::new(2.0, 8_192);
        dtn_spec.disk_mb = Some(61_440);
        let destroy_receipt = Receipt::new(
            Some("sbx_destroy_zero_delta".to_string()),
            "daytona_windows",
            WorkloadMode::Worker,
            SandboxOperation::Destroy,
            false,
            ReceiptTimings {
                teardown_ms: Some(350),
                ..ReceiptTimings::default()
            },
            ReceiptResources::from_spec_and_duration_ms(&dtn_spec, 0),
            ReceiptCost {
                billing_model: BillingModel::Uptime,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            ReceiptOutcome::success(),
        );
        let destroy_cost =
            estimate_receipt_cost(&destroy_receipt, &catalog).expect("estimate destroy cost");
        assert_eq!(destroy_cost.catalog_estimated_cost_usd, 0.0);

        let ns_spec = ResourceSpec::new(2.0, 4_096);
        let drain_receipt = Receipt::new(
            Some("sbx_drain_zero_delta".to_string()),
            "namespace_windows",
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            false,
            ReceiptTimings {
                drain_ms: Some(210),
                ..ReceiptTimings::default()
            },
            ReceiptResources::from_spec_and_duration_ms(&ns_spec, 0),
            ReceiptCost {
                billing_model: BillingModel::Uptime,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            ReceiptOutcome::success(),
        );
        let drain_cost =
            estimate_receipt_cost(&drain_receipt, &catalog).expect("estimate drain cost");
        assert_eq!(drain_cost.catalog_estimated_cost_usd, 0.0);

        let gpu_spec =
            ResourceSpec::new(4.0, 16_384).with_gpu(crate::types::GpuSpec::new("H100", 2));
        let gpu_status_receipt = Receipt::new(
            Some("sbx_gpu_status_zero_delta".to_string()),
            "modal",
            WorkloadMode::Command,
            SandboxOperation::Status,
            false,
            ReceiptTimings {
                active_duration_ms: Some(90_000),
                ..ReceiptTimings::default()
            },
            ReceiptResources::from_spec_and_duration_ms(&gpu_spec, 0),
            ReceiptCost {
                billing_model: BillingModel::ActiveCpu,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            ReceiptOutcome::success(),
        );
        let gpu_status_cost =
            estimate_receipt_cost(&gpu_status_receipt, &catalog).expect("estimate gpu status cost");
        assert_eq!(gpu_status_cost.catalog_estimated_cost_usd, 0.0);

        // Positive GPU-only status delta (`vcpu_seconds == 0.0`, `memory_gb_seconds == 0.0`,
        // `gpu_seconds == Some(1.0)`) must NOT fall back to `active_duration_ms` for CPU/RAM!
        let gpu_1_spec =
            ResourceSpec::new(1.0, 1_024).with_gpu(crate::types::GpuSpec::new("H100", 1));
        let mut gpu_delta_resources = ReceiptResources::from_spec_and_duration_ms(&gpu_1_spec, 0);
        gpu_delta_resources.gpu_seconds = Some(1.0);
        let gpu_delta_status = Receipt::new(
            Some("sbx_gpu_status_pos_delta".to_string()),
            "modal",
            WorkloadMode::Worker,
            SandboxOperation::Status,
            false,
            ReceiptTimings {
                active_duration_ms: Some(90_000),
                ..ReceiptTimings::default()
            },
            gpu_delta_resources,
            ReceiptCost {
                billing_model: BillingModel::ActiveCpu,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            ReceiptOutcome::success(),
        );
        let gpu_delta_cost = estimate_receipt_cost(&gpu_delta_status, &catalog)
            .expect("estimate positive gpu status delta");
        assert!(
            (gpu_delta_cost.catalog_estimated_cost_usd - 0.00109700).abs() < 1e-12,
            "expected exact 1.0 H100 GPU-second ($0.00109700) without 90s CPU/RAM inflation, got {}",
            gpu_delta_cost.catalog_estimated_cost_usd
        );
    }
}
