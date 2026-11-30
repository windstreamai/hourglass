//! Post-Capability-Gate routing strategy implementations (`Explicit`, `FallbackChain`,
//! `WeightedSplit`, and the v0.1.0 `Cheapest` seam).

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{RoutingStrategy, SandboxProvider};
use crate::types::{CreateSandboxRequest, RoutingStrategySpec};

const CHEAPEST_UNWIRED_DETAIL: &str =
    "cheapest strategy is unwired in v0.1.0 pending WeightedSplit receipt calibration";

/// Cost-minimizing `RoutingStrategy` seam defined in the v0.1.0 contract.
///
/// Remains unwired in v0.1.0 until production `WeightedSplit` receipts validate `providers.toml`
/// catalog estimates (`catalog_estimated_cost_usd`) against `provider_reported_cost_usd`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheapestStrategy;

impl CheapestStrategy {
    /// Returns the canonical bounded configuration error explaining why `Cheapest` is unwired in v0.1.0.
    pub fn unwired_error() -> HourglassError {
        HourglassError::config(ConfigErrorKind::InvalidStrategyConfig {
            detail: CHEAPEST_UNWIRED_DETAIL,
        })
    }
}

impl RoutingStrategy for CheapestStrategy {
    fn name(&self) -> &'static str {
        "cheapest"
    }

    fn select_candidates<'a>(
        &self,
        _eligible: &[&'a dyn SandboxProvider],
        _req: &CreateSandboxRequest,
    ) -> Result<Vec<&'a dyn SandboxProvider>, HourglassError> {
        Err(Self::unwired_error())
    }
}

/// Routes strictly to a single named provider if and only if it passed the Capability Gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitStrategy {
    pub provider_id: String,
}

impl ExplicitStrategy {
    /// Creates an [`ExplicitStrategy`] targeting `provider_id`.
    pub fn new(provider_id: impl Into<String>) -> Self {
        Self {
            provider_id: provider_id.into(),
        }
    }

    /// Creates and validates a non-empty [`ExplicitStrategy`].
    pub fn try_new(provider_id: impl Into<String>) -> Result<Self, HourglassError> {
        let provider_id = provider_id.into();
        if provider_id.trim().is_empty() {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidStrategyConfig {
                    detail: "explicit provider must not be empty",
                },
            ));
        }
        Ok(Self { provider_id })
    }
}

impl RoutingStrategy for ExplicitStrategy {
    fn name(&self) -> &'static str {
        "explicit"
    }

    fn select_candidates<'a>(
        &self,
        eligible: &[&'a dyn SandboxProvider],
        _req: &CreateSandboxRequest,
    ) -> Result<Vec<&'a dyn SandboxProvider>, HourglassError> {
        let target = self.provider_id.trim();
        if target.is_empty() {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidStrategyConfig {
                    detail: "explicit provider must not be empty",
                },
            ));
        }

        let matched = eligible
            .iter()
            .copied()
            .find(|provider| provider.provider_id() == target)
            .ok_or_else(|| {
                HourglassError::routing(
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::RouteSelect,
                )
            })?;

        Ok(vec![matched])
    }
}

/// Ordered provider failover chain evaluated strictly over Capability-Gate-eligible providers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackChainStrategy {
    pub providers: Vec<String>,
}

impl FallbackChainStrategy {
    /// Creates a [`FallbackChainStrategy`] with the given provider preference order.
    pub fn new(providers: Vec<String>) -> Self {
        Self { providers }
    }

    /// Creates and validates a non-empty [`FallbackChainStrategy`].
    pub fn try_new(providers: Vec<String>) -> Result<Self, HourglassError> {
        validate_fallback_providers(&providers)?;
        Ok(Self { providers })
    }
}

fn validate_fallback_providers(providers: &[String]) -> Result<(), HourglassError> {
    if providers.is_empty() {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidStrategyConfig {
                detail: "fallback_chain providers list must not be empty",
            },
        ));
    }
    if providers.iter().any(|p| p.trim().is_empty()) {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidStrategyConfig {
                detail: "fallback_chain provider identifiers must not be empty",
            },
        ));
    }
    Ok(())
}

impl RoutingStrategy for FallbackChainStrategy {
    fn name(&self) -> &'static str {
        "fallback_chain"
    }

    fn select_candidates<'a>(
        &self,
        eligible: &[&'a dyn SandboxProvider],
        _req: &CreateSandboxRequest,
    ) -> Result<Vec<&'a dyn SandboxProvider>, HourglassError> {
        validate_fallback_providers(&self.providers)?;

        let mut seen = HashSet::with_capacity(self.providers.len());
        let mut ordered = Vec::with_capacity(self.providers.len());

        for configured_id in &self.providers {
            let trimmed = configured_id.trim();
            if !seen.insert(trimmed) {
                continue;
            }
            if let Some(provider) = eligible
                .iter()
                .copied()
                .find(|candidate| candidate.provider_id() == trimmed)
            {
                ordered.push(provider);
            }
        }

        if ordered.is_empty() {
            return Err(HourglassError::routing(
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::RouteSelect,
            ));
        }

        Ok(ordered)
    }
}

enum WeightedSampler {
    ThreadRandom,
    SeededRng(Box<Mutex<StdRng>>),
    RoundRobin(AtomicU64),
}

impl WeightedSampler {
    fn sample_index(&self, total_weight: u64, step: usize) -> u64 {
        debug_assert!(total_weight > 0);
        match self {
            Self::ThreadRandom => rand::thread_rng().gen_range(0..total_weight),
            Self::SeededRng(rng) => rng
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .gen_range(0..total_weight),
            Self::RoundRobin(counter) => {
                if step == 0 {
                    counter.fetch_add(1, Ordering::Relaxed) % total_weight
                } else {
                    counter.load(Ordering::Relaxed).wrapping_add(step as u64) % total_weight
                }
            }
        }
    }

    fn kind_label(&self) -> &'static str {
        match self {
            Self::ThreadRandom => "thread_rng",
            Self::SeededRng(_) => "seeded_rng",
            Self::RoundRobin(_) => "round_robin",
        }
    }
}

/// Weighted traffic-splitting strategy across Capability-Gate-eligible providers.
///
/// Automatically re-normalizes configured weights across the subset of providers that passed the
/// Capability Gate, and returns an ordered candidate list with the sampled primary provider first.
pub struct WeightedSplitStrategy {
    weights: BTreeMap<String, u32>,
    sampler: WeightedSampler,
}

impl fmt::Debug for WeightedSplitStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeightedSplitStrategy")
            .field("weights", &self.weights)
            .field("sampler", &self.sampler.kind_label())
            .finish()
    }
}

impl WeightedSplitStrategy {
    /// Creates a validated [`WeightedSplitStrategy`] backed by thread-local CSPRNG sampling.
    ///
    /// Fails if `weights` is empty, contains an empty provider identifier, or has any weight `== 0`.
    pub fn new(weights: BTreeMap<String, u32>) -> Result<Self, HourglassError> {
        validate_weights(&weights)?;
        Ok(Self {
            weights,
            sampler: WeightedSampler::ThreadRandom,
        })
    }

    /// Creates a deterministic [`WeightedSplitStrategy`] seeded with `seed` for reproducible tests
    /// and benchmarks.
    pub fn with_seed(weights: BTreeMap<String, u32>, seed: u64) -> Result<Self, HourglassError> {
        validate_weights(&weights)?;
        Ok(Self {
            weights,
            sampler: WeightedSampler::SeededRng(Box::new(Mutex::new(StdRng::seed_from_u64(seed)))),
        })
    }

    /// Creates a deterministic atomic modulo round-robin [`WeightedSplitStrategy`].
    pub fn round_robin(weights: BTreeMap<String, u32>) -> Result<Self, HourglassError> {
        validate_weights(&weights)?;
        Ok(Self {
            weights,
            sampler: WeightedSampler::RoundRobin(AtomicU64::new(0)),
        })
    }

    /// Borrows the validated provider weight map.
    pub fn weights(&self) -> &BTreeMap<String, u32> {
        &self.weights
    }
}

fn validate_weights(weights: &BTreeMap<String, u32>) -> Result<(), HourglassError> {
    if weights.is_empty() {
        return Err(HourglassError::config(
            ConfigErrorKind::InvalidStrategyConfig {
                detail: "weighted_split must contain at least one provider weight",
            },
        ));
    }
    for (provider_id, weight) in weights {
        if provider_id.trim().is_empty() {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidStrategyConfig {
                    detail: "weighted_split provider identifiers must not be empty",
                },
            ));
        }
        if *weight == 0 {
            return Err(HourglassError::config(
                ConfigErrorKind::InvalidStrategyConfig {
                    detail: "weighted_split weights must all be strictly greater than zero",
                },
            ));
        }
    }
    Ok(())
}

impl RoutingStrategy for WeightedSplitStrategy {
    fn name(&self) -> &'static str {
        "weighted_split"
    }

    fn select_candidates<'a>(
        &self,
        eligible: &[&'a dyn SandboxProvider],
        _req: &CreateSandboxRequest,
    ) -> Result<Vec<&'a dyn SandboxProvider>, HourglassError> {
        let mut pool: Vec<(&'a dyn SandboxProvider, u64)> = Vec::new();

        // Iterate `self.weights` (BTreeMap) for canonical deterministic provider ordering.
        for (provider_id, weight) in &self.weights {
            if *weight == 0 {
                continue;
            }
            if let Some(provider) = eligible
                .iter()
                .copied()
                .find(|candidate| candidate.provider_id() == provider_id.as_str())
            {
                pool.push((provider, u64::from(*weight)));
            }
        }

        if pool.is_empty() {
            return Err(HourglassError::routing(
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::RouteSelect,
            ));
        }

        if pool.len() == 1 {
            return Ok(vec![pool[0].0]);
        }

        // Sequential weighted sampling without replacement over the eligible subset:
        // picks the primary according to normalized eligible weights and orders remaining
        // eligible weighted candidates cleanly behind it.
        let mut ordered = Vec::with_capacity(pool.len());
        let mut step = 0usize;
        while pool.len() > 1 {
            let remaining_total: u64 = pool.iter().map(|(_, w)| *w).sum();
            let ticket = self.sampler.sample_index(remaining_total, step);
            step += 1;

            let mut cumulative = 0u64;
            let mut chosen_idx = pool.len() - 1;
            for (idx, (_, w)) in pool.iter().enumerate() {
                cumulative += *w;
                if ticket < cumulative {
                    chosen_idx = idx;
                    break;
                }
            }

            let (chosen_provider, _) = pool.remove(chosen_idx);
            ordered.push(chosen_provider);
        }

        if let Some((last_provider, _)) = pool.pop() {
            ordered.push(last_provider);
        }

        Ok(ordered)
    }
}

/// Builds a concrete [`RoutingStrategy`] from a declarative [`RoutingStrategySpec`].
///
/// Rejects [`RoutingStrategySpec::Cheapest`] cleanly via [`CheapestStrategy`] in v0.1.0.
pub fn strategy_from_spec(
    spec: &RoutingStrategySpec,
) -> Result<Box<dyn RoutingStrategy>, HourglassError> {
    match spec {
        RoutingStrategySpec::Explicit { provider } => {
            Ok(Box::new(ExplicitStrategy::try_new(provider.clone())?))
        }
        RoutingStrategySpec::FallbackChain { providers } => {
            Ok(Box::new(FallbackChainStrategy::try_new(providers.clone())?))
        }
        RoutingStrategySpec::WeightedSplit { weights } => {
            Ok(Box::new(WeightedSplitStrategy::new(weights.clone())?))
        }
        RoutingStrategySpec::Cheapest => {
            let req = CreateSandboxRequest::command("unused");
            CheapestStrategy.select_candidates(&[], &req)?;
            Err(CheapestStrategy::unwired_error())
        }
    }
}
