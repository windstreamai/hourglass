//! Core traits, types, configuration, routing, telemetry, and provider contracts for `hourglass`.

pub mod adapters;
pub mod config;
pub mod conformance;
pub mod error;
pub mod router;
pub mod telemetry;
pub mod traits;
pub mod types;

pub use config::{
    BlaxelProviderConfig, BoatProviderConfig, CloudflareProviderConfig, DaytonaProviderConfig,
    DaytonaWindowsProviderConfig, DockerProviderConfig, E2bProviderConfig, FlyProviderConfig,
    HourglassConfig, ModalProviderConfig, NamespaceProviderConfig, NamespaceWindowsProviderConfig,
    PricingCatalog, ProviderRateCard, ProvidersConfig, ServerConfig, SmolMachinesProviderConfig,
    TelemetryConfig, TelemetrySinkKind, TensorlakeProviderConfig, DEFAULT_PRICING_CATALOG_VERSION,
};
pub use error::{ConfigErrorKind, DiagnosticStep, FailureCode, FailureFamily, HourglassError};
pub use router::{filter_eligible_providers, CheapestStrategy};
pub use traits::{
    CredentialSource, EnvConfigCredentialSource, GpuRuntimeStateSnapshot, ProviderCredentials,
    ReceiptSink, RequestAuthContext, RoutingStrategy, SandboxProvider,
};
pub use types::{
    canonicalize_gpu_model, is_safe_gpu_model_id, known_gpu_model_vram_gb, resolve_requested_gpu,
    BillingModel, CapabilityDescriptor, CapabilityRequirements, CreateSandboxRequest,
    EgressCapability, EgressPolicy, ExecOutput, ExecRequest, ExecStreamEvent, FileReadResponse,
    FileWriteRequest, GpuSpec, InvalidGpuSpec, IsolationTier, MeasurementVantage, OsEnvironment,
    OutcomeEnvelope, Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptTimings,
    ResourceSpec, RoutingStrategySpec, SandboxHandle, SandboxOperation, SandboxState,
    SandboxStatus, SecretEnvMap, WorkloadMode,
};
