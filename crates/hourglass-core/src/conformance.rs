//! Mode-aware provider conformance harness, mandatory canary-secret scrubbing assertions,
//! and deterministic in-memory [`FakeSandboxProvider`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::Serialize;

use crate::config::DEFAULT_PRICING_CATALOG_VERSION;
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::SandboxProvider;
use crate::types::{
    resolve_requested_gpu, BillingModel, CapabilityDescriptor, CreateSandboxRequest,
    EgressCapability, ExecOutput, ExecRequest, FileReadResponse, FileWriteRequest, GpuSpec,
    IsolationTier, OsEnvironment, OutcomeEnvelope, Receipt, ReceiptCost, ReceiptOutcome,
    ReceiptResources, ReceiptTimings, ResourceSpec, SandboxHandle, SandboxOperation, SandboxState,
    SandboxStatus, SecretEnvMap, WorkloadMode,
};

/// Default canary token injected into guest `SecretEnvMap` and simulated upstream failures.
pub const DEFAULT_CANARY_SECRET: &str = "hg_canary_secret_9f8e7d";

/// Asserts that `canary` never appears in `Debug` or JSON-serialized representations of `value`.
pub fn assert_no_canary_leak<T: fmt::Debug + Serialize>(value: &T, canary: &str, context: &str) {
    assert!(
        !canary.is_empty(),
        "canary secret must be non-empty ({context})"
    );
    let debug_text = format!("{value:?}");
    assert!(
        !debug_text.contains(canary),
        "canary leak detected in Debug representation during {context}"
    );
    let json_text =
        serde_json::to_string(value).expect("serialize value during canary scrubbing check");
    assert!(
        !json_text.contains(canary),
        "canary leak detected in serialized JSON during {context}"
    );
}

/// Asserts that `canary` never appears in `Debug`, `Display`, serialized JSON, or attached
/// failure [`Receipt`] of an [`HourglassError`].
pub fn assert_error_no_canary_leak(err: &HourglassError, canary: &str, context: &str) {
    assert!(
        !canary.is_empty(),
        "canary secret must be non-empty ({context})"
    );
    let debug_text = format!("{err:?}");
    assert!(
        !debug_text.contains(canary),
        "canary leak detected in HourglassError Debug during {context}"
    );
    let display_text = format!("{err}");
    assert!(
        !display_text.contains(canary),
        "canary leak detected in HourglassError Display during {context}"
    );
    let json_text =
        serde_json::to_string(err).expect("serialize HourglassError during canary check");
    assert!(
        !json_text.contains(canary),
        "canary leak detected in HourglassError JSON during {context}"
    );
    if let Some(rcpt) = err.receipt() {
        assert_no_canary_leak(
            rcpt,
            canary,
            &format!("{context} (attached failure Receipt)"),
        );
    }
}

/// Runs the imperative `Command`-mode conformance suite (`create` -> `write_file` -> `read_file` ->
/// `exec` -> `status` -> `destroy`) against `provider`, verifying `in_path` telemetry receipts and
/// canary redaction at every step.
pub async fn run_command_conformance(
    provider: &dyn SandboxProvider,
    test_image: &str,
) -> Result<Vec<Receipt>, HourglassError> {
    if !provider.capabilities().command_mode {
        return Err(HourglassError::config(
            ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: provider.provider_id().to_string(),
                mode: WorkloadMode::Command,
            },
        ));
    }

    let canary = DEFAULT_CANARY_SECRET;
    let mut receipts = Vec::new();

    let mut create_req = CreateSandboxRequest::command(test_image);
    create_req
        .env
        .insert("HOURGLASS_CONFORMANCE_CANARY", canary);
    assert_no_canary_leak(&create_req, canary, "command create request");

    let created = provider.create(&create_req).await?;
    assert_no_canary_leak(&created, canary, "command create envelope");
    assert_eq!(created.data.mode, WorkloadMode::Command);
    assert_eq!(created.data.state, SandboxState::Running);
    assert_eq!(created.receipt.mode, WorkloadMode::Command);
    assert_eq!(created.receipt.operation, SandboxOperation::Create);
    assert_eq!(
        created.receipt.measurement_vantage,
        WorkloadMode::Command.measurement_vantage()
    );
    assert!(created.receipt.outcome.ok);
    let sandbox_id = created.data.sandbox_id.clone();
    receipts.push(created.receipt);

    let file_payload = b"hello hourglass command conformance\x00\xff".to_vec();
    let write_req = FileWriteRequest {
        path: "/workspace/conformance.bin".to_string(),
        contents: file_payload.clone(),
    };
    let written = provider.write_file(&sandbox_id, &write_req).await?;
    assert_no_canary_leak(&written, canary, "command write_file envelope");
    assert_eq!(written.receipt.operation, SandboxOperation::WriteFile);
    assert_eq!(
        written.receipt.measurement_vantage,
        WorkloadMode::Command.measurement_vantage()
    );
    assert!(written.receipt.outcome.ok);
    receipts.push(written.receipt);

    let read_back = provider
        .read_file(&sandbox_id, "/workspace/conformance.bin")
        .await?;
    assert_no_canary_leak(&read_back, canary, "command read_file envelope");
    assert_eq!(read_back.data.contents, file_payload);
    assert_eq!(read_back.receipt.operation, SandboxOperation::ReadFile);
    assert_eq!(
        read_back.receipt.measurement_vantage,
        WorkloadMode::Command.measurement_vantage()
    );
    receipts.push(read_back.receipt);

    let mut exec_req = if provider.capabilities().os_environment == OsEnvironment::Windows {
        ExecRequest::new([
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Write('conformance-ok')",
        ])
    } else {
        ExecRequest::new(["/bin/sh", "-c", "printf 'conformance-ok'"])
    };
    exec_req.env.insert("EXEC_CANARY", canary);
    assert_no_canary_leak(&exec_req, canary, "command exec request");

    let executed = provider.exec(&sandbox_id, &exec_req).await?;
    assert_no_canary_leak(&executed, canary, "command exec envelope");
    assert_eq!(executed.data.exit_code, 0);
    assert_eq!(executed.data.stdout_utf8_lossy(), "conformance-ok");
    assert_eq!(executed.receipt.operation, SandboxOperation::Exec);
    assert_eq!(
        executed.receipt.measurement_vantage,
        WorkloadMode::Command.measurement_vantage()
    );
    assert!(executed.receipt.outcome.ok);
    receipts.push(executed.receipt);

    let status = provider.status(&sandbox_id).await?;
    assert_no_canary_leak(&status, canary, "command status envelope");
    assert_eq!(status.data.state, SandboxState::Running);
    if let Some(ref res) = status.data.resources {
        assert!(
            res.vcpu.is_finite() && res.vcpu > 0.0 && res.memory_mb > 0,
            "populated SandboxStatus.resources must be positive and finite in Command status()"
        );
    }
    assert_eq!(status.receipt.operation, SandboxOperation::Status);
    assert_eq!(
        status.receipt.measurement_vantage,
        WorkloadMode::Command.measurement_vantage()
    );
    receipts.push(status.receipt);

    let destroyed = provider.destroy(&sandbox_id).await?;
    assert_no_canary_leak(&destroyed, canary, "command destroy envelope");
    assert_eq!(destroyed.receipt.operation, SandboxOperation::Destroy);
    assert_eq!(
        destroyed.receipt.measurement_vantage,
        WorkloadMode::Command.measurement_vantage()
    );
    assert!(destroyed.receipt.outcome.ok);
    receipts.push(destroyed.receipt);

    for rcpt in &receipts {
        assert_eq!(rcpt.mode, WorkloadMode::Command);
        assert_eq!(
            rcpt.measurement_vantage,
            rcpt.mode.measurement_vantage(),
            "Command receipt measurement_vantage must equal WorkloadMode::Command.measurement_vantage()"
        );
    }

    Ok(receipts)
}

/// Runs the outbound `Worker`-mode conformance suite (`spawn_worker` -> `status` -> `drain` ->
/// `destroy`) against `provider`, verifying `out_of_band` telemetry receipts and canary redaction.
pub async fn run_worker_conformance(
    provider: &dyn SandboxProvider,
    test_image: &str,
    entrypoint: Vec<String>,
) -> Result<Vec<Receipt>, HourglassError> {
    if !provider.capabilities().worker_mode {
        return Err(HourglassError::config(
            ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: provider.provider_id().to_string(),
                mode: WorkloadMode::Worker,
            },
        ));
    }

    let canary = DEFAULT_CANARY_SECRET;
    let mut receipts = Vec::new();

    let mut worker_req = CreateSandboxRequest::worker(test_image, entrypoint);
    worker_req.env.insert("WORKER_SESSION_TOKEN", canary);
    worker_req.drain_grace_secs = Some(5);
    assert_no_canary_leak(&worker_req, canary, "worker spawn request");

    let spawned = provider.spawn_worker(&worker_req).await?;
    assert_no_canary_leak(&spawned, canary, "worker spawn envelope");
    assert_eq!(spawned.data.mode, WorkloadMode::Worker);
    assert_eq!(spawned.data.state, SandboxState::Running);
    assert_eq!(spawned.receipt.mode, WorkloadMode::Worker);
    assert_eq!(
        spawned.receipt.measurement_vantage,
        WorkloadMode::Worker.measurement_vantage()
    );
    assert!(spawned.receipt.outcome.ok);
    let sandbox_id = spawned.data.sandbox_id.clone();
    receipts.push(spawned.receipt);

    let status = provider.status(&sandbox_id).await?;
    assert_no_canary_leak(&status, canary, "worker status envelope");
    assert_eq!(status.data.mode, WorkloadMode::Worker);
    assert_eq!(status.data.state, SandboxState::Running);
    if let Some(ref res) = status.data.resources {
        assert!(
            res.vcpu.is_finite() && res.vcpu > 0.0 && res.memory_mb > 0,
            "populated SandboxStatus.resources must be positive and finite in Worker status()"
        );
    }
    assert_eq!(
        status.receipt.measurement_vantage,
        WorkloadMode::Worker.measurement_vantage()
    );
    receipts.push(status.receipt);

    let drained = provider.drain(&sandbox_id).await?;
    assert_no_canary_leak(&drained, canary, "worker drain envelope");
    assert!(matches!(
        drained.data.state,
        SandboxState::Draining | SandboxState::Stopped
    ));
    if let Some(ref res) = drained.data.resources {
        assert!(
            res.vcpu.is_finite() && res.vcpu > 0.0 && res.memory_mb > 0,
            "populated SandboxStatus.resources must be positive and finite in Worker drain()"
        );
    }
    assert_eq!(drained.receipt.operation, SandboxOperation::Drain);
    assert_eq!(
        drained.receipt.measurement_vantage,
        WorkloadMode::Worker.measurement_vantage()
    );
    assert!(drained.receipt.outcome.ok);
    receipts.push(drained.receipt);

    let destroyed = provider.destroy(&sandbox_id).await?;
    assert_no_canary_leak(&destroyed, canary, "worker destroy envelope");
    assert_eq!(destroyed.receipt.operation, SandboxOperation::Destroy);
    assert_eq!(
        destroyed.receipt.measurement_vantage,
        WorkloadMode::Worker.measurement_vantage()
    );
    assert!(destroyed.receipt.outcome.ok);
    receipts.push(destroyed.receipt);

    for rcpt in &receipts {
        assert_eq!(rcpt.mode, WorkloadMode::Worker);
        assert_eq!(
            rcpt.measurement_vantage,
            rcpt.mode.measurement_vantage(),
            "Worker receipt measurement_vantage must equal WorkloadMode::Worker.measurement_vantage()"
        );
    }

    Ok(receipts)
}

/// Runs the mode-aware conformance suite across every mode advertised by `provider.capabilities()`
/// and verifies that unadvertised modes fail fast with `CapabilityUnsatisfied`.
pub async fn run_mode_aware_conformance(
    provider: &dyn SandboxProvider,
    test_image: &str,
) -> Result<Vec<Receipt>, HourglassError> {
    let mut receipts = Vec::new();
    let caps = provider.capabilities().clone();

    if caps.command_mode {
        receipts.extend(run_command_conformance(provider, test_image).await?);
    } else {
        let req = CreateSandboxRequest::command(test_image);
        let err = provider
            .create(&req)
            .await
            .expect_err("provider with command_mode=false must reject Command create");
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
    }

    let worker_entrypoint = if caps.os_environment == OsEnvironment::Windows {
        vec![
            "powershell.exe".into(),
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            "Start-Sleep -Seconds 30".into(),
        ]
    } else {
        vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()]
    };

    if caps.worker_mode {
        receipts.extend(run_worker_conformance(provider, test_image, worker_entrypoint).await?);
    } else {
        let req = CreateSandboxRequest::worker(test_image, worker_entrypoint);
        let err = provider
            .spawn_worker(&req)
            .await
            .expect_err("provider with worker_mode=false must reject spawn_worker");
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
    }

    Ok(receipts)
}

/// Mandatory canary-secret scrubbing conformance suite.
///
/// Injects `canary` into guest `SecretEnvMap` on both healthy operations (`provider`) and
/// simulated upstream HTTP/daemon error paths (`failing_provider`), asserting zero occurrences
/// of `canary` in `Debug`, `Display`, and serialized JSON of requests, statuses, errors, and `Receipt`s.
pub async fn run_canary_scrubbing_conformance(
    provider: &dyn SandboxProvider,
    failing_provider: &dyn SandboxProvider,
    test_image: &str,
    canary: &str,
) -> Result<(), HourglassError> {
    let mut env = SecretEnvMap::new();
    env.insert("CANARY_SECRET_KEY", canary);
    assert_no_canary_leak(&env, canary, "SecretEnvMap direct check");
    assert_eq!(
        env.expose_for_guest_injection()
            .get("CANARY_SECRET_KEY")
            .map(String::as_str),
        Some(canary)
    );

    let mut req = CreateSandboxRequest::command(test_image);
    req.env = env;
    assert_no_canary_leak(&req, canary, "CreateSandboxRequest check");

    if provider.capabilities().command_mode {
        let created = provider.create(&req).await?;
        assert_no_canary_leak(&created, canary, "healthy provider create");
        let status = provider.status(&created.data.sandbox_id).await?;
        assert_no_canary_leak(&status, canary, "healthy provider status");
        let destroyed = provider.destroy(&created.data.sandbox_id).await?;
        assert_no_canary_leak(&destroyed, canary, "healthy provider destroy");
    }

    let upstream_err = failing_provider
        .create(&req)
        .await
        .expect_err("failing_provider must return an error on create");
    assert_error_no_canary_leak(
        &upstream_err,
        canary,
        "simulated upstream failure on create",
    );

    Ok(())
}

/// Simulated upstream failure behavior for [`FakeSandboxProvider`].
#[derive(Debug, Clone)]
pub struct FakeFailureInjection {
    pub status_code: u16,
    pub step: DiagnosticStep,
    /// Raw upstream body (e.g. containing a canary secret) that the adapter receives and MUST scrub.
    pub raw_upstream_body: String,
}

#[derive(Debug, Clone)]
struct FakeSandboxEntry {
    mode: WorkloadMode,
    state: SandboxState,
    resources: ResourceSpec,
    files: BTreeMap<String, Vec<u8>>,
    /// Stored internally to simulate a guest container runtime, never echoed in status/errors/receipts.
    _guest_env: BTreeMap<String, String>,
}

/// Deterministic in-memory [`SandboxProvider`] implementation for unit, router, and conformance tests.
pub struct FakeSandboxProvider {
    capabilities: CapabilityDescriptor,
    billing_model: BillingModel,
    failure_injection: Option<FakeFailureInjection>,
    sandboxes: Arc<Mutex<BTreeMap<String, FakeSandboxEntry>>>,
}

impl FakeSandboxProvider {
    /// Creates an in-memory provider supporting both `Command` and `Worker` modes.
    pub fn new(provider_id: impl Into<String>) -> Self {
        let id = provider_id.into();
        Self {
            capabilities: CapabilityDescriptor {
                provider_id: id,
                os_environment: OsEnvironment::Linux,
                isolation_tier: IsolationTier::Container,
                egress_modes: vec![
                    EgressCapability::None,
                    EgressCapability::Allowlist,
                    EgressCapability::Full,
                ],
                secret_proxy_supported: false,
                zero_ambient_credentials: true,
                warm_pool_supported: false,
                snapshot_pause_supported: false,
                command_mode: true,
                worker_mode: true,
                gpu_models: Vec::new(),
                max_gpus: 0,
            },
            billing_model: BillingModel::Local,
            failure_injection: None,
            sandboxes: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Creates a [`FakeSandboxProvider`] with a custom [`CapabilityDescriptor`].
    pub fn with_capabilities(
        capabilities: CapabilityDescriptor,
        billing_model: BillingModel,
    ) -> Self {
        Self {
            capabilities,
            billing_model,
            failure_injection: None,
            sandboxes: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Configures simulated upstream failure responses (including raw body text to verify scrubbing).
    pub fn with_failure_injection(mut self, injection: FakeFailureInjection) -> Self {
        self.failure_injection = Some(injection);
        self
    }

    fn make_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        let duration_ms = timings
            .exec_ms
            .or(timings.provision_ms)
            .or(timings.file_io_ms)
            .or(timings.drain_ms)
            .or(timings.teardown_ms)
            .unwrap_or(1);
        let resources = ReceiptResources::from_spec_and_duration_ms(resources_spec, duration_ms);
        Receipt::new(
            sandbox_id,
            self.capabilities.provider_id.clone(),
            mode,
            operation,
            matches!(
                operation,
                SandboxOperation::Create | SandboxOperation::SpawnWorker
            ),
            timings,
            resources,
            ReceiptCost {
                billing_model: self.billing_model,
                pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
                catalog_estimated_cost_usd: 0.0,
                provider_reported_cost_usd: None,
            },
            outcome,
        )
    }

    fn check_failure_injection(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources: &ResourceSpec,
    ) -> Result<(), HourglassError> {
        if let Some(inj) = &self.failure_injection {
            // Simulate receiving `inj.raw_upstream_body` from upstream HTTP and deliberately
            // discarding the raw body while mapping status -> bounded FailureCode + Receipt.
            let _discarded_upstream_body = inj.raw_upstream_body.len();
            let base_err = HourglassError::from_upstream_status(
                &self.capabilities.provider_id,
                inj.status_code,
                inj.step,
            );
            let receipt = self.make_receipt(
                sandbox_id,
                mode,
                operation,
                resources,
                ReceiptTimings::default(),
                base_err.to_receipt_outcome(),
            );
            return Err(base_err.with_receipt(receipt));
        }
        Ok(())
    }

    fn validate_workspace_path(path: &str) -> Result<(), HourglassError> {
        if path.contains('\0')
            || !path.starts_with("/workspace")
            || path.split('/').any(|seg| seg == "..")
        {
            return Err(HourglassError::config(ConfigErrorKind::InvalidSandboxPath));
        }
        Ok(())
    }
}

#[async_trait]
impl SandboxProvider for FakeSandboxProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        if !self.capabilities.supports_mode(req.mode) {
            return Err(HourglassError::config(
                ConfigErrorKind::UnsupportedWorkloadMode {
                    provider_id: self.capabilities.provider_id.clone(),
                    mode: req.mode,
                },
            ));
        }

        let op = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };

        let mut allocated_resources = req.resources.clone();
        match resolve_requested_gpu(req) {
            Ok(Some(gpu)) => {
                if !self.capabilities.satisfies_gpu(&gpu) {
                    let base_err = HourglassError::provider(
                        &self.capabilities.provider_id,
                        FailureCode::CapabilityUnsatisfied,
                        DiagnosticStep::CapabilityGate,
                    );
                    let receipt = self.make_receipt(
                        None,
                        req.mode,
                        op,
                        &req.resources,
                        ReceiptTimings::default(),
                        base_err.to_receipt_outcome(),
                    );
                    return Err(base_err.with_receipt(receipt));
                }
                let selected_model = self.capabilities.select_gpu_model(&gpu);
                allocated_resources.gpu = Some(GpuSpec {
                    model: selected_model,
                    count: gpu.count,
                    min_vram_gb: gpu.min_vram_gb,
                });
            }
            Ok(None) => {}
            Err(_) => {
                let base_err = HourglassError::provider(
                    &self.capabilities.provider_id,
                    FailureCode::CapabilityUnsatisfied,
                    DiagnosticStep::CapabilityGate,
                );
                let receipt = self.make_receipt(
                    None,
                    req.mode,
                    op,
                    &req.resources,
                    ReceiptTimings::default(),
                    base_err.to_receipt_outcome(),
                );
                return Err(base_err.with_receipt(receipt));
            }
        }

        self.check_failure_injection(None, req.mode, op, &allocated_resources)?;

        let sandbox_id = CreateSandboxRequest::new_sandbox_id();
        let entry = FakeSandboxEntry {
            mode: req.mode,
            state: SandboxState::Running,
            resources: allocated_resources.clone(),
            files: BTreeMap::new(),
            _guest_env: req.env.expose_for_guest_injection().clone(),
        };
        self.sandboxes
            .lock()
            .expect("fake sandbox lock")
            .insert(sandbox_id.clone(), entry);

        let handle = SandboxHandle {
            sandbox_id: sandbox_id.clone(),
            provider_id: self.capabilities.provider_id.clone(),
            mode: req.mode,
            state: SandboxState::Running,
            provider_instance_id: Some(format!("fake-{sandbox_id}")),
        };
        let receipt = self.make_receipt(
            Some(sandbox_id),
            req.mode,
            op,
            &allocated_resources,
            ReceiptTimings {
                provision_ms: Some(5),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(handle, receipt))
    }

    async fn exec(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let (mode, resources) = {
            let guard = self.sandboxes.lock().expect("fake sandbox lock");
            let entry = guard.get(sandbox_id).ok_or_else(|| {
                HourglassError::config(ConfigErrorKind::SandboxNotFound {
                    provider_id: self.capabilities.provider_id.clone(),
                    sandbox_id: sandbox_id.to_string(),
                })
            })?;
            if entry.mode != WorkloadMode::Command {
                return Err(HourglassError::config(
                    ConfigErrorKind::UnsupportedWorkloadMode {
                        provider_id: self.capabilities.provider_id.clone(),
                        mode: WorkloadMode::Command,
                    },
                ));
            }
            (entry.mode, entry.resources.clone())
        };

        self.check_failure_injection(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Exec,
            &resources,
        )?;

        let _injected_exec_env = req.env.expose_for_guest_injection();
        let stdout = simulate_shell_argv(&req.argv);
        let output = ExecOutput {
            exit_code: 0,
            stdout,
            stderr: Vec::new(),
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::Exec,
            &resources,
            ReceiptTimings {
                exec_ms: Some(2),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(output, receipt))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        Self::validate_workspace_path(&req.path)?;
        let resources = {
            let mut guard = self.sandboxes.lock().expect("fake sandbox lock");
            let entry = guard.get_mut(sandbox_id).ok_or_else(|| {
                HourglassError::config(ConfigErrorKind::SandboxNotFound {
                    provider_id: self.capabilities.provider_id.clone(),
                    sandbox_id: sandbox_id.to_string(),
                })
            })?;
            entry.files.insert(req.path.clone(), req.contents.clone());
            entry.resources.clone()
        };

        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &resources,
            ReceiptTimings {
                file_io_ms: Some(1),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }

    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        Self::validate_workspace_path(path)?;
        let (contents, resources) = {
            let guard = self.sandboxes.lock().expect("fake sandbox lock");
            let entry = guard.get(sandbox_id).ok_or_else(|| {
                HourglassError::config(ConfigErrorKind::SandboxNotFound {
                    provider_id: self.capabilities.provider_id.clone(),
                    sandbox_id: sandbox_id.to_string(),
                })
            })?;
            let bytes = entry.files.get(path).cloned().ok_or_else(|| {
                HourglassError::provider(
                    &self.capabilities.provider_id,
                    FailureCode::FileIoError,
                    DiagnosticStep::FileIo,
                )
            })?;
            (bytes, entry.resources.clone())
        };

        let resp = FileReadResponse {
            path: path.to_string(),
            contents,
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &resources,
            ReceiptTimings {
                file_io_ms: Some(1),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(resp, receipt))
    }

    async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let (mode, state, resources) = {
            let guard = self.sandboxes.lock().expect("fake sandbox lock");
            let entry = guard.get(sandbox_id).ok_or_else(|| {
                HourglassError::config(ConfigErrorKind::SandboxNotFound {
                    provider_id: self.capabilities.provider_id.clone(),
                    sandbox_id: sandbox_id.to_string(),
                })
            })?;
            (entry.mode, entry.state, entry.resources.clone())
        };

        let status = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: self.capabilities.provider_id.clone(),
            mode,
            state,
            exit_code: None,
            active_duration_ms: Some(10),
            failure_code: None,
            resources: Some(resources.clone()),
            peak_memory_mb: None,
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Status,
            &resources,
            ReceiptTimings {
                active_duration_ms: Some(10),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        if !self.capabilities.worker_mode {
            return Err(HourglassError::config(
                ConfigErrorKind::UnsupportedWorkloadMode {
                    provider_id: self.capabilities.provider_id.clone(),
                    mode: WorkloadMode::Worker,
                },
            ));
        }

        let (mode, resources) = {
            let mut guard = self.sandboxes.lock().expect("fake sandbox lock");
            let entry = guard.get_mut(sandbox_id).ok_or_else(|| {
                HourglassError::config(ConfigErrorKind::SandboxNotFound {
                    provider_id: self.capabilities.provider_id.clone(),
                    sandbox_id: sandbox_id.to_string(),
                })
            })?;
            entry.state = SandboxState::Draining;
            (entry.mode, entry.resources.clone())
        };

        let status = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: self.capabilities.provider_id.clone(),
            mode,
            state: SandboxState::Draining,
            exit_code: None,
            active_duration_ms: Some(15),
            failure_code: None,
            resources: Some(resources.clone()),
            peak_memory_mb: None,
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Drain,
            &resources,
            ReceiptTimings {
                drain_ms: Some(3),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(status, receipt))
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let (mode, resources) = {
            let mut guard = self.sandboxes.lock().expect("fake sandbox lock");
            let entry = guard.remove(sandbox_id).ok_or_else(|| {
                HourglassError::config(ConfigErrorKind::SandboxNotFound {
                    provider_id: self.capabilities.provider_id.clone(),
                    sandbox_id: sandbox_id.to_string(),
                })
            })?;
            (entry.mode, entry.resources)
        };

        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            mode,
            SandboxOperation::Destroy,
            &resources,
            ReceiptTimings {
                teardown_ms: Some(2),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new((), receipt))
    }
}

fn simulate_shell_argv(argv: &[String]) -> Vec<u8> {
    if argv.len() >= 3 && argv[1] == "-c" {
        let script = argv[2].trim();
        if let Some(rest) = script.strip_prefix("printf ") {
            return rest
                .trim_matches('\'')
                .trim_matches('"')
                .as_bytes()
                .to_vec();
        }
        if let Some(rest) = script.strip_prefix("echo ") {
            let mut out = rest
                .trim_matches('\'')
                .trim_matches('"')
                .as_bytes()
                .to_vec();
            out.push(b'\n');
            return out;
        }
    }
    if argv
        .first()
        .is_some_and(|exe| exe.eq_ignore_ascii_case("powershell.exe"))
    {
        if let Some(cmd_idx) = argv.iter().position(|a| a.eq_ignore_ascii_case("-Command")) {
            if let Some(script) = argv.get(cmd_idx + 1).map(|s| s.trim()) {
                if let Some(inner) = script
                    .strip_prefix("[Console]::Write(")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    return inner
                        .trim()
                        .trim_matches('\'')
                        .trim_matches('"')
                        .as_bytes()
                        .to_vec();
                }
            }
        }
    }
    if argv.len() >= 3
        && argv[0].eq_ignore_ascii_case("cmd.exe")
        && argv[1].eq_ignore_ascii_case("/c")
    {
        if let Some(rest) = argv[2].trim().strip_prefix("echo ") {
            let mut out = rest.as_bytes().to_vec();
            out.extend_from_slice(b"\r\n");
            return out;
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_provider_passes_both_command_and_worker_conformance_suites() {
        let provider = FakeSandboxProvider::new("fake-dual");
        let receipts = run_mode_aware_conformance(&provider, "alpine:3.20")
            .await
            .expect("dual-mode conformance passes");
        // 6 Command receipts + 4 Worker receipts = 10 receipts total
        assert_eq!(receipts.len(), 10);
    }

    #[tokio::test]
    async fn command_only_provider_passes_mode_aware_conformance_and_rejects_worker_mode() {
        let caps = CapabilityDescriptor {
            provider_id: "fake-e2b-like".to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: false,
            gpu_models: Vec::new(),
            max_gpus: 0,
        };
        let provider = FakeSandboxProvider::with_capabilities(caps, BillingModel::Uptime);
        let receipts = run_mode_aware_conformance(&provider, "ubuntu:24.04")
            .await
            .expect("command-only mode-aware conformance passes");
        assert_eq!(receipts.len(), 6);
    }

    #[tokio::test]
    async fn mandatory_canary_scrubbing_conformance_passes_even_with_canary_in_upstream_500() {
        let canary = DEFAULT_CANARY_SECRET;
        let healthy = FakeSandboxProvider::new("fake-healthy");
        let failing = FakeSandboxProvider::new("fake-upstream-500").with_failure_injection(
            FakeFailureInjection {
                status_code: 502,
                step: DiagnosticStep::Provision,
                raw_upstream_body: format!(
                    "upstream container boot crash: env WORKER_TOKEN={canary} leaked in stacktrace"
                ),
            },
        );

        run_canary_scrubbing_conformance(&healthy, &failing, "alpine:3.20", canary)
            .await
            .expect("canary scrubbing conformance passes");
    }
}
