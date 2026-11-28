//! Stateless single-line JSONL emitter (`StdoutJsonlSink`) and structured `tracing` telemetry sink.

use std::fmt;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::error::{FailureCode, HourglassError};
use crate::telemetry::scrub::scrub_and_validate_receipt;
use crate::traits::ReceiptSink;
use crate::types::Receipt;

#[derive(Clone)]
enum OutputTarget {
    Stdout,
    Custom(Arc<Mutex<dyn Write + Send>>),
    TracingOnly,
}

/// Stateless structured JSONL [`ReceiptSink`] supporting process `stdout`, custom
/// `Arc<Mutex<dyn Write + Send>>` writers (for deterministic tests), or `tracing`-only emission.
#[derive(Clone)]
pub struct StdoutJsonlSink {
    target: OutputTarget,
}

impl Default for StdoutJsonlSink {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for StdoutJsonlSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match &self.target {
            OutputTarget::Stdout => "stdout",
            OutputTarget::Custom(_) => "custom_writer",
            OutputTarget::TracingOnly => "tracing_only",
        };
        f.debug_struct("StdoutJsonlSink")
            .field("target", &mode)
            .finish()
    }
}

impl StdoutJsonlSink {
    /// Creates a [`StdoutJsonlSink`] writing single-line JSONL receipts to process `stdout`
    /// while also emitting structured `tracing` events.
    pub fn new() -> Self {
        Self {
            target: OutputTarget::Stdout,
        }
    }

    /// Creates a [`StdoutJsonlSink`] writing single-line JSONL receipts to `writer`
    /// (for deterministic capture in tests) while emitting structured `tracing` events.
    pub fn with_writer(writer: Arc<Mutex<dyn Write + Send>>) -> Self {
        Self {
            target: OutputTarget::Custom(writer),
        }
    }

    /// Creates a [`StdoutJsonlSink`] that emits structured `tracing` events without writing to
    /// `stdout` (used for `TelemetrySinkKind::Otel` so stdio protocols remain clean).
    pub fn tracing_only() -> Self {
        Self {
            target: OutputTarget::TracingOnly,
        }
    }

    fn emit_tracing_event(scrubbed: &Receipt) {
        let failure_code = scrubbed.outcome.failure_code.map(|c| c.as_str());
        let diagnostic_step = scrubbed.outcome.diagnostic_step.map(|s| s.as_str());
        tracing::info!(
            target: "hourglass::receipt",
            receipt_id = %scrubbed.receipt_id,
            sandbox_id = scrubbed.sandbox_id.as_deref().unwrap_or(""),
            provider = %scrubbed.provider,
            mode = ?scrubbed.mode,
            operation = ?scrubbed.operation,
            measurement_vantage = ?scrubbed.measurement_vantage,
            cold_start = scrubbed.cold_start,
            ok = scrubbed.outcome.ok,
            failure_code = failure_code.unwrap_or(""),
            diagnostic_step = diagnostic_step.unwrap_or(""),
            vcpu_seconds = scrubbed.resources.vcpu_seconds,
            memory_gb_seconds = scrubbed.resources.memory_gb_seconds,
            catalog_estimated_cost_usd = scrubbed.cost.catalog_estimated_cost_usd,
            provider_reported_cost_usd = scrubbed.cost.provider_reported_cost_usd,
            "hourglass receipt emitted"
        );
    }

    /// Validates, logs via `tracing`, and writes a single-line JSONL representation of `receipt`.
    pub fn write_receipt(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        let scrubbed = scrub_and_validate_receipt(receipt)?;
        let line = serde_json::to_string(&scrubbed)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        if line.contains('\n') || line.contains('\r') {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }

        Self::emit_tracing_event(&scrubbed);

        match &self.target {
            OutputTarget::TracingOnly => Ok(()),
            OutputTarget::Stdout => {
                let stdout = io::stdout();
                let mut handle = stdout.lock();
                handle
                    .write_all(line.as_bytes())
                    .and_then(|()| handle.write_all(b"\n"))
                    .and_then(|()| handle.flush())
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))
            }
            OutputTarget::Custom(writer) => {
                let mut guard = writer
                    .lock()
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
                guard
                    .write_all(line.as_bytes())
                    .and_then(|()| guard.write_all(b"\n"))
                    .and_then(|()| guard.flush())
                    .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))
            }
        }
    }
}

#[async_trait]
impl ReceiptSink for StdoutJsonlSink {
    async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        self.write_receipt(receipt)
    }
}
