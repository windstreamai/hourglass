//! Stateless NDJSON / JSON HTTP webhook [`ReceiptSink`] (`HttpReceiptSink`).
//!
//! Performs zero local disk writes, enforces [`scrub_and_validate_receipt`] before every outbound
//! request, attaches optional `Authorization: Bearer <token>`, bounds request latency, and
//! discards upstream HTTP response bodies so webhook error text never leaks into [`HourglassError`].

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Url};

use crate::error::{FailureCode, HourglassError};
use crate::telemetry::scrub::scrub_and_validate_receipt;
use crate::traits::ReceiptSink;
use crate::types::Receipt;

/// Default outbound HTTP timeout for [`HttpReceiptSink`] webhook delivery.
pub const DEFAULT_HTTP_SINK_TIMEOUT: Duration = Duration::from_secs(5);

const REDACTED_TOKEN: &str = "[REDACTED]";

/// Wire format used by [`HttpReceiptSink`] when posting receipt payloads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HttpPayloadFormat {
    /// Newline-delimited JSON (`application/x-ndjson`, single-line JSON terminated with `\n`).
    #[default]
    Ndjson,
    /// Standard JSON object (`application/json`).
    Json,
}

impl HttpPayloadFormat {
    const fn content_type(self) -> &'static str {
        match self {
            Self::Ndjson => "application/x-ndjson",
            Self::Json => "application/json",
        }
    }
}

/// Outbound HTTP/NDJSON webhook [`ReceiptSink`] with zero local disk persistence.
#[derive(Clone)]
pub struct HttpReceiptSink {
    endpoint_url: Url,
    bearer_token: Option<String>,
    timeout: Duration,
    format: HttpPayloadFormat,
    client: Client,
}

impl fmt::Debug for HttpReceiptSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut redacted_url = self.endpoint_url.clone();
        let _ = redacted_url.set_username("");
        let _ = redacted_url.set_password(None);
        redacted_url.set_query(None);
        f.debug_struct("HttpReceiptSink")
            .field("endpoint_url", &redacted_url.as_str())
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| REDACTED_TOKEN),
            )
            .field("timeout", &self.timeout)
            .field("format", &self.format)
            .finish()
    }
}

impl HttpReceiptSink {
    /// Constructs an [`HttpReceiptSink`] posting scrubbed receipts to `endpoint_url` with a
    /// bounded [`DEFAULT_HTTP_SINK_TIMEOUT`] (5s) timeout and [`HttpPayloadFormat::Ndjson`].
    pub fn new(endpoint_url: impl AsRef<str>) -> Result<Self, HourglassError> {
        let parsed = Url::parse(endpoint_url.as_ref().trim())
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }

        let client = Client::builder()
            .timeout(DEFAULT_HTTP_SINK_TIMEOUT)
            .build()
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;

        Ok(Self {
            endpoint_url: parsed,
            bearer_token: None,
            timeout: DEFAULT_HTTP_SINK_TIMEOUT,
            format: HttpPayloadFormat::Ndjson,
            client,
        })
    }

    /// Attaches an optional `Authorization: Bearer <token>` header to outbound webhook POSTs.
    /// Empty or whitespace-only tokens are rejected.
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Result<Self, HourglassError> {
        let trimmed = token.into().trim().to_string();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            return Err(HourglassError::telemetry(FailureCode::AuthFailed));
        }
        self.bearer_token = Some(trimmed);
        Ok(self)
    }

    /// Overrides the per-request HTTP timeout (must be strictly positive).
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, HourglassError> {
        if timeout.is_zero() {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
        self.timeout = timeout;
        self.client = Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        Ok(self)
    }

    /// Configures the wire format (`Ndjson` or `Json`) for single-receipt `emit` calls.
    pub fn with_format(mut self, format: HttpPayloadFormat) -> Self {
        self.format = format;
        self
    }

    /// Emits a batch of receipts in a single `application/x-ndjson` HTTP `POST` after validating
    /// every receipt in the batch before egress.
    pub async fn emit_batch(&self, receipts: &[Receipt]) -> Result<(), HourglassError> {
        if receipts.is_empty() {
            return Ok(());
        }
        let mut body = String::new();
        for receipt in receipts {
            let scrubbed = scrub_and_validate_receipt(receipt)?;
            let line = serde_json::to_string(&scrubbed)
                .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
            if line.contains('\n') || line.contains('\r') {
                return Err(HourglassError::telemetry(FailureCode::InternalError));
            }
            body.push_str(&line);
            body.push('\n');
        }
        self.post_payload(body, HttpPayloadFormat::Ndjson.content_type())
            .await
    }

    async fn post_payload(
        &self,
        body: String,
        content_type: &'static str,
    ) -> Result<(), HourglassError> {
        let mut req = self
            .client
            .post(self.endpoint_url.clone())
            .timeout(self.timeout)
            .header(CONTENT_TYPE, content_type)
            .body(body);

        if let Some(token) = &self.bearer_token {
            req = req.bearer_auth(token);
        }

        let resp = req.send().await.map_err(|err| {
            if err.is_timeout() {
                HourglassError::telemetry(FailureCode::ProvisionTimeout)
            } else {
                HourglassError::telemetry(FailureCode::NetworkBlocked)
            }
        })?;

        let status = resp.status().as_u16();
        // Drain/drop response without ever storing or formatting upstream body text.
        drop(resp);

        if (200..300).contains(&status) {
            return Ok(());
        }

        let code = match status {
            401 | 403 => FailureCode::AuthFailed,
            429 => FailureCode::QuotaExceeded,
            408 | 504 => FailureCode::ProvisionTimeout,
            500..=599 => FailureCode::Provider5xx,
            _ => FailureCode::InternalError,
        };
        let mut err = HourglassError::telemetry(code);
        err.upstream_status = Some(status);
        Err(err)
    }
}

#[async_trait]
impl ReceiptSink for HttpReceiptSink {
    async fn emit(&self, receipt: &Receipt) -> Result<(), HourglassError> {
        let scrubbed = scrub_and_validate_receipt(receipt)?;
        let mut body = serde_json::to_string(&scrubbed)
            .map_err(|_| HourglassError::telemetry(FailureCode::InternalError))?;
        if body.contains('\n') || body.contains('\r') {
            return Err(HourglassError::telemetry(FailureCode::InternalError));
        }
        if self.format == HttpPayloadFormat::Ndjson {
            body.push('\n');
        }
        self.post_payload(body, self.format.content_type()).await
    }
}
