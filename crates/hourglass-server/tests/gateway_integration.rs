//! End-to-end integration tests for `hourglass-server` (`GatewayService`, Axum HTTP/SSE, auth,
//! BYOK rejection, canary scrubbing, and OpenAPI 3.1.0 byte-for-byte & schema parity).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use futures::future::BoxFuture;
use futures::stream::{self, StreamExt};
use hourglass_core::adapters::cloudflare::ExecEventStream;
use hourglass_core::conformance::{
    assert_no_canary_leak, FakeFailureInjection, FakeSandboxProvider, DEFAULT_CANARY_SECRET,
};
use hourglass_core::telemetry::{LocalLedgerSink, ReceiptFilter};
use hourglass_core::{
    BillingModel, CapabilityDescriptor, DiagnosticStep, EgressCapability, ExecOutput, ExecRequest,
    ExecStreamEvent, FailureCode, HourglassConfig, HourglassError, IsolationTier,
    MeasurementVantage, OsEnvironment, OutcomeEnvelope, PricingCatalog, Receipt, SandboxHandle,
    SandboxOperation, SandboxProvider, SandboxState, SandboxStatus, TelemetrySinkKind,
    WorkloadMode,
};
use hourglass_server::{
    build_openapi_document, openapi_json_string, serve_listener, ApiErrorResponse,
    CreateSandboxApiRequest, DestroyAck, ExecStreamChunkPayload, ExecStreamExitPayload,
    FileReadApiResponse, FileWriteAck, GatewayAuthConfig, GatewayService, HealthResponse,
    ProvidersListResponse, StatsResponse, StreamingExecBackend, HEADER_HOURGLASS_PROVIDER_KEY,
    HEADER_PROVIDER_API_KEY,
};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Notify;

fn workspace_openapi_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../openapi.json")
}

async fn spawn_test_gateway(
    service: Arc<GatewayService>,
    auth: GatewayAuthConfig,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral TCP listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, service, auth).await;
    });
    (base_url, handle)
}

fn make_test_service_with_providers(
    providers: Vec<Arc<dyn SandboxProvider>>,
) -> (Arc<GatewayService>, Arc<LocalLedgerSink>) {
    let mut cfg = HourglassConfig::default();
    if let Some(first) = providers.first() {
        cfg.default_strategy = hourglass_core::RoutingStrategySpec::Explicit {
            provider: first.provider_id().to_string(),
        };
    }
    let catalog = PricingCatalog::builtin().expect("builtin pricing catalog");
    let ledger = Arc::new(LocalLedgerSink::in_memory().expect("in-memory sqlite ledger"));
    let service =
        GatewayService::with_ledger_and_providers(cfg, catalog, providers, Arc::clone(&ledger))
            .expect("construct GatewayService");
    (Arc::new(service), ledger)
}

/// Minimal recursive OpenAPI 3.1 / JSON Schema validator used to verify live HTTP responses
/// against `#/components/schemas/*` definitions in `openapi.json`.
fn assert_matches_openapi_schema(root_doc: &Value, schema: &Value, instance: &Value, ctx: &str) {
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        let target_name = ref_str
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unsupported $ref `{ref_str}` at {ctx}"));
        let target = &root_doc["components"]["schemas"][target_name];
        assert!(
            !target.is_null(),
            "missing OpenAPI component schema `{target_name}` referenced at {ctx}"
        );
        assert_matches_openapi_schema(root_doc, target, instance, &format!("{ctx}->{target_name}"));
        return;
    }

    if let Some(one_of) = schema.get("oneOf").and_then(Value::as_array) {
        let matched = one_of.iter().any(|candidate| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_matches_openapi_schema(root_doc, candidate, instance, ctx);
            }))
            .is_ok()
        });
        assert!(
            matched,
            "value {instance} did not match any branch of oneOf at {ctx}"
        );
        return;
    }

    if let Some(type_val) = schema.get("type") {
        let allowed_types: Vec<&str> = match type_val {
            Value::String(s) => vec![s.as_str()],
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
            other => panic!("unexpected `type` definition {other} at {ctx}"),
        };

        let type_ok = allowed_types.iter().any(|t| match *t {
            "null" => instance.is_null(),
            "boolean" => instance.is_boolean(),
            "string" => instance.is_string(),
            "integer" => instance.is_i64() || instance.is_u64(),
            "number" => instance.is_number(),
            "array" => instance.is_array(),
            "object" => instance.is_object(),
            other => panic!("unknown OpenAPI type `{other}` at {ctx}"),
        });
        assert!(
            type_ok,
            "expected type {allowed_types:?} at {ctx}, got {instance}"
        );
    }

    if instance.is_null() {
        return;
    }

    if let Some(enum_vals) = schema.get("enum").and_then(Value::as_array) {
        assert!(
            enum_vals.contains(instance),
            "value {instance} not in enum {enum_vals:?} at {ctx}"
        );
    }

    if let Some(arr) = instance.as_array() {
        if let Some(item_schema) = schema.get("items") {
            for (idx, elem) in arr.iter().enumerate() {
                assert_matches_openapi_schema(
                    root_doc,
                    item_schema,
                    elem,
                    &format!("{ctx}[{idx}]"),
                );
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(req_fields) = schema.get("required").and_then(Value::as_array) {
            for req_key in req_fields.iter().filter_map(Value::as_str) {
                assert!(
                    obj.contains_key(req_key),
                    "missing required field `{req_key}` at {ctx} in {instance}"
                );
            }
        }

        let props = schema.get("properties").and_then(Value::as_object);
        let additional = schema.get("additionalProperties");

        for (k, v) in obj {
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                assert_matches_openapi_schema(root_doc, prop_schema, v, &format!("{ctx}.{k}"));
            } else if let Some(Value::Bool(false)) = additional {
                panic!("unexpected additional property `{k}` at {ctx} in {instance}");
            } else if let Some(add_schema @ Value::Object(_)) = additional {
                assert_matches_openapi_schema(root_doc, add_schema, v, &format!("{ctx}.{k}"));
            }
        }
    }
}

#[tokio::test]
async fn openapi_parity_and_live_schema_validation() {
    let openapi_path = workspace_openapi_path();
    let committed_raw = std::fs::read_to_string(&openapi_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", openapi_path.display()));

    // 1. Committed root `/openapi.json` matches `openapi_json_string()` byte-for-byte.
    let expected_raw = openapi_json_string();
    assert_eq!(
        committed_raw.as_bytes(),
        expected_raw.as_bytes(),
        "root openapi.json must match hourglass_server::openapi_json_string() byte-for-byte"
    );

    let parsed_doc: Value =
        serde_json::from_str(&committed_raw).expect("committed openapi.json must be valid JSON");
    assert_eq!(parsed_doc["openapi"], "3.1.0");
    assert_eq!(parsed_doc, build_openapi_document());

    // 2. Every required path and HTTP verb is documented.
    let expected_paths: &[(&str, &[&str])] = &[
        ("/health", &["get"]),
        ("/openapi.json", &["get"]),
        ("/v1/providers", &["get"]),
        ("/v1/sandboxes", &["post"]),
        ("/v1/sandboxes/{id}", &["get", "delete"]),
        ("/v1/sandboxes/{id}/exec", &["post"]),
        ("/v1/sandboxes/{id}/files", &["put", "get"]),
        ("/v1/sandboxes/{id}/drain", &["post"]),
        ("/v1/stats", &["get"]),
    ];
    for (path, methods) in expected_paths {
        let path_item = &parsed_doc["paths"][*path];
        assert!(
            path_item.is_object(),
            "missing path `{path}` in openapi.json"
        );
        for method in *methods {
            assert!(
                path_item[*method].is_object(),
                "missing method `{method}` under `{path}` in openapi.json"
            );
        }
    }
    // Verify SSE streaming media type is documented on `/v1/sandboxes/{id}/exec`.
    assert!(
        parsed_doc["paths"]["/v1/sandboxes/{id}/exec"]["post"]["responses"]["200"]["content"]
            ["text/event-stream"]
            .is_object()
    );

    // 3. Boot live server and assert `GET /openapi.json` matches committed `openapi.json` byte-for-byte.
    let docker_fake: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::new("docker"));
    let cf_fake: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::with_capabilities(
        CapabilityDescriptor {
            provider_id: "cloudflare".to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::MicroVm,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: true,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: false,
            command_mode: true,
            worker_mode: true,
            gpu_models: Vec::new(),
            max_gpus: 0,
        },
        BillingModel::ActiveCpu,
    ));
    let modal_fake: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::with_capabilities(
        CapabilityDescriptor {
            provider_id: "modal".to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::GVisor,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: true,
            snapshot_pause_supported: true,
            command_mode: true,
            worker_mode: true,
            gpu_models: vec!["A10G".to_string(), "H100".to_string(), "B200".to_string()],
            max_gpus: 8,
        },
        BillingModel::ActiveCpu,
    ));
    let (service, ledger) =
        make_test_service_with_providers(vec![docker_fake, cf_fake, modal_fake]);
    let (base_url, server_task) =
        spawn_test_gateway(service, GatewayAuthConfig::unauthenticated()).await;
    let client = reqwest::Client::new();

    let http_openapi_bytes = client
        .get(format!("{base_url}/openapi.json"))
        .send()
        .await
        .expect("GET /openapi.json")
        .bytes()
        .await
        .expect("read /openapi.json bytes");
    assert_eq!(
        http_openapi_bytes.as_ref(),
        committed_raw.as_bytes(),
        "GET /openapi.json must match committed root openapi.json byte-for-byte"
    );

    // 4. Validate live serialized responses from `/health`, `/v1/providers`, `POST /v1/sandboxes`,
    //    and `hourglass_core::Receipt` fields against OpenAPI component schemas!
    let health_val: Value = client
        .get(format!("{base_url}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_matches_openapi_schema(
        &parsed_doc,
        &json!({ "$ref": "#/components/schemas/HealthResponse" }),
        &health_val,
        "GET /health",
    );

    let providers_resp = client
        .get(format!("{base_url}/v1/providers"))
        .send()
        .await
        .expect("GET /v1/providers");
    assert_eq!(providers_resp.status(), 200);
    let providers_val: Value = providers_resp.json().await.unwrap();
    assert_matches_openapi_schema(
        &parsed_doc,
        &json!({ "$ref": "#/components/schemas/ProvidersListResponse" }),
        &providers_val,
        "GET /v1/providers",
    );
    let typed_providers: ProvidersListResponse =
        serde_json::from_value(providers_val).expect("deserialize ProvidersListResponse");
    assert_eq!(typed_providers.providers.len(), 3);
    assert_eq!(
        typed_providers.pricing_catalog_version,
        hourglass_core::DEFAULT_PRICING_CATALOG_VERSION
    );
    let modal_info = typed_providers
        .providers
        .iter()
        .find(|p| p.provider_id == "modal")
        .expect("modal provider entry");
    assert_eq!(modal_info.capabilities.max_gpus, 8);
    assert!(modal_info
        .rate_card
        .as_ref()
        .expect("modal rate card")
        .gpu_rates
        .contains_key("H100"));

    let create_resp = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&json!({
            "mode": "command",
            "image": "alpine:3.20",
            "strategy": { "type": "explicit", "provider": "cloudflare" }
        }))
        .send()
        .await
        .expect("POST /v1/sandboxes");
    assert_eq!(create_resp.status(), 201);
    let create_val: Value = create_resp.json().await.unwrap();
    assert_matches_openapi_schema(
        &parsed_doc,
        &json!({ "$ref": "#/components/schemas/SandboxHandleEnvelope" }),
        &create_val,
        "POST /v1/sandboxes",
    );

    // Verify exact 1:1 required field parity between `hourglass_core::Receipt` and `components.schemas.Receipt`.
    let receipt_obj = create_val["receipt"]
        .as_object()
        .expect("receipt JSON object");
    let schema_receipt_props = parsed_doc["components"]["schemas"]["Receipt"]["properties"]
        .as_object()
        .expect("OpenAPI Receipt.properties");
    let schema_receipt_required: std::collections::BTreeSet<&str> = parsed_doc["components"]
        ["schemas"]["Receipt"]["required"]
        .as_array()
        .expect("OpenAPI Receipt.required")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for key in receipt_obj.keys() {
        assert!(
            schema_receipt_props.contains_key(key),
            "Receipt field `{key}` missing from OpenAPI Receipt schema"
        );
    }
    for key in schema_receipt_required {
        assert!(
            receipt_obj.contains_key(key),
            "OpenAPI required Receipt property `{key}` missing from serialized hourglass_core::Receipt"
        );
    }

    let created_id = create_val["data"]["sandbox_id"]
        .as_str()
        .expect("created sandbox_id")
        .to_string();
    let live_status_val: Value = client
        .get(format!("{base_url}/v1/sandboxes/{created_id}"))
        .send()
        .await
        .expect("GET /v1/sandboxes/{id}")
        .json()
        .await
        .unwrap();
    assert_matches_openapi_schema(
        &parsed_doc,
        &json!({ "$ref": "#/components/schemas/SandboxStatusEnvelope" }),
        &live_status_val,
        "GET /v1/sandboxes/{id} (resources Some, peak_memory_mb omitted)",
    );
    assert!(live_status_val["data"]["resources"].is_object());
    assert!(live_status_val["data"].get("peak_memory_mb").is_none());

    // Also validate `SandboxStatusEnvelope` and `Receipt` when `peak_memory_mb: Some(...)` is populated,
    // and verify `GET /v1/stats` validates `ProviderBenchmarkSummary.max_peak_memory_mb` against OpenAPI!
    let mut peak_rcpt: Receipt =
        serde_json::from_value(live_status_val["receipt"].clone()).expect("parse Receipt");
    peak_rcpt.receipt_id = Receipt::new_receipt_id();
    peak_rcpt.resources = peak_rcpt.resources.with_peak_memory_mb(Some(384));
    ledger
        .record_receipt(&peak_rcpt)
        .expect("record receipt with peak_memory_mb");

    let mut status_with_peak: OutcomeEnvelope<SandboxStatus> =
        serde_json::from_value(live_status_val).expect("parse SandboxStatusEnvelope");
    status_with_peak.data.peak_memory_mb = Some(384);
    status_with_peak.receipt = peak_rcpt;
    let status_with_peak_val = serde_json::to_value(&status_with_peak).unwrap();
    assert_matches_openapi_schema(
        &parsed_doc,
        &json!({ "$ref": "#/components/schemas/SandboxStatusEnvelope" }),
        &status_with_peak_val,
        "SandboxStatusEnvelope (resources + peak_memory_mb Some)",
    );

    // Validate GPU `POST /v1/sandboxes` (Capability Gate skipping CPU-only docker/cloudflare to select modal),
    // GPU `ReceiptResources` (`gpu_model`, `gpu_count`, `gpu_seconds`), and `SandboxStatus.resources.gpu`!
    let gpu_create_resp = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&json!({
            "mode": "command",
            "image": "nvidia/cuda:12.6.0-base-ubuntu24.04",
            "resources": {
                "vcpu": 4.0,
                "memory_mb": 16384,
                "gpu": { "model": "H100", "count": 2, "min_vram_gb": 80 }
            },
            "strategy": {
                "type": "fallback_chain",
                "providers": ["docker", "cloudflare", "modal"]
            }
        }))
        .send()
        .await
        .expect("POST /v1/sandboxes with GPU");
    assert_eq!(gpu_create_resp.status(), 201);
    let gpu_create_val: Value = gpu_create_resp.json().await.unwrap();
    assert_matches_openapi_schema(
        &parsed_doc,
        &json!({ "$ref": "#/components/schemas/SandboxHandleEnvelope" }),
        &gpu_create_val,
        "POST /v1/sandboxes (GPU)",
    );
    assert_eq!(gpu_create_val["data"]["provider_id"], "modal");
    assert_eq!(gpu_create_val["receipt"]["resources"]["gpu_model"], "H100");
    assert_eq!(gpu_create_val["receipt"]["resources"]["gpu_count"], 2);
    assert!(
        gpu_create_val["receipt"]["resources"]["gpu_seconds"]
            .as_f64()
            .unwrap()
            > 0.0
    );

    let gpu_sbx_id = gpu_create_val["data"]["sandbox_id"]
        .as_str()
        .unwrap()
        .to_string();
    let gpu_status_val: Value = client
        .get(format!("{base_url}/v1/sandboxes/{gpu_sbx_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_matches_openapi_schema(
        &parsed_doc,
        &json!({ "$ref": "#/components/schemas/SandboxStatusEnvelope" }),
        &gpu_status_val,
        "GET /v1/sandboxes/{id} (GPU)",
    );
    assert_eq!(
        gpu_status_val["data"]["resources"]["gpu"]["model"],
        json!("H100")
    );
    assert_eq!(
        gpu_status_val["data"]["resources"]["gpu"]["count"],
        json!(2)
    );

    let stats_val: Value = client
        .get(format!("{base_url}/v1/stats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_matches_openapi_schema(
        &parsed_doc,
        &json!({ "$ref": "#/components/schemas/StatsResponse" }),
        &stats_val,
        "GET /v1/stats",
    );
    assert_eq!(stats_val["summaries"][0]["max_peak_memory_mb"], json!(384));
    let modal_stats = stats_val["summaries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["provider"] == "modal")
        .expect("modal stats summary");
    assert!(modal_stats["total_gpu_seconds"].as_f64().unwrap() > 0.0);

    server_task.abort();
}

struct BarrierStreamingBackend {
    release_second_chunk: Arc<Notify>,
}

impl StreamingExecBackend for BarrierStreamingBackend {
    fn exec_stream<'a>(
        &'a self,
        _sandbox_id: &'a str,
        _req: &'a ExecRequest,
    ) -> BoxFuture<'a, Result<ExecEventStream, HourglassError>> {
        let notify = Arc::clone(&self.release_second_chunk);
        Box::pin(async move {
            let stream = stream::unfold(0u8, move |step| {
                let notify = Arc::clone(&notify);
                async move {
                    match step {
                        0 => Some((
                            Ok(ExecStreamEvent::Stdout {
                                data: b"chunk-1-immediate\n".to_vec(),
                            }),
                            1,
                        )),
                        1 => {
                            // Block chunk #2 until the HTTP client proves it received chunk #1!
                            notify.notified().await;
                            Some((
                                Ok(ExecStreamEvent::Stderr {
                                    data: b"chunk-2-after-barrier\n".to_vec(),
                                }),
                                2,
                            ))
                        }
                        2 => Some((Ok(ExecStreamEvent::Exit { exit_code: 0 }), 3)),
                        _ => None,
                    }
                }
            });
            Ok(Box::pin(stream) as ExecEventStream)
        })
    }
}

#[derive(Debug)]
struct ParsedSseFrame {
    event: String,
    data: String,
}

fn drain_complete_sse_frames(buffer: &mut String) -> Vec<ParsedSseFrame> {
    let mut out = Vec::new();
    while let Some(sep_idx) = buffer.find("\n\n") {
        let raw_block = buffer[..sep_idx].to_string();
        buffer.drain(..sep_idx + 2);
        let mut event_name = String::new();
        let mut data_lines = Vec::new();
        for line in raw_block.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            if let Some(ev) = line.strip_prefix("event:") {
                event_name = ev.trim().to_string();
            } else if let Some(d) = line.strip_prefix("data:") {
                data_lines.push(d.trim_start().to_string());
            }
        }
        if !event_name.is_empty() || !data_lines.is_empty() {
            out.push(ParsedSseFrame {
                event: event_name,
                data: data_lines.join("\n"),
            });
        }
    }
    out
}

#[tokio::test]
async fn true_unbuffered_sse_exec_delivers_chunk_before_barrier_release() {
    let release_second_chunk = Arc::new(Notify::new());
    let streaming_backend: Arc<dyn StreamingExecBackend> = Arc::new(BarrierStreamingBackend {
        release_second_chunk: Arc::clone(&release_second_chunk),
    });

    let cf_fake: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::new("cloudflare"));
    let cfg = HourglassConfig {
        default_strategy: hourglass_core::RoutingStrategySpec::Explicit {
            provider: "cloudflare".to_string(),
        },
        ..HourglassConfig::default()
    };
    let catalog = PricingCatalog::builtin().unwrap();
    let ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());
    let service = Arc::new(
        GatewayService::with_ledger_and_providers(cfg, catalog, vec![cf_fake], Arc::clone(&ledger))
            .unwrap()
            .with_streaming_backend("cloudflare", streaming_backend),
    );

    let (base_url, server_task) =
        spawn_test_gateway(service, GatewayAuthConfig::unauthenticated()).await;
    let client = reqwest::Client::new();

    let created: OutcomeEnvelope<SandboxHandle> = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&CreateSandboxApiRequest::command("alpine:3.20"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sandbox_id = created.data.sandbox_id;

    let sse_resp = client
        .post(format!("{base_url}/v1/sandboxes/{sandbox_id}/exec"))
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .json(&json!({ "argv": ["/bin/sh", "-c", "stream-demo"] }))
        .send()
        .await
        .expect("send SSE exec request");

    assert_eq!(sse_resp.status(), 200);
    let content_type = sse_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.starts_with("text/event-stream"),
        "expected text/event-stream content-type, got `{content_type}`"
    );

    let mut byte_stream = sse_resp.bytes_stream();
    let mut sse_buf = String::new();
    let mut received_frames: Vec<ParsedSseFrame> = Vec::new();

    // Read SSE event #1 BEFORE releasing `release_second_chunk`!
    // Any `.collect()` buffering on the server would deadlock here and fail the 2s timeout.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !received_frames.iter().any(|f| f.event == "stdout") {
            let chunk = byte_stream
                .next()
                .await
                .expect("stream still open before barrier")
                .expect("read first TCP SSE chunk");
            sse_buf.push_str(&String::from_utf8_lossy(&chunk));
            received_frames.extend(drain_complete_sse_frames(&mut sse_buf));
        }
    })
    .await
    .expect("SSE event #1 MUST arrive over the wire before chunk #2 barrier is released");

    let first_stdout = received_frames
        .iter()
        .find(|f| f.event == "stdout")
        .expect("stdout SSE event #1");
    let first_chunk: ExecStreamChunkPayload =
        serde_json::from_str(&first_stdout.data).expect("parse stdout SSE JSON");
    assert_eq!(first_chunk.text.as_deref(), Some("chunk-1-immediate\n"));
    assert_eq!(
        BASE64_STANDARD.decode(&first_chunk.data_b64).unwrap(),
        b"chunk-1-immediate\n"
    );
    // Chunk #2 must NOT have arrived yet because barrier is still held!
    assert!(!received_frames.iter().any(|f| f.event == "stderr"));

    // Now release the barrier for chunk #2, exit, and receipt!
    release_second_chunk.notify_one();

    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(chunk_res) = byte_stream.next().await {
            let chunk = chunk_res.expect("read remaining SSE chunk");
            sse_buf.push_str(&String::from_utf8_lossy(&chunk));
            received_frames.extend(drain_complete_sse_frames(&mut sse_buf));
        }
    })
    .await
    .expect("remaining SSE events arrive promptly after barrier release");

    let stderr_frame = received_frames
        .iter()
        .find(|f| f.event == "stderr")
        .expect("stderr SSE event");
    let stderr_payload: ExecStreamChunkPayload = serde_json::from_str(&stderr_frame.data).unwrap();
    assert_eq!(
        stderr_payload.text.as_deref(),
        Some("chunk-2-after-barrier\n")
    );

    let exit_frame = received_frames
        .iter()
        .find(|f| f.event == "exit")
        .expect("exit SSE event");
    let exit_payload: ExecStreamExitPayload = serde_json::from_str(&exit_frame.data).unwrap();
    assert_eq!(exit_payload.exit_code, 0);

    let receipt_frame = received_frames
        .iter()
        .find(|f| f.event == "receipt")
        .expect("receipt SSE event");
    let sse_receipt: Receipt = serde_json::from_str(&receipt_frame.data).unwrap();
    assert_eq!(sse_receipt.operation, SandboxOperation::Exec);
    assert_eq!(sse_receipt.measurement_vantage, MeasurementVantage::InPath);
    assert!(sse_receipt.outcome.ok);

    // Verify receipt was also persisted to LocalLedgerSink.
    let exec_receipts = ledger
        .list_receipts(&ReceiptFilter::new().with_operation(SandboxOperation::Exec))
        .unwrap();
    assert_eq!(exec_receipts.len(), 1);
    assert_eq!(exec_receipts[0].receipt_id, sse_receipt.receipt_id);

    server_task.abort();
}

#[tokio::test]
async fn bearer_auth_byok_rejection_and_canary_scrubbing_across_all_error_paths() {
    let canary = DEFAULT_CANARY_SECRET;
    let gateway_secret = "hg_gateway_bearer_super_secret_998877";

    // Register multiple fake providers to exercise healthy + 429 + 503 + 504 error paths
    // with `canary` injected into simulated upstream raw error bodies!
    let docker_ok: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::new("docker"));
    let fly_429: Arc<dyn SandboxProvider> = Arc::new(
        FakeSandboxProvider::new("fly").with_failure_injection(FakeFailureInjection {
            status_code: 429,
            step: DiagnosticStep::Provision,
            raw_upstream_body: format!("rate limit exceeded for token={canary}"),
        }),
    );
    let e2b_503: Arc<dyn SandboxProvider> = Arc::new(
        FakeSandboxProvider::new("e2b").with_failure_injection(FakeFailureInjection {
            status_code: 503,
            step: DiagnosticStep::Provision,
            raw_upstream_body: format!("upstream crash dumping guest env SECRET={canary}"),
        }),
    );
    let cf_504: Arc<dyn SandboxProvider> = Arc::new(
        FakeSandboxProvider::new("cloudflare").with_failure_injection(FakeFailureInjection {
            status_code: 504,
            step: DiagnosticStep::Provision,
            raw_upstream_body: format!("gateway timeout authorization=Bearer {canary}"),
        }),
    );

    let (service, ledger) =
        make_test_service_with_providers(vec![docker_ok, fly_429, e2b_503, cf_504]);
    let auth = GatewayAuthConfig::with_bearer_token(gateway_secret);
    let (base_url, server_task) = spawn_test_gateway(service, auth).await;
    let client = reqwest::Client::new();

    let assert_clean_error = |raw_body: &str, expected_code: FailureCode, ctx: &str| {
        assert!(
            !raw_body.contains(canary),
            "canary leaked in HTTP response during {ctx}: {raw_body}"
        );
        assert!(
            !raw_body.contains(gateway_secret),
            "gateway secret leaked in HTTP response during {ctx}: {raw_body}"
        );
        let parsed: ApiErrorResponse = serde_json::from_str(raw_body)
            .unwrap_or_else(|e| panic!("invalid error JSON ({ctx}): {e}: {raw_body}"));
        assert_eq!(parsed.failure_code, expected_code, "mismatch at {ctx}");
        assert_no_canary_leak(&parsed, canary, ctx);
        parsed
    };

    // 1. `/health` and `/openapi.json` are unauthenticated even when gateway Bearer auth is active.
    let health_resp = client
        .get(format!("{base_url}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), 200);
    let health: HealthResponse = health_resp.json().await.unwrap();
    assert!(health.ok);
    assert_eq!(health.version, "0.6.0");

    let spec_resp = client
        .get(format!("{base_url}/openapi.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(spec_resp.status(), 200);

    // 2. Missing, malformed, wrong, prefix, or canary-bearing Bearer tokens -> `401 AuthFailed`.
    let bad_auth_headers: Vec<Option<String>> = vec![
        None,
        Some(String::new()),
        Some(format!("Basic {canary}")),
        Some(format!("Bearer {canary}")),
        Some(format!("Bearer {}", &gateway_secret[..10])),
        Some(format!("Bearer {gateway_secret}_trailing")),
    ];
    for (idx, maybe_header) in bad_auth_headers.into_iter().enumerate() {
        let mut req = client.get(format!("{base_url}/v1/providers"));
        if let Some(h) = maybe_header {
            req = req.header(reqwest::header::AUTHORIZATION, h);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), 401, "auth case #{idx}");
        let body = resp.text().await.unwrap();
        let parsed =
            assert_clean_error(&body, FailureCode::AuthFailed, "gateway bearer auth reject");
        assert_eq!(parsed.diagnostic_step, DiagnosticStep::Auth);
        assert!(parsed.receipt.is_some());
    }

    // 3. Valid Bearer token + BYOK header (`X-Hourglass-Provider-Key` or `X-Provider-Api-Key`)
    //    MUST deterministically fail closed with `401 AuthFailed` + scrubbed failure receipt!
    for byok_header in [HEADER_HOURGLASS_PROVIDER_KEY, HEADER_PROVIDER_API_KEY] {
        let create_byok = client
            .post(format!("{base_url}/v1/sandboxes"))
            .bearer_auth(gateway_secret)
            .header(byok_header, canary)
            .json(&json!({
                "image": "alpine:3.20",
                "env": { "GUEST_SECRET": canary }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            create_byok.status(),
            401,
            "BYOK header {byok_header} on create"
        );
        let body = create_byok.text().await.unwrap();
        let parsed = assert_clean_error(&body, FailureCode::AuthFailed, byok_header);
        assert_eq!(parsed.diagnostic_step, DiagnosticStep::Auth);
        let rcpt = parsed
            .receipt
            .expect("BYOK rejection must attach scrubbed receipt");
        assert!(!rcpt.outcome.ok);
        assert_eq!(rcpt.outcome.failure_code, Some(FailureCode::AuthFailed));

        let providers_byok = client
            .get(format!("{base_url}/v1/providers"))
            .bearer_auth(gateway_secret)
            .header(byok_header, canary)
            .send()
            .await
            .unwrap();
        assert_eq!(
            providers_byok.status(),
            401,
            "BYOK header {byok_header} on /v1/providers"
        );
        let body = providers_byok.text().await.unwrap();
        let _ = assert_clean_error(&body, FailureCode::AuthFailed, "BYOK on /v1/providers");
    }

    // 4. Upstream error status mappings + canary scrubbing:
    // (a) 429 QuotaExceeded (`fly`)
    let resp_429 = client
        .post(format!("{base_url}/v1/sandboxes"))
        .bearer_auth(gateway_secret)
        .json(&json!({
            "image": "alpine:3.20",
            "env": { "WORKLOAD_KEY": canary },
            "strategy": { "type": "explicit", "provider": "fly" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_429.status(), 429);
    let _ = assert_clean_error(
        &resp_429.text().await.unwrap(),
        FailureCode::QuotaExceeded,
        "429 QuotaExceeded",
    );

    // (b) 502 Provider5xx (`e2b`)
    let resp_502 = client
        .post(format!("{base_url}/v1/sandboxes"))
        .bearer_auth(gateway_secret)
        .json(&json!({
            "image": "alpine:3.20",
            "env": { "WORKLOAD_KEY": canary },
            "strategy": { "type": "explicit", "provider": "e2b" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_502.status(), 502);
    let _ = assert_clean_error(
        &resp_502.text().await.unwrap(),
        FailureCode::Provider5xx,
        "502 Provider5xx",
    );

    // (c) 504 ProvisionTimeout (`cloudflare`)
    let resp_504 = client
        .post(format!("{base_url}/v1/sandboxes"))
        .bearer_auth(gateway_secret)
        .json(&json!({
            "image": "alpine:3.20",
            "env": { "WORKLOAD_KEY": canary },
            "strategy": { "type": "explicit", "provider": "cloudflare" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_504.status(), 504);
    let _ = assert_clean_error(
        &resp_504.text().await.unwrap(),
        FailureCode::ProvisionTimeout,
        "504 ProvisionTimeout",
    );

    // (d) 422 CapabilityUnsatisfied (`min_isolation_tier: micro_vm` when all FakeSandboxProviders are `container`)
    let resp_422 = client
        .post(format!("{base_url}/v1/sandboxes"))
        .bearer_auth(gateway_secret)
        .json(&json!({
            "image": "alpine:3.20",
            "env": { "WORKLOAD_KEY": canary },
            "capabilities": { "min_isolation_tier": "micro_vm" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_422.status(), 422);
    let _ = assert_clean_error(
        &resp_422.text().await.unwrap(),
        FailureCode::CapabilityUnsatisfied,
        "422 CapabilityUnsatisfied",
    );

    // (e) 404 Not Found on missing sandbox ID
    let resp_404 = client
        .get(format!("{base_url}/v1/sandboxes/sbx_does_not_exist"))
        .bearer_auth(gateway_secret)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_404.status(), 404);
    let _ = assert_clean_error(
        &resp_404.text().await.unwrap(),
        FailureCode::Aborted,
        "404 SandboxNotFound",
    );

    // (f) 400 Bad Request on malformed JSON body containing canary secret
    let resp_bad_json = client
        .post(format!("{base_url}/v1/sandboxes"))
        .bearer_auth(gateway_secret)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(format!(r#"{{"image": 12345, "leaked": "{canary}"}}"#))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_bad_json.status(), 400);
    let _ = assert_clean_error(
        &resp_bad_json.text().await.unwrap(),
        FailureCode::InternalError,
        "400 malformed JSON",
    );

    // Verify zero canary secrets ever entered the SQLite ledger across all failure receipts.
    let all_receipts = ledger.list_receipts(&ReceiptFilter::new()).unwrap();
    assert!(!all_receipts.is_empty());
    assert_no_canary_leak(&all_receipts, canary, "SQLite ledger receipts");
    assert_no_canary_leak(
        &all_receipts,
        gateway_secret,
        "SQLite ledger gateway secret",
    );

    server_task.abort();
}

#[tokio::test]
async fn full_lifecycle_round_trip_command_and_worker_modes_with_stats() {
    let canary = DEFAULT_CANARY_SECRET;
    let docker_fake: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::new("docker"));
    let (service, _ledger) = make_test_service_with_providers(vec![docker_fake]);
    let gateway_token = "hg_lifecycle_token_01";
    let (base_url, server_task) = spawn_test_gateway(
        Arc::clone(&service),
        GatewayAuthConfig::with_bearer_token(gateway_token),
    )
    .await;
    let client = reqwest::Client::new();

    // --- 1. Command mode full lifecycle ---
    // POST /v1/sandboxes -> 201 Created
    let create_resp = client
        .post(format!("{base_url}/v1/sandboxes"))
        .bearer_auth(gateway_token)
        .json(&json!({
            "mode": "command",
            "image": "alpine:3.20",
            "env": { "AGENT_SECRET": canary }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), 201);
    let created: OutcomeEnvelope<SandboxHandle> = create_resp.json().await.unwrap();
    assert_no_canary_leak(&created, canary, "POST /v1/sandboxes");
    assert_eq!(created.data.provider_id, "docker");
    assert_eq!(created.data.mode, WorkloadMode::Command);
    assert_eq!(created.data.state, SandboxState::Running);
    assert_eq!(created.receipt.operation, SandboxOperation::Create);
    assert_eq!(
        created.receipt.measurement_vantage,
        MeasurementVantage::InPath
    );
    let sbx_id = created.data.sandbox_id;

    // PUT /v1/sandboxes/{id}/files (binary-safe base64 payload)
    let raw_bytes = b"hello hourglass gateway\x00\xff\xfe\n".to_vec();
    let put_resp = client
        .put(format!("{base_url}/v1/sandboxes/{sbx_id}/files"))
        .bearer_auth(gateway_token)
        .json(&json!({
            "path": "/workspace/nested/artifact.bin",
            "contents_b64": BASE64_STANDARD.encode(&raw_bytes)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 200);
    let write_env: OutcomeEnvelope<FileWriteAck> = put_resp.json().await.unwrap();
    assert_eq!(write_env.data.path, "/workspace/nested/artifact.bin");
    assert_eq!(write_env.data.bytes_written, raw_bytes.len());
    assert_eq!(write_env.receipt.operation, SandboxOperation::WriteFile);

    // GET /v1/sandboxes/{id}/files?path=...
    let get_file_resp = client
        .get(format!("{base_url}/v1/sandboxes/{sbx_id}/files"))
        .bearer_auth(gateway_token)
        .query(&[("path", "/workspace/nested/artifact.bin")])
        .send()
        .await
        .unwrap();
    assert_eq!(get_file_resp.status(), 200);
    let read_env: OutcomeEnvelope<FileReadApiResponse> = get_file_resp.json().await.unwrap();
    assert_eq!(read_env.data.size_bytes, raw_bytes.len());
    assert_eq!(read_env.data.decode_contents().unwrap(), raw_bytes);
    assert_eq!(read_env.receipt.operation, SandboxOperation::ReadFile);

    // POST /v1/sandboxes/{id}/exec (application/json)
    let exec_resp = client
        .post(format!("{base_url}/v1/sandboxes/{sbx_id}/exec"))
        .bearer_auth(gateway_token)
        .json(&json!({
            "argv": ["/bin/sh", "-c", "printf 'gateway-exec-ok'"],
            "env": { "EXEC_SECRET": canary }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exec_resp.status(), 200);
    let exec_env: OutcomeEnvelope<ExecOutput> = exec_resp.json().await.unwrap();
    assert_no_canary_leak(&exec_env, canary, "POST /exec");
    assert_eq!(exec_env.data.exit_code, 0);
    assert_eq!(exec_env.data.stdout_utf8_lossy(), "gateway-exec-ok");
    assert_eq!(exec_env.receipt.operation, SandboxOperation::Exec);

    // GET /v1/sandboxes/{id}
    let status_resp = client
        .get(format!("{base_url}/v1/sandboxes/{sbx_id}"))
        .bearer_auth(gateway_token)
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), 200);
    let status_env: OutcomeEnvelope<SandboxStatus> = status_resp.json().await.unwrap();
    assert_eq!(status_env.data.state, SandboxState::Running);
    assert_eq!(status_env.receipt.operation, SandboxOperation::Status);

    // DELETE /v1/sandboxes/{id}
    let del_resp = client
        .delete(format!("{base_url}/v1/sandboxes/{sbx_id}"))
        .bearer_auth(gateway_token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 200);
    let del_env: OutcomeEnvelope<DestroyAck> = del_resp.json().await.unwrap();
    assert_eq!(del_env.data.sandbox_id, sbx_id);
    assert!(del_env.data.destroyed);
    assert_eq!(del_env.receipt.operation, SandboxOperation::Destroy);

    // --- 2. Worker mode lifecycle (`create` -> `status` -> `drain` -> `destroy`) ---
    let worker_create: OutcomeEnvelope<SandboxHandle> = client
        .post(format!("{base_url}/v1/sandboxes"))
        .bearer_auth(gateway_token)
        .json(&json!({
            "mode": "worker",
            "image": "alpine:3.20",
            "entrypoint": ["/bin/sh", "-c", "sleep 30"],
            "drain_grace_secs": 5
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(worker_create.data.mode, WorkloadMode::Worker);
    assert_eq!(
        worker_create.receipt.measurement_vantage,
        MeasurementVantage::OutOfBand
    );
    let worker_id = worker_create.data.sandbox_id;

    let drain_env: OutcomeEnvelope<SandboxStatus> = client
        .post(format!("{base_url}/v1/sandboxes/{worker_id}/drain"))
        .bearer_auth(gateway_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(
        drain_env.data.state,
        SandboxState::Draining | SandboxState::Stopped
    ));
    assert_eq!(drain_env.receipt.operation, SandboxOperation::Drain);
    assert_eq!(
        drain_env.receipt.measurement_vantage,
        MeasurementVantage::OutOfBand
    );

    let worker_del = client
        .delete(format!("{base_url}/v1/sandboxes/{worker_id}"))
        .bearer_auth(gateway_token)
        .send()
        .await
        .unwrap();
    assert_eq!(worker_del.status(), 200);

    // --- 3. GET /v1/stats verifies strict (provider, mode, measurement_vantage) cohorts ---
    let stats_resp = client
        .get(format!("{base_url}/v1/stats"))
        .bearer_auth(gateway_token)
        .send()
        .await
        .unwrap();
    assert_eq!(stats_resp.status(), 200);
    let stats: StatsResponse = stats_resp.json().await.unwrap();
    assert_eq!(stats.sink, TelemetrySinkKind::LocalLedger);
    assert!(stats.ledger_active);
    assert_eq!(stats.summaries.len(), 2);

    let cmd_summary = &stats.summaries[0];
    assert_eq!(cmd_summary.provider, "docker");
    assert_eq!(cmd_summary.mode, WorkloadMode::Command);
    assert_eq!(cmd_summary.measurement_vantage, MeasurementVantage::InPath);
    assert_eq!(cmd_summary.total_ops, 6);
    assert_eq!(cmd_summary.succeeded_ops, 6);
    assert_eq!(cmd_summary.failed_ops, 0);

    let worker_summary = &stats.summaries[1];
    assert_eq!(worker_summary.provider, "docker");
    assert_eq!(worker_summary.mode, WorkloadMode::Worker);
    assert_eq!(
        worker_summary.measurement_vantage,
        MeasurementVantage::OutOfBand
    );
    assert_eq!(worker_summary.total_ops, 3);
    assert_eq!(worker_summary.succeeded_ops, 3);

    // Filtered stats query (`?mode=worker`)
    let worker_only: StatsResponse = client
        .get(format!("{base_url}/v1/stats"))
        .bearer_auth(gateway_token)
        .query(&[("mode", "worker")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(worker_only.summaries.len(), 1);
    assert_eq!(worker_only.summaries[0].mode, WorkloadMode::Worker);

    server_task.abort();

    // --- 4. Verify GatewayService::from_config wires adapters & stateless sink cleanly ---
    let mut stateless_cfg = HourglassConfig::default();
    stateless_cfg.telemetry.sink = TelemetrySinkKind::StdoutJsonl;
    stateless_cfg.providers.docker.enabled = true;
    stateless_cfg.providers.fly.enabled = true;
    stateless_cfg.providers.e2b.enabled = true;
    stateless_cfg.providers.cloudflare.enabled = true;
    stateless_cfg.providers.namespace_windows.enabled = true;
    stateless_cfg.providers.daytona_windows.enabled = true;
    stateless_cfg.providers.modal_windows.enabled = true;
    stateless_cfg.default_strategy = hourglass_core::RoutingStrategySpec::WeightedSplit {
        weights: BTreeMap::from([("docker".to_string(), 50), ("cloudflare".to_string(), 50)]),
    };

    let assembled = GatewayService::from_config(stateless_cfg, PricingCatalog::builtin().unwrap())
        .expect("assemble GatewayService from config");
    let listed = assembled.list_providers();
    let registered_ids: Vec<&str> = listed
        .providers
        .iter()
        .map(|p| p.provider_id.as_str())
        .collect();
    assert_eq!(
        registered_ids,
        vec![
            "docker",
            "fly",
            "e2b",
            "cloudflare",
            "modal_windows",
            "namespace_windows",
            "daytona_windows"
        ]
    );
    let windows = listed
        .providers
        .iter()
        .find(|p| p.provider_id == "modal_windows")
        .unwrap();
    assert_eq!(
        windows.capabilities.os_environment,
        hourglass_core::OsEnvironment::Windows
    );
    assert!(!windows.capabilities.worker_mode);
    let rates = windows.rate_card.as_ref().unwrap();
    assert_eq!(rates.vcpu_per_second_usd, 0.00005913);
    assert_eq!(rates.memory_gb_per_second_usd, 0.00000667);
    let stateless_stats = assembled.query_stats(&ReceiptFilter::new()).unwrap();
    assert!(!stateless_stats.ledger_active);
    assert!(stateless_stats.summaries.is_empty());
}

#[tokio::test]
async fn cloudflare_provider_sse_and_midstream_error_scrubbing() {
    use hourglass_core::adapters::cloudflare::CloudflareProvider;
    use hourglass_core::EnvConfigCredentialSource;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let canary = DEFAULT_CANARY_SECRET;
    let bridge = MockServer::start().await;
    let bridge_key = "cf_bridge_secret_key_777";

    Mock::given(method("POST"))
        .and(path("/v1/sandbox"))
        .and(header("authorization", format!("Bearer {bridge_key}")))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "sbx_cf_sse_01",
            "status": "running",
            "cold_start": true,
            "provision_ms": 120
        })))
        .mount(&bridge)
        .await;

    let sse_success_body = format!(
        "event: stdout\ndata: {{\"chunk_b64\":\"{}\"}}\n\nevent: stderr\ndata: {{\"chunk_b64\":\"{}\"}}\n\nevent: exit\ndata: {{\"exit_code\":0}}\n\n",
        BASE64_STANDARD.encode(b"cf-out"),
        BASE64_STANDARD.encode(b"cf-err")
    );
    Mock::given(method("POST"))
        .and(path("/v1/sandbox/sbx_cf_sse_01/exec"))
        .and(header("accept", "text/event-stream"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse_success_body),
        )
        .up_to_n_times(1)
        .mount(&bridge)
        .await;

    let sse_error_body = format!(
        "event: stdout\ndata: {{\"chunk_b64\":\"{}\"}}\n\nevent: error\ndata: {{\"error\":\"container leaked {canary}\",\"code\":\"exec_timeout\",\"step\":\"exec\"}}\n\n",
        BASE64_STANDARD.encode(b"partial")
    );
    Mock::given(method("POST"))
        .and(path("/v1/sandbox/sbx_cf_sse_01/exec"))
        .and(header("accept", "text/event-stream"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse_error_body),
        )
        .mount(&bridge)
        .await;

    let mut cfg = HourglassConfig::default();
    cfg.providers.cloudflare.enabled = true;
    cfg.default_strategy = hourglass_core::RoutingStrategySpec::Explicit {
        provider: "cloudflare".to_string(),
    };
    let cred_source = Arc::new(
        EnvConfigCredentialSource::with_env_map(
            cfg.clone(),
            BTreeMap::from([
                ("CLOUDFLARE_SANDBOX_URL".to_string(), bridge.uri()),
                (
                    "CLOUDFLARE_SANDBOX_API_KEY".to_string(),
                    bridge_key.to_string(),
                ),
            ]),
        )
        .unwrap(),
    );
    let catalog = PricingCatalog::builtin().unwrap();
    let cf = Arc::new(CloudflareProvider::new(cred_source).with_pricing_catalog(catalog.clone()));
    let ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());
    let service = Arc::new(
        GatewayService::with_ledger_and_providers(
            cfg,
            catalog,
            vec![Arc::clone(&cf) as Arc<dyn SandboxProvider>],
            Arc::clone(&ledger),
        )
        .unwrap()
        .with_streaming_backend("cloudflare", cf),
    );

    let (base_url, server_task) =
        spawn_test_gateway(service, GatewayAuthConfig::unauthenticated()).await;
    let client = reqwest::Client::new();

    let created: OutcomeEnvelope<SandboxHandle> = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&CreateSandboxApiRequest::command("alpine:3.20"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created.data.sandbox_id, "sbx_cf_sse_01");

    // 1. Healthy Cloudflare SSE exec stream
    let ok_sse_text = client
        .post(format!("{base_url}/v1/sandboxes/sbx_cf_sse_01/exec"))
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .json(&json!({ "argv": ["echo", "cf"] }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let mut buf1 = ok_sse_text;
    let frames1 = drain_complete_sse_frames(&mut buf1);
    assert!(frames1.iter().any(|f| f.event == "stdout"));
    assert!(frames1.iter().any(|f| f.event == "stderr"));
    assert!(frames1.iter().any(|f| f.event == "exit"));
    let rcpt_frame = frames1.iter().find(|f| f.event == "receipt").unwrap();
    let cf_rcpt: Receipt = serde_json::from_str(&rcpt_frame.data).unwrap();
    assert_eq!(cf_rcpt.cost.billing_model, BillingModel::ActiveCpu);
    assert!(cf_rcpt.outcome.ok);

    // 2. Mid-stream error SSE frame scrubs canary secret and emits `error` event
    let err_sse_text = client
        .post(format!("{base_url}/v1/sandboxes/sbx_cf_sse_01/exec"))
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .json(&json!({ "argv": ["sleep", "99"] }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!err_sse_text.contains(canary));
    assert!(!err_sse_text.contains(bridge_key));
    let mut buf2 = err_sse_text;
    let frames2 = drain_complete_sse_frames(&mut buf2);
    let err_frame = frames2
        .iter()
        .find(|f| f.event == "error")
        .expect("mid-stream error SSE event");
    let parsed_err: ApiErrorResponse = serde_json::from_str(&err_frame.data).unwrap();
    assert_eq!(parsed_err.failure_code, FailureCode::ExecTimeout);
    assert_eq!(parsed_err.diagnostic_step, DiagnosticStep::Exec);
    assert!(parsed_err.receipt.is_some());

    server_task.abort();
}

#[tokio::test]
async fn modal_gpu_sse_midstream_error_records_elapsed_gpu_seconds_and_sku_cost() {
    use hourglass_core::adapters::modal::ModalProvider;
    use hourglass_core::{EnvConfigCredentialSource, GpuSpec, ResourceSpec};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let canary = DEFAULT_CANARY_SECRET;
    let bridge = MockServer::start().await;
    let bridge_key = "modal_bridge_secret_999";

    Mock::given(method("POST"))
        .and(path("/v1/sandbox"))
        .and(header("authorization", format!("Bearer {bridge_key}")))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "sb_modal_sse_gpu_01",
            "status": "running",
            "cold_start": true,
            "provision_ms": 200
        })))
        .mount(&bridge)
        .await;

    let sse_err = format!(
        "event: stdout\ndata: {{\"data_b64\":\"{}\"}}\n\nevent: error\ndata: {{\"error\":\"gpu kernel failure {canary}\"}}\n\n",
        BASE64_STANDARD.encode(b"step 1\n")
    );
    Mock::given(method("POST"))
        .and(path("/v1/sandbox/sb_modal_sse_gpu_01/exec"))
        .and(header("accept", "text/event-stream"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(60))
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse_err),
        )
        .up_to_n_times(1)
        .mount(&bridge)
        .await;

    // Pre-header SDK execution failure (`modal-node` runs `sandbox.exec`, throws after 65ms,
    // and returns HTTP 500 JSON before SSE headers are sent):
    Mock::given(method("POST"))
        .and(path("/v1/sandbox/sb_modal_sse_gpu_01/exec"))
        .and(header("accept", "text/event-stream"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_delay(Duration::from_millis(65))
                .set_body_json(json!({
                    "error": format!("modal sdk post-start failure {canary}")
                })),
        )
        .up_to_n_times(1)
        .mount(&bridge)
        .await;

    let mut cfg = HourglassConfig::default();
    cfg.providers.modal.enabled = true;
    cfg.default_strategy = hourglass_core::RoutingStrategySpec::Explicit {
        provider: "modal".to_string(),
    };
    let cred_source = Arc::new(
        EnvConfigCredentialSource::with_env_map(
            cfg.clone(),
            BTreeMap::from([
                ("MODAL_SANDBOX_URL".to_string(), bridge.uri()),
                ("MODAL_SANDBOX_API_KEY".to_string(), bridge_key.to_string()),
            ]),
        )
        .unwrap(),
    );
    let catalog = PricingCatalog::builtin().unwrap();
    let modal = Arc::new(ModalProvider::new(cred_source).with_pricing_catalog(catalog.clone()));
    let ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());
    let service = Arc::new(
        GatewayService::with_ledger_and_providers(
            cfg,
            catalog,
            vec![Arc::clone(&modal) as Arc<dyn SandboxProvider>],
            Arc::clone(&ledger),
        )
        .unwrap()
        .with_streaming_backend("modal", modal),
    );

    let (base_url, server_task) =
        spawn_test_gateway(service, GatewayAuthConfig::unauthenticated()).await;
    let client = reqwest::Client::new();

    let mut create_req = CreateSandboxApiRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
    create_req.resources = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 2));
    let created: OutcomeEnvelope<SandboxHandle> = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&create_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created.data.sandbox_id, "sb_modal_sse_gpu_01");

    let err_sse_text = client
        .post(format!("{base_url}/v1/sandboxes/sb_modal_sse_gpu_01/exec"))
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .json(&json!({ "argv": ["python3", "train.py"] }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!err_sse_text.contains(canary));
    assert!(!err_sse_text.contains(bridge_key));

    let mut buf = err_sse_text;
    let frames = drain_complete_sse_frames(&mut buf);
    assert!(
        frames.iter().any(|f| f.event == "stdout"),
        "expected initial stdout frame before mid-stream error"
    );
    let err_frame = frames
        .iter()
        .find(|f| f.event == "error")
        .expect("mid-stream error SSE frame");
    let parsed_err: ApiErrorResponse = serde_json::from_str(&err_frame.data).unwrap();
    assert_eq!(parsed_err.failure_code, FailureCode::Provider5xx);
    let rcpt = parsed_err
        .receipt
        .expect("enriched mid-stream GPU error receipt");
    assert!(!rcpt.outcome.ok);
    assert_eq!(rcpt.outcome.failure_code, Some(FailureCode::Provider5xx));
    assert_eq!(rcpt.resources.vcpu, 8.0);
    assert_eq!(rcpt.resources.memory_mb, 32_768);
    assert_eq!(rcpt.resources.gpu_model.as_deref(), Some("H100"));
    assert_eq!(rcpt.resources.gpu_count, Some(2));
    assert!(
        rcpt.resources.gpu_seconds.unwrap_or(0.0) > 0.0,
        "expected non-zero elapsed gpu_seconds on mid-stream SSE error, got {:?}",
        rcpt.resources.gpu_seconds
    );
    assert!(
        rcpt.cost.catalog_estimated_cost_usd > 0.0,
        "expected non-zero H100 catalog cost on mid-stream SSE error, got {}",
        rcpt.cost.catalog_estimated_cost_usd
    );

    // 2. Pre-header HTTP 500 failure after 65ms of `modal-node` guest execution (`emit_stream_failure_receipt` path)
    //    must preserve elapsed `exec_ms`, `gpu_seconds > 0.0`, and H100 catalog cost!
    let pre_hdr_resp = client
        .post(format!("{base_url}/v1/sandboxes/sb_modal_sse_gpu_01/exec"))
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .json(&json!({ "argv": ["python3", "crash_before_headers.py"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(pre_hdr_resp.status(), 502);
    let pre_hdr_body = pre_hdr_resp.text().await.unwrap();
    assert!(!pre_hdr_body.contains(canary));
    let pre_hdr_err: ApiErrorResponse = serde_json::from_str(&pre_hdr_body).unwrap();
    let pre_hdr_rcpt = pre_hdr_err
        .receipt
        .expect("pre-header execution failure receipt");
    assert!(!pre_hdr_rcpt.outcome.ok);
    assert!(pre_hdr_rcpt.timings.exec_ms.unwrap_or(0) >= 50);
    assert_eq!(pre_hdr_rcpt.resources.gpu_model.as_deref(), Some("H100"));
    assert_eq!(pre_hdr_rcpt.resources.gpu_count, Some(2));
    assert!(pre_hdr_rcpt.resources.gpu_seconds.unwrap_or(0.0) >= 0.1);
    assert!(pre_hdr_rcpt.cost.catalog_estimated_cost_usd > 0.0);

    // 3. Pre-execution validation failure (`argv: []`) must preserve zero usage (`gpu_seconds == 0.0`).
    let val_resp = client
        .post(format!("{base_url}/v1/sandboxes/sb_modal_sse_gpu_01/exec"))
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .json(&json!({ "argv": [] }))
        .send()
        .await
        .unwrap();
    let val_err: ApiErrorResponse = val_resp.json().await.unwrap();
    let val_rcpt = val_err.receipt.expect("validation failure receipt");
    assert_eq!(val_rcpt.resources.gpu_seconds, Some(0.0));
    assert_eq!(val_rcpt.cost.catalog_estimated_cost_usd, 0.0);

    // 4. Client disconnect mid-SSE stream still emits a metered `Exec` receipt (`ok == false`)
    //    to the ledger without losing allocated GPU usage.
    let multi_chunk_line = format!(
        "event: stdout\ndata: {}\n\n",
        json!({ "data_b64": BASE64_STANDARD.encode("x".repeat(32_768)) })
    );
    Mock::given(method("POST"))
        .and(path("/v1/sandbox/sb_modal_sse_gpu_01/exec"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_delay(Duration::from_millis(35))
                .set_body_string(multi_chunk_line.repeat(8)),
        )
        .up_to_n_times(1)
        .mount(&bridge)
        .await;

    let before_count = ledger
        .list_receipts(&hourglass_core::telemetry::ReceiptFilter::new())
        .unwrap()
        .len();
    {
        let mut disc_resp = client
            .post(format!("{base_url}/v1/sandboxes/sb_modal_sse_gpu_01/exec"))
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .json(&json!({ "argv": ["python3", "disconnect_mid_stream.py"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(disc_resp.status(), 200);
        // Read first chunk then drop `disc_resp` before draining the receipt frame!
        let _first = disc_resp.chunk().await.unwrap();
        drop(disc_resp);
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    let after_receipts = ledger
        .list_receipts(&hourglass_core::telemetry::ReceiptFilter::new())
        .unwrap();
    assert!(
        after_receipts.len() > before_count,
        "client disconnect during SSE exec must still record an Exec receipt in ledger"
    );
    let last_rcpt = after_receipts.last().unwrap();
    assert_eq!(last_rcpt.operation, SandboxOperation::Exec);
    assert!(
        last_rcpt.resources.gpu_seconds.unwrap_or(0.0) >= 0.05,
        "disconnected SSE exec receipt must record elapsed GPU-seconds, got {:?}",
        last_rcpt.resources.gpu_seconds
    );

    // 5. SSE `exec` 502 on an already-stopped Modal sandbox preserves zero compute usage
    //    (`vcpu_seconds == 0.0`, `memory_gb_seconds == 0.0`) rather than charging request latency.
    Mock::given(method("POST"))
        .and(path("/v1/sandbox/sb_modal_sse_gpu_01/exec"))
        .respond_with(
            ResponseTemplate::new(502)
                .set_delay(Duration::from_millis(50))
                .set_body_json(json!({
                    "error": "provider_5xx",
                    "failure_code": "provider_5xx",
                    "diagnostic_step": "exec",
                    "sandbox_stopped": true,
                    "active_duration_ms": 10
                })),
        )
        .up_to_n_times(1)
        .mount(&bridge)
        .await;
    let stopped_sse_resp = client
        .post(format!("{base_url}/v1/sandboxes/sb_modal_sse_gpu_01/exec"))
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .json(&json!({ "argv": ["python3", "after_stop.py"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(stopped_sse_resp.status(), 502);
    let stopped_sse_err: ApiErrorResponse = stopped_sse_resp.json().await.unwrap();
    let stopped_sse_rcpt = stopped_sse_err.receipt.expect("stopped SSE 502 receipt");
    assert_eq!(stopped_sse_rcpt.resources.vcpu_seconds, 0.0);
    assert_eq!(stopped_sse_rcpt.resources.memory_gb_seconds, 0.0);
    assert_eq!(stopped_sse_rcpt.resources.gpu_seconds, Some(0.0));
    assert_eq!(stopped_sse_rcpt.cost.catalog_estimated_cost_usd, 0.0);

    server_task.abort();
}

#[tokio::test]
async fn daytona_gateway_recovers_and_tears_down_unconfirmed_gpu_mismatch_orphan() {
    use hourglass_core::adapters::daytona::DaytonaProvider;
    use hourglass_core::{EnvConfigCredentialSource, GpuSpec, ResourceSpec};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, Request as WireRequest, ResponseTemplate};

    const DTN_KEY: &str = "dtn_gw_orphan_secret_88";
    let upstream = MockServer::start().await;
    let delete_calls = Arc::new(AtomicUsize::new(0));

    Mock::given(method("POST"))
        .and(path("/api/sandbox"))
        .and(bearer_token(DTN_KEY))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "dtn_gw_orphan_01",
            "state": "started",
            "cpu": 8.0,
            "memory": 32.0,
            "gpu": 1,
            "gpuType": ["H100"]
        })))
        .mount(&upstream)
        .await;

    let del_counter = Arc::clone(&delete_calls);
    Mock::given(method("DELETE"))
        .and(path("/api/sandbox/dtn_gw_orphan_01"))
        .and(bearer_token(DTN_KEY))
        .respond_with(move |_req: &WireRequest| {
            let n = del_counter.fetch_add(1, Ordering::SeqCst) + 1;
            if n <= 3 {
                ResponseTemplate::new(503).set_body_string("upstream delete 503")
            } else {
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
        })
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sandbox/dtn_gw_orphan_01"))
        .and(bearer_token(DTN_KEY))
        .respond_with(ResponseTemplate::new(404))
        .mount(&upstream)
        .await;

    let mut cfg = HourglassConfig::default();
    cfg.providers.daytona.enabled = true;
    cfg.providers.daytona.api_base_url = Some(format!("{}/api", upstream.uri()));
    cfg.providers.daytona.toolbox_base_url = Some(format!("{}/toolbox", upstream.uri()));
    cfg.default_strategy = hourglass_core::RoutingStrategySpec::Explicit {
        provider: "daytona".to_string(),
    };
    let creds = Arc::new(
        EnvConfigCredentialSource::with_env_map(
            cfg.clone(),
            BTreeMap::from([("DAYTONA_API_KEY".to_string(), DTN_KEY.to_string())]),
        )
        .unwrap(),
    );
    let catalog = PricingCatalog::builtin().unwrap();
    let daytona: Arc<dyn SandboxProvider> = Arc::new(
        DaytonaProvider::with_config(creds, cfg.providers.daytona.clone(), Some(catalog.clone()))
            .with_teardown_poll_policy(2, Duration::from_millis(5)),
    );
    let ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());
    let service = Arc::new(
        GatewayService::with_ledger_and_providers(cfg, catalog, vec![daytona], Arc::clone(&ledger))
            .unwrap(),
    );

    let (base_url, server_task) =
        spawn_test_gateway(service, GatewayAuthConfig::unauthenticated()).await;
    let client = reqwest::Client::new();

    // 1. Request 2x H100; Daytona returns 1x H100 and fails all 3 inline cleanup DELETEs with 503.
    let mut create_req = CreateSandboxApiRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
    create_req.resources = ResourceSpec::new(8.0, 32_768).with_gpu(GpuSpec::new("H100", 2));
    let create_resp = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&create_req)
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), 422);
    let create_err: ApiErrorResponse = create_resp.json().await.unwrap();
    assert_eq!(create_err.failure_code, FailureCode::CapabilityUnsatisfied);
    let create_rcpt = create_err.receipt.expect("422 receipt");
    let orphan_id = create_rcpt
        .sandbox_id
        .clone()
        .expect("422 receipt carries orphan sandbox_id");
    assert_eq!(orphan_id, "dtn_gw_orphan_01");
    assert_eq!(delete_calls.load(Ordering::SeqCst), 3);
    assert!(
        create_rcpt.resources.gpu_seconds.unwrap_or(0.0) >= 0.14,
        "422 receipt meters [started, inline_cleanup_end], got {:?}",
        create_rcpt.resources.gpu_seconds
    );

    // 2. Execution and file I/O against the rejected orphan remain blocked with 404.
    let exec_resp = client
        .post(format!("{base_url}/v1/sandboxes/{orphan_id}/exec"))
        .json(&json!({ "argv": ["echo", "blocked"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(exec_resp.status(), 404);

    // 3. Gateway DELETE /v1/sandboxes/{id} contacts Daytona, confirms teardown, and meters remaining 1x H100!
    tokio::time::sleep(Duration::from_millis(25)).await;
    let del_resp = client
        .delete(format!("{base_url}/v1/sandboxes/{orphan_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 200);
    let del_env: OutcomeEnvelope<DestroyAck> = del_resp.json().await.unwrap();
    assert!(del_env.data.destroyed);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 4);
    assert_eq!(del_env.receipt.resources.gpu_count, Some(1));
    assert_eq!(del_env.receipt.resources.gpu_model.as_deref(), Some("H100"));
    assert!(del_env.receipt.resources.gpu_seconds.unwrap_or(0.0) >= 0.02);
    assert!(del_env.receipt.cost.catalog_estimated_cost_usd > 0.0);

    // 4. Subsequent DELETE returns 404 once teardown is confirmed.
    let del_again = client
        .delete(format!("{base_url}/v1/sandboxes/{orphan_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_again.status(), 404);

    server_task.abort();
}

#[tokio::test]
async fn v050_attribution_headers_tenant_isolation_and_ed25519_signed_receipts_http_and_sse() {
    let canary = DEFAULT_CANARY_SECRET;
    let gateway_secret = "hg_v050_gateway_bearer_secret";
    let signer = Arc::new(
        hourglass_core::ReceiptSigner::generate_ephemeral("hg-gw-test-v1")
            .expect("ephemeral signer"),
    );
    let pub_pem = signer.public_key_pem().unwrap();

    let cf_provider = Arc::new(FakeSandboxProvider::new("cloudflare"));
    let ledger = Arc::new(LocalLedgerSink::in_memory().expect("in-memory ledger"));
    let cfg = HourglassConfig {
        default_strategy: hourglass_core::RoutingStrategySpec::Explicit {
            provider: "cloudflare".to_string(),
        },
        ..HourglassConfig::default()
    };
    let catalog = PricingCatalog::builtin().unwrap();

    // Register a deterministic streaming backend so we verify SSE tenant isolation + signed SSE receipts.
    struct SimpleStreamingBackend;
    impl StreamingExecBackend for SimpleStreamingBackend {
        fn exec_stream<'a>(
            &'a self,
            _sandbox_id: &'a str,
            _req: &'a ExecRequest,
        ) -> futures::future::BoxFuture<'a, Result<ExecEventStream, HourglassError>> {
            Box::pin(async move {
                let events = vec![
                    Ok(ExecStreamEvent::Stdout {
                        data: b"stream-ok\n".to_vec(),
                    }),
                    Ok(ExecStreamEvent::Exit { exit_code: 0 }),
                ];
                let s: ExecEventStream = Box::pin(futures::stream::iter(events));
                Ok(s)
            })
        }
    }

    let service = Arc::new(
        GatewayService::with_ledger_providers_and_signer(
            cfg,
            catalog,
            vec![cf_provider],
            Arc::clone(&ledger),
            Arc::clone(&signer),
        )
        .unwrap()
        .with_streaming_backend("cloudflare", Arc::new(SimpleStreamingBackend)),
    );

    let (base_url, server_task) = spawn_test_gateway(
        service,
        GatewayAuthConfig::with_bearer_token(gateway_secret),
    )
    .await;
    let client = reqwest::Client::new();
    let bearer = format!("Bearer {gateway_secret}");

    // 1. Malformed `X-Hourglass-Subject` and `X-Hourglass-Correlation-Id` -> scrubbed 400 Bad Request!
    for bad_val in [
        format!("https://evil.example/{canary}"),
        format!("token:{canary}"),
        "bad subject with spaces".to_string(),
        "a".repeat(129),
    ] {
        let resp = client
            .get(format!("{base_url}/v1/providers"))
            .header(reqwest::header::AUTHORIZATION, &bearer)
            .header("X-Hourglass-Subject", &bad_val)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
        let raw = resp.text().await.unwrap();
        assert!(!raw.contains(canary));
        assert!(!raw.contains(&bad_val));

        let resp_corr = client
            .get(format!("{base_url}/v1/providers"))
            .header(reqwest::header::AUTHORIZATION, &bearer)
            .header("X-Hourglass-Correlation-Id", &bad_val)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_corr.status(), 400);
        let raw_corr = resp_corr.text().await.unwrap();
        assert!(!raw_corr.contains(canary));
    }

    // 2. Create sandbox as Tenant A with attribution headers.
    let create_resp = client
        .post(format!("{base_url}/v1/sandboxes"))
        .header(reqwest::header::AUTHORIZATION, &bearer)
        .header("X-Hourglass-Subject", "org:acme:user:1")
        .header("X-Hourglass-Correlation-Id", "corr-run-01")
        .json(&CreateSandboxApiRequest::command("alpine:3.20"))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), 201);
    let create_raw = create_resp.text().await.unwrap();
    let create_val: serde_json::Value = serde_json::from_str(&create_raw).unwrap();
    let receipt_raw = serde_json::to_string(&create_val["receipt"]).unwrap();
    let verified_create_rcpt = hourglass_core::verify_receipt_json(&receipt_raw, &pub_pem)
        .expect("HTTP create receipt must verify on raw JSON");
    assert_eq!(
        verified_create_rcpt.subject_id.as_deref(),
        Some("org:acme:user:1")
    );
    assert_eq!(
        verified_create_rcpt.correlation_id.as_deref(),
        Some("corr-run-01")
    );
    let sbx_id = create_val["data"]["sandbox_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Cross-tenant Tenant B AND unattributed requests MUST fail closed with 404 across ALL endpoints (including SSE!).
    for attacker_subject in [Some("org:other:user:2"), None] {
        let with_headers = |req: reqwest::RequestBuilder| {
            let req = req.header(reqwest::header::AUTHORIZATION, &bearer);
            if let Some(sub) = attacker_subject {
                req.header("X-Hourglass-Subject", sub)
            } else {
                req
            }
        };

        assert_eq!(
            with_headers(client.post(format!("{base_url}/v1/sandboxes/{sbx_id}/exec")))
                .json(&json!({ "argv": ["echo", "nope"] }))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            with_headers(client.post(format!("{base_url}/v1/sandboxes/{sbx_id}/exec")))
                .header(reqwest::header::ACCEPT, "text/event-stream")
                .json(&json!({ "argv": ["echo", "nope"] }))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            with_headers(client.put(format!("{base_url}/v1/sandboxes/{sbx_id}/files")))
                .json(&json!({ "path": "/workspace/x.txt", "contents": [1, 2, 3] }))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            with_headers(client.get(format!(
                "{base_url}/v1/sandboxes/{sbx_id}/files?path=/workspace/x.txt"
            )))
            .send()
            .await
            .unwrap()
            .status(),
            404
        );
        assert_eq!(
            with_headers(client.get(format!("{base_url}/v1/sandboxes/{sbx_id}")))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            with_headers(client.post(format!("{base_url}/v1/sandboxes/{sbx_id}/drain")))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            with_headers(client.delete(format!("{base_url}/v1/sandboxes/{sbx_id}")))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }

    // 4. Owner Tenant A executes SSE streaming exec -> receives signed & attributed SSE `receipt` frame!
    let sse_resp = client
        .post(format!("{base_url}/v1/sandboxes/{sbx_id}/exec"))
        .header(reqwest::header::AUTHORIZATION, &bearer)
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .header("X-Hourglass-Subject", "org:acme:user:1")
        .json(&json!({ "argv": ["echo", "stream-ok"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    let sse_body = sse_resp.text().await.unwrap();
    let mut found_sse_receipt = false;
    let mut current_event = String::new();
    for line in sse_body.lines() {
        if let Some(ev) = line.strip_prefix("event:") {
            current_event = ev.trim().to_string();
        } else if let Some(data) = line.strip_prefix("data:") {
            if current_event == "receipt" {
                let verified = hourglass_core::verify_receipt_json(data.trim(), &pub_pem)
                    .expect("SSE receipt must verify with Ed25519");
                assert_eq!(verified.subject_id.as_deref(), Some("org:acme:user:1"));
                assert_eq!(verified.correlation_id.as_deref(), Some("corr-run-01"));
                found_sse_receipt = true;
            }
        }
    }
    assert!(found_sse_receipt, "expected signed SSE receipt event");

    // 5. Owner Tenant A destroys sandbox -> 200 with valid Ed25519 receipt.
    let destroy_resp = client
        .delete(format!("{base_url}/v1/sandboxes/{sbx_id}"))
        .header(reqwest::header::AUTHORIZATION, &bearer)
        .header("X-Hourglass-Subject", "org:acme:user:1")
        .send()
        .await
        .unwrap();
    assert_eq!(destroy_resp.status(), 200);
    let destroy_env: OutcomeEnvelope<DestroyAck> = destroy_resp.json().await.unwrap();
    assert!(destroy_env.data.destroyed);
    hourglass_core::verify_receipt_signature(&destroy_env.receipt, &pub_pem).unwrap();

    // 5b. Multi-tenant `/v1/stats` isolation: Tenant B CANNOT probe Tenant A's `sandbox_id`
    //     or override scope via query string, while Tenant A sees its own summaries.
    let tenant_b_probe = client
        .get(format!(
            "{base_url}/v1/stats?sandbox_id={sbx_id}&subject_id=org:acme:user:1"
        ))
        .header(reqwest::header::AUTHORIZATION, &bearer)
        .header("X-Hourglass-Subject", "org:other:user:2")
        .send()
        .await
        .unwrap();
    assert_eq!(tenant_b_probe.status(), 200);
    let tenant_b_stats: StatsResponse = tenant_b_probe.json().await.unwrap();
    // Tenant B only sees its own failed probe receipts (if any) under `org:other:user:2`,
    // NEVER Tenant A's succeeded `docker` receipts.
    assert!(
        tenant_b_stats
            .summaries
            .iter()
            .all(|s| s.provider != "cloudflare" && s.succeeded_ops == 0),
        "tenant B must never observe tenant A's stats: {:?}",
        tenant_b_stats.summaries
    );

    let tenant_c_probe = client
        .get(format!("{base_url}/v1/stats?sandbox_id={sbx_id}"))
        .header(reqwest::header::AUTHORIZATION, &bearer)
        .header("X-Hourglass-Subject", "org:fresh:user:3")
        .send()
        .await
        .unwrap();
    assert_eq!(tenant_c_probe.status(), 200);
    let tenant_c_stats: StatsResponse = tenant_c_probe.json().await.unwrap();
    assert!(
        tenant_c_stats.summaries.is_empty(),
        "fresh tenant C must observe zero stats when probing tenant A's sandbox_id: {:?}",
        tenant_c_stats.summaries
    );

    // Unscoped HTTP callers (omitting X-Hourglass-Subject) must ONLY see unscoped (`subject_id IS NULL`)
    // receipts and NEVER cross-tenant aggregates for Tenant A's `cloudflare` sandboxes.
    let unscoped_probe = client
        .get(format!("{base_url}/v1/stats"))
        .header(reqwest::header::AUTHORIZATION, &bearer)
        .send()
        .await
        .unwrap();
    assert_eq!(unscoped_probe.status(), 200);
    let unscoped_stats: StatsResponse = unscoped_probe.json().await.unwrap();
    assert!(
        unscoped_stats
            .summaries
            .iter()
            .all(|s| s.provider != "cloudflare" && s.succeeded_ops == 0),
        "unscoped caller must never observe tenant-scoped stats: {:?}",
        unscoped_stats.summaries
    );

    // Post-restart ledger attribution hydration: verify SQLite resolves Tenant A's persisted subject_id.
    let hydrated = ledger
        .latest_sandbox_attribution(&sbx_id)
        .unwrap()
        .expect("ledger must persist tenant attribution for restart hydration");
    assert_eq!(hydrated.0.as_str(), "org:acme:user:1");

    let tenant_a_stats_resp = client
        .get(format!("{base_url}/v1/stats?sandbox_id={sbx_id}"))
        .header(reqwest::header::AUTHORIZATION, &bearer)
        .header("X-Hourglass-Subject", "org:acme:user:1")
        .send()
        .await
        .unwrap();
    assert_eq!(tenant_a_stats_resp.status(), 200);
    let tenant_a_stats: StatsResponse = tenant_a_stats_resp.json().await.unwrap();
    assert!(
        tenant_a_stats
            .summaries
            .iter()
            .any(|s| s.provider == "cloudflare" && s.succeeded_ops >= 3),
        "tenant A must see its own succeeded receipts: {:?}",
        tenant_a_stats.summaries
    );

    // 6. Every persisted ledger receipt must pass Ed25519 verification!
    let stored = ledger.list_receipts(&ReceiptFilter::default()).unwrap();
    assert!(stored.len() >= 3);
    for rcpt in stored {
        hourglass_core::verify_receipt_signature(&rcpt, &pub_pem)
            .expect("every ledger receipt must verify");
    }

    server_task.abort();
}
