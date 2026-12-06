//! Thin stdio JSON-RPC 2.0 MCP tool server projection (`hourglass mcp`).
//!
//! Lives inside `crates/hourglass-cli` (keeping the 3-crate workspace: `hourglass-core`,
//! `hourglass-server`, `hourglass-cli`) and projects `hourglass-server`'s [`GatewayService`]
//! 1:1 over newline-delimited stdio JSON-RPC without introducing MCP-only capabilities or
//! configuration surfaces that diverge from `hourglass serve`.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use clap::Args;
use hourglass_core::telemetry::ReceiptFilter;
use hourglass_core::{
    DiagnosticStep, ExecRequest, FailureCode, FileWriteRequest, HourglassConfig, HourglassError,
    MeasurementVantage, PricingCatalog, RequestAuthContext, SandboxOperation, SecretEnvMap,
    WorkloadMode,
};
use hourglass_server::{ApiErrorResponse, CreateSandboxApiRequest, GatewayService};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::commands::load_runtime_config;

/// Default MCP protocol version negotiated when the client omits or sends an unrecognized version.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";

const SUPPORTED_MCP_PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

const JSONRPC_VERSION: &str = "2.0";
const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Exact 9 MCP tool names projecting `/openapi.json`'s `/v1/*` [`GatewayService`] operations 1:1.
pub const MCP_TOOL_NAMES: [&str; 9] = [
    "list_providers",
    "create_sandbox",
    "get_sandbox_status",
    "exec_sandbox",
    "write_sandbox_file",
    "read_sandbox_file",
    "drain_sandbox",
    "destroy_sandbox",
    "query_stats",
];

/// Arguments for the `hourglass mcp` stdio JSON-RPC surface.
///
/// Intentionally carries zero MCP-specific configuration flags: `hourglass mcp` shares the
/// exact global `--config` / `hourglass.toml` + `providers.toml` surface as `hourglass serve`.
#[derive(Debug, Clone, Args, Default, PartialEq, Eq)]
pub struct McpCommandArgs {}

/// Descriptor advertised for each tool in `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// MCP `CallToolResult` returned inside JSON-RPC `result` for `tools/call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpCallToolResult {
    pub content: Vec<McpTextContent>,
    pub structured_content: Value,
    pub is_error: bool,
}

/// Text content block inside [`McpCallToolResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTextContent {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

impl McpCallToolResult {
    fn from_ok_serializable<T: Serialize>(payload: &T) -> Self {
        let text = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
        let structured_content = serde_json::to_value(payload).unwrap_or(Value::Null);
        Self {
            content: vec![McpTextContent {
                kind: "text".to_string(),
                text,
            }],
            structured_content,
            is_error: false,
        }
    }

    fn from_api_error(err_body: &ApiErrorResponse) -> Self {
        let text = serde_json::to_string(err_body).unwrap_or_else(|_| {
            r#"{"error":"internal sandbox gateway error","failure_code":"internal_error","diagnostic_step":"telemetry","receipt":null}"#.to_string()
        });
        let structured_content = serde_json::to_value(err_body).unwrap_or(Value::Null);
        Self {
            content: vec![McpTextContent {
                kind: "text".to_string(),
                text,
            }],
            structured_content,
            is_error: true,
        }
    }

    fn from_hourglass_error(err: &HourglassError) -> Self {
        let body = ApiErrorResponse::from_hourglass_error(err);
        Self::from_api_error(&body)
    }
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObject>,
}

#[derive(Debug, Serialize)]
struct JsonRpcErrorObject {
    code: i64,
    message: &'static str,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: &'static str) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: None,
            error: Some(JsonRpcErrorObject { code, message }),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyToolArgs {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxIdToolArgs {
    #[serde(alias = "sandbox_id")]
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecSandboxToolArgs {
    #[serde(alias = "sandbox_id")]
    id: String,
    argv: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: SecretEnvMap,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    stdin: Option<Vec<u8>>,
    #[serde(default)]
    stdin_b64: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteSandboxFileToolArgs {
    #[serde(alias = "sandbox_id")]
    id: String,
    path: String,
    #[serde(default)]
    contents_b64: Option<String>,
    #[serde(default)]
    contents: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadSandboxFileToolArgs {
    #[serde(alias = "sandbox_id")]
    id: String,
    path: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryStatsToolArgs {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    mode: Option<WorkloadMode>,
    #[serde(default)]
    measurement_vantage: Option<MeasurementVantage>,
    #[serde(default)]
    operation: Option<SandboxOperation>,
    #[serde(default)]
    sandbox_id: Option<String>,
}

impl From<QueryStatsToolArgs> for ReceiptFilter {
    fn from(args: QueryStatsToolArgs) -> Self {
        Self {
            provider: args.provider,
            mode: args.mode,
            measurement_vantage: args.measurement_vantage,
            operation: args.operation,
            sandbox_id: args.sandbox_id,
            subject_id: None,
            unscoped_only: false,
        }
    }
}

/// Runs the `hourglass mcp` stdio tool server using default config resolution.
pub async fn run_mcp_stdio(args: McpCommandArgs) -> Result<(), HourglassError> {
    let config = load_runtime_config(None)?;
    let catalog = PricingCatalog::builtin()?;
    run_mcp_stdio_with_config(args, config, catalog).await
}

/// Runs the `hourglass mcp` stdio tool server with an explicit [`HourglassConfig`] and [`PricingCatalog`].
pub async fn run_mcp_stdio_with_config(
    _args: McpCommandArgs,
    config: HourglassConfig,
    catalog: PricingCatalog,
) -> Result<(), HourglassError> {
    let service = Arc::new(GatewayService::from_config(config, catalog)?);
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_mcp_io(service, stdin, stdout).await
}

/// Serves newline-delimited MCP JSON-RPC 2.0 requests from `reader` and writes responses to `writer`.
pub async fn serve_mcp_io<R, W>(
    service: Arc<GatewayService>,
    mut reader: R,
    mut writer: W,
) -> Result<(), HourglassError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await.map_err(|_| {
            HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Config)
        })?;
        if bytes_read == 0 {
            break;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(resp) = handle_jsonrpc_line(&service, trimmed).await {
            let encoded = serde_json::to_string(&resp).map_err(|_| {
                HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Telemetry)
            })?;
            writer.write_all(encoded.as_bytes()).await.map_err(|_| {
                HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Telemetry)
            })?;
            writer.write_all(b"\n").await.map_err(|_| {
                HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Telemetry)
            })?;
            writer.flush().await.map_err(|_| {
                HourglassError::routing(FailureCode::InternalError, DiagnosticStep::Telemetry)
            })?;
        }
    }

    Ok(())
}

/// Returns the canonical 9-tool MCP schema list mirroring `/openapi.json` `/v1/*` 1:1.
pub fn build_mcp_tool_descriptors() -> Vec<McpToolDescriptor> {
    let openapi = hourglass_server::build_openapi_document();
    let schemas = &openapi["components"]["schemas"];

    let create_schema = inline_component_refs(&schemas["CreateSandboxApiRequest"], schemas);

    let id_only_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id"],
        "properties": {
            "id": {
                "type": "string",
                "description": "Target sandbox identifier returned by create_sandbox"
            }
        }
    });

    let exec_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "argv"],
        "properties": {
            "id": {
                "type": "string",
                "description": "Target Command-mode sandbox identifier"
            },
            "argv": {
                "type": "array",
                "minItems": 1,
                "items": { "type": "string" }
            },
            "cwd": { "type": "string" },
            "env": {
                "type": "object",
                "additionalProperties": { "type": "string" },
                "description": "Write-only per-command environment variables"
            },
            "timeout_ms": { "type": "integer", "minimum": 1 },
            "stdin": {
                "type": "array",
                "items": { "type": "integer", "minimum": 0, "maximum": 255 }
            },
            "stdin_b64": { "type": "string", "format": "byte" }
        }
    });

    let write_file_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "path"],
        "properties": {
            "id": {
                "type": "string",
                "description": "Target Command-mode sandbox identifier"
            },
            "path": {
                "type": "string",
                "description": "Destination path strictly confined under /workspace"
            },
            "contents_b64": {
                "type": "string",
                "format": "byte",
                "description": "Base64-encoded binary file bytes"
            },
            "contents": {
                "type": "array",
                "items": { "type": "integer", "minimum": 0, "maximum": 255 }
            }
        }
    });

    let read_file_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "path"],
        "properties": {
            "id": {
                "type": "string",
                "description": "Target Command-mode sandbox identifier"
            },
            "path": {
                "type": "string",
                "description": "Source path strictly confined under /workspace"
            }
        }
    });

    let query_stats_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "provider": { "type": "string" },
            "mode": inline_component_refs(&schemas["WorkloadMode"], schemas),
            "measurement_vantage": inline_component_refs(&schemas["MeasurementVantage"], schemas),
            "operation": inline_component_refs(&schemas["SandboxOperation"], schemas),
            "sandbox_id": { "type": "string" }
        }
    });

    vec![
        McpToolDescriptor {
            name: "list_providers".to_string(),
            description: "List registered sandbox providers, capability descriptors, and rate cards (GET /v1/providers)".to_string(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }),
        },
        McpToolDescriptor {
            name: "create_sandbox".to_string(),
            description: "Provision a Command or Worker sandbox through the Capability Gate and routing strategy (POST /v1/sandboxes)".to_string(),
            input_schema: create_schema,
        },
        McpToolDescriptor {
            name: "get_sandbox_status".to_string(),
            description: "Query sandbox lifecycle status and receipt (GET /v1/sandboxes/{id})".to_string(),
            input_schema: id_only_schema.clone(),
        },
        McpToolDescriptor {
            name: "exec_sandbox".to_string(),
            description: "Execute an in-path command inside a Command-mode sandbox (POST /v1/sandboxes/{id}/exec)".to_string(),
            input_schema: exec_schema,
        },
        McpToolDescriptor {
            name: "write_sandbox_file".to_string(),
            description: "Write binary-safe file contents inside /workspace (PUT /v1/sandboxes/{id}/files)".to_string(),
            input_schema: write_file_schema,
        },
        McpToolDescriptor {
            name: "read_sandbox_file".to_string(),
            description: "Read base64-encoded binary-safe file contents from /workspace (GET /v1/sandboxes/{id}/files)".to_string(),
            input_schema: read_file_schema,
        },
        McpToolDescriptor {
            name: "drain_sandbox".to_string(),
            description: "Initiate graceful drain on a Worker-mode sandbox (POST /v1/sandboxes/{id}/drain)".to_string(),
            input_schema: id_only_schema.clone(),
        },
        McpToolDescriptor {
            name: "destroy_sandbox".to_string(),
            description: "Tear down and destroy a sandbox instance (DELETE /v1/sandboxes/{id})".to_string(),
            input_schema: id_only_schema,
        },
        McpToolDescriptor {
            name: "query_stats".to_string(),
            description: "Query p50/p95 latency, cost, and reliability benchmark summaries from LocalLedgerSink (GET /v1/stats)".to_string(),
            input_schema: query_stats_schema,
        },
    ]
}

fn inline_component_refs(node: &Value, schemas: &Value) -> Value {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(ref_str)) = map.get("$ref") {
                if let Some(schema_name) = ref_str.strip_prefix("#/components/schemas/") {
                    if let Some(target) = schemas.get(schema_name) {
                        return inline_component_refs(target, schemas);
                    }
                }
            }
            let mut resolved = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                resolved.insert(k.clone(), inline_component_refs(v, schemas));
            }
            Value::Object(resolved)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| inline_component_refs(item, schemas))
                .collect(),
        ),
        other => other.clone(),
    }
}

async fn handle_jsonrpc_line(service: &GatewayService, raw_line: &str) -> Option<JsonRpcResponse> {
    // Never echo `raw_line` in parse errors so secret values in malformed frames cannot leak.
    let parsed: Value = match serde_json::from_str(raw_line) {
        Ok(val) => val,
        Err(_) => {
            return Some(JsonRpcResponse::err(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                "Parse error",
            ));
        }
    };

    let Some(obj) = parsed.as_object() else {
        return Some(JsonRpcResponse::err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request",
        ));
    };

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Some(JsonRpcResponse::err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(JsonRpcResponse::err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request",
        ));
    };

    // JSON-RPC 2.0 notifications (`id` omitted, such as `notifications/initialized`) never emit a reply.
    if !has_id {
        return None;
    }

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let requested_version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
            let negotiated = if SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&requested_version) {
                requested_version
            } else {
                DEFAULT_MCP_PROTOCOL_VERSION
            };
            Some(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "hourglass",
                        "version": hourglass_server::server_version()
                    }
                }),
            ))
        }
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => {
            let tools = build_mcp_tool_descriptors();
            Some(JsonRpcResponse::ok(id, json!({ "tools": tools })))
        }
        "tools/call" => {
            let Some(params_obj) = params.as_object() else {
                return Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "Invalid tool call parameters",
                ));
            };
            let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
                return Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "Missing tool name",
                ));
            };
            if !MCP_TOOL_NAMES.contains(&tool_name) {
                return Some(JsonRpcResponse::err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "Unknown tool",
                ));
            }

            let raw_args = params_obj
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let ctx = extract_mcp_auth_context(params_obj, &raw_args);
            let call_result = dispatch_tool_call(service, tool_name, raw_args, &ctx).await;
            let result_val = serde_json::to_value(call_result).unwrap_or(Value::Null);
            Some(JsonRpcResponse::ok(id, result_val))
        }
        _ => Some(JsonRpcResponse::err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            "Method not found",
        )),
    }
}

fn extract_mcp_auth_context(
    params_obj: &serde_json::Map<String, Value>,
    raw_args: &Value,
) -> RequestAuthContext {
    let byok_keys = [
        "x-hourglass-provider-key",
        "x_hourglass_provider_key",
        "x-provider-api-key",
        "x_provider_api_key",
    ];

    let meta_has_byok = params_obj
        .get("_meta")
        .and_then(Value::as_object)
        .is_some_and(|meta| {
            meta.keys()
                .any(|k| byok_keys.contains(&k.to_ascii_lowercase().as_str()))
        });

    let args_has_byok = raw_args.as_object().is_some_and(|args_map| {
        args_map
            .keys()
            .any(|k| byok_keys.contains(&k.to_ascii_lowercase().as_str()))
    });

    RequestAuthContext {
        authenticated_subject: None,
        correlation_id: None,
        has_byok_override: meta_has_byok || args_has_byok,
    }
}

fn validate_allowed_create_keys(raw_args: &Value) -> bool {
    const ALLOWED: [&str; 11] = [
        "mode",
        "image",
        "entrypoint",
        "env",
        "egress",
        "resources",
        "ttl_secs",
        "drain_grace_secs",
        "capabilities",
        "strategy",
        "correlation_id",
    ];
    let Some(map) = raw_args.as_object() else {
        return false;
    };
    map.keys().all(|k| ALLOWED.contains(&k.as_str()))
}

async fn dispatch_tool_call(
    service: &GatewayService,
    tool_name: &str,
    raw_args: Value,
    ctx: &RequestAuthContext,
) -> McpCallToolResult {
    match tool_name {
        "list_providers" => {
            if let Err(err) = service
                .ensure_no_byok(ctx, None, SandboxOperation::RouteGate)
                .await
            {
                return McpCallToolResult::from_hourglass_error(&err);
            }
            let normalized = if raw_args.is_null() {
                json!({})
            } else {
                raw_args
            };
            if serde_json::from_value::<EmptyToolArgs>(normalized).is_err() {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            }
            let resp = service.list_providers();
            McpCallToolResult::from_ok_serializable(&resp)
        }
        "create_sandbox" => {
            if ctx.has_byok_override {
                if let Err(err) = service
                    .ensure_no_byok(ctx, None, SandboxOperation::Create)
                    .await
                {
                    return McpCallToolResult::from_hourglass_error(&err);
                }
            }
            if !validate_allowed_create_keys(&raw_args) {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            }
            let Ok(req) = serde_json::from_value::<CreateSandboxApiRequest>(raw_args) else {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            };
            match service.create_sandbox(req, ctx).await {
                Ok(envelope) => McpCallToolResult::from_ok_serializable(&envelope),
                Err(err) => McpCallToolResult::from_hourglass_error(&err),
            }
        }
        "get_sandbox_status" => {
            if ctx.has_byok_override {
                if let Err(err) = service
                    .ensure_no_byok(ctx, None, SandboxOperation::Status)
                    .await
                {
                    return McpCallToolResult::from_hourglass_error(&err);
                }
            }
            let Ok(args) = serde_json::from_value::<SandboxIdToolArgs>(raw_args) else {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            };
            if let Err(err) = service
                .ensure_no_byok(ctx, Some(&args.id), SandboxOperation::Status)
                .await
            {
                return McpCallToolResult::from_hourglass_error(&err);
            }
            match service.get_sandbox_status(&args.id).await {
                Ok(envelope) => McpCallToolResult::from_ok_serializable(&envelope),
                Err(err) => McpCallToolResult::from_hourglass_error(&err),
            }
        }
        "exec_sandbox" => {
            if ctx.has_byok_override {
                if let Err(err) = service
                    .ensure_no_byok(ctx, None, SandboxOperation::Exec)
                    .await
                {
                    return McpCallToolResult::from_hourglass_error(&err);
                }
            }
            let Ok(args) = serde_json::from_value::<ExecSandboxToolArgs>(raw_args) else {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            };
            if let Err(err) = service
                .ensure_no_byok(ctx, Some(&args.id), SandboxOperation::Exec)
                .await
            {
                return McpCallToolResult::from_hourglass_error(&err);
            }
            let stdin = match (args.stdin, args.stdin_b64) {
                (Some(raw), _) => Some(raw),
                (None, Some(b64)) => match BASE64_STANDARD.decode(b64.as_bytes()) {
                    Ok(decoded) => Some(decoded),
                    Err(_) => {
                        return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                            "invalid base64 stdin payload",
                            FailureCode::InternalError,
                            DiagnosticStep::Exec,
                        ));
                    }
                },
                (None, None) => None,
            };
            let req = ExecRequest {
                argv: args.argv,
                cwd: args.cwd,
                env: args.env,
                timeout_ms: args.timeout_ms,
                stdin,
            };
            match service.exec_sandbox(&args.id, req).await {
                Ok(envelope) => McpCallToolResult::from_ok_serializable(&envelope),
                Err(err) => McpCallToolResult::from_hourglass_error(&err),
            }
        }
        "write_sandbox_file" => {
            if ctx.has_byok_override {
                if let Err(err) = service
                    .ensure_no_byok(ctx, None, SandboxOperation::WriteFile)
                    .await
                {
                    return McpCallToolResult::from_hourglass_error(&err);
                }
            }
            let Ok(args) = serde_json::from_value::<WriteSandboxFileToolArgs>(raw_args) else {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            };
            if let Err(err) = service
                .ensure_no_byok(ctx, Some(&args.id), SandboxOperation::WriteFile)
                .await
            {
                return McpCallToolResult::from_hourglass_error(&err);
            }
            let contents = match (args.contents_b64, args.contents) {
                (Some(b64), _) => match BASE64_STANDARD.decode(b64.as_bytes()) {
                    Ok(decoded) => decoded,
                    Err(_) => {
                        return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                            "invalid base64 file contents",
                            FailureCode::FileIoError,
                            DiagnosticStep::FileIo,
                        ));
                    }
                },
                (None, Some(raw)) => raw,
                (None, None) => {
                    return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                        "missing file contents (provide contents_b64 or contents)",
                        FailureCode::FileIoError,
                        DiagnosticStep::FileIo,
                    ));
                }
            };
            let req = FileWriteRequest {
                path: args.path,
                contents,
            };
            match service.write_sandbox_file(&args.id, req).await {
                Ok(envelope) => McpCallToolResult::from_ok_serializable(&envelope),
                Err(err) => McpCallToolResult::from_hourglass_error(&err),
            }
        }
        "read_sandbox_file" => {
            if ctx.has_byok_override {
                if let Err(err) = service
                    .ensure_no_byok(ctx, None, SandboxOperation::ReadFile)
                    .await
                {
                    return McpCallToolResult::from_hourglass_error(&err);
                }
            }
            let Ok(args) = serde_json::from_value::<ReadSandboxFileToolArgs>(raw_args) else {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            };
            if let Err(err) = service
                .ensure_no_byok(ctx, Some(&args.id), SandboxOperation::ReadFile)
                .await
            {
                return McpCallToolResult::from_hourglass_error(&err);
            }
            match service.read_sandbox_file(&args.id, &args.path).await {
                Ok(envelope) => McpCallToolResult::from_ok_serializable(&envelope),
                Err(err) => McpCallToolResult::from_hourglass_error(&err),
            }
        }
        "drain_sandbox" => {
            if ctx.has_byok_override {
                if let Err(err) = service
                    .ensure_no_byok(ctx, None, SandboxOperation::Drain)
                    .await
                {
                    return McpCallToolResult::from_hourglass_error(&err);
                }
            }
            let Ok(args) = serde_json::from_value::<SandboxIdToolArgs>(raw_args) else {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            };
            if let Err(err) = service
                .ensure_no_byok(ctx, Some(&args.id), SandboxOperation::Drain)
                .await
            {
                return McpCallToolResult::from_hourglass_error(&err);
            }
            match service.drain_sandbox(&args.id).await {
                Ok(envelope) => McpCallToolResult::from_ok_serializable(&envelope),
                Err(err) => McpCallToolResult::from_hourglass_error(&err),
            }
        }
        "destroy_sandbox" => {
            if ctx.has_byok_override {
                if let Err(err) = service
                    .ensure_no_byok(ctx, None, SandboxOperation::Destroy)
                    .await
                {
                    return McpCallToolResult::from_hourglass_error(&err);
                }
            }
            let Ok(args) = serde_json::from_value::<SandboxIdToolArgs>(raw_args) else {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            };
            if let Err(err) = service
                .ensure_no_byok(ctx, Some(&args.id), SandboxOperation::Destroy)
                .await
            {
                return McpCallToolResult::from_hourglass_error(&err);
            }
            match service.destroy_sandbox(&args.id).await {
                Ok(envelope) => McpCallToolResult::from_ok_serializable(&envelope),
                Err(err) => McpCallToolResult::from_hourglass_error(&err),
            }
        }
        "query_stats" => {
            if let Err(err) = service
                .ensure_no_byok(ctx, None, SandboxOperation::Status)
                .await
            {
                return McpCallToolResult::from_hourglass_error(&err);
            }
            let normalized = if raw_args.is_null() {
                json!({})
            } else {
                raw_args
            };
            let Ok(args) = serde_json::from_value::<QueryStatsToolArgs>(normalized) else {
                return McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
                    "invalid JSON tool arguments",
                    FailureCode::InternalError,
                    DiagnosticStep::Config,
                ));
            };
            let filter = ReceiptFilter::from(args);
            match service.query_stats(&filter) {
                Ok(resp) => McpCallToolResult::from_ok_serializable(&resp),
                Err(err) => McpCallToolResult::from_hourglass_error(&err),
            }
        }
        _ => McpCallToolResult::from_api_error(&ApiErrorResponse::bad_request(
            "unknown MCP tool",
            FailureCode::InternalError,
            DiagnosticStep::Config,
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine as _;
    use hourglass_core::conformance::{
        assert_no_canary_leak, FakeFailureInjection, FakeSandboxProvider, DEFAULT_CANARY_SECRET,
    };
    use hourglass_core::telemetry::LocalLedgerSink;
    use hourglass_core::{
        DiagnosticStep, ExecOutput, FailureCode, HourglassConfig, MeasurementVantage,
        OutcomeEnvelope, PricingCatalog, RoutingStrategySpec, SandboxHandle, SandboxProvider,
        SandboxState, SandboxStatus, WorkloadMode,
    };
    use hourglass_server::{
        build_openapi_document, ApiErrorResponse, DestroyAck, FileReadApiResponse, FileWriteAck,
        GatewayService, ProvidersListResponse, StatsResponse,
    };
    use serde_json::{json, Value};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::{build_mcp_tool_descriptors, serve_mcp_io, McpCallToolResult, MCP_TOOL_NAMES};

    fn camel_to_snake(input: &str) -> String {
        let mut out = String::with_capacity(input.len() + 4);
        for (idx, ch) in input.chars().enumerate() {
            if ch.is_ascii_uppercase() {
                if idx > 0 {
                    out.push('_');
                }
                out.push(ch.to_ascii_lowercase());
            } else {
                out.push(ch);
            }
        }
        out
    }

    async fn run_jsonrpc_batch(service: Arc<GatewayService>, lines: &[String]) -> Vec<Value> {
        let (mut client_write, server_read) = tokio::io::duplex(64 * 1024);
        let (server_write, client_read) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            serve_mcp_io(service, BufReader::new(server_read), server_write)
                .await
                .expect("serve_mcp_io clean exit");
        });

        for line in lines {
            client_write
                .write_all(line.as_bytes())
                .await
                .expect("write jsonrpc line");
            client_write.write_all(b"\n").await.expect("write newline");
        }
        client_write.shutdown().await.expect("close client stdin");
        drop(client_write);

        let mut out_reader = BufReader::new(client_read);
        let mut responses = Vec::new();
        let mut resp_line = String::new();
        loop {
            resp_line.clear();
            let n = out_reader
                .read_line(&mut resp_line)
                .await
                .expect("read jsonrpc response");
            if n == 0 {
                break;
            }
            let parsed: Value =
                serde_json::from_str(resp_line.trim()).expect("valid single-line JSON-RPC output");
            responses.push(parsed);
        }

        server_task.await.expect("join mcp server task");
        responses
    }

    #[test]
    fn mcp_tools_map_one_to_one_onto_openapi_v1_operations_with_zero_divergence() {
        let committed_raw =
            std::fs::read_to_string("../../openapi.json").expect("read root openapi.json");
        let committed_doc: Value =
            serde_json::from_str(&committed_raw).expect("parse openapi.json");
        let built_doc = build_openapi_document();
        assert_eq!(committed_doc, built_doc);

        let paths = committed_doc["paths"]
            .as_object()
            .expect("openapi paths object");
        let mut openapi_v1_tools = BTreeSet::new();
        let http_methods = ["get", "post", "put", "delete", "patch"];

        for (path, item) in paths {
            if !path.starts_with("/v1/") {
                continue;
            }
            let item_obj = item.as_object().expect("path item object");
            for method in http_methods {
                if let Some(op_obj) = item_obj.get(method) {
                    let op_id = op_obj["operationId"]
                        .as_str()
                        .expect("every /v1/* operation has operationId");
                    openapi_v1_tools.insert(camel_to_snake(op_id));
                }
            }
        }

        let descriptors = build_mcp_tool_descriptors();
        assert_eq!(descriptors.len(), 9);
        assert_eq!(openapi_v1_tools.len(), 9);

        let mcp_tool_set: BTreeSet<String> = descriptors.iter().map(|d| d.name.clone()).collect();
        assert_eq!(
            mcp_tool_set, openapi_v1_tools,
            "MCP tools must be an exact 1:1 projection of /openapi.json /v1/* operations"
        );

        let const_set: BTreeSet<String> = MCP_TOOL_NAMES.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(mcp_tool_set, const_set);

        for desc in &descriptors {
            let dump = serde_json::to_string(&desc.input_schema).unwrap();
            assert!(
                !dump.contains("\"$ref\""),
                "tool `{}` inputSchema must inline component $refs for standalone MCP clients",
                desc.name
            );
        }

        let create_tool = descriptors
            .iter()
            .find(|d| d.name == "create_sandbox")
            .expect("create_sandbox MCP tool");
        let gpu_props =
            &create_tool.input_schema["properties"]["resources"]["properties"]["gpu"]["properties"];
        assert_eq!(gpu_props["model"]["type"], "string");
        assert_eq!(gpu_props["count"]["minimum"], 1);
        assert_eq!(gpu_props["min_vram_gb"]["minimum"], 1);
    }

    #[tokio::test]
    async fn mcp_stdio_end_to_end_lifecycle_and_receipt_schema_parity() {
        let catalog = PricingCatalog::builtin().unwrap();
        let ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());
        let provider: Arc<dyn SandboxProvider> = Arc::new(FakeSandboxProvider::new("docker"));
        let service = Arc::new(
            GatewayService::with_ledger_and_providers(
                HourglassConfig::default(),
                catalog,
                vec![provider],
                ledger,
            )
            .unwrap(),
        );

        let openapi_doc = build_openapi_document();
        let all_receipt_schema_keys: BTreeSet<String> = openapi_doc["components"]["schemas"]
            ["Receipt"]["properties"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        let required_receipt_keys: BTreeSet<String> = openapi_doc["components"]["schemas"]
            ["Receipt"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();

        // Phase 1: initialize + notifications/initialized (no reply!) + ping + tools/list + list_providers + create_sandbox (Command & Worker)
        let phase1_reqs = vec![
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0.0" }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list"
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "list_providers",
                    "arguments": {}
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "create_sandbox",
                    "arguments": {
                        "mode": "command",
                        "image": "alpine:3.20"
                    }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "create_sandbox",
                    "arguments": {
                        "mode": "worker",
                        "image": "alpine:3.20",
                        "entrypoint": ["/bin/sh", "-c", "sleep 30"]
                    }
                }
            })
            .to_string(),
        ];

        let phase1_resps = run_jsonrpc_batch(Arc::clone(&service), &phase1_reqs).await;
        // 7 lines sent, 1 was a notification -> exactly 6 JSON-RPC responses!
        assert_eq!(phase1_resps.len(), 6);
        assert_eq!(phase1_resps[0]["id"], 1);
        assert_eq!(phase1_resps[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(phase1_resps[0]["result"]["serverInfo"]["name"], "hourglass");
        assert_eq!(phase1_resps[1]["id"], 2);
        assert_eq!(phase1_resps[1]["result"], json!({}));
        assert_eq!(
            phase1_resps[2]["result"]["tools"].as_array().unwrap().len(),
            9
        );

        let list_prov_call: McpCallToolResult =
            serde_json::from_value(phase1_resps[3]["result"].clone()).unwrap();
        assert!(!list_prov_call.is_error);
        let list_prov_parsed: ProvidersListResponse =
            serde_json::from_str(&list_prov_call.content[0].text).unwrap();
        assert_eq!(list_prov_parsed.providers.len(), 1);
        assert_eq!(list_prov_parsed.providers[0].provider_id, "docker");

        let cmd_create_call: McpCallToolResult =
            serde_json::from_value(phase1_resps[4]["result"].clone()).unwrap();
        assert!(!cmd_create_call.is_error);
        let cmd_created: OutcomeEnvelope<SandboxHandle> =
            serde_json::from_str(&cmd_create_call.content[0].text).unwrap();
        let cmd_id = cmd_created.data.sandbox_id.clone();

        // Verify byte-identical required Receipt JSON keys against `/openapi.json` Receipt schema!
        let receipt_keys: BTreeSet<String> = cmd_create_call.structured_content["receipt"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(receipt_keys, required_receipt_keys);
        assert!(receipt_keys.is_subset(&all_receipt_schema_keys));

        let worker_create_call: McpCallToolResult =
            serde_json::from_value(phase1_resps[5]["result"].clone()).unwrap();
        let worker_created: OutcomeEnvelope<SandboxHandle> =
            serde_json::from_str(&worker_create_call.content[0].text).unwrap();
        let worker_id = worker_created.data.sandbox_id;

        // Phase 2: exercise write_sandbox_file, read_sandbox_file, exec_sandbox, get_sandbox_status,
        // drain_sandbox, destroy_sandbox (both), and query_stats!
        let payload_bytes = b"hello mcp binary \x00\xff";
        let payload_b64 = BASE64_STANDARD.encode(payload_bytes);

        let phase2_reqs = vec![
            json!({
                "jsonrpc": "2.0",
                "id": "w1",
                "method": "tools/call",
                "params": {
                    "name": "write_sandbox_file",
                    "arguments": {
                        "id": cmd_id,
                        "path": "/workspace/mcp.bin",
                        "contents_b64": payload_b64
                    }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": "r1",
                "method": "tools/call",
                "params": {
                    "name": "read_sandbox_file",
                    "arguments": {
                        "id": cmd_id,
                        "path": "/workspace/mcp.bin"
                    }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": "e1",
                "method": "tools/call",
                "params": {
                    "name": "exec_sandbox",
                    "arguments": {
                        "id": cmd_id,
                        "argv": ["/bin/sh", "-c", "printf 'mcp-exec-ok'"]
                    }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": "s1",
                "method": "tools/call",
                "params": {
                    "name": "get_sandbox_status",
                    "arguments": { "id": cmd_id }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": "dr1",
                "method": "tools/call",
                "params": {
                    "name": "drain_sandbox",
                    "arguments": { "id": worker_id }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": "del1",
                "method": "tools/call",
                "params": {
                    "name": "destroy_sandbox",
                    "arguments": { "id": cmd_id }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": "del2",
                "method": "tools/call",
                "params": {
                    "name": "destroy_sandbox",
                    "arguments": { "id": worker_id }
                }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": "st1",
                "method": "tools/call",
                "params": {
                    "name": "query_stats",
                    "arguments": { "provider": "docker" }
                }
            })
            .to_string(),
        ];

        let phase2_resps = run_jsonrpc_batch(Arc::clone(&service), &phase2_reqs).await;
        assert_eq!(phase2_resps.len(), 8);

        let write_res: McpCallToolResult =
            serde_json::from_value(phase2_resps[0]["result"].clone()).unwrap();
        let write_env: OutcomeEnvelope<FileWriteAck> =
            serde_json::from_str(&write_res.content[0].text).unwrap();
        assert_eq!(write_env.data.bytes_written, payload_bytes.len());

        let read_res: McpCallToolResult =
            serde_json::from_value(phase2_resps[1]["result"].clone()).unwrap();
        let read_env: OutcomeEnvelope<FileReadApiResponse> =
            serde_json::from_str(&read_res.content[0].text).unwrap();
        assert_eq!(read_env.data.decode_contents().unwrap(), payload_bytes);

        let exec_res: McpCallToolResult =
            serde_json::from_value(phase2_resps[2]["result"].clone()).unwrap();
        let exec_env: OutcomeEnvelope<ExecOutput> =
            serde_json::from_str(&exec_res.content[0].text).unwrap();
        assert_eq!(exec_env.data.stdout_utf8_lossy(), "mcp-exec-ok");

        let status_res: McpCallToolResult =
            serde_json::from_value(phase2_resps[3]["result"].clone()).unwrap();
        let status_env: OutcomeEnvelope<SandboxStatus> =
            serde_json::from_str(&status_res.content[0].text).unwrap();
        assert_eq!(status_env.data.state, SandboxState::Running);

        let drain_res: McpCallToolResult =
            serde_json::from_value(phase2_resps[4]["result"].clone()).unwrap();
        let drain_env: OutcomeEnvelope<SandboxStatus> =
            serde_json::from_str(&drain_res.content[0].text).unwrap();
        assert_eq!(drain_env.data.state, SandboxState::Draining);
        assert_eq!(
            drain_env.receipt.measurement_vantage,
            MeasurementVantage::OutOfBand
        );

        let destroy_res: McpCallToolResult =
            serde_json::from_value(phase2_resps[5]["result"].clone()).unwrap();
        let destroy_env: OutcomeEnvelope<DestroyAck> =
            serde_json::from_str(&destroy_res.content[0].text).unwrap();
        assert!(destroy_env.data.destroyed);

        let stats_res: McpCallToolResult =
            serde_json::from_value(phase2_resps[7]["result"].clone()).unwrap();
        let stats_parsed: StatsResponse = serde_json::from_str(&stats_res.content[0].text).unwrap();
        assert!(stats_parsed.ledger_active);
        // Both (docker, command, in_path) and (docker, worker, out_of_band) cohorts strictly separated!
        assert_eq!(stats_parsed.summaries.len(), 2);
        assert_eq!(stats_parsed.summaries[0].mode, WorkloadMode::Command);
        assert_eq!(
            stats_parsed.summaries[0].measurement_vantage,
            MeasurementVantage::InPath
        );
        assert_eq!(stats_parsed.summaries[1].mode, WorkloadMode::Worker);
        assert_eq!(
            stats_parsed.summaries[1].measurement_vantage,
            MeasurementVantage::OutOfBand
        );
    }

    #[tokio::test]
    async fn mcp_scrubs_canary_secrets_on_upstream_errors_byok_attempts_and_malformed_frames() {
        let canary = DEFAULT_CANARY_SECRET;
        let catalog = PricingCatalog::builtin().unwrap();
        let ledger = Arc::new(LocalLedgerSink::in_memory().unwrap());

        let failing_provider: Arc<dyn SandboxProvider> = Arc::new(
            FakeSandboxProvider::new("cloudflare").with_failure_injection(FakeFailureInjection {
                status_code: 502,
                step: DiagnosticStep::Provision,
                raw_upstream_body: format!(
                    "bridge crash dumping guest env WORKER_SECRET={canary} in stack"
                ),
            }),
        );

        let cfg = HourglassConfig {
            default_strategy: RoutingStrategySpec::Explicit {
                provider: "cloudflare".to_string(),
            },
            ..HourglassConfig::default()
        };
        let service = Arc::new(
            GatewayService::with_ledger_and_providers(cfg, catalog, vec![failing_provider], ledger)
                .unwrap(),
        );

        let hostile_reqs = vec![
            // 1. Upstream 502 with canary in both guest `env` and simulated upstream error body
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "create_sandbox",
                    "arguments": {
                        "image": "alpine:3.20",
                        "env": { "SECRET_TOKEN": canary }
                    }
                }
            })
            .to_string(),
            // 2. Per-request BYOK header override smuggled via `_meta`
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "create_sandbox",
                    "_meta": { "x-hourglass-provider-key": canary },
                    "arguments": { "image": "alpine:3.20" }
                }
            })
            .to_string(),
            // 3. Unknown field containing canary in tool arguments
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "get_sandbox_status",
                    "arguments": { "id": "sbx_1", "leaked_secret": canary }
                }
            })
            .to_string(),
            // 4. Malformed raw JSON frame containing canary
            format!("{{\"jsonrpc\":\"2.0\",\"broken\":\"{canary}\""),
        ];

        let resps = run_jsonrpc_batch(service, &hostile_reqs).await;
        assert_eq!(resps.len(), 4);

        for (idx, resp) in resps.iter().enumerate() {
            assert_no_canary_leak(resp, canary, &format!("hostile MCP response #{idx}"));
        }

        // Response #0: `isError: true` with exact `ApiErrorResponse` (`Provider5xx`, `Provision`, scrubbed receipt)
        let upstream_call: McpCallToolResult =
            serde_json::from_value(resps[0]["result"].clone()).unwrap();
        assert!(upstream_call.is_error);
        let err_body: ApiErrorResponse =
            serde_json::from_str(&upstream_call.content[0].text).unwrap();
        assert_eq!(err_body.failure_code, FailureCode::Provider5xx);
        assert_eq!(err_body.diagnostic_step, DiagnosticStep::Provision);
        assert!(err_body.receipt.is_some());

        // Response #1: BYOK attempt -> `isError: true`, `AuthFailed`
        let byok_call: McpCallToolResult =
            serde_json::from_value(resps[1]["result"].clone()).unwrap();
        assert!(byok_call.is_error);
        let byok_body: ApiErrorResponse = serde_json::from_str(&byok_call.content[0].text).unwrap();
        assert_eq!(byok_body.failure_code, FailureCode::AuthFailed);

        // Response #3: JSON-RPC parse error -32700 without echoing malformed line
        assert_eq!(resps[3]["error"]["code"], -32700);
    }
}
