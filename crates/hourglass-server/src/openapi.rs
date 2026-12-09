//! OpenAPI 3.1.0 specification generator for the `hourglass` HTTP/SSE gateway.
//!
//! Serves `GET /openapi.json` and generates the tracked root `/openapi.json` document with
//! byte-for-byte parity and exact `OutcomeEnvelope` + `Receipt` schemas matching `hourglass-core`.

use serde_json::{json, Value};

use crate::server_version;

fn envelope_schema(data_schema_ref: &str, description: &str) -> Value {
    json!({
        "type": "object",
        "description": description,
        "required": ["data", "receipt"],
        "additionalProperties": false,
        "properties": {
            "data": { "$ref": data_schema_ref },
            "receipt": { "$ref": "#/components/schemas/Receipt" },
            "execution_receipt": {
                "type": ["object", "null"],
                "description": "Optional Ed25519 Wind Stream BAYG settlement receipt returned alongside the Hourglass receipt"
            }
        }
    })
}

fn error_responses() -> Value {
    json!({
        "400": {
            "description": "Invalid request payload, query parameter, or sandbox file path",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ApiErrorResponse" }
                }
            }
        },
        "401": {
            "description": "Missing/invalid Bearer token or unsupported per-request BYOK header",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ApiErrorResponse" }
                }
            }
        },
        "404": {
            "description": "Sandbox not found",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ApiErrorResponse" }
                }
            }
        },
        "422": {
            "description": "Requested capability floor, mode, or image could not be satisfied",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ApiErrorResponse" }
                }
            }
        },
        "429": {
            "description": "Provider quota or rate limit exceeded",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ApiErrorResponse" }
                }
            }
        },
        "502": {
            "description": "Upstream sandbox provider error",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ApiErrorResponse" }
                }
            }
        },
        "504": {
            "description": "Sandbox provisioning, command execution, or worker drain timed out",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ApiErrorResponse" }
                }
            }
        }
    })
}

/// Builds the canonical OpenAPI `3.1.0` JSON document describing all `hourglass serve` routes and schemas.
pub fn build_openapi_document() -> Value {
    let errs = error_responses();

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Hourglass Sandbox Router API",
            "version": server_version(),
            "description": "Capability-gated HTTP/SSE gateway for AI agent sandboxes across Docker, Fly Machines, E2B, Cloudflare Containers, Modal, Daytona (Linux & Windows), Blaxel, Tensorlake, Boat.dev, Namespace Cloud (macOS & Windows), and Smol Machines with scrubbed cost, latency, and reliability receipts.",
            "license": {
                "name": "Apache-2.0",
                "identifier": "Apache-2.0"
            }
        },
        "servers": [
            {
                "url": "http://127.0.0.1:8080",
                "description": "Default local hourglass gateway"
            }
        ],
        "paths": build_openapi_paths(&errs),
        "components": build_openapi_components()
    })
}

fn build_openapi_paths(errs: &Value) -> Value {
    json!({
            "/health": {
                "get": {
                    "operationId": "getHealth",
                    "summary": "Unauthenticated gateway liveness check",
                    "responses": {
                        "200": {
                            "description": "Gateway is healthy",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/HealthResponse" }
                                }
                            }
                        }
                    }
                }
            },
            "/openapi.json": {
                "get": {
                    "operationId": "getOpenApiSpec",
                    "summary": "Retrieve the OpenAPI 3.1.0 specification document",
                    "responses": {
                        "200": {
                            "description": "OpenAPI 3.1.0 JSON document",
                            "content": {
                                "application/json": {
                                    "schema": { "type": "object" }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/providers": {
                "get": {
                    "operationId": "listProviders",
                    "summary": "List registered sandbox providers, capability descriptors, and rate cards",
                    "security": [{ "bearerAuth": [] }, {}],
                    "responses": {
                        "200": {
                            "description": "Registered providers and pricing catalog metadata",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/ProvidersListResponse" }
                                }
                            }
                        },
                        "401": errs["401"].clone()
                    }
                }
            },
            "/v1/sandboxes": {
                "post": {
                    "operationId": "createSandbox",
                    "summary": "Provision a Command or Worker sandbox through the Capability Gate and routing strategy",
                    "security": [{ "bearerAuth": [] }, {}],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/CreateSandboxApiRequest" }
                            }
                        }
                    },
                    "responses": {
                        "201": {
                            "description": "Sandbox provisioned with inline scrubbed receipt",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/SandboxHandleEnvelope" }
                                }
                            }
                        },
                        "400": errs["400"].clone(),
                        "401": errs["401"].clone(),
                        "422": errs["422"].clone(),
                        "429": errs["429"].clone(),
                        "502": errs["502"].clone(),
                        "504": errs["504"].clone()
                    }
                }
            },
            "/v1/sandboxes/{id}": {
                "get": {
                    "operationId": "getSandboxStatus",
                    "summary": "Query sandbox lifecycle status",
                    "security": [{ "bearerAuth": [] }, {}],
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Observed sandbox status and receipt",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/SandboxStatusEnvelope" }
                                }
                            }
                        },
                        "401": errs["401"].clone(),
                        "404": errs["404"].clone(),
                        "502": errs["502"].clone()
                    }
                },
                "delete": {
                    "operationId": "destroySandbox",
                    "summary": "Tear down and destroy a sandbox instance",
                    "security": [{ "bearerAuth": [] }, {}],
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Sandbox destroyed with teardown receipt",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/DestroyAckEnvelope" }
                                }
                            }
                        },
                        "401": errs["401"].clone(),
                        "404": errs["404"].clone(),
                        "502": errs["502"].clone()
                    }
                }
            },
            "/v1/sandboxes/{id}/exec": {
                "post": {
                    "operationId": "execSandbox",
                    "summary": "Execute an in-path command inside a Command-mode sandbox (JSON or unbuffered SSE)",
                    "security": [{ "bearerAuth": [] }, {}],
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        }
                    ],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/ExecHttpRequest" }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "Completed command output envelope (`application/json`) or incremental SSE stream (`text/event-stream` emitting `stdout`, `stderr`, `exit`, `receipt`, and `error` events)",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/ExecOutputEnvelope" }
                                },
                                "text/event-stream": {
                                    "schema": {
                                        "type": "string",
                                        "description": "Unbuffered Server-Sent Events stream (`stdout`, `stderr`, `exit`, `receipt`, `error`)"
                                    }
                                }
                            }
                        },
                        "400": errs["400"].clone(),
                        "401": errs["401"].clone(),
                        "404": errs["404"].clone(),
                        "502": errs["502"].clone(),
                        "504": errs["504"].clone()
                    }
                }
            },
            "/v1/sandboxes/{id}/files": {
                "put": {
                    "operationId": "writeSandboxFile",
                    "summary": "Write binary-safe file contents inside /workspace",
                    "security": [{ "bearerAuth": [] }, {}],
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        }
                    ],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/FileWriteHttpRequest" }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "File written with file_io receipt",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/FileWriteAckEnvelope" }
                                }
                            }
                        },
                        "400": errs["400"].clone(),
                        "401": errs["401"].clone(),
                        "404": errs["404"].clone(),
                        "502": errs["502"].clone()
                    }
                },
                "get": {
                    "operationId": "readSandboxFile",
                    "summary": "Read binary-safe file contents from /workspace (base64-encoded)",
                    "security": [{ "bearerAuth": [] }, {}],
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "path",
                            "in": "query",
                            "required": true,
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Base64-encoded file contents and receipt",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/FileReadApiResponseEnvelope" }
                                }
                            }
                        },
                        "400": errs["400"].clone(),
                        "401": errs["401"].clone(),
                        "404": errs["404"].clone(),
                        "502": errs["502"].clone()
                    }
                }
            },
            "/v1/sandboxes/{id}/drain": {
                "post": {
                    "operationId": "drainSandbox",
                    "summary": "Initiate graceful drain on a Worker-mode sandbox",
                    "security": [{ "bearerAuth": [] }, {}],
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Worker drain status and out_of_band receipt",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/SandboxStatusEnvelope" }
                                }
                            }
                        },
                        "401": errs["401"].clone(),
                        "404": errs["404"].clone(),
                        "502": errs["502"].clone(),
                        "504": errs["504"].clone()
                    }
                }
            },
            "/v1/stats": {
                "get": {
                    "operationId": "queryStats",
                    "summary": "Query p50/p95 latency, cost, and reliability benchmark summaries from LocalLedgerSink",
                    "security": [{ "bearerAuth": [] }, {}],
                    "parameters": [
                        {
                            "name": "provider",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "mode",
                            "in": "query",
                            "required": false,
                            "schema": { "$ref": "#/components/schemas/WorkloadMode" }
                        },
                        {
                            "name": "measurement_vantage",
                            "in": "query",
                            "required": false,
                            "schema": { "$ref": "#/components/schemas/MeasurementVantage" }
                        },
                        {
                            "name": "operation",
                            "in": "query",
                            "required": false,
                            "schema": { "$ref": "#/components/schemas/SandboxOperation" }
                        },
                        {
                            "name": "sandbox_id",
                            "in": "query",
                            "required": false,
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Benchmark summaries grouped strictly by (provider, mode, measurement_vantage)",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/StatsResponse" }
                                }
                            }
                        },
                        "400": errs["400"].clone(),
                        "401": errs["401"].clone()
                    }
                }
            }
    })
}

fn build_openapi_components() -> Value {
    let mut schemas = serde_json::Map::new();
    for (k, v) in build_openapi_core_schemas()
        .as_object()
        .expect("core schemas map")
    {
        schemas.insert(k.clone(), v.clone());
    }
    for (k, v) in build_openapi_receipt_and_envelope_schemas()
        .as_object()
        .expect("receipt schemas map")
    {
        schemas.insert(k.clone(), v.clone());
    }

    json!({
        "securitySchemes": {
            "bearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "description": "Constant-time verified gateway token configured via HOURGLASS_API_KEY"
            }
        },
        "schemas": Value::Object(schemas)
    })
}

fn build_openapi_core_schemas() -> Value {
    json!({
                "HealthResponse": {
                    "type": "object",
                    "required": ["ok", "version"],
                    "additionalProperties": false,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "version": { "type": "string" }
                    }
                },
                "OsEnvironment": {
                    "type": "string",
                    "enum": ["linux", "macos", "windows", "isolate_runtime"]
                },
                "IsolationTier": {
                    "type": "string",
                    "enum": ["process", "v8_isolate", "container", "gvisor", "micro_vm"]
                },
                "EgressCapability": {
                    "type": "string",
                    "enum": ["none", "allowlist", "full"]
                },
                "EgressPolicy": {
                    "oneOf": [
                        {
                            "type": "string",
                            "enum": ["none", "full"]
                        },
                        {
                            "type": "object",
                            "required": ["allowlist"],
                            "additionalProperties": false,
                            "properties": {
                                "allowlist": {
                                    "type": "array",
                                    "items": { "type": "string" }
                                }
                            }
                        }
                    ]
                },
                "WorkloadMode": {
                    "type": "string",
                    "enum": ["command", "worker"]
                },
                "MeasurementVantage": {
                    "type": "string",
                    "enum": ["in_path", "out_of_band"]
                },
                "SandboxOperation": {
                    "type": "string",
                    "enum": [
                        "create",
                        "spawn_worker",
                        "exec",
                        "write_file",
                        "read_file",
                        "status",
                        "drain",
                        "destroy",
                        "route_gate"
                    ]
                },
                "SandboxState": {
                    "type": "string",
                    "enum": ["pending", "running", "draining", "stopped", "failed"]
                },
                "BillingModel": {
                    "type": "string",
                    "enum": ["local", "uptime", "active_cpu"]
                },
                "TelemetrySinkKind": {
                    "type": "string",
                    "enum": ["local_ledger", "stdout_jsonl", "otel", "http"]
                },
                "FailureCode": {
                    "type": "string",
                    "enum": [
                        "auth_failed",
                        "quota_exceeded",
                        "capability_unsatisfied",
                        "image_pull_failed",
                        "provision_timeout",
                        "oom_killed",
                        "network_blocked",
                        "provider_5xx",
                        "aborted",
                        "internal_error",
                        "exec_timeout",
                        "file_io_error",
                        "worker_never_ready",
                        "drain_deadline_exceeded",
                        "worker_entrypoint_failed"
                    ]
                },
                "DiagnosticStep": {
                    "type": "string",
                    "enum": [
                        "config",
                        "auth",
                        "capability_gate",
                        "route_select",
                        "provision",
                        "worker_boot",
                        "exec",
                        "file_io",
                        "status",
                        "drain",
                        "teardown",
                        "telemetry"
                    ]
                },
                "CapabilityDescriptor": {
                    "type": "object",
                    "required": [
                        "provider_id",
                        "os_environment",
                        "isolation_tier",
                        "egress_modes",
                        "secret_proxy_supported",
                        "zero_ambient_credentials",
                        "warm_pool_supported",
                        "snapshot_pause_supported",
                        "command_mode",
                        "worker_mode",
                        "gpu_models",
                        "max_gpus"
                    ],
                    "additionalProperties": false,
                    "properties": {
                        "provider_id": { "type": "string" },
                        "os_environment": { "$ref": "#/components/schemas/OsEnvironment" },
                        "isolation_tier": { "$ref": "#/components/schemas/IsolationTier" },
                        "egress_modes": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/EgressCapability" }
                        },
                        "secret_proxy_supported": { "type": "boolean" },
                        "zero_ambient_credentials": { "type": "boolean" },
                        "warm_pool_supported": { "type": "boolean" },
                        "snapshot_pause_supported": { "type": "boolean" },
                        "command_mode": { "type": "boolean" },
                        "worker_mode": { "type": "boolean" },
                        "gpu_models": {
                            "type": "array",
                            "items": { "type": "string" }
                        },
                        "max_gpus": { "type": "integer", "minimum": 0 }
                    }
                },
                "ProviderRateCard": {
                    "type": "object",
                    "required": [
                        "billing_model",
                        "vcpu_per_second_usd",
                        "memory_gb_per_second_usd",
                        "disk_gb_per_second_usd",
                        "gpu_per_second_usd",
                        "base_invocation_usd"
                    ],
                    "additionalProperties": false,
                    "properties": {
                        "display_name": { "type": "string" },
                        "billing_model": { "$ref": "#/components/schemas/BillingModel" },
                        "vcpu_per_second_usd": { "type": "number" },
                        "memory_gb_per_second_usd": { "type": "number" },
                        "disk_gb_per_second_usd": { "type": "number" },
                        "gpu_per_second_usd": { "type": "number" },
                        "gpu_rates": {
                            "type": "object",
                            "additionalProperties": { "type": "number" }
                        },
                        "base_invocation_usd": { "type": "number" }
                    }
                },
                "ProviderInfo": {
                    "type": "object",
                    "required": ["provider_id", "capabilities"],
                    "additionalProperties": false,
                    "properties": {
                        "provider_id": { "type": "string" },
                        "capabilities": { "$ref": "#/components/schemas/CapabilityDescriptor" },
                        "rate_card": { "$ref": "#/components/schemas/ProviderRateCard" }
                    }
                },
                "RoutingStrategySpec": {
                    "oneOf": [
                        {
                            "type": "object",
                            "required": ["type", "provider"],
                            "additionalProperties": false,
                            "properties": {
                                "type": { "type": "string", "enum": ["explicit"] },
                                "provider": { "type": "string" }
                            }
                        },
                        {
                            "type": "object",
                            "required": ["type", "providers"],
                            "additionalProperties": false,
                            "properties": {
                                "type": { "type": "string", "enum": ["fallback_chain"] },
                                "providers": {
                                    "type": "array",
                                    "items": { "type": "string" }
                                }
                            }
                        },
                        {
                            "type": "object",
                            "required": ["type", "weights"],
                            "additionalProperties": false,
                            "properties": {
                                "type": { "type": "string", "enum": ["weighted_split"] },
                                "weights": {
                                    "type": "object",
                                    "additionalProperties": { "type": "integer", "minimum": 0 }
                                }
                            }
                        },
                        {
                            "type": "object",
                            "required": ["type"],
                            "additionalProperties": false,
                            "properties": {
                                "type": { "type": "string", "enum": ["cheapest"] }
                            }
                        }
                    ]
                },
                "ProvidersListResponse": {
                    "type": "object",
                    "required": ["pricing_catalog_version", "default_strategy", "providers"],
                    "additionalProperties": false,
                    "properties": {
                        "pricing_catalog_version": { "type": "string" },
                        "default_strategy": { "$ref": "#/components/schemas/RoutingStrategySpec" },
                        "providers": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/ProviderInfo" }
                        }
                    }
                },
                "GpuSpec": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "model": {
                            "type": "string",
                            "description": "Canonical GPU SKU identifier (e.g. T4, L4, A10G, L40S, A100-40GB, A100-80GB, H100, H200, B200)"
                        },
                        "count": {
                            "type": "integer",
                            "minimum": 1,
                            "default": 1,
                            "description": "Number of accelerator devices requested (>= 1, defaults to 1)"
                        },
                        "min_vram_gb": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Optional per-GPU minimum VRAM floor in GiB"
                        }
                    }
                },
                "ResourceSpec": {
                    "type": "object",
                    "required": ["vcpu", "memory_mb"],
                    "additionalProperties": false,
                    "properties": {
                        "vcpu": { "type": "number" },
                        "memory_mb": { "type": "integer", "minimum": 1 },
                        "disk_mb": { "type": "integer", "minimum": 1 },
                        "gpu": { "$ref": "#/components/schemas/GpuSpec" }
                    }
                },
                "CapabilityRequirements": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "os_environment": { "$ref": "#/components/schemas/OsEnvironment" },
                        "min_isolation_tier": { "$ref": "#/components/schemas/IsolationTier" },
                        "require_secret_proxy": { "type": "boolean" },
                        "require_zero_ambient_credentials": { "type": "boolean" },
                        "require_warm_pool": { "type": "boolean" },
                        "require_snapshot_pause": { "type": "boolean" },
                        "min_resources": { "$ref": "#/components/schemas/ResourceSpec" }
                    }
                },
                "CreateSandboxApiRequest": {
                    "type": "object",
                    "required": ["image"],
                    "additionalProperties": false,
                    "properties": {
                        "mode": { "$ref": "#/components/schemas/WorkloadMode" },
                        "image": { "type": "string" },
                        "entrypoint": {
                            "type": "array",
                            "items": { "type": "string" }
                        },
                        "env": {
                            "type": "object",
                            "description": "Write-only guest environment variables (redacted in all logs, statuses, and receipts)",
                            "additionalProperties": { "type": "string" }
                        },
                        "egress": { "$ref": "#/components/schemas/EgressPolicy" },
                        "resources": { "$ref": "#/components/schemas/ResourceSpec" },
                        "ttl_secs": { "type": "integer", "minimum": 1 },
                        "drain_grace_secs": { "type": "integer", "minimum": 0 },
                        "capabilities": { "$ref": "#/components/schemas/CapabilityRequirements" },
                        "strategy": { "$ref": "#/components/schemas/RoutingStrategySpec" },
                        "correlation_id": {
                            "type": "string",
                            "description": "Optional scrubbed request correlation identifier stamped onto emitted receipts"
                        }
                    }
                },
                "SandboxHandle": {
                    "type": "object",
                    "required": ["sandbox_id", "provider_id", "mode", "state"],
                    "additionalProperties": false,
                    "properties": {
                        "sandbox_id": { "type": "string" },
                        "provider_id": { "type": "string" },
                        "mode": { "$ref": "#/components/schemas/WorkloadMode" },
                        "state": { "$ref": "#/components/schemas/SandboxState" },
                        "provider_instance_id": { "type": "string" }
                    }
                },
                "SandboxStatus": {
                    "type": "object",
                    "required": ["sandbox_id", "provider_id", "mode", "state"],
                    "additionalProperties": false,
                    "properties": {
                        "sandbox_id": { "type": "string" },
                        "provider_id": { "type": "string" },
                        "mode": { "$ref": "#/components/schemas/WorkloadMode" },
                        "state": { "$ref": "#/components/schemas/SandboxState" },
                        "exit_code": { "type": "integer" },
                        "active_duration_ms": { "type": "integer" },
                        "failure_code": { "$ref": "#/components/schemas/FailureCode" },
                        "resources": { "$ref": "#/components/schemas/ResourceSpec" },
                        "peak_memory_mb": { "type": "integer", "minimum": 0 }
                    }
                },
                "ExecHttpRequest": {
                    "type": "object",
                    "required": ["argv"],
                    "additionalProperties": false,
                    "properties": {
                        "argv": {
                            "type": "array",
                            "minItems": 1,
                            "items": { "type": "string" }
                        },
                        "cwd": { "type": "string" },
                        "env": {
                            "type": "object",
                            "description": "Write-only command environment variables",
                            "additionalProperties": { "type": "string" }
                        },
                        "timeout_ms": { "type": "integer", "minimum": 1 },
                        "stdin": {
                            "type": "array",
                            "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                        },
                        "stdin_b64": {
                            "type": "string",
                            "format": "byte"
                        }
                    }
                },
                "ExecOutput": {
                    "type": "object",
                    "required": ["exit_code", "stdout", "stderr"],
                    "additionalProperties": false,
                    "properties": {
                        "exit_code": { "type": "integer" },
                        "stdout": {
                            "type": "array",
                            "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                        },
                        "stderr": {
                            "type": "array",
                            "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                        }
                    }
                },
                "FileWriteHttpRequest": {
                    "type": "object",
                    "required": ["path"],
                    "additionalProperties": false,
                    "properties": {
                        "path": { "type": "string" },
                        "contents_b64": {
                            "type": "string",
                            "format": "byte",
                            "description": "Base64-encoded file bytes"
                        },
                        "contents": {
                            "type": "array",
                            "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                        }
                    }
                },
                "FileWriteAck": {
                    "type": "object",
                    "required": ["path", "bytes_written"],
                    "additionalProperties": false,
                    "properties": {
                        "path": { "type": "string" },
                        "bytes_written": { "type": "integer", "minimum": 0 }
                    }
                },
                "FileReadApiResponse": {
                    "type": "object",
                    "required": ["path", "contents_b64", "size_bytes"],
                    "additionalProperties": false,
                    "properties": {
                        "path": { "type": "string" },
                        "contents_b64": { "type": "string", "format": "byte" },
                        "size_bytes": { "type": "integer", "minimum": 0 }
                    }
                },
                "DestroyAck": {
                    "type": "object",
                    "required": ["sandbox_id", "destroyed"],
                    "additionalProperties": false,
                    "properties": {
                        "sandbox_id": { "type": "string" },
                        "destroyed": { "type": "boolean" }
                    }
                }
    })
}

fn build_openapi_receipt_and_envelope_schemas() -> Value {
    json!({
                "ReceiptTimings": {
                    "type": "object",
                    "required": [
                        "provision_ms",
                        "exec_ms",
                        "file_io_ms",
                        "active_duration_ms",
                        "drain_ms",
                        "teardown_ms"
                    ],
                    "additionalProperties": false,
                    "properties": {
                        "provision_ms": { "type": ["integer", "null"] },
                        "exec_ms": { "type": ["integer", "null"] },
                        "file_io_ms": { "type": ["integer", "null"] },
                        "active_duration_ms": { "type": ["integer", "null"] },
                        "drain_ms": { "type": ["integer", "null"] },
                        "teardown_ms": { "type": ["integer", "null"] }
                    }
                },
                "ReceiptResources": {
                    "type": "object",
                    "required": ["vcpu", "memory_mb", "vcpu_seconds", "memory_gb_seconds"],
                    "additionalProperties": false,
                    "properties": {
                        "vcpu": { "type": "number" },
                        "memory_mb": { "type": "integer" },
                        "vcpu_seconds": { "type": "number" },
                        "memory_gb_seconds": { "type": "number" },
                        "disk_gb_seconds": { "type": "number" },
                        "peak_memory_mb": { "type": "integer", "minimum": 0 },
                        "gpu_model": { "type": "string" },
                        "gpu_count": { "type": "integer", "minimum": 1 },
                        "gpu_seconds": { "type": "number", "minimum": 0 }
                    }
                },
                "ReceiptCost": {
                    "type": "object",
                    "required": [
                        "billing_model",
                        "pricing_catalog_version",
                        "catalog_estimated_cost_usd",
                        "provider_reported_cost_usd"
                    ],
                    "additionalProperties": false,
                    "properties": {
                        "billing_model": { "$ref": "#/components/schemas/BillingModel" },
                        "pricing_catalog_version": { "type": "string" },
                        "catalog_estimated_cost_usd": { "type": "number" },
                        "provider_reported_cost_usd": { "type": ["number", "null"] }
                    }
                },
                "ReceiptOutcome": {
                    "type": "object",
                    "required": ["ok", "failure_code", "diagnostic_step"],
                    "additionalProperties": false,
                    "properties": {
                        "ok": { "type": "boolean" },
                        "failure_code": {
                            "oneOf": [
                                { "$ref": "#/components/schemas/FailureCode" },
                                { "type": "null" }
                            ]
                        },
                        "diagnostic_step": {
                            "oneOf": [
                                { "$ref": "#/components/schemas/DiagnosticStep" },
                                { "type": "null" }
                            ]
                        }
                    }
                },
                "ReceiptSignature": {
                    "type": "object",
                    "required": ["alg", "kid", "sig"],
                    "additionalProperties": false,
                    "properties": {
                        "alg": { "type": "string", "enum": ["Ed25519"] },
                        "kid": { "type": "string" },
                        "sig": { "type": "string" }
                    }
                },
                "Receipt": {
                    "type": "object",
                    "required": [
                        "receipt_id",
                        "sandbox_id",
                        "provider",
                        "mode",
                        "operation",
                        "measurement_vantage",
                        "cold_start",
                        "timings",
                        "resources",
                        "cost",
                        "outcome",
                        "timestamp"
                    ],
                    "additionalProperties": false,
                    "properties": {
                        "receipt_id": { "type": "string" },
                        "sandbox_id": { "type": ["string", "null"] },
                        "provider": { "type": "string" },
                        "mode": { "$ref": "#/components/schemas/WorkloadMode" },
                        "operation": { "$ref": "#/components/schemas/SandboxOperation" },
                        "measurement_vantage": { "$ref": "#/components/schemas/MeasurementVantage" },
                        "cold_start": { "type": "boolean" },
                        "timings": { "$ref": "#/components/schemas/ReceiptTimings" },
                        "resources": { "$ref": "#/components/schemas/ReceiptResources" },
                        "cost": { "$ref": "#/components/schemas/ReceiptCost" },
                        "outcome": { "$ref": "#/components/schemas/ReceiptOutcome" },
                        "timestamp": { "type": "string", "format": "date-time" },
                        "subject_id": { "type": "string" },
                        "correlation_id": { "type": "string" },
                        "receipt_sha256": { "type": "string" },
                        "signature": { "$ref": "#/components/schemas/ReceiptSignature" }
                    }
                },
                "LatencyStats": {
                    "type": "object",
                    "required": ["count", "p50_ms", "p95_ms", "mean_ms"],
                    "additionalProperties": false,
                    "properties": {
                        "count": { "type": "integer", "minimum": 0 },
                        "p50_ms": { "type": ["number", "null"] },
                        "p95_ms": { "type": ["number", "null"] },
                        "mean_ms": { "type": ["number", "null"] }
                    }
                },
                "ProviderBenchmarkSummary": {
                    "type": "object",
                    "required": [
                        "provider",
                        "mode",
                        "measurement_vantage",
                        "total_ops",
                        "succeeded_ops",
                        "failed_ops",
                        "success_rate",
                        "failure_counts",
                        "cold_provision_ms",
                        "warm_provision_ms",
                        "exec_ms",
                        "file_io_ms",
                        "drain_ms",
                        "teardown_ms",
                        "total_vcpu_seconds",
                        "total_memory_gb_seconds",
                        "total_catalog_estimated_cost_usd",
                        "total_provider_reported_cost_usd",
                        "reported_cost_receipt_count",
                        "observed_cost_drift_usd"
                    ],
                    "additionalProperties": false,
                    "properties": {
                        "provider": { "type": "string" },
                        "mode": { "$ref": "#/components/schemas/WorkloadMode" },
                        "measurement_vantage": { "$ref": "#/components/schemas/MeasurementVantage" },
                        "total_ops": { "type": "integer", "minimum": 0 },
                        "succeeded_ops": { "type": "integer", "minimum": 0 },
                        "failed_ops": { "type": "integer", "minimum": 0 },
                        "success_rate": { "type": "number" },
                        "failure_counts": {
                            "type": "object",
                            "additionalProperties": { "type": "integer", "minimum": 0 }
                        },
                        "cold_provision_ms": { "$ref": "#/components/schemas/LatencyStats" },
                        "warm_provision_ms": { "$ref": "#/components/schemas/LatencyStats" },
                        "exec_ms": { "$ref": "#/components/schemas/LatencyStats" },
                        "file_io_ms": { "$ref": "#/components/schemas/LatencyStats" },
                        "drain_ms": { "$ref": "#/components/schemas/LatencyStats" },
                        "teardown_ms": { "$ref": "#/components/schemas/LatencyStats" },
                        "total_vcpu_seconds": { "type": "number" },
                        "total_memory_gb_seconds": { "type": "number" },
                        "total_gpu_seconds": { "type": "number", "minimum": 0 },
                        "max_peak_memory_mb": { "type": "integer", "minimum": 0 },
                        "total_catalog_estimated_cost_usd": { "type": "number" },
                        "total_provider_reported_cost_usd": { "type": ["number", "null"] },
                        "reported_cost_receipt_count": { "type": "integer", "minimum": 0 },
                        "observed_cost_drift_usd": { "type": ["number", "null"] }
                    }
                },
                "StatsResponse": {
                    "type": "object",
                    "required": ["sink", "ledger_active", "summaries"],
                    "additionalProperties": false,
                    "properties": {
                        "sink": { "$ref": "#/components/schemas/TelemetrySinkKind" },
                        "ledger_active": { "type": "boolean" },
                        "summaries": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/ProviderBenchmarkSummary" }
                        }
                    }
                },
                "SandboxHandleEnvelope": envelope_schema(
                    "#/components/schemas/SandboxHandle",
                    "OutcomeEnvelope<SandboxHandle>"
                ),
                "SandboxStatusEnvelope": envelope_schema(
                    "#/components/schemas/SandboxStatus",
                    "OutcomeEnvelope<SandboxStatus>"
                ),
                "ExecOutputEnvelope": envelope_schema(
                    "#/components/schemas/ExecOutput",
                    "OutcomeEnvelope<ExecOutput>"
                ),
                "FileWriteAckEnvelope": envelope_schema(
                    "#/components/schemas/FileWriteAck",
                    "OutcomeEnvelope<FileWriteAck>"
                ),
                "FileReadApiResponseEnvelope": envelope_schema(
                    "#/components/schemas/FileReadApiResponse",
                    "OutcomeEnvelope<FileReadApiResponse>"
                ),
                "DestroyAckEnvelope": envelope_schema(
                    "#/components/schemas/DestroyAck",
                    "OutcomeEnvelope<DestroyAck>"
                ),
                "ApiErrorResponse": {
                    "type": "object",
                    "required": ["error", "failure_code", "diagnostic_step", "receipt"],
                    "additionalProperties": false,
                    "properties": {
                        "error": { "type": "string" },
                        "failure_code": { "$ref": "#/components/schemas/FailureCode" },
                        "diagnostic_step": { "$ref": "#/components/schemas/DiagnosticStep" },
                        "receipt": {
                            "oneOf": [
                                { "$ref": "#/components/schemas/Receipt" },
                                { "type": "null" }
                            ]
                        }
                    }
                }
    })
}

/// Renders the canonical pretty-printed OpenAPI `3.1.0` JSON document with trailing newline.
pub fn openapi_json_string() -> String {
    let mut formatted = serde_json::to_string_pretty(&build_openapi_document())
        .expect("serialize OpenAPI 3.1.0 JSON specification");
    formatted.push('\n');
    formatted
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn committed_openapi_json_matches_generator_byte_for_byte() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../openapi.json");
        let committed = std::fs::read_to_string(&path).expect("read root openapi.json");
        assert_eq!(
            committed.as_bytes(),
            openapi_json_string().as_bytes(),
            "root openapi.json must match openapi_json_string() byte-for-byte"
        );
    }
}
