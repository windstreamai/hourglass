# `@hourglass/cloudflare-sandbox-bridge`

Zero-dependency TypeScript Cloudflare Worker + Durable Object Containers HTTP bridge template for [`hourglass`](../../README.md) (`providers.cloudflare`).

## 1-Minute Deploy

```bash
cd bridges/cloudflare-worker
wrangler secret put SANDBOX_API_KEY
wrangler deploy
```

Then configure `hourglass` with the deployed Worker URL and identical control-plane key:

```bash
export CLOUDFLARE_SANDBOX_URL="https://hourglass-sandbox-bridge.<your-subdomain>.workers.dev"
export CLOUDFLARE_SANDBOX_API_KEY="<your-sandbox-api-key>"
```

## Offline Local Unit Tests

Requires Node.js `>= 22.6` (native TypeScript type stripping, zero `npm install` needed):

```bash
node --test test/bridge.test.ts
```

## Security Model

1. **Constant-time Bearer auth:** All `/v1/*` routes verify `Authorization: Bearer <SANDBOX_API_KEY>` via fixed-width SHA-256 digest + byte-length comparison without early exit.
2. **Write-only guest `env`:** Workload `env` maps passed to `POST /v1/sandbox` and `POST /v1/sandbox/:id/exec` are injected ephemerally into the container process and never persisted to Durable Object storage or echoed in status/error responses.
3. **Strict `/workspace` confinement:** `PUT`/`GET /v1/sandbox/:id/file/*` resolve strictly inside `/workspace` and reject `..`, `.`, leading `/` absolute escapes, `\`, and null bytes (`\0` / `%00`) with `400 {"error": "invalid_path", "code": "invalid_request", "step": "file_io"}`.
4. **Bounded error scrubbing:** Container and runtime exceptions are classified into closed `{ error, code, step }` JSON payloads (and SSE `error` frames) so raw upstream error strings never leak guest secrets.

## Wire API Reference

### `GET /health`

Unauthenticated liveness check.

- **200 OK:** `{"ok": true}`

---

### Authentication (`/v1/*`)

Every `/v1/*` request requires header `Authorization: Bearer <SANDBOX_API_KEY>`.

- **401 Unauthorized:** `{"error": "unauthorized", "code": "auth_failed", "step": "auth"}`

---

### `POST /v1/sandbox`

Starts a Durable Object container in `"command"` or `"worker"` mode.

- **Request JSON:**
  ```json
  {
    "id": "sbx_optional_custom_id",
    "mode": "command",
    "image": "cloudflare/sandbox:bookworm",
    "entrypoint": ["node", "/workspace/worker.mjs"],
    "env": { "WORKLOAD_TOKEN": "..." },
    "enable_internet": false,
    "ttl_seconds": 300,
    "drain_grace_seconds": 10
  }
  ```
- **201 Created:**
  ```json
  {
    "id": "sbx_4e8f...",
    "status": "running",
    "cold_start": true,
    "provision_ms": 285
  }
  ```

---

### `GET /v1/sandbox/:id`

Queries current lifecycle state without exposing guest `env`.

- **200 OK:**
  ```json
  {
    "id": "sbx_4e8f...",
    "mode": "command",
    "status": "running",
    "exit_code": null,
    "active_duration_ms": 1420
  }
  ```
  (`status`: `"pending" | "running" | "draining" | "stopped" | "failed"`)

---

### `POST /v1/sandbox/:id/exec`

Executes a command inside a running sandbox.

- **Request JSON:**
  ```json
  {
    "argv": ["python3", "-c", "print('ok')"],
    "cwd": "/workspace",
    "env": { "EXTRA_VAR": "1" },
    "timeout_ms": 30000
  }
  ```
- **200 OK (`Accept: application/json`, default):**
  ```json
  {
    "exit_code": 0,
    "stdout_b64": "b2sK",
    "stderr_b64": "",
    "exec_ms": 19
  }
  ```
- **200 OK (`Accept: text/event-stream`):**
  Emits SSE frames:
  - `event: stdout` -> `data: {"chunk_b64": "<base64>"}`
  - `event: stderr` -> `data: {"chunk_b64": "<base64>"}`
  - `event: exit` -> `data: {"exit_code": 0, "exec_ms": 19}`
  - `event: error` -> `data: {"error": "exec_timeout", "code": "exec_timeout", "step": "exec"}`

---

### `PUT /v1/sandbox/:id/file/*` & `GET /v1/sandbox/:id/file/*`

Binary-safe file I/O confined under `/workspace/<wildcard>`.

- **`PUT` Request:** Raw `application/octet-stream` bytes.
- **`PUT` 200 OK:**
  ```json
  {
    "path": "/workspace/nested/data.bin",
    "bytes_written": 1024,
    "file_io_ms": 3
  }
  ```
- **`GET` 200 OK:** Raw `application/octet-stream` binary body (`X-File-Io-Ms` header).
- **400 Bad Request (path escape):** `{"error": "invalid_path", "code": "invalid_request", "step": "file_io"}`
- **404 Not Found (missing file):** `{"error": "file_not_found", "code": "not_found", "step": "file_io"}`

---

### `POST /v1/sandbox/:id/drain`

Sends `SIGTERM` and initiates graceful worker drain window.

- **200 OK:**
  ```json
  {
    "status": "draining",
    "drain_ms": 4
  }
  ```

---

### `DELETE /v1/sandbox/:id`

Stops and destroys the container and clears Durable Object state.

- **200 OK:**
  ```json
  {
    "deleted": true,
    "teardown_ms": 11
  }
  ```

---

### Error Envelope

All failures return bounded JSON `{ "error": string, "code": string, "step": string }` where `step` is one of `"auth" | "routing" | "provision" | "status" | "exec" | "file_io" | "drain" | "teardown" | "internal"` and `code` maps to `hourglass` failure codes (`"auth_failed"`, `"invalid_request"`, `"not_found"`, `"quota_exceeded"`, `"capability_unsatisfied"`, `"image_pull_failed"`, `"provision_timeout"`, `"exec_timeout"`, `"file_io_error"`, `"worker_never_ready"`, `"drain_deadline_exceeded"`, `"worker_entrypoint_failed"`, `"oom_killed"`, `"network_blocked"`, `"provider_5xx"`, `"aborted"`, `"internal_error"`).

---

## License

Copyright 2026 Wind Stream, Inc. Licensed under the Apache License, Version 2.0 (`Apache-2.0` — see [`LICENSE`](../../LICENSE) and [`NOTICE`](../../NOTICE)).
