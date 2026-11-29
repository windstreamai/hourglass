<img width="1680" height="561" alt="hourglass" src="https://github.com/user-attachments/assets/60db33d8-9e38-4109-9190-f9b6080c3b20" />

# Hourglass

**OpenRouter for Sandboxes** — an open-source capability-gated Rust router, CLI, HTTP/SSE gateway, and MCP tool server for AI agent sandbox execution.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

---

## Why `hourglass`?

AI coding agents and tool-use runtimes face fragmented sandbox APIs, opaque cold-start latencies, and incompatible billing models (`local` containers vs. `uptime`-billed microVMs vs. `active_cpu` containers). `hourglass` provides a single capability-gated execution and accounting layer across local and cloud sandbox backends:

- **Capability Gate as a Hard Security Boundary:** Routing is strictly two-stage. Every provisioning request first passes a pure capability filter (`mode`, `os_environment`, ordered `isolation_tier`, `egress` posture, and `resources`) before any `RoutingStrategy` (`explicit`, `fallback_chain`, or `weighted_split`) selects a candidate. A routing policy can never downgrade isolation or network posture.
- **Two First-Class Workload Topologies (`InPath` vs. `OutOfBand`):**
  - **`Command` mode (`in_path`):** Imperative RPC (`create`, `exec` over JSON or unbuffered SSE, `/workspace`-confined binary `write_file` / `read_file`, `status`, `destroy`) with router-observed latency receipts on every call.
  - **`Worker` mode (`out_of_band`):** Long-lived outbound daemon or runner hosting (`spawn_worker`, `status`, graceful `SIGTERM` `drain`, `destroy`) with explicit lifecycle vantage separation so `in_path` and `out_of_band` timings are never conflated.
- **Two-Plane Credential Isolation & Scrubbed `Receipt`s:** Provider control-plane tokens (`FLY_API_TOKEN`, `E2B_API_KEY`, `CLOUDFLARE_SANDBOX_API_KEY`) stay strictly server-side (`allow_byok = false` in v0.1.0) and never enter guest environments. Guest `env` (`SecretEnvMap`) is write-only, and upstream errors are classified into closed `FailureCode` + `DiagnosticStep` enums so raw error bodies and secrets never leak into responses, logs, or telemetry sinks.
- **Standardized Cost, Latency & Reliability Accounting:** Every operation emits a scrubbed `Receipt` pairing deterministic catalog estimates (`providers.toml`) alongside `provider_reported_cost_usd`, persisted to bundled SQLite WAL (`local_ledger`), stateless `stdout_jsonl` / `otel`, or remote `http` NDJSON sinks.

---

## Supported Providers (`v0.1.0`)

Output from `hourglass --config hourglass.example.toml providers --format markdown`:

| Provider                           | Enabled | Configured | OS    | Isolation | Cmd | Worker | Egress     | Secret Proxy | Billing    | vCPU/s (USD) | Mem GiB/s (USD) | Disk GiB/s (USD) | Base/Inv (USD) |
| :--------------------------------- | :------ | :--------- | :---- | :-------- | :-- | :----- | :--------- | :----------- | :--------- | -----------: | --------------: | ---------------: | -------------: |
| docker (Docker Engine (Local))     | yes     | yes        | linux | container | yes | yes    | none, full | no           | local      |  $0.00000000 |     $0.00000000 |      $0.00000000 |    $0.00000000 |
| fly (Fly Machines)                 | no      | no         | linux | micro_vm  | yes | yes    | full       | no           | uptime     |  $0.00000075 |     $0.00000193 |      $0.00000006 |    $0.00000000 |
| e2b (E2B Sandboxes)                | no      | no         | linux | micro_vm  | yes | no     | full       | no           | uptime     |  $0.00001400 |     $0.00000450 |      $0.00000000 |    $0.00000000 |
| cloudflare (Cloudflare Containers) | no      | no         | linux | micro_vm  | yes | yes    | none, full | yes          | active_cpu |  $0.00002000 |     $0.00000250 |      $0.00000007 |    $0.00000000 |

_Pricing catalog version: `2026.11.1`_

---

## Live Benchmark (`hourglass bench`)

Unedited output captured on Apple Silicon macOS with Docker Engine `29.9.2` (`alpine:3.20`, 3 end-to-end trials of `create -> write_file 1 KiB -> read_file verify -> exec sh -lc "echo ok" -> destroy`):

```bash
hourglass --config hourglass.example.toml bench --providers docker --iterations 3 --ledger :memory: --format markdown
```

| Provider | Mode    | Vantage | Billing |        Success | Cold Prov p50/p95 | Warm Prov p50/p95 |   Exec p50/p95 | File I/O p50/p95 | Drain p50/p95 | Teardown p50/p95 | Catalog Est. (USD) | Provider Rep. (USD) |
| :------- | :------ | :------ | :------ | -------------: | ----------------: | ----------------: | -------------: | ---------------: | ------------: | ---------------: | -----------------: | ------------------: |
| docker   | command | in_path | local   | 100.0% (15/15) |  141.0 / 376.0 ms |               n/a | 40.0 / 40.0 ms |   38.0 / 57.0 ms |           n/a |  82.0 / 112.0 ms |          $0.000000 |                 n/a |

_Pricing catalog `2026.11.1` — cohorts strictly separated by `(provider, mode, measurement_vantage)`._

> **Multi-provider benchmarks:** `fly`, `e2b`, and `cloudflare` rows unlock automatically when `FLY_API_TOKEN`, `E2B_API_KEY`, and `CLOUDFLARE_SANDBOX_URL` + `CLOUDFLARE_SANDBOX_API_KEY` are exported:
> ```bash
> hourglass bench --providers docker,fly,e2b,cloudflare --iterations 5 --output bench-report.md
> ```

---

## Quickstart

### 1. Build & Configure (Zero Cloud API Keys Required)

```bash
cargo build --release -p hourglass-cli
cp hourglass.example.toml hourglass.toml
```

`hourglass.example.toml` enables local `docker` out of the box (`providers.docker.enabled = true`) and keeps cloud adapters disabled (`enabled = false`) until you opt in.

### 2. Inspect Providers, Benchmark & Query Receipt Stats

```bash
# List providers, capability descriptors, and rate cards (markdown or json)
./target/release/hourglass providers
./target/release/hourglass providers --format json

# Run reproducible benchmarks into the local SQLite WAL receipt ledger (.hourglass/receipts.db)
./target/release/hourglass bench --providers docker --iterations 3

# Re-query historical p50/p95 latency, reliability, and dual-cost summaries at any time
./target/release/hourglass stats
./target/release/hourglass stats --provider docker --mode command --format json
```

### 3. Imperative Sandbox CLI (`hourglass sandbox`)

Every operation routes through `SandboxRouter` and returns `{ "data": ..., "receipt": ... }` (`--format pretty` or `--format json`), working seamlessly across separate CLI invocations:

```bash
# Create a Command-mode sandbox
./target/release/hourglass sandbox create --provider docker --image alpine:3.20

# Write & read files confined under /workspace, execute commands, check status, and destroy
./target/release/hourglass sandbox write-file <SANDBOX_ID> --path /workspace/hello.txt --contents "hello hourglass"
./target/release/hourglass sandbox read-file  <SANDBOX_ID> --path /workspace/hello.txt
./target/release/hourglass sandbox exec       <SANDBOX_ID> -- sh -lc "cat /workspace/hello.txt"
./target/release/hourglass sandbox status     <SANDBOX_ID>
./target/release/hourglass sandbox destroy    <SANDBOX_ID>
```

---

## HTTP/SSE Gateway (`hourglass serve`) & OpenAPI 3.1

Start the Axum HTTP/SSE gateway (backed by constant-time SHA-256 + `subtle::ConstantTimeEq` Bearer authentication when `HOURGLASS_API_KEY` is set):

```bash
export HOURGLASS_API_KEY="replace-with-strong-gateway-secret"
./target/release/hourglass serve --bind 127.0.0.1:8080
```

| Method & Path                    | Description                                                                                  |
| :------------------------------- | :------------------------------------------------------------------------------------------- |
| `GET /health`                    | Unauthenticated liveness probe (`{"ok": true, "version": "0.1.0"}`)                          |
| `GET /openapi.json`              | OpenAPI `3.1.0` specification (tracked at [`openapi.json`](./openapi.json))                  |
| `GET /v1/providers`              | Registered provider `CapabilityDescriptor`s, `ProviderRateCard`s, and default strategy       |
| `POST /v1/sandboxes`             | Provision a `Command` or `Worker` sandbox -> `201 OutcomeEnvelope<SandboxHandle>`            |
| `GET /v1/sandboxes/{id}`         | Query sandbox lifecycle status -> `OutcomeEnvelope<SandboxStatus>`                           |
| `POST /v1/sandboxes/{id}/exec`   | Execute command -> JSON `OutcomeEnvelope<ExecOutput>` or unbuffered SSE (`Accept: text/event-stream`) |
| `PUT /v1/sandboxes/{id}/files`   | Write binary-safe file (`contents_b64` or `contents`) -> `OutcomeEnvelope<FileWriteAck>`     |
| `GET /v1/sandboxes/{id}/files`   | Read base64-encoded file (`?path=/workspace/...`) -> `OutcomeEnvelope<FileReadApiResponse>`  |
| `POST /v1/sandboxes/{id}/drain`  | Initiate graceful `Worker` drain -> `OutcomeEnvelope<SandboxStatus>`                         |
| `DELETE /v1/sandboxes/{id}`      | Destroy sandbox instance -> `OutcomeEnvelope<DestroyAck>`                                    |
| `GET /v1/stats`                  | Query `(provider, mode, measurement_vantage)` summaries from `LocalLedgerSink`               |

---

## MCP Tool Server (`hourglass mcp`)

`hourglass mcp` runs a newline-delimited JSON-RPC 2.0 MCP server over `stdio`, projecting the exact 9 `/v1/*` operations and `OutcomeEnvelope` / `Receipt` schemas of `hourglass serve` (`list_providers`, `create_sandbox`, `get_sandbox_status`, `exec_sandbox`, `write_sandbox_file`, `read_sandbox_file`, `drain_sandbox`, `destroy_sandbox`, `query_stats`) with all diagnostic logs directed strictly to `stderr`.

Add `hourglass` to **Claude Code**, **Codex**, **Cursor**, or **Antigravity** MCP configuration:

```json
{
  "mcpServers": {
    "hourglass": {
      "command": "/path/to/hourglass",
      "args": ["--config", "/path/to/hourglass.toml", "mcp"],
      "env": {
        "FLY_API_TOKEN": "${FLY_API_TOKEN}",
        "E2B_API_KEY": "${E2B_API_KEY}",
        "CLOUDFLARE_SANDBOX_URL": "${CLOUDFLARE_SANDBOX_URL}",
        "CLOUDFLARE_SANDBOX_API_KEY": "${CLOUDFLARE_SANDBOX_API_KEY}"
      }
    }
  }
}
```

---

## Companion Cloudflare Containers Bridge (`bridges/cloudflare-worker/`)

[`bridges/cloudflare-worker/`](./bridges/cloudflare-worker/README.md) provides a zero-dependency TypeScript Cloudflare Worker + Durable Object Containers bridge pairing 1:1 with `[providers.cloudflare]` (`active_cpu` billing):

```bash
cd bridges/cloudflare-worker
wrangler secret put SANDBOX_API_KEY
wrangler deploy

# Run offline bridge conformance & canary-scrubbing unit tests (Node.js >= 22.6)
node --test test/bridge.test.ts
```

---

## Workspace Layout & Testing

- `crates/hourglass-core`: Capability descriptors, `SandboxProvider` trait, conformance & canary-scrubbing harness, `SandboxRouter` + strategies, `Receipt` scrubber, `PricingCatalog`, and adapters (`docker`, `fly`, `e2b`, `cloudflare`).
- `crates/hourglass-server`: Shared `GatewayService`, Axum HTTP + unbuffered SSE routes, constant-time Bearer auth, and OpenAPI `3.1.0` generator.
- `crates/hourglass-cli`: `hourglass` binary (`serve`, `bench`, `stats`, `providers`, `sandbox`, `mcp`).
- `bridges/cloudflare-worker`: Companion Wrangler Durable Object container HTTP bridge.
- `providers.toml` & `hourglass.example.toml`: Versioned OSS provider rate card (`2026.11.1`) and documented zero-key starter config.

```bash
cargo test --workspace
cd bridges/cloudflare-worker && node --test test/bridge.test.ts
```

---

## License

Copyright 2026 Wind Stream, Inc. Licensed under the Apache License, Version 2.0 (see [LICENSE](./LICENSE) and [NOTICE](./NOTICE)).
