# Sandbox Router Spec

**Status:** Spec Ready
**Status Note:** All five foundational v0.1.0 architecture decisions locked on 2026-11-28. Ready for staged implementation across Lane 0 (contract freeze) and Lanes 1–4.
**Priority:** High
**Dependencies:** None (greenfield Cargo workspace)

---

## Overview

`hourglass` ("OpenRouter for Sandboxes") is a standalone open-source Rust router, CLI, HTTP gateway, and MCP tool server for AI agent sandbox execution. As sandbox providers proliferate with incompatible APIs, opaque startup latencies, and divergent billing models, `hourglass` provides one capability-gated interface across local and cloud sandboxes while capturing standardized cost, latency, and reliability receipts on every operation.

For AI engineering teams and coding-agent platforms, `hourglass` delivers zero-setup cross-provider routing, automatic failover, and reproducible benchmarks (`hourglass bench`). Under an *External Compute, Internal Custody* architecture, callers retain durable custody of source repositories, artifacts, and accounting receipts while treating sandbox execution backends—whether commercial cloud APIs or self-hosted microVM fleets—as replaceable, benchmarkable adapters.

---

## Strategic Value

- **OSS awareness & developer adoption:** Solves multi-provider sandbox fragmentation for Python, TypeScript/Node, Go, Rust, and MCP-native coding agents, backed by publishable cost/latency benchmarks (e.g., active-CPU microVMs vs. uptime-billed microVMs vs. local containers).
- **Replaceable sandbox compute:** Decouples agent platforms from single-vendor sandbox lock-in while preserving first-class support for self-hosted Fly Machines or custom worker fleets ("choose the right provider, or use your own").
- **Continuous market & cost intelligence:** `WeightedSplit` routing and dual cost accounting (`provider_reported_cost_usd` vs. `catalog_estimated_cost_usd`) turn production runs into a live comparative telemetry pipeline.

---

## Design Principles

1. **Standalone Zero-Coupling Core:** `hourglass` carries zero dependencies on any specific host platform; external control planes integrate via standard HTTP (`hourglass serve`), CLI, MCP (`hourglass mcp`), and the pluggable `HttpSink` receipt stream.
2. **Router-Observable Execution:** Unlike protocols where SDKs bypass the server to talk directly to guest daemons (such as OpenSandbox's direct `:44772` `execd` data plane), `hourglass` keeps `Command`-mode operations in-path and observes `Worker`-mode lifecycles explicitly so telemetry is never blinded.
3. **Capability Gate as a Security Boundary:** Routing is strictly two-stage—a pure capability filter (`mode`, `os_environment`, minimum `isolation_tier`, `egress`, resources) followed by a `RoutingStrategy` over the already-eligible set. A strategy can never downgrade isolation or egress posture.
4. **Two-Plane Credential Isolation & Scrub-at-Construction:** Provider control tokens never enter guest `env`; guest `env` is write-only; upstream provider error bodies are mapped to bounded diagnostic steps/codes and scrubbed at `Receipt` construction so secrets never reach responses, logs, or sinks.

---

## Core Design

### Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         Consumption Surfaces                            │
│   hourglass CLI        hourglass serve (axum/SSE)       hourglass mcp   │
│  (bench/stats/run)     (/v1/providers, /sandboxes)    (stdio projection)│
└──────────────┬─────────────────────┬─────────────────────────┬──────────┘
               └─────────────────────┼─────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                          crates/hourglass-core                          │
│                                                                         │
│  ┌──────────────────────┐    ┌───────────────────────┐                  │
│  │   Capability Gate    │───▶│   RoutingStrategy     │                  │
│  │ (mode, env, tier,    │    │ Explicit | Fallback | │                  │
│  │  egress, resources)  │    │ WeightedSplit | [Stub]│                  │
│  └──────────────────────┘    └───────────┬───────────┘                  │
│                                          ▼                              │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │             SandboxProvider Trait + CredentialSource              │  │
│  │  ┌──────────┐  ┌──────────────┐  ┌──────────┐  ┌───────────────┐  │  │
│  │  │  Docker  │  │ Fly Machines │  │   E2B    │  │  Cloudflare   │  │  │
│  │  │ (Local)  │  │  (MicroVM)   │  │ (MicroVM)│  │  Containers   │  │  │
│  │  └──────────┘  └──────────────┘  └──────────┘  └───────┬───────┘  │  │
│  └────────────────────────────────────────────────────────┼──────────┘  │
│                                                           │             │
│  ┌────────────────────────────────────────────────────────┼──────────┐  │
│  │         Scrubbed Receipt Builder + providers.toml      │          │  │
│  │     ReceiptSink: LocalLedger (SQLite/JSONL) | Stdout/OTel | Http  │  │
│  └────────────────────────────────────────────────────────┼──────────┘  │
└───────────────────────────────────────────────────────────┼─────────────┘
                                                            ▼
                                           bridges/cloudflare-worker/
                                         (Wrangler Durable Object HTTP)
```

### 1. Provider Contract, Capability Descriptors & Workload Modes

Every provider adapter implements `SandboxProvider`, declares a static/queried `CapabilityDescriptor`, and passes the mode-aware conformance suite for every mode it advertises:

```rust
// Conceptual core descriptor & mode shapes (crates/hourglass-core)
pub enum OsEnvironment {
    Linux,
    IsolateRuntime, // e.g., Cloudflare Dynamic Workers (v0.1.1)
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum IsolationTier {
    Process,      // Seatbelt / bubblewrap
    V8Isolate,    // Dynamic Worker / Wasm isolate
    Container,    // OCI / Docker runc
    GVisor,       // User-space kernel container
    MicroVm,      // Firecracker / Cloud Hypervisor / KVM
}

pub enum EgressCapability {
    None,
    Allowlist,
    Full,
}

pub struct CapabilityDescriptor {
    pub provider_id: String,
    pub os_environment: OsEnvironment,
    pub isolation_tier: IsolationTier,
    pub egress_modes: Vec<EgressCapability>,
    pub secret_proxy_supported: bool,
    pub zero_ambient_credentials: bool,
    pub warm_pool_supported: bool,
    pub snapshot_pause_supported: bool,
    pub command_mode: bool,
    pub worker_mode: bool,
}
```

**Two Workload Topologies:**
- **`Command` Mode (Imperative in-path RPC):** `create`, `exec`, `write_file`, `read_file`, `status`, `destroy`. Every call flows through `hourglass`, yielding `in_path` latency and byte-count telemetry.
- **`Worker` Mode (Outbound daemon/runner host):** Provisions an environment with image, long-lived entrypoint (e.g., OpenAI `codex exec-server`, Claude Code self-hosted runner, or a custom outbound worker daemon), narrow workload `env`, egress policy, and TTL/retire-at drain window; lifecycle and teardown are observed with `out_of_band` measurement vantage.

### 2. Telemetry, Cost & Performance Receipt Model

Every operation and completed sandbox lifecycle produces a scrubbed `Receipt` returned inline in API/CLI/MCP responses and emitted to the configured `ReceiptSink`:

```json
{
  "receipt_id": "rcpt_01j...",
  "sandbox_id": "sbx_01j...",
  "provider": "cloudflare",
  "mode": "command",
  "operation": "exec",
  "measurement_vantage": "in_path",
  "cold_start": true,
  "timings": {
    "provision_ms": 312,
    "exec_ms": 48,
    "file_io_ms": null,
    "active_duration_ms": null,
    "drain_ms": null,
    "teardown_ms": null
  },
  "resources": {
    "vcpu": 1.0,
    "memory_mb": 1024,
    "vcpu_seconds": 0.048,
    "memory_gb_seconds": 0.048
  },
  "cost": {
    "billing_model": "active_cpu",
    "pricing_catalog_version": "2026.11.1",
    "catalog_estimated_cost_usd": 0.000004,
    "provider_reported_cost_usd": null
  },
  "outcome": {
    "ok": true,
    "failure_code": null,
    "diagnostic_step": null
  }
}
```

- **Closed Failure Enum:** `auth_failed`, `quota_exceeded`, `capability_unsatisfied`, `image_pull_failed`, `provision_timeout`, `exec_timeout`, `worker_never_ready`, `oom_killed`, `network_blocked`, `provider_5xx`, `aborted`, `internal_error`.
- **`ReceiptSink` Implementations:**
  1. `LocalLedger` (SQLite / append-only JSONL) — OSS default powering `hourglass bench` and `hourglass stats`.
  2. `StdoutJsonl` / `Otel` — stateless structured logging / tracing mode.
  3. `HttpSink` — NDJSON/webhook sink seam for external platform accounting with local disk disabled.

### 3. Provider Roster & Routing Pipeline

**v0.1.0 Adapters (4):**
1. **`docker`** — Local Docker Engine (`Command` + `Worker`); zero-API-key OSS quickstart and deterministic CI conformance anchor.
2. **`fly`** — Fly Machines REST API (`api.machines.dev/v1`, Firecracker `MicroVm`, `Command` + `Worker`, uptime billing); validates the self-hosted microVM / outbound worker seam.
3. **`e2b`** — E2B REST + `envd` HTTP API (`MicroVm`, `Command`, uptime billing); flagship commercial benchmark baseline.
4. **`cloudflare`** — Cloudflare Containers (`MicroVm`, `Command` + `Worker`, active-CPU billing) paired with `bridges/cloudflare-worker/` Wrangler HTTP bridge (`POST /v1/sandbox`, `/exec`, `/file/*`, `DELETE`).

**Routing Strategies (post-Capability Gate):**
- `Explicit`: Named provider ID.
- `FallbackChain`: Ordered provider list failing over on retryable provisioning/quota/5xx failures (emitting failure receipts per attempt).
- `WeightedSplit`: Deterministic/random traffic weights (e.g., 90/10) across eligible providers for live production benchmarking.
- `Cheapest`: Defined behind the `RoutingStrategy` trait seam in v0.1.0; promoted once `WeightedSplit` receipts validate `providers.toml` accuracy.

### 4. Configuration & Credential Boundary

```toml
# hourglass.toml
default_strategy = { type = "explicit", provider = "docker" }
allow_byok = false # Fixed false in v0.1.0; per-request BYOK header passthrough is v0.1.1

[server]
bind = "127.0.0.1:8080"
# Read from HOURGLASS_API_KEY; verified in constant time

[telemetry]
sink = "local_ledger" # "local_ledger" | "stdout_jsonl" | "http"
ledger_path = ".hourglass/receipts.db"

[providers.docker]
enabled = true

[providers.fly]
enabled = true
org_slug = "personal"
region = "sjc"
# Token resolved via CredentialSource from FLY_API_TOKEN

[providers.e2b]
enabled = true
# Key resolved via CredentialSource from E2B_API_KEY

[providers.cloudflare]
enabled = true
# Bridge URL & key resolved from CLOUDFLARE_SANDBOX_URL / CLOUDFLARE_SANDBOX_API_KEY
```

---

## MVP Scope

**Included:**
- Cargo workspace (`crates/hourglass-core`, `crates/hourglass-server`, `crates/hourglass-cli`) and `providers.toml` rate card.
- `SandboxProvider` trait (`Command` + `Worker` modes), `CapabilityDescriptor` (including `OsEnvironment` and `V8Isolate`), and mode-aware conformance suite with mandatory canary-secret scrubbing assertions.
- Four v0.1.0 adapters (`docker`, `fly`, `e2b`, `cloudflare`) + `bridges/cloudflare-worker/` Wrangler template.
- Capability Gate + `Explicit`, `FallbackChain`, and `WeightedSplit` routing strategies (`Cheapest` trait seam stubbed).
- Scrubbed `Receipt` builder + `LocalLedger` (SQLite/JSONL), `StdoutJsonl`, and `HttpSink` trait seam.
- `hourglass serve` (`axum` HTTP/SSE + OpenAPI 3.1), `hourglass` CLI (`bench`, `stats`, `providers`, `sandbox`), and `hourglass mcp` (thin stdio JSON-RPC projection of gateway operations, built last).
- `CredentialSource` trait seam wired to startup config/env (`allow_byok = false`).

**Deferred to V2:**
- v0.1.1+ adapters: Daytona, Cloudflare Dynamic Workers (`IsolateRuntime`), OpenSandbox (`:8080`/`:44772` backend), Google Vertex Sandbox.
- Live multi-tenant per-request BYOK header passthrough (`allow_byok = true`).
- Production promotion of `Cheapest` / latency-adaptive routing after live receipt calibration.
- Snapshot/checkpoint cross-provider portability and interactive PTY/WebSocket terminal multiplexing.

---

## Success Metrics

- **Zero-to-benchmark time:** Any developer with Docker installed runs `cargo test` and `hourglass bench --providers docker` in under 2 minutes with zero cloud credentials.
- **Cross-provider benchmark fidelity:** `hourglass bench` produces reproducible Markdown/JSON tables comparing cold-start, exec, file I/O, teardown, and dual cost fields across Docker, Fly, E2B, and Cloudflare Containers.
- **Zero secret leakage:** 100% of adapters pass the canary-secret upstream-error and write-only `env` conformance suite.
- **Surface parity:** HTTP gateway (`hourglass serve`) and MCP server (`hourglass mcp`) project identical schemas and `Receipt` envelopes from `hourglass-core`.

---

## Fluency

- **Vocabulary (Stable):** `provider`, `capability_descriptor`, `isolation_tier`, `os_environment`, `mode` (`command` | `worker`), `strategy` (`explicit` | `fallback_chain` | `weighted_split`), `receipt`, `measurement_vantage` (`in_path` | `out_of_band`).
- **Grammar (Stable):** Callers specify workload requirements (`mode`, optional capability floor, optional routing strategy override) on `create`; subsequent `exec`, `write_file`, `read_file`, `status`, and `destroy` address the returned `sandbox_id` and return `{ result, receipt }`.
- **Anti-Patterns (Stable):** Never pass provider control keys in guest `env` (pass only narrow workload tokens such as `CODEX_API_KEY` or `WORKER_SESSION_TOKEN`); never compare `in_path` and `out_of_band` timings without filtering on `measurement_vantage`; never add MCP-only capabilities that diverge from `hourglass serve`.
- **Authorization (Stable):** `hourglass serve` enforces constant-time Bearer token verification; `CredentialSource` resolves provider control credentials strictly server-side in v0.1.0 (`allow_byok = false`).
- **Degradation (Stable):** Unsatisfied capability floors fail fast with `capability_unsatisfied` before touching any provider; `FallbackChain` advances only on retryable provider errors and emits one failure `Receipt` per failed attempt.
- **Validation (Stable):** Mode-aware conformance test suite + canary-secret scrubbing test required for every `SandboxProvider` implementation.

---

## Implementation Notes

### Parallel Worker Swarm Decomposition

- **Lane 0 — Contract & Workspace Skeleton (Blocking; runs first):**
  Owns root `Cargo.toml`, `providers.toml`, and `crates/hourglass-core` trait/type definitions (`SandboxProvider`, `CapabilityDescriptor`, `Receipt`, `FailureCode`, `ReceiptSink`, `CredentialSource`, `RoutingStrategy`, capability-gate signature, and reusable mode-aware + canary-scrubbing conformance harness). Compiles cleanly with stubs before parallel fan-out.
- **Lane 1 — Provider Adapters (Parallel sub-lanes after Lane 0):**
  `docker`, `fly`, `e2b`, and `cloudflare` (+ `bridges/cloudflare-worker/`). Each owns its own module under `crates/hourglass-core/src/adapters/<name>/` and passes the Lane 0 conformance + canary scrubbing suite.
- **Lane 2 — Router & Strategies (Parallel after Lane 0):**
  Owns `crates/hourglass-core/src/router/` (capability gate + `Explicit`, `FallbackChain`, `WeightedSplit`, stubbed `Cheapest`), tested against deterministic mock providers without importing concrete adapters.
- **Lane 3 — Telemetry, Catalog & Sinks (Parallel after Lane 0):**
  Owns `crates/hourglass-core/src/telemetry/` (scrubbed `Receipt` construction, `providers.toml` cost calculator, `LocalLedger` SQLite/JSONL, `StdoutJsonl`, `HttpSink` seam).
- **Lane 4 — Surfaces (Integrates after Lanes 1–3; `mcp` strictly last):**
  Owns `crates/hourglass-server` (`axum` HTTP/SSE + OpenAPI 3.1) and `crates/hourglass-cli` (`serve`, `bench`, `stats`, `providers`, `sandbox`, and thin stdio `mcp` projection last).
