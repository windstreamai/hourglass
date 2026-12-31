<img width="1680" height="561" alt="Hourglass" src="https://github.com/user-attachments/assets/78d99701-3411-486a-af33-b82b47cfc550" />

# Hourglass

**Sandbox Router for Software Factories and AI Agents**

[![CI](https://github.com/windstreamai/hourglass/actions/workflows/ci.yml/badge.svg)](https://github.com/windstreamai/hourglass/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

Hourglass is Wind Stream’s open-source sandbox router for software factories and AI agents. It gives agents a common interface to run commands, manage files, and start workers across Docker and cloud sandbox providers. Route by operating system, GPU accelerator SKU or VRAM floor, isolation, and network policy. Each operation produces a receipt with timing and estimated CPU, memory, and GPU cost.

We built Hourglass for Wind Stream’s Product Factory, where agents need a consistent way to run builds and tests across sandbox environments, including Apple Silicon macOS. We’re sharing the router, benchmarks, and provider findings so teams building agent infrastructure can evaluate their options and contribute their own results. [Wind Stream](https://windstream.ai)

## What changes when you switch providers?

A Linux test suite, an isolated worker, and a macOS build have different requirements. Hourglass checks those requirements against the providers you enable before dispatching work.

| Provider | OS | Isolation | GPUs | Workloads | Outbound networking |
| --- | --- | --- | --- | --- | --- |
| Docker Engine (`docker`) | Linux | Container | Opt-in (`--gpus`) | Commands, workers | On or off |
| Fly Machines (`fly`) | Linux | MicroVM | Opt-in (`A10G`–`A100`) | Commands, workers | On |
| E2B Sandboxes (`e2b`) | Linux | MicroVM | — | Commands | On |
| Cloudflare Containers (`cloudflare`) | Linux | MicroVM | — | Commands, workers | On or off |
| Modal Sandboxes (`modal`) | Linux | gVisor | `T4`–`B200` (up to 8) | Commands, workers | On or off |
| Daytona Sandboxes (`daytona`) | Linux | Container | `T4`–`RTX-PRO-6000` (up to 8) | Commands, workers | On or off |
| Blaxel Sandboxes (`blaxel`) | Linux | MicroVM | — | Commands, workers | On |
| Tensorlake Sandboxes (`tensorlake`) | Linux | MicroVM (CPU) / gVisor (GPU) | `T4`–`H100` (up to 8) | Commands | On, allowlist, or off |
| Boat.dev Sandboxes (`boat`) | Linux | MicroVM | — | Commands, workers | On |
| Smol Machines (`smolmachines`) | Linux | MicroVM | — | Commands, workers | On, allowlist, or off |
| Namespace Cloud (`namespace`) | macOS | MicroVM | — | Commands, workers | On or off |
| Namespace Cloud (`namespace_windows`) | Windows | MicroVM | — | Commands, workers | On or off |
| Daytona Sandboxes (`daytona_windows`) | Windows | MicroVM | — | Commands, workers | On or off |
| [Modal Sandboxes](./bridges/modal-node/README.md#windows-server-2025) (`modal_windows`) | Windows | MicroVM | — | Commands | On or off |

For example, a Linux worker requiring microVM isolation and disabled outbound networking can route to Cloudflare Containers. A CUDA job requesting `--gpu H100` or `--min-vram-gb 80` skips CPU-only providers at the Capability Gate and routes across Modal, Daytona, or Tensorlake. A workload requiring `--os macos` can route to Namespace Cloud on Apple Silicon, and a command requiring `--os windows` can route to Namespace Cloud, Daytona or Modal Windows VMs.

Cost estimates use a versioned rate card. Billing minimums, start fees, and standby storage also affect provider bills. [Hourglass rate card](./providers.toml) · [Provider billing notes](./benchmarks/reuse/README.md#what-costs-money-between-tool-calls)

## What the benchmarks show

Sandbox lifecycle overhead matters when agents repeatedly run short commands. In the cloud trials, Blaxel’s median command took **216 ms** and median teardown took **1,132 ms**. Namespace macOS had median times of **11.7 seconds** to provision, **266 ms** to execute, and **14.6 seconds** to shut down.

### Full-lifecycle baseline

Cloud measurements cover five runs per provider from a US East (`iad`) runner on November 30–December 2, 2026. Each run created a sandbox, executed `uname -srm`, and waited for confirmed teardown. All runs succeeded. The local Docker reference uses a separate workload, described below. These measurements capture lifecycle overhead for small commands. Build and test workloads need their own measurements.

| Provider | Provision `p50` | Exec `p50` | Teardown `p50` | Lifecycle `p50` | `min`–`max` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Docker Engine (`docker`, local Apple Silicon, `n=30`)ᵃ | 116 ms | 34 ms | 78 ms | — | — |
| E2B Sandboxes (`e2b`) | 230 ms | 231 ms | 120 ms | 581 ms | 470–638 ms |
| Daytona Sandboxes (`daytona`) | 117 ms | 131 ms | 981 ms | 1,229 ms | 1,153–1,563 ms |
| Modal Sandboxes (`modal`)ᵇ | —ᵇ | —ᵇ | —ᵇ | 1,347 ms | 1,223–1,785 ms |
| Blaxel Sandboxes (`blaxel`) | 228 ms | 216 ms | 1,132 ms | 1,598 ms | 1,445–1,732 ms |
| Smol Machines (`smolmachines`) | 1,044 ms | 91 ms | 499 ms | 1,656 ms | 1,621–1,662 ms |
| Boat.dev Sandboxes (`boat`) | 1,061 ms | 249 ms | 400 ms | 1,715 ms | 1,476–1,970 ms |
| Cloudflare Containers (`cloudflare`)ᵇ | —ᵇ | —ᵇ | —ᵇ | 1,724 ms | 1,527–3,055 ms |
| Tensorlake Sandboxes (`tensorlake`) | 1,551 ms | 785 ms | 166 ms | 2,503 ms | 2,448–2,887 ms |
| Fly Machines (`fly`, cold create)ᵇ | —ᵇ | —ᵇ | —ᵇ | 4,621 ms | 3,847–4,787 ms |
| Namespace Cloud (`namespace`, macOS) | 11,734 ms | 266 ms | 14,649 ms | 26,904 ms | 26,598–27,398 ms |

<details>
<summary>Benchmark environments and local Docker methodology</summary>

Cloud Linux guests ran on `x86_64`. Namespace Cloud used macOS 15.7.5 on virtualized Apple M5 Pro hardware with 6 vCPUs and 14 GiB of memory.

| Provider | Guest kernel |
| --- | --- |
| Docker Engine (`docker`, local Apple Silicon, `n=30`)ᵃ | `Linux 7.0.14-linuxkit aarch64` |
| E2B Sandboxes (`e2b`) | `Linux 6.1.189+ x86_64` |
| Daytona Sandboxes (`daytona`) | `Linux 6.8 / 6.17 / 7.0-generic x86_64` |
| Modal Sandboxes (`modal`)ᵇ | `Linux 4.19.0-gvisor x86_64` |
| Blaxel Sandboxes (`blaxel`) | `Linux 6.12.114 x86_64` |
| Smol Machines (`smolmachines`) | `Linux 6.18.60 x86_64` |
| Boat.dev Sandboxes (`boat`) | `Linux 6.8.0-117-generic x86_64` |
| Cloudflare Containers (`cloudflare`)ᵇ | `Linux 6.18.64-cloudflare-microvm-2026.11.44 x86_64` |
| Tensorlake Sandboxes (`tensorlake`) | `Linux 7.0.7 x86_64` |
| Fly Machines (`fly`, cold create)ᵇ | `Linux 6.12.119-fly x86_64` |
| Namespace Cloud (`namespace`, macOS) | `Darwin 24.6.0 arm64` |

ᵃ The local Docker reference was measured November 29, 2026 on Apple Silicon, macOS 15.7.9, and Docker Engine 29.9.2. Each of 30 trials created an `alpine:3.20` container, wrote and verified a 1 KiB file, ran `sh -lc 'echo ok'`, and destroyed the container. All 150 operations succeeded.

| Operation | Median | p95 |
| --- | ---: | ---: |
| Start a fresh container | 116 ms | 135 ms |
| Write or read 1 KiB (per operation) | 38 ms | 49 ms |
| Run the command | 34 ms | 45 ms |
| Destroy the container | 78 ms | 93 ms |

The local start, exec, and destroy medians sum to 228 ms, or 304 ms including file I/O. The median and range for the full lifecycle are unavailable.

ᵇ Modal, Cloudflare, and Fly were measured in a concurrent three-provider sweep, with five rounds each. That sweep recorded end-to-end duration. Individual phase timings are unavailable.

A separate reuse experiment found that keeping a Docker sandbox across a five-second pause delivered the next passing test a median **190 ms sooner** across ten matched pairs. [Reuse experiment and raw data](./benchmarks/reuse/README.md)

</details>

### GPU lifecycle and teardown baseline

Live Modal `T4:1` GPU sandbox trials (`n=5`, `nvidia/cuda:12.6.0-base-ubuntu24.04`) measured **737 ms** median cold start (`p95` 962 ms), **1,035 ms** median `nvidia-smi` execution, **852 ms** median confirmed teardown (`terminate()` + `poll() = 137`), **2,671 ms** median lifecycle core, and **0 ms** post-ACK / post-destroy zombie egress across all five runs (`$0.000635` median estimated cost per run under the `2026.12.3` rate card). [GPU benchmark report and raw JSON](./benchmarks/gpu/README.md)

### A successful delete response can precede shutdown

In separate teardown traces, an external collector received traffic from Namespace macOS for **13.87 seconds** after its destroy API returned `200 OK`. Blaxel’s measured post-response window was **1.14 seconds**. Hourglass waits for the provider to confirm a terminal state before recording a successful teardown.

The teardown report includes each provider’s API response, state transitions, packet arrival times, and network-policy constraints. Packet arrival times include network transit. [Teardown experiment and methodology](./benchmarks/teardown-beacon/README.md)

### Portable Ed25519-signed receipts and tenant attribution (`v0.5.0`)

Set `HOURGLASS_RECEIPT_SIGNING_KEY` (PKCS#8 PEM, 64-char hex seed, or 32-byte base64/base64url seed) and optional `HOURGLASS_RECEIPT_KEY_ID` to attach canonical `receipt_sha256` digests and detached `Ed25519` signatures to every emitted and returned receipt. Verify any standalone receipt or `OutcomeEnvelope` JSON file offline with `hourglass verify-receipt <file> --public-key <pem-or-key-or-path>`. Multi-tenant gateways can pass optional `X-Hourglass-Subject` and `X-Hourglass-Correlation-Id` headers to enforce fail-closed per-subject sandbox isolation (`404`) and thread scrubbed attribution onto every receipt, or target any remote Hourglass gateway via `--gateway-url` / `HOURGLASS_GATEWAY_URL`.

## Get started

With Rust and Docker Engine installed, run the local benchmark from the repository root.

```sh
cargo build --release -p hourglass-cli
./target/release/hourglass --config hourglass.example.toml bench \
  --providers docker --iterations 30 --ledger :memory: --output bench-report.md
```

To compare providers, configure credentials in `hourglass.toml` and pass any combination of provider IDs (`docker`, `fly`, `e2b`, `cloudflare`, `modal`, `daytona`, `blaxel`, `tensorlake`, `boat`, `smolmachines`, `namespace`, `namespace_windows`, `daytona_windows`, or `modal_windows`) to `--providers`, or add `--mode worker` to benchmark long-lived worker startup, health checks, drain, and teardown. [Provider configuration](./hourglass.example.toml) · [Cloudflare bridge](./bridges/cloudflare-worker/README.md) · [Modal bridge](./bridges/modal-node/README.md)

Use the CLI for individual jobs, the HTTP/SSE gateway for services, or the MCP server for an agent integration.

```sh
# Route to an enabled Linux microVM with outbound networking disabled
SBX=$(./target/release/hourglass sandbox --format json create \
  --os linux --min-isolation micro-vm --egress none | jq -r '.data.sandbox_id')
./target/release/hourglass sandbox exec "$SBX" -- uname -srm
./target/release/hourglass sandbox destroy "$SBX"

# Route to virtualized Apple Silicon macOS
MAC_SBX=$(./target/release/hourglass sandbox --format json create \
  --os macos | jq -r '.data.sandbox_id')
./target/release/hourglass sandbox exec "$MAC_SBX" -- sw_vers
./target/release/hourglass sandbox destroy "$MAC_SBX"

# Route to an enabled cloud Windows microVM
WIN_SBX=$(./target/release/hourglass sandbox --format json create \
  --os windows --egress none | jq -r '.data.sandbox_id')
./target/release/hourglass sandbox exec "$WIN_SBX" -- cmd.exe /c ver
./target/release/hourglass sandbox destroy "$WIN_SBX"

# Route a GPU workload to Modal (or configure a GPU fallback_chain across modal, daytona, tensorlake)
GPU_SBX=$(./target/release/hourglass sandbox --format json create \
  --provider modal --image nvidia/cuda:12.6.0-base-ubuntu24.04 --gpu H100:1 --min-vram-gb 80 | jq -r '.data.sandbox_id')
./target/release/hourglass sandbox exec "$GPU_SBX" -- nvidia-smi
./target/release/hourglass sandbox destroy "$GPU_SBX"

# Start the HTTP/SSE gateway or stdio JSON-RPC MCP server
./target/release/hourglass --config hourglass.toml serve --bind 127.0.0.1:8080
./target/release/hourglass --config hourglass.toml mcp

# Target a remote HTTP gateway and verify an Ed25519-signed receipt offline
HOURGLASS_GATEWAY_URL=https://sandbox.example.com HOURGLASS_API_KEY=... \
  ./target/release/hourglass providers --format json
./target/release/hourglass verify-receipt receipt.json --public-key receipt-pub.pem
```

## Design experiment

[What survives a sandbox?](./context/sandbox-state-and-authority.md) explores owner-controlled volumes, explicit memory promotion and customer-managed credentials. [Run the example](./experiments/sandbox-state/README.md) to save a review, replace the process and recover it with a fresh grant.

## Help shape the next benchmark

Which build or test should we run next? Share a reproducible workload, the environment it needs, and the result that would make it useful to your team. Sandbox providers can contribute adapters and measurements for the workloads they support. [Suggest a workload](https://github.com/windstreamai/hourglass/issues/new) · [Request a sandbox provider](https://github.com/windstreamai/hourglass/issues/new?template=sandbox-request.yml) · [Contributing](./CONTRIBUTING.md)

[HTTP API](./openapi.json) · [Apache 2.0 license](./LICENSE) · [Notices](./NOTICE)
