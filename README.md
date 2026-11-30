<img width="1680" height="561" alt="Hourglass" src="https://github.com/user-attachments/assets/78d99701-3411-486a-af33-b82b47cfc550" />

# Hourglass

**Sandbox Router for Software Factories and AI Agents**

[![CI](https://github.com/windstreamai/hourglass/actions/workflows/ci.yml/badge.svg)](https://github.com/windstreamai/hourglass/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

On one Mac, **starting a Docker sandbox took 3.4× as long as running `echo ok` inside it**. Across 30 trials, the medians were 116 ms to start and 34 ms to execute.

Hourglass is an open-source sandbox router for software factories and AI agents. Licensed under `Apache-2.0`, it routes workloads across local Docker and nine cloud sandbox providers with capability gating before dispatch, confirmed terminal teardowns, and scrubbed latency and cost receipts on every operation.

## One command in a fresh sandbox

Each trial started a new `alpine:3.20` container, wrote a 1 KiB file, read it back and verified the contents, ran `sh -lc 'echo ok'`, then destroyed the container. All 150 operations succeeded. Measured November 29, 2026 on Apple Silicon, macOS 15.7.9, Docker Engine 29.9.2.

| Operation | Median | p95 |
| --- | ---: | ---: |
| Start a fresh container | 116 ms | 135 ms |
| Write or read 1 KiB (per operation) | 38 ms | 49 ms |
| Run the command | 34 ms | 45 ms |
| Destroy the container | 78 ms | 93 ms |

What if the agent needs the sandbox again five seconds later? Keeping it saved a median **190 ms** on the next passing test across ten paired Docker trials. [Reuse experiment and raw data](./benchmarks/reuse/README.md)

### Full-lifecycle baseline across 10 providers (`create` → `exec` → verified teardown)

Cloud rows were measured from a single `us-east` (`iad`) cloud origin across five rounds per provider (`45/45` runs), alongside the `n=30` local Apple Silicon Docker reference. Each cloud run created a fresh sandbox, executed `uname -srm`, triggered teardown, and polled until the remote control plane confirmed termination (`404`, `TERMINATED`, `DESTROYED`, `destroyed`, or exit `137`). Eight cloud providers ran Linux `x86_64` sandboxes; Namespace Cloud booted virtualized Apple Silicon macOS (`macOS 15.7.5`, virtualized `Apple M5 Pro`, `6 vCPU / 14 GiB`).

| Provider | Guest kernel (`uname -srm`) | Isolation | Provision `p50` | Exec `p50` | Teardown `p50` | Lifecycle `p50` | `min`–`max` |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Docker Engine (`docker`, local Apple Silicon, `n=30`)ᵃ | `Linux 7.0.14-linuxkit aarch64` | Container | 116 ms | 34 ms | 78 ms | 228 msᵃ | `p95`: 135 / 45 / 93 msᵃ |
| E2B Sandboxes (`e2b`) | `Linux 6.1.189+ x86_64` | MicroVM | 230 ms | 231 ms | 120 ms | 581 ms | 470–638 ms |
| Daytona Sandboxes (`daytona`) | `Linux 6.8 / 6.17 / 7.0-generic x86_64` | Container | 117 ms | 131 ms | 981 ms | 1,229 ms | 1,153–1,563 ms |
| Modal Sandboxes (`modal`)ᵇ | `Linux 4.19.0-gvisor x86_64` | gVisor | —ᵇ | —ᵇ | —ᵇ | 1,347 ms | 1,223–1,785 ms |
| Blaxel Sandboxes (`blaxel`) | `Linux 6.12.114 x86_64` | MicroVM | 228 ms | 216 ms | 1,132 ms | 1,598 ms | 1,445–1,732 ms |
| Boat.dev Sandboxes (`boat`) | `Linux 6.8.0-117-generic x86_64` | MicroVM | 1,061 ms | 249 ms | 400 ms | 1,715 ms | 1,476–1,970 ms |
| Cloudflare Containers (`cloudflare`)ᵇ | `Linux 6.18.64-cloudflare-microvm-2026.11.44 x86_64` | MicroVM | —ᵇ | —ᵇ | —ᵇ | 1,724 ms | 1,527–3,055 ms |
| Tensorlake Sandboxes (`tensorlake`) | `Linux 7.0.7 x86_64` | MicroVM | 1,551 ms | 785 ms | 166 ms | 2,503 ms | 2,448–2,887 ms |
| Fly Machines (`fly`, cold create)ᵇ | `Linux 6.12.119-fly x86_64` | MicroVM | —ᵇ | —ᵇ | —ᵇ | 4,621 ms | 3,847–4,787 ms |
| Namespace Cloud (`namespace`, macOS) | `Darwin 24.6.0 arm64` | MicroVM (Apple Silicon) | 11,734 ms | 266 ms | 14,649 ms | 26,904 ms | 26,598–27,398 ms |

ᵃ *Local Apple Silicon reference (`n=30`, macOS 15.7.9, Docker Engine 29.9.2): `116 ms` start · `34 ms` exec · `78 ms` destroy · `228 ms` sum of medians (`304 ms` including the two `38 ms` 1 KiB file I/O steps); `hourglass bench` summarizes per-phase `p50` and `p95` (`135 / 45 / 93 ms`) rather than per-trial `min`–`max`.*

ᵇ *`modal`, `cloudflare`, and `fly` ran in the concurrent 3-provider `us-east` (`iad`) sweep (`n=5` rounds each), which recorded end-to-end `create` → `exec` → confirmed teardown duration without separate sub-phase timers; single-run teardown timings appear below.*

Time-to-output alone hides most of the lifecycle. Daytona returned `uname -srm` in **248 ms** (`117 ms` provision + `131 ms` exec) and spent **981 ms** (`80%`) tearing down; Blaxel provisioned in **228 ms** (`444 ms` to output) and spent **1,132 ms** tearing down; Namespace booted macOS in **11,734 ms**, ran `uname -srm` in **266 ms**, and spent **14,649 ms** shutting down.

### Does `await destroy()` mean the sandbox is dead?

Not always. When each guest ran concurrent **1 Hz** and **200 ms** outbound HTTPS loops to dedicated Cloudflare Durable Object collector streams during teardown, synchronous control planes (`docker`, `e2b`, `modal`, `tensorlake`, `cloudflare`, `fly`) severed execution before resolving, leaving a **0 ms** post-ACK zombie egress window. Asynchronous control planes returned early while the VM retained scheduled vCPUs and live internet egress: Boat.dev's `202 Accepted` (`273 ms`; `404` at `643 ms`) delivered outbound packets for **0.80 s** (`798 ms`) after resolving (including **0.43 s** of in-flight WAN arrival from `CDG` after `GET 404`), Blaxel's `200 OK` (`81 ms`) for **1.14 s**, and Namespace macOS's `200 OK` (`224 ms`) delivered **63 post-destroy HTTPS requests** for **13.87 s** (`13.9 s`) before reaching `DESTROYED` at `14.73 s`. Hourglass requires confirmed terminal state before sealing a teardown receipt, polling asynchronous control planes (`DESTROYED`, `TERMINATED`, `destroyed`, `404`, or integer `poll()` exit) to eliminate optimistic-ACK VM shutdown windows (`13.87 s` on Namespace, `1.14 s` on Blaxel) and leaving at most sub-second in-flight WAN packet drain on asynchronous `202 Accepted` endpoints (`~0.43 s` post-`404` on Boat). [Post-destroy zombie egress experiment and methodology](./benchmarks/teardown-beacon/README.md)

| Provider | Destroy API ACK | Confirmed terminal | During-destroy packets (`t ≥ 0`) | Post-ACK packets (`1 Hz` / `200 ms`) | Post-ACK zombie window |
| --- | ---: | ---: | --- | ---: | ---: |
| Namespace Cloud (`namespace`) | `200 OK` at 224 ms | `DESTROYED` at 14,730 ms | 12 (`1 Hz`), 51 (`200 ms`), last `+14,089 ms` | 12 / 51 | **13,865 ms (13.87 s)** |
| Blaxel (`blaxel`) | `200 OK` at 81 ms | `TERMINATED` at 1,314 ms | 1 (`1 Hz`), 4 (`200 ms`), last `+1,255 ms` | 1 / 4 | **1,136 ms (1.14 s)** |
| Boat.dev (`boat`)¹ | `202 Accepted` at 273 ms | `404` at 643 ms | 1 (`1 Hz` at `+1,071 ms`), 3 (`200 ms`, last `+726 ms`) | 1 / 1 | **798 ms (0.80 s)** |
| Fly Machines (`fly`) | `200 OK` at 1,733 ms | `destroyed` at 1,871 ms | 0 (`1 Hz`), 4 (`200 ms`), last `+1,323 ms` | 0 / 0 | **0 ms** |
| Cloudflare Containers (`cloudflare`)² | `200 OK` at 686 ms | `404` at 805 ms | 0 (in-band `/exec` severed at `+50 ms`) | 0 / 0 | **0 ms** |
| Tensorlake (`tensorlake`) | `200 OK` at 335 ms | `terminated` at 525 ms | 0 (`1 Hz`), 1 (`200 ms` at `+195 ms`) | 0 / 0 | **0 ms** |
| Modal (`modal`) | `terminate()` at 90 ms | `poll() = 137` at 293 ms | 0 (`1 Hz`), 1 (`200 ms` at `+117 ms`)³ | 0 / 0 | **0 ms** |
| E2B (`e2b`) | `204 No Content` at 97 ms | `404` at 219 ms | 0 (`1 Hz`), 0 (`200 ms`) | 0 / 0 | **0 ms** |
| Docker Engine (`docker`, local) | `rm -f` exit `0` at 164 ms | `inspect` `404` at 271 ms | 0 (`1 Hz`), 0 (`200 ms`) | 0 / 0 | **0 ms** |
| Daytona (`daytona`)⁴ | — | — | — | — | — |

¹ *Boat.dev provisioned in OVH France (`CDG`), instantiating European collector Durable Objects while the runner polled from `us-east` (`iad`). Subtracting the runner's `273 ms` `202 Accepted` latency from the `+1,071 ms` `destroy_sent`-relative arrival gives **798 ms (0.80 s)** post-ACK on `1 Hz` (`453 ms` on `200 ms` at `+726 ms`), while the final already-dispatched `1 Hz` request arrived **428 ms (0.43 s)** after `GET` returned `404` at `643 ms` (`83 ms` on `200 ms`). On Blaxel (`PDX`), `destroy_http_200` landed at `+119 ms`, yielding `1,255 − 119 = 1,136 ms`, with all packets stopping before `TERMINATED` at `1,314 ms`.*

² *Cloudflare Containers ran under Hourglass's default `enableInternet: false` (`--egress none`) policy, blocking 100% of pre- and post-destroy egress while `DELETE` severed the in-band `/exec` TCP stream at `+50 ms` before returning `200 OK` at `686 ms`.*

³ *On Modal, the single `+117 ms` packet arrived while `sb.terminate()` was in flight (`93 ms` before `destroy_http_200` at `+210 ms`); in-band `sb.exec` exited `137` at `+94 ms`, and `sb.poll()` converged from `null` to `137` at `+293 ms`.*

⁴ *On Daytona's default Tier-1 network policy, outbound TLS `ClientHello` handshakes to unallowlisted `*.workers.dev` collector endpoints were reset at the perimeter (`Connection reset by peer`).*

## What changes when you switch providers?

Ask Hourglass for a worker with outbound networking disabled and Docker, Cloudflare, Modal, Daytona, or Namespace can run it. Require microVM isolation on Linux as well and Docker, Daytona, Modal (`gvisor`), and Namespace (`macos`) are filtered out before routing. Require `--os macos` and Hourglass routes exclusively to Namespace Cloud on Apple Silicon.

| Provider | OS | Isolation | Workloads | Outbound networking | Cost model | Catalog rates (`2026.11.2`) |
| --- | --- | --- | --- | --- | --- | --- |
| Docker Engine (`docker`) | Linux | Container | Commands, workers | On or off | Local hardware | `$0` |
| Fly Machines (`fly`) | Linux | MicroVM | Commands, workers | On | Uptime | `$0.00000075` / vCPU-s · `$0.00000193` / GiB-s · `$0.00000006` / disk GiB-s |
| E2B Sandboxes (`e2b`) | Linux | MicroVM | Commands | On | Uptime | `$0.00001400` / vCPU-s · `$0.00000450` / GiB-s |
| Cloudflare Containers (`cloudflare`) | Linux | MicroVM | Commands, workers | On or off | Active CPU | `$0.00002000` / vCPU-s · `$0.00000250` / GiB-s · `$0.00000007` / disk GiB-s |
| Modal Sandboxes (`modal`) | Linux | gVisor | Commands, workers | On or off | Active CPU | `$0.00001310` / vCPU-s · `$0.00000222` / GiB-s |
| Daytona Sandboxes (`daytona`) | Linux | Container | Commands, workers | On or off | Uptime | `$0.00001400` / vCPU-s · `$0.00000450` / GiB-s · `$0.00000003` / disk GiB-s |
| Blaxel Sandboxes (`blaxel`) | Linux | MicroVM | Commands, workers | On | Active CPU | `$0.00001200` / vCPU-s · `$0.00000300` / GiB-s |
| Tensorlake Sandboxes (`tensorlake`) | Linux | MicroVM | Commands | On, allowlist, or off | Active CPU | `$0.00001100` / vCPU-s · `$0.00000280` / GiB-s · `$0.00000005` / disk GiB-s |
| Boat.dev Sandboxes (`boat`) | Linux | MicroVM | Commands, workers | On | Uptime | `$0.00000250` / vCPU-s · `$0.00000125` / GiB-s |
| Namespace Cloud (`namespace`) | macOS | MicroVM | Commands, workers | On or off | Uptime | `$0.00025000` / vCPU-s (effective `≥ 6 vCPU / 14 GiB` shape) |

How much is one more sandbox start worth? Once you exceed Boat.dev's included starts, a single `$0.03` start costs as much as **50 minutes** on its default 4-vCPU VM at `$0.036/hour`. On Namespace Cloud, Apple Silicon macOS instances provision at least **`6 vCPU / 14 GiB`** (`14,336 MiB`), and Hourglass records that effective provisioned shape in every cost receipt even when a smaller default request is sent. Catalog receipts estimate resource usage from [`providers.toml`](./providers.toml); start fees, billing minimums, and standby storage can change the bill. [Boat pricing](https://docs.boat.dev/pricing) · [Billing notes across all 10 adapters](./benchmarks/reuse/README.md#what-costs-money-between-tool-calls) · [Hourglass rate card](./providers.toml)

## Run the same benchmark

With Rust installed and Docker running, you can reproduce the local trial from the repository root and save the results as Markdown. The local run needs no cloud credentials.

```sh
cargo build --release -p hourglass-cli
./target/release/hourglass --config hourglass.example.toml bench \
  --providers docker --iterations 30 --ledger :memory: --output bench-report.md
```

To compare providers, configure credentials in `hourglass.toml` and pass any combination of the 10 provider IDs (`docker`, `fly`, `e2b`, `cloudflare`, `modal`, `daytona`, `blaxel`, `tensorlake`, `boat`, or `namespace`) to `--providers`, or add `--mode worker` to benchmark long-lived worker startup, health checks, drain, and teardown. [Provider configuration](./hourglass.example.toml) · [Cloudflare bridge](./bridges/cloudflare-worker/README.md) · [Modal bridge](./bridges/modal-node/README.md)

To run your own workloads, route capability-gated sandboxes from the CLI, start `hourglass serve` for HTTP and SSE streaming, or attach `hourglass mcp` over stdio JSON-RPC to give an agent the same tools:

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

# Start the HTTP/SSE gateway or stdio JSON-RPC MCP server
./target/release/hourglass --config hourglass.toml serve --bind 127.0.0.1:8080
./target/release/hourglass --config hourglass.toml mcp
```

[HTTP API (`openapi.json`)](./openapi.json) · [Share a benchmark](https://github.com/windstreamai/hourglass/issues/new) · [Request a sandbox provider](https://github.com/windstreamai/hourglass/issues/new?template=sandbox-request.yml) · [Contributing](./CONTRIBUTING.md) · [Apache 2.0 license](./LICENSE) · [Notices](./NOTICE)
