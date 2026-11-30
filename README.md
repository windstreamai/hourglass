<img width="1680" height="561" alt="Hourglass" src="https://github.com/user-attachments/assets/78d99701-3411-486a-af33-b82b47cfc550" />

# Hourglass

[![CI](https://github.com/windstreamai/hourglass/actions/workflows/ci.yml/badge.svg)](https://github.com/windstreamai/hourglass/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

On one Mac, **starting a Docker sandbox took 3.4× as long as running `echo ok` inside it**. Across 30 trials, the medians were 116 ms to start and 34 ms to execute.

Hourglass is an open-source sandbox router for AI agents. Each operation produces a receipt so you can compare latency, failures, and estimated cost across providers.

## One command in a fresh sandbox

Each trial started a new `alpine:3.20` container, wrote a 1 KiB file, read it back and verified the contents, ran `sh -lc 'echo ok'`, then destroyed the container. All 150 operations succeeded. Measured November 29, 2026 on Apple Silicon, macOS 15.7.9, Docker Engine 29.9.2.

| Operation | Median | p95 |
| --- | ---: | ---: |
| Start a fresh container | 116 ms | 135 ms |
| Write or read 1 KiB (per operation) | 38 ms | 49 ms |
| Run the command | 34 ms | 45 ms |
| Destroy the container | 78 ms | 93 ms |

What if the agent needs the sandbox again five seconds later? Keeping it saved a median **190 ms** on the next passing test across ten paired Docker trials. [Reuse experiment and raw data](./benchmarks/reuse/README.md)

### Cloud full-lifecycle baseline (`create` → `exec` → verified teardown)

Measured from a single `us-east` (`iad`) cloud origin across five rounds per provider (`45/45` runs). Each run created a fresh sandbox, executed `uname -srm`, triggered teardown, and polled until the remote control plane confirmed termination (`404`, `TERMINATED`, `DESTROYED`, or exit `137`). Eight providers ran Linux `x86_64` sandboxes; Namespace Cloud booted virtualized Apple Silicon macOS (`macOS 15.7.5`, virtualized `Apple M5 Pro`, `6 vCPU / 14 GiB`).

| Cloud provider | Guest kernel (`uname -srm`) | Isolation | Lifecycle `p50` | `min`–`max` |
| --- | --- | --- | ---: | ---: |
| E2B Sandboxes (`e2b`) | `Linux 6.1.189+ x86_64` | MicroVM | 581 ms | 470–638 ms |
| Daytona Sandboxes (`daytona`) | `Linux 6.8 / 6.17 / 7.0-generic x86_64` | Container | 1,229 ms | 1,153–1,563 ms |
| Modal Sandboxes (`modal`) | `Linux 4.19.0-gvisor x86_64` | gVisor | 1,347 ms | 1,223–1,785 ms |
| Blaxel Sandboxes (`blaxel`) | `Linux 6.12.114 x86_64` | MicroVM | 1,598 ms | 1,445–1,732 ms |
| Boat.dev Sandboxes (`boat`) | `Linux 6.8.0-117-generic x86_64` | MicroVM | 1,715 ms | 1,476–1,970 ms |
| Cloudflare Containers (`cloudflare`) | `Linux 6.18.64-cloudflare-microvm-2026.11.44 x86_64` | MicroVM | 1,724 ms | 1,527–3,055 ms |
| Tensorlake Sandboxes (`tensorlake`) | `Linux 7.0.7 x86_64` | MicroVM | 2,503 ms | 2,448–2,887 ms |
| Fly Machines (`fly`, cold create) | `Linux 6.12.119-fly x86_64` | MicroVM | 4,621 ms | 3,847–4,787 ms |
| Namespace Cloud (`namespace`, macOS) | `Darwin 24.6.0 arm64` | MicroVM (Apple Silicon) | 26,904 ms | 26,598–27,398 ms |

Time-to-output alone hides most of the lifecycle. Daytona returned `uname -srm` in **248 ms** (`117 ms` provision + `131 ms` exec) and spent **981 ms** (`80%`) tearing down; Blaxel provisioned in **228 ms** and spent **1,132 ms** tearing down; Namespace booted macOS in **11,734 ms**, ran `uname -srm` in **266 ms**, and spent **14,649 ms** shutting down.

### Does `await destroy()` mean the sandbox is dead?

Not always. When each guest ran concurrent **1 Hz** and **200 ms** outbound HTTPS loops to an external collector during teardown, synchronous control planes (`docker`, `e2b`, `modal`, `tensorlake`, `cloudflare`, `fly`) severed execution before resolving, leaving a **0 ms** post-ACK zombie egress window. Asynchronous control planes returned early while the VM retained scheduled vCPUs and live internet egress: Boat.dev's `202 Accepted` (`273 ms`; `404` at `643 ms`) delivered outbound packets for **0.80 s** (`798 ms`) after resolving (including **0.43 s** of in-flight WAN arrival from `CDG` after `GET 404`), Blaxel's `200 OK` (`81 ms`) for **1.14 s**, and Namespace macOS's `200 OK` (`224 ms`) delivered **63 post-destroy HTTPS requests** for **13.87 s** (`13.9 s`) before reaching `DESTROYED` at `14.73 s` (`cloudflare` ran with `--egress none` and severed in-band `/exec` at `+50 ms`; `daytona`'s default Tier-1 perimeter reset unallowlisted `*.workers.dev` TLS handshakes). Hourglass polls every adapter to confirmed terminal state before sealing a teardown receipt, eliminating optimistic-ACK VM shutdown windows (`13.87 s` on Namespace, `1.14 s` on Blaxel) and leaving at most sub-second in-flight WAN packet drain on asynchronous `202 Accepted` endpoints (`~0.43 s` post-`404` on Boat). [Post-destroy zombie egress experiment and full 10-provider table](./benchmarks/teardown-beacon/README.md)

| Teardown contract | Providers | Destroy API ACK | Post-ACK zombie egress |
| --- | --- | ---: | ---: |
| Synchronous kill before `2xx` | `docker`, `e2b`, `modal`, `tensorlake`, `cloudflare`, `fly` | 90–1,733 ms | **0 ms** |
| Explicit async `202 Accepted` | `boat` | 273 ms | **798 ms (0.80 s)** |
| Optimistic `200 OK`, async VM shutdown | `blaxel` | 81 ms | **1,136 ms (1.14 s)** |
| Optimistic `200 OK`, async VM shutdown (macOS) | `namespace` | 224 ms | **13,865 ms (13.87 s)** |

## What changes when you switch providers?

Ask Hourglass for a worker with outbound networking disabled and Docker, Cloudflare, Modal, Daytona, or Namespace can run it. Require microVM isolation as well and Docker, Daytona, and Modal (`gvisor`) are filtered out before routing. Require `--os macos` and Hourglass routes exclusively to Namespace Cloud on Apple Silicon.

| Hourglass adapter | OS | Isolation | Workloads | Outbound networking | Hourglass cost model |
| --- | --- | --- | --- | --- | --- |
| Docker Engine (`docker`) | Linux | Container | Commands, workers | On or off | Local hardware |
| Fly Machines (`fly`) | Linux | MicroVM | Commands, workers | On | Uptime |
| E2B Sandboxes (`e2b`) | Linux | MicroVM | Commands | On | Uptime |
| Cloudflare Containers (`cloudflare`) | Linux | MicroVM | Commands, workers | On or off | Active CPU |
| Modal Sandboxes (`modal`) | Linux | gVisor | Commands, workers | On or off | Active CPU |
| Daytona Sandboxes (`daytona`) | Linux | Container | Commands, workers | On or off | Uptime |
| Blaxel Sandboxes (`blaxel`) | Linux | MicroVM | Commands, workers | On | Active CPU |
| Tensorlake Sandboxes (`tensorlake`) | Linux | MicroVM | Commands | On, allowlist, or off | Active CPU |
| Boat.dev Sandboxes (`boat`) | Linux | MicroVM | Commands, workers | On | Uptime |
| Namespace Cloud (`namespace`) | macOS | MicroVM | Commands, workers | On or off | Uptime |

How much is one more sandbox start worth? Once you exceed boat’s included starts, a single $0.03 start costs as much as **50 minutes** on its default 4-vCPU VM at $0.036/hour. Hourglass receipts estimate resource costs from a catalog. Start fees, billing minimums, and standby storage can change the bill. [Boat pricing](https://docs.boat.dev/pricing) · [Billing notes for all six new adapters](./benchmarks/reuse/README.md#what-costs-money-between-tool-calls) · [Hourglass rate card](./providers.toml)

## Run the same benchmark

With Rust installed and Docker running, you can reproduce the trial from the repository root and save the results as Markdown. The local run needs no cloud credentials.

```sh
cargo build --release -p hourglass-cli
./target/release/hourglass --config hourglass.example.toml bench \
  --providers docker --iterations 30 --ledger :memory: --output bench-report.md
```

To compare cloud providers, configure their credentials and pass their IDs (`fly`, `e2b`, `cloudflare`, `modal`, `daytona`, `blaxel`, `tensorlake`, `boat`, or `namespace`) to `--providers`. Use `--mode worker` for a separate test that starts, checks, drains, and destroys a long-lived worker, or `--os macos` on `hourglass sandbox create` to target Apple Silicon macOS. [Provider configuration](./hourglass.example.toml) · [Cloudflare bridge](./bridges/cloudflare-worker/README.md) · [Modal bridge](./bridges/modal-node/README.md)

To run your own workload, use `hourglass sandbox` from the CLI, `hourglass serve` for HTTP and streaming output, or `hourglass mcp` to give an agent the same sandbox tools. [HTTP API](./openapi.json)

Does it take longer to destroy a sandbox than to run a command on your setup, too? Share your table with the image or template, trial count, and cloud region or local hardware so others can reproduce it. [Share a benchmark](https://github.com/windstreamai/hourglass/issues/new)

[Contributing](./CONTRIBUTING.md) · [Apache 2.0 license](./LICENSE) · [Notices](./NOTICE)
