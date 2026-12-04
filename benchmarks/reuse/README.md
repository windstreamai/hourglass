# Should an agent keep its sandbox between tool calls?

After a five-second pause, keeping a local Docker sandbox delivered the next passing test **190 ms sooner** and kept a sandbox around for **4.70 seconds longer**. Those are the median differences within ten matched pairs. Reuse returned the second result sooner in every pair. [Raw trials](./docker-arm64-2026-11-29.csv)

| Simulated wait | Policy | Median wait for second result | Median total sandbox window |
| ---: | --- | ---: | ---: |
| 0 s | Reuse | 39 ms | 0.342 s |
| 0 s | Recreate | 315 ms | 0.633 s |
| 5 s | Reuse | 65 ms | 5.384 s |
| 5 s | Recreate | 257 ms | 0.676 s |

## What the clocks measure

The client uploads a small shell script and runs two arithmetic checks. Once it receives `PASS`, a simulated model wait begins. Under reuse, the second call runs the same script in place. Under recreate, the client immediately destroys the first sandbox. When the second call is due, it requests a fresh sandbox, uploads the identical script, and runs it. This models a workspace small enough to restore with one file write. [Benchmark client and fixture](./run.py)

- **Wait for second result** starts when the simulated model wait expires and ends when the client verifies the second `PASS`. At a zero-second gap, any time spent tearing down the first sandbox delays the second result. At longer gaps, teardown can finish while the model is waiting.
- **Total sandbox window** sums the time from each create request through its confirmed deletion. Reuse has one continuous window. Recreate has two shorter windows. This client-side measurement includes gateway overhead. A dollar comparison needs metered usage from the cloud provider.

## What costs money between tool calls?

Two 20-second tests separated by a five-second pause illustrate the tradeoff. At the same machine size on Namespace macOS, **one 45-second instance consumes one billable minute**. Two separate 20-second instances consume two. This calculation assumes those durations cover the entire billable instance lifetimes. On Boat.dev, the same decision can depend on how many starts the account has already used. [Namespace compute pricing](https://namespace.so/pricing) · [Boat pricing](https://docs.boat.dev/pricing)

Each provider documents its own meter. These terms were checked November 29–December 2, 2026. Actual cloud costs for this experiment still need provider usage records.

| Adapter | What changes the comparison | Evidence to collect with a run |
| --- | --- | --- |
| Docker | Local containers incur `$0` in cloud usage fees (`local` billing model), though keeping a container across gaps holds its host memory limit and daemon slot. | Record host CPU and memory pressure, concurrent container count, and whether image layers were already cached locally. [Docker resource constraints](https://docs.docker.com/engine/containers/resource_constraints/) |
| Fly Machines | Running Machines meter CPU and RAM by the second based on CPU class (`shared` or `performance`) and memory preset. Stopping or suspending ends compute charges while retaining rootfs storage (`$0.15/GB-month`) until destroyed. | Record the normalized `cpu_kind`, vCPU, and memory preset, region, running seconds, and whether idle Machines were stopped or destroyed. [Fly.io pricing](https://fly.io/docs/about/pricing/) |
| E2B | Running sandboxes meter allocated vCPU (`$0.000014/vCPU-s`) and RAM (`$0.0000045/GiB-s`) by the second. Pausing snapshots memory and filesystem state and stops compute billing until resumed or deleted. | Record template vCPU and RAM allocation, active wall-clock seconds, and whether the sandbox stayed live or paused during the gap. [E2B pricing](https://e2b.dev/pricing) |
| Cloudflare Containers | CPU is billed strictly on active utilization, while provisioned memory and disk accrue while the container stays awake (after Workers Paid plan allowances), alongside Worker and Durable Object requests. | Record the container instance type, active CPU time versus awake residency duration, and Durable Object request counts. [Cloudflare Containers pricing](https://developers.cloudflare.com/containers/pricing/) |
| Modal | CPU and memory requests set a billing floor, and usage can burst above it. The SDK measures CPU in physical cores. Modal equates one physical core to two vCPUs. | Record the reservation the bridge actually sent and the cost by resource for the tagged run. [Modal sandbox resources](https://modal.com/docs/guide/sandbox-resources) |
| Daytona | A sandbox still incurs CPU, RAM, and disk charges while stopping. Once a persistent container reaches the stopped state, only reserved disk is billed. | Record when the stop completed and the CPU, RAM, and disk totals from per-sandbox usage. [Daytona billing](https://www.daytona.io/docs/billing) |
| Blaxel | Active time is priced by allocated GB of RAM. Standby ends the compute charge and retains a billable snapshot. | Record allocated RAM, time spent active, and retained snapshot storage. [Blaxel pricing](https://blaxel.ai/pricing) |
| Tensorlake | Paid plans meter active CPU with a floor of 20% of allocated vCPU. RAM and disk accrue while running. Suspended snapshots have a storage rate. | Record the plan, allocation, and whether the sandbox stayed running or entered suspension during the gap. [Tensorlake pricing](https://www.tensorlake.ai/pricing) |
| Boat.dev | Creating, resuming, and forking each consume a start. After the included allowance, the first overage tier is $0.03 per start. The default 4-vCPU, 8-GB VM lists at $0.036/hour. | Record the VM size and how many starts incurred an overage. [Boat pricing](https://docs.boat.dev/pricing) |
| Namespace macOS | Compute usage depends on machine size (at least `6 vCPU / 14 GiB` on Apple Silicon, which Hourglass records as the effective receipt shape), the macOS multiplier, and a one-minute minimum per instance. | Pin the macOS image, record the Xcode version and machine size, and report time to the first passing Apple build test alongside billed unit minutes. [Namespace compute pricing](https://namespace.so/pricing) · [Namespace macOS environments](https://namespace.so/) |
| Namespace Windows | Ephemeral `amd64` Windows VMs (`namespace_windows`, at least `1 vCPU / 2 GiB` recorded as the effective receipt shape) bill on uptime with Namespace's Windows guest multiplier and per-instance minimum. Suspending or destroying stops active compute billing once terminal state is confirmed. | Record the Windows image ref, provisioned vCPU and RAM shape, region, and billed unit minutes from Namespace usage logs. [Namespace compute pricing](https://namespace.so/pricing) |
| Daytona Windows | Windows VM snapshots (`daytona_windows`, `windows-small` floor of `1 vCPU / 4 GiB`, `class windows` organization/region entitlement) meter uptime vCPU, RAM, and disk while starting, running, and stopping; stopped persistent VMs retain disk charges until deleted. | Record the snapshot name, target region, startup `creating` -> `started` wait time, and per-sandbox CPU, RAM, and disk usage totals. [Daytona billing](https://www.daytona.io/docs/billing) |
| Smol Machines | Running machines incur a `$0.04/machine-hour` alive slot fee (with a one-minute minimum) alongside active consumed vCPU (`$0.05/vCPU-hour`) and elastic resident-set (RSS) memory (`$0.0162/GB-hour`), plus `$0.0001/GB-hour` disk. Stopping or pausing ends the slot and active compute charges while retaining disk. | Record alive machine-seconds, active `cpuMillis` and billed RSS `memoryMb`, whether the machine stayed started or paused across the gap, and per-machine `GET /v1/machines/{id}/usage` `totalMicros`. [Smol Machines pricing](https://api.smolmachines.com/v1/pricing) |

## Reproduce the Docker run

From the repository root, start Docker Engine and the Hourglass HTTP gateway.

```sh
cargo build --release -p hourglass-cli
./target/release/hourglass --config hourglass.example.toml serve --bind 127.0.0.1:8080
```

In another terminal, run the Python 3 client. Each pair tries both policies. The client alternates the order between pairs, runs trials sequentially, and writes one CSV row per trial. A failed trial gets a failure row and stops the run.

```sh
python3 benchmarks/reuse/run.py --gaps 0 5 --pairs 10 > reuse.csv
```

The November 29, 2026 sample used an Apple M4 Pro, macOS 15.7.9, Docker Engine 29.9.2, and the Hourglass release binary built from commit `8b0fa79`. The Linux arm64 image was `alpine:3.20` (`alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc`). The gateway used its default request of one vCPU and 512 MiB of memory with outbound networking disabled. All 40 trials completed, including teardown of all 60 containers.

For a cloud run, enable the adapter on the gateway and pass its ID with `--provider`. The client records the size you request with `--vcpu` and `--memory-mib` in each CSV row. Use `--image` for a shell-capable image or template and `--egress full` for adapters that require it. For Namespace, pass a macOS image selector supported by your account. The client reads `HOURGLASS_API_KEY` when the local gateway uses bearer authentication. Share the resolved image, actual provisioned size, client and provider regions, and usage records alongside the CSV.
