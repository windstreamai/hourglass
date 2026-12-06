# Hourglass `v0.4.0` Live GPU Sandbox Lifecycle & Zombie-Egress Benchmark (`n=5`)

- **Run window:** `2026-12-06T06:39:55.013Z` to `2026-12-06T06:40:34.212Z`
- **Artifacts:** [`modal-t4-iad-2026-12-06.json`](./modal-t4-iad-2026-12-06.json)
- **Rate card:** Hourglass `providers.toml` (`pricing_catalog_version = "2026.12.3"`, `active_cpu` billing model)
- **Resource cleanup verification:** `0` lingering Modal sandboxes in `hourglass-gpu-bench`; `0` lingering Fly benchmark apps.

## Methodology

1. **Modal (`modal`, `T4:1`):**
   - Each iteration (`n=5`) provisioned a fresh Modal GPU sandbox (`image = nvidia/cuda:12.6.0-base-ubuntu24.04`, `gpu = "T4"`, `vcpu = 2` / `1` physical core, `memory_mb = 2048`, `ttl = 60s`).
   - Measured `create_ms` (cold start to ready), `exec_ms` (`nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader`), and `teardown_ms` (`sb.terminate()` plus bounded `sb.poll()` convergence to integer exit `137`, matching `bridges/modal-node/src/modal-driver.mjs`).
   - Before calling `terminate()`, each sandbox spawned a `100ms` outbound HTTPS beacon loop (`openssl s_client`) targeting a dedicated Modal-tunneled Node.js collector (`encryptedPorts: [8080]`). Both lifecycle markers (`destroy_sent`, `destroy_ack`, `confirmed_terminal`) and incoming beacons were stamped on the collector's single clock (`Date.now()`), followed by a `2.5s` post-terminal observation window.
2. **Fly Machines (`fly`, `a10` / `l40s`):**
   - Created an ephemeral app under the configured Fly organization via `https://api.machines.dev/v1/apps`, attempted `POST /v1/apps/{app}/machines` across `(iad, a10)`, `(ord, a10)`, `(iad, l40s)`, and `(ord, l40s)`, recorded the exact scrubbed HTTP responses, and deleted the ephemeral app in `finally`.

## Summary Results

### Modal Sandboxes (`T4:1`, `n=5`)

| Metric | `min` | `p50` | `p95` | `max` | `mean` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `create_ms` | 338 ms | **737 ms** | 962 ms | 962 ms | 686.0 ms |
| `exec_ms` (`nvidia-smi`) | 999 ms | **1,035 ms** | 1,249 ms | 1,249 ms | 1,072.6 ms |
| `destroy_ack_ms` (`terminate()`) | 113 ms | **125 ms** | 137 ms | 137 ms | 123.4 ms |
| `teardown_ms` (`terminate()` + `poll() = 137`) | 685 ms | **852 ms** | 1,392 ms | 1,392 ms | 949.8 ms |
| `lifecycle_core_ms` (`create + exec + teardown`) | 2,176 ms | **2,671 ms** | 3,315 ms | 3,315 ms | 2,708.4 ms |
| `post_ack_zombie_egress_ms` | 0 ms | **0 ms** | 0 ms | 0 ms | 0 ms |
| `post_destroy_zombie_egress_ms` | 0 ms | **0 ms** | 0 ms | 0 ms | 0 ms |

- **GPU verification (`nvidia-smi`):** `Tesla T4, 15360 MiB, 620.70.06` (`5/5` iterations, exit code `0`).
- **Zombie-egress verification:** Every iteration delivered `8` pre-destroy beacons and `2` in-flight beacons while `terminate()` / `poll()` were running, and **`0` post-ACK / `0` post-destroy beacons** during the `2.5s` post-terminal window (`0 ms` zombie egress across all 5 runs).
- **COGS summary (`2026.12.3` rate card):** `16.744` total `gpu_seconds` across `5` runs (`3.262 s` `p50` active duration including beacon gate), totaling **`$0.003259`** (`$0.000635` `p50` per run at `$0.000164/s` `T4` + `$0.0000131/vCPU-s` + `$0.00000222/GiB-s`).

### Per-Iteration Modal Raw Data

| Iter | Sandbox ID | `create_ms` | `exec_ms` | `destroy_ack_ms` | `teardown_ms` | `lifecycle_core_ms` | Pre / During / Post Beacons | `post_destroy_zombie_egress_ms` | `gpu_seconds` | Est. Cost (USD) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| 1 | `sb-wzYUoLCTh1SCM4Vrv8IcN3` | 962 | 999 | 125 | 852 | 2,813 | `8 / 2 / 0` | 0 ms | 3.206 | `$0.000624` |
| 2 | `sb-Tw6B2YU2bbdyTLgPWu6znU` | 338 | 1001 | 137 | 837 | 2,176 | `8 / 2 / 0` | 0 ms | 3.159 | `$0.000615` |
| 3 | `sb-6qAf9cShpzw7hnjPIqAJr7` | 549 | 1035 | 129 | 983 | 2,567 | `8 / 2 / 0` | 0 ms | 3.342 | `$0.000650` |
| 4 | `sb-lcVzJiawmLwTQoHIpIP1sE` | 737 | 1249 | 113 | 685 | 2,671 | `8 / 2 / 0` | 0 ms | 3.262 | `$0.000635` |
| 5 | `sb-InGSxmrc7rKWm42gSs3HXT` | 844 | 1079 | 113 | 1,392 | 3,315 | `8 / 2 / 0` | 0 ms | 3.775 | `$0.000735` |

### Fly Machines (`fly`) Live GPU Diagnostic

Consistent with `crates/hourglass-core/src/adapters/fly.rs` (which sets `gpu_models: []` by default after public Fly GPU infrastructure shut down on July 31, 2026), live `POST /v1/apps/{app}/machines` requests against `api.machines.dev` returned `HTTP 400` across every tested region and GPU SKU:

| Region | `gpu_kind` | HTTP Status | Scrubbed Response |
| --- | --- | ---: | --- |
| `iad` | `a10` | 400 | `{"error":"GPU machines are no longer supported: config.guest.gpu_kind and config.guest.gpus must be unset"}` |
| `ord` | `a10` | 400 | `{"error":"GPU machines are no longer supported: config.guest.gpu_kind and config.guest.gpus must be unset"}` |
| `iad` | `l40s` | 400 | `{"error":"GPU machines are no longer supported: config.guest.gpu_kind and config.guest.gpus must be unset"}` |
| `ord` | `l40s` | 400 | `{"error":"GPU machines are no longer supported: config.guest.gpu_kind and config.guest.gpus must be unset"}` |

## Cleanup Verification

- Modal `sandboxes.list({ appId })` on `hourglass-gpu-bench`: `0` running sandboxes.
- `fly apps list` filter for `hg-gpu-*`: `0` lingering apps.
