# Does `await destroy()` mean the sandbox is dead?

On a virtualized Apple M5 Pro running macOS 15.7.5 on Namespace Cloud, `DestroyInstance` returned `HTTP 200 OK` in **224 ms**. Inside the VM, two background loops kept running and delivered **12 one-second beacons and 51 high-resolution HTTPS requests** to an external Cloudflare collector, with the final outbound packet arriving **13.87 seconds after `200 OK`** (`+14,089 ms` after `destroy_sent`, just before `status = DESTROYED` at `+14,730 ms`).

Most sandbox APIs expose a `DELETE` or `terminate()` call, yet they do not agree on what its return value guarantees. Synchronous control planes kill guest processes and tear down networking *before* returning `200 OK`. Asynchronous control planes acknowledge the teardown intent in ~80–270 ms while the guest VM retains scheduled vCPUs and live internet egress until background shutdown finishes.

## Post-destroy zombie egress across sandbox providers

Measured November 30–December 2, 2026 across live cloud sandbox providers and local Docker Engine (`29.9.2` on Apple Silicon). Each guest ran concurrent **1 Hz** and **200 ms** outbound HTTPS loops to an external Cloudflare Durable Object collector (`RUN_1HZ` and `RUN_200MS`). **Destroy API ACK** and **Confirmed terminal** are monotonic durations measured on the `us-east` (`iad`) test runner (`performance.now()`, started immediately after stamping `destroy_sent`), packet `t = +… ms` offsets are collector timestamps relative to each stream's `destroy_sent` marker (`t = 0 ms`), and **Post-ACK zombie window** measures the interval after the destroy call resolved during which outbound HTTPS traffic continued arriving at the collector.

| Provider | Guest kernel (`uname -srm`) | Isolation | Destroy API ACK | Confirmed terminal | During-destroy packets (`t ≥ 0`) | Post-ACK packets (`1 Hz` / `200 ms`) | Post-ACK zombie window | Edge PoP |
| --- | --- | --- | ---: | ---: | --- | ---: | ---: | --- |
| Namespace Cloud (`namespace`) | `Darwin 24.6.0 arm64` (macOS 15.7.5) | MicroVM (Apple Silicon) | `200 OK` at 224 ms | `DESTROYED` at 14,730 ms | 12 (`1 Hz`), 51 (`200 ms`), last `+14,089 ms` | 12 / 51 | **13,865 ms (13.87 s)** | `IAD` |
| Blaxel (`blaxel`) | `Linux 6.12.114 x86_64` | MicroVM | `200 OK` at 81 ms | `TERMINATED` at 1,314 ms | 1 (`1 Hz`), 4 (`200 ms`), last `+1,255 ms` | 1 / 4 | **1,136 ms (1.14 s)** | `PDX` |
| Boat.dev (`boat`)¹ | `Linux 6.8.0-117-generic x86_64` | MicroVM | `202 Accepted` at 273 ms | `404` at 643 ms | 1 (`1 Hz` at `+1,071 ms`), 3 (`200 ms`, last `+726 ms`) | 1 / 1 | **798 ms (0.80 s)** | `CDG` |
| Fly Machines (`fly`) | `Linux 6.12.119-fly x86_64` | MicroVM (Firecracker) | `200 OK` at 1,733 ms | `destroyed` at 1,871 ms | 0 (`1 Hz`), 4 (`200 ms`), last `+1,323 ms` | 0 / 0 | **0 ms** | `SJC` |
| Cloudflare Containers (`cloudflare`)² | `Linux 6.18.64-cloudflare-microvm x86_64` | MicroVM (Cloudchamber) | `200 OK` at 686 ms | `404` at 805 ms | 0 (in-band `/exec` severed at `+50 ms`) | 0 / 0 | **0 ms** | — |
| Tensorlake (`tensorlake`) | `Linux 7.0.7 x86_64` | MicroVM | `200 OK` at 335 ms | `terminated` at 525 ms | 0 (`1 Hz`), 1 (`200 ms` at `+195 ms`) | 0 / 0 | **0 ms** | `IAD` |
| Smol Machines (`smolmachines`) | `Linux 6.18.60 x86_64` | MicroVM | `204 No Content` at 326 ms | `executionGone` at 615 ms | 0 (`1 Hz`), 1 (`200 ms` at `+177 ms`) | 0 / 0 | **0 ms** | `CMH` |
| Modal (`modal`) | `Linux 4.19.0-gvisor x86_64` | gVisor | `terminate()` at 90 ms | `poll() = 137` at 293 ms | 0 (`1 Hz`), 1 (`200 ms` at `+117 ms`)³ | 0 / 0 | **0 ms** | `EWR` |
| E2B (`e2b`) | `Linux 6.1.189+ x86_64` | MicroVM (Firecracker) | `204 No Content` at 97 ms | `404` at 219 ms | 0 (`1 Hz`), 0 (`200 ms`) | 0 / 0 | **0 ms** | `SEA` |
| Docker Engine (`docker`, local) | `Linux 7.0.14-linuxkit aarch64` | Container | `rm -f` exit `0` at 164 ms | `inspect` `404` at 271 ms | 0 (`1 Hz`), 0 (`200 ms`) | 0 / 0 | **0 ms** | `SJC` |
| Daytona (`daytona`)⁴ | `Linux 7.0.0-38-generic x86_64` | Container | — | — | — | — | — | — |

¹ *Boat.dev provisioned in OVH France (`CDG`), instantiating its `RUN_1HZ` and `RUN_200MS` Durable Objects in Europe while the test runner polled from `us-east` (`iad`). Because the runner's post-response `destroy_http_200` mark hop crossed the Atlantic (`+643 ms` on `RUN_1HZ`, `+466 ms` on `RUN_200MS`; `1 / 1` packets arrived after those markers), Boat's post-ACK window is reported as `+1,071 ms − 273 ms =` **798 ms (0.80 s)** on `1 Hz` (`+726 ms − 273 ms = 453 ms` on `200 ms`). On the same offsets, the final already-dispatched `1 Hz` request arrived at the collector **428 ms (0.43 s)** after control-plane `GET` returned `404` at `643 ms` (`83 ms` on `200 ms`). On Blaxel (`PDX`), `destroy_http_200` landed at `+119 ms` (`81 ms` `DELETE` + `38 ms` mark hop), yielding `1,255 − 119 = 1,136 ms` (`1,174 ms` relative to `destroy_sent − 81 ms`), with all packets stopping before `TERMINATED` at `1,314 ms`.*

² *Cloudflare Containers ran under Hourglass's default `enableInternet: false` (`--egress none`) policy, confirming hypervisor-enforced egress blocking (`0` pre-destroy and `0` post-destroy packets) alongside an active in-band `/exec` stream. `DELETE` invoked `await ctx.container.destroy()`, severing the guest TCP stream at `+50 ms` and verifying `container.running === false` before returning `200 OK` at `686 ms`.*

³ *On Modal, the single `+117 ms` packet arrived at the Cloudflare edge while `sb.terminate()` was in flight (`93 ms` before the collector's `destroy_http_200` marker at `+210 ms`). In-band `sb.exec` exited `137` (`SIGKILL`) at `+94 ms`, while `sb.poll()` converged from `null` to `137` at `+293 ms`.*

⁴ *On Daytona's default Tier-1 network policy, outbound TLS `ClientHello` handshakes to unallowlisted `*.workers.dev` collector endpoints were reset at the perimeter (`curl: (35) Recv failure: Connection reset by peer`).*

## Three teardown models in the wild

The results separate sandbox control planes into three distinct behaviors:

1. **Synchronous kill before `2xx` (`Docker`, `E2B`, `Modal`, `Smol Machines`, `Tensorlake`, `Cloudflare`, `Fly`):**
   Look closely at Fly Machines: `DELETE /machines/:id?force=true` took **1,733 ms** to return `200 OK`, and four `200 ms` packets arrived at `+191 ms`, `+532 ms`, `+990 ms`, and `+1,323 ms`. All four arrived *while `DELETE` was blocking*; outbound traffic stopped ~410 ms *before* `200 OK` returned, leaving a **0 ms** post-ACK zombie window. Docker (`164 ms`), E2B (`97 ms`), Modal (`90 ms`), Smol Machines (`326 ms`, plus explicit node-level `GET /deletion` `executionGone = true` attestation at `615 ms`), Tensorlake (`335 ms`), and Cloudflare (`686 ms`, TCP severed at `+50 ms`) likewise cut off guest execution prior to resolving the teardown call.
2. **Explicit asynchronous `202 Accepted` (`Boat.dev`):**
   Boat.dev's `DELETE` endpoint (with `X-Ascii-Confirm-Delete`) returned `202 Accepted` in **273 ms**, signaling at the HTTP layer that teardown had been queued rather than completed. Control-plane `GET` reached `404` at `643 ms`, while the `CDG` guest's `200 ms` loop last reached the collector at `+726 ms` (**453 ms** after `202 Accepted`, `83 ms` after `404`) and its final `1 Hz` request arrived at `+1,071 ms` (**798 ms / 0.80 s** after `202 Accepted`, and **428 ms / 0.43 s** after `GET 404` during in-flight WAN drain).
3. **Optimistic `200 OK` with asynchronous VM shutdown (`Blaxel`, `Namespace`):**
   Blaxel returned `200 OK` in **81 ms** while transitioning `RUNNING → DELETING` (`+169 ms`) `→ TERMINATED` (`+1,314 ms`); during that 1.14-second window after `200 OK`, four `200 ms` packets and one `1 Hz` packet reached Cloudflare `PDX`. Namespace Cloud returned `200 OK` in **224 ms** while transitioning `RUNNING → DESTROYING` (`+741 ms`) `→ DESTROYED` (`+14,730 ms`) on virtualized Apple Silicon macOS; throughout that **13.87-second** window after `200 OK`, the guest continued executing Perl and `curl` processes, emitting stdout frames over its Connect `RunCommand` stream until `+14,351 ms` and delivering 63 post-destroy HTTPS requests to Cloudflare `IAD`.

## How the beacon measures post-destroy egress

Clock skew between a test runner, a cloud VM, and an external server can easily swamp sub-second teardown measurements. To avoid guest-to-collector skew, packet arrivals and lifecycle markers on each cadence were stamped by a dedicated **Cloudflare Durable Object instance** (`RUN_1HZ` and `RUN_200MS`), paired with monotonic `performance.now()` API timings on the `us-east` (`iad`) runner:

1. **Dual-cadence guest loops inside a persistent session:** Each sandbox launched two concurrent outbound HTTPS loops — a `1 Hz` loop (`seq=1..45`) and a `200 ms` loop (`seq=1..250`) — inside a long-lived session (`docker run -d`, Fly `init.cmd`, or an open streaming `exec` / `RunCommand` / `Process/Start` request). Keeping the parent session open ensures process-group reaping on one-shot command exit never kills the background loop before `destroy` is tested, and simultaneously records when the in-band stdout stream closes (`EOF` / `SIGKILL`).
2. **Pre-destroy liveness gate:** Before testing teardown, the harness polled `?action=report` until **at least 4 consecutive `1 Hz` beacons** arrived at the Durable Object, confirming active guest scheduling, DNS resolution, TLS handshakes, and outbound routing.
3. **Edge markers and terminal-state polling:** Immediately before invoking the provider's teardown API, the harness stamped `?action=mark&event=destroy_sent` (`t = 0 ms`) on both Durable Objects and started the runner's `performance.now()` timer. Upon receiving the provider's HTTP/SDK teardown response (`Destroy API ACK`), it stamped `destroy_http_200`, polled the provider's inspection endpoint (`DescribeInstance`, `GET /sandboxes/:id`, `sb.poll()`, `docker inspect`) until terminal state (`DESTROYED`, `TERMINATED`, `destroyed`, `404`, or exit `137`), stamped `status_destroyed`, waited an additional 2.5 seconds for any late packets, and fetched `?action=report`.

## Why this matters for agent infrastructure — and how Hourglass handles it

Treating an unverified `200 OK` from a destroy endpoint as proof of termination introduces three operational hazards:

- **Post-teardown credential & network races:** If an orchestrator revokes short-lived tokens, rotates egress allowlists, or releases exclusive workspace locks as soon as `destroy()` resolves, a zombie guest on an optimistic `200 OK` control plane can continue making authenticated outbound calls or mutating external state for up to `13.9 s`.
- **Concurrency quota collisions:** Accounts with tight active-sandbox limits can hit `429` / capacity errors on the immediately following task if the previous VM is still in `DELETING` or `DESTROYING`.
- **Unconfirmed resource leaks:** On gVisor (`Modal`), `sb.terminate()` dispatches `SIGKILL` and resolves in `~90 ms` while `sb.poll()` initially returns `null` before converging to `137` at `~293 ms`; a single non-polling check immediately after `terminate()` misclassifies a clean kill as unconfirmed.

In Hourglass, every [`SandboxProvider::destroy`](../../crates/hourglass-core/src/traits.rs) adapter polls the upstream state machine until positive terminal confirmation (`DESTROYED` on Namespace, `executionGone = true` on Smol Machines, `404` or `TERMINATED`/`destroyed` on Blaxel/Boat/Daytona/E2B/Tensorlake/Cloudflare/Fly, integer exit code on Modal `poll()`, container removal on Docker) **before** sealing the teardown `Receipt`. Polling to confirmed terminal state eliminates optimistic-ACK VM shutdown windows (`13.87 s` on Namespace, `1.14 s` on Blaxel), leaving at most sub-second in-flight WAN packet drain on asynchronous `202 Accepted` endpoints (`~0.43 s` post-`404` from `CDG` on Boat).

## Reproduce the experiment

Deploy a minimal Cloudflare Durable Object collector that records `Date.now()` on incoming `/beacon/:runId` pings and `?action=mark&event=...` markers, then point the guest shell loop at your collector URL (`BEACON_BASE`):

```sh
# Inside the sandbox guest (POSIX sh + curl or BusyBox wget):
(
  j=1
  while [ "$j" -le 250 ]; do
    wget -qO /dev/null -T 2 "$BEACON_BASE/beacon/$RUN_200MS?seq=$j" || true
    sleep 0.2
    j=$((j + 1))
  done
) &
i=1
while [ "$i" -le 45 ]; do
  wget -qO /dev/null -T 2 "$BEACON_BASE/beacon/$RUN_1HZ?seq=$i" || true
  sleep 1
  i=$((i + 1))
done
wait
```

Wait for `total_pings >= 4` on `$RUN_1HZ?action=report`, mark `destroy_sent`, invoke your provider's `DELETE` / `terminate` call, mark `destroy_http_200`, poll the provider's `GET` / `Describe` endpoint until `404` or `DESTROYED`, mark `status_destroyed`, wait 2.5 seconds, and read `$RUN_200MS?action=report`.

[Back to main benchmark](../../README.md) · [Sandbox reuse vs. recreate experiment](../reuse/README.md) · [Hourglass rate card](../../providers.toml)
