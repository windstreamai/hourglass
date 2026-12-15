# `@hourglass/modal-sandbox-bridge`

Companion Node.js 22 HTTP/SSE bridge connecting Hourglass's `ModalProvider` (`providers.modal` for Linux and `providers.modal_windows` for Windows) to Modal Sandboxes over Modal's official HTTP/2 gRPC SDK (`modal`).

## Why a Bridge?

Modal Sandboxes expose their control and execution plane over authenticated HTTP/2 gRPC rather than a public REST API. Running this lightweight local or private sidecar keeps Hourglass's Rust workspace dependency-minimal while enforcing:

- **Two-plane credential isolation:** `MODAL_TOKEN_ID` and `MODAL_TOKEN_SECRET` stay strictly inside the bridge host process and never enter guest sandbox environments or Hourglass client responses.
- **Constant-time Bearer authentication:** `MODAL_SANDBOX_API_KEY` is verified via SHA-256 `crypto.timingSafeEqual`.
- **Verified gVisor teardown convergence:** On live Modal gVisor infrastructure, `await sb.terminate()` dispatches `SIGKILL` and resolves before exit propagates (`sb.poll()` returns `null` at `t=0ms` and `137` ~`300ms` later). This bridge polls `sb.poll()` (`20 x 250ms` ceiling) and confirms integer exit before returning `200 OK` on `DELETE /v1/sandbox/:id`.

## Quickstart

```bash
cd bridges/modal-node
npm ci --ignore-scripts
export MODAL_TOKEN_ID="ak-..."
export MODAL_TOKEN_SECRET="as-..."
export MODAL_SANDBOX_API_KEY="$(openssl rand -hex 32)"
npm start
```

Then point Hourglass at `http://127.0.0.1:8788`:

```bash
export MODAL_SANDBOX_URL="http://127.0.0.1:8788"
hourglass bench --providers modal --iterations 5
```

## Windows Server 2025

Windows requires two opt-ins. Set `MODAL_WINDOWS_ENABLED=1` on the bridge at startup and enable `[providers.modal_windows]` in [hourglass.toml](../../hourglass.example.toml). Linux and Windows share the bridge URL and bearer key. Keep the Modal token pair in the bridge process. Give the Hourglass client only `MODAL_SANDBOX_URL` and `MODAL_SANDBOX_API_KEY`.

Run this example in the client shell. The command reserves one vCPU and 4 GiB with a ten-minute lifetime limit. Modal bills for this VM.

```sh
(
  set -eu
  id=$(hourglass sandbox create --provider modal_windows --os windows --egress none \
    --vcpu 1 --memory-mb 4096 --ttl-secs 600 --format json | jq -er '.data.sandbox_id')
  trap 'hourglass sandbox destroy --provider modal_windows "$id"' EXIT
  hourglass sandbox exec --provider modal_windows "$id" -- powershell.exe -NoProfile -Command \
    'Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version'
  hourglass sandbox status --provider modal_windows "$id"
)
```

- The Windows route uses the [Modal Windows Server x64 image](https://modal.com/docs/guide/sandbox-windows) named `modal/base/windows-server:latest`. It accepts commands, including PowerShell, with full or blocked outbound access. An explicit block-all outbound policy implements `--egress none`. Custom images, entrypoints, workers, GPUs and allowlists are unavailable in this adapter.
- Use `/workspace` paths for file transfer and working directories. The SDK maps them to `C:\workspace`. Hourglass also translates standalone workspace path arguments. Use Windows paths inside PowerShell source. File writes are binary safe up to the bridge's 10 MiB request limit.
- Windows uses vCPUs directly and reserves at least 0.125 vCPU and 2048 MiB. The [rate card](../../providers.toml) uses Windows prices. Keep a persistent ledger across CLI calls to preserve the exact reservation. Without local state, the fallback estimate assumes one vCPU and 2048 MiB. Receipt estimates are separate from Modal invoices.
- The authenticated `/v1/windows/sandbox` routes use their own in-memory session map. A Linux-only bridge rejects those routes. Keep the bridge running until teardown. An exit code must be observed before the bridge confirms deletion. Use a bounded TTL as a backstop.

Run `npm test` in this directory for offline Linux and Windows bridge tests. A live `hourglass bench --providers modal_windows --mode command --iterations 1` starts a billable VM. A command benchmark does not check GUI rendering or interaction.
