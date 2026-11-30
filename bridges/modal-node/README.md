# `@hourglass/modal-sandbox-bridge`

Companion Node.js 22 HTTP/SSE bridge connecting Hourglass's `ModalProvider` (`providers.modal`) to Modal Sandboxes over Modal's official HTTP/2 gRPC SDK (`modal`).

## Why a Bridge?

Modal Sandboxes (`Linux 4.19.0-gvisor x86_64`) expose their control and execution plane over authenticated HTTP/2 gRPC rather than a public REST API. Running this lightweight local or private sidecar keeps Hourglass's Rust workspace dependency-minimal while enforcing:

- **Two-plane credential isolation:** `MODAL_TOKEN_ID` and `MODAL_TOKEN_SECRET` stay strictly inside the bridge host process and never enter guest sandbox environments or Hourglass client responses.
- **Constant-time Bearer authentication:** `MODAL_SANDBOX_API_KEY` is verified via SHA-256 `crypto.timingSafeEqual`.
- **Verified gVisor teardown convergence:** On live Modal gVisor infrastructure, `await sb.terminate()` dispatches `SIGKILL` and resolves before exit propagates (`sb.poll()` returns `null` at `t=0ms` and `137` ~`300ms` later). This bridge polls `sb.poll()` (`20 x 250ms` ceiling) and confirms integer exit before returning `200 OK` on `DELETE /v1/sandbox/:id`.

## Quickstart

```bash
cd bridges/modal-node
npm install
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
