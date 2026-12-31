# Run lifecycle experiment

Can a review survive the sandbox that created it without transferring its authority or resetting its budget? [Read the design](../../context/run-lifecycle.md).

This standalone Rust workspace exercises that question against SQLite and Apache OpenDAL. No changes to the Hourglass binary, workspace dependencies or public APIs are required. Tests use synthetic data, disposable directories and integer budget units. No model calls or customer credentials are needed.

## Reproduce

From the Hourglass repository root, use stable Rust with Cargo and allow loopback HTTP for the S3 fixture. The first build downloads dependencies.

```sh
cd experiments/run-lifecycle
cargo +stable test --locked
cargo +stable fmt --check
cargo +stable clippy --locked --all-targets -- -D warnings
```

The Docker handoff is opt-in. On macOS or Linux, provide a local Docker Unix socket, a cached `alpine:3.20` image and the Hourglass CLI on PATH. This test creates two containers sequentially with outbound networking disabled and checks teardown of each one.

```sh
cargo +stable test --locked --test handoff -- --ignored --nocapture
```

### Exercise the Cloudflare path locally

The optional [Miniflare launcher](r2.cjs) repeats the Docker handoff. It points OpenDAL at the emulator's loopback S3 endpoint, then runs a Worker that reads the two distinct revisions using an R2 binding. The fixture uses dummy credentials and disposes the emulator on exit. Use Node 24 with Miniflare available to Node's module resolver. To install the tested version outside the checkout, run these commands in the experiment directory.

```sh
deps=$(mktemp -d)
npm install --prefix "$deps" --no-save miniflare@5.20261207.1
NODE_PATH="$deps/node_modules" RUSTUP_TOOLCHAIN=stable node r2.cjs
```

## Local evidence, December 30, 2026

Tested on macOS with Rust stable 1.100.1, OpenDAL 0.60.0, Hourglass 0.6.0, Node 24.11.0 and Miniflare 5.20261207.1.

| Test | Evidence |
| --- | --- |
| [Lifecycle](tests/lifecycle.rs) | 8 tests. Competing reservations, idempotent admission retries across restart, expiry and closure, replacement and late settlement, identity and slot isolation, integrity, expiry, overrun, process exit and a failed receipt insert. |
| [Remote storage](tests/remote.rs) | 5 tests. PUT and GET through OpenDAL, service outage, revocation during upload, closure during download, and rejection of a local store on recovery. The HTTP fixture checks request shape and ordering. |
| [Hourglass handoff](tests/handoff.rs) | 1 opt-in test. An empty second sandbox restored the first review, wrote a revision and shut down. |
| [Local R2](r2.cjs) | The same handoff also passed with Miniflare. Its Worker read both versions in one run using the R2 binding. |

Follow-up fixes (December 31, 2026) re-ran the 8 lifecycle and 5 remote tests plus `fmt --check` and Clippy. The opt-in Docker handoff and Miniflare checks were not re-run.

The first guest produced `Review: keep the opening.` followed by a newline. The replacement read the same 26 bytes with SHA-256 `899be27e738a92d1e67b7e856782b00cb3d3c4e8602753236a418afe40d6cbd6`. The admission race also passed 50 consecutive repetitions with three simultaneous contenders for two available reservations.

The host plays the broker and supplies the caller identity. In the Docker test it uses the provider instance ID as a stand-in for an authenticated principal. The guests never have direct store access. This checks broker decisions and artifact recovery. It does not prove workload attestation, isolation from the host, production cloud durability or cross-provider failover. The host and CLI stage temporary files in the Docker test.
