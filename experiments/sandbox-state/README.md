# Portable workspace experiment

[Design and ownership decisions](../../context/sandbox-state-and-authority.md) · [Portable recipe](review.json) · [Broker](broker.mjs) · [Contract tests](contract.test.mjs)

Try recovering a review after the process that wrote it has disappeared. This standalone experiment uses Node.js 24 on macOS or Linux. It leaves the Hourglass workspace and installed binary alone. Use synthetic text. No cloud account, model key or live vault is needed.

## Keep one review across restarts

From the repository root, install the test dependencies. Pick a new, dedicated directory outside the checkout. The local adapter requires an owner-only directory and creates one if absent.

```sh
cd experiments/sandbox-state
npm ci --ignore-scripts --no-audit --no-fund
state="$HOME/.local/state/hourglass/score-demo"
printf '%s\n' 'Review: keep the opening.' | node review.mjs "$state" save 0
```

Exit the shell. From this experiment directory in another shell, read the last saved version.

```sh
state="$HOME/.local/state/hourglass/score-demo"
node review.mjs "$state" read
```

The original text goes to stdout. Compare the two receipts on stderr. The file, revision, byte count and digest should match. The first save uses parent `0`. A later save must supply the current revision. Retrying with a stale parent fails with `conflict` and keeps the previous data.

The demo stores an SQLite index and OpenDAL objects under `$state`. Keep both. The directory persists until you remove it. This is a plain local filesystem fixture with no additional encryption or backup. It cannot recover earlier unsaved temporary files. Node 24 may print an experimental SQLite warning.

## Exercise the contract

```sh
npm test
```

The tests use disposable directories, local Workers and synthetic credentials. They need permission to bind loopback ports. The same [broker](broker.mjs) runs with two adapters.

| Adapter | Durable metadata | File bytes | Approved service |
| --- | --- | --- | --- |
| [Local](local.mjs) | Node SQLite | OpenDAL filesystem | In-process customer connector with a rotating test key |
| [Cloudflare](worker.mjs) | SQLite Durable Object | R2 binding | [Separate customer Worker](customer.mjs) with a Secrets Store binding and a fake upstream |

The [Miniflare harness](emulator.mjs) owns the simulated provider disk. It shuts down and recreates the runtime on the same data directory. The broker has no credential binding. The customer Worker has no bucket or volume namespace. External fetch is disabled. The package override keeps the emulator on a [patched WebSocket dependency](https://github.com/advisories/GHSA-8862-65x6-997w).

The shared cases exercise pinned inputs for reads and delegated checks, replacement under a fresh grant, concurrent updates, byte-exact text, lost publication replies, tampering, permission checks, memory promotion and withdrawal, key rotation and revocation during an upstream call. Additional cases exercise process exit, six independent writers competing for a local revision, a missing R2 object, placement rejection before disk creation, tenant and volume mismatch, expiry during upload and withdrawal during a read.

## Exercise real sandbox replacement

This opt-in test requires the Hourglass 0.6.0 CLI and Docker on PATH, a local Docker Unix socket and a cached `alpine:3.20` image. It selects the cached image by ID. It never needs to pull an image or contact a live service.

```sh
npm run test:docker
```

[The test](docker.mjs) starts four disposable Docker sandboxes sequentially, two per storage profile. It starts a fresh `hourglass mcp` process per guest with a private empty home and an in-memory receipt ledger. It checks the Docker network mode and mount count, transfers synthetic files through MCP over stdio, revokes the old grant, and destroys each sandbox. The first guest edits its scratch copy of the pinned draft. The broker rejects that publication. The replacement starts with no review file. It sees the unchanged draft, reads the acknowledged review, adds a sentence and publishes revision 2.

The host supplies the peer attributes, using the Docker instance ID as a stand-in for a verified subject. The test demonstrates file projection and recovery, with the controller acting as the trusted adapter. It does not attest the workload, mount a live filesystem, prove physical disk erasure, exercise cross-account access or deploy to Cloudflare. The separate [run lifecycle draft](https://github.com/windstreamai/hourglass/pull/27) covers reservations, settlement and OpenDAL's S3 path.
