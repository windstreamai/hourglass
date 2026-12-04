# Contributing to hourglass

Welcome, and thank you for your interest in contributing to `hourglass`!

The best way to find a good contribution is to use `hourglass` for something—benchmarking sandbox providers, running coding-agent commands locally or in microVMs, or wiring `hourglass serve` / `hourglass mcp` into an agent harness—and take notes on any rough edges, unanswered documentation questions, provider rate-card drift in [`providers.toml`](./providers.toml), or missing features and adapters.

Before spending significant time on larger changes—such as adding a new `SandboxProvider` adapter, introducing a `RoutingStrategy`, extending the `Receipt` schema, or changing the HTTP/MCP gateway surface—please talk to the maintainers early in a GitHub issue. Aligning on the design upfront ensures your effort isn't wasted.

---

## Initial setup

To build, test, and benchmark `hourglass` locally, set up the following tools:

- **Rust stable toolchain (`cargo`, `rustfmt`, `clippy`):** Install via [rustup](https://rustup.rs/):
  ```bash
  rustup toolchain install stable
  rustup component add --toolchain stable rustfmt clippy
  ```
- **Docker Engine:** Install [Docker Engine](https://docs.docker.com/engine/install/) or Docker Desktop. A running local Docker daemon powers zero-API-key local conformance tests and `hourglass bench --providers docker` out of the box.
- **Node.js `>= 22.6` (optional):** Only required when modifying or testing the companion Cloudflare Containers Worker / Durable Object bridge under [`bridges/cloudflare-worker/`](./bridges/cloudflare-worker/README.md).
- **Git fork & upstream repository:**
  1. Fork [`https://github.com/windstreamai/hourglass`](https://github.com/windstreamai/hourglass) to your GitHub account.
  2. Clone your fork and add the canonical `upstream` remote:
     ```bash
     git clone https://github.com/<your-github-username>/hourglass.git
     cd hourglass
     git remote add upstream https://github.com/windstreamai/hourglass.git
     git fetch upstream
     ```
  3. Copy the starter configuration if you plan to run the CLI or HTTP gateway locally (enables local `docker` out of the box with zero cloud API keys):
     ```bash
     cp hourglass.example.toml hourglass.toml
     ```

---

## Contribution workflow

### 1. Claim an issue

1. Browse [open issues](https://github.com/windstreamai/hourglass/issues) to find a bug fix, documentation improvement, rate-card update, or feature request—or [open a new issue](https://github.com/windstreamai/hourglass/issues/new) ([Request a sandbox provider](https://github.com/windstreamai/hourglass/issues/new?template=sandbox-request.yml) for new runtime adapters) if one does not exist yet.
2. Comment on the issue to let others know you plan to work on it.
3. Check whether anyone else is already assigned or working on the issue and coordinate with them so work isn't duplicated.

### 2. Communicate

For small bug fixes, documentation clarifications, or rate-card updates, a quick comment on the issue is enough before diving into code.

For larger or architectural changes, align with maintainers on the issue **before** writing full implementations—especially when proposing:

- **New `SandboxProvider` adapters:** Open a [Request a sandbox provider](https://github.com/windstreamai/hourglass/issues/new?template=sandbox-request.yml) issue to confirm the target provider's `CapabilityDescriptor` (`OsEnvironment`, `IsolationTier`, supported `EgressCapability` modes, `Command` vs. `Worker` support), credential resolution via `CredentialSource`, confirmed terminal teardown behavior, and billing model (`local`, `uptime`, or `active_cpu`).
- **Routing or capability-gate changes:** Routing in `hourglass` is strictly two-stage. A `RoutingStrategy` operates only on candidates that already passed the capability gate and must never downgrade isolation tier, OS environment, or egress posture.
- **`Receipt` schema or telemetry sink additions:** Preserve strict separation between `in_path` (`Command`) and `out_of_band` (`Worker`) `measurement_vantage` cohorts, as well as dual cost accounting (`catalog_estimated_cost_usd` alongside `provider_reported_cost_usd`).
- **HTTP gateway (`hourglass serve`) or MCP (`hourglass mcp`) surface changes:** Every `/v1/*` route, [`openapi.json`](./openapi.json) schema, and `hourglass mcp` tool must remain in 1:1 parity.

### 3. Develop

Create a feature branch from `upstream/main`:

```bash
git fetch upstream
git checkout -b <your-branch-name> upstream/main
```

Iterate locally and verify your work using the workspace test and smoke-check commands:

- **Full Rust workspace tests:**
  ```bash
  cargo test --workspace
  ```

- **Scoped crate & adapter tests:**
  ```bash
  # Core capability gate, routing strategies, conformance harness, and telemetry sinks
  cargo test -p hourglass-core

  # Scoped provider adapter suites (docker, fly, e2b, cloudflare, modal, daytona, daytona_windows, blaxel, tensorlake, boat, namespace, namespace_windows, smolmachines)
  cargo test -p hourglass-core adapters::

  # Axum HTTP/SSE gateway & OpenAPI 3.1 parity integration suite
  cargo test -p hourglass-server

  # CLI subcommands & stdio MCP server suite
  cargo test -p hourglass-cli
  ```

- **Mandatory `SandboxProvider` conformance & security gates:**
  Every adapter under `crates/hourglass-core/src/adapters/` **must** pass both shared conformance suites in [`crates/hourglass-core/src/conformance.rs`](./crates/hourglass-core/src/conformance.rs) and uphold `hourglass`'s security boundaries:
  - **`run_mode_aware_conformance`:** Verifies end-to-end `Command` (`in_path`: `create`, `/workspace`-confined binary `write_file` / `read_file`, `exec`, `status`, `destroy`) and/or `Worker` (`out_of_band`: `spawn_worker`, `status`, `drain`, `destroy`) lifecycles for every advertised mode, while confirming that unadvertised modes fail fast with `capability_unsatisfied`.
  - **`run_canary_scrubbing_conformance`:** Injects canary secrets into guest `SecretEnvMap` and simulated upstream failures, asserting zero secret leakage across `Debug`, `Display`, serialized JSON responses, errors, and attached failure `Receipt`s.
  - **Two-plane credential isolation:** Provider control-plane tokens (`FLY_API_TOKEN`, `E2B_API_KEY`, `CLOUDFLARE_SANDBOX_API_KEY`, `SMOL_CLOUD_TOKEN`, etc.) stay strictly server-side via `CredentialSource` (`allow_byok = false` in `v0.1.0`) and never enter guest `env`. Guest `env` (`SecretEnvMap`) must remain write-only.
  - **Zero raw upstream error body echoing:** Adapters must never echo raw upstream HTTP or daemon error payloads; map upstream failures exclusively to closed `FailureCode` and `DiagnosticStep` enums.

- **Companion Cloudflare Containers bridge tests** (when touching `bridges/cloudflare-worker/`, requires Node.js `>= 22.6`):
  ```bash
  cd bridges/cloudflare-worker && node --test test/bridge.test.ts
  ```

- **Local benchmark & CLI smoke check** (runs against local Docker Engine with zero cloud credentials):
  ```bash
  cargo run -p hourglass-cli -- --config hourglass.example.toml bench --providers docker
  ```

### 4. Prepare your pull request

Before opening your pull request for review, walk through this checklist:

- [ ] **Keep contract artifacts in sync:**
  - **`openapi.json` byte-for-byte parity:** Root [`openapi.json`](./openapi.json) must match `hourglass_server::openapi_json_string()` and `GET /openapi.json` byte-for-byte (enforced by `cargo test -p hourglass-server --test gateway_integration openapi_parity_and_live_schema_validation`).
  - **`providers.toml` validation:** Rate-card updates in [`providers.toml`](./providers.toml) must parse cleanly against `PricingCatalog`, bump `pricing_catalog_version` when pricing changes, and pass `cargo test -p hourglass-core telemetry::`.
  - **`hourglass mcp` 1:1 parity with `/v1/*` routes:** Do not introduce MCP-only capabilities or divergent schemas; `hourglass mcp` must project the exact `/v1/*` operations and `OutcomeEnvelope` / `Receipt` schemas exposed by `hourglass serve`, writing diagnostic logs strictly to `stderr`.
- [ ] **Confirm all tests pass with zero warnings:** Run `cargo test --workspace` (and `cd bridges/cloudflare-worker && node --test test/bridge.test.ts` if bridge files were modified) and confirm zero compiler warnings. Check formatting and lints with `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Write useful, accurate, concise commit messages:** Explain *what* changed and *why* in clear imperative language, keeping unrelated changes in separate commits or pull requests.
- [ ] **Apache License 2.0:** All contributions to `hourglass` are made under the [Apache License, Version 2.0](./LICENSE) (`Apache-2.0`). Make sure you are willing and able to honor the terms of the license.
- [ ] **Sign off every commit (Required DCO):** Every commit **must** carry a valid [Developer Certificate of Origin (DCO)](https://developercertificate.org) sign-off (`git commit -s`).

#### Developer Certificate of Origin (DCO)

> [!IMPORTANT]
> Every commit in your pull request **must** include a `Signed-off-by` trailer matching your **real name** (not a pseudonym, GitHub handle, or bot alias). Pull requests with unsigned commits cannot be merged.

By signing off on your commits, you certify the [Developer Certificate of Origin (DCO) v1.1](https://developercertificate.org)—confirming that you created the contribution or otherwise have the right to submit it under the project's `Apache-2.0` license.

A valid sign-off trailer looks like this at the end of each commit message:

```text
Signed-off-by: Real Name <email@example.com>
```

Make sure your Git author configuration uses your real name and email address:

```bash
git config user.name "Real Name"
git config user.email "email@example.com"
```

Use Git's built-in sign-off flags (`-s` / `--signoff`) to add the trailer automatically:

```bash
# Sign off a new commit
git commit -s -m "feat(adapters): classify upstream 429 responses as quota_exceeded"

# Add a missing DCO sign-off to your most recent commit
git commit --amend --no-edit -s

# Sign off commits across your branch while rebasing onto upstream/main
git rebase --signoff upstream/main
```

### 5. Submit your pull request

1. Push your signed-off branch to your GitHub fork:
   ```bash
   git push -u origin <your-branch-name>
   ```
2. Open a pull request against the `main` branch of [`windstreamai/hourglass`](https://github.com/windstreamai/hourglass).
3. Link the issue your pull request resolves (for example, `Closes #123`), summarize your changes and verification runs (`cargo test --workspace`, adapter conformance suites, or `hourglass bench` output where relevant), and highlight any configuration, rate-card, or schema updates.

If your work is not ready for final review yet—for example, if you want early design feedback before completing every item in Step 4—open a **Draft** pull request and leave a comment describing what feedback you are looking for.

### 6. Review process

A maintainer will review your pull request, verify conformance suites and DCO sign-offs, and either approve and merge your contribution or request adjustments.

If `upstream/main` advances while your pull request is under review or merge conflicts arise, rebase your branch cleanly onto `upstream/main` (prefer rebasing rather than merge commits) while preserving `-s` DCO sign-offs on every commit:

```bash
git fetch upstream
git rebase --signoff upstream/main
git push --force-with-lease origin <your-branch-name>
```

Thank you for contributing to `hourglass`!
