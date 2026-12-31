# A run can outlive its sandbox

**Design experiment · December 30, 2026**

[Executable tests and reproduction steps](../experiments/run-lifecycle/README.md) · [Sandbox router design](sandbox-router-spec.md)

A reviewer finishes reading the Score launch draft. The machine restarts. A replacement reviewer should be able to pick up the last acknowledged review, without inheriting the old process's credentials or getting a second budget.

That is the first test of making **the run** the unit of coordination. The caller owns the work and its durable state. Hourglass can replace the compute underneath it.

## Where the boundary belongs

A **run** is one authorization to pursue an outcome under a shared budget. It can span parallel work, several machines and several attempts. A **slot** names one part of the work, such as the voice review. An **attempt** is one execution of that part by a specific authenticated principal. A replacement gets a fresh attempt ID and an explicit grant. Knowing a run ID, a slot name or an object key confers no rights.

```mermaid
flowchart LR
    Owner[Customer policy and budget] --> Run[Run coordinator]
    Run -->|admit attempt| Router[Hourglass]
    Router --> A[Sandbox A]
    Router --> B[Replacement B]
    A -->|scoped request| Broker[Trusted broker]
    B -->|scoped request| Broker
    Broker -->|check grant and publish receipt| Run
    Broker -->|read or write bytes| Objects[Customer artifact store]
    Broker -->|approved operation| Tools[Models and tools]
    Meter[Trusted meter] -->|final charge| Run
```

| Question | Responsible component | What survives replacement |
| --- | --- | --- |
| Where can this execute? | Hourglass checks provider capabilities and manages teardown. | The isolation and egress requirements, even on failover. |
| What can the next attempt read? | The broker resolves the latest published checkpoint for this run and slot. | An immutable object reference, byte count and digest. |
| Who is asking? | A trusted adapter verifies the workload and binds it to this attempt. | The attribution history. A new attempt authenticates again. |
| What may it do? | The customer defines permitted actions. The coordinator narrows them by attempt and expiry. | Customer policy. Revoked grants stay revoked. |
| What did it cost? | The coordinator reserves capacity and reconciles a trusted final report. | Every charge and every unresolved reservation. |

This experiment gives the caller a local coordinator. In a Wind Stream deployment, extend the existing run coordinator and use the existing meter as the source of billing truth. Keep scheduling, execution and provider receipts in Hourglass. A standalone user can supply a local coordinator without a Wind Stream account. Avoid two independently spendable ledgers for the same run.

## Walk through a failed review

Suppose three reviewers ask for 200 units each from a 500-unit run. Admission is serialized, execution can be concurrent. Two are admitted. The third can retry with a smaller allocation or wait. The table uses synthetic integer units.

| Event | Available | Reserved | Spent |
| --- | ---: | ---: | ---: |
| Create the run | 500 | 0 | 0 |
| Admit voice A and evidence | 100 | 400 | 0 |
| A publishes a checkpoint and loses its grant | 100 | 400 | 0 |
| Voice B takes the same slot with a new 100-unit reservation | 0 | 500 | 0 |
| A's final report arrives for 60 units | 140 | 300 | 60 |
| Deliver A's report again | 140 | 300 | 60 |
| Close the run, then settle B for 75 and evidence for 125 | 240 | 0 | 260 |

The balance after close is accounting information. A closed run cannot authorize new work.

### Two independent lifetimes

- **Authority** ends on revocation, expiry, settlement or run closure. The trusted scheduler revokes A before assigning B. A late cancellation for A can only affect A. The broker checks the calling principal and attempt on each request. A guest cannot choose an object path or write into another slot.
- **Liability** starts at admission. Every unsettled attempt counts at its full ceiling. A trusted settlement releases the difference once. Conflicting reports fail. An actual overrun is recorded in full and closes the run in the same transaction. Other reports can still arrive. A negative balance remains visible.

The invariant is `available + reserved + spent = budget`. A reservation limits what we admit. Enforcing a hard limit on the upstream bill also requires a trustworthy upper bound on each operation and an execution path that cannot bypass it. Until a missing report is reconciled, the reservation stays held.

## What counts as saved?

The experiment allows one immutable checkpoint per attempt. A later attempt can publish a revision. Its predecessor stays intact.

1. Check the attempt and principal. If an identical publication already committed, return its receipt. Reject a conflicting replay.
2. Upload the bytes to a fresh coordinator-generated key through OpenDAL. Keep SQLite transactions short and release them before network I/O.
3. After the store acknowledges, recheck authority and the replay condition inside the publication transaction. Commit the object reference, size, SHA-256 digest and writer. Only then return success.
4. To resume, check authority and look up the newest receipt for the same run and slot. Read its bytes, verify length and digest, then check authority once more before releasing the bytes.

The ledger records the OpenDAL scheme, store name and root on first use. Reopening it with a different binding fails. This prevents accidental fallback from S3 to local files. The deployment still needs to pin the endpoint and customer account independently, since two endpoints can serve the same bucket name.

If the object store is down, the save fails. If the object write succeeds and publication fails, the orphan is invisible through the broker. Production needs retention and garbage collection for those objects. Bucket access must stay behind the broker for that isolation to hold.

Revocation prevents subsequent authorized work. It cannot recall bytes already delivered or reverse a request already accepted upstream. A revoked attempt may finish a pending upload, but cannot publish it after the revocation commits.

## What to deploy where

| Layer | Exercised here | Proposed hosted path |
| --- | --- | --- |
| Run state | A separate SQLite file with serialized admission | One [SQLite-backed Durable Object](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/) per tenant and run, integrated with the existing Wind Stream coordinator |
| Artifact bytes | OpenDAL filesystem, a loopback S3 fixture, and Miniflare R2 with a Worker reading both revisions | Customer store or R2. Repeat the local test against the live R2 S3 endpoint and the [Workers binding](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/) against the same publication contract. |
| Compute | Two local Docker sandboxes via the installed Hourglass CLI | Cloudflare first. Reject a provider when it cannot enforce the required egress or isolation. |
| Identity and secrets | The host supplies a simulated principal. Guests have no network or store credentials. | Verify identity at the broker. [Workers federation](https://developers.cloudflare.com/workers/configuration/federated-credentials/) can authenticate a gateway to a provider. Bind each guest separately to a grant. Customer-run brokers can accept their own identities and keep their own vaults. |

The distributed recipe would declare operations, such as reading a pinned draft and publishing one review. The customer maps those operations to resources and credentials. A recipe must never select a vault path, a payer or a more privileged identity. Local Keychain and Varlock, customer-managed OpenBao and hosted third parties remain independent choices.

## What would change this design?

- **Replace a sandbox without replacing the coordinator.** Run the same fixture across Docker and Cloudflare with a real R2 bucket. Kill A after acknowledgement, start B, then replay A's requests. Check the bytes and the budget against the same assertions as the local tests.
- **Lose a response at admission.** `admit` now requires a caller-supplied `idempotency_key` scoped per run, fingerprinting `(slot, principal, ceiling, ttl_seconds)` and checking `(run, idempotency_key)` before closed-run, expiry-retire, or budget checks. Exact retries across restart, expiry, or closure return the original attempt ID and current status without renewing access or double-reserving; mismatched reuse returns a conflict. Network-level replay remains to be tested.
- **Lose the trust boundary.** Test direct egress, a forged caller identity, and a client replaying an old grant through another provider. Require a verified binding between tenant, run, attempt and workload before exposing a network API. A digest detects mismatched bytes. It says nothing about whether a review is safe to promote into shared memory.
- **Evaluate reuse by behavior.** Run the same admission, cancellation and recovery tests with a gateway enforcing model or tool calls. Keep the accounting decision in one place. If the gateway can meet the invariants itself, remove redundant coordination there.

The prototype exercises checkpoint and settlement behavior only. It leaves long-lived memory promotion, live filesystem mounts, real provider metering, external identity verification and cross-cloud migration open. The production receipt schema and CLI remain unchanged.
