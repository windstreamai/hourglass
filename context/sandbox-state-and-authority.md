# What survives a sandbox?

**Design proposal · December 31, 2026** · [Try the experiment](../experiments/sandbox-state/README.md) · [Router design](sandbox-router-spec.md)

A reviewer finishes the Score launch draft and saves its notes in a temporary directory. After a system upgrade, the directory is gone. Keeping the machine alive longer would only postpone the next loss.

Give the review a name the owner can find again. Save it as `review.md` in the owner's `score` volume. Tomorrow a different process, on a different machine, can ask to read that revision. The original reviewer can be gone, its grant revoked and its run closed. The owner can still recover the work.

**The sandbox supplies compute and an operating environment. The owner chooses where state lives, who may use it, and what becomes shared memory.** Hourglass should enforce the execution requirements and carry authorized data across the sandbox boundary. These are proposed responsibilities. The experiment uses today's file and execution operations and adds no shipping API.

## Four independent decisions

| Decision | Owner | Example |
| --- | --- | --- |
| Where may this code run? | Hourglass and the caller's routing policy | Use a guest with no outbound network. Require the same isolation after failover. |
| Where do the bytes live? | Volume owner | A private directory on a laptop, a customer object store or R2. Replacing compute leaves the volume intact. |
| What can this attempt do? | Customer policy and a trusted broker | Read revision 7 of the draft, publish a review and ask one checker to evaluate it. |
| What should future work know? | A person or an explicit promotion policy | Approve revision 2 for reuse. Revision 3 stays private until separately approved. |

[PR #27](https://github.com/windstreamai/hourglass/pull/27) asks how a replacement attempt resumes a slot without losing or double-spending its reservation. That run may point to a volume revision. A new run may also start from the same revision with its own budget and grant. A storage receipt cannot authorize spend. The two experiments can run independently.

## Distribute the recipe

A recipe author publishes [this request](../experiments/sandbox-state/review.json) alongside the review code.

```json
{
  "egress": "none",
  "read": ["draft.md", "review.md"],
  "publish": ["review.md"],
  "operations": ["review.check"]
}
```

The names describe what the program needs. A customer can inspect them before allowing the code to run. The customer separately binds `draft.md` to an approved revision, chooses a volume for output, and connects `review.check` to a service they trust. Another customer can run the same recipe with a different store, identity system, checker and payer. The recipe contains no account, bucket, vault path, destination URL, credential or billing identity.

The broker checks **all** requested rights against the owner's policy. If the recipe asks to update the draft or adds an unknown operation, reject it before dispatch. An optional feature needs a separately reviewed request with fewer rights. Never silently broaden access to get a job running.

```mermaid
flowchart LR
    Owner[Customer policy] --> Scheduler[Trusted scheduler]
    Recipe[Portable recipe] --> Scheduler
    Scheduler -->|requirements| Router[Hourglass]
    Router -->|create or replace| Guest[Disposable guest]
    Scheduler -->|grant for one attempt| Broker[State broker]
    Guest <-->|working files| Adapter[Trusted adapter]
    Router -->|instance and lifecycle| Adapter
    Adapter <-->|verified peer and operation| Broker
    Broker -->|revision and grant metadata| Index[(SQLite)]
    Broker -->|private objects| Store[(Volume storage)]
    Owner -->|approve a revision| Broker
    Broker -->|check one review| Connector[Customer connector]
    Vault[Customer credentials] --> Connector
    Connector -->|fixed request| Service[Approved service]
```

The adapter can run on the owner's machine. In a hosted deployment it can be a gateway. The guest gets the working bytes it needs. The scheduler, object store, management methods and credential resolver stay outside its reach.

## Choose a persistence boundary

| Profile | Where metadata and bytes live | What a replacement needs |
| --- | --- | --- |
| Scratch | Guest filesystem only | Nothing survives by contract. Good for caches and intermediate builds. |
| Local volume | Application-owned SQLite index and [OpenDAL](https://opendal.apache.org/docs/nodejs/) filesystem objects under a private directory | The same data directory, a trusted local adapter and a fresh grant. No cloud account. |
| Remote objects, local index | Local broker database and OpenDAL against a customer S3-compatible endpoint or R2 | Both the database and the store. [#27](https://github.com/windstreamai/hourglass/pull/27) exercises this arrangement using a loopback S3 fixture and emulated R2. |
| Remote only | Both the authoritative index and the bytes live behind the remote broker | A new authenticated channel to that broker. No client-side ledger, synchronization folder, bucket key or offline write queue. |

For a laptop, choose a stable owner-only application data directory outside the checkout, temporary folders and container layers. SQLite handles coordination. OpenDAL adapts object I/O. A folder is enough for local work. Run a local S3-compatible endpoint when testing the S3 protocol matters.

Bind the index to the tenant, volume and storage location. For S3-compatible services that includes the endpoint, account, bucket and prefix. Bucket names alone can collide across accounts. Reject a changed binding on reopen. A deliberate migration must stop writers, copy and verify all referenced objects, then switch the binding under owner control. The fixture checks a configured store ID and a private directory. It does not authenticate storage accounts.

For remote-only work, require the broker for every durable read and publication. On outage, fail the operation and keep the last acknowledged revision. A local cache would change the customer's storage policy. Reject any fallback that weakens placement, network or isolation requirements.

**Remote only describes durable state.** The process still sees plaintext it uses. An isolated guest may have transient working files. A customer who prohibits *any* local disk writes also needs a verified memory-only execution path, including swap, crash dumps, logs and host staging. Reject that stricter policy on an unqualified provider. The emulator uses local files to model the remote service.

### What does a mount mean?

Start with an explicit checkout and publish. Hourglass can project selected versions into an empty workspace with `write_sandbox_file` and take back named outputs with `read_sandbox_file`. A tool that edits the local copy of a read-only input cannot publish that edit. A local write or process exit alone never signals that the owner can recover a result.

A provider may later offer a live filesystem mount. Treat shared writers, locking, atomic rename, cache invalidation and writeback on close as separate capabilities. A job that needs those semantics must be routed to a qualified implementation. The prototype covers independent UTF-8 files up to 64 KiB each. A repository requiring an atomic tree needs one published manifest of immutable blobs, with the entire tree advancing together.

## From an attempt to a saved revision

1. **Admit.** The scheduler checks the recipe, caller policy and budget. The router selects eligible compute. The trusted adapter verifies the running workload. The broker binds a grant to the tenant, volume, issuer, subject, audience, run, attempt, permitted operations and expiry. No work runs with the grant until those checks pass.
2. **Read.** An input such as `draft.md` may be pinned to an exact revision. An unpinned read selects the current committed revision. Fetch the private object, check length and digest, then recheck the grant before releasing bytes. A missing or corrupt revision fails closed.
3. **Publish.** The guest requests a logical filename, expected parent, request ID and content. The broker assigns an opaque object key. After storage acknowledges the bytes, a short transaction rechecks the grant, request ID and parent and records the writer, revision, size and digest. Only that commit makes the object discoverable.
4. **Retry.** A matching request from the same authorized attempt returns the original receipt. Changed content under the same request ID conflicts. If two writers start from revision 4, only one can publish revision 5. The other must read the result and decide how to reconcile.
5. **Replace.** Stop accepting work from the old attempt before giving a replacement a new grant. A stale upload can leave an unreachable object. It cannot advance the visible revision. Closing or replacing compute does not erase the owner's files. Late charges remain the run coordinator's responsibility.

The broker returns a small storage receipt with filename, revision, byte count and SHA-256. The private index maps it to the writer and object. The caller can correlate it with the run and [Hourglass execution receipt](../README.md#portable-ed25519-signed-receipts-and-tenant-attribution-v050). The example receipt is unsigned and assumes a trusted index. A digest alone establishes neither authorship nor suitability for reuse.

## Make memory an explicit decision

A checkpoint answers “where did I stop?” A volume answers “which files can I recover?” Memory answers “what should another task be allowed to use?”

An owner can promote a specific revision to a read-only reference. A later attempt needs a separate `memory.read` grant for that reference. It can receive the approved bytes without being able to list or open the private volume. Editing the source cannot silently change the promoted material. Withdrawal fences new and in-flight reads at the broker. It cannot recall copies already delivered.

The experiment models an approval with a pinned reference. A product still needs review, provenance, sensitivity labels, audience, expiry, correction and deletion policy. Treat recalled text as data, including any instructions inside it. A production collector must retain referenced versions, quarantine incomplete uploads and collect only unreferenced objects after a grace period. Customer deletion must cover indexes, derivative memory, replicas and backups under the agreed retention policy.

## Let a customer delegate an operation

For `review.check`, a caller names a committed review revision. The broker verifies read and operation rights. It applies the same revision pin as a direct read. If the requested revision differs, the broker rejects the request before contacting the customer connector. Otherwise it sends only the selected text. The connector picks a fixed method and destination, resolves its current credential, rejects redirects and returns a bounded outcome. The guest cannot supply headers or select an arbitrary URL. The example returns only the checked revision. It discards upstream bodies, including messages that reflect credentials.

Rotation changes the connector's next call. Revocation denies subsequent operations and withholds a pending result. An upstream request already accepted may still complete. Chargeable or mutating connectors need independent request deduplication, operation limits and settlement with the existing meter.

| Deployment | Credential custody |
| --- | --- |
| Local | The owner's trusted connector can use macOS Keychain or a [Varlock-backed resolver](https://windstream.dev/cookbook/afc/varlock-secrets). Keep resolver output out of guest environment variables, files, command lines and logs. The test uses a rotating synthetic value. |
| Cloudflare | Prefer [federated credentials](https://developers.cloudflare.com/workers/configuration/federated-credentials/) for supported upstreams. For static credentials, bind [Secrets Store](https://developers.cloudflare.com/secrets-store/integrations/workers/) only to the customer connector. |
| Customer-operated | A customer can run the connector inside its own boundary, backed by [OpenBao](https://openbao.org/docs/secrets/), [Infisical](https://infisical.com/docs/documentation/platform/identities/overview) or another resolver. The customer decides whether a third-party processor can see data or keys. |

A separate Worker binding limits which code can read a secret. It does not exclude administrators who can change that code. If the customer must retain exclusive custody, the customer must control the connector deployment and its policy. A cross-account connector needs an authenticated interface, delivery controls and independent authorization. The two test Workers share one emulator.

## Integrate existing identity and execution systems

Use a verified workload identity from the host, a provider or an existing [SPIFFE](https://spiffe.io/docs/latest/spiffe-about/overview/) deployment. [SPIRE](https://spiffe.io/docs/latest/spire-about/spire-concepts/) can attest workloads and issue identities. Verify issuer, trust domain, audience where applicable, validity and channel binding, then match the identity to the current attempt. A sandbox ID alone is insufficient. The tests simulate this verified peer and exercise authorization after authentication.

An existing [Istio deployment](https://istio.io/latest/docs/concepts/security/) can handle service authentication, traffic policy and egress. Reuse it where available. The application still needs to decide whether this attempt may publish this revision or use this customer's checker. Standalone use does not require a mesh, a new identity issuer or a hosted vault.

For a Cloudflare-first deployment, use a Worker as the trusted adapter, a [SQLite-backed Durable Object](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/) per tenant and volume for revision ordering, [R2](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/) for bytes and a [service binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/rpc/) for the connector. Keep the existing run coordinator authoritative for attempt state and spend. A per-volume index must never become a second spendable ledger.

The router's existing `require_secret_proxy` flag alone cannot establish this contract. The caller must also verify the attachment method, placement policy, workload channel and connector before dispatch. A guest with no network may use a host-mediated operation even when the provider has no native proxy.

The example has one broker-local grant table. A distributed deployment needs an explicit revocation protocol. Stop new dispatch at the run coordinator, fence all affected brokers and wait for acknowledgements before declaring revocation complete. Deny replacement while a required fence is uncertain. Test partitions, late requests and lost acknowledgements before promising cross-service revocation.

## Decisions before shipping

- Should Hourglass own only the attachment requirements and file projection, with grants, retention and connectors supplied by the caller? That is the proposed split.
- Is per-file publication enough for the first workloads, or does a repository checkout require atomic manifests on day one?
- Which providers can demonstrate a verified workload channel, no direct egress and the required scratch policy during failover? Test that boundary with a real customer-controlled connector and live object store before exposing it as a capability.

The [test guide](../experiments/sandbox-state/README.md) separates repeatable evidence from these open questions. No changes to the shipping CLI, gateway, MCP tools, provider contract or receipt schema are proposed for this experiment.
