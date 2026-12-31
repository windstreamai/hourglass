import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

// Only the test controller has these handles. Emulated storage lives in
// stateDir, which represents the provider disk, outside the client workspace.
export async function startEmulator(stateDir, checker) {
  const modules = (...names) => names.map(name => ({
    type: "ESModule", path: fileURLToPath(new URL(name, import.meta.url)),
  }));
  const defaults = {
    compatibilityDate: "2026-12-17",
    modulesRoot: fileURLToPath(new URL(".", import.meta.url)),
    outboundService: async () => new Response(null, { status: 403 }),
  };
  const mf = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, cf: false, resourcePersistencePath: stateDir,
    workers: [
      {
        ...defaults, name: "broker", modules: modules("worker.mjs", "broker.mjs", "policy.mjs"),
        bindings: { OWNER: "publisher", STORE_ID: "publisher/reviews" },
        durableObjects: { VOLUMES: { className: "Volume", useSQLite: true } },
        r2Buckets: { FILES: "reviews" },
        serviceBindings: { CUSTOMER: "customer" },
      },
      {
        ...defaults, name: "customer", modules: modules("customer.mjs"),
        secretsStoreSecrets: { CHECK_TOKEN: { store_id: "owner", secret_name: "check" } },
        serviceBindings: { CHECKER: checker },
      },
    ],
  }));
  try {
    await mf.ready;
    const storage = await mf.getBindings("broker");
    const connector = await mf.getBindings("customer");
    assert.ok(!("CHECK_TOKEN" in storage) && !("CHECKER" in storage));
    assert.ok(!("FILES" in connector) && !("VOLUMES" in connector));
    const namespace = await mf.getDurableObjectNamespace("VOLUMES", "broker");
    const broker = namespace.getByName(JSON.stringify(["publisher", "score"]));
    await broker.bind("publisher", "score");
    return {
      broker,
      bucket: await mf.getR2Bucket("FILES", "broker"),
      secrets: (await mf.getSecretsStoreSecretAPI("CHECK_TOKEN", "customer"))(),
      close: () => mf.dispose(),
    };
  } catch (error) {
    await mf.dispose();
    throw error;
  }
}
