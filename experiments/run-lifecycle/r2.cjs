// Optional end-to-end test. Only a local, temporary bucket and dummy keys.
const assert = require("node:assert/strict");
const { promisify } = require("node:util");
const { execFile } = require("node:child_process");
const { Miniflare, convertV4MiniflareOptions } = require("miniflare");

async function main() {
  const mf = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, cf: false, modules: true,
    compatibilityDate: "2026-12-01",
    r2Buckets: { REVIEWS: { id: "reviews", s3Credentials: {
      accessKeyId: "local-only", secretAccessKey: "fixture-only",
    } } },
    script: `export default {
      async fetch(_request, env) {
        const { objects } = await env.REVIEWS.list({ prefix: "runs/" });
        const results = await Promise.all(objects.map(async ({ key }) => {
          const object = await env.REVIEWS.get(key);
          return { key, text: await object.text() };
        }));
        return Response.json(results);
      }
    }`,
  }));
  try {
    const { port } = await mf.ready;
    assert.ok(Number(port) > 0);
    const { stdout } = await promisify(execFile)("cargo", [
      "test", "--locked", "--test", "handoff", "--", "--ignored", "--nocapture",
    ], { cwd: __dirname, env: { ...process.env, HOURGLASS_TEST_R2_PORT: port } });
    process.stdout.write(stdout);
    const response = await mf.dispatchFetch("http://localhost/");
    assert.equal(response.status, 200);
    const objects = await response.json();
    const first = "Review: keep the opening.\n";
    assert.deepEqual(objects.map(o => o.text).sort(), [first, first + "Review: add an example.\n"]);
    assert.equal(new Set(objects.map(o => o.key.split("/")[1])).size, 1);
    console.log("Worker read both checkpoint versions from one run through its local R2 binding.");
  } finally {
    await mf.dispose();
  }
}

main().catch(error => {
  console.error(error.stdout || "", error.message);
  process.exitCode = 1;
});
