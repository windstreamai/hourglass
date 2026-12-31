import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import recipe from "./review.json" with { type: "json" };
import { MAX_BYTES } from "./broker.mjs";
import { startEmulator } from "./emulator.mjs";
import { openLocal } from "./local.mjs";
import { channelFor } from "./policy.mjs";

const denied = { error: "denied" };
const unavailable = { error: "unavailable" };
const conflict = { error: "conflict" };
const first = "Review: keep the opening.\n";
const second = "Review: add an example.\n";
const read = { op: "read", file: "review.md" };
const check = { op: "review.check", revision: 1 };
const save = (text, base = 0, request = "first") =>
  ({ op: "publish", file: "review.md", base, request, text });
const peer = {
  tenant: "publisher", volume: "score", issuer: "host", subject: "writer",
  audience: "review-broker", run: "one", attempt: "a", egress: "none",
};

// Defined separately from the portable recipe. Never derive authority from it.
function owner(placement) {
  return {
    issuer: "host", subject: "writer", placement, until: Date.now() + 120_000,
    read: ["draft.md", "review.md"], publish: ["review.md"], operations: ["review.check"],
  };
}

async function setup(t, placement) {
  const root = mkdtempSync(join(tmpdir(), "hourglass-contract-"));
  let instance, secretId, active;
  let current = randomUUID();
  const calls = [];
  const tool = {
    status: 204,
    async send(key, text) {
      calls.push({ authorized: key === current, text });
      return key === current && tool.status === 204;
    },
  };
  const local = {
    root, ...peer, placement, credential: async () => active,
    check: (key, text) => tool.send(key, text),
  };
  const service = async request => {
    if (request.url !== "https://checker.invalid/review" || request.method !== "POST") {
      calls.push({ unexpected: true });
      return new Response(null, { status: 403 });
    }
    const key = request.headers.get("authorization")?.replace(/^Bearer /, "");
    const ok = await tool.send(key, await request.text());
    if (ok) return new Response(null, { status: 204 });
    // Simulate a bad upstream that reflects the credential and asks for a redirect.
    return new Response(current, { status: tool.status === 307 ? 307 : 403,
      headers: { location: "https://checker.invalid/elsewhere" } });
  };
  async function restart() {
    await instance?.close();
    instance = placement === "local" ? openLocal(local) : await startEmulator(root, service);
  }
  t.after(async () => {
    try { await instance?.close(); } finally { rmSync(root, { recursive: true, force: true }); }
  });
  await restart();
  return {
    root, calls, tool, local, restart,
    get broker() { return instance.broker; },
    get bucket() { return instance.bucket; },
    async rotate() {
      current = randomUUID();
      if (placement === "local") active = current;
      else if (!secretId) secretId = await instance.secrets.create(current);
      else await instance.secrets.update(current, secretId);
      return current;
    },
    grant(who = peer, needs = recipe, policy = owner(placement)) {
      return instance.broker.grant(who, needs, policy);
    },
    async send(message, who = peer) {
      // Round-trip the guest-visible wire result, including Miniflare RPC proxies.
      return JSON.parse(JSON.stringify(await channelFor(instance.broker, who)(message)));
    },
  };
}

for (const placement of ["local", "remote"]) {
  test(placement + " | replace compute and restart the broker without inheriting authority", async t => {
    const f = await setup(t, placement);
    const reviewer = { ...peer, run: "two", attempt: "b", subject: "replacement" };
    const writer = { ...peer, attempt: "source" };
    const draft = { egress: "none", read: [], publish: ["draft.md"], operations: [] };
    assert.equal(await f.grant(writer, draft, { ...owner(placement), publish: ["draft.md"] }), true);
    const input = { ...save("Score launch draft"), file: "draft.md" };
    assert.equal((await f.send(input, writer)).revision, 1);
    const pinned = { ...owner(placement), inputs: { "draft.md": 1 } };
    assert.equal(await f.grant(peer, recipe, { ...pinned, inputs: { "draft.md": 2 } }), false);
    assert.equal(await f.grant(peer, recipe, pinned), true);
    assert.equal((await f.send({ ...input, base: 1, request: "edit", text: "different" }, writer)).revision, 2);
    assert.equal((await f.send({ op: "read", file: "draft.md" })).text, input.text);
    assert.deepEqual(await f.send(input), denied);
    const saved = await f.send(save(first));
    assert.deepEqual(saved, { file: "review.md", revision: 1, bytes: Buffer.byteLength(first),
      sha256: createHash("sha256").update(first).digest("hex") });
    await f.restart();
    assert.deepEqual(await f.send(save(first)), saved);
    assert.deepEqual(await f.send(save(second)), conflict);
    await f.broker.revoke(peer.run, peer.attempt);
    await f.restart();
    assert.deepEqual(await f.send(read), denied);
    assert.equal(await f.grant(), false);
    assert.deepEqual(await f.send(read, reviewer), denied);
    assert.equal(await f.grant(reviewer, recipe, { ...owner(placement), subject: reviewer.subject }), true);
    assert.deepEqual(await f.send(read, reviewer), { ...saved, text: first });
    assert.equal((await f.send(save(second, 1), reviewer)).revision, 2);
    assert.deepEqual(await f.send(save(first, 1, "late")), denied);
  });

  test(placement + " | no authority from a recipe, path, identity claim or weaker placement", async t => {
    const f = await setup(t, placement);
    assert.deepEqual(await f.send(read), denied);
    for (const change of [
      { endpoint: "https://other.invalid" }, { secret: "owner/key" }, { volume: "other" },
      { payer: "other" }, { publish: ["draft.md"] }, { operations: ["secret.read"] },
      { egress: "full" }, { read: ["../other"] },
    ]) assert.equal(await f.grant(peer, { ...recipe, ...change }), false);
    assert.equal(await f.grant({ ...peer, egress: "full" }), false);
    assert.equal(await f.grant(peer, recipe, { ...owner(placement), until: Date.now() - 1 }), false);
    assert.equal(await f.grant(peer, recipe, owner(placement === "local" ? "remote" : "local")), false);
    assert.equal(await f.grant(), true);
    for (const key of Object.keys(peer)) {
      assert.deepEqual(await f.send(save(first), { ...peer, [key]: "other" }), denied, key);
    }
    for (const message of [
      { ...read, subject: peer.subject }, { ...read, file: "../review.md" },
      { ...save(first), file: "/tmp/secret" }, { ...check, url: "https://other.invalid" },
      { ...check, headers: {} }, { op: "promote" }, { op: "grant" }, { op: "list" },
    ]) assert.deepEqual(await f.send(message), denied);
    assert.deepEqual(await f.send(save("é".repeat(MAX_BYTES))), { error: "invalid" });
    assert.deepEqual(await f.send(read), { error: "missing" });
    assert.equal(f.calls.length, 0);
  });

  test(placement + " | accepted text stays byte-exact across the transport", async t => {
    const f = await setup(t, placement);
    assert.equal(await f.grant(), true);
    assert.deepEqual(await f.send(save("\ud800")), { error: "invalid" });
    for (const [base, text] of ["", "\ufeff✓", "é".repeat(MAX_BYTES / 2)].entries()) {
      const saved = await f.send(save(text, base, "version-" + base));
      assert.equal(saved.bytes, Buffer.byteLength(text));
      assert.equal((await f.send(read)).text, text);
    }
  });

  test(placement + " | racing publications cannot overwrite a newer revision", async t => {
    const f = await setup(t, placement);
    const other = { ...peer, attempt: "b" };
    assert.equal(await f.grant(), true);
    assert.equal(await f.grant(other), true);
    const race = await Promise.all([f.send(save(first)), f.send(save(second), other)]);
    assert.equal(race.filter(r => r.revision === 1).length, 1);
    assert.equal(race.filter(r => r.error === "conflict").length, 1);
    const expected = race[0].revision === 1 ? first : second;
    assert.equal((await f.send(read)).text, expected);
    const retries = await Promise.all([f.send(save("next", 1, "retry")), f.send(save("next", 1, "retry"))]);
    assert.equal(retries[0].revision, 2);
    assert.deepEqual(retries[0], retries[1]);
    assert.deepEqual(await f.send(save("stale", 1, "third")), conflict);
  });

  test(placement + " | saving work does not publish it as shared memory", async t => {
    const f = await setup(t, placement);
    assert.equal(await f.grant(), true);
    const recall = { op: "memory.read" };
    assert.equal((await f.send(save(first))).revision, 1);
    assert.deepEqual(await f.send(recall), denied);
    assert.equal(await f.broker.promote("review.md", 2), null);
    const pin = await f.broker.promote("review.md", 1);
    const reader = { ...peer, run: "next", attempt: "reader" };
    const needs = { egress: "none", read: [], publish: [], operations: ["memory.read"] };
    const policy = { ...owner(placement), operations: ["memory.read"], pin };
    assert.equal(await f.grant(reader, needs, policy), true);
    assert.equal((await f.send(save(second, 1, "edit"))).revision, 2);
    await f.broker.revoke(peer.run, peer.attempt);
    await f.restart();
    assert.equal((await f.send(recall, reader)).text, first);
    assert.deepEqual(await f.send(read, reader), denied);
    assert.deepEqual(await f.send(save("edit", 2), reader), denied);
    await f.broker.withdraw(pin);
    assert.deepEqual(await f.send(recall, reader), denied);
  });

  test(placement + " | a delegated check uses the same pinned revision as a read", async t => {
    const f = await setup(t, placement);
    assert.equal(await f.grant(), true);
    assert.equal((await f.send(save(first))).revision, 1);
    const reader = { ...peer, attempt: "checker" };
    const needs = { ...recipe, read: ["review.md"], publish: [] };
    const policy = { ...owner(placement), publish: [], inputs: { "review.md": 1 } };
    assert.equal(await f.grant(reader, needs, policy), true);
    assert.equal((await f.send(save(second, 1, "edit"))).revision, 2);
    await f.rotate();
    assert.equal((await f.send(read, reader)).text, first);
    assert.deepEqual(await f.send({ ...check, revision: 2 }, reader), conflict);
    assert.deepEqual(f.calls, []);
    assert.deepEqual(await f.send(check, reader), { checked: 1 });
    assert.deepEqual(f.calls, [{ authorized: true, text: first }]);
  });

  test(placement + " | the checker sees the rotated credential, the guest sees only status", async t => {
    const f = await setup(t, placement);
    assert.equal(await f.grant(), true);
    await f.send(save(first));
    assert.deepEqual(await f.send(check), unavailable);
    assert.equal(f.calls.length, 0);
    const old = await f.rotate();
    assert.deepEqual(await f.send(check), { checked: 1 });
    const fresh = await f.rotate();
    assert.deepEqual(await f.send(check), { checked: 1 });
    f.tool.status = 307;
    assert.deepEqual(await f.send(check), unavailable);
    assert.deepEqual(await f.send({ ...check, revision: 2 }), conflict);
    await f.broker.revoke(peer.run, peer.attempt);
    assert.deepEqual(await f.send(check), denied);
    assert.deepEqual(f.calls, Array(3).fill({ authorized: true, text: first }));
    // The local fake resolver has no cache. Miniflare's Secrets Store owns its
    // separate backing files, so inspect only the published bytes there.
    const contents = placement === "local"
      ? [readFileSync(join(f.root, "index.sqlite")), ...readdirSync(join(f.root, "objects"))
          .map(path => readFileSync(join(f.root, "objects", path)))]
      : await Promise.all((await f.bucket.list()).objects.map(async o => (await f.bucket.get(o.key)).text()));
    for (const value of contents) {
      assert.equal(value.includes(old), false);
      assert.equal(value.includes(fresh), false);
    }
  });

  test(placement + " | revocation withholds a check already in flight", { timeout: 10_000 }, async t => {
    const f = await setup(t, placement);
    assert.equal(await f.grant(), true);
    await f.rotate();
    await f.send(save(first));
    const started = Promise.withResolvers();
    const finish = Promise.withResolvers();
    f.tool.send = () => { started.resolve(); return finish.promise; };
    const result = f.send(check);
    await started.promise;
    try { await f.broker.revoke(peer.run, peer.attempt); } finally { finish.resolve(true); }
    assert.deepEqual(await result, denied);
  });

  test(placement + " | tampered content is withheld even at the expected length", async t => {
    const f = await setup(t, placement);
    assert.equal(await f.grant(), true);
    assert.equal((await f.send(save("abc"))).revision, 1);
    if (placement === "local") {
      const dir = join(f.root, "objects");
      writeFileSync(join(dir, readdirSync(dir)[0]), "xyz");
    } else {
      const key = (await f.bucket.list()).objects[0].key;
      await f.bucket.put(key, "xyz");
    }
    assert.deepEqual(await f.send(read), { error: "integrity" });
  });
}

test("a missing remote object cannot recover from stale bytes or fall back to local files", async t => {
  const f = await setup(t, "remote");
  assert.equal(await f.grant(), true);
  assert.equal((await f.send(save(first))).revision, 1);
  assert.equal((await f.send(read)).text, first);
  await f.bucket.delete((await f.bucket.list()).objects[0].key);
  assert.deepEqual(await f.send(read), { error: "integrity" });
  await f.restart();
  assert.deepEqual(await f.send(read), { error: "integrity" });
});

test("a remote-only request fails before creating a local directory", t => {
  const dir = mkdtempSync(join(tmpdir(), "hourglass-policy-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const root = join(dir, "cache");
  assert.throws(() => openLocal({ root, placement: "remote" }), /forbidden/);
  assert.equal(existsSync(root), false);
});

test("the same ledger cannot reopen for a different tenant or volume", async t => {
  const f = await setup(t, "local");
  assert.throws(() => openLocal({ ...f.local, tenant: "other" }), /denied/);
  assert.throws(() => openLocal({ ...f.local, volume: "other" }), /denied/);
});

test("expiry during a successful object write leaves no visible version", async t => {
  const f = await setup(t, "local");
  const policy = owner("local");
  assert.equal(await f.grant(peer, recipe, policy), true);
  const put = f.broker.objects.put;
  f.broker.objects.put = async (...args) => {
    await put(...args);
    t.mock.method(Date, "now", () => policy.until);
  };
  assert.deepEqual(await f.send(save(first)), denied);
  assert.equal(readdirSync(join(f.root, "objects")).length, 1);
  assert.deepEqual(await f.send(read), denied);
  const replacement = { ...peer, attempt: "next" };
  assert.equal(await f.grant(replacement), true);
  assert.deepEqual(await f.send(read, replacement), { error: "missing" });
});

test("a revoked memory pin cannot release an in-flight read", async t => {
  const f = await setup(t, "local");
  assert.equal(await f.grant(), true);
  await f.send(save(first));
  const pin = f.broker.promote("review.md", 1);
  const other = { ...peer, run: "other" };
  const recall = { egress: "none", read: [], publish: [], operations: ["memory.read"] };
  assert.equal(await f.grant(other, recall, { ...owner("local"), operations: ["memory.read"], pin }), true);
  const get = f.broker.objects.get;
  f.broker.objects.get = async (...args) => {
    const data = await get(...args);
    f.broker.withdraw(pin);
    return data;
  };
  assert.deepEqual(await f.send({ op: "memory.read" }, other), denied);
});
