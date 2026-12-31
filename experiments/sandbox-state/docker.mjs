// Opt-in integration. Each attempt starts an independent MCP server and an
// empty Docker sandbox. Only synthetic data and a local Unix socket are used.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import recipe from "./review.json" with { type: "json" };
import { openLocal } from "./local.mjs";
import { channelFor } from "./policy.mjs";
import { startEmulator } from "./emulator.mjs";

const host = process.env.DOCKER_HOST || "unix:///var/run/docker.sock";
assert.ok(host.startsWith("unix:///"), "requires local Docker");
const env = { PATH: process.env.PATH, DOCKER_HOST: host };
const docker = (...args) => execFileSync("docker", args, { env, encoding: "utf8" }).trim();
const image = docker("image", "inspect", "--format", "{{.Id}}", "alpine:3.20");
const draft = "Score: generally available intelligence.\n";
const initial = "Review: keep the opening.\n";
const revision = "Review: add an example.\n";
const scope = { tenant: "publisher", volume: "score" };

async function withGuest(work) {
  const home = mkdtempSync(join(tmpdir(), "hourglass-client-"));
  writeFileSync(join(home, "hourglass.toml"), '[telemetry]\nledger_path = ":memory:"\n');
  const child = spawn("hourglass", ["--no-keychain", "mcp"], {
    cwd: home, env: { ...env, HOME: home }, stdio: ["pipe", "pipe", "inherit"],
  });
  const closed = once(child, "close");
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  let serial = 0, handle;
  async function rpc(method, params) {
    const id = ++serial;
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params, id }) + "\n");
    const line = await lines.next();
    assert.ok(!line.done, "Hourglass stopped during " + method);
    const reply = JSON.parse(line.value);
    assert.equal(reply.id, id);
    assert.ok(!reply.error, method + " failed");
    return reply.result;
  }
  async function call(name, args = {}) {
    const result = await rpc("tools/call", { name, arguments: args });
    assert.ok(!result.isError, name + " failed");
    return JSON.parse(result.content[0].text).data;
  }
  try {
    await rpc("initialize", { protocolVersion: "2025-03-26", capabilities: {},
      clientInfo: { name: "volume-test", version: "1" } });
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    handle = await call("create_sandbox", { mode: "command", image, egress: "none",
      strategy: { type: "explicit", provider: "docker" } });
    const id = handle.sandbox_id;
    const subject = handle.provider_instance_id;
    assert.equal(handle.provider_id, "docker");
    assert.equal(docker("inspect", "--format", "{{.HostConfig.NetworkMode}}", subject), "none");
    assert.equal(docker("inspect", "--format", "{{len .Mounts}}", subject), "0");
    const exec = async script => {
      const out = await call("exec_sandbox", { id, argv: ["sh", "-ec", script] });
      assert.equal(out.exit_code, 0, "guest command failed");
    };
    await exec('test ! -e review.md && test -z "$CHECK_TOKEN$AWS_SECRET_ACCESS_KEY"');
    const answer = await work({
      subject, exec,
      async write(file, text) {
        await call("write_sandbox_file", { id, path: "/workspace/" + file,
          contents_b64: Buffer.from(text).toString("base64") });
      },
      async read(file) {
        const data = await call("read_sandbox_file", { id, path: "/workspace/" + file });
        return Buffer.from(data.contents_b64, "base64").toString("utf8");
      },
    });
    assert.deepEqual(readdirSync(home), ["hourglass.toml"], "client must not cache volume or ledger");
    return answer;
  } finally {
    try {
      if (handle) {
        const result = await call("destroy_sandbox", { id: handle.sandbox_id });
        assert.equal(result.destroyed, true);
      }
    } finally {
      child.stdin.end();
      try { await closed; } finally { rmSync(home, { recursive: true, force: true }); }
    }
  }
}

async function seedDraft(broker, placement) {
  const editor = { ...scope, issuer: "owner", subject: "editor", audience: "review-broker",
    run: "edit", attempt: crypto.randomUUID(), egress: "none" };
  const rights = { read: [], publish: ["draft.md"], operations: [] };
  assert.equal(await broker.grant(editor, { ...rights, egress: "none" }, {
    ...rights, placement, issuer: editor.issuer, subject: editor.subject, until: Date.now() + 60_000,
  }), true);
  const result = await channelFor(broker, editor)({ op: "publish", file: "draft.md", base: 0, request: "seed", text: draft });
  assert.equal(result.revision, 1);
  await broker.revoke(editor.run, editor.attempt);
}

async function handoff(placement) {
  const root = mkdtempSync(join(tmpdir(), "hourglass-owner-"));
  const token = crypto.randomUUID();
  let prior;
  try {
    for (const base of [0, 1]) {
      const server = placement === "local"
        ? openLocal({ root, ...scope, placement, credential: async () => token,
            check: async key => key === token })
        : await startEmulator(root, async req => new Response(null, {
            status: req.headers.get("authorization") === "Bearer " + token ? 204 : 403,
          }));
      const { broker } = server;
      try {
        if (base === 0) {
          await seedDraft(broker, placement);
          if (placement === "remote") await server.secrets.create(token);
        }
        prior = await withGuest(async guest => {
          const who = { ...scope, issuer: "docker", subject: guest.subject, audience: "review-broker",
            run: "run-" + base, attempt: crypto.randomUUID(), egress: "none" };
          if (prior) {
            assert.notEqual(prior.subject, who.subject);
            assert.equal((await channelFor(broker, prior)({ op: "read", file: "review.md" })).error, "denied");
          }
          assert.equal(await broker.grant(who, recipe, {
            placement, issuer: "docker", subject: guest.subject, until: Date.now() + 60_000,
            read: ["review.md", "draft.md"], publish: ["review.md"], operations: ["review.check"],
            inputs: { "draft.md": 1 },
          }), true);
          try {
            const send = channelFor(broker, who);
            const source = await send({ op: "read", file: "draft.md" });
            assert.equal(source.text, draft);
            await guest.write("draft.md", source.text);
            await guest.exec("grep -q 'generally available' draft.md");
            if (base === 0) {
              await guest.exec("echo 'Review: keep the opening.' >review.md && echo edit >draft.md");
              const rejected = await send({ op: "publish", file: "draft.md",
                base: 1, request: "edit", text: await guest.read("draft.md") });
              assert.equal(rejected.error, "denied");
            } else {
              const saved = await send({ op: "read", file: "review.md" });
              assert.equal(saved.text, initial);
              await guest.write("review.md", saved.text);
              await guest.exec("echo 'Review: add an example.' >>review.md");
            }
            const text = await guest.read("review.md");
            assert.equal(text, base === 0 ? initial : initial + revision);
            const result = await send({ op: "publish", file: "review.md", base, request: "publish", text });
            assert.equal(result.revision, base + 1);
            const check = await send({ op: "review.check", revision: result.revision });
            assert.equal(check.checked, base + 1);
            return who;
          } finally {
            await broker.revoke(who.run, who.attempt);
          }
        });
      } finally {
        await server.close();
      }
    }
    console.log(placement + " | two empty guests, two broker starts, two verified revisions, both guests destroyed");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

await handoff("local");
await handoff("remote");
