import assert from "node:assert/strict";
import { Readable } from "node:stream";
import test from "node:test";
import {
  createModalBridgeDriver,
  createModalBridgeHttpServer,
  createModalBridgeRequestListener,
} from "../src/modal-driver.mjs";

const TEST_BRIDGE_KEY = "hg_modal_bridge_key_test_12345";
const CANARY_MODAL_SECRET = "as-modal-secret-canary-99999";

function createFakeModalClient({ pollSequence = [null, 137], throwOnCreate = false } = {}) {
  const files = new Map();
  let pollIdx = 0;

  return {
    apps: {
      async fromName(name) {
        return { appId: `ap_${name}` };
      },
    },
    images: {
      fromRegistry(tag) {
        return { tag };
      },
    },
    sandboxes: {
      async create(_app, _img, opts) {
        if (throwOnCreate) {
          throw new Error(`Modal gRPC failure token=${CANARY_MODAL_SECRET}`);
        }
        assert.equal(opts.env?.[CANARY_MODAL_SECRET], undefined);
        return {
          sandboxId: "sb-modal-gvisor-01",
          async exec(argv) {
            const joined = argv.join(" ");
            if (joined.includes("base64 -d >")) {
              const b64 = joined.split("printf '%s' ")[1].split(" |")[0].replaceAll("'", "");
              const target = joined.split("> ")[1].trim().replaceAll("'", "");
              files.set(target, Buffer.from(b64, "base64"));
              return {
                stdout: { async readText() { return ""; } },
                stderr: { async readText() { return ""; } },
                async wait() { return 0; },
              };
            }
            if (joined.includes("test -f ")) {
              const target = joined.split("test -f ")[1].split(" &&")[0].trim().replaceAll("'", "");
              const buf = files.get(target);
              return {
                stdout: { async readText() { return buf ? buf.toString("base64") : ""; } },
                stderr: { async readText() { return ""; } },
                async wait() { return buf ? 0 : 1; },
              };
            }
            return {
              stdout: { async readText() { return "Linux 4.19.0-gvisor x86_64\n"; } },
              stderr: { async readText() { return ""; } },
              async wait() { return 0; },
            };
          },
          async terminate() {},
          async wait() {
            return new Promise(() => {});
          },
          async poll() {
            const val = pollSequence[Math.min(pollIdx, pollSequence.length - 1)];
            pollIdx += 1;
            return val;
          },
          detach() {},
        };
      },
    },
  };
}

function makeBridgeClient(driverOpts, windowsDriver) {
  const modalClient = createFakeModalClient(driverOpts);
  const driver = createModalBridgeDriver({
    modalClient,
    teardownPollAttempts: 4,
    teardownPollIntervalMs: 5,
  });
  // Verify http.Server factory also constructs cleanly.
  const server = createModalBridgeHttpServer({ driver, apiKey: TEST_BRIDGE_KEY });
  assert.ok(server);
  const listener = createModalBridgeRequestListener({ driver, windowsDriver, apiKey: TEST_BRIDGE_KEY });

  return async function callBridge(path, { method = "GET", headers = {}, body } = {}) {
    const rawChunks =
      body === undefined
        ? []
        : [Buffer.isBuffer(body) || body instanceof Uint8Array ? Buffer.from(body) : Buffer.from(String(body), "utf8")];
    const req = Readable.from(rawChunks);
    req.method = method;
    req.url = path;
    req.headers = Object.fromEntries(
      Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]),
    );

    let status = 200;
    let resHeaders = {};
    const outChunks = [];
    const res = {
      writeHead(code, hdrs = {}) {
        status = code;
        resHeaders = { ...hdrs };
      },
      write(chunk) {
        outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8"));
      },
      end(chunk) {
        if (chunk !== undefined) {
          outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8"));
        }
      },
    };

    await listener(req, res);
    const buf = Buffer.concat(outChunks);
    return {
      status,
      headers: resHeaders,
      async json() {
        return JSON.parse(buf.toString("utf8"));
      },
      async text() {
        return buf.toString("utf8");
      },
      async bytes() {
        return new Uint8Array(buf);
      },
    };
  };
}

test("sandbox creation converts requested vCPUs to Modal physical cores and forwards validated GPU specs", async (t) => {
  const modalClient = createFakeModalClient();
  const create = t.mock.method(modalClient.sandboxes, "create");
  const driver = createModalBridgeDriver({ modalClient });

  for (const [request, expectedCores, expectedGpu] of [
    [{}, 0.5, undefined],
    [{ vcpu: 1 }, 0.5, undefined],
    [{ vcpu: 0.5 }, 0.25, undefined],
    [{ mode: "worker", vcpu: 4, gpu: "h100:2" }, 2, "H100:2"],
    [{ vcpu: 2, gpu: "a100-80gb:1" }, 1, "A100-80GB"],
    [{ vcpu: 0 }, 0.5, undefined],
  ]) {
    await driver.createSandbox(request);
    const options = create.mock.calls.at(-1).arguments[2];
    assert.equal(options.cpu, expectedCores, JSON.stringify(request));
    assert.equal(options.gpu, expectedGpu, JSON.stringify(request));
  }

  await assert.rejects(
    () => driver.createSandbox({ vcpu: 2, gpu: "UNKNOWN-GPU:99" }),
    (err) => err.status === 400 && err.code === "capability_unsatisfied",
  );
});

test("Modal bridge enforces Bearer auth, /workspace confinement, SSE exec, and async gVisor null->137 teardown convergence", async () => {
  const callBridge = makeBridgeClient({ pollSequence: [null, null, 137] });

  const health = await callBridge("/health");
  assert.equal(health.status, 200);

  const unauth = await callBridge("/v1/sandbox", { method: "POST", body: "{}" });
  assert.equal(unauth.status, 401);

  const headers = {
    authorization: `Bearer ${TEST_BRIDGE_KEY}`,
    "content-type": "application/json",
  };

  const createdResp = await callBridge("/v1/sandbox", {
    method: "POST",
    headers,
    body: JSON.stringify({
      mode: "command",
      image: "alpine:3.20",
      env: { WORKLOAD_VAR: "ok" },
      enable_internet: false,
    }),
  });
  assert.equal(createdResp.status, 201);
  const created = await createdResp.json();
  assert.equal(created.id, "sb-modal-gvisor-01");

  // Reject path traversal outside /workspace (both raw `..` and encoded `%2e%2e`)
  for (const badPath of [
    `/v1/sandbox/${created.id}/file/../etc/passwd`,
    `/v1/sandbox/${created.id}/file/%2e%2e/etc/passwd`,
  ]) {
    const traversal = await callBridge(badPath, {
      method: "PUT",
      headers: { authorization: `Bearer ${TEST_BRIDGE_KEY}` },
      body: "bad",
    });
    assert.equal(traversal.status, 400);
  }

  // Binary file round-trip
  const binaryPayload = Uint8Array.from([0, 255, 104, 103]);
  const putResp = await callBridge(`/v1/sandbox/${created.id}/file/sub/data.bin`, {
    method: "PUT",
    headers: { authorization: `Bearer ${TEST_BRIDGE_KEY}` },
    body: binaryPayload,
  });
  assert.equal(putResp.status, 200);

  const getResp = await callBridge(`/v1/sandbox/${created.id}/file/sub/data.bin`, {
    headers: { authorization: `Bearer ${TEST_BRIDGE_KEY}` },
  });
  assert.equal(getResp.status, 200);
  assert.deepEqual(await getResp.bytes(), binaryPayload);

  // JSON exec + SSE exec
  const execResp = await callBridge(`/v1/sandbox/${created.id}/exec`, {
    method: "POST",
    headers,
    body: JSON.stringify({ argv: ["uname", "-srm"] }),
  });
  assert.equal(execResp.status, 200);
  const execJson = await execResp.json();
  assert.equal(
    Buffer.from(execJson.stdout_b64, "base64").toString("utf8"),
    "Linux 4.19.0-gvisor x86_64\n",
  );

  const sseResp = await callBridge(`/v1/sandbox/${created.id}/exec`, {
    method: "POST",
    headers: { ...headers, accept: "text/event-stream" },
    body: JSON.stringify({ argv: ["uname", "-srm"] }),
  });
  assert.equal(sseResp.status, 200);
  const sseText = await sseResp.text();
  assert.match(sseText, /event: stdout/);
  assert.match(sseText, /event: exit/);

  // Teardown converges across `null -> null -> 137`
  const delResp = await callBridge(`/v1/sandbox/${created.id}`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${TEST_BRIDGE_KEY}` },
  });
  assert.equal(delResp.status, 200);
});

test("Modal bridge fails closed when poll() never converges and scrubs upstream gRPC secrets", async () => {
  const callNonConverging = makeBridgeClient({ pollSequence: [null, null, null, null] });
  const headers = {
    authorization: `Bearer ${TEST_BRIDGE_KEY}`,
    "content-type": "application/json",
  };
  const createdResp = await callNonConverging("/v1/sandbox", {
    method: "POST",
    headers,
    body: JSON.stringify({ mode: "command", image: "alpine:3.20" }),
  });
  const { id } = await createdResp.json();

  const delResp = await callNonConverging(`/v1/sandbox/${id}`, {
    method: "DELETE",
    headers,
  });
  assert.equal(delResp.status, 502);
  assert.match(await delResp.text(), /teardown_unconfirmed/);

  const callThrowing = makeBridgeClient({ throwOnCreate: true });
  const resp = await callThrowing("/v1/sandbox", {
    method: "POST",
    headers,
    body: JSON.stringify({ mode: "command", image: "alpine:3.20" }),
  });
  assert.equal(resp.status, 502);
  const raw = await resp.text();
  assert.ok(!raw.includes(CANARY_MODAL_SECRET), "canary secret must never leak");
});

test("Modal bridge latches early exit duration continuously before delayed status or destroy", async () => {
  for (const useWait of [true, false]) {
    const createdMono = performance.now();
    const modalClient = {
      apps: { async fromName(name) { return { appId: `ap_${name}` }; } },
      images: { fromRegistry(tag) { return { tag }; } },
      sandboxes: {
        async create() {
          const sb = {
            sandboxId: useWait ? "sb-early-wait" : "sb-early-poll",
            async exec() {
              return {
                stdout: { async readText() { return ""; } },
                stderr: { async readText() { return ""; } },
                async wait() { return 0; },
              };
            },
            async terminate() {},
            async poll() {
              return performance.now() - createdMono >= 20 ? 0 : null;
            },
            detach() {},
          };
          if (useWait) {
            sb.wait = () => new Promise((r) => setTimeout(() => r(0), 20));
          }
          return sb;
        },
      },
    };
    const driver = createModalBridgeDriver({ modalClient });
    const created = await driver.createSandbox({ mode: "worker", gpu: "H100:2" });
    await new Promise((r) => setTimeout(r, 140));
    const st = await driver.getStatus(created.id);
    assert.equal(st.status, "stopped");
    assert.equal(st.exit_code, 0);
    assert.ok(
      st.active_duration_ms < 65,
      `expected early 20ms exit duration <65ms (useWait=${useWait}), got ${st.active_duration_ms}ms`,
    );
    const del = await driver.destroySandbox(created.id);
    assert.ok(
      del.active_duration_ms < 65,
      `expected destroy active_duration_ms <65ms (useWait=${useWait}), got ${del.active_duration_ms}ms`,
    );
  }
});

test("Modal bridge propagates frozen active_duration_ms when exec fails on an early-exited sandbox", async () => {
  const createdMono = performance.now();
  const modalClient = {
    apps: { async fromName(name) { return { appId: `ap_${name}` }; } },
    images: { fromRegistry(tag) { return { tag }; } },
    sandboxes: {
      async create() {
        return {
          sandboxId: "sb-early-exec-502",
          async exec() {
            throw new Error(`Modal sandbox exited early (${CANARY_MODAL_SECRET})`);
          },
          async terminate() {},
          async poll() {
            return performance.now() - createdMono >= 20 ? 1 : null;
          },
          wait: () => new Promise((r) => setTimeout(() => r(1), 20)),
          detach() {},
        };
      },
    },
  };
  const driver = createModalBridgeDriver({ modalClient });
  const listener = createModalBridgeRequestListener({ driver, apiKey: TEST_BRIDGE_KEY });
  const call = async (path, init = {}) => {
    const reqChunks = init.body ? [Buffer.from(init.body)] : [];
    const req = Object.assign(
      (async function* () {
        for (const c of reqChunks) yield c;
      })(),
      { method: init.method || "GET", url: path, headers: init.headers || {} },
    );
    let status = 200;
    const outChunks = [];
    const res = {
      writeHead(s) { status = s; },
      write(c) { outChunks.push(Buffer.from(c)); },
      end(c) { if (c) outChunks.push(Buffer.from(c)); },
    };
    await listener(req, res);
    return { status, text: async () => Buffer.concat(outChunks).toString("utf8") };
  };

  const headers = {
    authorization: `Bearer ${TEST_BRIDGE_KEY}`,
    "content-type": "application/json",
  };
  await call("/v1/sandbox", {
    method: "POST",
    headers,
    body: JSON.stringify({ mode: "command", gpu: "H100" }),
  });
  await new Promise((r) => setTimeout(r, 140));
  const execResp = await call("/v1/sandbox/sb-early-exec-502/exec", {
    method: "POST",
    headers,
    body: JSON.stringify({ argv: ["nvidia-smi"] }),
  });
  assert.equal(execResp.status, 502);
  const raw = await execResp.text();
  assert.ok(!raw.includes(CANARY_MODAL_SECRET), "canary secret must never leak");
  const parsed = JSON.parse(raw);
  assert.equal(parsed.sandbox_stopped, true);
  assert.ok(
    parsed.active_duration_ms < 65,
    `expected frozen active_duration_ms <65ms on stopped exec 502, got ${parsed.active_duration_ms}ms`,
  );
});

test("Modal bridge falls back to poll() exit watcher when sb.wait() rejects transiently", async () => {
  const createdMono = performance.now();
  const modalClient = {
    apps: { async fromName(name) { return { appId: `ap_${name}` }; } },
    images: { fromRegistry(tag) { return { tag }; } },
    sandboxes: {
      async create() {
        return {
          sandboxId: "sb-wait-reject-fallback",
          async exec() {
            return {
              stdout: { async readText() { return ""; } },
              stderr: { async readText() { return ""; } },
              async wait() { return 0; },
            };
          },
          async terminate() {},
          async poll() {
            return performance.now() - createdMono >= 20 ? 0 : null;
          },
          async wait() {
            throw new Error("transient gRPC stream reset");
          },
          detach() {},
        };
      },
    },
  };
  const driver = createModalBridgeDriver({ modalClient });
  const created = await driver.createSandbox({ mode: "worker", gpu: "H100" });
  await new Promise((r) => setTimeout(r, 160));
  const st = await driver.getStatus(created.id);
  assert.equal(st.status, "stopped");
  assert.ok(
    st.active_duration_ms < 65,
    `expected poll() fallback to latch 20ms exit (<65ms) after wait() rejection, got ${st.active_duration_ms}ms`,
  );
});

test("Modal bridge rearms poll() exit watcher when destroySandbox fails before confirmation", async () => {
  let createdMono = 0;
  let terminateAttempt = 0;
  let detached = false;
  const modalClient = {
    apps: { async fromName(name) { return { appId: `ap_${name}` }; } },
    images: { fromRegistry(tag) { return { tag }; } },
    sandboxes: {
      async create() {
        createdMono = performance.now();
        return {
          sandboxId: "sb-failed-teardown-rearm",
          async exec() {
            return {
              stdout: { async readText() { return ""; } },
              stderr: { async readText() { return ""; } },
              async wait() { return 0; },
            };
          },
          async terminate() {
            terminateAttempt += 1;
            if (terminateAttempt === 1) {
              throw new Error("transient terminate RPC error");
            }
          },
          async poll() {
            return performance.now() - createdMono >= 45 ? 137 : null;
          },
          detach() {
            detached = true;
          },
        };
      },
    },
  };
  const driver = createModalBridgeDriver({
    modalClient,
    teardownPollAttempts: 2,
    teardownPollIntervalMs: 5,
  });
  const created = await driver.createSandbox({ mode: "worker", gpu: "H100" });

  // 1st teardown fails in terminate(); 2nd teardown fails confirmation (<45ms). Neither may detach
  // or permanently disable background exit latching!
  await assert.rejects(() => driver.destroySandbox(created.id));
  await assert.rejects(() => driver.destroySandbox(created.id), {
    status: 502,
    code: "teardown_unconfirmed",
  });
  assert.equal(detached, false, "unconfirmed teardown must not detach live sandbox streams");

  // Sandbox exits at ~45ms; wait 180ms before checking status & retrying destroy.
  await new Promise((r) => setTimeout(r, 180));
  const st = await driver.getStatus(created.id);
  assert.equal(st.status, "stopped");
  assert.ok(
    st.active_duration_ms < 90,
    `expected rearmed poll() watcher to latch ~45ms stop (<90ms), got ${st.active_duration_ms}ms`,
  );
  const destroyed = await driver.destroySandbox(created.id);
  assert.equal(destroyed.destroyed, true);
  assert.equal(detached, true);
  assert.ok(destroyed.active_duration_ms < 90);
});

test("Modal bridge getStatus never regresses stopped->running when an older in-flight poll() resolves null", async () => {
  let resolveWait;
  let resolveSlowPoll;
  let pollCalls = 0;
  const modalClient = {
    apps: { async fromName(name) { return { appId: `ap_${name}` }; } },
    images: { fromRegistry(tag) { return { tag }; } },
    sandboxes: {
      async create() {
        return {
          sandboxId: "sb-stale-poll-race",
          async exec() {
            return {
              stdout: { async readText() { return ""; } },
              stderr: { async readText() { return ""; } },
              async wait() { return 0; },
            };
          },
          async terminate() {},
          async poll() {
            pollCalls += 1;
            if (pollCalls === 1) {
              return new Promise((r) => {
                resolveSlowPoll = r;
              });
            }
            return 0;
          },
          async wait() {
            return new Promise((r) => {
              resolveWait = r;
            });
          },
          detach() {},
        };
      },
    },
  };
  const driver = createModalBridgeDriver({ modalClient });
  const created = await driver.createSandbox({ mode: "worker", gpu: "H100" });

  // Start status #1 whose `sb.poll()` hangs before sandbox exit.
  const staleStatusPromise = driver.getStatus(created.id);
  await new Promise((r) => setTimeout(r, 10));

  // Sandbox exits (`sb.wait()` resolves `0`), and status #2 sees `stopped`.
  resolveWait(0);
  await new Promise((r) => setTimeout(r, 10));
  const freshStatus = await driver.getStatus(created.id);
  assert.equal(freshStatus.status, "stopped");
  assert.equal(freshStatus.exit_code, 0);

  // Now the older in-flight `sb.poll()` resolves `null`; status #1 must STILL report `stopped`!
  resolveSlowPoll(null);
  const staleStatus = await staleStatusPromise;
  assert.equal(staleStatus.status, "stopped");
  assert.equal(staleStatus.exit_code, 0);
});

test("modal-node bridge distinguishes mid-exec sandbox termination from already-stopped exec", async () => {
  let resolveSandboxWait;
  let sandboxExitCode = null;
  const modalClient = {
    apps: { async fromName() { return { appId: "ap_exec_stop" }; } },
    images: { fromRegistry(t) { return { t }; } },
    sandboxes: {
      async create() {
        return {
          sandboxId: "sb-modal-mid-exec-stop",
          async exec() {
            if (sandboxExitCode !== null) {
              throw new Error("sandbox already terminated");
            }
            return {
              stdout: { async readText() { return ""; } },
              stderr: { async readText() { return ""; } },
              async wait() {
                await new Promise((r) => setTimeout(r, 75));
                sandboxExitCode = 137;
                resolveSandboxWait?.(137);
                throw new Error("sandbox terminated during exec");
              },
            };
          },
          async terminate() {},
          async poll() { return sandboxExitCode; },
          async wait() {
            return new Promise((r) => {
              resolveSandboxWait = r;
            });
          },
          detach() {},
        };
      },
    },
  };
  const driver = createModalBridgeDriver({ modalClient });
  const server = createModalBridgeHttpServer({ driver, apiKey: TEST_BRIDGE_KEY });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const createRes = await fetch(`${base}/v1/sandbox`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TEST_BRIDGE_KEY}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ mode: "command", gpu: "H100" }),
    });
    const created = await createRes.json();

    // 1. Mid-exec termination (~75ms): reports `sandbox_stopped: true` AND `exec_ms >= 60`!
    const midStopRes = await fetch(`${base}/v1/sandbox/${created.id}/exec`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TEST_BRIDGE_KEY}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ argv: ["sleep", "10"] }),
    });
    assert.equal(midStopRes.status, 502);
    const midStopBody = await midStopRes.json();
    assert.equal(midStopBody.sandbox_stopped, true);
    assert.ok(midStopBody.exec_ms >= 60, `expected exec_ms >= 60, got ${midStopBody.exec_ms}`);
    assert.ok(midStopBody.active_duration_ms >= midStopBody.exec_ms);

    // 2. Subsequent exec on the already-stopped sandbox reports `exec_ms: 0`!
    const postStopRes = await fetch(`${base}/v1/sandbox/${created.id}/exec`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TEST_BRIDGE_KEY}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ argv: ["echo", "dead"] }),
    });
    assert.equal(postStopRes.status, 502);
    const postStopBody = await postStopRes.json();
    assert.equal(postStopBody.sandbox_stopped, true);
    assert.equal(postStopBody.exec_ms, 0);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

function windowsFixture({ failDirectory = false, pollCode = 137, failTerminateAttempts = 0 } = {}) {
  const files = new Map();
  const observed = { directories: [], terminated: 0, creates: 0 };
  const modalClient = {
    apps: { async fromName(name) { return name; } },
    images: { async fromName(name) { return { name }; } },
    sandboxes: {
      async create(app, image, opts) {
        observed.creates++;
        Object.assign(observed, { app, image, opts });
        return {
          sandboxId: "sb-win",
          filesystem: {
            async makeDirectory(path) {
              if (failDirectory) throw new Error(CANARY_MODAL_SECRET);
              observed.directories.push(path);
            },
            async writeBytes(bytes, path) { files.set(path, Buffer.from(bytes)); },
            async readBytes(path) { return files.get(path); },
          },
          async exec(argv, options) {
            Object.assign(observed, { argv, options });
            return {
              stdin: {
                async writeBytes(bytes) { observed.stdin = Buffer.from(bytes); },
                async close() { observed.eof = (observed.eof ?? 0) + 1; },
              },
              stdout: { async readBytes() { return Buffer.from([0, 255]); } },
              stderr: { async readBytes() { return Buffer.alloc(0); } },
              async wait() { return 0; },
            };
          },
          async terminate() {
            observed.terminated++;
            if (observed.terminated <= failTerminateAttempts) throw new Error(CANARY_MODAL_SECRET);
          },
          async poll() { return observed.terminated ? pollCode : null; },
        };
      },
    },
  };
  const driver = createModalBridgeDriver({
    modalClient, windows: true, teardownPollAttempts: 2, teardownPollIntervalMs: 1,
    failedInitCleanupAttempts: 3, failedInitCleanupIntervalMs: 5,
  });
  const call = makeBridgeClient({}, driver);
  const windows = (suffix, method = "GET", body) => call("/v1/windows/sandbox" + suffix, {
    method, headers: { authorization: "Bearer " + TEST_BRIDGE_KEY },
    body: Buffer.isBuffer(body) ? body : JSON.stringify(body),
  });
  return { observed, call, windows };
}

test("Windows uses the named image, native commands, binary filesystem and a distinct API", async () => {
  const { OutboundPolicy, OutboundRoute } = await import("modal");
  const { observed, call, windows } = windowsFixture();
  const spec = { mode: "command", enable_internet: false, vcpu: 1, memory_mb: 512, ttl_seconds: 100 };
  const auth = { authorization: "Bearer " + TEST_BRIDGE_KEY };
  const disabled = await makeBridgeClient({})("/v1/windows/sandbox", { headers: auth, method: "POST", body: JSON.stringify(spec) });
  assert.equal(disabled.status, 404);
  assert.equal((await call("/v1/windows/sandbox", { method: "POST" })).status, 401);
  assert.equal((await windows("", "POST", spec)).status, 201);
  assert.equal(observed.image.name, "modal/base/windows-server:latest");
  assert.deepEqual(observed.opts, {
    cpu: 1, memoryMiB: 2048, timeoutMs: 100000, env: {},
    outboundPolicy: new OutboundPolicy({ routes: [OutboundRoute.any().block()] }),
  });
  assert.equal((await call("/v1/sandbox/sb-win", { headers: auth })).status, 404);
  const file = "/sb-win/file/folder/hello%20world.bin";
  const bytes = Buffer.from([0, 128, 255, 21]);
  assert.equal((await windows(file, "PUT", bytes)).status, 200);
  assert.deepEqual(Buffer.from(await (await windows(file)).bytes()), bytes);
  assert.deepEqual(observed.directories, ["/workspace", "/workspace/folder"]);
  const argv = ["powershell.exe", "-Command", "Write-Output 'a;b'"];
  const exec = await windows("/sb-win/exec", "POST", { argv, cwd: "/workspace/folder", timeout_ms: 1200 });
  assert.equal((await exec.json()).stdout_b64, "AP8=");
  assert.deepEqual(observed.argv, argv);
  assert.equal(observed.options.workdir, "/workspace/folder");
  assert.equal(observed.options.mode, "binary");
  assert.equal(observed.options.timeoutMs, 1200);
  assert.equal((await windows("/sb-win/exec", "POST", { argv, stdin_b64: "AP8=" })).status, 200);
  assert.deepEqual(observed.stdin, Buffer.from([0, 255]));
  assert.equal(observed.eof, 1);
  assert.equal((await windows("/sb-win/exec", "POST", { argv, stdin_b64: "" })).status, 200);
  assert.equal(observed.eof, 2);
  assert.equal((await windows("/sb-win/exec", "POST", { argv, stdin_b64: "!!" })).status, 400);
  assert.equal((await (await windows("/sb-win")).json()).status, "running");
  assert.equal((await windows("/sb-win/drain", "POST")).status, 400);
  assert.equal((await (await windows("/sb-win", "DELETE")).json()).destroyed, true);
  assert.equal((await windows("/sb-win")).status, 404);
  assert.equal(observed.terminated, 1);
});

test("Windows rejects unsupported modes, images, unsafe paths and unconfirmed deletion", async () => {
  const { observed, windows } = windowsFixture({ pollCode: null });
  const spec = { mode: "command", enable_internet: true };
  for (const invalid of [{ mode: "worker" }, { gpu: "T4" }, { image: "alpine" }, { entrypoint: ["sh"] }, { enable_internet: "false" }]) {
    assert.equal((await windows("", "POST", { ...spec, ...invalid })).status, 400);
  }
  assert.equal(observed.creates, 0);
  assert.equal((await windows("", "POST", spec)).status, 201);
  assert.equal(observed.opts.outboundPolicy, undefined);
  for (const bad of ["%2e%2e", "a%5C..%5Cb", "C%3A", "NUL.txt", "COM%C2%B9.log", "a%3Ab", "dir.", "..%20"]) {
    assert.equal((await windows("/sb-win/file/" + bad, "PUT", Buffer.from("x"))).status, 400, bad);
  }
  assert.equal((await windows("/sb-win/exec", "POST", { argv: ["cmd.exe"], cwd: "/workspace/../Windows" })).status, 400);
  assert.equal(observed.argv, undefined);
  assert.equal((await windows("/sb-win", "DELETE")).status, 502);
});

test("Windows setup failure cleans up the VM without disclosing SDK errors", async () => {
  const { observed, windows } = windowsFixture({ failDirectory: true });
  const response = await windows("", "POST", { mode: "command", enable_internet: false });
  assert.equal(response.status, 502);
  assert.ok(!(await response.text()).includes(CANARY_MODAL_SECRET));
  assert.equal(observed.terminated, 1);
});


test("Windows setup failure retries unconfirmed cleanup without exposing the sandbox ID", async () => {
  const { observed, windows } = windowsFixture({ failDirectory: true, failTerminateAttempts: 2 });
  const response = await windows("", "POST", { mode: "command", enable_internet: false });
  assert.equal(response.status, 502);
  const body = await response.text();
  assert.ok(!body.includes(CANARY_MODAL_SECRET));
  assert.ok(!body.includes("sb-win"));
  assert.equal(observed.terminated, 1);
  // The session stays available while termination remains unconfirmed.
  assert.equal((await windows("/sb-win")).status, 200);
  const deadline = Date.now() + 1000;
  while (observed.terminated < 3 && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.equal(observed.terminated, 3);
  assert.equal((await windows("/sb-win")).status, 404);
});

test("Windows normalizes cwd, returns 404 on missing readFile, and tolerates early child exit on stdin", async () => {
  const { SandboxFilesystemNotFoundError } = await import("modal");
  const { observed, call, windows } = windowsFixture();
  assert.equal((await windows("", "POST", { mode: "command", enable_internet: true })).status, 201);

  for (const [rawCwd, expectedWorkdir] of [
    [undefined, "/workspace"],
    ["", "/workspace"],
    [".", "/workspace"],
    ["./", "/workspace"],
    ["/workspace", "/workspace"],
    ["/workspace/", "/workspace"],
    ["/workspace/.", "/workspace"],
    ["sub", "/workspace/sub"],
    ["./sub/", "/workspace/sub"],
    ["sub\\nested", "/workspace/sub/nested"],
    ["/workspace/folder/", "/workspace/folder"],
    ["C:\\workspace", "/workspace"],
    ["c:/workspace/", "/workspace"],
    ["C:\\workspace\\folder\\", "/workspace/folder"],
  ]) {
    const body = { argv: ["powershell.exe", "-Command", "Get-Location"] };
    if (rawCwd !== undefined) body.cwd = rawCwd;
    const res = await windows("/sb-win/exec", "POST", body);
    assert.equal(res.status, 200, `expected 200 for cwd=${JSON.stringify(rawCwd)}`);
    assert.equal(observed.options.workdir, expectedWorkdir, `cwd=${JSON.stringify(rawCwd)}`);
  }

  for (const badCwd of [
    "../Windows",
    "/etc",
    "C:",
    "C:\\",
    "C:\\Windows",
    "C:\\workspace_other",
    "D:\\workspace",
    "\\\\server\\share",
    "CON",
    "sub/dir.",
    "dir ",
  ]) {
    const res = await windows("/sb-win/exec", "POST", { argv: ["cmd.exe"], cwd: badCwd });
    assert.equal(res.status, 400, `expected 400 for badCwd=${JSON.stringify(badCwd)}`);
    const err = await res.json();
    assert.equal(err.error, "file_io_error");
  }

  // Missing file in Windows readFile returns 404 (both undefined mock and Modal SandboxFilesystemNotFoundError)
  const missingMock = await windows("/sb-win/file/does-not-exist.txt");
  assert.equal(missingMock.status, 404);
  assert.equal((await missingMock.json()).error, "file_io_error");

  let throwSdkNotFound = false;
  let throwStdinMode = null;
  const linuxObserved = [];
  const edgeModalClient = {
    apps: { async fromName(name) { return name; } },
    images: {
      fromRegistry(tag) { return { tag }; },
      async fromName(name) { return { name }; },
    },
    sandboxes: {
      async create(_app, image) {
        const isWin = image?.name === "modal/base/windows-server:latest";
        return {
          sandboxId: isWin ? "sb-win-edge" : "sb-lin-edge",
          filesystem: {
            async makeDirectory() {},
            async writeBytes() {},
            async readBytes() {
              if (throwSdkNotFound) {
                throw new SandboxFilesystemNotFoundError("not found");
              }
              throw new Error(`unexpected storage failure ${CANARY_MODAL_SECRET}`);
            },
          },
          async exec(_argv, opts) {
            linuxObserved.push(opts?.workdir);
            return {
              stdin: {
                async writeBytes() {
                  if (throwStdinMode === "write") throw new Error("broken pipe");
                },
                async close() {
                  if (throwStdinMode === "close") throw new Error("stream closed");
                },
              },
              stdout: isWin ? { async readBytes() { return Buffer.from("ok"); } } : { async readText() { return "ok"; } },
              stderr: isWin ? { async readBytes() { return Buffer.alloc(0); } } : { async readText() { return ""; } },
              async wait() { return 0; },
            };
          },
          async terminate() {},
          async poll() { return null; },
        };
      },
    },
  };
  const linDriver = createModalBridgeDriver({ modalClient: edgeModalClient });
  const winDriver = createModalBridgeDriver({ modalClient: edgeModalClient, windows: true });
  const callEdge = (path, opts) => {
    const listener = createModalBridgeRequestListener({
      driver: linDriver,
      windowsDriver: winDriver,
      apiKey: TEST_BRIDGE_KEY,
    });
    const req = Readable.from(opts.body ? [Buffer.from(JSON.stringify(opts.body))] : []);
    req.method = opts.method || "GET";
    req.url = path;
    req.headers = { authorization: `Bearer ${TEST_BRIDGE_KEY}`, "content-type": "application/json" };
    let status = 200;
    const chunks = [];
    const res = {
      writeHead(code) { status = code; },
      write(c) { chunks.push(Buffer.from(c)); },
      end(c) { if (c !== undefined) chunks.push(Buffer.from(c)); },
    };
    return listener(req, res).then(() => ({
      status,
      json: () => JSON.parse(Buffer.concat(chunks).toString("utf8")),
      text: () => Buffer.concat(chunks).toString("utf8"),
    }));
  };

  assert.equal((await callEdge("/v1/windows/sandbox", { method: "POST", body: { mode: "command", enable_internet: true } })).status, 201);
  throwSdkNotFound = true;
  const sdk404 = await callEdge("/v1/windows/sandbox/sb-win-edge/file/missing.bin", {});
  assert.equal(sdk404.status, 404);
  assert.equal(sdk404.json().error, "file_io_error");

  throwSdkNotFound = false;
  const sdk502 = await callEdge("/v1/windows/sandbox/sb-win-edge/file/err.bin", {});
  assert.equal(sdk502.status, 502);
  assert.ok(!sdk502.text().includes(CANARY_MODAL_SECRET));

  // Child process exits cleanly before consuming stdin: must succeed instead of 502.
  for (const mode of ["write", "close"]) {
    throwStdinMode = mode;
    const res = await callEdge("/v1/windows/sandbox/sb-win-edge/exec", {
      method: "POST",
      body: { argv: ["cmd.exe", "/c", "exit 0"], stdin_b64: mode === "write" ? "AP8=" : "" },
    });
    assert.equal(res.status, 200, `stdin ${mode} failure after clean exit should return 200`);
    assert.equal(res.json().exit_code, 0);
  }

  // Linux Modal bridge normalizes relative cwd `.` -> /workspace (avoiding Modal SDK InvalidError).
  assert.equal((await callEdge("/v1/sandbox", { method: "POST", body: { mode: "command" } })).status, 201);
  for (const [rawCwd, expectedWorkdir] of [
    [".", "/workspace"],
    ["./sub/", "/workspace/sub"],
    ["/workspace/sub/", "/workspace/sub"],
    ["/tmp", "/tmp"],
  ]) {
    const res = await callEdge("/v1/sandbox/sb-lin-edge/exec", {
      method: "POST",
      body: { argv: ["pwd"], cwd: rawCwd },
    });
    assert.equal(res.status, 200);
    assert.equal(linuxObserved.at(-1), expectedWorkdir);
  }
  assert.equal(
    (await callEdge("/v1/sandbox/sb-lin-edge/exec", { method: "POST", body: { argv: ["pwd"], cwd: "../etc" } })).status,
    400,
  );
  // Keep `call` referenced to verify listener factory stays unused-clean.
  assert.equal((await call("/health")).status, 200);
});
