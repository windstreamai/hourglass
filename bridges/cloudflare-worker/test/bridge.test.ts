import assert from "node:assert/strict";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { createGuestAgentState, resolveConfinedFsPath } from "../container/agent.mjs";
import { verifyBearerAuth } from "../src/auth.ts";
import { SandboxContainer } from "../src/container-do.ts";
import { base64ToBytes, bytesToBase64 } from "../src/encoding.ts";
import worker from "../src/index.ts";
import { resolveWorkspacePath } from "../src/paths.ts";
import type {
  BridgeEnv,
  ContainerStartOptions,
  DurableObjectContainerBinding,
  DurableObjectIdLike,
  DurableObjectStateBinding,
  DurableObjectStorageBinding,
  DurableObjectStubLike,
  SandboxLifecycleStatus,
  SandboxMode,
} from "../src/types.ts";

const TEST_API_KEY = "bridge_control_plane_key_abc123";
const CANARY_SECRET = "hg_canary_secret_9f8e7d_NEVER_LEAK";
const BASE_URL = "https://sandbox-bridge.example";

interface FaultInjectionConfig {
  failStartError?: Error;
  failInitStatus?: number;
  failStatusError?: Error;
  failExecError?: Error;
  failExecSseMidstreamError?: Error;
  execTimedOut?: boolean;
  failFileError?: Error;
  failDrainError?: Error;
  failDestroyError?: Error;
}

class InMemoryStorage implements DurableObjectStorageBinding {
  public readonly map = new Map<string, unknown>();
  public alarmAt: number | null = null;

  async get<T = unknown>(key: string): Promise<T | undefined> {
    const val = this.map.get(key);
    return val === undefined ? undefined : (structuredClone(val) as T);
  }

  async put<T = unknown>(key: string, value: T): Promise<void> {
    this.map.set(key, structuredClone(value));
  }

  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }

  async deleteAll(): Promise<void> {
    this.map.clear();
  }

  async setAlarm(scheduledTime: number | Date): Promise<void> {
    this.alarmAt = scheduledTime instanceof Date ? scheduledTime.getTime() : scheduledTime;
  }

  async deleteAlarm(): Promise<void> {
    this.alarmAt = null;
  }

  dumpSerialized(): string {
    return JSON.stringify(Array.from(this.map.entries()));
  }
}

class MockContainerInstance implements DurableObjectContainerBinding {
  public running = false;
  public lastSignals: number[] = [];
  public enableInternet = false;
  public readonly files = new Map<string, Uint8Array>();

  private mode: SandboxMode = "command";
  private status: SandboxLifecycleStatus = "pending";
  private exitCode: number | null = null;
  private injectedEnv: Record<string, string> = Object.create(null) as Record<string, string>;
  private readonly faults: FaultInjectionConfig;

  constructor(faults: FaultInjectionConfig) {
    this.faults = faults;
  }

  async start(options?: ContainerStartOptions): Promise<void> {
    if (this.faults.failStartError) {
      throw this.faults.failStartError;
    }
    this.running = true;
    this.status = "running";
    this.enableInternet = Boolean(options?.enableInternet);
    this.injectedEnv = Object.assign(Object.create(null), options?.env ?? {});
  }

  async destroy(): Promise<void> {
    if (this.faults.failDestroyError) {
      throw this.faults.failDestroyError;
    }
    this.running = false;
    this.status = "stopped";
    this.injectedEnv = Object.create(null) as Record<string, string>;
    this.files.clear();
  }

  signal(signo: number): void {
    this.lastSignals.push(signo);
  }

  getTcpPort(_port: number) {
    return {
      fetch: async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const req = new Request(input, init);
        const url = new URL(req.url);

        if (url.pathname === "/__internal/init") {
          if (this.faults.failInitStatus) {
            return new Response(`init failed env=${JSON.stringify(this.injectedEnv)}`, {
              status: this.faults.failInitStatus,
            });
          }
          const body = (await req.json()) as {
            mode: SandboxMode;
            env?: Record<string, string>;
          };
          this.mode = body.mode;
          this.status = "running";
          this.exitCode = null;
          if (body.env) {
            this.injectedEnv = Object.assign(Object.create(null), body.env);
          }
          return Response.json({ ok: true, status: "running" });
        }

        if (url.pathname === "/__internal/status") {
          if (this.faults.failStatusError) {
            throw this.faults.failStatusError;
          }
          return Response.json({
            mode: this.mode,
            status: this.status,
            exit_code: this.exitCode,
          });
        }

        if (url.pathname === "/__internal/exec") {
          if (this.faults.failExecError) {
            throw this.faults.failExecError;
          }
          const payload = (await req.json()) as {
            argv: string[];
            cwd: string;
            env?: Record<string, string>;
          };
          const mergedEnv: Record<string, string> = {
            ...this.injectedEnv,
            ...(payload.env ?? {}),
          };

          const wantsSse = (req.headers.get("accept") ?? "").includes("text/event-stream");
          const [cmd, ...args] = payload.argv;

          let stdoutBytes: Uint8Array = new Uint8Array(0);
          let stderrBytes: Uint8Array = new Uint8Array(0);
          let code = 0;

          if (cmd === "echo") {
            stdoutBytes = new TextEncoder().encode(`${args.join(" ")}\n`);
          } else if (cmd === "cat" && args[0]) {
            const filePath = args[0].startsWith("/workspace/")
              ? args[0]
              : `/workspace/${args[0]}`;
            const data = this.files.get(filePath);
            if (!data) {
              stderrBytes = new TextEncoder().encode("No such file\n");
              code = 1;
            } else {
              stdoutBytes = data;
            }
          } else if (cmd === "check-env-present" && args[0]) {
            // Verifies write-only guest env reached the guest process without echoing the secret!
            const present = Boolean(mergedEnv[args[0]] && mergedEnv[args[0]]!.length > 0);
            stdoutBytes = new TextEncoder().encode(present ? "present\n" : "missing\n");
            code = present ? 0 : 1;
          } else if (cmd === "warn-and-fail") {
            stdoutBytes = new TextEncoder().encode("step-1\n");
            stderrBytes = new TextEncoder().encode("err-line\n");
            code = 42;
          }

          if (wantsSse) {
            const midstreamErr = this.faults.failExecSseMidstreamError;
            const timedOut = this.faults.execTimedOut === true;
            const encoder = new TextEncoder();
            let emittedInitial = false;
            const stream = new ReadableStream<Uint8Array>({
              pull(controller) {
                if (!emittedInitial) {
                  emittedInitial = true;
                  if (stdoutBytes.byteLength > 0) {
                    controller.enqueue(
                      encoder.encode(
                        `event: stdout\ndata: ${JSON.stringify({ chunk_b64: bytesToBase64(stdoutBytes) })}\n\n`,
                      ),
                    );
                  }
                  if (midstreamErr) {
                    return;
                  }
                } else if (midstreamErr) {
                  controller.error(midstreamErr);
                  return;
                }
                if (stderrBytes.byteLength > 0) {
                  controller.enqueue(
                    encoder.encode(
                      `event: stderr\ndata: ${JSON.stringify({ chunk_b64: bytesToBase64(stderrBytes) })}\n\n`,
                    ),
                  );
                }
                if (timedOut) {
                  controller.enqueue(
                    encoder.encode(
                      `event: error\ndata: ${JSON.stringify({ error: `timeout ${CANARY_SECRET}`, code: "exec_timeout" })}\n\n`,
                    ),
                  );
                } else {
                  controller.enqueue(
                    encoder.encode(
                      `event: exit\ndata: ${JSON.stringify({ exit_code: code, exec_ms: 1 })}\n\n`,
                    ),
                  );
                }
                controller.close();
              },
            });
            return new Response(stream, {
              status: 200,
              headers: { "content-type": "text/event-stream; charset=utf-8" },
            });
          }

          return Response.json({
            exit_code: code,
            stdout_b64: bytesToBase64(stdoutBytes),
            stderr_b64: bytesToBase64(stderrBytes),
            timed_out: this.faults.execTimedOut === true,
          });
        }

        if (url.pathname === "/__internal/file") {
          if (this.faults.failFileError) {
            throw this.faults.failFileError;
          }
          const workspacePath = req.headers.get("x-workspace-path") ?? "";
          if (req.method === "PUT") {
            const data = new Uint8Array(await req.arrayBuffer());
            this.files.set(workspacePath, data);
            return Response.json({ bytes_written: data.byteLength });
          }
          const found = this.files.get(workspacePath);
          if (!found) {
            return Response.json({ error: "file_not_found" }, { status: 404 });
          }
          return new Response(found, {
            status: 200,
            headers: { "content-type": "application/octet-stream" },
          });
        }

        if (url.pathname === "/__internal/drain") {
          if (this.faults.failDrainError) {
            throw this.faults.failDrainError;
          }
          this.status = "draining";
          return Response.json({ status: "draining", exit_code: this.exitCode });
        }

        return Response.json({ error: "not_found" }, { status: 404 });
      },
    };
  }
}

function createTestBridge(faults: FaultInjectionConfig = {}) {
  const objects = new Map<
    string,
    {
      doInstance: SandboxContainer;
      storage: InMemoryStorage;
      container: MockContainerInstance;
    }
  >();

  const env: BridgeEnv = {
    SANDBOX_API_KEY: TEST_API_KEY,
    SANDBOX_CONTAINER: {
      idFromName(name: string): DurableObjectIdLike {
        return { toString: () => name };
      },
      get(id: DurableObjectIdLike): DurableObjectStubLike {
        const key = id.toString();
        let entry = objects.get(key);
        if (!entry) {
          const storage = new InMemoryStorage();
          const container = new MockContainerInstance(faults);
          const state: DurableObjectStateBinding = { storage, container };
          const doInstance = new SandboxContainer(state, env);
          entry = { doInstance, storage, container };
          objects.set(key, entry);
        }
        return {
          fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
            return entry!.doInstance.fetch(new Request(input, init));
          },
        };
      },
    },
  };

  async function request(path: string, init: RequestInit = {}): Promise<Response> {
    return await worker.fetch(new Request(`${BASE_URL}${path}`, init), env);
  }

  function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
    return {
      authorization: `Bearer ${TEST_API_KEY}`,
      ...extra,
    };
  }

  return { env, objects, request, authHeaders };
}

function parseSseEvents(rawText: string): Array<{ event: string; data: Record<string, unknown> }> {
  const frames: Array<{ event: string; data: Record<string, unknown> }> = [];
  for (const block of rawText.split("\n\n")) {
    const trimmed = block.trim();
    if (!trimmed) {
      continue;
    }
    let event = "message";
    let dataStr = "";
    for (const line of trimmed.split("\n")) {
      if (line.startsWith("event:")) {
        event = line.slice("event:".length).trim();
      } else if (line.startsWith("data:")) {
        dataStr += line.slice("data:".length).trim();
      }
    }
    frames.push({ event, data: JSON.parse(dataStr) as Record<string, unknown> });
  }
  return frames;
}

describe("Cloudflare Sandbox Bridge Worker", () => {
  it("serves GET /health without requiring authentication", async () => {
    const { request } = createTestBridge();
    const res = await request("/health");
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });
  });

  it("enforces constant-time Bearer token verification on all /v1/* routes", async () => {
    assert.equal(await verifyBearerAuth(`Bearer ${TEST_API_KEY}`, TEST_API_KEY), true);
    assert.equal(await verifyBearerAuth(`Bearer ${TEST_API_KEY}_extra`, TEST_API_KEY), false);
    assert.equal(await verifyBearerAuth("Bearer short", TEST_API_KEY), false);
    assert.equal(await verifyBearerAuth(`Basic ${TEST_API_KEY}`, TEST_API_KEY), false);
    assert.equal(await verifyBearerAuth("Bearer ", TEST_API_KEY), false);
    assert.equal(await verifyBearerAuth(null, TEST_API_KEY), false);
    assert.equal(await verifyBearerAuth(`Bearer ${TEST_API_KEY}`, undefined), false);
    assert.equal(await verifyBearerAuth("Bearer ", ""), false);

    const { request } = createTestBridge();
    for (const badHeader of [undefined, "", "Bearer wrong-token", `Basic ${TEST_API_KEY}`]) {
      const headers: Record<string, string> = {};
      if (badHeader !== undefined) {
        headers.authorization = badHeader;
      }
      const res = await request("/v1/sandbox/sbx_any", { method: "GET", headers });
      assert.equal(res.status, 401);
      assert.deepEqual(await res.json(), {
        error: "unauthorized",
        code: "auth_failed",
        step: "auth",
      });
    }
  });

  it("runs complete Command mode lifecycle: create -> binary write/read -> exec JSON + SSE -> delete", async () => {
    const { request, authHeaders } = createTestBridge();

    // 1. Create Command-mode sandbox
    const createRes = await request("/v1/sandbox", {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({
        mode: "command",
        image: "cloudflare/sandbox:bookworm",
        env: { WORKLOAD_TOKEN: "tok_cmd_123" },
        enable_internet: false,
        ttl_seconds: 120,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as {
      id: string;
      status: string;
      cold_start: boolean;
      provision_ms: number;
    };
    assert.match(created.id, /^sbx_[a-f0-9]+$/);
    assert.equal(created.status, "running");
    assert.equal(created.cold_start, true);
    assert.equal(typeof created.provision_ms, "number");

    // 2. Binary-safe file write & read under /workspace
    const binaryPayload = new Uint8Array([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42, 0x00]);
    const writeRes = await request(`/v1/sandbox/${created.id}/file/nested/data.bin`, {
      method: "PUT",
      headers: authHeaders({ "content-type": "application/octet-stream" }),
      body: binaryPayload,
    });
    assert.equal(writeRes.status, 200);
    const written = (await writeRes.json()) as {
      path: string;
      bytes_written: number;
      file_io_ms: number;
    };
    assert.equal(written.path, "/workspace/nested/data.bin");
    assert.equal(written.bytes_written, binaryPayload.byteLength);
    assert.equal(typeof written.file_io_ms, "number");

    const readRes = await request(`/v1/sandbox/${created.id}/file/nested/data.bin`, {
      method: "GET",
      headers: authHeaders(),
    });
    assert.equal(readRes.status, 200);
    assert.equal(readRes.headers.get("content-type"), "application/octet-stream");
    const roundTrip = new Uint8Array(await readRes.arrayBuffer());
    assert.deepEqual(roundTrip, binaryPayload);

    // 3. Exec JSON mode
    const execJsonRes = await request(`/v1/sandbox/${created.id}/exec`, {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({
        argv: ["check-env-present", "WORKLOAD_TOKEN"],
        cwd: "/workspace",
        timeout_ms: 5000,
      }),
    });
    assert.equal(execJsonRes.status, 200);
    const execJson = (await execJsonRes.json()) as {
      exit_code: number;
      stdout_b64: string;
      stderr_b64: string;
      exec_ms: number;
    };
    assert.equal(execJson.exit_code, 0);
    assert.equal(new TextDecoder().decode(base64ToBytes(execJson.stdout_b64)), "present\n");
    assert.equal(execJson.stderr_b64, "");
    assert.equal(typeof execJson.exec_ms, "number");

    // 4. Exec SSE mode (`Accept: text/event-stream`)
    const execSseRes = await request(`/v1/sandbox/${created.id}/exec`, {
      method: "POST",
      headers: authHeaders({
        "content-type": "application/json",
        accept: "text/event-stream",
      }),
      body: JSON.stringify({
        argv: ["warn-and-fail"],
      }),
    });
    assert.equal(execSseRes.status, 200);
    assert.match(execSseRes.headers.get("content-type") ?? "", /^text\/event-stream/);
    const events = parseSseEvents(await execSseRes.text());
    assert.deepEqual(
      events.map((e) => e.event),
      ["stdout", "stderr", "exit"],
    );
    assert.equal(
      new TextDecoder().decode(base64ToBytes(events[0]!.data.chunk_b64 as string)),
      "step-1\n",
    );
    assert.equal(
      new TextDecoder().decode(base64ToBytes(events[1]!.data.chunk_b64 as string)),
      "err-line\n",
    );
    assert.equal(events[2]!.data.exit_code, 42);
    assert.equal(typeof events[2]!.data.exec_ms, "number");

    // 5. Status check before delete
    const statusRes = await request(`/v1/sandbox/${created.id}`, {
      method: "GET",
      headers: authHeaders(),
    });
    assert.equal(statusRes.status, 200);
    const statusBody = (await statusRes.json()) as Record<string, unknown>;
    assert.equal(statusBody.id, created.id);
    assert.equal(statusBody.mode, "command");
    assert.equal(statusBody.status, "running");
    assert.equal(statusBody.exit_code, null);
    assert.equal(typeof statusBody.active_duration_ms, "number");
    assert.equal("env" in statusBody, false);

    // 6. Delete sandbox
    const delRes = await request(`/v1/sandbox/${created.id}`, {
      method: "DELETE",
      headers: authHeaders(),
    });
    assert.equal(delRes.status, 200);
    const deleted = (await delRes.json()) as { deleted: boolean; teardown_ms: number };
    assert.equal(deleted.deleted, true);
    assert.equal(typeof deleted.teardown_ms, "number");

    // Subsequent status returns 404
    const afterDel = await request(`/v1/sandbox/${created.id}`, {
      method: "GET",
      headers: authHeaders(),
    });
    assert.equal(afterDel.status, 404);
  });

  it("runs complete Worker mode lifecycle: create -> status -> drain -> delete", async () => {
    const { request, authHeaders, objects } = createTestBridge();

    const createRes = await request("/v1/sandbox", {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({
        id: "sbx_worker_01",
        mode: "worker",
        image: "cloudflare/sandbox-worker:latest",
        entrypoint: ["node", "/workspace/runner.mjs"],
        env: { WORKER_SESSION_TOKEN: "sess_xyz" },
        enable_internet: true,
        ttl_seconds: 600,
        drain_grace_seconds: 15,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as { id: string; status: string };
    assert.equal(created.id, "sbx_worker_01");
    assert.equal(created.status, "running");
    assert.equal(objects.get("sbx_worker_01")!.container.enableInternet, true);

    const statusRes = await request("/v1/sandbox/sbx_worker_01", {
      method: "GET",
      headers: authHeaders(),
    });
    assert.equal(statusRes.status, 200);
    const statusJson = (await statusRes.json()) as {
      id: string;
      mode: string;
      status: string;
      exit_code: number | null;
      active_duration_ms: number;
    };
    assert.equal(statusJson.id, "sbx_worker_01");
    assert.equal(statusJson.mode, "worker");
    assert.equal(statusJson.status, "running");
    assert.equal(statusJson.exit_code, null);
    assert.equal(typeof statusJson.active_duration_ms, "number");

    const drainRes = await request("/v1/sandbox/sbx_worker_01/drain", {
      method: "POST",
      headers: authHeaders(),
    });
    assert.equal(drainRes.status, 200);
    const drainJson = (await drainRes.json()) as { status: string; drain_ms: number };
    assert.equal(drainJson.status, "draining");
    assert.equal(typeof drainJson.drain_ms, "number");
    assert.deepEqual(objects.get("sbx_worker_01")!.container.lastSignals, [15]);

    const postDrainStatus = await request("/v1/sandbox/sbx_worker_01", {
      method: "GET",
      headers: authHeaders(),
    });
    assert.equal(((await postDrainStatus.json()) as { status: string }).status, "draining");

    const delRes = await request("/v1/sandbox/sbx_worker_01", {
      method: "DELETE",
      headers: authHeaders(),
    });
    assert.equal(delRes.status, 200);
    assert.equal(((await delRes.json()) as { deleted: boolean }).deleted, true);
  });

  it("rejects path traversal, absolute escapes, backslashes, and null bytes with 400 invalid_path", async () => {
    const { request, authHeaders } = createTestBridge();

    const createRes = await request("/v1/sandbox", {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({ id: "sbx_paths", mode: "command" }),
    });
    assert.equal(createRes.status, 201);

    const maliciousSuffixes = [
      "",
      "%2e%2e/etc/passwd",
      "sub/%2e%2e/%2e%2e/etc/shadow",
      "../escape.txt",
      "../../outside.txt",
      "/etc/passwd",
      "%2fetc%2fpasswd",
      "%2Fworkspace%2F..%2Fsecret",
      "foo%00.txt",
      "dir%5c..%5csecret",
      "a%2f.%2fb.txt",
      "a%2f..%2fb.txt",
    ];

    for (const suffix of maliciousSuffixes) {
      for (const method of ["PUT", "GET"] as const) {
        const res = await request(`/v1/sandbox/sbx_paths/file/${suffix}`, {
          method,
          headers: authHeaders(),
          body: method === "PUT" ? new Uint8Array([1, 2, 3]) : undefined,
        });
        assert.equal(res.status, 400, `Expected 400 for ${method} suffix=${suffix}`);
        assert.deepEqual(await res.json(), {
          error: "invalid_path",
          code: "invalid_request",
          step: "file_io",
        });
      }
    }

    // Direct unit checks on both Worker and container-agent path resolvers
    for (const bad of ["", "../a", "/etc/passwd", "a/../../b", "a/./b.txt", "bad\0name", "a\\b"]) {
      assert.throws(() => resolveWorkspacePath(bad));
    }
    assert.throws(() => resolveConfinedFsPath("/etc/passwd"));
    assert.throws(() => resolveConfinedFsPath("/workspace/../etc/passwd"));
    assert.throws(() => resolveConfinedFsPath("/workspace/bad\0file"));
  });

  it("never leaks canary secrets from write-only env or thrown container errors across any HTTP or SSE response", async () => {
    // 1. Provision failure throwing raw error containing canary secret
    {
      const { request, authHeaders } = createTestBridge({
        failStartError: new Error(
          `Container boot failed: SECRET_TOKEN=${CANARY_SECRET} image pull error`,
        ),
      });
      const res = await request("/v1/sandbox", {
        method: "POST",
        headers: authHeaders({ "content-type": "application/json" }),
        body: JSON.stringify({
          mode: "command",
          env: { SECRET_TOKEN: CANARY_SECRET },
        }),
      });
      assert.equal(res.status, 502);
      const text = await res.text();
      assert.equal(text.includes(CANARY_SECRET), false);
      assert.deepEqual(JSON.parse(text), {
        error: "image_pull_failed",
        code: "image_pull_failed",
        step: "provision",
      });
    }

    // 2. Active sandbox with canary in guest env: verify DO storage + status + errors across all routes scrub canary
    const faults: FaultInjectionConfig = {};
    const { request, authHeaders, objects } = createTestBridge(faults);

    const createRes = await request("/v1/sandbox", {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({
        id: "sbx_canary",
        mode: "worker",
        entrypoint: ["node", "worker.js"],
        env: {
          API_CANARY: CANARY_SECRET,
          NESTED_HEADER: `Authorization: Bearer ${CANARY_SECRET}`,
        },
      }),
    });
    assert.equal(createRes.status, 201);
    const createText = await createRes.text();
    assert.equal(createText.includes(CANARY_SECRET), false);

    // Durable Object persisted storage must NEVER persist write-only env!
    const persistedDump = objects.get("sbx_canary")!.storage.dumpSerialized();
    assert.equal(persistedDump.includes(CANARY_SECRET), false);
    assert.equal(persistedDump.includes("API_CANARY"), false);

    // Normal status response must never contain canary
    const okStatusText = await (
      await request("/v1/sandbox/sbx_canary", { method: "GET", headers: authHeaders() })
    ).text();
    assert.equal(okStatusText.includes(CANARY_SECRET), false);

    // Faults throwing canary across status, file_io, exec JSON, exec SSE midstream, drain, and teardown
    faults.failStatusError = new Error(`Status probe crashed: env=${CANARY_SECRET}`);
    const errStatusRes = await request("/v1/sandbox/sbx_canary", {
      method: "GET",
      headers: authHeaders(),
    });
    assert.equal(errStatusRes.status, 502);
    const errStatusText = await errStatusRes.text();
    assert.equal(errStatusText.includes(CANARY_SECRET), false);
    assert.deepEqual(JSON.parse(errStatusText), {
      error: "container_error",
      code: "provider_5xx",
      step: "status",
    });
    faults.failStatusError = undefined;

    faults.failFileError = new Error(`Disk write error for ${CANARY_SECRET}`);
    const errFileRes = await request("/v1/sandbox/sbx_canary/file/out.txt", {
      method: "PUT",
      headers: authHeaders(),
      body: new TextEncoder().encode("hello"),
    });
    assert.equal(errFileRes.status, 502);
    const errFileText = await errFileRes.text();
    assert.equal(errFileText.includes(CANARY_SECRET), false);
    assert.deepEqual(JSON.parse(errFileText), {
      error: "file_io_failed",
      code: "file_io_error",
      step: "file_io",
    });
    faults.failFileError = undefined;

    faults.failExecError = new Error(`Exec OOM killed with guest env ${CANARY_SECRET}`);
    const errExecRes = await request("/v1/sandbox/sbx_canary/exec", {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify({
        argv: ["echo", "hi"],
        env: { EXTRA_CANARY: CANARY_SECRET },
      }),
    });
    assert.equal(errExecRes.status, 502);
    const errExecText = await errExecRes.text();
    assert.equal(errExecText.includes(CANARY_SECRET), false);
    assert.deepEqual(JSON.parse(errExecText), {
      error: "oom_killed",
      code: "oom_killed",
      step: "exec",
    });
    faults.failExecError = undefined;

    faults.failExecSseMidstreamError = new Error(
      `SSE stream disconnected: ${CANARY_SECRET} timed out`,
    );
    const errSseRes = await request("/v1/sandbox/sbx_canary/exec", {
      method: "POST",
      headers: authHeaders({
        "content-type": "application/json",
        accept: "text/event-stream",
      }),
      body: JSON.stringify({
        argv: ["echo", "chunk-before-crash"],
        env: { EXTRA_CANARY: CANARY_SECRET },
      }),
    });
    assert.equal(errSseRes.status, 200);
    const errSseText = await errSseRes.text();
    assert.equal(errSseText.includes(CANARY_SECRET), false);
    const sseFrames = parseSseEvents(errSseText);
    assert.deepEqual(
      sseFrames.map((f) => f.event),
      ["stdout", "error"],
    );
    assert.deepEqual(sseFrames[1]!.data, {
      error: "exec_timeout",
      code: "exec_timeout",
      step: "exec",
    });
    faults.failExecSseMidstreamError = undefined;

    faults.failDrainError = new Error(`Drain failed leaking ${CANARY_SECRET}`);
    const errDrainRes = await request("/v1/sandbox/sbx_canary/drain", {
      method: "POST",
      headers: authHeaders(),
    });
    assert.equal(errDrainRes.status, 502);
    const errDrainText = await errDrainRes.text();
    assert.equal(errDrainText.includes(CANARY_SECRET), false);
    assert.deepEqual(JSON.parse(errDrainText), {
      error: "container_error",
      code: "provider_5xx",
      step: "drain",
    });
    faults.failDrainError = undefined;

    faults.failDestroyError = new Error(`Destroy failed leaking ${CANARY_SECRET}`);
    const errDelRes = await request("/v1/sandbox/sbx_canary", {
      method: "DELETE",
      headers: authHeaders(),
    });
    assert.equal(errDelRes.status, 502);
    const errDelText = await errDelRes.text();
    assert.equal(errDelText.includes(CANARY_SECRET), false);
    assert.deepEqual(JSON.parse(errDelText), {
      error: "container_error",
      code: "provider_5xx",
      step: "teardown",
    });
  });

  it("confines guest container agent paths and blocks symlink escapes outside workspace root", async () => {
    const tmpBase = await fs.mkdtemp(path.join(os.tmpdir(), "hg-cf-guest-"));
    const workspaceDir = path.join(tmpBase, "workspace");
    const outsideDir = path.join(tmpBase, "outside");
    await fs.mkdir(workspaceDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });

    try {
      const guest = createGuestAgentState(workspaceDir);
      await guest.init({
        mode: "command",
        env: { GUEST_SECRET: CANARY_SECRET },
      });

      const statusSnapshot = JSON.stringify(guest.getStatus());
      assert.equal(statusSnapshot.includes(CANARY_SECRET), false);

      const validTarget = resolveConfinedFsPath("/workspace/sub/ok.txt", workspaceDir);
      await guest.ensureInsideRealRoot(validTarget);

      // Symlink directory inside workspace pointing outside workspace must be rejected
      const escapeLink = path.join(workspaceDir, "escape-link");
      await fs.symlink(outsideDir, escapeLink);
      const escapedFile = resolveConfinedFsPath("/workspace/escape-link/pwned.txt", workspaceDir);
      await assert.rejects(() => guest.ensureInsideRealRoot(escapedFile), /invalid_path/);

      await guest.shutdown();
    } finally {
      await fs.rm(tmpBase, { recursive: true, force: true });
    }
  });
});
