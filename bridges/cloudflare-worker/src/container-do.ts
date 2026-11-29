import { validateExecCwd, WORKSPACE_ROOT } from "./paths.ts";
import {
  BridgeError,
  classifyRuntimeError,
  jsonResponse,
  scrubbedErrorResponse,
  validateWriteOnlyEnv,
} from "./scrub.ts";
import type {
  BridgeEnv,
  CreateSandboxResponseBody,
  DeleteSandboxResponseBody,
  DiagnosticStep,
  DrainSandboxResponseBody,
  DurableObjectContainerBinding,
  DurableObjectStateBinding,
  ExecSandboxJsonResponseBody,
  FileWriteResponseBody,
  PersistedSandboxMetadata,
  SandboxLifecycleStatus,
  SandboxMode,
  SandboxStatusResponseBody,
} from "./types.ts";

const GUEST_INTERNAL_PORT = 8080;
const META_STORAGE_KEY = "sandbox_meta";
const DEFAULT_EXEC_TIMEOUT_MS = 30_000;
const DEFAULT_DRAIN_GRACE_SECONDS = 10;

const VALID_STATUSES = new Set<SandboxLifecycleStatus>([
  "pending",
  "running",
  "draining",
  "stopped",
  "failed",
]);

/**
 * Cloudflare Containers Durable Object managing a single isolated sandbox
 * container instance.
 *
 * Security invariants:
 * 1. Write-only `env`: workload secrets are passed ephemerally to container
 *    startup / `exec` and are NEVER stored in `ctx.storage` or `this.meta`.
 * 2. Scrub-at-boundary: all container exceptions and upstream guest error
 *    responses are mapped through `classifyRuntimeError` into bounded
 *    `{ error, code, step }` responses.
 */
export class SandboxContainer {
  private readonly ctx: DurableObjectStateBinding;
  private metaCache: PersistedSandboxMetadata | null | undefined = undefined;

  constructor(ctx: DurableObjectStateBinding, _env: BridgeEnv) {
    this.ctx = ctx;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const step = inferStepFromDoPath(url.pathname);

    try {
      if (request.method === "POST" && url.pathname === "/provision") {
        return await this.handleProvision(request);
      }
      if (request.method === "GET" && url.pathname === "/status") {
        return await this.handleStatus();
      }
      if (request.method === "POST" && url.pathname === "/exec") {
        return await this.handleExec(request);
      }
      if (url.pathname === "/file" && (request.method === "PUT" || request.method === "GET")) {
        return await this.handleFile(request);
      }
      if (request.method === "POST" && url.pathname === "/drain") {
        return await this.handleDrain();
      }
      if (request.method === "DELETE" && url.pathname === "/destroy") {
        return await this.handleDestroy();
      }
      throw new BridgeError(404, "not_found", "not_found", "routing");
    } catch (err) {
      return scrubbedErrorResponse(err, step);
    }
  }

  async alarm(): Promise<void> {
    try {
      const meta = await this.loadMeta();
      if (!meta) {
        return;
      }
      if (this.ctx.container && this.ctx.container.running) {
        await this.ctx.container.destroy();
      }
      if (meta.status === "running" || meta.status === "draining") {
        meta.status = "stopped";
        meta.stopped_at_ms = Date.now();
        await this.saveMeta(meta);
      }
    } catch {
      // Never propagate raw container alarm errors.
    }
  }

  private requireContainer(step: DiagnosticStep): DurableObjectContainerBinding {
    if (!this.ctx.container) {
      throw new BridgeError(502, "container_error", "provider_5xx", step);
    }
    return this.ctx.container;
  }

  private async loadMeta(): Promise<PersistedSandboxMetadata | null> {
    if (this.metaCache !== undefined) {
      return this.metaCache;
    }
    const stored = await this.ctx.storage.get<PersistedSandboxMetadata>(META_STORAGE_KEY);
    this.metaCache = stored ?? null;
    return this.metaCache;
  }

  private async saveMeta(meta: PersistedSandboxMetadata): Promise<void> {
    this.metaCache = meta;
    await this.ctx.storage.put(META_STORAGE_KEY, meta);
  }

  private async handleProvision(request: Request): Promise<Response> {
    const startedAt = Date.now();
    const raw = await parseJsonObject(request, "provision");

    const id = typeof raw.id === "string" && raw.id.length > 0 ? raw.id : "";
    if (!id) {
      throw new BridgeError(400, "invalid_request", "invalid_request", "provision");
    }

    const existing = await this.loadMeta();
    if (existing && (existing.status === "running" || existing.status === "draining")) {
      throw new BridgeError(409, "sandbox_exists", "invalid_request", "provision");
    }

    const mode = parseSandboxMode(raw.mode);
    const image = validateOptionalString(raw.image, "provision");
    const entrypoint = validateOptionalStringArray(raw.entrypoint, mode, "provision");
    const writeOnlyEnv = validateWriteOnlyEnv(raw.env, "provision");
    const enableInternet = raw.enable_internet === undefined ? false : Boolean(raw.enable_internet);
    if (raw.enable_internet !== undefined && typeof raw.enable_internet !== "boolean") {
      throw new BridgeError(400, "invalid_request", "invalid_request", "provision");
    }
    const ttlSeconds = validateOptionalPositiveNumber(raw.ttl_seconds, "provision");
    const drainGraceSeconds =
      raw.drain_grace_seconds === undefined
        ? DEFAULT_DRAIN_GRACE_SECONDS
        : validateNonNegativeNumber(raw.drain_grace_seconds, "provision");

    const container = this.requireContainer("provision");
    const coldStart = !container.running;

    await container.start({
      env: writeOnlyEnv,
      entrypoint: entrypoint ?? undefined,
      enableInternet,
    });

    const guestPort = container.getTcpPort(GUEST_INTERNAL_PORT);
    const initRes = await guestPort.fetch("http://container.internal/__internal/init", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        mode,
        entrypoint,
        env: writeOnlyEnv,
      }),
    });

    if (!initRes.ok) {
      throw new BridgeError(
        502,
        mode === "worker" ? "worker_never_ready" : "provision_failed",
        mode === "worker" ? "worker_never_ready" : "provider_5xx",
        "provision",
      );
    }

    const now = Date.now();
    const meta: PersistedSandboxMetadata = {
      id,
      mode,
      image,
      entrypoint,
      enable_internet: enableInternet,
      ttl_seconds: ttlSeconds,
      drain_grace_seconds: drainGraceSeconds,
      status: "running",
      exit_code: null,
      created_at_ms: now,
      stopped_at_ms: null,
    };
    await this.saveMeta(meta);

    if (ttlSeconds !== null) {
      await this.ctx.storage.setAlarm(now + Math.round(ttlSeconds * 1000));
    }

    const responseBody: CreateSandboxResponseBody = {
      id,
      status: "running",
      cold_start: coldStart,
      provision_ms: Math.max(0, Date.now() - startedAt),
    };
    return jsonResponse(201, responseBody);
  }

  private async handleStatus(): Promise<Response> {
    const meta = await this.loadMeta();
    if (!meta) {
      throw new BridgeError(404, "not_found", "not_found", "status");
    }

    const container = this.requireContainer("status");
    if (meta.status === "running" || meta.status === "draining") {
      if (!container.running) {
        meta.status = "stopped";
        meta.stopped_at_ms = meta.stopped_at_ms ?? Date.now();
        await this.saveMeta(meta);
      } else {
        const guestPort = container.getTcpPort(GUEST_INTERNAL_PORT);
        const guestRes = await guestPort.fetch("http://container.internal/__internal/status", {
          method: "GET",
        });
        if (!guestRes.ok) {
          throw new BridgeError(502, "container_error", "provider_5xx", "status");
        }
        const guestStatus = (await guestRes.json()) as {
          status?: unknown;
          exit_code?: unknown;
        };
        if (
          typeof guestStatus.status === "string" &&
          VALID_STATUSES.has(guestStatus.status as SandboxLifecycleStatus)
        ) {
          const nextStatus = guestStatus.status as SandboxLifecycleStatus;
          if (meta.status !== "draining" || nextStatus === "stopped" || nextStatus === "failed") {
            meta.status = nextStatus;
          }
        }
        if (typeof guestStatus.exit_code === "number") {
          meta.exit_code = guestStatus.exit_code;
        }
        if (
          (meta.status === "stopped" || meta.status === "failed") &&
          meta.stopped_at_ms === null
        ) {
          meta.stopped_at_ms = Date.now();
        }
        await this.saveMeta(meta);
      }
    }

    const endTime = meta.stopped_at_ms ?? Date.now();
    const responseBody: SandboxStatusResponseBody = {
      id: meta.id,
      mode: meta.mode,
      status: meta.status,
      exit_code: meta.exit_code,
      active_duration_ms: Math.max(0, endTime - meta.created_at_ms),
    };
    return jsonResponse(200, responseBody);
  }

  private async handleExec(request: Request): Promise<Response> {
    const startedAt = Date.now();
    const meta = await this.loadMeta();
    if (!meta) {
      throw new BridgeError(404, "not_found", "not_found", "exec");
    }
    if (meta.status !== "running") {
      throw new BridgeError(409, "sandbox_not_running", "aborted", "exec");
    }

    const raw = await parseJsonObject(request, "exec");
    const argv = validateArgv(raw.argv);
    const cwd = validateExecCwd(raw.cwd);
    const execEnv = validateWriteOnlyEnv(raw.env, "exec");
    const timeoutMs =
      raw.timeout_ms === undefined
        ? DEFAULT_EXEC_TIMEOUT_MS
        : validatePositiveNumber(raw.timeout_ms, "exec");

    const container = this.requireContainer("exec");
    if (!container.running) {
      throw new BridgeError(409, "sandbox_not_running", "aborted", "exec");
    }

    const wantsSse = (request.headers.get("accept") ?? "").includes("text/event-stream");
    const guestPort = container.getTcpPort(GUEST_INTERNAL_PORT);

    const guestRes = await guestPort.fetch("http://container.internal/__internal/exec", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: wantsSse ? "text/event-stream" : "application/json",
      },
      body: JSON.stringify({
        argv,
        cwd,
        env: execEnv,
        timeout_ms: timeoutMs,
      }),
    });

    if (!guestRes.ok) {
      throw new BridgeError(502, "exec_failed", "provider_5xx", "exec");
    }

    if (wantsSse) {
      if (!guestRes.body) {
        throw new BridgeError(502, "exec_failed", "provider_5xx", "exec");
      }
      const scrubbedStream = createScrubbedSseStream(guestRes.body, startedAt);
      return new Response(scrubbedStream, {
        status: 200,
        headers: {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache",
          connection: "keep-alive",
        },
      });
    }

    const guestJson = (await guestRes.json()) as {
      exit_code?: unknown;
      stdout_b64?: unknown;
      stderr_b64?: unknown;
      timed_out?: unknown;
    };

    if (guestJson.timed_out === true) {
      throw new BridgeError(504, "exec_timeout", "exec_timeout", "exec");
    }

    if (
      typeof guestJson.exit_code !== "number" ||
      typeof guestJson.stdout_b64 !== "string" ||
      typeof guestJson.stderr_b64 !== "string"
    ) {
      throw new BridgeError(502, "exec_failed", "provider_5xx", "exec");
    }

    const body: ExecSandboxJsonResponseBody = {
      exit_code: guestJson.exit_code,
      stdout_b64: guestJson.stdout_b64,
      stderr_b64: guestJson.stderr_b64,
      exec_ms: Math.max(0, Date.now() - startedAt),
    };
    return jsonResponse(200, body);
  }

  private async handleFile(request: Request): Promise<Response> {
    const startedAt = Date.now();
    const workspacePath = request.headers.get("x-workspace-path") ?? "";
    if (
      !workspacePath.startsWith(`${WORKSPACE_ROOT}/`) ||
      workspacePath.includes("\0") ||
      workspacePath.split("/").some((s, idx) => (idx > 0 && s.length === 0) || s === "." || s === "..")
    ) {
      throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
    }

    const meta = await this.loadMeta();
    if (!meta) {
      throw new BridgeError(404, "not_found", "not_found", "file_io");
    }
    if (meta.status !== "running") {
      throw new BridgeError(409, "sandbox_not_running", "aborted", "file_io");
    }

    const container = this.requireContainer("file_io");
    if (!container.running) {
      throw new BridgeError(409, "sandbox_not_running", "aborted", "file_io");
    }
    const guestPort = container.getTcpPort(GUEST_INTERNAL_PORT);

    if (request.method === "PUT") {
      const rawBytes = new Uint8Array(await request.arrayBuffer());
      const putRes = await guestPort.fetch("http://container.internal/__internal/file", {
        method: "PUT",
        headers: {
          "content-type": "application/octet-stream",
          "x-workspace-path": workspacePath,
        },
        body: rawBytes,
      });
      if (putRes.status === 400) {
        throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
      }
      if (!putRes.ok) {
        throw new BridgeError(502, "file_io_failed", "file_io_error", "file_io");
      }

      const out: FileWriteResponseBody = {
        path: workspacePath,
        bytes_written: rawBytes.byteLength,
        file_io_ms: Math.max(0, Date.now() - startedAt),
      };
      return jsonResponse(200, out);
    }

    const getRes = await guestPort.fetch("http://container.internal/__internal/file", {
      method: "GET",
      headers: { "x-workspace-path": workspacePath },
    });

    if (getRes.status === 404) {
      throw new BridgeError(404, "file_not_found", "not_found", "file_io");
    }
    if (getRes.status === 400) {
      throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
    }
    if (!getRes.ok) {
      throw new BridgeError(502, "file_io_failed", "file_io_error", "file_io");
    }

    const bytes = new Uint8Array(await getRes.arrayBuffer());
    const ioMs = Math.max(0, Date.now() - startedAt);
    return new Response(bytes, {
      status: 200,
      headers: {
        "content-type": "application/octet-stream",
        "content-length": String(bytes.byteLength),
        "x-file-io-ms": String(ioMs),
      },
    });
  }

  private async handleDrain(): Promise<Response> {
    const startedAt = Date.now();
    const meta = await this.loadMeta();
    if (!meta) {
      throw new BridgeError(404, "not_found", "not_found", "drain");
    }
    if (meta.status === "stopped" || meta.status === "failed") {
      throw new BridgeError(409, "sandbox_not_running", "aborted", "drain");
    }

    const container = this.requireContainer("drain");
    if (container.running) {
      if (typeof container.signal === "function") {
        container.signal(15);
      }
      const guestPort = container.getTcpPort(GUEST_INTERNAL_PORT);
      const drainRes = await guestPort.fetch("http://container.internal/__internal/drain", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ drain_grace_seconds: meta.drain_grace_seconds }),
      });
      if (!drainRes.ok) {
        throw new BridgeError(502, "drain_failed", "provider_5xx", "drain");
      }
    }

    meta.status = "draining";
    await this.saveMeta(meta);
    await this.ctx.storage.setAlarm(
      Date.now() + Math.max(100, Math.round(meta.drain_grace_seconds * 1000)),
    );

    const out: DrainSandboxResponseBody = {
      status: "draining",
      drain_ms: Math.max(0, Date.now() - startedAt),
    };
    return jsonResponse(200, out);
  }

  private async handleDestroy(): Promise<Response> {
    const startedAt = Date.now();
    const meta = await this.loadMeta();
    if (!meta) {
      throw new BridgeError(404, "not_found", "not_found", "teardown");
    }

    const container = this.requireContainer("teardown");
    if (container.running) {
      await container.destroy();
    }

    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
    this.metaCache = null;

    const out: DeleteSandboxResponseBody = {
      deleted: true,
      teardown_ms: Math.max(0, Date.now() - startedAt),
    };
    return jsonResponse(200, out);
  }
}

/**
 * Re-frames guest SSE events so ONLY validated `stdout`, `stderr`, `exit`, and
 * scrubbed `error` frames reach the caller, even if the container stream throws
 * an exception containing guest secrets mid-flight.
 */
function createScrubbedSseStream(
  upstream: ReadableStream<Uint8Array>,
  startedAt: number,
): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  return new ReadableStream<Uint8Array>({
    async start(controller) {
      const reader = upstream.getReader();
      let buffer = "";

      const emitFrame = (eventName: string, payload: unknown) => {
        controller.enqueue(encoder.encode(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`));
      };

      const processBlock = (block: string) => {
        const trimmed = block.trim();
        if (!trimmed) {
          return;
        }
        let eventName = "message";
        const dataLines: string[] = [];
        for (const line of trimmed.split(/\r?\n/)) {
          if (line.startsWith("event:")) {
            eventName = line.slice("event:".length).trim();
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice("data:".length).trim());
          }
        }
        if (dataLines.length === 0) {
          return;
        }

        let parsed: Record<string, unknown>;
        try {
          parsed = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
        } catch {
          return;
        }

        if (
          (eventName === "stdout" || eventName === "stderr") &&
          typeof parsed.chunk_b64 === "string"
        ) {
          emitFrame(eventName, { chunk_b64: parsed.chunk_b64 });
          return;
        }

        if (eventName === "exit" && typeof parsed.exit_code === "number") {
          emitFrame("exit", {
            exit_code: parsed.exit_code,
            exec_ms: Math.max(0, Date.now() - startedAt),
          });
          return;
        }

        if (eventName === "error") {
          const codeHint = typeof parsed.code === "string" ? parsed.code : "";
          const bounded =
            codeHint === "exec_timeout"
              ? new BridgeError(504, "exec_timeout", "exec_timeout", "exec")
              : new BridgeError(502, "exec_failed", "provider_5xx", "exec");
          emitFrame("error", bounded.toScrubbedBody());
        }
      };

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            buffer += decoder.decode();
            break;
          }
          buffer += decoder.decode(value, { stream: true });
          let boundaryIdx = buffer.indexOf("\n\n");
          while (boundaryIdx !== -1) {
            const block = buffer.slice(0, boundaryIdx);
            buffer = buffer.slice(boundaryIdx + 2);
            processBlock(block);
            boundaryIdx = buffer.indexOf("\n\n");
          }
        }
        if (buffer.trim().length > 0) {
          processBlock(buffer);
        }
      } catch (err) {
        const scrubbed = classifyRuntimeError(err, "exec");
        emitFrame("error", scrubbed.toScrubbedBody());
      } finally {
        controller.close();
      }
    },
  });
}

function inferStepFromDoPath(pathname: string): DiagnosticStep {
  switch (pathname) {
    case "/provision":
      return "provision";
    case "/status":
      return "status";
    case "/exec":
      return "exec";
    case "/file":
      return "file_io";
    case "/drain":
      return "drain";
    case "/destroy":
      return "teardown";
    default:
      return "internal";
  }
}

async function parseJsonObject(
  request: Request,
  step: DiagnosticStep,
): Promise<Record<string, unknown>> {
  let parsed: unknown;
  try {
    parsed = await request.json();
  } catch {
    throw new BridgeError(400, "invalid_json", "invalid_request", step);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new BridgeError(400, "invalid_request", "invalid_request", step);
  }
  return parsed as Record<string, unknown>;
}

function parseSandboxMode(raw: unknown): SandboxMode {
  if (raw === "command" || raw === "worker") {
    return raw;
  }
  throw new BridgeError(400, "invalid_mode", "invalid_request", "provision");
}

function validateOptionalString(raw: unknown, step: DiagnosticStep): string | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  if (typeof raw !== "string" || raw.length === 0 || raw.includes("\0")) {
    throw new BridgeError(400, "invalid_request", "invalid_request", step);
  }
  return raw;
}

function validateOptionalStringArray(
  raw: unknown,
  mode: SandboxMode,
  step: DiagnosticStep,
): string[] | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  if (!Array.isArray(raw) || (mode === "worker" && raw.length === 0)) {
    throw new BridgeError(400, "invalid_request", "invalid_request", step);
  }
  if (
    raw.some(
      (item, index) =>
        typeof item !== "string" || item.includes("\0") || (index === 0 && item.length === 0),
    )
  ) {
    throw new BridgeError(400, "invalid_request", "invalid_request", step);
  }
  return raw as string[];
}

function validateArgv(raw: unknown): string[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new BridgeError(400, "invalid_request", "invalid_request", "exec");
  }
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i];
    if (typeof item !== "string" || item.includes("\0") || (i === 0 && item.length === 0)) {
      throw new BridgeError(400, "invalid_request", "invalid_request", "exec");
    }
  }
  return raw as string[];
}

function validatePositiveNumber(raw: unknown, step: DiagnosticStep): number {
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw <= 0) {
    throw new BridgeError(400, "invalid_request", "invalid_request", step);
  }
  return raw;
}

function validateOptionalPositiveNumber(raw: unknown, step: DiagnosticStep): number | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  return validatePositiveNumber(raw, step);
}

function validateNonNegativeNumber(raw: unknown, step: DiagnosticStep): number {
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) {
    throw new BridgeError(400, "invalid_request", "invalid_request", step);
  }
  return raw;
}
