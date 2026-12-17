import crypto from "node:crypto";
import http from "node:http";
import { SandboxFilesystemNotFoundError } from "modal";

const SANDBOX_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const MODAL_GPU_SPEC_PATTERN = /^(T4|L4|A10G|L40S|A100-40GB|A100-80GB|H100|H200|B200)(?::([1-8]))?$/i;

export function normalizeModalGpuSpec(raw) {
  if (raw === undefined || raw === null || raw === "") {
    return undefined;
  }
  if (typeof raw !== "string") {
    throw new BridgeHttpError(400, "capability_unsatisfied", "capability_gate");
  }
  const match = MODAL_GPU_SPEC_PATTERN.exec(raw.trim());
  if (!match) {
    throw new BridgeHttpError(400, "capability_unsatisfied", "capability_gate");
  }
  const sku = match[1].toUpperCase();
  const count = match[2] ? Number(match[2]) : 1;
  return count > 1 ? `${sku}:${count}` : sku;
}

export class BridgeHttpError extends Error {
  constructor(status, code, step) {
    super(`${code}:${step}`);
    this.status = status;
    this.code = code;
    this.step = step;
  }
}

export function verifyConstantTimeBearer(authHeader, expectedSecret) {
  if (typeof expectedSecret !== "string" || expectedSecret.trim().length === 0) {
    return false;
  }
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) {
    return false;
  }
  const provided = authHeader.slice("Bearer ".length).trim();
  if (provided.length === 0) {
    return false;
  }
  const expectedDigest = crypto.createHash("sha256").update(expectedSecret.trim()).digest();
  const providedDigest = crypto.createHash("sha256").update(provided).digest();
  return crypto.timingSafeEqual(expectedDigest, providedDigest);
}

export function validateSandboxId(raw) {
  let decoded;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    throw new BridgeHttpError(400, "invalid_request", "routing");
  }
  if (!SANDBOX_ID_PATTERN.test(decoded) || decoded === "." || decoded === "..") {
    throw new BridgeHttpError(400, "invalid_request", "routing");
  }
  return decoded;
}

export function resolveWorkspacePath(rawWildcard) {
  if (typeof rawWildcard !== "string" || rawWildcard.length === 0 || rawWildcard.endsWith("/")) {
    throw new BridgeHttpError(400, "file_io_error", "file_io");
  }
  const segments = [];
  for (const rawSeg of rawWildcard.split("/")) {
    let seg;
    try {
      seg = decodeURIComponent(rawSeg);
    } catch {
      throw new BridgeHttpError(400, "file_io_error", "file_io");
    }
    if (seg.includes("\0") || seg.includes("/")) {
      throw new BridgeHttpError(400, "file_io_error", "file_io");
    }
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      throw new BridgeHttpError(400, "file_io_error", "file_io");
    }
    segments.push(seg);
  }
  if (segments.length === 0) {
    throw new BridgeHttpError(400, "file_io_error", "file_io");
  }
  return `/workspace/${segments.join("/")}`;
}

const WINDOWS_IMAGE = "modal/base/windows-server:latest";
const WINDOWS_DEVICE = /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|CLOCK\$|(?:COM|LPT)[1-9¹²³])$/i;
const WINDOWS_WORKSPACE_CWD_RE = /^c:[\\/]workspace(?:[\\/](.*))?$/i;

function validateWindowsSegment(segment) {
  if (
    !segment ||
    segment === ".." ||
    /[\x00-\x1f<>:"\\/|?*]|[. ]$/.test(segment) ||
    WINDOWS_DEVICE.test(segment.split(".")[0].trimEnd())
  ) {
    throw new BridgeHttpError(400, "file_io_error", "file_io");
  }
}

// The Modal SDK maps /workspace to the Windows C: drive. Reject aliases before
// sending paths to Win32, including device names with space-padded extensions.
function windowsWorkspacePath(path, directory = false) {
  if (directory) {
    if (path == null || path === "") {
      return "/workspace";
    }
    if (typeof path !== "string" || /[\x00-\x1f]/.test(path)) {
      throw new BridgeHttpError(400, "file_io_error", "file_io");
    }
    let rel;
    const winRootMatch = WINDOWS_WORKSPACE_CWD_RE.exec(path);
    if (winRootMatch) {
      rel = winRootMatch[1] ?? "";
    } else if (path.startsWith("/")) {
      if (path === "/workspace") {
        rel = "";
      } else if (path.startsWith("/workspace/")) {
        rel = path.slice("/workspace/".length);
      } else {
        throw new BridgeHttpError(400, "file_io_error", "file_io");
      }
    } else if (path.startsWith("\\") || path.includes(":")) {
      throw new BridgeHttpError(400, "file_io_error", "file_io");
    } else {
      rel = path;
    }
    const segments = [];
    for (const segment of rel.split(/[\\/]/)) {
      if (segment === "" || segment === ".") continue;
      validateWindowsSegment(segment);
      segments.push(segment);
    }
    return segments.length === 0 ? "/workspace" : `/workspace/${segments.join("/")}`;
  }
  if (typeof path !== "string" || !path.startsWith("/workspace/")) {
    throw new BridgeHttpError(400, "file_io_error", "file_io");
  }
  for (const segment of path.slice("/workspace/".length).split("/")) {
    validateWindowsSegment(segment);
  }
  return path;
}

// Modal's Linux JS SDK rejects relative workdir values (e.g. `.`), so normalize
// relative directories into /workspace while keeping explicit absolute paths intact.
function posixWorkdirPath(raw) {
  if (raw == null || raw === "") {
    return undefined;
  }
  if (typeof raw !== "string" || raw.includes("\0")) {
    throw new BridgeHttpError(400, "file_io_error", "file_io");
  }
  if (raw.startsWith("/")) {
    if (raw.split("/").includes("..")) {
      throw new BridgeHttpError(400, "file_io_error", "file_io");
    }
    return raw.length > 1 ? raw.replace(/\/+$/, "") || "/" : raw;
  }
  const segments = [];
  for (const seg of raw.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      throw new BridgeHttpError(400, "file_io_error", "file_io");
    }
    segments.push(seg);
  }
  return segments.length === 0 ? "/workspace" : `/workspace/${segments.join("/")}`;
}

export function shellQuotePosix(arg) {
  const s = String(arg);
  if (/^[A-Za-z0-9_./:-]+$/.test(s)) return s;
  return `'${s.replaceAll("'", "'\"'\"'")}'`;
}

/**
 * Wraps a `ModalClient`-compatible backend, enforcing bounded `sb.poll()` integer-exit
 * convergence (`20 x 250ms` default) after `await sb.terminate()` because Modal's gVisor
 * runtime resolves `terminate()` before `SIGKILL` (`137`) propagates to `poll()`.
 */
export function createModalBridgeDriver({
  modalClient,
  windows = false,
  defaultAppName = "hourglass-sandboxes",
  teardownPollAttempts = 20,
  teardownPollIntervalMs = 250,
  exitWatchIntervalMs = 5,
  failedInitCleanupAttempts = 5,
  failedInitCleanupIntervalMs = 1000,
}) {
  if (!modalClient) {
    throw new Error("modalClient is required");
  }
  const sessions = new Map();

  async function createSandbox(body) {
    const started = performance.now();
    const mode = body.mode === "worker" ? "worker" : "command";
    const appName =
      typeof body.app_name === "string" && body.app_name.trim().length > 0
        ? body.app_name.trim()
        : defaultAppName;
    const env =
      body.env && typeof body.env === "object" && !Array.isArray(body.env) ? body.env : {};
    const gpu = normalizeModalGpuSpec(body.gpu);
    const requestedVcpu = Number(body.vcpu);
    const vcpu = Number.isFinite(requestedVcpu) && requestedVcpu > 0 ? requestedVcpu : 1;
    const memoryMiB = Number(body.memory_mb) > 0 ? Number(body.memory_mb) : 512;
    const createOpts = {
      timeoutMs: (Number(body.ttl_seconds) > 0 ? Number(body.ttl_seconds) : 300) * 1000,
      env,
    };
    let image;
    if (windows) {
      if (body.mode !== "command" || body.entrypoint != null || gpu ||
          (body.image != null && body.image !== WINDOWS_IMAGE) ||
          typeof body.enable_internet !== "boolean") {
        throw new BridgeHttpError(400, "capability_unsatisfied", "capability_gate");
      }
      // Windows uses vCPUs, a named image and an outbound policy. Legacy
      // blockNetwork is unsupported, and the default image starts the desktop.
      const { OutboundPolicy, OutboundRoute } = await import("modal");
      image = await modalClient.images.fromName(WINDOWS_IMAGE);
      createOpts.cpu = Math.max(0.125, vcpu);
      createOpts.memoryMiB = Math.max(2048, memoryMiB);
      if (!body.enable_internet) {
        createOpts.outboundPolicy = new OutboundPolicy({ routes: [OutboundRoute.any().block()] });
      }
    } else {
      const imageRef = typeof body.image === "string" && body.image.trim() ? body.image.trim() : "alpine:3.20";
      image = modalClient.images.fromRegistry(imageRef);
      createOpts.cpu = vcpu / 2; // Linux reserves physical cores, with two vCPUs per core.
      createOpts.memoryMiB = memoryMiB;
      createOpts.blockNetwork = body.enable_internet === false;
      if (gpu) createOpts.gpu = gpu;
      if (Array.isArray(body.entrypoint) && body.entrypoint.length > 0) {
        createOpts.command = body.entrypoint.map(String);
      } else if (mode === "command") {
        createOpts.command = ["/bin/sh", "-lc", "mkdir -p /workspace && sleep 3600"];
      }
    }
    const app = await modalClient.apps.fromName(appName, { createIfMissing: true });
    const sb = await modalClient.sandboxes.create(app, image, createOpts);
    const id = sb.sandboxId;
    const entry = {
      sb,
      mode,
      createdAt: performance.now(),
      ttlMs: createOpts.timeoutMs,
      stoppedAt: null,
      exitCode: null,
      watchTimer: null,
      activeDestroyCount: 0,
      waitActive: false,
      ensureExitWatcher: null,
    };
    function startPollExitWatcher() {
      if (
        exitWatchIntervalMs <= 0 ||
        typeof sb.poll !== "function" ||
        entry.watchTimer !== null ||
        entry.stoppedAt !== null ||
        entry.activeDestroyCount > 0
      ) {
        return;
      }
      let pollInFlight = false;
      const timer = setInterval(() => {
        if (pollInFlight || entry.stoppedAt !== null || entry.activeDestroyCount > 0) {
          return;
        }
        pollInFlight = true;
        Promise.resolve()
          .then(() => sb.poll())
          .then((code) => {
            latchSandboxExit(entry, code);
          })
          .catch(() => {})
          .finally(() => {
            pollInFlight = false;
          });
      }, exitWatchIntervalMs);
      timer.unref?.();
      entry.watchTimer = timer;
    }
    entry.ensureExitWatcher = startPollExitWatcher;

    if (typeof sb.wait === "function") {
      entry.waitActive = true;
      Promise.resolve()
        .then(() => sb.wait())
        .then((code) => {
          entry.waitActive = false;
          if (Number.isInteger(code)) {
            latchSandboxExit(entry, code);
          } else if (entry.stoppedAt === null) {
            startPollExitWatcher();
          }
        })
        .catch(() => {
          entry.waitActive = false;
          startPollExitWatcher();
        });
    } else {
      startPollExitWatcher();
    }
    sessions.set(id, entry);
    if (windows) {
      try {
        await sb.filesystem.makeDirectory("/workspace", { createParents: true });
      } catch (error) {
        try {
          await destroySandbox(id);
        } catch {
          scheduleFailedInitCleanup(id);
        }
        throw error;
      }
    }

    return {
      id,
      status: "running",
      cold_start: windows,
      provision_ms: Math.max(1, Math.round(performance.now() - started)),
    };
  }

  function requireSession(id, step) {
    const entry = sessions.get(id);
    if (!entry) {
      throw new BridgeHttpError(404, "not_found", step);
    }
    return entry;
  }

  async function execCommand(id, body) {
    const entry = requireSession(id, "exec");
    if (!Array.isArray(body.argv) || body.argv.length === 0 || !body.argv[0]) {
      throw new BridgeHttpError(400, "invalid_request", "exec");
    }
    // Both Linux and Windows use a binary SDK stream when the caller supplies stdin.
    // Distinguish an explicit empty stream (EOF) from an omitted input.
    let input;
    if (body.stdin_b64 !== undefined) {
      if (typeof body.stdin_b64 !== "string") {
        throw new BridgeHttpError(400, "invalid_request", "exec");
      }
      input = Buffer.from(body.stdin_b64, "base64");
      if (input.toString("base64") !== body.stdin_b64) {
        throw new BridgeHttpError(400, "invalid_request", "exec");
      }
    }
    const workdir = windows ? windowsWorkspacePath(body.cwd, true) : posixWorkdirPath(body.cwd);
    const binary = windows || input !== undefined;
    const preExecStopped = Number.isInteger(entry.exitCode) || entry.stoppedAt !== null;
    const started = performance.now();
    let procSpawned = false;
    try {
      const proc = await entry.sb.exec(body.argv.map(String), {
        ...(binary ? { mode: "binary" } : {}),
        ...(workdir !== undefined ? { workdir } : {}),
        env: body.env && typeof body.env === "object" ? body.env : undefined,
        timeoutMs: Number(body.timeout_ms) > 0 ? Number(body.timeout_ms) : undefined,
      });
      procSpawned = true;
      let stdinErr = null;
      async function sendInput() {
        if (input === undefined) return;
        try {
          if (input.length) await proc.stdin.writeBytes(input);
        } finally {
          await proc.stdin.close();
        }
      }
      const [stdoutText, stderrText, exitCode] = await Promise.all([
        binary ? proc.stdout.readBytes() : proc.stdout.readText(),
        binary ? proc.stderr.readBytes() : proc.stderr.readText(),
        proc.wait(),
        sendInput().catch((err) => {
          stdinErr = err;
        }),
      ]);
      if (stdinErr && !Number.isInteger(exitCode)) {
        throw stdinErr;
      }
      return {
        exit_code: exitCode,
        stdout_b64: Buffer.from(stdoutText, "utf8").toString("base64"),
        stderr_b64: Buffer.from(stderrText, "utf8").toString("base64"),
        exec_ms: Math.max(1, Math.round(performance.now() - started)),
      };
    } catch (err) {
      let executedMs = 0;
      if (!preExecStopped && (procSpawned || (entry.stoppedAt !== null && entry.stoppedAt > started))) {
        try {
          await observeStoppedDurationMs(id);
        } catch {
          // Best-effort stop probe only.
        }
        const lifetimeEnd = entry.createdAt + entry.ttlMs;
        const stopBound =
          entry.stoppedAt !== null
            ? Math.min(entry.stoppedAt, lifetimeEnd)
            : Math.min(performance.now(), lifetimeEnd);
        if (stopBound > started) {
          executedMs = Math.max(1, Math.round(stopBound - started));
        }
      }
      if (err && typeof err === "object") {
        err.hgExecDurationMs = executedMs;
      }
      throw err;
    }
  }

  async function writeFile(id, workspacePath, rawBuffer) {
    const entry = requireSession(id, "file_io");
    const started = performance.now();
    const dir = workspacePath.slice(0, workspacePath.lastIndexOf("/")) || "/workspace";
    if (windows) {
      windowsWorkspacePath(workspacePath);
      await entry.sb.filesystem.makeDirectory(dir, { createParents: true });
      await entry.sb.filesystem.writeBytes(rawBuffer, workspacePath);
      return { file_io_ms: Math.max(1, Math.round(performance.now() - started)) };
    }
    const b64 = Buffer.from(rawBuffer).toString("base64");
    const cmd = `mkdir -p ${shellQuotePosix(dir)} && printf '%s' ${shellQuotePosix(b64)} | base64 -d > ${shellQuotePosix(workspacePath)}`;
    const proc = await entry.sb.exec(["/bin/sh", "-c", cmd]);
    const exitCode = await proc.wait();
    if (exitCode !== 0) {
      throw new BridgeHttpError(502, "file_io_error", "file_io");
    }
    return { file_io_ms: Math.max(1, Math.round(performance.now() - started)) };
  }

  async function readFile(id, workspacePath) {
    const entry = requireSession(id, "file_io");
    const started = performance.now();
    if (windows) {
      const target = windowsWorkspacePath(workspacePath);
      let bytes;
      try {
        bytes = await entry.sb.filesystem.readBytes(target);
      } catch (err) {
        if (
          err instanceof SandboxFilesystemNotFoundError ||
          err?.name === "SandboxFilesystemNotFoundError" ||
          err?.name === "NotFoundError"
        ) {
          throw new BridgeHttpError(404, "file_io_error", "file_io");
        }
        throw err;
      }
      if (bytes === undefined || bytes === null) {
        throw new BridgeHttpError(404, "file_io_error", "file_io");
      }
      return { bytes: Buffer.from(bytes), file_io_ms: Math.max(1, Math.round(performance.now() - started)) };
    }
    const cmd = `test -f ${shellQuotePosix(workspacePath)} && base64 < ${shellQuotePosix(workspacePath)} | tr -d '\\r\\n'`;
    const proc = await entry.sb.exec(["/bin/sh", "-c", cmd]);
    const [stdoutText, exitCode] = await Promise.all([proc.stdout.readText(), proc.wait()]);
    if (exitCode !== 0) {
      throw new BridgeHttpError(404, "file_io_error", "file_io");
    }
    return {
      bytes: Buffer.from(stdoutText.trim(), "base64"),
      file_io_ms: Math.max(1, Math.round(performance.now() - started)),
    };
  }

  function latchSandboxExit(entry, code) {
    if (!Number.isInteger(code)) {
      return;
    }
    if (!Number.isInteger(entry.exitCode)) {
      entry.exitCode = code;
    }
    if (entry.stoppedAt === null) {
      entry.stoppedAt = performance.now();
    }
    if (entry.watchTimer !== null) {
      clearInterval(entry.watchTimer);
      entry.watchTimer = null;
    }
  }

  async function getStatus(id) {
    const entry = requireSession(id, "status");
    if (!Number.isInteger(entry.exitCode)) {
      const observed = await entry.sb.poll();
      latchSandboxExit(entry, observed);
    }
    const exitCode = entry.exitCode;
    const running = !Number.isInteger(exitCode);
    const effectiveEnd = entry.stoppedAt ?? performance.now();
    const rawActiveMs = Math.max(1, Math.round(effectiveEnd - entry.createdAt));
    const activeDurationMs = Math.min(rawActiveMs, entry.ttlMs);
    return {
      id,
      mode: entry.mode,
      status: running ? "running" : "stopped",
      exit_code: running ? null : exitCode,
      active_duration_ms: activeDurationMs,
    };
  }

  async function drainSandbox(id) {
    if (windows) throw new BridgeHttpError(400, "capability_unsatisfied", "capability_gate");
    const entry = requireSession(id, "drain");
    const started = performance.now();
    const proc = await entry.sb.exec(["/bin/sh", "-c", "kill -TERM 1 2>/dev/null || true"]);
    await proc.wait();
    return {
      status: "draining",
      drain_ms: Math.max(1, Math.round(performance.now() - started)),
    };
  }

  // A failed create cannot return its sandbox ID to the caller. Keep the session
  // until teardown is confirmed and retry transient failures a bounded number of
  // times; the sandbox TTL remains the final backstop if all attempts fail.
  function scheduleFailedInitCleanup(id) {
    let attempts = 0;
    const retry = () => {
      if (!sessions.has(id) || attempts >= failedInitCleanupAttempts) return;
      attempts += 1;
      void destroySandbox(id).catch(() => {
        if (sessions.has(id) && attempts < failedInitCleanupAttempts) {
          const timer = setTimeout(retry, failedInitCleanupIntervalMs);
          timer.unref?.();
        }
      });
    };
    const timer = setTimeout(retry, failedInitCleanupIntervalMs);
    timer.unref?.();
  }

  async function destroySandbox(id) {
    const entry = requireSession(id, "teardown");
    entry.activeDestroyCount += 1;
    if (entry.watchTimer !== null) {
      clearInterval(entry.watchTimer);
      entry.watchTimer = null;
    }
    const started = performance.now();
    try {
      await entry.sb.terminate();

      let confirmed = Number.isInteger(entry.exitCode);
      for (let attempt = 0; !confirmed && attempt < teardownPollAttempts; attempt++) {
        const pollExit = await entry.sb.poll();
        latchSandboxExit(entry, pollExit);
        if (Number.isInteger(entry.exitCode)) {
          confirmed = true;
          break;
        }
        if (attempt + 1 < teardownPollAttempts) {
          await new Promise((r) => setTimeout(r, teardownPollIntervalMs));
        }
      }

      if (!confirmed) {
        throw new BridgeHttpError(502, "teardown_unconfirmed", "teardown");
      }

      try {
        entry.sb.detach?.();
      } catch {
        // Ignore local gRPC stream detach cleanup errors after confirmed termination.
      }

      const effectiveEnd = entry.stoppedAt ?? performance.now();
      const rawActiveMs = Math.max(1, Math.round(effectiveEnd - entry.createdAt));
      const activeDurationMs = Math.min(rawActiveMs, entry.ttlMs);
      sessions.delete(id);
      return {
        destroyed: true,
        teardown_ms: Math.max(1, Math.round(performance.now() - started)),
        active_duration_ms: activeDurationMs,
      };
    } finally {
      entry.activeDestroyCount = Math.max(0, entry.activeDestroyCount - 1);
      if (
        entry.activeDestroyCount === 0 &&
        sessions.has(id) &&
        entry.stoppedAt === null &&
        !entry.waitActive
      ) {
        entry.ensureExitWatcher?.();
      }
    }
  }

  async function observeStoppedDurationMs(id) {
    const entry = sessions.get(id);
    if (!entry) {
      return null;
    }
    if (!Number.isInteger(entry.exitCode) && typeof entry.sb.poll === "function") {
      try {
        const observed = await entry.sb.poll();
        latchSandboxExit(entry, observed);
      } catch {
        // Fall through and check if a concurrent watcher latched `entry.exitCode`.
      }
    }
    if (!Number.isInteger(entry.exitCode)) {
      return null;
    }
    const effectiveEnd = entry.stoppedAt ?? performance.now();
    const rawActiveMs = Math.max(1, Math.round(effectiveEnd - entry.createdAt));
    return Math.min(rawActiveMs, entry.ttlMs);
  }

  return {
    createSandbox,
    execCommand,
    writeFile,
    readFile,
    getStatus,
    drainSandbox,
    destroySandbox,
    observeStoppedDurationMs,
  };
}

async function readRawBody(req, maxBytes = 10 * 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw new BridgeHttpError(413, "invalid_request", "file_io");
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

export function createModalBridgeRequestListener({ driver: linuxDriver, windowsDriver, apiKey }) {
  return async (req, res) => {
    let pathname = "/";
    let targetSandboxId = null;
    let driver = linuxDriver;
    try {
      const rawUrl = req.url || "/";
      // Reject raw `..` segments before URL normalization collapses them.
      if (rawUrl.split("?")[0].split("/").some((s) => s === ".." || s.toLowerCase() === "%2e%2e")) {
        throw new BridgeHttpError(400, "file_io_error", "file_io");
      }
      const url = new URL(rawUrl, "http://bridge.local");
      pathname = url.pathname;

      if (pathname === "/health") {
        if (req.method !== "GET") {
          throw new BridgeHttpError(405, "invalid_request", "routing");
        }
        sendJson(res, 200, { ok: true, provider: "modal" });
        return;
      }

      if (!verifyConstantTimeBearer(req.headers.authorization, apiKey)) {
        throw new BridgeHttpError(401, "auth_failed", "auth");
      }

      // Independent driver maps prevent cross-OS access, even with a known ID.
      if (pathname.startsWith("/v1/windows/")) {
        if (!windowsDriver) throw new BridgeHttpError(404, "not_found", "routing");
        driver = windowsDriver;
        pathname = pathname.replace("/v1/windows/", "/v1/");
      }
      if (pathname === "/v1/sandbox") {
        if (req.method !== "POST") {
          throw new BridgeHttpError(405, "invalid_request", "routing");
        }
        const raw = await readRawBody(req);
        let parsed;
        try {
          parsed = JSON.parse(raw.toString("utf8"));
        } catch {
          throw new BridgeHttpError(400, "invalid_request", "provision");
        }
        const created = await driver.createSandbox(parsed);
        sendJson(res, 201, created);
        return;
      }

      if (!pathname.startsWith("/v1/sandbox/")) {
        throw new BridgeHttpError(404, "not_found", "routing");
      }

      const rest = pathname.slice("/v1/sandbox/".length);
      const slashIdx = rest.indexOf("/");
      if (slashIdx === -1) {
        const id = validateSandboxId(rest);
        targetSandboxId = id;
        if (req.method === "GET") {
          sendJson(res, 200, await driver.getStatus(id));
          return;
        }
        if (req.method === "DELETE") {
          sendJson(res, 200, await driver.destroySandbox(id));
          return;
        }
        throw new BridgeHttpError(405, "invalid_request", "routing");
      }

      const id = validateSandboxId(rest.slice(0, slashIdx));
      targetSandboxId = id;
      const subroute = rest.slice(slashIdx + 1);

      if (subroute === "exec" && req.method === "POST") {
        const raw = await readRawBody(req);
        const body = JSON.parse(raw.toString("utf8"));
        const result = await driver.execCommand(id, body);
        if ((req.headers.accept || "").includes("text/event-stream")) {
          res.writeHead(200, {
            "content-type": "text/event-stream; charset=utf-8",
            "cache-control": "no-cache",
          });
          if (result.stdout_b64) {
            res.write(`event: stdout\ndata: ${JSON.stringify({ data_b64: result.stdout_b64 })}\n\n`);
          }
          if (result.stderr_b64) {
            res.write(`event: stderr\ndata: ${JSON.stringify({ data_b64: result.stderr_b64 })}\n\n`);
          }
          res.write(`event: exit\ndata: ${JSON.stringify({ exit_code: result.exit_code })}\n\n`);
          res.end();
          return;
        }
        sendJson(res, 200, result);
        return;
      }

      if (subroute === "drain" && req.method === "POST") {
        sendJson(res, 200, await driver.drainSandbox(id));
        return;
      }

      if (subroute === "file" || subroute.startsWith("file/")) {
        const wildcard = subroute === "file" ? "" : subroute.slice("file/".length);
        const wsPath = resolveWorkspacePath(wildcard);
        if (req.method === "PUT") {
          const raw = await readRawBody(req);
          sendJson(res, 200, await driver.writeFile(id, wsPath, raw));
          return;
        }
        if (req.method === "GET") {
          const out = await driver.readFile(id, wsPath);
          res.writeHead(200, {
            "content-type": "application/octet-stream",
            "content-length": out.bytes.length,
            "x-file-io-ms": String(out.file_io_ms),
          });
          res.end(out.bytes);
          return;
        }
      }

      throw new BridgeHttpError(404, "not_found", "routing");
    } catch (err) {
      let stoppedMeta = {};
      if (targetSandboxId && typeof driver.observeStoppedDurationMs === "function") {
        try {
          const stoppedActiveMs = await driver.observeStoppedDurationMs(targetSandboxId);
          if (Number.isInteger(stoppedActiveMs) && stoppedActiveMs > 0) {
            stoppedMeta = {
              sandbox_stopped: true,
              active_duration_ms: stoppedActiveMs,
            };
          }
        } catch {
          // Best-effort stop probe only.
        }
      }
      const execMeta = Number.isInteger(err?.hgExecDurationMs)
        ? { exec_ms: err.hgExecDurationMs }
        : {};
      if (err instanceof BridgeHttpError) {
        sendJson(res, err.status, {
          error: err.code,
          failure_code: err.code,
          diagnostic_step: err.step,
          ...stoppedMeta,
          ...execMeta,
        });
        return;
      }
      // Scrubbed generic 502 error — never echo raw Modal gRPC messages or tokens.
      const step = pathname.includes("/file")
        ? "file_io"
        : pathname.endsWith("/exec")
          ? "exec"
          : pathname === "/v1/sandbox"
            ? "provision"
            : "internal";
      sendJson(res, 502, {
        error: "provider_5xx",
        failure_code: "provider_5xx",
        diagnostic_step: step,
        ...stoppedMeta,
        ...execMeta,
      });
    }
  };
}

export function createModalBridgeHttpServer(options) {
  return http.createServer(createModalBridgeRequestListener(options));
}
