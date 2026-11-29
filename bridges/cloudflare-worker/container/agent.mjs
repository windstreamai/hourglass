import { spawn } from "node:child_process";
import * as fs from "node:fs/promises";
import * as http from "node:http";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const WORKSPACE_ROOT = "/workspace";
const GUEST_PORT = 8080;

/**
 * Resolve and confine a guest path strictly inside `rootDir` (defaults to `/workspace`).
 */
export function resolveConfinedFsPath(workspacePath, rootDir = WORKSPACE_ROOT) {
  if (typeof workspacePath !== "string" || workspacePath.includes("\0")) {
    throw new Error("invalid_path");
  }
  const prefix = `${WORKSPACE_ROOT}/`;
  if (!workspacePath.startsWith(prefix)) {
    throw new Error("invalid_path");
  }
  const rel = workspacePath.slice(prefix.length);
  if (rel.length === 0 || rel.includes("\\")) {
    throw new Error("invalid_path");
  }
  const segments = rel.split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new Error("invalid_path");
    }
  }
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(resolvedRoot, ...segments);
  if (
    resolvedTarget !== resolvedRoot &&
    !resolvedTarget.startsWith(`${resolvedRoot}${path.sep}`)
  ) {
    throw new Error("invalid_path");
  }
  return resolvedTarget;
}

/**
 * Create an in-container HTTP request handler bound to `rootDir`.
 * Guest `env` is write-only: injected solely into spawned child processes and
 * never returned in status or error payloads.
 */
export function createGuestAgentState(rootDir = WORKSPACE_ROOT) {
  let mode = "command";
  let status = "running";
  let exitCode = null;
  let baseEnv = Object.create(null);
  let workerChild = null;

  async function ensureInsideRealRoot(targetPath) {
    const realRoot = await fs.realpath(rootDir);
    let current = path.dirname(targetPath);
    while (true) {
      try {
        const realParent = await fs.realpath(current);
        if (
          realParent !== realRoot &&
          !realParent.startsWith(`${realRoot}${path.sep}`)
        ) {
          throw new Error("invalid_path");
        }
        break;
      } catch (err) {
        if (err && err.message === "invalid_path") {
          throw err;
        }
        const next = path.dirname(current);
        if (next === current) {
          break;
        }
        current = next;
      }
    }
  }

  function buildSpawnEnv(extraEnv) {
    const merged = Object.create(null);
    merged.PATH = process.env.PATH || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    merged.HOME = rootDir;
    for (const [k, v] of Object.entries(baseEnv)) {
      if (typeof v === "string") {
        merged[k] = v;
      }
    }
    if (extraEnv && typeof extraEnv === "object") {
      for (const [k, v] of Object.entries(extraEnv)) {
        if (typeof v === "string") {
          merged[k] = v;
        }
      }
    }
    return merged;
  }

  async function init(payload) {
    mode = payload.mode === "worker" ? "worker" : "command";
    status = "running";
    exitCode = null;
    baseEnv = Object.create(null);
    if (payload.env && typeof payload.env === "object") {
      for (const [k, v] of Object.entries(payload.env)) {
        if (typeof v === "string") {
          baseEnv[k] = v;
        }
      }
    }

    if (mode === "worker" && Array.isArray(payload.entrypoint) && payload.entrypoint.length > 0) {
      const [cmd, ...args] = payload.entrypoint;
      const child = spawn(cmd, args, {
        cwd: rootDir,
        env: buildSpawnEnv(undefined),
        stdio: ["ignore", "ignore", "ignore"],
      });
      workerChild = child;
      child.on("exit", (code, signal) => {
        exitCode = typeof code === "number" ? code : signal ? 128 : 1;
        status = exitCode === 0 || status === "draining" ? "stopped" : "failed";
        workerChild = null;
      });
      child.on("error", () => {
        exitCode = 127;
        status = "failed";
        workerChild = null;
      });
    }

    return { ok: true, status };
  }

  function getStatus() {
    return { mode, status, exit_code: exitCode };
  }

  async function drain(graceSeconds = 10) {
    status = "draining";
    if (workerChild && workerChild.exitCode === null) {
      const child = workerChild;
      child.kill("SIGTERM");
      const timeoutMs = Math.max(50, Math.min(30_000, Number(graceSeconds) * 1000));
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {
            // Ignore already exited child.
          }
          resolve();
        }, timeoutMs);
        child.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    return { status: "draining", exit_code: exitCode };
  }

  async function shutdown() {
    if (workerChild && workerChild.exitCode === null) {
      try {
        workerChild.kill("SIGKILL");
      } catch {
        // Ignore already exited child.
      }
      workerChild = null;
    }
    baseEnv = Object.create(null);
    status = "stopped";
  }

  return {
    rootDir,
    init,
    getStatus,
    drain,
    shutdown,
    buildSpawnEnv,
    ensureInsideRealRoot,
  };
}

function readBodyBuffer(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
  });
  res.end(body);
}

export function createGuestHttpServer(rootDir = WORKSPACE_ROOT) {
  const agent = createGuestAgentState(rootDir);

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://container.internal");
      if (req.method === "GET" && url.pathname === "/__internal/health") {
        return sendJson(res, 200, { ok: true });
      }

      if (req.method === "POST" && url.pathname === "/__internal/init") {
        const raw = await readBodyBuffer(req);
        const payload = JSON.parse(raw.toString("utf8"));
        const out = await agent.init(payload);
        return sendJson(res, 200, out);
      }

      if (req.method === "GET" && url.pathname === "/__internal/status") {
        return sendJson(res, 200, agent.getStatus());
      }

      if (req.method === "POST" && url.pathname === "/__internal/exec") {
        const raw = await readBodyBuffer(req);
        const payload = JSON.parse(raw.toString("utf8"));
        const [cmd, ...args] = payload.argv;
        const cwd =
          typeof payload.cwd === "string" && payload.cwd.length > 0
            ? payload.cwd === WORKSPACE_ROOT
              ? agent.rootDir
              : resolveConfinedFsPath(
                  payload.cwd.startsWith(`${WORKSPACE_ROOT}/`)
                    ? payload.cwd
                    : `${WORKSPACE_ROOT}/${payload.cwd.replace(/^\/+/, "")}`,
                  agent.rootDir,
                )
            : agent.rootDir;
        const timeoutMs =
          typeof payload.timeout_ms === "number" && payload.timeout_ms > 0
            ? payload.timeout_ms
            : 30_000;
        const wantsSse = (req.headers.accept || "").includes("text/event-stream");
        const startedAt = Date.now();

        const child = spawn(cmd, args, {
          cwd,
          env: agent.buildSpawnEnv(payload.env),
          stdio: ["ignore", "pipe", "pipe"],
        });

        if (wantsSse) {
          res.writeHead(200, {
            "content-type": "text/event-stream; charset=utf-8",
            "cache-control": "no-cache",
            connection: "keep-alive",
          });
          let timedOut = false;
          const timer = setTimeout(() => {
            timedOut = true;
            try {
              child.kill("SIGKILL");
            } catch {
              // Ignore
            }
          }, timeoutMs);

          child.stdout.on("data", (chunk) => {
            res.write(
              `event: stdout\ndata: ${JSON.stringify({ chunk_b64: Buffer.from(chunk).toString("base64") })}\n\n`,
            );
          });
          child.stderr.on("data", (chunk) => {
            res.write(
              `event: stderr\ndata: ${JSON.stringify({ chunk_b64: Buffer.from(chunk).toString("base64") })}\n\n`,
            );
          });
          child.on("error", () => {
            clearTimeout(timer);
            res.write(
              `event: error\ndata: ${JSON.stringify({ error: "exec_failed", code: "provider_5xx", step: "exec" })}\n\n`,
            );
            res.end();
          });
          child.on("close", (code) => {
            clearTimeout(timer);
            if (timedOut) {
              res.write(
                `event: error\ndata: ${JSON.stringify({ error: "exec_timeout", code: "exec_timeout", step: "exec" })}\n\n`,
              );
            } else {
              res.write(
                `event: exit\ndata: ${JSON.stringify({ exit_code: typeof code === "number" ? code : 1, exec_ms: Math.max(0, Date.now() - startedAt) })}\n\n`,
              );
            }
            res.end();
          });
          return;
        }

        const stdoutChunks = [];
        const stderrChunks = [];
        let timedOut = false;
        const timer = setTimeout(() => {
          timedOut = true;
          try {
            child.kill("SIGKILL");
          } catch {
            // Ignore
          }
        }, timeoutMs);

        child.stdout.on("data", (chunk) => stdoutChunks.push(chunk));
        child.stderr.on("data", (chunk) => stderrChunks.push(chunk));

        const exitCode = await new Promise((resolve, reject) => {
          child.on("error", reject);
          child.on("close", (code) => resolve(typeof code === "number" ? code : 1));
        }).finally(() => clearTimeout(timer));

        return sendJson(res, 200, {
          exit_code: exitCode,
          stdout_b64: Buffer.concat(stdoutChunks).toString("base64"),
          stderr_b64: Buffer.concat(stderrChunks).toString("base64"),
          timed_out: timedOut,
          exec_ms: Math.max(0, Date.now() - startedAt),
        });
      }

      if (url.pathname === "/__internal/file") {
        const workspacePath = req.headers["x-workspace-path"];
        const fsTarget = resolveConfinedFsPath(workspacePath, agent.rootDir);
        await agent.ensureInsideRealRoot(fsTarget);

        if (req.method === "PUT") {
          const data = await readBodyBuffer(req);
          await fs.mkdir(path.dirname(fsTarget), { recursive: true });
          await fs.writeFile(fsTarget, data);
          return sendJson(res, 200, { bytes_written: data.byteLength });
        }

        if (req.method === "GET") {
          try {
            const realFile = await fs.realpath(fsTarget);
            const realRoot = await fs.realpath(agent.rootDir);
            if (!realFile.startsWith(`${realRoot}${path.sep}`)) {
              return sendJson(res, 400, { error: "invalid_path" });
            }
            const data = await fs.readFile(realFile);
            res.writeHead(200, {
              "content-type": "application/octet-stream",
              "content-length": data.byteLength,
            });
            res.end(data);
            return;
          } catch (err) {
            if (err && err.code === "ENOENT") {
              return sendJson(res, 404, { error: "file_not_found" });
            }
            throw err;
          }
        }
      }

      if (req.method === "POST" && url.pathname === "/__internal/drain") {
        const raw = await readBodyBuffer(req);
        const payload = raw.byteLength > 0 ? JSON.parse(raw.toString("utf8")) : {};
        const out = await agent.drain(payload.drain_grace_seconds);
        return sendJson(res, 200, out);
      }

      if (req.method === "POST" && url.pathname === "/__internal/shutdown") {
        await agent.shutdown();
        return sendJson(res, 200, { stopped: true });
      }

      return sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      if (err && err.message === "invalid_path") {
        return sendJson(res, 400, { error: "invalid_path" });
      }
      return sendJson(res, 500, { error: "container_error" });
    }
  });
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  await fs.mkdir(WORKSPACE_ROOT, { recursive: true });
  const server = createGuestHttpServer(WORKSPACE_ROOT);
  server.listen(GUEST_PORT, "0.0.0.0");
}
