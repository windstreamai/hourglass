import { verifyBearerAuth } from "./auth.ts";
import { SandboxContainer } from "./container-do.ts";
import { resolveWorkspacePath, validateSandboxId } from "./paths.ts";
import { BridgeError, jsonResponse, scrubbedErrorResponse } from "./scrub.ts";
import type { BridgeEnv, DiagnosticStep } from "./types.ts";

export { SandboxContainer };
export type { BridgeEnv };

function generateSandboxId(): string {
  return `sbx_${crypto.randomUUID().replace(/-/g, "")}`;
}

async function routeV1Request(request: Request, env: BridgeEnv, pathname: string): Promise<Response> {
  const authorized = await verifyBearerAuth(
    request.headers.get("authorization"),
    env.SANDBOX_API_KEY,
  );
  if (!authorized) {
    throw new BridgeError(401, "unauthorized", "auth_failed", "auth");
  }

  if (pathname === "/v1/sandbox") {
    if (request.method !== "POST") {
      throw new BridgeError(405, "method_not_allowed", "invalid_request", "routing");
    }
    let bodyObj: Record<string, unknown>;
    try {
      const parsed = (await request.json()) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new BridgeError(400, "invalid_request", "invalid_request", "provision");
      }
      bodyObj = parsed as Record<string, unknown>;
    } catch (err) {
      if (err instanceof BridgeError) {
        throw err;
      }
      throw new BridgeError(400, "invalid_json", "invalid_request", "provision");
    }

    const sandboxId =
      typeof bodyObj.id === "string" && bodyObj.id.length > 0
        ? validateSandboxId(bodyObj.id)
        : generateSandboxId();

    const stub = env.SANDBOX_CONTAINER.get(env.SANDBOX_CONTAINER.idFromName(sandboxId));
    return await stub.fetch("http://do.internal/provision", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...bodyObj, id: sandboxId }),
    });
  }

  if (!pathname.startsWith("/v1/sandbox/")) {
    // Catch `PUT` / `GET` path-traversal attempts whose `..` segments collapsed above `/v1/sandbox/:id/file/`.
    if (request.method === "PUT") {
      throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
    }
    throw new BridgeError(404, "not_found", "not_found", "routing");
  }

  const rest = pathname.slice("/v1/sandbox/".length);
  const slashIndex = rest.indexOf("/");

  if (slashIndex === -1) {
    if (request.method === "PUT") {
      throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
    }
    const sandboxId = validateSandboxId(rest);
    const stub = env.SANDBOX_CONTAINER.get(env.SANDBOX_CONTAINER.idFromName(sandboxId));

    if (request.method === "GET") {
      return await stub.fetch("http://do.internal/status", { method: "GET" });
    }
    if (request.method === "DELETE") {
      return await stub.fetch("http://do.internal/destroy", { method: "DELETE" });
    }
    throw new BridgeError(405, "method_not_allowed", "invalid_request", "routing");
  }

  const rawIdSegment = rest.slice(0, slashIndex);
  const subroute = rest.slice(slashIndex + 1);
  const sandboxId = validateSandboxId(rawIdSegment);
  const stub = env.SANDBOX_CONTAINER.get(env.SANDBOX_CONTAINER.idFromName(sandboxId));

  if (subroute === "exec") {
    if (request.method !== "POST") {
      throw new BridgeError(405, "method_not_allowed", "invalid_request", "routing");
    }
    return await stub.fetch("http://do.internal/exec", {
      method: "POST",
      headers: {
        "content-type": request.headers.get("content-type") ?? "application/json",
        accept: request.headers.get("accept") ?? "application/json",
      },
      body: await request.arrayBuffer(),
    });
  }

  if (subroute === "drain") {
    if (request.method !== "POST") {
      throw new BridgeError(405, "method_not_allowed", "invalid_request", "routing");
    }
    return await stub.fetch("http://do.internal/drain", { method: "POST" });
  }

  if (subroute === "file" || subroute.startsWith("file/")) {
    if (request.method !== "PUT" && request.method !== "GET") {
      throw new BridgeError(405, "method_not_allowed", "invalid_request", "routing");
    }
    const rawWildcard = subroute === "file" ? "" : subroute.slice("file/".length);
    const workspacePath = resolveWorkspacePath(rawWildcard);
    return await stub.fetch("http://do.internal/file", {
      method: request.method,
      headers: {
        "content-type": "application/octet-stream",
        "x-workspace-path": workspacePath,
      },
      body: request.method === "PUT" ? await request.arrayBuffer() : undefined,
    });
  }

  // Any `GET` or `PUT` subroute under `/v1/sandbox/:id/*` outside `file/*`
  // (e.g. WHATWG-collapsed `/v1/sandbox/:id/file/../etc/passwd`) is rejected as `invalid_path`.
  if (request.method === "PUT" || request.method === "GET") {
    throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
  }

  throw new BridgeError(404, "not_found", "not_found", "routing");
}

function inferTopLevelStep(pathname: string): DiagnosticStep {
  if (pathname.includes("/file")) {
    return "file_io";
  }
  if (pathname.endsWith("/exec")) {
    return "exec";
  }
  if (pathname.endsWith("/drain")) {
    return "drain";
  }
  if (pathname === "/v1/sandbox") {
    return "provision";
  }
  return "internal";
}

const worker = {
  async fetch(request: Request, env: BridgeEnv): Promise<Response> {
    let pathname = "/";
    try {
      const url = new URL(request.url);
      pathname = url.pathname;

      if (pathname === "/health") {
        if (request.method !== "GET") {
          throw new BridgeError(405, "method_not_allowed", "invalid_request", "routing");
        }
        return jsonResponse(200, { ok: true });
      }

      if (pathname === "/v1" || pathname.startsWith("/v1/")) {
        return await routeV1Request(request, env, pathname);
      }

      throw new BridgeError(404, "not_found", "not_found", "routing");
    } catch (err) {
      return scrubbedErrorResponse(err, inferTopLevelStep(pathname));
    }
  },
};

export default worker;
