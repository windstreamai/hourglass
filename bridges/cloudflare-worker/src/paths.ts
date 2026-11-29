import { BridgeError } from "./scrub.ts";

export const WORKSPACE_ROOT = "/workspace";

const SANDBOX_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/;

/**
 * Validates a `:id` path parameter so sandbox identifiers cannot contain
 * traversal sequences, whitespace, or control characters.
 */
export function validateSandboxId(rawSegment: string): string {
  if (!rawSegment || rawSegment.includes("%00") || rawSegment.includes("\0")) {
    throw new BridgeError(400, "invalid_request", "invalid_request", "routing");
  }
  if (rawSegment.includes(".") || /%2e|%2f|%5c/i.test(rawSegment)) {
    throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawSegment);
  } catch {
    throw new BridgeError(400, "invalid_request", "invalid_request", "routing");
  }
  if (!SANDBOX_ID_PATTERN.test(decoded)) {
    throw new BridgeError(400, "invalid_request", "invalid_request", "routing");
  }
  return decoded;
}

/**
 * Resolves the raw wildcard suffix of `/v1/sandbox/:id/file/*` strictly under
 * `/workspace`.
 *
 * Rejects empty paths, `.` or `..` traversal segments (raw or percent-encoded),
 * leading `/` absolute escapes (`//etc/passwd` or `%2fetc%2fpasswd`),
 * backslashes (`\` or `%5c`), and null bytes (`\0` or `%00`) with:
 * `400 {"error": "invalid_path", "code": "invalid_request", "step": "file_io"}`.
 */
export function resolveWorkspacePath(rawWildcardSuffix: string): string {
  if (
    typeof rawWildcardSuffix !== "string" ||
    rawWildcardSuffix.length === 0 ||
    rawWildcardSuffix.includes("\0") ||
    /%00/i.test(rawWildcardSuffix)
  ) {
    throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(rawWildcardSuffix);
  } catch {
    throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
  }

  if (
    decoded.length === 0 ||
    decoded.includes("\0") ||
    decoded.includes("\\") ||
    decoded.startsWith("/")
  ) {
    throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
  }

  const segments = decoded.split("/");
  if (segments.length === 0) {
    throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
  }

  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
    }
  }

  const canonical = `${WORKSPACE_ROOT}/${segments.join("/")}`;
  if (!canonical.startsWith(`${WORKSPACE_ROOT}/`)) {
    throw new BridgeError(400, "invalid_path", "invalid_request", "file_io");
  }
  return canonical;
}

/**
 * Validates optional `exec.cwd` so commands default to `/workspace` and never
 * contain null bytes.
 */
export function validateExecCwd(cwd: unknown): string {
  if (cwd === undefined || cwd === null) {
    return WORKSPACE_ROOT;
  }
  if (typeof cwd !== "string" || cwd.length === 0 || cwd.includes("\0")) {
    throw new BridgeError(400, "invalid_request", "invalid_request", "exec");
  }
  if (cwd === WORKSPACE_ROOT) {
    return WORKSPACE_ROOT;
  }
  if (cwd.startsWith(`${WORKSPACE_ROOT}/`)) {
    const suffix = cwd.slice(`${WORKSPACE_ROOT}/`.length);
    return resolveWorkspacePathForExec(suffix);
  }
  if (cwd.startsWith("/")) {
    throw new BridgeError(400, "invalid_request", "invalid_request", "exec");
  }
  return resolveWorkspacePathForExec(cwd);
}

function resolveWorkspacePathForExec(relPath: string): string {
  if (relPath.length === 0 || relPath.includes("\0") || relPath.includes("\\")) {
    throw new BridgeError(400, "invalid_request", "invalid_request", "exec");
  }
  const segments = relPath.split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new BridgeError(400, "invalid_request", "invalid_request", "exec");
    }
  }
  return `${WORKSPACE_ROOT}/${segments.join("/")}`;
}
