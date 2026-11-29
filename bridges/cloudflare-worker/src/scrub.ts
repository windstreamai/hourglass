import type {
  BoundedErrorCode,
  BoundedErrorName,
  DiagnosticStep,
  ScrubbedErrorBody,
} from "./types.ts";

const ALLOWED_ERROR_NAMES = new Set<BoundedErrorName>([
  "unauthorized",
  "invalid_json",
  "invalid_request",
  "invalid_path",
  "invalid_mode",
  "not_found",
  "method_not_allowed",
  "sandbox_exists",
  "sandbox_not_running",
  "provision_failed",
  "provision_timeout",
  "image_pull_failed",
  "worker_never_ready",
  "worker_entrypoint_failed",
  "exec_failed",
  "exec_timeout",
  "oom_killed",
  "network_blocked",
  "quota_exceeded",
  "file_not_found",
  "file_io_failed",
  "drain_failed",
  "drain_deadline_exceeded",
  "teardown_failed",
  "container_error",
  "internal_error",
]);

const ALLOWED_ERROR_CODES = new Set<BoundedErrorCode>([
  "auth_failed",
  "invalid_request",
  "not_found",
  "quota_exceeded",
  "capability_unsatisfied",
  "image_pull_failed",
  "provision_timeout",
  "exec_timeout",
  "file_io_error",
  "worker_never_ready",
  "drain_deadline_exceeded",
  "worker_entrypoint_failed",
  "oom_killed",
  "network_blocked",
  "provider_5xx",
  "aborted",
  "internal_error",
]);

const ALLOWED_STEPS = new Set<DiagnosticStep>([
  "auth",
  "routing",
  "provision",
  "status",
  "exec",
  "file_io",
  "drain",
  "teardown",
  "internal",
]);

/**
 * Bounded error whose `error`, `code`, and `step` fields are runtime-checked
 * against closed static allowlists so dynamic/untrusted exception text can
 * never leak into HTTP or SSE responses.
 */
export class BridgeError extends Error {
  public readonly status: number;
  public readonly errorName: BoundedErrorName;
  public readonly code: BoundedErrorCode;
  public readonly step: DiagnosticStep;

  constructor(
    status: number,
    errorName: BoundedErrorName,
    code: BoundedErrorCode,
    step: DiagnosticStep,
  ) {
    const safeError: BoundedErrorName = ALLOWED_ERROR_NAMES.has(errorName)
      ? errorName
      : "internal_error";
    const safeCode: BoundedErrorCode = ALLOWED_ERROR_CODES.has(code)
      ? code
      : "internal_error";
    const safeStep: DiagnosticStep = ALLOWED_STEPS.has(step) ? step : "internal";
    super(`${safeStep}:${safeCode}:${safeError}`);
    this.name = "BridgeError";
    this.status = status;
    this.errorName = safeError;
    this.code = safeCode;
    this.step = safeStep;
  }

  toScrubbedBody(): ScrubbedErrorBody {
    return {
      error: this.errorName,
      code: this.code,
      step: this.step,
    };
  }
}

/**
 * Classifies an arbitrary thrown container/runtime exception into a bounded
 * `BridgeError` without copying any substring of `err.message` or `err.stack`.
 */
export function classifyRuntimeError(err: unknown, step: DiagnosticStep): BridgeError {
  if (err instanceof BridgeError) {
    return err;
  }

  const rawTag =
    err instanceof Error && typeof err.message === "string"
      ? err.message.toLowerCase()
      : "";

  if (rawTag.includes("timeout") || rawTag.includes("timed out") || rawTag.includes("deadline")) {
    if (step === "provision") {
      return new BridgeError(504, "provision_timeout", "provision_timeout", step);
    }
    if (step === "exec") {
      return new BridgeError(504, "exec_timeout", "exec_timeout", step);
    }
    if (step === "drain") {
      return new BridgeError(504, "drain_deadline_exceeded", "drain_deadline_exceeded", step);
    }
  }

  if (rawTag.includes("entrypoint")) {
    return new BridgeError(502, "worker_entrypoint_failed", "worker_entrypoint_failed", step);
  }

  if (rawTag.includes("oom") || rawTag.includes("out of memory")) {
    return new BridgeError(502, "oom_killed", "oom_killed", step);
  }

  if (rawTag.includes("quota") || rawTag.includes("max_instances") || rawTag.includes("rate limit")) {
    return new BridgeError(429, "quota_exceeded", "quota_exceeded", step);
  }

  if (rawTag.includes("image") && rawTag.includes("pull")) {
    return new BridgeError(502, "image_pull_failed", "image_pull_failed", step);
  }

  if (rawTag.includes("network") && rawTag.includes("block")) {
    return new BridgeError(502, "network_blocked", "network_blocked", step);
  }

  if (step === "file_io") {
    return new BridgeError(502, "file_io_failed", "file_io_error", step);
  }

  return new BridgeError(502, "container_error", "provider_5xx", step);
}

/**
 * Validates write-only guest `env` maps (`Record<string, string>`), returning a
 * clean prototype-free copy for one-shot container injection.
 */
export function validateWriteOnlyEnv(
  rawEnv: unknown,
  step: DiagnosticStep,
): Record<string, string> | undefined {
  if (rawEnv === undefined || rawEnv === null) {
    return undefined;
  }
  if (typeof rawEnv !== "object" || Array.isArray(rawEnv)) {
    throw new BridgeError(400, "invalid_request", "invalid_request", step);
  }
  const clean: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [key, value] of Object.entries(rawEnv as Record<string, unknown>)) {
    if (
      typeof key !== "string" ||
      key.length === 0 ||
      key.includes("\0") ||
      key.includes("=") ||
      typeof value !== "string" ||
      value.includes("\0")
    ) {
      throw new BridgeError(400, "invalid_request", "invalid_request", step);
    }
    clean[key] = value;
  }
  return clean;
}

export function jsonResponse(status: number, body: unknown, extraHeaders?: HeadersInit): Response {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(body), { status, headers });
}

export function scrubbedErrorResponse(err: unknown, fallbackStep: DiagnosticStep): Response {
  const bounded = classifyRuntimeError(err, fallbackStep);
  return jsonResponse(bounded.status, bounded.toScrubbedBody());
}
