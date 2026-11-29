export type SandboxMode = "command" | "worker";

export type SandboxLifecycleStatus =
  | "pending"
  | "running"
  | "draining"
  | "stopped"
  | "failed";

export type DiagnosticStep =
  | "auth"
  | "routing"
  | "provision"
  | "status"
  | "exec"
  | "file_io"
  | "drain"
  | "teardown"
  | "internal";

export type BoundedErrorCode =
  | "auth_failed"
  | "invalid_request"
  | "not_found"
  | "quota_exceeded"
  | "capability_unsatisfied"
  | "image_pull_failed"
  | "provision_timeout"
  | "exec_timeout"
  | "file_io_error"
  | "worker_never_ready"
  | "drain_deadline_exceeded"
  | "worker_entrypoint_failed"
  | "oom_killed"
  | "network_blocked"
  | "provider_5xx"
  | "aborted"
  | "internal_error";

export type BoundedErrorName =
  | "unauthorized"
  | "invalid_json"
  | "invalid_request"
  | "invalid_path"
  | "invalid_mode"
  | "not_found"
  | "method_not_allowed"
  | "sandbox_exists"
  | "sandbox_not_running"
  | "provision_failed"
  | "provision_timeout"
  | "image_pull_failed"
  | "worker_never_ready"
  | "worker_entrypoint_failed"
  | "exec_failed"
  | "exec_timeout"
  | "oom_killed"
  | "network_blocked"
  | "quota_exceeded"
  | "file_not_found"
  | "file_io_failed"
  | "drain_failed"
  | "drain_deadline_exceeded"
  | "teardown_failed"
  | "container_error"
  | "internal_error";

export interface ScrubbedErrorBody {
  error: BoundedErrorName;
  code: BoundedErrorCode;
  step: DiagnosticStep;
}

export interface CreateSandboxRequestBody {
  id?: string;
  mode: SandboxMode;
  image?: string;
  entrypoint?: string[];
  env?: Record<string, string>;
  enable_internet?: boolean;
  ttl_seconds?: number;
  drain_grace_seconds?: number;
}

export interface CreateSandboxResponseBody {
  id: string;
  status: "running";
  cold_start: boolean;
  provision_ms: number;
}

export interface SandboxStatusResponseBody {
  id: string;
  mode: SandboxMode;
  status: SandboxLifecycleStatus;
  exit_code: number | null;
  active_duration_ms: number;
}

export interface ExecSandboxRequestBody {
  argv: string[];
  cwd?: string;
  env?: Record<string, string>;
  timeout_ms?: number;
}

export interface ExecSandboxJsonResponseBody {
  exit_code: number;
  stdout_b64: string;
  stderr_b64: string;
  exec_ms: number;
}

export interface FileWriteResponseBody {
  path: string;
  bytes_written: number;
  file_io_ms: number;
}

export interface DrainSandboxResponseBody {
  status: "draining";
  drain_ms: number;
}

export interface DeleteSandboxResponseBody {
  deleted: true;
  teardown_ms: number;
}

/**
 * Scrubbed Durable Object metadata persisted to `ctx.storage`.
 * Write-only guest `env` is intentionally excluded from this interface.
 */
export interface PersistedSandboxMetadata {
  id: string;
  mode: SandboxMode;
  image: string | null;
  entrypoint: string[] | null;
  enable_internet: boolean;
  ttl_seconds: number | null;
  drain_grace_seconds: number;
  status: SandboxLifecycleStatus;
  exit_code: number | null;
  created_at_ms: number;
  stopped_at_ms: number | null;
}

export interface ContainerStartOptions {
  env?: Record<string, string>;
  entrypoint?: string[];
  enableInternet?: boolean;
}

export interface ContainerTcpPort {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectContainerBinding {
  readonly running: boolean;
  start(options?: ContainerStartOptions): void | Promise<void>;
  destroy(): Promise<void>;
  signal?(signo: number): void;
  getTcpPort(port: number): ContainerTcpPort;
}

export interface DurableObjectStorageBinding {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put<T = unknown>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
  deleteAll(): Promise<void>;
  setAlarm(scheduledTime: number | Date): Promise<void>;
  deleteAlarm(): Promise<void>;
}

export interface DurableObjectStateBinding {
  readonly storage: DurableObjectStorageBinding;
  readonly container?: DurableObjectContainerBinding;
}

export interface DurableObjectIdLike {
  toString(): string;
}

export interface DurableObjectStubLike {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): DurableObjectIdLike;
  get(id: DurableObjectIdLike): DurableObjectStubLike;
}

export interface BridgeEnv {
  SANDBOX_API_KEY?: string;
  SANDBOX_CONTAINER: DurableObjectNamespaceLike;
}
