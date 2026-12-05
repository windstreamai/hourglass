//! Local Docker Engine sandbox adapter (`Command` and `Worker` workload modes).
//!
//! Security & telemetry invariants enforced by this module:
//! - Guest `SecretEnvMap` values are never passed on `docker` CLI command lines (`-e KEY=VALUE`),
//!   preventing `ps aux` process-table disclosure. Instead, guest `env` entries are written to an
//!   ephemeral `0600` env-file (`--env-file`) that is unlinked immediately after `docker run` or
//!   `docker exec` (and via RAII `Drop` on cancellation/timeout).
//! - Raw `docker` CLI `stderr` text is inspected only inside a bounded classifier and discarded
//!   before constructing [`HourglassError`] or [`Receipt`], ensuring upstream daemon messages and
//!   guest secrets never leak into responses, logs, or telemetry sinks.
//! - Every operation emits an [`OutcomeEnvelope`] (or attaches a failure [`Receipt`] via
//!   [`HourglassError::with_receipt`]) with authoritative `measurement_vantage` derived from
//!   [`WorkloadMode`] (`InPath` for `Command`, `OutOfBand` for `Worker`) and `BillingModel::Local`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use async_trait::async_trait;
use chrono::DateTime;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

use crate::adapters::common::resolve_provider_gpu_allocation;
use crate::config::{
    DockerProviderConfig, HourglassConfig, PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION,
};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::{
    CredentialSource, EnvConfigCredentialSource, ProviderCredentials, RequestAuthContext,
    SandboxProvider,
};
use crate::types::{
    canonicalize_gpu_model, is_safe_gpu_model_id, BillingModel, CapabilityDescriptor,
    CreateSandboxRequest, EgressCapability, EgressPolicy, ExecOutput, ExecRequest,
    FileReadResponse, FileWriteRequest, IsolationTier, OsEnvironment, OutcomeEnvelope, Receipt,
    ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptTimings, ResourceSpec, SandboxHandle,
    SandboxOperation, SandboxState, SandboxStatus, SecretEnvMap, WorkloadMode,
};

/// Canonical provider identifier for the Docker Engine adapter.
pub const PROVIDER_ID: &str = "docker";

const DEFAULT_PROVISION_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_EXEC_TIMEOUT_MS: u64 = 60_000;
const DEFAULT_FILE_IO_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_INSPECT_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_TEARDOWN_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_DRAIN_GRACE_SECS: u64 = 10;
const MAX_STDERR_CLASSIFY_BYTES: usize = 4096;

/// Container launch parameters passed to [`DockerRuntime::run_container`].
#[derive(Debug, Clone)]
pub struct DockerRunSpec {
    pub docker_host: Option<String>,
    pub mode: WorkloadMode,
    pub image: String,
    pub entrypoint_prog: String,
    pub entrypoint_args: Vec<String>,
    pub env: SecretEnvMap,
    pub egress: EgressPolicy,
    pub resources: ResourceSpec,
    pub timeout: Duration,
}

/// Container command execution parameters passed to [`DockerRuntime::exec_container`].
#[derive(Debug, Clone)]
pub struct DockerExecSpec {
    pub docker_host: Option<String>,
    pub container_id: String,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: SecretEnvMap,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,
}

/// Timed execution result returned by [`DockerRuntime::exec_container`].
#[derive(Debug, Clone)]
pub struct DockerExecResult {
    pub output: ExecOutput,
    pub elapsed_ms: u64,
}

/// Container state snapshot returned by [`DockerRuntime::inspect_container`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerInspectResult {
    pub running: bool,
    pub status: String,
    pub oom_killed: bool,
    pub dead: bool,
    pub exit_code: i32,
    pub active_duration_ms: Option<u64>,
}

/// Bounded transport error from [`DockerRuntime`] before classification into [`HourglassError`].
///
/// `raw_stderr` is intentionally private to this module, capped in length, redacted in `Debug`,
/// and never serialized or copied into [`HourglassError`] or [`Receipt`].
#[derive(Clone)]
pub struct DockerCommandFailure {
    exit_code: Option<i32>,
    timed_out: bool,
    oom_killed: bool,
    raw_stderr: String,
}

impl fmt::Debug for DockerCommandFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DockerCommandFailure")
            .field("exit_code", &self.exit_code)
            .field("timed_out", &self.timed_out)
            .field("oom_killed", &self.oom_killed)
            .field("raw_stderr", &"[REDACTED]")
            .finish()
    }
}

impl DockerCommandFailure {
    /// Creates a command failure from an exit code and raw daemon stderr snippet.
    pub fn new(exit_code: Option<i32>, raw_stderr: impl Into<String>) -> Self {
        let mut stderr = raw_stderr.into();
        if stderr.len() > MAX_STDERR_CLASSIFY_BYTES {
            stderr.truncate(MAX_STDERR_CLASSIFY_BYTES);
        }
        Self {
            exit_code,
            timed_out: false,
            oom_killed: false,
            raw_stderr: stderr,
        }
    }

    /// Creates a timeout failure without stderr text.
    pub fn timeout() -> Self {
        Self {
            exit_code: None,
            timed_out: true,
            oom_killed: false,
            raw_stderr: String::new(),
        }
    }

    /// Creates an explicit OOM-killed failure.
    pub fn oom_killed(exit_code: Option<i32>) -> Self {
        Self {
            exit_code,
            timed_out: false,
            oom_killed: true,
            raw_stderr: String::new(),
        }
    }
}

/// Internal transport seam abstracting the local `docker` CLI engine vs deterministic mocks.
#[async_trait]
pub trait DockerRuntime: Send + Sync {
    /// Starts a detached container (`docker run -d ...`) and returns `(container_id, elapsed_ms)`.
    async fn run_container(
        &self,
        spec: &DockerRunSpec,
    ) -> Result<(String, u64), DockerCommandFailure>;

    /// Executes an in-path command inside a running container (`docker exec ...`).
    async fn exec_container(
        &self,
        spec: &DockerExecSpec,
    ) -> Result<DockerExecResult, DockerCommandFailure>;

    /// Streams binary file bytes into `validated_workspace_path` inside the container.
    async fn write_file(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        validated_workspace_path: &str,
        contents: &[u8],
        timeout: Duration,
    ) -> Result<u64, DockerCommandFailure>;

    /// Streams binary file bytes from `validated_workspace_path` inside the container.
    async fn read_file(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        validated_workspace_path: &str,
        timeout: Duration,
    ) -> Result<(Vec<u8>, u64), DockerCommandFailure>;

    /// Queries container lifecycle state via `docker inspect`.
    async fn inspect_container(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        timeout: Duration,
    ) -> Result<DockerInspectResult, DockerCommandFailure>;

    /// Sends `SIGTERM` graceful stop (`docker stop -t <drain_grace_secs>`) and returns `(new_state, elapsed_ms)`.
    async fn stop_container(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        drain_grace_secs: u64,
        timeout: Duration,
    ) -> Result<(SandboxState, u64), DockerCommandFailure>;

    /// Force-removes a container (`docker rm -f <container_id>`) and returns `teardown_ms`.
    async fn remove_container(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        timeout: Duration,
    ) -> Result<u64, DockerCommandFailure>;

    /// Reads observed container cgroup peak memory in MiB (`None` when unsupported or unavailable).
    async fn read_peak_memory_mb(
        &self,
        _docker_host: &Option<String>,
        _container_id: &str,
        _timeout: Duration,
    ) -> Option<u64> {
        None
    }
}

/// RAII temporary `0600` environment file for `docker run --env-file` / `docker exec --env-file`.
///
/// Unlinks the file explicitly via [`TempEnvFile::cleanup`] and unconditionally on [`Drop`].
struct TempEnvFile {
    path: PathBuf,
}

impl TempEnvFile {
    fn create_in(dir: &Path, env: &SecretEnvMap) -> Result<Option<Self>, DockerCommandFailure> {
        if env.is_empty() {
            return Ok(None);
        }

        let raw_entries = env.expose_for_guest_injection();
        let mut encoded = Vec::new();
        for (key, value) in raw_entries {
            if !is_valid_env_key(key) || !is_valid_env_value(value) {
                return Err(DockerCommandFailure::new(
                    None,
                    "invalid environment entry format",
                ));
            }
            encoded.extend_from_slice(key.as_bytes());
            encoded.push(b'=');
            encoded.extend_from_slice(value.as_bytes());
            encoded.push(b'\n');
        }

        let path = dir.join(format!(
            "hourglass-docker-env-{}.env",
            Uuid::now_v7().simple()
        ));

        #[cfg(unix)]
        let mut file = {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|_| DockerCommandFailure::new(None, "failed to create temp env file"))?;
            if f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .is_err()
            {
                let _ = std::fs::remove_file(&path);
                return Err(DockerCommandFailure::new(
                    None,
                    "failed to set 0600 permissions on temp env file",
                ));
            }
            f
        };

        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| DockerCommandFailure::new(None, "failed to create temp env file"))?;

        let guard = Self { path };
        file.write_all(&encoded)
            .and_then(|()| file.flush())
            .map_err(|_| DockerCommandFailure::new(None, "failed to write temp env file"))?;

        Ok(Some(guard))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup(self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for TempEnvFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn is_valid_env_key(key: &str) -> bool {
    if key.is_empty() || key.starts_with('#') {
        return false;
    }
    !key.chars()
        .any(|c| c == '=' || c == '\0' || c == '\n' || c == '\r' || c.is_whitespace())
}

fn is_valid_env_value(value: &str) -> bool {
    !value.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
}

/// Constructs `docker run` CLI arguments without ever placing guest `env` values on argv.
fn build_docker_run_args(spec: &DockerRunSpec, env_file: Option<&Path>) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        "-d".to_string(),
        "--rm=false".to_string(),
        "--workdir".to_string(),
        "/workspace".to_string(),
    ];

    if matches!(spec.egress, EgressPolicy::None) {
        args.push("--network".to_string());
        args.push("none".to_string());
    }

    args.push("--cpus".to_string());
    args.push(format_vcpu(spec.resources.vcpu));
    args.push("--memory".to_string());
    args.push(format!("{}m", spec.resources.memory_mb));
    if let Some(ref gpu) = spec.resources.gpu {
        if gpu.count > 0 {
            args.push("--gpus".to_string());
            args.push(format!("count={},capabilities=gpu", gpu.count));
        }
    }

    if let Some(path) = env_file {
        args.push("--env-file".to_string());
        args.push(path.to_string_lossy().into_owned());
    }

    args.push("--entrypoint".to_string());
    args.push(spec.entrypoint_prog.clone());
    args.push("--".to_string());
    args.push(spec.image.clone());
    args.extend(spec.entrypoint_args.iter().cloned());
    args
}

/// Constructs `docker exec` CLI arguments without ever placing guest `env` values on argv.
fn build_docker_exec_args(spec: &DockerExecSpec, env_file: Option<&Path>) -> Vec<String> {
    let mut args = vec!["exec".to_string()];
    if spec.stdin.is_some() {
        args.push("-i".to_string());
    }
    args.push("--workdir".to_string());
    args.push(spec.cwd.as_deref().unwrap_or("/workspace").to_string());

    if let Some(path) = env_file {
        args.push("--env-file".to_string());
        args.push(path.to_string_lossy().into_owned());
    }

    args.push(spec.container_id.clone());
    args.extend(spec.argv.iter().cloned());
    args
}

fn format_vcpu(vcpu: f64) -> String {
    let rounded = (vcpu * 10_000.0).round() / 10_000.0;
    if (rounded.fract()).abs() < f64::EPSILON {
        format!("{}", rounded as u64)
    } else {
        let s = format!("{rounded:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Validates and canonicalizes a sandbox file path strictly inside `/workspace`.
fn validate_workspace_path(raw_path: &str) -> Result<String, HourglassError> {
    if raw_path.is_empty() || raw_path.contains('\0') || raw_path.ends_with('/') {
        return Err(HourglassError::provider(
            PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        ));
    }

    let relative = if raw_path.starts_with('/') {
        raw_path.strip_prefix("/workspace/").ok_or_else(|| {
            HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            )
        })?
    } else {
        raw_path
    };

    if relative.is_empty() {
        return Err(HourglassError::provider(
            PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        ));
    }

    let mut clean_segments = Vec::new();
    for seg in relative.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(HourglassError::provider(
                PROVIDER_ID,
                FailureCode::FileIoError,
                DiagnosticStep::FileIo,
            ));
        }
        clean_segments.push(seg);
    }

    if clean_segments.is_empty() {
        return Err(HourglassError::provider(
            PROVIDER_ID,
            FailureCode::FileIoError,
            DiagnosticStep::FileIo,
        ));
    }

    Ok(format!("/workspace/{}", clean_segments.join("/")))
}

/// Classifies a bounded [`DockerCommandFailure`] into closed `(FailureCode, DiagnosticStep)` enums
/// while discarding `raw_stderr`.
fn classify_docker_failure(
    failure: &DockerCommandFailure,
    mode: WorkloadMode,
    default_step: DiagnosticStep,
) -> (FailureCode, DiagnosticStep) {
    if failure.timed_out {
        return match default_step {
            DiagnosticStep::Exec => (FailureCode::ExecTimeout, DiagnosticStep::Exec),
            DiagnosticStep::FileIo => (FailureCode::FileIoError, DiagnosticStep::FileIo),
            DiagnosticStep::Drain => (FailureCode::DrainDeadlineExceeded, DiagnosticStep::Drain),
            DiagnosticStep::WorkerBoot => {
                (FailureCode::WorkerNeverReady, DiagnosticStep::WorkerBoot)
            }
            _ => (FailureCode::ProvisionTimeout, DiagnosticStep::Provision),
        };
    }

    if failure.oom_killed {
        return (FailureCode::OomKilled, default_step);
    }

    let lower = failure.raw_stderr.to_ascii_lowercase();

    if lower.contains("errimagepull")
        || lower.contains("imagepullbackoff")
        || lower.contains("manifest unknown")
        || lower.contains("pull access denied")
        || lower.contains("unable to find image")
        || lower.contains("not found: manifest")
        || lower.contains("requested access to the resource is denied")
        || lower.contains("no match for platform in manifest")
        || lower.contains("invalid reference format")
    {
        return (FailureCode::ImagePullFailed, DiagnosticStep::Provision);
    }

    if lower.contains("permission denied while trying to connect to the docker daemon")
        || lower.contains("got permission denied while trying to connect")
        || lower.contains("unauthorized: authentication required")
    {
        return (FailureCode::AuthFailed, DiagnosticStep::Auth);
    }

    if lower.contains("toomanyrequests")
        || lower.contains("rate limit")
        || lower.contains("quota exceeded")
    {
        return (FailureCode::QuotaExceeded, default_step);
    }

    if lower.contains("oomkilled") || lower.contains("out of memory") {
        return (FailureCode::OomKilled, default_step);
    }

    if lower.contains("network is unreachable") {
        return (FailureCode::NetworkBlocked, default_step);
    }

    if default_step == DiagnosticStep::FileIo {
        return (FailureCode::FileIoError, DiagnosticStep::FileIo);
    }

    if mode == WorkloadMode::Worker
        && matches!(
            default_step,
            DiagnosticStep::WorkerBoot | DiagnosticStep::Provision
        )
    {
        if lower.contains("worker never ready") || lower.contains("never became ready") {
            return (FailureCode::WorkerNeverReady, DiagnosticStep::WorkerBoot);
        }
        if lower.contains("executable file not found")
            || lower.contains("oci runtime create failed")
            || lower.contains("no such file or directory")
            || lower.contains("permission denied")
            || matches!(failure.exit_code, Some(126 | 127))
        {
            return (
                FailureCode::WorkerEntrypointFailed,
                DiagnosticStep::WorkerBoot,
            );
        }
    }

    if lower.contains("cannot connect to the docker daemon")
        || lower.contains("is the docker daemon running")
        || lower.contains("error during connect")
        || lower.contains("daemon is not running")
        || lower.contains("internal server error")
    {
        return (FailureCode::Provider5xx, default_step);
    }

    (FailureCode::InternalError, default_step)
}

#[derive(Debug, Deserialize)]
struct DockerInspectItem {
    #[serde(rename = "State")]
    state: DockerInspectState,
}

#[derive(Debug, Deserialize)]
struct DockerInspectState {
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "Running", default)]
    running: bool,
    #[serde(rename = "OOMKilled", default)]
    oom_killed: bool,
    #[serde(rename = "Dead", default)]
    dead: bool,
    #[serde(rename = "ExitCode", default)]
    exit_code: i32,
    #[serde(rename = "StartedAt", default)]
    started_at: String,
    #[serde(rename = "FinishedAt", default)]
    finished_at: String,
}

fn parse_active_duration_ms(started_at: &str, finished_at: &str, running: bool) -> Option<u64> {
    if started_at.is_empty() || started_at.starts_with("0001-01-01") {
        return None;
    }
    let start_dt = DateTime::parse_from_rfc3339(started_at).ok()?;
    let end_dt = if !running && !finished_at.is_empty() && !finished_at.starts_with("0001-01-01") {
        DateTime::parse_from_rfc3339(finished_at).ok()?
    } else {
        chrono::Utc::now().fixed_offset()
    };
    let delta_ms = (end_dt - start_dt).num_milliseconds();
    Some(delta_ms.max(0) as u64)
}

/// Production [`DockerRuntime`] invoking the local `docker` CLI via `tokio::process::Command`.
#[derive(Debug, Clone)]
pub struct CliDockerRuntime {
    docker_bin: PathBuf,
    temp_dir: PathBuf,
}

impl Default for CliDockerRuntime {
    fn default() -> Self {
        Self {
            docker_bin: PathBuf::from("docker"),
            temp_dir: std::env::temp_dir(),
        }
    }
}

impl CliDockerRuntime {
    /// Creates a [`CliDockerRuntime`] invoking `docker` from `PATH`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`CliDockerRuntime`] with custom `docker` binary and temp env-file directory.
    pub fn with_binary_and_temp_dir(
        docker_bin: impl Into<PathBuf>,
        temp_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            docker_bin: docker_bin.into(),
            temp_dir: temp_dir.into(),
        }
    }

    /// Checks whether a local Docker Engine daemon is reachable via `docker info`.
    pub async fn check_daemon_available(
        &self,
        docker_host: &Option<String>,
        timeout: Duration,
    ) -> bool {
        let mut cmd = self.base_command(docker_host);
        cmd.arg("info")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        match tokio::time::timeout(timeout, cmd.status()).await {
            Ok(Ok(status)) => status.success(),
            _ => false,
        }
    }

    fn base_command(&self, docker_host: &Option<String>) -> Command {
        let mut cmd = Command::new(&self.docker_bin);
        cmd.kill_on_drop(true);
        if let Some(host) = docker_host {
            cmd.env("DOCKER_HOST", host);
        }
        cmd
    }

    async fn run_raw(
        &self,
        docker_host: &Option<String>,
        args: &[String],
        stdin_bytes: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(std::process::Output, bool, u64), DockerCommandFailure> {
        let start = Instant::now();
        let deadline = start.checked_add(timeout);

        let mut spawn_attempt = 0usize;
        let mut child = loop {
            let mut cmd = self.base_command(docker_host);
            cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());

            if stdin_bytes.is_some() {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }

            match cmd.spawn() {
                Ok(child) => break child,
                Err(err) => {
                    // On Unix, concurrent `fork()` calls in sibling threads can briefly inherit an
                    // open writable descriptor for a freshly created wrapper script until `execve`
                    // closes `FD_CLOEXEC` descriptors, yielding transient `ETXTBSY` (`os error 26`).
                    let is_etxtbsy = cfg!(unix) && err.raw_os_error() == Some(26);
                    if is_etxtbsy && spawn_attempt < 10 {
                        spawn_attempt += 1;
                        let retry_delay = Duration::from_millis(5);
                        if deadline.is_some_and(|dl| Instant::now() + retry_delay >= dl) {
                            return Err(DockerCommandFailure::timeout());
                        }
                        tokio::time::sleep(retry_delay).await;
                        continue;
                    }
                    return Err(DockerCommandFailure::new(
                        None,
                        format!("cannot connect to the docker daemon ({})", err.kind()),
                    ));
                }
            }
        };

        let remaining_timeout = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(DockerCommandFailure::timeout());
                }
                rem
            }
            None => timeout,
        };

        let io_fut = async {
            let mut stdin_failed = false;
            if let Some(payload) = stdin_bytes {
                if let Some(mut pipe) = child.stdin.take() {
                    if pipe.write_all(payload).await.is_err() {
                        stdin_failed = true;
                    }
                    if pipe.shutdown().await.is_err() {
                        stdin_failed = true;
                    }
                } else {
                    stdin_failed = true;
                }
            }
            let out = child
                .wait_with_output()
                .await
                .map_err(|_| DockerCommandFailure::new(None, "docker process wait failed"))?;
            Ok::<_, DockerCommandFailure>((out, stdin_failed))
        };

        let (output, stdin_failed) = tokio::time::timeout(remaining_timeout, io_fut)
            .await
            .map_err(|_| DockerCommandFailure::timeout())??;

        let elapsed_ms = start.elapsed().as_millis() as u64;
        Ok((output, stdin_failed, elapsed_ms))
    }

    async fn try_read_peak_memory_mb(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        timeout: Duration,
    ) -> Result<u64, DockerCommandFailure> {
        validate_container_id(container_id)?;
        let args = vec![
            "exec".to_string(),
            container_id.to_string(),
            "sh".to_string(),
            "-c".to_string(),
            "cat /sys/fs/cgroup/memory.peak /sys/fs/cgroup/memory/memory.max_usage_in_bytes 2>/dev/null | head -n 1"
                .to_string(),
        ];
        let (output, _, _) = self.run_raw(docker_host, &args, None, timeout).await?;
        if !output.status.success() || is_docker_daemon_stderr(&output.stderr) {
            return Err(DockerCommandFailure::new(
                output.status.code(),
                String::from_utf8_lossy(&output.stderr),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_cgroup_peak_bytes_to_mb(&stdout).ok_or_else(|| {
            DockerCommandFailure::new(
                output.status.code(),
                format!("unparseable cgroup peak output: {:?}", stdout.trim()),
            )
        })
    }
}

fn is_docker_daemon_stderr(stderr_bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr_bytes);
    let lower = text.trim_start().to_ascii_lowercase();
    lower.starts_with("error response from daemon:")
        || lower.starts_with("cannot connect to the docker daemon")
        || lower.starts_with("permission denied while trying to connect to the docker daemon")
        || lower.starts_with("error during connect:")
}

fn validate_container_id(container_id: &str) -> Result<(), DockerCommandFailure> {
    if container_id.is_empty()
        || container_id.starts_with('-')
        || container_id.contains('\0')
        || container_id.chars().any(char::is_whitespace)
    {
        return Err(DockerCommandFailure::new(None, "invalid container id"));
    }
    Ok(())
}

#[async_trait]
impl DockerRuntime for CliDockerRuntime {
    async fn run_container(
        &self,
        spec: &DockerRunSpec,
    ) -> Result<(String, u64), DockerCommandFailure> {
        let env_guard = TempEnvFile::create_in(&self.temp_dir, &spec.env)?;
        let args = build_docker_run_args(spec, env_guard.as_ref().map(TempEnvFile::path));
        let run_res = self
            .run_raw(&spec.docker_host, &args, None, spec.timeout)
            .await;
        // Delete temporary 0600 env-file immediately after `docker run` completes or fails.
        if let Some(guard) = env_guard {
            guard.cleanup();
        }
        let (output, _, elapsed_ms) = run_res?;

        if !output.status.success() {
            return Err(DockerCommandFailure::new(
                output.status.code(),
                String::from_utf8_lossy(&output.stderr),
            ));
        }

        let container_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        validate_container_id(&container_id)?;
        Ok((container_id, elapsed_ms))
    }

    async fn exec_container(
        &self,
        spec: &DockerExecSpec,
    ) -> Result<DockerExecResult, DockerCommandFailure> {
        validate_container_id(&spec.container_id)?;
        let env_guard = TempEnvFile::create_in(&self.temp_dir, &spec.env)?;
        let args = build_docker_exec_args(spec, env_guard.as_ref().map(TempEnvFile::path));
        let exec_res = self
            .run_raw(
                &spec.docker_host,
                &args,
                spec.stdin.as_deref(),
                spec.timeout,
            )
            .await;
        // Delete temporary 0600 env-file immediately after `docker exec` completes or fails.
        if let Some(guard) = env_guard {
            guard.cleanup();
        }
        let (output, _, elapsed_ms) = exec_res?;

        let exit_code = output.status.code().unwrap_or(137);
        if exit_code == 125 || is_docker_daemon_stderr(&output.stderr) {
            return Err(DockerCommandFailure::new(
                Some(exit_code),
                String::from_utf8_lossy(&output.stderr),
            ));
        }

        if exit_code == 137 {
            if let Ok(inspected) = self
                .inspect_container(
                    &spec.docker_host,
                    &spec.container_id,
                    Duration::from_millis(DEFAULT_INSPECT_TIMEOUT_MS),
                )
                .await
            {
                if inspected.oom_killed {
                    return Err(DockerCommandFailure::oom_killed(Some(exit_code)));
                }
            }
        }

        Ok(DockerExecResult {
            output: ExecOutput {
                exit_code,
                stdout: output.stdout,
                stderr: output.stderr,
            },
            elapsed_ms,
        })
    }

    async fn write_file(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        validated_workspace_path: &str,
        contents: &[u8],
        timeout: Duration,
    ) -> Result<u64, DockerCommandFailure> {
        validate_container_id(container_id)?;
        let args = vec![
            "exec".to_string(),
            "-i".to_string(),
            container_id.to_string(),
            "sh".to_string(),
            "-c".to_string(),
            "mkdir -p \"$(dirname \"$1\")\" && cat > \"$1\"".to_string(),
            "--".to_string(),
            validated_workspace_path.to_string(),
        ];

        let (output, stdin_failed, elapsed_ms) = self
            .run_raw(docker_host, &args, Some(contents), timeout)
            .await?;

        if stdin_failed || !output.status.success() {
            return Err(DockerCommandFailure::new(
                output.status.code(),
                String::from_utf8_lossy(&output.stderr),
            ));
        }
        Ok(elapsed_ms)
    }

    async fn read_file(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        validated_workspace_path: &str,
        timeout: Duration,
    ) -> Result<(Vec<u8>, u64), DockerCommandFailure> {
        validate_container_id(container_id)?;
        let args = vec![
            "exec".to_string(),
            container_id.to_string(),
            "sh".to_string(),
            "-c".to_string(),
            "cat \"$1\"".to_string(),
            "--".to_string(),
            validated_workspace_path.to_string(),
        ];

        let (output, _, elapsed_ms) = self.run_raw(docker_host, &args, None, timeout).await?;
        if !output.status.success() {
            return Err(DockerCommandFailure::new(
                output.status.code(),
                String::from_utf8_lossy(&output.stderr),
            ));
        }
        Ok((output.stdout, elapsed_ms))
    }

    async fn inspect_container(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        timeout: Duration,
    ) -> Result<DockerInspectResult, DockerCommandFailure> {
        validate_container_id(container_id)?;
        let args = vec!["inspect".to_string(), container_id.to_string()];
        let (output, _, _) = self.run_raw(docker_host, &args, None, timeout).await?;
        if !output.status.success() {
            return Err(DockerCommandFailure::new(
                output.status.code(),
                String::from_utf8_lossy(&output.stderr),
            ));
        }

        let items: Vec<DockerInspectItem> = serde_json::from_slice(&output.stdout)
            .map_err(|_| DockerCommandFailure::new(None, "invalid docker inspect json"))?;
        let item = items
            .into_iter()
            .next()
            .ok_or_else(|| DockerCommandFailure::new(None, "empty docker inspect array"))?;

        let active_duration_ms = parse_active_duration_ms(
            &item.state.started_at,
            &item.state.finished_at,
            item.state.running,
        );

        Ok(DockerInspectResult {
            running: item.state.running,
            status: item.state.status,
            oom_killed: item.state.oom_killed,
            dead: item.state.dead,
            exit_code: item.state.exit_code,
            active_duration_ms,
        })
    }

    async fn stop_container(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        drain_grace_secs: u64,
        timeout: Duration,
    ) -> Result<(SandboxState, u64), DockerCommandFailure> {
        validate_container_id(container_id)?;
        let args = vec![
            "stop".to_string(),
            "-t".to_string(),
            drain_grace_secs.to_string(),
            container_id.to_string(),
        ];
        let (output, _, elapsed_ms) = self.run_raw(docker_host, &args, None, timeout).await?;
        if !output.status.success() {
            return Err(DockerCommandFailure::new(
                output.status.code(),
                String::from_utf8_lossy(&output.stderr),
            ));
        }
        Ok((SandboxState::Stopped, elapsed_ms))
    }

    async fn remove_container(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        timeout: Duration,
    ) -> Result<u64, DockerCommandFailure> {
        validate_container_id(container_id)?;
        let args = vec!["rm".to_string(), "-f".to_string(), container_id.to_string()];
        let (output, _, elapsed_ms) = self.run_raw(docker_host, &args, None, timeout).await?;
        if !output.status.success() {
            let stderr_lower = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
            if !stderr_lower.contains("no such container") {
                return Err(DockerCommandFailure::new(
                    output.status.code(),
                    String::from_utf8_lossy(&output.stderr),
                ));
            }
        }
        Ok(elapsed_ms)
    }

    async fn read_peak_memory_mb(
        &self,
        docker_host: &Option<String>,
        container_id: &str,
        timeout: Duration,
    ) -> Option<u64> {
        self.try_read_peak_memory_mb(docker_host, container_id, timeout)
            .await
            .ok()
    }
}

fn parse_cgroup_peak_bytes_to_mb(raw: &str) -> Option<u64> {
    let first_line = raw.lines().find(|l| !l.trim().is_empty())?.trim();
    let bytes: u64 = first_line.parse().ok()?;
    (bytes > 0).then(|| bytes.div_ceil(1024 * 1024))
}

#[derive(Debug, Clone)]
struct DockerSandboxRecord {
    container_id: String,
    mode: WorkloadMode,
    resources: ResourceSpec,
    created_at: Instant,
    _ttl_secs: u64,
    drain_grace_secs: u64,
    draining: bool,
    peak_memory_mb: Option<u64>,
}

/// Local Docker Engine [`SandboxProvider`] supporting `Command` and `Worker` modes.
pub struct DockerProvider {
    capabilities: CapabilityDescriptor,
    gpu_vram_gb: Option<u64>,
    credential_source: Arc<dyn CredentialSource>,
    runtime: Arc<dyn DockerRuntime>,
    catalog: Option<PricingCatalog>,
    sandboxes: Mutex<BTreeMap<String, DockerSandboxRecord>>,
    provision_timeout: Duration,
    default_exec_timeout: Duration,
    file_io_timeout: Duration,
    inspect_timeout: Duration,
    teardown_timeout: Duration,
}

impl fmt::Debug for DockerProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DockerProvider")
            .field("provider_id", &self.capabilities.provider_id)
            .field("capabilities", &self.capabilities)
            .field("gpu_vram_gb", &self.gpu_vram_gb)
            .finish()
    }
}

impl DockerProvider {
    /// Canonical [`CapabilityDescriptor`] advertised by the local Docker Engine provider
    /// (`gpu_models: []`, `max_gpus: 0` unless opted in via [`Self::with_docker_config`]).
    pub fn default_capabilities() -> CapabilityDescriptor {
        CapabilityDescriptor {
            provider_id: PROVIDER_ID.to_string(),
            os_environment: OsEnvironment::Linux,
            isolation_tier: IsolationTier::Container,
            egress_modes: vec![EgressCapability::None, EgressCapability::Full],
            secret_proxy_supported: false,
            zero_ambient_credentials: true,
            warm_pool_supported: false,
            snapshot_pause_supported: false,
            command_mode: true,
            worker_mode: true,
            gpu_models: Vec::new(),
            max_gpus: 0,
        }
    }

    /// Creates a [`DockerProvider`] backed by [`CliDockerRuntime`] and the built-in pricing catalog.
    pub fn new(credential_source: Arc<dyn CredentialSource>) -> Self {
        Self::with_runtime_and_catalog(
            credential_source,
            Arc::new(CliDockerRuntime::default()),
            PricingCatalog::builtin().ok(),
        )
    }

    /// Creates a [`DockerProvider`] with an explicit [`PricingCatalog`].
    pub fn with_catalog(
        credential_source: Arc<dyn CredentialSource>,
        catalog: PricingCatalog,
    ) -> Self {
        Self::with_runtime_and_catalog(
            credential_source,
            Arc::new(CliDockerRuntime::default()),
            Some(catalog),
        )
    }

    /// Convenience constructor using default [`HourglassConfig`] + [`EnvConfigCredentialSource`].
    pub fn default_local() -> Result<Self, HourglassError> {
        let creds = EnvConfigCredentialSource::from_config(HourglassConfig::default())?;
        Ok(Self::new(Arc::new(creds)))
    }

    /// Creates a [`DockerProvider`] with a custom [`DockerRuntime`] (e.g., for deterministic testing).
    pub fn with_runtime(
        credential_source: Arc<dyn CredentialSource>,
        runtime: Arc<dyn DockerRuntime>,
    ) -> Self {
        Self::with_runtime_and_catalog(credential_source, runtime, PricingCatalog::builtin().ok())
    }

    /// Creates a [`DockerProvider`] with explicit [`CredentialSource`], [`DockerRuntime`], and optional [`PricingCatalog`].
    pub fn with_runtime_and_catalog(
        credential_source: Arc<dyn CredentialSource>,
        runtime: Arc<dyn DockerRuntime>,
        catalog: Option<PricingCatalog>,
    ) -> Self {
        Self {
            capabilities: Self::default_capabilities(),
            gpu_vram_gb: None,
            credential_source,
            runtime,
            catalog,
            sandboxes: Mutex::new(BTreeMap::new()),
            provision_timeout: Duration::from_millis(DEFAULT_PROVISION_TIMEOUT_MS),
            default_exec_timeout: Duration::from_millis(DEFAULT_EXEC_TIMEOUT_MS),
            file_io_timeout: Duration::from_millis(DEFAULT_FILE_IO_TIMEOUT_MS),
            inspect_timeout: Duration::from_millis(DEFAULT_INSPECT_TIMEOUT_MS),
            teardown_timeout: Duration::from_millis(DEFAULT_TEARDOWN_TIMEOUT_MS),
        }
    }

    /// Applies `[providers.docker]` GPU passthrough settings (`enable_gpu`, `gpu_models`, `max_gpus`, `gpu_vram_gb`).
    ///
    /// Local Docker `--gpus count=<N>,capabilities=gpu` selects from the host's GPU pool without
    /// per-SKU device UUID pinning, so `DockerProvider` only advertises a homogeneous single-SKU
    /// pool (or an unnamed generic GPU pool). Heterogeneous `gpu_models` lists fail closed (`max_gpus = 0`).
    pub fn with_docker_config(mut self, cfg: &DockerProviderConfig) -> Self {
        if cfg.enable_gpu {
            if cfg.max_gpus == Some(0) || cfg.gpu_vram_gb == Some(0) {
                self.capabilities.max_gpus = 0;
                self.capabilities.gpu_models.clear();
                self.gpu_vram_gb = None;
                return self;
            }
            let mut deduped = Vec::new();
            for raw in &cfg.gpu_models {
                let trimmed = raw.trim();
                if trimmed != raw || !is_safe_gpu_model_id(trimmed) {
                    self.capabilities.max_gpus = 0;
                    self.capabilities.gpu_models.clear();
                    self.gpu_vram_gb = None;
                    return self;
                }
                let canon = canonicalize_gpu_model(trimmed);
                if !deduped.contains(&canon) {
                    deduped.push(canon);
                }
            }
            if deduped.len() > 1 {
                self.capabilities.max_gpus = 0;
                self.capabilities.gpu_models.clear();
                self.gpu_vram_gb = None;
                return self;
            }
            if let (Some(only_sku), Some(vram)) = (deduped.first(), cfg.gpu_vram_gb) {
                if crate::types::known_gpu_model_vram_gb(only_sku).is_some_and(|kv| vram > kv) {
                    self.capabilities.max_gpus = 0;
                    self.capabilities.gpu_models.clear();
                    self.gpu_vram_gb = None;
                    return self;
                }
            }
            self.capabilities.max_gpus = cfg.max_gpus.unwrap_or(1);
            self.capabilities.gpu_models = deduped;
            self.gpu_vram_gb = cfg.gpu_vram_gb.filter(|&v| v > 0);
        } else {
            self.capabilities.max_gpus = 0;
            self.capabilities.gpu_models.clear();
            self.gpu_vram_gb = None;
        }
        self
    }

    fn build_cost(&self, resources: &ReceiptResources) -> ReceiptCost {
        if let Some(catalog) = &self.catalog {
            if let Ok(cost) = catalog.build_receipt_cost(PROVIDER_ID, resources, None) {
                return cost;
            }
        }
        ReceiptCost {
            billing_model: BillingModel::Local,
            pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        }
    }

    async fn sample_and_record_peak_memory_mb(
        &self,
        sandbox_id: &str,
        docker_host: &Option<String>,
        container_id: &str,
        prior: Option<u64>,
    ) -> Option<u64> {
        let sampled = self
            .runtime
            .read_peak_memory_mb(docker_host, container_id, self.inspect_timeout)
            .await;
        let merged = match (prior, sampled) {
            (Some(prev), Some(curr)) => Some(prev.max(curr)),
            (Some(prev), None) => Some(prev),
            (None, Some(curr)) => Some(curr),
            (None, None) => None,
        };
        let mut guard = self.sandboxes.lock().expect("docker sandbox map lock");
        if let Some(entry) = guard.get_mut(sandbox_id) {
            entry.peak_memory_mb = match (entry.peak_memory_mb, merged) {
                (Some(prev), Some(curr)) => Some(prev.max(curr)),
                (Some(prev), None) => Some(prev),
                (None, Some(curr)) => Some(curr),
                (None, None) => None,
            };
            entry.peak_memory_mb
        } else {
            merged
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_receipt(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        metered_duration_ms: u64,
        peak_memory_mb: Option<u64>,
        timings: ReceiptTimings,
        outcome: ReceiptOutcome,
    ) -> Receipt {
        let resources =
            ReceiptResources::from_spec_and_duration_ms(resources_spec, metered_duration_ms)
                .with_peak_memory_mb(peak_memory_mb);
        let cost = self.build_cost(&resources);
        Receipt::new(
            sandbox_id,
            PROVIDER_ID,
            mode,
            operation,
            cold_start,
            timings,
            resources,
            cost,
            outcome,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_failure_receipt(
        &self,
        err: HourglassError,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        cold_start: bool,
        resources_spec: &ResourceSpec,
        metered_duration_ms: u64,
        timings: ReceiptTimings,
    ) -> HourglassError {
        let peak_memory_mb = sandbox_id.as_deref().and_then(|id| {
            self.sandboxes
                .try_lock()
                .ok()
                .and_then(|g| g.get(id).and_then(|r| r.peak_memory_mb))
        });
        let outcome = err.to_receipt_outcome();
        let receipt = self.make_receipt(
            sandbox_id,
            mode,
            operation,
            cold_start,
            resources_spec,
            metered_duration_ms,
            peak_memory_mb,
            timings,
            outcome,
        );
        err.with_receipt(receipt)
    }

    fn resolve_docker_host(
        &self,
        sandbox_id: Option<String>,
        mode: WorkloadMode,
        operation: SandboxOperation,
        resources_spec: &ResourceSpec,
    ) -> Result<Option<String>, HourglassError> {
        let creds = self
            .credential_source
            .resolve(PROVIDER_ID, &RequestAuthContext::default())
            .map_err(|err| {
                self.attach_failure_receipt(
                    err,
                    sandbox_id.clone(),
                    mode,
                    operation,
                    matches!(
                        operation,
                        SandboxOperation::Create | SandboxOperation::SpawnWorker
                    ),
                    resources_spec,
                    0,
                    ReceiptTimings::default(),
                )
            })?;

        match creds {
            ProviderCredentials::Docker { docker_host } => Ok(docker_host),
            ProviderCredentials::Custom { endpoint_url, .. } => Ok(endpoint_url),
            _ => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::AuthFailed,
                    DiagnosticStep::Auth,
                );
                Err(self.attach_failure_receipt(
                    err,
                    sandbox_id,
                    mode,
                    operation,
                    matches!(
                        operation,
                        SandboxOperation::Create | SandboxOperation::SpawnWorker
                    ),
                    resources_spec,
                    0,
                    ReceiptTimings::default(),
                ))
            }
        }
    }

    fn lookup_sandbox(
        &self,
        sandbox_id: &str,
        fallback_mode: WorkloadMode,
        operation: SandboxOperation,
    ) -> Result<DockerSandboxRecord, HourglassError> {
        let found = self
            .sandboxes
            .lock()
            .expect("docker sandbox map lock")
            .get(sandbox_id)
            .cloned();
        found.ok_or_else(|| {
            let err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
                provider_id: PROVIDER_ID.to_string(),
                sandbox_id: sandbox_id.to_string(),
            });
            self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                fallback_mode,
                operation,
                false,
                &ResourceSpec::default(),
                0,
                ReceiptTimings::default(),
            )
        })
    }
}

#[async_trait]
impl SandboxProvider for DockerProvider {
    fn capabilities(&self) -> &CapabilityDescriptor {
        &self.capabilities
    }

    fn gpu_vram_hint_gb(&self) -> Option<u64> {
        self.gpu_vram_gb
    }

    async fn create(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<OutcomeEnvelope<SandboxHandle>, HourglassError> {
        let op = match req.mode {
            WorkloadMode::Command => SandboxOperation::Create,
            WorkloadMode::Worker => SandboxOperation::SpawnWorker,
        };

        if !self.capabilities.supports_mode(req.mode) {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: req.mode,
            });
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                op,
                true,
                &req.resources,
                0,
                ReceiptTimings::default(),
            ));
        }

        if !self
            .capabilities
            .satisfies(&req.capabilities, req.mode, &req.egress)
            || req.resources.vcpu <= 0.0
            || !req.resources.vcpu.is_finite()
            || req.resources.memory_mb == 0
        {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                op,
                true,
                &req.resources,
                0,
                ReceiptTimings::default(),
            ));
        }

        let allocated_gpu = resolve_provider_gpu_allocation(
            &self.capabilities,
            BillingModel::Local,
            self.catalog.as_ref(),
            req,
            op,
            self.gpu_vram_gb,
        )?;
        let mut allocated_resources = req.resources.clone();
        allocated_resources.gpu = allocated_gpu;

        let trimmed_image = req.image.trim();
        if trimmed_image.is_empty() || trimmed_image.starts_with('-') {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::ImagePullFailed,
                DiagnosticStep::Provision,
            );
            return Err(self.attach_failure_receipt(
                err,
                None,
                req.mode,
                op,
                true,
                &allocated_resources,
                0,
                ReceiptTimings::default(),
            ));
        }

        let (entrypoint_prog, entrypoint_args) = match req.mode {
            WorkloadMode::Command => {
                if req.entrypoint.is_empty() {
                    ("sleep".to_string(), vec!["infinity".to_string()])
                } else if req.entrypoint[0].trim().is_empty() {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::InternalError,
                        DiagnosticStep::Provision,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        None,
                        req.mode,
                        op,
                        true,
                        &allocated_resources,
                        0,
                        ReceiptTimings::default(),
                    ));
                } else {
                    (req.entrypoint[0].clone(), req.entrypoint[1..].to_vec())
                }
            }
            WorkloadMode::Worker => {
                if req.entrypoint.is_empty() || req.entrypoint[0].trim().is_empty() {
                    let err = HourglassError::provider(
                        PROVIDER_ID,
                        FailureCode::WorkerEntrypointFailed,
                        DiagnosticStep::WorkerBoot,
                    );
                    return Err(self.attach_failure_receipt(
                        err,
                        None,
                        req.mode,
                        op,
                        true,
                        &allocated_resources,
                        0,
                        ReceiptTimings::default(),
                    ));
                }
                (req.entrypoint[0].clone(), req.entrypoint[1..].to_vec())
            }
        };

        let docker_host = self.resolve_docker_host(None, req.mode, op, &allocated_resources)?;
        let default_step = match req.mode {
            WorkloadMode::Command => DiagnosticStep::Provision,
            WorkloadMode::Worker => DiagnosticStep::WorkerBoot,
        };

        let start = Instant::now();
        let run_spec = DockerRunSpec {
            docker_host: docker_host.clone(),
            mode: req.mode,
            image: trimmed_image.to_string(),
            entrypoint_prog,
            entrypoint_args,
            env: req.env.clone(),
            egress: req.egress.clone(),
            resources: allocated_resources.clone(),
            timeout: self.provision_timeout,
        };

        let (container_id, rt_ms) = match self.runtime.run_container(&run_spec).await {
            Ok(pair) => pair,
            Err(failure) => {
                let provision_ms = (start.elapsed().as_millis() as u64).max(1);
                let (code, step) = classify_docker_failure(&failure, req.mode, default_step);
                let err = HourglassError::provider(PROVIDER_ID, code, step);
                return Err(self.attach_failure_receipt(
                    err,
                    None,
                    req.mode,
                    op,
                    true,
                    &allocated_resources,
                    provision_ms,
                    ReceiptTimings {
                        provision_ms: Some(provision_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        };

        if req.mode == WorkloadMode::Worker {
            match self
                .runtime
                .inspect_container(&docker_host, &container_id, self.inspect_timeout)
                .await
            {
                Ok(inspected) if !inspected.running => {
                    let _ = self
                        .runtime
                        .remove_container(&docker_host, &container_id, self.teardown_timeout)
                        .await;
                    let provision_ms = (start.elapsed().as_millis() as u64).max(rt_ms).max(1);
                    let code = if inspected.oom_killed {
                        FailureCode::OomKilled
                    } else if inspected.status == "created" {
                        FailureCode::WorkerNeverReady
                    } else {
                        FailureCode::WorkerEntrypointFailed
                    };
                    let err =
                        HourglassError::provider(PROVIDER_ID, code, DiagnosticStep::WorkerBoot);
                    return Err(self.attach_failure_receipt(
                        err,
                        None,
                        req.mode,
                        op,
                        true,
                        &allocated_resources,
                        provision_ms,
                        ReceiptTimings {
                            provision_ms: Some(provision_ms),
                            ..ReceiptTimings::default()
                        },
                    ));
                }
                Err(failure) => {
                    let _ = self
                        .runtime
                        .remove_container(&docker_host, &container_id, self.teardown_timeout)
                        .await;
                    let provision_ms = (start.elapsed().as_millis() as u64).max(rt_ms).max(1);
                    let (code, step) =
                        classify_docker_failure(&failure, req.mode, DiagnosticStep::WorkerBoot);
                    let err = HourglassError::provider(PROVIDER_ID, code, step);
                    return Err(self.attach_failure_receipt(
                        err,
                        None,
                        req.mode,
                        op,
                        true,
                        &allocated_resources,
                        provision_ms,
                        ReceiptTimings {
                            provision_ms: Some(provision_ms),
                            ..ReceiptTimings::default()
                        },
                    ));
                }
                Ok(_) => {}
            }
        }

        let provision_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
        let sandbox_id = CreateSandboxRequest::new_sandbox_id();
        let record = DockerSandboxRecord {
            container_id: container_id.clone(),
            mode: req.mode,
            resources: allocated_resources.clone(),
            created_at: Instant::now(),
            _ttl_secs: req.ttl_secs,
            drain_grace_secs: req.drain_grace_secs.unwrap_or(DEFAULT_DRAIN_GRACE_SECS),
            draining: false,
            peak_memory_mb: None,
        };
        self.sandboxes
            .lock()
            .expect("docker sandbox map lock")
            .insert(sandbox_id.clone(), record);

        let handle = SandboxHandle {
            sandbox_id: sandbox_id.clone(),
            provider_id: PROVIDER_ID.to_string(),
            mode: req.mode,
            state: SandboxState::Running,
            provider_instance_id: Some(container_id),
        };
        let receipt = self.make_receipt(
            Some(sandbox_id),
            req.mode,
            op,
            true,
            &allocated_resources,
            provision_ms.max(1),
            None,
            ReceiptTimings {
                provision_ms: Some(provision_ms),
                ..ReceiptTimings::default()
            },
            ReceiptOutcome::success(),
        );
        Ok(OutcomeEnvelope::new(handle, receipt))
    }

    async fn exec(
        &self,
        sandbox_id: &str,
        req: &ExecRequest,
    ) -> Result<OutcomeEnvelope<ExecOutput>, HourglassError> {
        let record =
            self.lookup_sandbox(sandbox_id, WorkloadMode::Command, SandboxOperation::Exec)?;
        if record.mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                record.mode,
                SandboxOperation::Exec,
                false,
                &record.resources,
                0,
                ReceiptTimings::default(),
            ));
        }

        if req.argv.is_empty()
            || req.argv[0].is_empty()
            || req.cwd.as_deref().is_some_and(|c| c.contains('\0'))
        {
            let err = HourglassError::provider(
                PROVIDER_ID,
                FailureCode::InternalError,
                DiagnosticStep::Exec,
            );
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                record.mode,
                SandboxOperation::Exec,
                false,
                &record.resources,
                0,
                ReceiptTimings::default(),
            ));
        }

        let docker_host = self.resolve_docker_host(
            Some(sandbox_id.to_string()),
            record.mode,
            SandboxOperation::Exec,
            &record.resources,
        )?;

        let timeout = match req.timeout_ms {
            Some(0) => {
                let err = HourglassError::provider(
                    PROVIDER_ID,
                    FailureCode::ExecTimeout,
                    DiagnosticStep::Exec,
                );
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    record.mode,
                    SandboxOperation::Exec,
                    false,
                    &record.resources,
                    0,
                    ReceiptTimings {
                        exec_ms: Some(0),
                        ..ReceiptTimings::default()
                    },
                ));
            }
            Some(ms) => Duration::from_millis(ms),
            None => self.default_exec_timeout,
        };

        let start = Instant::now();
        let exec_spec = DockerExecSpec {
            docker_host: docker_host.clone(),
            container_id: record.container_id.clone(),
            argv: req.argv.clone(),
            cwd: req.cwd.clone(),
            env: req.env.clone(),
            stdin: req.stdin.clone(),
            timeout,
        };

        match self.runtime.exec_container(&exec_spec).await {
            Ok(res) => {
                let exec_ms = (start.elapsed().as_millis() as u64).max(res.elapsed_ms);
                let peak_memory_mb = self
                    .sample_and_record_peak_memory_mb(
                        sandbox_id,
                        &docker_host,
                        &record.container_id,
                        record.peak_memory_mb,
                    )
                    .await;
                let receipt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &record.resources,
                    exec_ms.max(1),
                    peak_memory_mb,
                    ReceiptTimings {
                        exec_ms: Some(exec_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new(res.output, receipt))
            }
            Err(failure) => {
                let exec_ms = (start.elapsed().as_millis() as u64).max(1);
                if !failure.timed_out {
                    let _ = self
                        .sample_and_record_peak_memory_mb(
                            sandbox_id,
                            &docker_host,
                            &record.container_id,
                            record.peak_memory_mb,
                        )
                        .await;
                }
                let (code, step) =
                    classify_docker_failure(&failure, WorkloadMode::Command, DiagnosticStep::Exec);
                let err = HourglassError::provider(PROVIDER_ID, code, step);
                Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::Exec,
                    false,
                    &record.resources,
                    exec_ms,
                    ReceiptTimings {
                        exec_ms: Some(exec_ms),
                        ..ReceiptTimings::default()
                    },
                ))
            }
        }
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        req: &FileWriteRequest,
    ) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let record = self.lookup_sandbox(
            sandbox_id,
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
        )?;
        if record.mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                record.mode,
                SandboxOperation::WriteFile,
                false,
                &record.resources,
                0,
                ReceiptTimings::default(),
            ));
        }

        let validated_path = match validate_workspace_path(&req.path) {
            Ok(p) => p,
            Err(err) => {
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    false,
                    &record.resources,
                    0,
                    ReceiptTimings::default(),
                ));
            }
        };

        let docker_host = self.resolve_docker_host(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::WriteFile,
            &record.resources,
        )?;

        let start = Instant::now();
        match self
            .runtime
            .write_file(
                &docker_host,
                &record.container_id,
                &validated_path,
                &req.contents,
                self.file_io_timeout,
            )
            .await
        {
            Ok(rt_ms) => {
                let file_io_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
                let receipt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    false,
                    &record.resources,
                    file_io_ms.max(1),
                    record.peak_memory_mb,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new((), receipt))
            }
            Err(failure) => {
                let file_io_ms = (start.elapsed().as_millis() as u64).max(1);
                let (code, step) = classify_docker_failure(
                    &failure,
                    WorkloadMode::Command,
                    DiagnosticStep::FileIo,
                );
                let err = HourglassError::provider(PROVIDER_ID, code, step);
                Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::WriteFile,
                    false,
                    &record.resources,
                    file_io_ms,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                ))
            }
        }
    }

    async fn read_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> Result<OutcomeEnvelope<FileReadResponse>, HourglassError> {
        let record = self.lookup_sandbox(
            sandbox_id,
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
        )?;
        if record.mode != WorkloadMode::Command {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Command,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                record.mode,
                SandboxOperation::ReadFile,
                false,
                &record.resources,
                0,
                ReceiptTimings::default(),
            ));
        }

        let validated_path = match validate_workspace_path(path) {
            Ok(p) => p,
            Err(err) => {
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &record.resources,
                    0,
                    ReceiptTimings::default(),
                ));
            }
        };

        let docker_host = self.resolve_docker_host(
            Some(sandbox_id.to_string()),
            WorkloadMode::Command,
            SandboxOperation::ReadFile,
            &record.resources,
        )?;

        let start = Instant::now();
        match self
            .runtime
            .read_file(
                &docker_host,
                &record.container_id,
                &validated_path,
                self.file_io_timeout,
            )
            .await
        {
            Ok((contents, rt_ms)) => {
                let file_io_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
                let resp = FileReadResponse {
                    path: path.to_string(),
                    contents,
                };
                let receipt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &record.resources,
                    file_io_ms.max(1),
                    record.peak_memory_mb,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new(resp, receipt))
            }
            Err(failure) => {
                let file_io_ms = (start.elapsed().as_millis() as u64).max(1);
                let (code, step) = classify_docker_failure(
                    &failure,
                    WorkloadMode::Command,
                    DiagnosticStep::FileIo,
                );
                let err = HourglassError::provider(PROVIDER_ID, code, step);
                Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Command,
                    SandboxOperation::ReadFile,
                    false,
                    &record.resources,
                    file_io_ms,
                    ReceiptTimings {
                        file_io_ms: Some(file_io_ms),
                        ..ReceiptTimings::default()
                    },
                ))
            }
        }
    }

    async fn status(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let record =
            self.lookup_sandbox(sandbox_id, WorkloadMode::Command, SandboxOperation::Status)?;
        let docker_host = self.resolve_docker_host(
            Some(sandbox_id.to_string()),
            record.mode,
            SandboxOperation::Status,
            &record.resources,
        )?;

        let inspected = match self
            .runtime
            .inspect_container(&docker_host, &record.container_id, self.inspect_timeout)
            .await
        {
            Ok(info) => info,
            Err(failure) => {
                let elapsed_ms = record.created_at.elapsed().as_millis() as u64;
                let (code, step) =
                    classify_docker_failure(&failure, record.mode, DiagnosticStep::Status);
                let err = HourglassError::provider(PROVIDER_ID, code, step);
                return Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    record.mode,
                    SandboxOperation::Status,
                    false,
                    &record.resources,
                    elapsed_ms.max(1),
                    ReceiptTimings {
                        active_duration_ms: Some(elapsed_ms),
                        ..ReceiptTimings::default()
                    },
                ));
            }
        };

        let active_duration_ms = inspected
            .active_duration_ms
            .unwrap_or_else(|| record.created_at.elapsed().as_millis() as u64);

        let (state, exit_code, failure_code) = if inspected.oom_killed {
            (
                SandboxState::Failed,
                Some(inspected.exit_code),
                Some(FailureCode::OomKilled),
            )
        } else if inspected.status == "created" {
            (SandboxState::Pending, None, None)
        } else if inspected.running {
            let s = if record.draining {
                SandboxState::Draining
            } else {
                SandboxState::Running
            };
            (s, None, None)
        } else if inspected.dead
            || (inspected.exit_code != 0 && !(record.draining && inspected.exit_code == 143))
        {
            let fc = match record.mode {
                WorkloadMode::Worker => FailureCode::WorkerEntrypointFailed,
                WorkloadMode::Command => FailureCode::Aborted,
            };
            (SandboxState::Failed, Some(inspected.exit_code), Some(fc))
        } else {
            (SandboxState::Stopped, Some(inspected.exit_code), None)
        };

        let outcome = match failure_code {
            Some(code) => ReceiptOutcome::failure(code, DiagnosticStep::Status),
            None => ReceiptOutcome::success(),
        };

        let peak_memory_mb = self
            .sample_and_record_peak_memory_mb(
                sandbox_id,
                &docker_host,
                &record.container_id,
                record.peak_memory_mb,
            )
            .await;

        let status = SandboxStatus {
            sandbox_id: sandbox_id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            mode: record.mode,
            state,
            exit_code,
            active_duration_ms: Some(active_duration_ms),
            failure_code,
            resources: Some(record.resources.clone()),
            peak_memory_mb,
        };
        let receipt = self.make_receipt(
            Some(sandbox_id.to_string()),
            record.mode,
            SandboxOperation::Status,
            false,
            &record.resources,
            0,
            peak_memory_mb,
            ReceiptTimings {
                active_duration_ms: Some(active_duration_ms),
                ..ReceiptTimings::default()
            },
            outcome,
        );
        Ok(OutcomeEnvelope::new(status, receipt))
    }

    async fn drain(
        &self,
        sandbox_id: &str,
    ) -> Result<OutcomeEnvelope<SandboxStatus>, HourglassError> {
        let record =
            self.lookup_sandbox(sandbox_id, WorkloadMode::Worker, SandboxOperation::Drain)?;
        if record.mode != WorkloadMode::Worker {
            let err = HourglassError::config(ConfigErrorKind::UnsupportedWorkloadMode {
                provider_id: PROVIDER_ID.to_string(),
                mode: WorkloadMode::Worker,
            });
            return Err(self.attach_failure_receipt(
                err,
                Some(sandbox_id.to_string()),
                record.mode,
                SandboxOperation::Drain,
                false,
                &record.resources,
                0,
                ReceiptTimings::default(),
            ));
        }

        let docker_host = self.resolve_docker_host(
            Some(sandbox_id.to_string()),
            WorkloadMode::Worker,
            SandboxOperation::Drain,
            &record.resources,
        )?;

        {
            let mut guard = self.sandboxes.lock().expect("docker sandbox map lock");
            if let Some(entry) = guard.get_mut(sandbox_id) {
                entry.draining = true;
            }
        }

        let peak_memory_mb = self
            .sample_and_record_peak_memory_mb(
                sandbox_id,
                &docker_host,
                &record.container_id,
                record.peak_memory_mb,
            )
            .await;

        let drain_timeout = Duration::from_secs(record.drain_grace_secs.saturating_add(15));
        let start = Instant::now();
        match self
            .runtime
            .stop_container(
                &docker_host,
                &record.container_id,
                record.drain_grace_secs,
                drain_timeout,
            )
            .await
        {
            Ok((new_state, rt_ms)) => {
                let drain_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
                let active_duration_ms =
                    (record.created_at.elapsed().as_millis() as u64).max(drain_ms);
                let status = SandboxStatus {
                    sandbox_id: sandbox_id.to_string(),
                    provider_id: PROVIDER_ID.to_string(),
                    mode: WorkloadMode::Worker,
                    state: new_state,
                    exit_code: None,
                    active_duration_ms: Some(active_duration_ms),
                    failure_code: None,
                    resources: Some(record.resources.clone()),
                    peak_memory_mb,
                };
                let receipt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    false,
                    &record.resources,
                    drain_ms.max(1),
                    peak_memory_mb,
                    ReceiptTimings {
                        drain_ms: Some(drain_ms),
                        active_duration_ms: Some(active_duration_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new(status, receipt))
            }
            Err(failure) => {
                let drain_ms = (start.elapsed().as_millis() as u64).max(1);
                let (code, step) =
                    classify_docker_failure(&failure, WorkloadMode::Worker, DiagnosticStep::Drain);
                let err = HourglassError::provider(PROVIDER_ID, code, step);
                Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    WorkloadMode::Worker,
                    SandboxOperation::Drain,
                    false,
                    &record.resources,
                    drain_ms,
                    ReceiptTimings {
                        drain_ms: Some(drain_ms),
                        ..ReceiptTimings::default()
                    },
                ))
            }
        }
    }

    async fn destroy(&self, sandbox_id: &str) -> Result<OutcomeEnvelope<()>, HourglassError> {
        let record =
            self.lookup_sandbox(sandbox_id, WorkloadMode::Command, SandboxOperation::Destroy)?;
        let docker_host = self.resolve_docker_host(
            Some(sandbox_id.to_string()),
            record.mode,
            SandboxOperation::Destroy,
            &record.resources,
        )?;

        let peak_memory_mb = self
            .sample_and_record_peak_memory_mb(
                sandbox_id,
                &docker_host,
                &record.container_id,
                record.peak_memory_mb,
            )
            .await;

        let start = Instant::now();
        match self
            .runtime
            .remove_container(&docker_host, &record.container_id, self.teardown_timeout)
            .await
        {
            Ok(rt_ms) => {
                self.sandboxes
                    .lock()
                    .expect("docker sandbox map lock")
                    .remove(sandbox_id);
                let teardown_ms = (start.elapsed().as_millis() as u64).max(rt_ms);
                let active_duration_ms =
                    (record.created_at.elapsed().as_millis() as u64).max(teardown_ms);
                let receipt = self.make_receipt(
                    Some(sandbox_id.to_string()),
                    record.mode,
                    SandboxOperation::Destroy,
                    false,
                    &record.resources,
                    teardown_ms.max(1),
                    peak_memory_mb,
                    ReceiptTimings {
                        teardown_ms: Some(teardown_ms),
                        active_duration_ms: Some(active_duration_ms),
                        ..ReceiptTimings::default()
                    },
                    ReceiptOutcome::success(),
                );
                Ok(OutcomeEnvelope::new((), receipt))
            }
            Err(failure) => {
                let teardown_ms = (start.elapsed().as_millis() as u64).max(1);
                let (code, step) =
                    classify_docker_failure(&failure, record.mode, DiagnosticStep::Teardown);
                let err = HourglassError::provider(PROVIDER_ID, code, step);
                Err(self.attach_failure_receipt(
                    err,
                    Some(sandbox_id.to_string()),
                    record.mode,
                    SandboxOperation::Destroy,
                    false,
                    &record.resources,
                    teardown_ms,
                    ReceiptTimings {
                        teardown_ms: Some(teardown_ms),
                        ..ReceiptTimings::default()
                    },
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::{
        assert_error_no_canary_leak, assert_no_canary_leak, run_canary_scrubbing_conformance,
        run_mode_aware_conformance, DEFAULT_CANARY_SECRET,
    };
    use crate::types::{CapabilityRequirements, MeasurementVantage};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(unix)]
    fn write_executable_test_shim(path: &Path, script: &str) {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(path)
            .expect("create executable test shim");
        file.set_permissions(std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 executable test shim");
        file.write_all(script.as_bytes())
            .expect("write executable test shim");
        file.sync_all().expect("sync executable test shim");
    }

    #[derive(Debug, Clone)]
    struct MockContainerState {
        running: bool,
        status: String,
        oom_killed: bool,
        dead: bool,
        exit_code: i32,
        peak_memory_mb: Option<u64>,
        files: BTreeMap<String, Vec<u8>>,
        _guest_env: BTreeMap<String, String>,
    }

    #[derive(Clone, Default)]
    struct MockFaultConfig {
        run_failure: Option<DockerCommandFailure>,
        exec_failure: Option<DockerCommandFailure>,
        write_failure: Option<DockerCommandFailure>,
        read_failure: Option<DockerCommandFailure>,
        inspect_failure: Option<DockerCommandFailure>,
        stop_failure: Option<DockerCommandFailure>,
        remove_failure: Option<DockerCommandFailure>,
        worker_initial_state: Option<(bool, String, bool, i32)>,
    }

    /// Deterministic in-memory [`DockerRuntime`] simulating container lifecycles, binary file I/O,
    /// `exec` timeouts, OOM kills, image pull failures, and canary-tainted daemon stderr.
    #[derive(Default)]
    struct MockDockerRuntime {
        next_id: AtomicU64,
        containers: Mutex<BTreeMap<String, MockContainerState>>,
        faults: Mutex<MockFaultConfig>,
        recorded_runs: Mutex<Vec<DockerRunSpec>>,
        recorded_stop_graces: Mutex<Vec<u64>>,
    }

    impl MockDockerRuntime {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn with_faults(faults: MockFaultConfig) -> Arc<Self> {
            Arc::new(Self {
                next_id: AtomicU64::new(1),
                containers: Mutex::new(BTreeMap::new()),
                faults: Mutex::new(faults),
                recorded_runs: Mutex::new(Vec::new()),
                recorded_stop_graces: Mutex::new(Vec::new()),
            })
        }

        fn mark_oom_killed(&self, container_id: &str) {
            let mut guard = self.containers.lock().expect("mock containers lock");
            if let Some(c) = guard.get_mut(container_id) {
                c.running = false;
                c.status = "exited".to_string();
                c.oom_killed = true;
                c.exit_code = 137;
            }
        }

        fn set_peak_memory_mb(&self, container_id: &str, peak_memory_mb: Option<u64>) {
            let mut guard = self.containers.lock().expect("mock containers lock");
            if let Some(c) = guard.get_mut(container_id) {
                c.peak_memory_mb = peak_memory_mb;
            }
        }

        fn set_faults(&self, faults: MockFaultConfig) {
            *self.faults.lock().expect("mock faults lock") = faults;
        }

        fn recorded_runs(&self) -> Vec<DockerRunSpec> {
            self.recorded_runs
                .lock()
                .expect("recorded runs lock")
                .clone()
        }

        fn recorded_stop_graces(&self) -> Vec<u64> {
            self.recorded_stop_graces
                .lock()
                .expect("recorded stop graces lock")
                .clone()
        }
    }

    fn simulate_guest_exec(argv: &[String], stdin: Option<&[u8]>) -> ExecOutput {
        if argv.len() >= 3 && (argv[1] == "-c" || argv[1] == "-lc") {
            let script = argv[2].trim();
            if let Some(rest) = script.strip_prefix("printf ") {
                let text = rest.trim_matches('\'').trim_matches('"');
                return ExecOutput {
                    exit_code: 0,
                    stdout: text.as_bytes().to_vec(),
                    stderr: Vec::new(),
                };
            }
            if let Some(rest) = script.strip_prefix("echo ") {
                let mut out = rest
                    .trim_matches('\'')
                    .trim_matches('"')
                    .as_bytes()
                    .to_vec();
                out.push(b'\n');
                return ExecOutput {
                    exit_code: 0,
                    stdout: out,
                    stderr: Vec::new(),
                };
            }
            if let Some(rest) = script.strip_prefix("exit ") {
                let code = rest.trim().parse::<i32>().unwrap_or(1);
                return ExecOutput {
                    exit_code: code,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                };
            }
        }
        if argv.first().map(String::as_str) == Some("cat") {
            return ExecOutput {
                exit_code: 0,
                stdout: stdin.unwrap_or_default().to_vec(),
                stderr: Vec::new(),
            };
        }
        ExecOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    #[async_trait]
    impl DockerRuntime for MockDockerRuntime {
        async fn run_container(
            &self,
            spec: &DockerRunSpec,
        ) -> Result<(String, u64), DockerCommandFailure> {
            self.recorded_runs
                .lock()
                .expect("recorded runs lock")
                .push(spec.clone());

            let (run_fault, worker_init) = {
                let faults = self.faults.lock().expect("mock faults lock");
                (
                    faults.run_failure.clone(),
                    faults.worker_initial_state.clone(),
                )
            };
            if let Some(err) = run_fault {
                return Err(err);
            }

            let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
            let container_id = format!("mockctr{seq:016x}");
            let (running, status, oom_killed, exit_code) =
                worker_init.unwrap_or_else(|| (true, "running".to_string(), false, 0));

            let state = MockContainerState {
                running,
                status,
                oom_killed,
                dead: false,
                exit_code,
                peak_memory_mb: None,
                files: BTreeMap::new(),
                _guest_env: spec.env.expose_for_guest_injection().clone(),
            };
            self.containers
                .lock()
                .expect("mock containers lock")
                .insert(container_id.clone(), state);

            Ok((container_id, 5))
        }

        async fn exec_container(
            &self,
            spec: &DockerExecSpec,
        ) -> Result<DockerExecResult, DockerCommandFailure> {
            if let Some(err) = self
                .faults
                .lock()
                .expect("mock faults lock")
                .exec_failure
                .clone()
            {
                return Err(err);
            }
            {
                let guard = self.containers.lock().expect("mock containers lock");
                let c = guard.get(&spec.container_id).ok_or_else(|| {
                    DockerCommandFailure::new(
                        Some(125),
                        "Error response from daemon: No such container",
                    )
                })?;
                if c.oom_killed {
                    return Err(DockerCommandFailure::oom_killed(Some(137)));
                }
                if !c.running {
                    return Err(DockerCommandFailure::new(
                        Some(125),
                        "Error response from daemon: container is not running",
                    ));
                }
            }
            let _exec_env = spec.env.expose_for_guest_injection();
            let output = simulate_guest_exec(&spec.argv, spec.stdin.as_deref());
            Ok(DockerExecResult {
                output,
                elapsed_ms: 2,
            })
        }

        async fn write_file(
            &self,
            _docker_host: &Option<String>,
            container_id: &str,
            validated_workspace_path: &str,
            contents: &[u8],
            _timeout: Duration,
        ) -> Result<u64, DockerCommandFailure> {
            if let Some(err) = self
                .faults
                .lock()
                .expect("mock faults lock")
                .write_failure
                .clone()
            {
                return Err(err);
            }
            let mut guard = self.containers.lock().expect("mock containers lock");
            let c = guard.get_mut(container_id).ok_or_else(|| {
                DockerCommandFailure::new(
                    Some(125),
                    "Error response from daemon: No such container",
                )
            })?;
            c.files
                .insert(validated_workspace_path.to_string(), contents.to_vec());
            Ok(1)
        }

        async fn read_file(
            &self,
            _docker_host: &Option<String>,
            container_id: &str,
            validated_workspace_path: &str,
            _timeout: Duration,
        ) -> Result<(Vec<u8>, u64), DockerCommandFailure> {
            if let Some(err) = self
                .faults
                .lock()
                .expect("mock faults lock")
                .read_failure
                .clone()
            {
                return Err(err);
            }
            let guard = self.containers.lock().expect("mock containers lock");
            let c = guard.get(container_id).ok_or_else(|| {
                DockerCommandFailure::new(
                    Some(125),
                    "Error response from daemon: No such container",
                )
            })?;
            let bytes = c
                .files
                .get(validated_workspace_path)
                .cloned()
                .ok_or_else(|| {
                    DockerCommandFailure::new(Some(1), "cat: No such file or directory")
                })?;
            Ok((bytes, 1))
        }

        async fn inspect_container(
            &self,
            _docker_host: &Option<String>,
            container_id: &str,
            _timeout: Duration,
        ) -> Result<DockerInspectResult, DockerCommandFailure> {
            if let Some(err) = self
                .faults
                .lock()
                .expect("mock faults lock")
                .inspect_failure
                .clone()
            {
                return Err(err);
            }
            let guard = self.containers.lock().expect("mock containers lock");
            let c = guard
                .get(container_id)
                .ok_or_else(|| DockerCommandFailure::new(Some(1), "Error: No such object"))?;
            Ok(DockerInspectResult {
                running: c.running,
                status: c.status.clone(),
                oom_killed: c.oom_killed,
                dead: c.dead,
                exit_code: c.exit_code,
                active_duration_ms: Some(12),
            })
        }

        async fn stop_container(
            &self,
            _docker_host: &Option<String>,
            container_id: &str,
            drain_grace_secs: u64,
            _timeout: Duration,
        ) -> Result<(SandboxState, u64), DockerCommandFailure> {
            if let Some(err) = self
                .faults
                .lock()
                .expect("mock faults lock")
                .stop_failure
                .clone()
            {
                return Err(err);
            }
            let mut guard = self.containers.lock().expect("mock containers lock");
            let c = guard.get_mut(container_id).ok_or_else(|| {
                DockerCommandFailure::new(Some(1), "Error response from daemon: No such container")
            })?;
            c.running = false;
            c.status = "exited".to_string();
            c.exit_code = 0;
            drop(guard);
            self.recorded_stop_graces
                .lock()
                .expect("recorded stop graces lock")
                .push(drain_grace_secs);
            Ok((SandboxState::Stopped, 4))
        }

        async fn remove_container(
            &self,
            _docker_host: &Option<String>,
            container_id: &str,
            _timeout: Duration,
        ) -> Result<u64, DockerCommandFailure> {
            if let Some(err) = self
                .faults
                .lock()
                .expect("mock faults lock")
                .remove_failure
                .clone()
            {
                return Err(err);
            }
            self.containers
                .lock()
                .expect("mock containers lock")
                .remove(container_id);
            Ok(2)
        }

        async fn read_peak_memory_mb(
            &self,
            _docker_host: &Option<String>,
            container_id: &str,
            _timeout: Duration,
        ) -> Option<u64> {
            let guard = self.containers.lock().expect("mock containers lock");
            let c = guard.get(container_id)?;
            // Real `docker exec` only succeeds while the container is running.
            c.running.then_some(c.peak_memory_mb).flatten()
        }
    }

    fn make_mock_provider(runtime: Arc<MockDockerRuntime>) -> DockerProvider {
        let creds = EnvConfigCredentialSource::with_env_map(
            HourglassConfig::default(),
            BTreeMap::from([(
                "DOCKER_HOST".to_string(),
                "unix:///var/run/mock-docker.sock".to_string(),
            )]),
        )
        .expect("valid mock credential source");
        DockerProvider::with_runtime(Arc::new(creds), runtime)
    }

    #[test]
    fn docker_capabilities_and_rate_card_match_spec() {
        let rt = MockDockerRuntime::new();
        let provider = make_mock_provider(rt);
        let caps = provider.capabilities();

        assert_eq!(caps.provider_id, "docker");
        assert_eq!(caps.os_environment, OsEnvironment::Linux);
        assert_eq!(caps.isolation_tier, IsolationTier::Container);
        assert_eq!(
            caps.egress_modes,
            vec![EgressCapability::None, EgressCapability::Full]
        );
        assert!(!caps.secret_proxy_supported);
        assert!(caps.zero_ambient_credentials);
        assert!(!caps.warm_pool_supported);
        assert!(!caps.snapshot_pause_supported);
        assert!(caps.command_mode);
        assert!(caps.worker_mode);
    }

    #[tokio::test]
    async fn docker_provider_passes_mode_aware_conformance_in_command_and_worker_modes() {
        let rt = MockDockerRuntime::new();
        let provider = make_mock_provider(rt.clone());

        let receipts = run_mode_aware_conformance(&provider, "alpine:3.20")
            .await
            .expect("mode-aware conformance (Command + Worker) must pass");

        assert_eq!(receipts.len(), 10);
        for rcpt in &receipts[..6] {
            assert_eq!(rcpt.provider, "docker");
            assert_eq!(rcpt.mode, WorkloadMode::Command);
            assert_eq!(rcpt.measurement_vantage, MeasurementVantage::InPath);
            assert_eq!(rcpt.cost.billing_model, BillingModel::Local);
            assert_eq!(rcpt.cost.catalog_estimated_cost_usd, 0.0);
            if rcpt.operation == SandboxOperation::Status {
                assert_eq!(rcpt.resources.vcpu_seconds, 0.0);
                assert_eq!(rcpt.resources.memory_gb_seconds, 0.0);
            } else {
                assert!(rcpt.resources.vcpu_seconds > 0.0);
                assert!(rcpt.resources.memory_gb_seconds > 0.0);
            }
        }
        for rcpt in &receipts[6..] {
            assert_eq!(rcpt.provider, "docker");
            assert_eq!(rcpt.mode, WorkloadMode::Worker);
            assert_eq!(rcpt.measurement_vantage, MeasurementVantage::OutOfBand);
            assert_eq!(rcpt.cost.billing_model, BillingModel::Local);
            assert_eq!(rcpt.cost.catalog_estimated_cost_usd, 0.0);
        }

        let runs = rt.recorded_runs();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].mode, WorkloadMode::Command);
        assert_eq!(runs[0].entrypoint_prog, "sleep");
        assert_eq!(runs[0].entrypoint_args, vec!["infinity"]);
        assert_eq!(runs[0].egress, EgressPolicy::None);
        assert_eq!(
            runs[0].docker_host.as_deref(),
            Some("unix:///var/run/mock-docker.sock")
        );

        assert_eq!(runs[1].mode, WorkloadMode::Worker);
        assert_eq!(runs[1].entrypoint_prog, "/bin/sh");
        assert_eq!(runs[1].entrypoint_args, vec!["-c", "sleep 30"]);
        assert_eq!(rt.recorded_stop_graces(), vec![5]);
    }

    #[tokio::test]
    async fn docker_provider_passes_canary_scrubbing_conformance_and_scrubs_all_operations() {
        let canary = DEFAULT_CANARY_SECRET;
        let healthy = make_mock_provider(MockDockerRuntime::new());
        let failing_rt = MockDockerRuntime::with_faults(MockFaultConfig {
            run_failure: Some(DockerCommandFailure::new(
                Some(125),
                format!(
                    "docker: Error response from daemon: OCI runtime create failed: env SECRET={canary}"
                ),
            )),
            ..MockFaultConfig::default()
        });
        let failing = make_mock_provider(failing_rt);

        run_canary_scrubbing_conformance(&healthy, &failing, "alpine:3.20", canary)
            .await
            .expect("mandatory canary scrubbing conformance must pass");

        // Also verify canary scrubbing across exec, file I/O, status, drain, and destroy failures.
        let rt = MockDockerRuntime::new();
        let provider = make_mock_provider(rt.clone());
        let mut create_req = CreateSandboxRequest::command("alpine:3.20");
        create_req.env.insert("GUEST_SECRET", canary);
        let created = provider.create(&create_req).await.expect("create succeeds");
        let sbx_id = created.data.sandbox_id;

        rt.set_faults(MockFaultConfig {
            exec_failure: Some(DockerCommandFailure::new(
                Some(125),
                format!("Error response from daemon: exec crashed with {canary}"),
            )),
            write_failure: Some(DockerCommandFailure::new(
                Some(1),
                format!("write error leaking {canary}"),
            )),
            read_failure: Some(DockerCommandFailure::new(
                Some(1),
                format!("read error leaking {canary}"),
            )),
            inspect_failure: Some(DockerCommandFailure::new(
                Some(1),
                format!("inspect error leaking {canary}"),
            )),
            remove_failure: Some(DockerCommandFailure::new(
                Some(1),
                format!("rm error leaking {canary}"),
            )),
            ..MockFaultConfig::default()
        });

        let mut exec_req = ExecRequest::new(["echo", "hi"]);
        exec_req.env.insert("EXEC_SECRET", canary);
        let exec_err = provider.exec(&sbx_id, &exec_req).await.unwrap_err();
        assert_error_no_canary_leak(&exec_err, canary, "docker exec daemon error");
        assert!(exec_err.receipt().is_some());

        let write_err = provider
            .write_file(
                &sbx_id,
                &FileWriteRequest {
                    path: "/workspace/test.txt".to_string(),
                    contents: b"abc".to_vec(),
                },
            )
            .await
            .unwrap_err();
        assert_error_no_canary_leak(&write_err, canary, "docker write_file error");

        let read_err = provider
            .read_file(&sbx_id, "/workspace/test.txt")
            .await
            .unwrap_err();
        assert_error_no_canary_leak(&read_err, canary, "docker read_file error");

        let status_err = provider.status(&sbx_id).await.unwrap_err();
        assert_error_no_canary_leak(&status_err, canary, "docker status error");

        let destroy_err = provider.destroy(&sbx_id).await.unwrap_err();
        assert_error_no_canary_leak(&destroy_err, canary, "docker destroy error");
    }

    #[tokio::test]
    async fn temp_env_file_is_0600_cleaned_up_immediately_and_cli_argv_contains_zero_secrets() {
        let canary = DEFAULT_CANARY_SECRET;
        let tmp = tempfile::tempdir().expect("create tempdir");

        let mut secret_env = SecretEnvMap::new();
        secret_env.insert("API_SECRET", canary);
        secret_env.insert("SECOND_TOKEN", "another_secret_token_value");

        // 1. Direct verification of 0600 permissions, content, and immediate cleanup.
        let guard = TempEnvFile::create_in(tmp.path(), &secret_env)
            .expect("create temp env file")
            .expect("non-empty env yields Some(TempEnvFile)");
        let env_path = guard.path().to_path_buf();
        assert!(
            env_path.exists(),
            "temp env file must exist while guard is alive"
        );

        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&env_path)
                .expect("stat temp env file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "temp env file permissions must be strictly 0600, got {mode:o}"
            );
        }

        let raw_contents = std::fs::read_to_string(&env_path).expect("read temp env file");
        assert!(raw_contents.contains(&format!("API_SECRET={canary}\n")));

        // 2. Verify constructed `docker run` and `docker exec` CLI argv NEVER contain `-e`, `--env`, or secret values.
        let run_spec = DockerRunSpec {
            docker_host: None,
            mode: WorkloadMode::Command,
            image: "alpine:3.20".to_string(),
            entrypoint_prog: "sleep".to_string(),
            entrypoint_args: vec!["infinity".to_string()],
            env: secret_env.clone(),
            egress: EgressPolicy::None,
            resources: ResourceSpec::new(1.5, 512),
            timeout: Duration::from_secs(10),
        };
        let run_argv = build_docker_run_args(&run_spec, Some(&env_path));
        for arg in &run_argv {
            assert_ne!(arg, "-e", "docker run argv must never pass -e");
            assert_ne!(arg, "--env", "docker run argv must never pass --env");
            assert!(
                !arg.contains(canary) && !arg.contains("another_secret_token_value"),
                "docker run argv leaked secret value: {arg}"
            );
        }
        assert!(run_argv
            .windows(2)
            .any(|w| w[0] == "--network" && w[1] == "none"));
        assert!(run_argv
            .windows(2)
            .any(|w| w[0] == "--cpus" && w[1] == "1.5"));
        assert!(run_argv
            .windows(2)
            .any(|w| w[0] == "--memory" && w[1] == "512m"));
        assert!(run_argv
            .windows(2)
            .any(|w| w[0] == "--workdir" && w[1] == "/workspace"));
        assert!(run_argv
            .windows(2)
            .any(|w| w[0] == "--env-file" && Path::new(&w[1]) == env_path));

        let exec_spec = DockerExecSpec {
            docker_host: None,
            container_id: "ctr123456".to_string(),
            argv: vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()],
            cwd: Some("/workspace/sub".to_string()),
            env: secret_env.clone(),
            stdin: None,
            timeout: Duration::from_secs(10),
        };
        let exec_argv = build_docker_exec_args(&exec_spec, Some(&env_path));
        for arg in &exec_argv {
            assert_ne!(arg, "-e", "docker exec argv must never pass -e");
            assert_ne!(arg, "--env", "docker exec argv must never pass --env");
            assert!(
                !arg.contains(canary) && !arg.contains("another_secret_token_value"),
                "docker exec argv leaked secret value: {arg}"
            );
        }

        guard.cleanup();
        assert!(
            !env_path.exists(),
            "temp env file must be deleted immediately on cleanup()"
        );

        // 3. End-to-end `CliDockerRuntime` test using a local fake-docker shim script to prove
        //    0600 file creation during child execution and zero leftover `.env` files afterward.
        #[cfg(unix)]
        {
            let env_dir = tmp.path().join("env_dir");
            std::fs::create_dir_all(&env_dir).expect("create env_dir");
            let fake_docker = tmp.path().join("fake-docker.sh");
            let script = r#"#!/bin/sh
set -eu
subcmd="$1"
shift
env_file=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -e|--env)
      echo "forbidden -e flag passed on argv" >&2
      exit 125
      ;;
    --env-file)
      env_file="$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    *)
      shift
      ;;
  esac
done
if [ -n "$env_file" ]; then
  if [ ! -f "$env_file" ]; then
    echo "missing env file" >&2
    exit 125
  fi
fi
if [ "$subcmd" = "run" ]; then
  echo "deadbeefcafebabe0123456789abcdef"
elif [ "$subcmd" = "exec" ]; then
  printf "shim-exec-ok"
fi
"#;
            write_executable_test_shim(&fake_docker, script);

            let cli_rt = CliDockerRuntime::with_binary_and_temp_dir(&fake_docker, &env_dir);
            let (cid, _) = cli_rt
                .run_container(&run_spec)
                .await
                .expect("CliDockerRuntime run_container via shim");
            assert_eq!(cid, "deadbeefcafebabe0123456789abcdef");

            let remaining: Vec<_> = std::fs::read_dir(&env_dir).expect("read env_dir").collect();
            assert!(
                remaining.is_empty(),
                "zero temp env files may remain after CliDockerRuntime::run_container"
            );

            let exec_res = cli_rt
                .exec_container(&DockerExecSpec {
                    container_id: cid,
                    ..exec_spec
                })
                .await
                .expect("CliDockerRuntime exec_container via shim");
            assert_eq!(exec_res.output.stdout_utf8_lossy(), "shim-exec-ok");

            let remaining_after_exec: Vec<_> = std::fs::read_dir(&env_dir)
                .expect("read env_dir after exec")
                .collect();
            assert!(
                remaining_after_exec.is_empty(),
                "zero temp env files may remain after CliDockerRuntime::exec_container"
            );
        }
    }

    #[tokio::test]
    async fn failure_taxonomy_covers_shared_command_and_worker_families() {
        let canary = DEFAULT_CANARY_SECRET;

        // 1. Image pull errors (`ErrImagePull` and `manifest unknown`) -> ImagePullFailed (Shared family)
        for raw_err in [
            format!("ErrImagePull: failed to pull image repo/private:v1 (token={canary})"),
            format!("Error response from daemon: manifest for foo/bar:99 not found: manifest unknown ({canary})"),
        ] {
            let rt = MockDockerRuntime::with_faults(MockFaultConfig {
                run_failure: Some(DockerCommandFailure::new(Some(125), raw_err)),
                ..MockFaultConfig::default()
            });
            let provider = make_mock_provider(rt);
            let err = provider
                .create(&CreateSandboxRequest::command("foo/bar:99"))
                .await
                .unwrap_err();
            assert_eq!(err.failure_code(), FailureCode::ImagePullFailed);
            assert_eq!(err.diagnostic_step(), DiagnosticStep::Provision);
            assert_error_no_canary_leak(&err, canary, "image pull error classification");
            let rcpt = err.receipt().expect("failure receipt attached");
            assert!(!rcpt.outcome.ok);
            assert_eq!(rcpt.outcome.failure_code, Some(FailureCode::ImagePullFailed));
        }

        // 2. Capability unsatisfied on unsupported `EgressPolicy::Allowlist` or higher `IsolationTier`
        let rt = MockDockerRuntime::new();
        let provider = make_mock_provider(rt.clone());
        let mut allowlist_req = CreateSandboxRequest::command("alpine:3.20");
        allowlist_req.egress = EgressPolicy::Allowlist(vec!["api.example.com".to_string()]);
        let cap_err = provider.create(&allowlist_req).await.unwrap_err();
        assert_eq!(cap_err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(cap_err.diagnostic_step(), DiagnosticStep::CapabilityGate);

        let mut microvm_req = CreateSandboxRequest::command("alpine:3.20");
        microvm_req.capabilities = CapabilityRequirements {
            min_isolation_tier: Some(IsolationTier::MicroVm),
            ..CapabilityRequirements::default()
        };
        let tier_err = provider.create(&microvm_req).await.unwrap_err();
        assert_eq!(tier_err.failure_code(), FailureCode::CapabilityUnsatisfied);

        // 3. Command-mode failures: ExecTimeout, FileIoError (path traversal / null bytes), OomKilled
        let created = provider
            .create(&CreateSandboxRequest::command("alpine:3.20"))
            .await
            .expect("create command sandbox");
        let cmd_id = created.data.sandbox_id;
        let ctr_id = created.data.provider_instance_id.unwrap();

        for bad_path in [
            "../etc/passwd",
            "/workspace/../etc/shadow",
            "/etc/hosts",
            "/workspace_escape/file.txt",
            "/workspace/bad\0name.txt",
            "/workspace",
            "/workspace/",
            "",
        ] {
            let w_err = provider
                .write_file(
                    &cmd_id,
                    &FileWriteRequest {
                        path: bad_path.to_string(),
                        contents: b"x".to_vec(),
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(
                w_err.failure_code(),
                FailureCode::FileIoError,
                "expected FileIoError for write path `{bad_path:?}`"
            );
            assert_eq!(w_err.diagnostic_step(), DiagnosticStep::FileIo);

            let r_err = provider.read_file(&cmd_id, bad_path).await.unwrap_err();
            assert_eq!(
                r_err.failure_code(),
                FailureCode::FileIoError,
                "expected FileIoError for read path `{bad_path:?}`"
            );
        }

        // Calling Worker `drain` on a Command sandbox must fail cleanly with CapabilityUnsatisfied.
        let wrong_drain = provider.drain(&cmd_id).await.unwrap_err();
        assert_eq!(
            wrong_drain.failure_code(),
            FailureCode::CapabilityUnsatisfied
        );

        // Exec timeout -> FailureCode::ExecTimeout
        rt.set_faults(MockFaultConfig {
            exec_failure: Some(DockerCommandFailure::timeout()),
            ..MockFaultConfig::default()
        });
        let timeout_err = provider
            .exec(&cmd_id, &ExecRequest::new(["sleep", "60"]))
            .await
            .unwrap_err();
        assert_eq!(timeout_err.failure_code(), FailureCode::ExecTimeout);
        assert_eq!(timeout_err.diagnostic_step(), DiagnosticStep::Exec);
        assert_eq!(
            timeout_err.receipt().unwrap().measurement_vantage,
            MeasurementVantage::InPath
        );
        rt.set_faults(MockFaultConfig::default());

        // OOMKilled container -> `status` reports Failed + FailureCode::OomKilled, `exec` reports OomKilled
        rt.mark_oom_killed(&ctr_id);
        let oom_status = provider
            .status(&cmd_id)
            .await
            .expect("status on OOM container");
        assert_no_canary_leak(&oom_status, canary, "OOM status check");
        assert_eq!(oom_status.data.state, SandboxState::Failed);
        assert_eq!(oom_status.data.failure_code, Some(FailureCode::OomKilled));
        assert_eq!(oom_status.data.exit_code, Some(137));

        let oom_exec = provider
            .exec(&cmd_id, &ExecRequest::new(["true"]))
            .await
            .unwrap_err();
        assert_eq!(oom_exec.failure_code(), FailureCode::OomKilled);

        // 4. Worker-mode failures: empty entrypoint, entrypoint crash, never ready, drain deadline exceeded,
        //    and rejecting Command-only `exec` / `write_file` / `read_file` on a Worker sandbox.
        let empty_worker = CreateSandboxRequest::worker("alpine:3.20", Vec::new());
        let empty_ep_err = provider.spawn_worker(&empty_worker).await.unwrap_err();
        assert_eq!(
            empty_ep_err.failure_code(),
            FailureCode::WorkerEntrypointFailed
        );
        assert_eq!(empty_ep_err.diagnostic_step(), DiagnosticStep::WorkerBoot);
        assert_eq!(
            empty_ep_err.receipt().unwrap().measurement_vantage,
            MeasurementVantage::OutOfBand
        );

        let never_ready_rt = MockDockerRuntime::with_faults(MockFaultConfig {
            run_failure: Some(DockerCommandFailure::timeout()),
            ..MockFaultConfig::default()
        });
        let never_ready_provider = make_mock_provider(never_ready_rt);
        let nr_err = never_ready_provider
            .spawn_worker(&CreateSandboxRequest::worker(
                "alpine:3.20",
                vec!["/bin/worker".to_string()],
            ))
            .await
            .unwrap_err();
        assert_eq!(nr_err.failure_code(), FailureCode::WorkerNeverReady);
        assert_eq!(nr_err.diagnostic_step(), DiagnosticStep::WorkerBoot);
        assert_eq!(
            nr_err.receipt().unwrap().measurement_vantage,
            MeasurementVantage::OutOfBand
        );

        let worker_created = provider
            .spawn_worker(&CreateSandboxRequest::worker(
                "alpine:3.20",
                vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "sleep 30".to_string(),
                ],
            ))
            .await
            .expect("spawn healthy worker");
        let worker_id = worker_created.data.sandbox_id;

        // Command-only operations on a Worker sandbox reject cleanly without panicking.
        assert_eq!(
            provider
                .exec(&worker_id, &ExecRequest::new(["true"]))
                .await
                .unwrap_err()
                .failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            provider
                .write_file(
                    &worker_id,
                    &FileWriteRequest {
                        path: "/workspace/a".to_string(),
                        contents: vec![],
                    }
                )
                .await
                .unwrap_err()
                .failure_code(),
            FailureCode::CapabilityUnsatisfied
        );
        assert_eq!(
            provider
                .read_file(&worker_id, "/workspace/a")
                .await
                .unwrap_err()
                .failure_code(),
            FailureCode::CapabilityUnsatisfied
        );

        // Drain deadline exceeded -> FailureCode::DrainDeadlineExceeded (OutOfBand)
        rt.set_faults(MockFaultConfig {
            stop_failure: Some(DockerCommandFailure::timeout()),
            ..MockFaultConfig::default()
        });
        let drain_err = provider.drain(&worker_id).await.unwrap_err();
        assert_eq!(drain_err.failure_code(), FailureCode::DrainDeadlineExceeded);
        assert_eq!(drain_err.diagnostic_step(), DiagnosticStep::Drain);
        assert_eq!(
            drain_err.receipt().unwrap().measurement_vantage,
            MeasurementVantage::OutOfBand
        );
    }

    #[tokio::test]
    async fn live_docker_info_smoke_test_runs_when_daemon_available_and_skips_cleanly_otherwise() {
        let cli = CliDockerRuntime::new();
        let docker_host = std::env::var("DOCKER_HOST")
            .ok()
            .filter(|v| !v.trim().is_empty());

        if !cli
            .check_daemon_available(&docker_host, Duration::from_secs(3))
            .await
        {
            // Cleanly skip when no local Docker daemon is running or accessible (e.g., CI / sandbox).
            return;
        }

        let provider = DockerProvider::default_local().expect("default_local DockerProvider");
        assert_eq!(provider.provider_id(), "docker");

        // Opt-in full container lifecycle smoke test when `HOURGLASS_LIVE_DOCKER_SMOKE=1`
        // so offline environments without cached images never hang pulling from Docker Hub.
        if std::env::var("HOURGLASS_LIVE_DOCKER_SMOKE").as_deref() == Ok("1") {
            let image = std::env::var("HOURGLASS_LIVE_DOCKER_IMAGE")
                .unwrap_or_else(|_| "alpine:3.20".to_string());
            let receipts = run_mode_aware_conformance(&provider, &image)
                .await
                .expect("live Docker conformance smoke test");
            assert_eq!(receipts.len(), 10);
        }
    }

    #[tokio::test]
    async fn docker_provider_propagates_resources_and_high_water_peak_memory_mb() {
        assert_eq!(parse_cgroup_peak_bytes_to_mb(""), None);
        assert_eq!(parse_cgroup_peak_bytes_to_mb("0\n"), None);
        assert_eq!(parse_cgroup_peak_bytes_to_mb("max\n"), None);
        assert_eq!(parse_cgroup_peak_bytes_to_mb("1\n"), Some(1));
        assert_eq!(parse_cgroup_peak_bytes_to_mb("134217728\n"), Some(128));
        assert_eq!(parse_cgroup_peak_bytes_to_mb("134217729\n"), Some(129));

        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let shim = tmp.path().join("fake-docker-peak.sh");
            let script = r#"#!/bin/sh
set -eu
if [ "$1" = "exec" ] && [ "$2" = "ctr_cgroup_v2" ]; then
  echo "268435457"
else
  echo "Error response from daemon: container is not running" >&2
  exit 1
fi
"#;
            write_executable_test_shim(&shim, script);
            let cli_rt = CliDockerRuntime::with_binary_and_temp_dir(&shim, tmp.path());
            let probe_timeout = Duration::from_millis(DEFAULT_INSPECT_TIMEOUT_MS);
            let ok_probe = cli_rt
                .try_read_peak_memory_mb(&None, "ctr_cgroup_v2", probe_timeout)
                .await;
            let peak_mb = ok_probe.unwrap_or_else(|fail| {
                panic!(
                    "expected cgroup peak 257 MiB, failed with timed_out={}, exit_code={:?}, stderr={:?}",
                    fail.timed_out, fail.exit_code, fail.raw_stderr
                )
            });
            assert_eq!(peak_mb, 257);
            assert_eq!(
                cli_rt
                    .read_peak_memory_mb(&None, "ctr_cgroup_v2", probe_timeout)
                    .await,
                Some(257)
            );

            let stopped_err = cli_rt
                .try_read_peak_memory_mb(&None, "ctr_stopped", probe_timeout)
                .await
                .expect_err("stopped container should fail peak probe");
            assert!(
                !stopped_err.timed_out && stopped_err.exit_code == Some(1),
                "expected non-timeout exit 1 for stopped container, got timed_out={}, exit_code={:?}, stderr={:?}",
                stopped_err.timed_out,
                stopped_err.exit_code,
                stopped_err.raw_stderr
            );
            assert_eq!(
                cli_rt
                    .read_peak_memory_mb(&None, "ctr_stopped", probe_timeout)
                    .await,
                None
            );
        }

        let rt = MockDockerRuntime::new();
        let provider = make_mock_provider(rt.clone());

        // 1. Command mode: high-water mark across exec -> status -> OOM -> destroy.
        let mut cmd_req = CreateSandboxRequest::command("alpine:3.20");
        cmd_req.resources = ResourceSpec {
            vcpu: 2.0,
            memory_mb: 1024,
            disk_mb: Some(4096),
            gpu: None,
        };
        let created = provider.create(&cmd_req).await.expect("create command");
        let cmd_id = created.data.sandbox_id;
        let cmd_ctr = created.data.provider_instance_id.unwrap();
        assert_eq!(created.receipt.resources.peak_memory_mb, None);

        rt.set_peak_memory_mb(&cmd_ctr, Some(180));
        let exec1 = provider
            .exec(&cmd_id, &ExecRequest::new(["echo", "warmup"]))
            .await
            .unwrap();
        assert_eq!(exec1.receipt.resources.peak_memory_mb, Some(180));

        rt.set_peak_memory_mb(&cmd_ctr, Some(340));
        let st_running = provider.status(&cmd_id).await.unwrap();
        assert_eq!(st_running.data.resources, Some(cmd_req.resources.clone()));
        assert_eq!(st_running.data.peak_memory_mb, Some(340));
        assert_eq!(st_running.receipt.resources.peak_memory_mb, Some(340));

        // Lower subsequent sample must NOT reduce the recorded high-water mark.
        rt.set_peak_memory_mb(&cmd_ctr, Some(220));
        let exec2 = provider
            .exec(&cmd_id, &ExecRequest::new(["echo", "cooldown"]))
            .await
            .unwrap();
        assert_eq!(exec2.receipt.resources.peak_memory_mb, Some(340));

        // OOM kill stops the container (`read_peak_memory_mb` returns None), yet `status` and
        // `destroy` retain the allocated tier (`resources`) and high-water `peak_memory_mb`.
        rt.mark_oom_killed(&cmd_ctr);
        let st_oom = provider.status(&cmd_id).await.unwrap();
        assert_eq!(st_oom.data.state, SandboxState::Failed);
        assert_eq!(st_oom.data.failure_code, Some(FailureCode::OomKilled));
        assert_eq!(st_oom.data.resources, Some(cmd_req.resources));
        assert_eq!(st_oom.data.peak_memory_mb, Some(340));
        assert_eq!(st_oom.receipt.resources.peak_memory_mb, Some(340));

        let destroyed_cmd = provider.destroy(&cmd_id).await.unwrap();
        assert_eq!(destroyed_cmd.receipt.resources.peak_memory_mb, Some(340));

        // 2. Worker mode: `drain` samples BEFORE `stop_container` and `destroy` preserves high-water mark!
        let mut worker_req = CreateSandboxRequest::worker(
            "alpine:3.20",
            vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        );
        worker_req.resources = ResourceSpec::new(4.0, 2048);
        let spawned = provider.spawn_worker(&worker_req).await.unwrap();
        let worker_id = spawned.data.sandbox_id;
        let worker_ctr = spawned.data.provider_instance_id.unwrap();

        rt.set_peak_memory_mb(&worker_ctr, Some(612));
        let drained = provider.drain(&worker_id).await.unwrap();
        assert_eq!(drained.data.resources, Some(worker_req.resources));
        assert_eq!(drained.data.peak_memory_mb, Some(612));
        assert_eq!(drained.receipt.resources.peak_memory_mb, Some(612));

        let destroyed_worker = provider.destroy(&worker_id).await.unwrap();
        assert_eq!(destroyed_worker.receipt.resources.peak_memory_mb, Some(612));
    }

    #[tokio::test]
    async fn docker_provider_disables_gpu_by_default_and_passes_gpus_flag_when_enabled() {
        let rt = MockDockerRuntime::new();
        let default_provider = make_mock_provider(rt.clone());
        assert_eq!(default_provider.capabilities().max_gpus, 0);

        let mut gpu_req = CreateSandboxRequest::command("nvidia/cuda:12.6.0-base-ubuntu24.04");
        gpu_req.resources =
            ResourceSpec::new(4.0, 8192).with_gpu(crate::types::GpuSpec::new("RTX-4090", 1));
        assert!(!default_provider.supports_request(&gpu_req));
        let err = default_provider.create(&gpu_req).await.unwrap_err();
        assert_eq!(err.failure_code(), FailureCode::CapabilityUnsatisfied);
        assert_eq!(err.diagnostic_step(), DiagnosticStep::CapabilityGate);

        // Opt-in local NVIDIA runtime (`enable_gpu = true`):
        let gpu_cfg = DockerProviderConfig {
            enabled: true,
            enable_gpu: true,
            gpu_models: vec!["rtx-4090".into()],
            max_gpus: Some(2),
            gpu_vram_gb: Some(24),
        };
        let gpu_provider = default_provider.with_docker_config(&gpu_cfg);
        assert_eq!(gpu_provider.capabilities().max_gpus, 2);
        assert_eq!(gpu_provider.capabilities().gpu_models, vec!["RTX-4090"]);
        assert!(gpu_provider.supports_request(&gpu_req));

        let run_args = build_docker_run_args(
            &DockerRunSpec {
                docker_host: None,
                mode: WorkloadMode::Command,
                image: "nvidia/cuda:12.6.0-base-ubuntu24.04".into(),
                entrypoint_prog: "sleep".into(),
                entrypoint_args: vec!["infinity".into()],
                env: SecretEnvMap::new(),
                egress: EgressPolicy::None,
                resources: gpu_req.resources.clone(),
                timeout: Duration::from_secs(30),
            },
            None,
        );
        let gpus_pos = run_args
            .iter()
            .position(|a| a == "--gpus")
            .expect("expected --gpus flag");
        assert_eq!(run_args[gpus_pos + 1], "count=1,capabilities=gpu");

        let created = gpu_provider
            .create(&gpu_req)
            .await
            .expect("create GPU docker container");
        assert_eq!(
            created.receipt.resources.gpu_model.as_deref(),
            Some("RTX-4090")
        );
        assert_eq!(created.receipt.resources.gpu_count, Some(1));
        assert!(created.receipt.resources.gpu_seconds.unwrap() > 0.0);
        assert_eq!(created.receipt.cost.catalog_estimated_cost_usd, 0.0);

        // Observational `status` polls on local Docker GPU containers keep cumulative `active_duration_ms`
        // metadata while metering 0.0 incremental `gpu_seconds` / `vcpu_seconds`.
        for _ in 0..2 {
            let st_gpu = gpu_provider
                .status(&created.data.sandbox_id)
                .await
                .expect("docker GPU status");
            assert_eq!(st_gpu.receipt.resources.vcpu_seconds, 0.0);
            assert_eq!(
                st_gpu.receipt.resources.gpu_model.as_deref(),
                Some("RTX-4090")
            );
            assert_eq!(st_gpu.receipt.resources.gpu_count, Some(1));
            assert_eq!(st_gpu.receipt.resources.gpu_seconds, Some(0.0));
        }

        // Heterogeneous GPU SKU lists, zero `max_gpus`, zero `gpu_vram_gb`, or VRAM > known SKU
        // capacity must fail closed when constructing `DockerProvider::with_docker_config`.
        for bad_cfg in [
            DockerProviderConfig {
                enabled: true,
                enable_gpu: true,
                gpu_models: vec!["RTX-4090".into(), "H100".into()],
                max_gpus: Some(2),
                gpu_vram_gb: None,
            },
            DockerProviderConfig {
                enabled: true,
                enable_gpu: true,
                gpu_models: vec!["RTX-4090".into()],
                max_gpus: Some(0),
                gpu_vram_gb: None,
            },
            DockerProviderConfig {
                enabled: true,
                enable_gpu: true,
                gpu_models: vec!["RTX-4090".into()],
                max_gpus: Some(1),
                gpu_vram_gb: Some(0),
            },
            DockerProviderConfig {
                enabled: true,
                enable_gpu: true,
                gpu_models: vec!["RTX-4090".into()],
                max_gpus: Some(1),
                gpu_vram_gb: Some(48),
            },
        ] {
            let disabled = make_mock_provider(rt.clone()).with_docker_config(&bad_cfg);
            assert_eq!(disabled.capabilities().max_gpus, 0);
            assert!(disabled.capabilities().gpu_models.is_empty());
            assert!(!disabled.supports_request(&gpu_req));
        }
    }
}
