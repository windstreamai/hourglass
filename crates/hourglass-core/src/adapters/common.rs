//! Shared validation, `/workspace` path confinement, POSIX shell quoting, and scrubbed receipt
//! construction utilities for cloud sandbox provider adapters.

use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;

use crate::config::{PricingCatalog, DEFAULT_PRICING_CATALOG_VERSION};
use crate::error::{ConfigErrorKind, DiagnosticStep, FailureCode, HourglassError};
use crate::traits::GpuRuntimeStateSnapshot;
use crate::types::{
    resolve_requested_gpu, BillingModel, CapabilityDescriptor, CreateSandboxRequest, GpuSpec,
    Receipt, ReceiptCost, ReceiptOutcome, ReceiptResources, ReceiptTimings, ResourceSpec,
    SandboxOperation, SandboxState, WorkloadMode,
};

/// Returns elapsed wall-clock milliseconds (clamped to `u64`).
pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Validates that a sandbox identifier is safe for URL path segments and state lookup.
pub(crate) fn is_valid_sandbox_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Validates `sandbox_id` or returns a scrubbed `SandboxNotFound` / `InternalError` error.
pub(crate) fn require_valid_sandbox_id(
    provider_id: &str,
    sandbox_id: &str,
    step: DiagnosticStep,
) -> Result<(), HourglassError> {
    if is_valid_sandbox_id(sandbox_id) {
        return Ok(());
    }
    let mut err = HourglassError::config(ConfigErrorKind::SandboxNotFound {
        provider_id: provider_id.to_string(),
        sandbox_id: "<invalid>".to_string(),
    });
    err.provider_id = Some(provider_id.to_string());
    err.step = step;
    Err(err)
}

/// Normalizes a caller file path strictly within `/workspace/`, returning `(canonical_abs, relative)`.
///
/// Rejects empty paths, null bytes, trailing slashes, paths outside `/workspace/`, and any `..` segment.
pub(crate) fn normalize_workspace_path(
    raw_path: &str,
    provider_id: &str,
) -> Result<(String, String), HourglassError> {
    if raw_path.is_empty() || raw_path.contains('\0') || raw_path.ends_with('/') {
        let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
        err.provider_id = Some(provider_id.to_string());
        err.code = FailureCode::FileIoError;
        err.step = DiagnosticStep::FileIo;
        return Err(err);
    }

    let relative = if raw_path.starts_with('/') {
        raw_path.strip_prefix("/workspace/").ok_or_else(|| {
            let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
            err.provider_id = Some(provider_id.to_string());
            err.code = FailureCode::FileIoError;
            err.step = DiagnosticStep::FileIo;
            err
        })?
    } else {
        raw_path
    };

    let mut segments = Vec::new();
    for seg in relative.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
            err.provider_id = Some(provider_id.to_string());
            err.code = FailureCode::FileIoError;
            err.step = DiagnosticStep::FileIo;
            return Err(err);
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
        err.provider_id = Some(provider_id.to_string());
        err.code = FailureCode::FileIoError;
        err.step = DiagnosticStep::FileIo;
        return Err(err);
    }

    let joined_rel = segments.join("/");
    Ok((format!("/workspace/{joined_rel}"), joined_rel))
}

/// Percent-encodes each `/` segment of a normalized relative path for URL construction.
pub(crate) fn encode_rel_path_segments(rel_path: &str) -> String {
    rel_path
        .split('/')
        .map(percent_encode_component)
        .collect::<Vec<_>>()
        .join("/")
}

/// Percent-encodes an arbitrary string component (encoding `/`, `%`, spaces, etc.).
pub(crate) fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Validates imperative `exec` `argv` tokens (non-empty binary, no embedded NUL bytes).
pub(crate) fn validate_exec_argv(provider_id: &str, argv: &[String]) -> Result<(), HourglassError> {
    if argv.is_empty() || argv[0].is_empty() || argv.iter().any(|a| a.contains('\0')) {
        return Err(HourglassError::provider(
            provider_id,
            FailureCode::InternalError,
            DiagnosticStep::Exec,
        ));
    }
    Ok(())
}

/// Quotes a single POSIX shell argument safely using single-quote escaping.
pub(crate) fn shell_quote_posix(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
        })
    {
        return arg.to_string();
    }
    let escaped = arg.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

/// Formats an `argv` slice (and optional `cwd`) into a deterministic POSIX `/bin/sh -c` command string
/// for upstream providers whose process APIs accept a single shell string.
pub(crate) fn argv_to_posix_command(argv: &[String], cwd: Option<&str>) -> String {
    let cmd = if argv.len() == 3
        && (argv[0] == "/bin/sh" || argv[0] == "sh")
        && (argv[1] == "-c" || argv[1] == "-lc")
    {
        format!(
            "{} {} {}",
            shell_quote_posix(&argv[0]),
            shell_quote_posix(&argv[1]),
            shell_quote_posix(&argv[2])
        )
    } else {
        argv.iter()
            .map(|s| shell_quote_posix(s))
            .collect::<Vec<_>>()
            .join(" ")
    };

    match cwd.map(str::trim).filter(|c| !c.is_empty()) {
        Some(dir) => format!("cd {} && {}", shell_quote_posix(dir), cmd),
        None => cmd,
    }
}

/// Builds a POSIX-portable binary-safe file write command inside `/workspace` using base64 decoding.
pub(crate) fn build_base64_write_command(
    canonical_workspace_path: &str,
    contents: &[u8],
) -> String {
    let parent = canonical_workspace_path
        .rsplit_once('/')
        .map(|(dir, _)| if dir.is_empty() { "/workspace" } else { dir })
        .unwrap_or("/workspace");
    let quoted_parent = shell_quote_posix(parent);
    let encoded = BASE64_STANDARD.encode(contents);
    format!(
        "(mkdir -p {quoted_parent} 2>/dev/null || (sudo -n mkdir -p {quoted_parent} && sudo -n chmod 777 /workspace {quoted_parent})) && printf '%s' {} | (base64 -d 2>/dev/null || base64 -D) > {}",
        shell_quote_posix(&encoded),
        shell_quote_posix(canonical_workspace_path),
    )
}

/// Builds a POSIX-portable binary-safe file read command emitting standard base64 on stdout.
pub(crate) fn build_base64_read_command(canonical_workspace_path: &str) -> String {
    format!(
        "test -f {} && base64 < {} | tr -d '\\r\\n'",
        shell_quote_posix(canonical_workspace_path),
        shell_quote_posix(canonical_workspace_path),
    )
}

/// Canonical Windows guest workspace root mapped from `/workspace`.
pub(crate) const WINDOWS_WORKSPACE_ROOT: &str = r"C:\workspace";

/// Maximum raw byte payload encoded inline into a single Windows guest environment variable
/// (`16,384` raw bytes -> `21,848` base64 UTF-16 code units, comfortably below Win32's
/// `32,767`-UTF-16-code-unit `SetEnvironmentVariableW` limit).
pub(crate) const WINDOWS_MAX_INLINE_PAYLOAD_BYTES: usize = 16 * 1024;

/// Maximum serialized JSON byte size for create-time Windows guest environment persistence (`1 MiB`).
pub(crate) const WINDOWS_MAX_PERSISTED_ENV_BYTES: usize = 1024 * 1024;

/// Shared Win32 handle-based, no-reparse `kernel32.dll` P/Invoke preamble (`System.Reflection.Emit`,
/// zero `csc.exe` disk compilation) used by all Windows guest file I/O scripts so every ancestor
/// directory from `C:\workspace` down is opened with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`
/// (`35651584`) and held open without `FILE_SHARE_DELETE` (`share = 3`), kernel-blocking concurrent
/// junction swaps while validating `GetFileInformationByHandleEx` (`!ReparsePoint`, `0x400`) and
/// `GetFinalPathNameByHandleW` (`\\?\C:\workspace\...`) before any truncation, write, read, or delete.
macro_rules! ps_win32_handle_io_preamble {
    () => {
        "\
$ErrorActionPreference = 'Stop'\n\
$ProgressPreference = 'SilentlyContinue'\n\
$M = [System.Runtime.InteropServices.Marshal]\n\
$an = New-Object System.Reflection.AssemblyName('HgIo')\n\
$ab = if ($null -ne [System.AppDomain]::CurrentDomain.GetType().GetMethod('DefineDynamicAssembly', [Type[]]@([System.Reflection.AssemblyName], [System.Reflection.Emit.AssemblyBuilderAccess]))) {\n\
    [System.AppDomain]::CurrentDomain.DefineDynamicAssembly($an, [System.Reflection.Emit.AssemblyBuilderAccess]::Run)\n\
} else {\n\
    [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an, [System.Reflection.Emit.AssemblyBuilderAccess]::Run)\n\
}\n\
$tb = $ab.DefineDynamicModule('M').DefineType('K', [System.Reflection.TypeAttributes]'Public,Abstract,Sealed')\n\
function Add-K([string]$n, [Type]$r, [Type[]]$t) {\n\
    $fn = $tb.DefinePInvokeMethod($n, 'kernel32.dll', [System.Reflection.MethodAttributes]'Public,Static,PinvokeImpl', [System.Reflection.CallingConventions]::Standard, $r, $t, [System.Runtime.InteropServices.CallingConvention]::Winapi, [System.Runtime.InteropServices.CharSet]::Unicode)\n\
    $fn.SetImplementationFlags(([System.Reflection.MethodImplAttributes]($fn.GetMethodImplementationFlags() -bor [System.Reflection.MethodImplAttributes]::PreserveSig)))\n\
}\n\
Add-K 'CreateDirectoryW' ([int]) @([IntPtr], [IntPtr])\n\
Add-K 'CreateFileW' ([IntPtr]) @([IntPtr], [uint32], [uint32], [IntPtr], [uint32], [uint32], [IntPtr])\n\
Add-K 'GetFileInformationByHandleEx' ([int]) @([IntPtr], [int], [IntPtr], [uint32])\n\
Add-K 'GetFinalPathNameByHandleW' ([uint32]) @([IntPtr], [IntPtr], [uint32], [uint32])\n\
Add-K 'SetFileInformationByHandle' ([int]) @([IntPtr], [int], [IntPtr], [uint32])\n\
$K = $tb.CreateType()\n\
function Ensure-Dir([string]$s) {\n\
    $u = $M::StringToHGlobalUni($s)\n\
    try { [void]$K::CreateDirectoryW($u, [IntPtr]::Zero) } finally { $M::FreeHGlobal($u) }\n\
}\n\
function Open-Raw([string]$s, [uint32]$ac, [uint32]$sh, [uint32]$dp, [uint32]$fl) {\n\
    $u = $M::StringToHGlobalUni($s)\n\
    try { $h = $K::CreateFileW($u, $ac, $sh, [IntPtr]::Zero, $dp, $fl, [IntPtr]::Zero) } finally { $M::FreeHGlobal($u) }\n\
    New-Object Microsoft.Win32.SafeHandles.SafeFileHandle($h, $true)\n\
}\n\
function Get-Attr([Microsoft.Win32.SafeHandles.SafeFileHandle]$sh) {\n\
    $b = $M::AllocHGlobal(48)\n\
    try {\n\
        if ($K::GetFileInformationByHandleEx($sh.DangerousGetHandle(), 0, $b, [uint32]40) -eq 0) { exit 2 }\n\
        return [int]($M::ReadInt32($b, 32))\n\
    } finally { $M::FreeHGlobal($b) }\n\
}\n\
function Get-Links([Microsoft.Win32.SafeHandles.SafeFileHandle]$sh) {\n\
    $b = $M::AllocHGlobal(32)\n\
    try {\n\
        if ($K::GetFileInformationByHandleEx($sh.DangerousGetHandle(), 1, $b, [uint32]24) -eq 0) { exit 2 }\n\
        return [uint32]($M::ReadInt32($b, 16))\n\
    } finally { $M::FreeHGlobal($b) }\n\
}\n\
function Get-Final([Microsoft.Win32.SafeHandles.SafeFileHandle]$sh) {\n\
    $cap = [uint32]1024\n\
    $b = $M::AllocHGlobal([int]($cap * 2))\n\
    try {\n\
        $n = $K::GetFinalPathNameByHandleW($sh.DangerousGetHandle(), $b, $cap, [uint32]0)\n\
        if ($n -eq 0) { exit 2 }\n\
        if ($n -ge $cap) {\n\
            $M::FreeHGlobal($b)\n\
            $cap = $n + [uint32]2\n\
            $b = $M::AllocHGlobal([int]($cap * 2))\n\
            $n = $K::GetFinalPathNameByHandleW($sh.DangerousGetHandle(), $b, $cap, [uint32]0)\n\
            if ($n -eq 0 -or $n -ge $cap) { exit 2 }\n\
        }\n\
        return $M::PtrToStringUni($b, [int]$n)\n\
    } finally { $M::FreeHGlobal($b) }\n\
}\n"
    };
}

/// Constant zero-interpolation PowerShell script writing or appending `HG_IO_B64` bytes to `HG_IO_PATH`
/// according to optional `HG_IO_MODE` (`"truncate"` default vs `"append"`), using kernel-pinned
/// ancestor directory handles (`!FILE_SHARE_DELETE`), `FILE_FLAG_OPEN_REPARSE_POINT`, non-truncating
/// `OPEN_ALWAYS`, and `GetFinalPathNameByHandleW` verification before `$fs.SetLength(0)` / `$fs.Write`.
pub(crate) const PS_WRITE_FILE_SCRIPT: &str = concat!(
    ps_win32_handle_io_preamble!(),
    "\
$p = [Environment]::GetEnvironmentVariable('HG_IO_PATH')\n\
$b64 = [Environment]::GetEnvironmentVariable('HG_IO_B64')\n\
$mode = [Environment]::GetEnvironmentVariable('HG_IO_MODE')\n\
if ([string]::IsNullOrEmpty($p) -or $p.StartsWith('\\')) { exit 2 }\n\
$isAppend = if ($mode -eq 'append') { $true } elseif ([string]::IsNullOrEmpty($mode) -or $mode -eq 'truncate') { $false } else { exit 3 }\n\
$full = [System.IO.Path]::GetFullPath($p)\n\
if (-not $full.StartsWith('C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase) -or $full.Length -le 13) { exit 2 }\n\
$pinned = New-Object 'System.Collections.Generic.List[Microsoft.Win32.SafeHandles.SafeFileHandle]'\n\
try {\n\
    Ensure-Dir 'C:\\workspace'\n\
    $hWs = Open-Raw 'C:\\workspace' ([uint32]128) ([uint32]3) ([uint32]3) ([uint32]35651584)\n\
    if ($hWs.IsInvalid) { exit 2 }\n\
    $pinned.Add($hWs)\n\
    $wa = Get-Attr $hWs\n\
    if ((($wa -band 0x400) -ne 0) -or (($wa -band 0x10) -eq 0)) { exit 2 }\n\
    if (-not (Get-Final $hWs).TrimEnd('\\').Equals('\\\\?\\C:\\workspace', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
    [string[]]$parts = $full.Substring(13).Split([char]'\\')\n\
    if ($parts.Length -eq 0 -or [string]::IsNullOrEmpty($parts[$parts.Length - 1])) { exit 2 }\n\
    $cur = 'C:\\workspace'\n\
    for ($i = 0; $i -lt ($parts.Length - 1); $i++) {\n\
        $cur = [System.IO.Path]::Combine($cur, $parts[$i])\n\
        Ensure-Dir $cur\n\
        $hd = Open-Raw $cur ([uint32]128) ([uint32]3) ([uint32]3) ([uint32]35651584)\n\
        if ($hd.IsInvalid) { exit 2 }\n\
        $pinned.Add($hd)\n\
        $da = Get-Attr $hd\n\
        if ((($da -band 0x400) -ne 0) -or (($da -band 0x10) -eq 0)) { exit 2 }\n\
        if (-not (Get-Final $hd).StartsWith('\\\\?\\C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
    }\n\
    $hl = Open-Raw $full ([uint32]3221225472) ([uint32]0) ([uint32]4) ([uint32]2097280)\n\
    if ($hl.IsInvalid) { exit 2 }\n\
    try {\n\
        $la = Get-Attr $hl\n\
        if ((($la -band 0x400) -ne 0) -or (($la -band 0x10) -ne 0)) { exit 2 }\n\
        if ((Get-Links $hl) -ne [uint32]1) { exit 2 }\n\
        if (-not (Get-Final $hl).StartsWith('\\\\?\\C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
        $fs = New-Object System.IO.FileStream($hl, [System.IO.FileAccess]::ReadWrite)\n\
        try {\n\
            if ($isAppend) {\n\
                [void]$fs.Seek(0, [System.IO.SeekOrigin]::End)\n\
            } else {\n\
                $fs.SetLength(0)\n\
                $fs.Position = 0\n\
            }\n\
            if (-not [string]::IsNullOrEmpty($b64)) {\n\
                $bytes = [Convert]::FromBase64String($b64)\n\
                if ($bytes.Length -gt 0) {\n\
                    $fs.Write($bytes, 0, $bytes.Length)\n\
                }\n\
            }\n\
            $fs.Flush()\n\
        } finally {\n\
            $fs.Dispose()\n\
        }\n\
    } finally {\n\
        if (-not $hl.IsClosed) { $hl.Dispose() }\n\
    }\n\
} finally {\n\
    for ($j = $pinned.Count - 1; $j -ge 0; $j--) { $pinned[$j].Dispose() }\n\
}\n\
exit 0"
);

/// Constant zero-interpolation PowerShell script reading `HG_IO_PATH` as base64 on stdout
/// using kernel-pinned ancestor handles (`!FILE_SHARE_DELETE`) and `FILE_FLAG_OPEN_REPARSE_POINT`.
pub(crate) const PS_READ_FILE_SCRIPT: &str = concat!(
    ps_win32_handle_io_preamble!(),
    "\
$p = [Environment]::GetEnvironmentVariable('HG_IO_PATH')\n\
if ([string]::IsNullOrEmpty($p) -or $p.StartsWith('\\')) { exit 2 }\n\
$full = [System.IO.Path]::GetFullPath($p)\n\
if (-not $full.StartsWith('C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase) -or $full.Length -le 13) { exit 2 }\n\
$pinned = New-Object 'System.Collections.Generic.List[Microsoft.Win32.SafeHandles.SafeFileHandle]'\n\
try {\n\
    $hWs = Open-Raw 'C:\\workspace' ([uint32]128) ([uint32]3) ([uint32]3) ([uint32]35651584)\n\
    if ($hWs.IsInvalid) { exit 44 }\n\
    $pinned.Add($hWs)\n\
    $wa = Get-Attr $hWs\n\
    if ((($wa -band 0x400) -ne 0) -or (($wa -band 0x10) -eq 0)) { exit 2 }\n\
    if (-not (Get-Final $hWs).TrimEnd('\\').Equals('\\\\?\\C:\\workspace', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
    [string[]]$parts = $full.Substring(13).Split([char]'\\')\n\
    if ($parts.Length -eq 0 -or [string]::IsNullOrEmpty($parts[$parts.Length - 1])) { exit 2 }\n\
    $cur = 'C:\\workspace'\n\
    for ($i = 0; $i -lt ($parts.Length - 1); $i++) {\n\
        $cur = [System.IO.Path]::Combine($cur, $parts[$i])\n\
        $hd = Open-Raw $cur ([uint32]128) ([uint32]3) ([uint32]3) ([uint32]35651584)\n\
        if ($hd.IsInvalid) { exit 44 }\n\
        $pinned.Add($hd)\n\
        $da = Get-Attr $hd\n\
        if ((($da -band 0x400) -ne 0) -or (($da -band 0x10) -eq 0)) { exit 2 }\n\
        if (-not (Get-Final $hd).StartsWith('\\\\?\\C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
    }\n\
    $hl = Open-Raw $full ([uint32]2147483648) ([uint32]1) ([uint32]3) ([uint32]2097152)\n\
    if ($hl.IsInvalid) { exit 44 }\n\
    try {\n\
        $la = Get-Attr $hl\n\
        if ((($la -band 0x400) -ne 0) -or (($la -band 0x10) -ne 0)) { exit 2 }\n\
        if ((Get-Links $hl) -ne [uint32]1) { exit 2 }\n\
        if (-not (Get-Final $hl).StartsWith('\\\\?\\C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
        $fs = New-Object System.IO.FileStream($hl, [System.IO.FileAccess]::Read)\n\
        try {\n\
            $ms = New-Object System.IO.MemoryStream\n\
            try {\n\
                $fs.CopyTo($ms)\n\
                [Console]::Write([Convert]::ToBase64String($ms.ToArray()))\n\
            } finally {\n\
                $ms.Dispose()\n\
            }\n\
        } finally {\n\
            $fs.Dispose()\n\
        }\n\
    } finally {\n\
        if (-not $hl.IsClosed) { $hl.Dispose() }\n\
    }\n\
} finally {\n\
    for ($j = $pinned.Count - 1; $j -ge 0; $j--) { $pinned[$j].Dispose() }\n\
}\n\
exit 0"
);

/// Constant zero-interpolation PowerShell script removing `HG_IO_PATH` if present inside `C:\workspace\`
/// via handle-pinned `SetFileInformationByHandle(FileDispositionInfo)` without following reparse points.
pub(crate) const PS_DELETE_FILE_SCRIPT: &str = concat!(
    ps_win32_handle_io_preamble!(),
    "\
$p = [Environment]::GetEnvironmentVariable('HG_IO_PATH')\n\
if ([string]::IsNullOrEmpty($p) -or $p.StartsWith('\\')) { exit 2 }\n\
$full = [System.IO.Path]::GetFullPath($p)\n\
if (-not $full.StartsWith('C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase) -or $full.Length -le 13) { exit 2 }\n\
$pinned = New-Object 'System.Collections.Generic.List[Microsoft.Win32.SafeHandles.SafeFileHandle]'\n\
try {\n\
    $hWs = Open-Raw 'C:\\workspace' ([uint32]128) ([uint32]3) ([uint32]3) ([uint32]35651584)\n\
    if ($hWs.IsInvalid) { exit 0 }\n\
    $pinned.Add($hWs)\n\
    $wa = Get-Attr $hWs\n\
    if ((($wa -band 0x400) -ne 0) -or (($wa -band 0x10) -eq 0)) { exit 2 }\n\
    if (-not (Get-Final $hWs).TrimEnd('\\').Equals('\\\\?\\C:\\workspace', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
    [string[]]$parts = $full.Substring(13).Split([char]'\\')\n\
    if ($parts.Length -eq 0 -or [string]::IsNullOrEmpty($parts[$parts.Length - 1])) { exit 2 }\n\
    $cur = 'C:\\workspace'\n\
    for ($i = 0; $i -lt ($parts.Length - 1); $i++) {\n\
        $cur = [System.IO.Path]::Combine($cur, $parts[$i])\n\
        $hd = Open-Raw $cur ([uint32]128) ([uint32]3) ([uint32]3) ([uint32]35651584)\n\
        if ($hd.IsInvalid) { exit 0 }\n\
        $pinned.Add($hd)\n\
        $da = Get-Attr $hd\n\
        if ((($da -band 0x400) -ne 0) -or (($da -band 0x10) -eq 0)) { exit 2 }\n\
        if (-not (Get-Final $hd).StartsWith('\\\\?\\C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
    }\n\
    $hl = Open-Raw $full ([uint32]65664) ([uint32]7) ([uint32]3) ([uint32]35651584)\n\
    if ($hl.IsInvalid) { exit 0 }\n\
    try {\n\
        $la = Get-Attr $hl\n\
        if ((($la -band 0x400) -ne 0) -or (($la -band 0x10) -ne 0)) { exit 2 }\n\
        if (-not (Get-Final $hl).StartsWith('\\\\?\\C:\\workspace\\', [System.StringComparison]::OrdinalIgnoreCase)) { exit 2 }\n\
        $db = $M::AllocHGlobal(4)\n\
        try {\n\
            $M::WriteByte($db, 0, [byte]1)\n\
            if ($K::SetFileInformationByHandle($hl.DangerousGetHandle(), 4, $db, [uint32]1) -eq 0) { exit 2 }\n\
        } finally { $M::FreeHGlobal($db) }\n\
    } finally {\n\
        $hl.Dispose()\n\
    }\n\
} finally {\n\
    for ($j = $pinned.Count - 1; $j -ge 0; $j--) { $pinned[$j].Dispose() }\n\
}\n\
exit 0"
);

/// Constant zero-interpolation PowerShell script persisting create-time `Command`-mode guest
/// environment JSON chunks (`HG_IO_B64` + `HG_IO_MODE`) into `%LOCALAPPDATA%\Hourglass\guest_env.json`
/// inside the Windows guest VM so stateless CLI / separate provider sessions retain `--env` without
/// writing secrets to the host filesystem.
pub(crate) const PS_WRITE_GUEST_ENV_SCRIPT: &str = "\
$ErrorActionPreference = 'Stop'\n\
$ProgressPreference = 'SilentlyContinue'\n\
$b64 = [Environment]::GetEnvironmentVariable('HG_IO_B64')\n\
$mode = [Environment]::GetEnvironmentVariable('HG_IO_MODE')\n\
[Environment]::SetEnvironmentVariable('HG_IO_B64', $null)\n\
[Environment]::SetEnvironmentVariable('HG_IO_MODE', $null)\n\
if ($null -eq $b64) { $b64 = '' }\n\
$lad = [Environment]::GetFolderPath('LocalApplicationData')\n\
if ([string]::IsNullOrEmpty($lad)) { $lad = 'C:\\ProgramData' }\n\
$dir = Join-Path $lad 'Hourglass'\n\
[void][System.IO.Directory]::CreateDirectory($dir)\n\
$file = Join-Path $dir 'guest_env.json'\n\
$bytes = [Convert]::FromBase64String($b64)\n\
$fm = if ($mode -eq 'append') { [System.IO.FileMode]::Append } else { [System.IO.FileMode]::Create }\n\
$fs = New-Object System.IO.FileStream($file, $fm, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)\n\
try {\n\
    if ($bytes.Length -gt 0) { $fs.Write($bytes, 0, $bytes.Length) }\n\
    $fs.Flush()\n\
} finally {\n\
    $fs.Dispose()\n\
}\n\
exit 0";

/// Constant zero-interpolation PowerShell script reading `%LOCALAPPDATA%\Hourglass\guest_env.json`
/// (bounded to `<= 1 MiB`) as standard base64 on `stdout` so cold provider instances recover
/// create-time `Command`-mode guest environment variables across separate invocations.
pub(crate) const PS_READ_GUEST_ENV_SCRIPT: &str = "\
$ErrorActionPreference = 'Stop'\n\
$ProgressPreference = 'SilentlyContinue'\n\
$lad = [Environment]::GetFolderPath('LocalApplicationData')\n\
if ([string]::IsNullOrEmpty($lad)) { $lad = 'C:\\ProgramData' }\n\
$file = Join-Path (Join-Path $lad 'Hourglass') 'guest_env.json'\n\
if (-not [System.IO.File]::Exists($file)) { exit 0 }\n\
$fi = New-Object System.IO.FileInfo($file)\n\
if ($fi.Length -gt 1048576) { exit 2 }\n\
$bytes = [System.IO.File]::ReadAllBytes($file)\n\
[Console]::Write([Convert]::ToBase64String($bytes))\n\
exit 0";

/// Constant zero-interpolation PowerShell bootstrap executing `HG_EXEC_EXE` + `HG_EXEC_ARGS_LINE`
/// in `HG_EXEC_CWD` via `.NET [System.Diagnostics.Process]` after removing all `HG_EXEC_*`
/// helper environment variables from the process environment block.
pub(crate) const PS_EXEC_BOOTSTRAP_SCRIPT: &str = "\
$ErrorActionPreference = 'Stop'\n\
$ProgressPreference = 'SilentlyContinue'\n\
[void][System.IO.Directory]::CreateDirectory('C:\\workspace')\n\
$cwd = [Environment]::GetEnvironmentVariable('HG_EXEC_CWD')\n\
$exe = [Environment]::GetEnvironmentVariable('HG_EXEC_EXE')\n\
$argsLine = [Environment]::GetEnvironmentVariable('HG_EXEC_ARGS_LINE')\n\
$batchArgsLine = [Environment]::GetEnvironmentVariable('HG_EXEC_BATCH_ARGS_LINE')\n\
$batchUnsafe = [Environment]::GetEnvironmentVariable('HG_EXEC_BATCH_UNSAFE')\n\
$stdinB64 = [Environment]::GetEnvironmentVariable('HG_EXEC_STDIN_B64')\n\
$stdinPath = [Environment]::GetEnvironmentVariable('HG_EXEC_STDIN_PATH')\n\
if ($null -eq $argsLine) { $argsLine = '' }\n\
if ($null -eq $batchArgsLine) { $batchArgsLine = '' }\n\
foreach ($name in @('HG_EXEC_CWD', 'HG_EXEC_EXE', 'HG_EXEC_ARGS_LINE', 'HG_EXEC_BATCH_ARGS_LINE', 'HG_EXEC_BATCH_UNSAFE', 'HG_EXEC_STDIN_B64', 'HG_EXEC_STDIN_PATH')) {\n\
    [Environment]::SetEnvironmentVariable($name, $null)\n\
}\n\
Get-ChildItem Env: -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(?i)HG_(EXEC|IO)_' } | ForEach-Object {\n\
    [Environment]::SetEnvironmentVariable($_.Name, $null)\n\
}\n\
try {\n\
    if ([string]::IsNullOrEmpty($exe)) {\n\
        [Console]::Error.WriteLine('hourglass: executable name is empty')\n\
        exit 127\n\
    }\n\
    if ([string]::IsNullOrEmpty($cwd) -or -not [System.IO.Directory]::Exists($cwd)) {\n\
        [Console]::Error.WriteLine(\"hourglass: working directory does not exist: $cwd\")\n\
        exit 125\n\
    }\n\
    [System.IO.Directory]::SetCurrentDirectory($cwd)\n\
    $resolvedExe = $null\n\
    if ([System.IO.Path]::IsPathRooted($exe) -or $exe.Contains('\\') -or $exe.Contains('/')) {\n\
        try {\n\
            $candidateBase = if ([System.IO.Path]::IsPathRooted($exe)) {\n\
                [System.IO.Path]::GetFullPath($exe)\n\
            } else {\n\
                [System.IO.Path]::GetFullPath((Join-Path $cwd $exe))\n\
            }\n\
            if ([System.IO.File]::Exists($candidateBase)) {\n\
                $resolvedExe = $candidateBase\n\
            } else {\n\
                $pathExtRaw = if ([string]::IsNullOrEmpty($env:PATHEXT)) { '.COM;.EXE;.BAT;.CMD' } else { $env:PATHEXT }\n\
                foreach ($ext in ($pathExtRaw -split ';')) {\n\
                    $trimmedExt = $ext.Trim()\n\
                    if (-not [string]::IsNullOrEmpty($trimmedExt)) {\n\
                        if (-not $trimmedExt.StartsWith('.')) { $trimmedExt = '.' + $trimmedExt }\n\
                        $withExt = $candidateBase + $trimmedExt\n\
                        if ([System.IO.File]::Exists($withExt)) {\n\
                            $resolvedExe = $withExt\n\
                            break\n\
                        }\n\
                    }\n\
                }\n\
            }\n\
        } catch {\n\
            $resolvedExe = $null\n\
        }\n\
    } elseif ($exe.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -lt 0) {\n\
        $escapedExe = [System.Management.Automation.WildcardPattern]::Escape($exe)\n\
        $cmd = Get-Command -Name $escapedExe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1\n\
        if ($null -ne $cmd -and -not [string]::IsNullOrEmpty($cmd.Source) -and [System.IO.File]::Exists($cmd.Source)) {\n\
            $resolvedExe = $cmd.Source\n\
        }\n\
    }\n\
    if ([string]::IsNullOrEmpty($resolvedExe)) {\n\
        [Console]::Error.WriteLine(\"hourglass: executable not found: $exe\")\n\
        exit 127\n\
    }\n\
    try {\n\
        $extLower = [System.IO.Path]::GetExtension($resolvedExe).ToLowerInvariant()\n\
        $launchFile = $resolvedExe\n\
        $launchArgs = $argsLine\n\
        if ($extLower -eq '.cmd' -or $extLower -eq '.bat') {\n\
            if ($batchUnsafe -eq '1' -or $resolvedExe.IndexOfAny([char[]]@('%', '\"', \"`r\", \"`n\")) -ge 0) {\n\
                [Console]::Error.WriteLine('hourglass: unsafe argument or path character for Windows batch script invocation')\n\
                exit 126\n\
            }\n\
            $sysCmd = Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe'\n\
            $cmdExe = if ([System.IO.File]::Exists($sysCmd)) {\n\
                $sysCmd\n\
            } elseif (-not [string]::IsNullOrEmpty($env:ComSpec) -and [System.IO.File]::Exists($env:ComSpec)) {\n\
                $env:ComSpec\n\
            } else {\n\
                'cmd.exe'\n\
            }\n\
            $cmdInner = if ([string]::IsNullOrEmpty($batchArgsLine)) {\n\
                '\"' + $resolvedExe + '\"'\n\
            } else {\n\
                '\"' + $resolvedExe + '\" ' + $batchArgsLine\n\
            }\n\
            $launchFile = $cmdExe\n\
            $launchArgs = '/d /v:off /s /c \"' + $cmdInner + '\"'\n\
        }\n\
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)\n\
        try {\n\
            [Console]::InputEncoding = $utf8NoBom\n\
        } catch {\n\
            $ieField = [Console].GetField('_inputEncoding', [System.Reflection.BindingFlags]'NonPublic,Static')\n\
            if ($null -ne $ieField) { $ieField.SetValue($null, $utf8NoBom) }\n\
        }\n\
        $psi = New-Object System.Diagnostics.ProcessStartInfo\n\
        $psi.UseShellExecute = $false\n\
        $psi.CreateNoWindow = $true\n\
        $psi.WorkingDirectory = $cwd\n\
        $psi.FileName = $launchFile\n\
        $psi.Arguments = $launchArgs\n\
        $psi.RedirectStandardInput = $true\n\
        $psi.RedirectStandardOutput = $true\n\
        $psi.RedirectStandardError = $true\n\
        if ($null -ne $psi.GetType().GetProperty('StandardInputEncoding')) {\n\
            $psi.StandardInputEncoding = $utf8NoBom\n\
        }\n\
        $proc = [System.Diagnostics.Process]::Start($psi)\n\
        if ($null -eq $proc) {\n\
            [Console]::Error.WriteLine(\"hourglass: failed to start process: $resolvedExe\")\n\
            exit 126\n\
        }\n\
        $stdoutStream = [Console]::OpenStandardOutput()\n\
        $stderrStream = [Console]::OpenStandardError()\n\
        $outTask = $proc.StandardOutput.BaseStream.CopyToAsync($stdoutStream)\n\
        $errTask = $proc.StandardError.BaseStream.CopyToAsync($stderrStream)\n\
        if (-not [string]::IsNullOrEmpty($stdinPath) -and [System.IO.File]::Exists($stdinPath)) {\n\
            $inFs = [System.IO.File]::OpenRead($stdinPath)\n\
            try {\n\
                try {\n\
                    $inFs.CopyTo($proc.StandardInput.BaseStream)\n\
                    $proc.StandardInput.BaseStream.Flush()\n\
                } catch [System.IO.IOException] {\n\
                }\n\
            } finally {\n\
                $inFs.Dispose()\n\
            }\n\
        } elseif (-not [string]::IsNullOrEmpty($stdinB64)) {\n\
            $inBytes = [Convert]::FromBase64String($stdinB64)\n\
            try {\n\
                $proc.StandardInput.BaseStream.Write($inBytes, 0, $inBytes.Length)\n\
                $proc.StandardInput.BaseStream.Flush()\n\
            } catch [System.IO.IOException] {\n\
            }\n\
        }\n\
        try {\n\
            $proc.StandardInput.BaseStream.Close()\n\
        } catch [System.IO.IOException] {\n\
        }\n\
        $proc.WaitForExit()\n\
        [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($outTask, $errTask))\n\
        $stdoutStream.Flush()\n\
        $stderrStream.Flush()\n\
        exit $proc.ExitCode\n\
    } catch {\n\
        [Console]::Error.WriteLine($_.Exception.Message)\n\
        exit 126\n\
    }\n\
} finally {\n\
    if (-not [string]::IsNullOrEmpty($stdinPath)) {\n\
        Remove-Item -LiteralPath $stdinPath -Force -ErrorAction SilentlyContinue\n\
    }\n\
}";

/// Encodes a PowerShell script as UTF-16LE base64 for `powershell.exe -EncodedCommand`.
pub(crate) fn encode_powershell_utf16le_b64(script: &str) -> String {
    let mut utf16le = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    BASE64_STANDARD.encode(&utf16le)
}

/// Builds a `powershell.exe -NoProfile -NonInteractive -EncodedCommand <utf16le_b64>` argv array.
pub(crate) fn build_powershell_encoded_argv(script: &str) -> [String; 5] {
    [
        "powershell.exe".to_string(),
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-EncodedCommand".to_string(),
        encode_powershell_utf16le_b64(script),
    ]
}

#[cfg(test)]
pub(crate) fn decode_powershell_utf16le_b64(encoded: &str) -> Option<String> {
    let bytes = BASE64_STANDARD.decode(encoded.trim().as_bytes()).ok()?;
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    String::from_utf16(&units).ok()
}

/// Reference Win32 `CommandLineToArgvW` / MSVCRT argument-tail parser for roundtrip verification.
#[cfg(test)]
pub(crate) fn parse_command_line_to_argv_w_for_test(cmd_line: &str) -> Vec<String> {
    let mut chars = cmd_line.chars().peekable();
    let mut args = Vec::new();

    loop {
        while matches!(chars.peek(), Some(' ' | '\t')) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }

        let mut current = String::new();
        let mut in_quotes = false;

        loop {
            let mut num_slashes = 0usize;
            while chars.peek() == Some(&'\\') {
                chars.next();
                num_slashes += 1;
            }

            if chars.peek() == Some(&'"') {
                chars.next();
                for _ in 0..(num_slashes / 2) {
                    current.push('\\');
                }
                if num_slashes.is_multiple_of(2) {
                    if in_quotes && chars.peek() == Some(&'"') {
                        chars.next();
                        current.push('"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                } else {
                    current.push('"');
                }
            } else {
                for _ in 0..num_slashes {
                    current.push('\\');
                }
                match chars.peek().copied() {
                    None => break,
                    Some(' ' | '\t') if !in_quotes => {
                        chars.next();
                        break;
                    }
                    Some(ch) => {
                        chars.next();
                        current.push(ch);
                    }
                }
            }
        }

        args.push(current);
    }

    args
}

/// Returns `true` if a Windows path segment resolves to a legacy Win32 DOS device alias
/// (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM1..9`/`COM¹..³`, `LPT1..9`/`LPT¹..³`),
/// including extension-suffixed or space-padded stems such as `NUL.txt` or `COM1   .log`.
fn is_reserved_windows_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or("").trim_end_matches(' ');
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
        || stem.eq_ignore_ascii_case("CONIN$")
        || stem.eq_ignore_ascii_case("CONOUT$")
        || stem.eq_ignore_ascii_case("CLOCK$")
    {
        return true;
    }
    let bytes = stem.as_bytes();
    if bytes.len() >= 4
        && (bytes[..3].eq_ignore_ascii_case(b"COM") || bytes[..3].eq_ignore_ascii_case(b"LPT"))
    {
        let suffix = &stem[3..];
        if matches!(
            suffix,
            "1" | "2"
                | "3"
                | "4"
                | "5"
                | "6"
                | "7"
                | "8"
                | "9"
                | "\u{00b9}"
                | "\u{00b2}"
                | "\u{00b3}"
        ) {
            return true;
        }
    }
    false
}

/// Validates a non-empty, non-`.` Windows path component so Win32 / `.NET` canonicalization
/// cannot rewrite or redirect it (`..`, trailing spaces/dots such as `.. ` or `...`, ASCII
/// control characters, invalid Win32 filename characters, or DOS device names).
fn is_valid_windows_path_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.ends_with(' ')
        && !seg.ends_with('.')
        && !seg.chars().any(|c| {
            (c as u32) <= 0x1F || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        && !is_reserved_windows_device_name(seg)
}

fn invalid_sandbox_path(provider_id: &str) -> HourglassError {
    let mut err = HourglassError::config(ConfigErrorKind::InvalidSandboxPath);
    err.provider_id = Some(provider_id.to_string());
    err.code = FailureCode::FileIoError;
    err.step = DiagnosticStep::FileIo;
    err
}

fn collect_windows_workspace_segments<'a>(
    relative: &'a str,
    provider_id: &str,
) -> Result<Vec<&'a str>, HourglassError> {
    let mut segments = Vec::new();
    for seg in relative.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !is_valid_windows_path_segment(seg) {
            return Err(invalid_sandbox_path(provider_id));
        }
        segments.push(seg);
    }
    Ok(segments)
}

/// Validates and maps a caller `/workspace/<rel>` file path to `(canonical_posix_path, C:\workspace\<rel>)`.
///
/// Rejects NUL/control bytes, invalid Win32 filename characters, trailing slashes/backslashes,
/// drive letters / NTFS ADS (`:`), DOS device aliases (`NUL`, `CON`, `COM1`, etc.), `..`, and
/// trailing-space or trailing-dot segments (`.. `, `...`, `dir.`) that Win32 path normalization
/// strips across both `/` and `\` separators.
pub(crate) fn normalize_windows_workspace_path(
    raw_path: &str,
    provider_id: &str,
) -> Result<(String, String), HourglassError> {
    if raw_path.is_empty()
        || raw_path.contains('\0')
        || raw_path.contains(':')
        || raw_path.starts_with('\\')
        || raw_path.ends_with('/')
        || raw_path.ends_with('\\')
    {
        return Err(invalid_sandbox_path(provider_id));
    }

    let relative = if raw_path.starts_with('/') {
        raw_path
            .strip_prefix("/workspace/")
            .ok_or_else(|| invalid_sandbox_path(provider_id))?
    } else {
        raw_path
    };

    let segments = collect_windows_workspace_segments(relative, provider_id)?;
    if segments.is_empty() {
        return Err(invalid_sandbox_path(provider_id));
    }

    let canonical_posix = format!("/workspace/{}", segments.join("/"));
    let windows_guest = format!(r"{WINDOWS_WORKSPACE_ROOT}\{}", segments.join(r"\"));
    Ok((canonical_posix, windows_guest))
}

/// Validates and normalizes a caller `cwd` directory within `/workspace` (`C:\workspace`), returning
/// `(canonical_posix_dir, C:\workspace[\<rel>])`.
///
/// Accepts empty/`.`/`./`/`/workspace`/`/workspace/`/`C:\workspace`, relative paths (`./sub`),
/// trailing slashes (`/workspace/sub/`), and `C:\workspace\<rel>`, while enforcing the same Win32
/// segment confinement rules as [`normalize_windows_workspace_path`].
pub(crate) fn normalize_windows_workspace_cwd(
    raw_cwd: &str,
    provider_id: &str,
) -> Result<(String, String), HourglassError> {
    if raw_cwd.is_empty() {
        return Ok((
            "/workspace".to_string(),
            WINDOWS_WORKSPACE_ROOT.to_string(),
        ));
    }
    if raw_cwd.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(invalid_sandbox_path(provider_id));
    }

    let bytes = raw_cwd.as_bytes();
    let relative = if bytes.len() >= 12
        && bytes[0].eq_ignore_ascii_case(&b'c')
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && bytes[3..12].eq_ignore_ascii_case(b"workspace")
    {
        let tail = &raw_cwd[12..];
        if tail.is_empty() {
            ""
        } else if tail.starts_with(['\\', '/']) {
            &tail[1..]
        } else {
            return Err(invalid_sandbox_path(provider_id));
        }
    } else if raw_cwd.starts_with('/') {
        if raw_cwd == "/workspace" {
            ""
        } else if let Some(rest) = raw_cwd.strip_prefix("/workspace/") {
            rest
        } else {
            return Err(invalid_sandbox_path(provider_id));
        }
    } else if raw_cwd.starts_with('\\') || raw_cwd.contains(':') {
        return Err(invalid_sandbox_path(provider_id));
    } else {
        raw_cwd
    };

    let segments = collect_windows_workspace_segments(relative, provider_id)?;
    if segments.is_empty() {
        Ok((
            "/workspace".to_string(),
            WINDOWS_WORKSPACE_ROOT.to_string(),
        ))
    } else {
        Ok((
            format!("/workspace/{}", segments.join("/")),
            format!(r"{WINDOWS_WORKSPACE_ROOT}\{}", segments.join(r"\")),
        ))
    }
}

/// Normalizes POSIX `cwd` for Modal Linux sandboxes: relative directories (`.` / `./sub`) resolve
/// under `/workspace`, explicit absolute paths drop trailing slashes, and `..` / NUL reject.
pub(crate) fn normalize_posix_workdir(
    raw_cwd: &str,
    provider_id: &str,
) -> Result<Option<String>, HourglassError> {
    if raw_cwd.is_empty() {
        return Ok(None);
    }
    if raw_cwd.contains('\0') {
        return Err(invalid_sandbox_path(provider_id));
    }
    if raw_cwd.starts_with('/') {
        if raw_cwd.split('/').any(|seg| seg == "..") {
            return Err(invalid_sandbox_path(provider_id));
        }
        let trimmed = raw_cwd.trim_end_matches('/');
        let normalized = if trimmed.is_empty() { "/" } else { trimmed };
        return Ok(Some(normalized.to_string()));
    }
    let mut segments = Vec::new();
    for seg in raw_cwd.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(invalid_sandbox_path(provider_id));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        Ok(Some("/workspace".to_string()))
    } else {
        Ok(Some(format!("/workspace/{}", segments.join("/"))))
    }
}

/// Maps `.` / `/workspace` -> `C:\workspace` and `/workspace/<rel>` / `<rel>` -> `C:\workspace\<rel>`
/// for Windows `cwd`.
pub(crate) fn map_windows_workspace_cwd(raw_cwd: Option<&str>) -> String {
    match raw_cwd.map(str::trim).filter(|c| !c.is_empty()) {
        None => WINDOWS_WORKSPACE_ROOT.to_string(),
        Some(dir) => match normalize_windows_workspace_cwd(dir, "windows") {
            Ok((_, windows_guest)) => windows_guest,
            Err(_) => dir.to_string(),
        },
    }
}

/// Rewrites standalone whole-token `/workspace` or `/workspace/<rel>` path arguments to
/// `C:\workspace` / `C:\workspace\<rel>` using the same path-segment rules as
/// [`normalize_windows_workspace_path`], while preserving embedded interpreter source
/// (`python.exe -c "print('/workspace/test.txt')"`), PowerShell scripts, and JSON or other
/// structured literal arguments verbatim.
pub(crate) fn rewrite_windows_workspace_arg(arg: &str) -> String {
    if arg == "/workspace" || arg == "/workspace/" {
        return WINDOWS_WORKSPACE_ROOT.to_string();
    }
    if let Some(rest) = arg.strip_prefix("/workspace/") {
        if rest.contains('\\') {
            return arg.to_string();
        }
        let trimmed = rest.trim_end_matches('/');
        if trimmed.is_empty() {
            return WINDOWS_WORKSPACE_ROOT.to_string();
        }
        let mut segments = Vec::new();
        for seg in trimmed.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if !is_valid_windows_path_segment(seg) {
                return arg.to_string();
            }
            segments.push(seg);
        }
        if segments.is_empty() {
            return WINDOWS_WORKSPACE_ROOT.to_string();
        }
        return format!(r"{WINDOWS_WORKSPACE_ROOT}\{}", segments.join(r"\"));
    }
    arg.to_string()
}

/// Quotes a single Windows command-line argument token per the Win32 `CommandLineToArgvW` /
/// MSVCRT specification so embedded quotes, empty strings, whitespace, and backslashes round-trip
/// losslessly across `CreateProcessW`.
pub(crate) fn quote_windows_argv_token(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '\x0b' | '\x0c' | '"'))
    {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Joins an argument tail (`argv[1..]`) into a single Win32 `CommandLineToArgvW`-compatible
/// argument string for `ProcessStartInfo.Arguments`.
pub(crate) fn build_windows_command_line_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| quote_windows_argv_token(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Quotes a single argument token for `cmd.exe /d /v:off /s /c` batch-script (`.bat`/`.cmd`)
/// invocation using `cmd.exe` batch tokenization rules (rather than CRT backslash escaping):
/// - Rejects un-escapable `cmd.exe` batch characters (`\0`, `\r`, `\n`, `%`, and embedded `"`,
///   because `cmd.exe` `%~N` strips only outer quotes and leaves doubled `""` inside the parameter).
/// - Wraps empty tokens, whitespace, and `cmd.exe` delimiters/metacharacters (`&`, `|`, `<`, `>`,
///   `(`, `)`, `[`, `]`, `{`, `}`, `^`, `=`, `;`, `!`, `+`, `,`, `'`, `~`, `` ` ``) in `"..."`
///   without altering interior characters.
/// - Emits `\` verbatim (since `cmd.exe` never treats `\` as an escape character, so CRT-style
///   backslash doubling would corrupt literal trailing backslashes in `%1`/`%~1`).
pub(crate) fn quote_windows_batch_argv_token(arg: &str) -> Option<String> {
    if arg
        .bytes()
        .any(|b| matches!(b, b'\0' | b'\r' | b'\n' | b'%' | b'"'))
    {
        return None;
    }
    let needs_quotes = arg.is_empty()
        || arg.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\x0b'
                        | '\x0c'
                        | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '^'
                        | '='
                        | ';'
                        | '!'
                        | '+'
                        | ','
                        | '\''
                        | '~'
                        | '`'
                )
        });
    if !needs_quotes {
        return Some(arg.to_string());
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    out.push_str(arg);
    out.push('"');
    Some(out)
}

/// Joins an argument tail (`argv[1..]`) for safe `cmd.exe /d /v:off /s /c` `.bat`/`.cmd` invocation,
/// returning `None` if any token contains un-escapable batch characters (`\0`, `\r`, `\n`, `%`, `"`).
pub(crate) fn build_windows_batch_command_line_args(args: &[String]) -> Option<String> {
    let mut parts = Vec::with_capacity(args.len());
    for arg in args {
        parts.push(quote_windows_batch_argv_token(arg)?);
    }
    Some(parts.join(" "))
}

/// Returns `true` if `key` matches a reserved Windows bootstrap/I/O prefix (`HG_EXEC_*` or `HG_IO_*`)
/// using an ASCII-case-insensitive prefix check matching Windows environment variable lookup semantics.
pub(crate) fn is_reserved_windows_helper_env(key: &str) -> bool {
    let bytes = key.as_bytes();
    (bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"HG_EXEC_"))
        || (bytes.len() >= 6 && bytes[..6].eq_ignore_ascii_case(b"HG_IO_"))
}

/// Copies caller guest `env` for Windows sandbox provisioning while stripping any mixed-case
/// `HG_EXEC_*` / `HG_IO_*` helper names and deduplicating ASCII-case-colliding keys.
pub(crate) fn sanitize_windows_guest_env(
    raw_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut clean = BTreeMap::new();
    for (k, v) in raw_env {
        if is_reserved_windows_helper_env(k) {
            continue;
        }
        clean.retain(|existing: &String, _| !existing.eq_ignore_ascii_case(k));
        clean.insert(k.clone(), v.clone());
    }
    clean
}

/// Stdin payload delivery mechanism for Windows `exec` invocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsStdinSource<'a> {
    /// No stdin payload supplied (`stdin` closes immediately).
    None,
    /// Small stdin payload (`<= WINDOWS_MAX_INLINE_PAYLOAD_BYTES`) encoded inline in `HG_EXEC_STDIN_B64`.
    Inline(&'a [u8]),
    /// Staged guest file path (`C:\workspace\.hourglass_stdin_<uuid>.tmp`) passed via `HG_EXEC_STDIN_PATH`.
    GuestFile(&'a str),
}

/// Populates `HOURGLASS_WORKSPACE=C:\workspace`, caller guest `env`, and `HG_EXEC_*` bootstrap
/// variables (`HG_EXEC_CWD`, `HG_EXEC_EXE`, `HG_EXEC_ARGS_LINE`, `HG_EXEC_BATCH_ARGS_LINE` /
/// `HG_EXEC_BATCH_UNSAFE`, and optional `HG_EXEC_STDIN_B64` / `HG_EXEC_STDIN_PATH`) into
/// `merged_env`, returning the mapped Windows working directory.
pub(crate) fn populate_windows_exec_env(
    merged_env: &mut BTreeMap<String, String>,
    guest_exec_env: &BTreeMap<String, String>,
    argv: &[String],
    cwd: Option<&str>,
    stdin: WindowsStdinSource<'_>,
) -> String {
    merged_env.retain(|k, _| !is_reserved_windows_helper_env(k));
    if !merged_env
        .keys()
        .any(|k| k.eq_ignore_ascii_case("HOURGLASS_WORKSPACE"))
    {
        merged_env.insert(
            "HOURGLASS_WORKSPACE".to_string(),
            WINDOWS_WORKSPACE_ROOT.to_string(),
        );
    }
    for (k, v) in guest_exec_env {
        if is_reserved_windows_helper_env(k) {
            continue;
        }
        merged_env.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
        merged_env.insert(k.clone(), v.clone());
    }
    merged_env.retain(|k, _| !is_reserved_windows_helper_env(k));

    let mapped_cwd = map_windows_workspace_cwd(cwd);
    let exe = argv
        .first()
        .map(|s| rewrite_windows_workspace_arg(s))
        .unwrap_or_default();
    let rewritten_tail: Vec<String> = argv
        .iter()
        .skip(1)
        .map(|raw_arg| rewrite_windows_workspace_arg(raw_arg))
        .collect();
    let args_line = build_windows_command_line_args(&rewritten_tail);

    merged_env.insert("HG_EXEC_CWD".to_string(), mapped_cwd.clone());
    merged_env.insert("HG_EXEC_EXE".to_string(), exe);
    merged_env.insert("HG_EXEC_ARGS_LINE".to_string(), args_line);
    match build_windows_batch_command_line_args(&rewritten_tail) {
        Some(batch_line) => {
            merged_env.insert("HG_EXEC_BATCH_ARGS_LINE".to_string(), batch_line);
        }
        None => {
            merged_env.insert("HG_EXEC_BATCH_UNSAFE".to_string(), "1".to_string());
        }
    }
    match stdin {
        WindowsStdinSource::None => {}
        WindowsStdinSource::Inline(bytes) => {
            assert!(
                bytes.len() <= WINDOWS_MAX_INLINE_PAYLOAD_BYTES,
                "inline Windows stdin ({} bytes) exceeds WINDOWS_MAX_INLINE_PAYLOAD_BYTES ({WINDOWS_MAX_INLINE_PAYLOAD_BYTES})",
                bytes.len()
            );
            merged_env.insert(
                "HG_EXEC_STDIN_B64".to_string(),
                BASE64_STANDARD.encode(bytes),
            );
        }
        WindowsStdinSource::GuestFile(guest_path) => {
            merged_env.insert("HG_EXEC_STDIN_PATH".to_string(), guest_path.to_string());
        }
    }
    mapped_cwd
}

/// Builds a scrubbed [`Receipt`] using either the embedded [`PricingCatalog`] or a fallback billing model.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_provider_receipt(
    provider_id: &str,
    fallback_billing: BillingModel,
    catalog: Option<&PricingCatalog>,
    sandbox_id: Option<String>,
    mode: WorkloadMode,
    operation: SandboxOperation,
    cold_start: bool,
    resources_spec: &ResourceSpec,
    metered_duration_ms: u64,
    timings: ReceiptTimings,
    outcome: ReceiptOutcome,
) -> Receipt {
    build_provider_receipt_with_peak_memory(
        provider_id,
        fallback_billing,
        catalog,
        sandbox_id,
        mode,
        operation,
        cold_start,
        resources_spec,
        metered_duration_ms,
        None,
        timings,
        outcome,
    )
}

/// Variant of [`build_provider_receipt`] attaching an optional observed `peak_memory_mb` high-water mark.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_provider_receipt_with_peak_memory(
    provider_id: &str,
    fallback_billing: BillingModel,
    catalog: Option<&PricingCatalog>,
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
    let safe_id = sandbox_id.filter(|id| is_valid_sandbox_id(id));
    let resources =
        ReceiptResources::from_spec_and_duration_ms(resources_spec, metered_duration_ms)
            .with_peak_memory_mb(peak_memory_mb);
    let cost = catalog
        .and_then(|cat| cat.build_receipt_cost(provider_id, &resources, None).ok())
        .unwrap_or_else(|| ReceiptCost {
            billing_model: fallback_billing,
            pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        });

    Receipt::new(
        safe_id,
        provider_id,
        mode,
        operation,
        cold_start,
        timings,
        resources,
        cost,
        outcome,
    )
}

/// Microsecond-precision variant of [`build_provider_receipt`] for `BillingModel::Uptime`
/// providers so concurrent sub-millisecond operations and cross-process runtime snapshots conserve
/// exact resource-seconds without integer-millisecond truncation or stage-timing re-inflation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_provider_receipt_us(
    provider_id: &str,
    fallback_billing: BillingModel,
    catalog: Option<&PricingCatalog>,
    sandbox_id: Option<String>,
    mode: WorkloadMode,
    operation: SandboxOperation,
    cold_start: bool,
    resources_spec: &ResourceSpec,
    metered_duration_us: u64,
    timings: ReceiptTimings,
    outcome: ReceiptOutcome,
) -> Receipt {
    let safe_id = sandbox_id.filter(|id| is_valid_sandbox_id(id));
    let resources =
        ReceiptResources::from_spec_and_duration_us(resources_spec, metered_duration_us);
    let cost = catalog
        .and_then(|cat| cat.build_receipt_cost(provider_id, &resources, None).ok())
        .unwrap_or_else(|| ReceiptCost {
            billing_model: fallback_billing,
            pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        });

    Receipt::new(
        safe_id,
        provider_id,
        mode,
        operation,
        cold_start,
        timings,
        resources,
        cost,
        outcome,
    )
}

/// Variant of [`build_provider_receipt`] for `BillingModel::ActiveCpu` GPU-capable providers where
/// CPU/memory meter active operation duration (`cpu_metered_duration_ms`) while attached GPUs meter
/// incremental allocated accelerator runtime in microseconds (`gpu_metered_duration_us`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_provider_receipt_with_gpu_duration_us(
    provider_id: &str,
    fallback_billing: BillingModel,
    catalog: Option<&PricingCatalog>,
    sandbox_id: Option<String>,
    mode: WorkloadMode,
    operation: SandboxOperation,
    cold_start: bool,
    resources_spec: &ResourceSpec,
    cpu_metered_duration_ms: u64,
    gpu_metered_duration_us: u64,
    timings: ReceiptTimings,
    outcome: ReceiptOutcome,
) -> Receipt {
    let safe_id = sandbox_id.filter(|id| is_valid_sandbox_id(id));
    let mut resources =
        ReceiptResources::from_spec_and_duration_ms(resources_spec, cpu_metered_duration_ms);
    if let Some(ref gpu) = resources_spec.gpu {
        if gpu.is_valid() {
            let gpu_secs = (gpu_metered_duration_us as f64) / 1_000_000.0;
            resources.gpu_seconds = Some((gpu.count as f64) * gpu_secs);
        }
    }
    let cost = catalog
        .and_then(|cat| cat.build_receipt_cost(provider_id, &resources, None).ok())
        .unwrap_or_else(|| ReceiptCost {
            billing_model: fallback_billing,
            pricing_catalog_version: DEFAULT_PRICING_CATALOG_VERSION.to_string(),
            catalog_estimated_cost_usd: 0.0,
            provider_reported_cost_usd: None,
        });

    Receipt::new(
        safe_id,
        provider_id,
        mode,
        operation,
        cold_start,
        timings,
        resources,
        cost,
        outcome,
    )
}

pub(crate) fn unix_now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Shared atomic allocated-GPU runtime cursor for `BillingModel::ActiveCpu` providers (`modal`,
/// `tensorlake`).
///
/// Every receipt-emitting operation obtains its incremental GPU duration through
/// [`Self::settle_operation_us`], [`Self::settle_status_us`], or [`Self::settle_teardown_us`],
/// ensuring concurrent operations (`exec` + `status`), late-completing operations after stop,
/// background worker runtime, client-disconnected SSE streams, terminal/TTL expiry bounds, and
/// stateless CLI invocations (`GpuRuntimeStateSnapshot`) conserve allocated GPU-seconds without
/// overlap or loss.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GpuRuntimeCursor {
    created_at_epoch_us: Option<u64>,
    settled_runtime_us: u64,
    ttl_secs: Option<u64>,
    active: bool,
    destroyed: bool,
    generation: u64,
    monotonic_anchor: Option<(Instant, u64)>,
}

impl GpuRuntimeCursor {
    pub(crate) fn from_provisioned(state: SandboxState, ttl_secs: u64, now: Instant) -> Self {
        let cur_us = unix_now_us();
        let active = !matches!(state, SandboxState::Stopped | SandboxState::Failed);
        Self {
            created_at_epoch_us: Some(cur_us),
            settled_runtime_us: 0,
            ttl_secs: (ttl_secs > 0).then_some(ttl_secs),
            active,
            destroyed: false,
            generation: 0,
            monotonic_anchor: Some((now, cur_us)),
        }
    }

    pub(crate) const fn seeded() -> Self {
        Self {
            created_at_epoch_us: None,
            settled_runtime_us: 0,
            ttl_secs: None,
            active: true,
            destroyed: false,
            generation: 0,
            monotonic_anchor: None,
        }
    }

    pub(crate) fn from_snapshot(snap: GpuRuntimeStateSnapshot, now: Instant) -> Self {
        let cur_us = unix_now_us();
        Self {
            created_at_epoch_us: snap.created_at_epoch_us,
            settled_runtime_us: snap.settled_runtime_us,
            ttl_secs: snap.ttl_secs.filter(|&s| s > 0),
            active: snap.active && !snap.destroyed,
            destroyed: snap.destroyed,
            generation: snap.generation,
            monotonic_anchor: Some((now, cur_us)),
        }
    }

    pub(crate) const fn snapshot(&self) -> GpuRuntimeStateSnapshot {
        GpuRuntimeStateSnapshot {
            created_at_epoch_us: self.created_at_epoch_us,
            settled_runtime_us: self.settled_runtime_us,
            unbilled_carry_us: 0,
            ttl_secs: self.ttl_secs,
            active: self.active,
            destroyed: self.destroyed,
            generation: self.generation,
            cpu_memory_confirmed: true,
        }
    }

    pub(crate) const fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) const fn is_active(&self) -> bool {
        self.active && !self.destroyed
    }

    pub(crate) const fn ttl_ms(&self) -> Option<u64> {
        match self.ttl_secs {
            Some(secs) if secs > 0 => Some(secs.saturating_mul(1_000)),
            _ => None,
        }
    }

    pub(crate) fn elapsed_since_created_ms(&mut self, now: Instant) -> Option<u64> {
        let created_us = self.created_at_epoch_us?;
        let mut elapsed_us = self.now_epoch_us(now).saturating_sub(created_us);
        if let Some(cap_us) = self.ttl_us() {
            elapsed_us = elapsed_us.min(cap_us);
        }
        Some(elapsed_us / 1_000)
    }

    fn ttl_us(&self) -> Option<u64> {
        self.ttl_secs
            .filter(|&s| s > 0)
            .map(|s| s.saturating_mul(1_000_000))
    }

    fn now_epoch_us(&mut self, now: Instant) -> u64 {
        if let Some((anchor_inst, anchor_us)) = self.monotonic_anchor {
            let elapsed_us = now
                .checked_duration_since(anchor_inst)
                .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            anchor_us.saturating_add(elapsed_us)
        } else {
            let cur_us = unix_now_us();
            self.monotonic_anchor = Some((now, cur_us));
            cur_us
        }
    }

    /// Atomically settles an imperative/drain operation (`exec`, `exec_stream`, `file_io`, `drain`).
    ///
    /// Never reopens a stopped (`!self.active`) or destroyed allocation, and rejects settlements
    /// captured from an older allocation `generation`.
    pub(crate) fn settle_operation_us(
        &mut self,
        expected_generation: Option<u64>,
        reported_op_ms: u64,
        is_terminal_drain: bool,
        now: Instant,
    ) -> u64 {
        if self.destroyed || !self.active {
            return 0;
        }
        if let Some(expected_gen) = expected_generation {
            if expected_gen != self.generation {
                return 0;
            }
        }
        self.settle_active_delta_us(reported_op_ms, None, is_terminal_drain, now)
    }

    /// Atomically settles an authoritative `status` observation.
    ///
    /// Rejects stale observations captured from a prior cursor `generation`, and only allows a
    /// fresh post-stop `SandboxState::Running` observation (with still-unexpired `ttl_secs`) to
    /// transition an inactive non-destroyed cursor back to `active = true`, advancing `generation`
    /// while preserving `settled_runtime_us` so cumulative stop/TTL bounds remain exact.
    pub(crate) fn settle_status_us(
        &mut self,
        expected_generation: Option<u64>,
        state: SandboxState,
        authoritative_stop_ms: Option<u64>,
        now: Instant,
    ) -> u64 {
        if self.destroyed {
            return 0;
        }
        if expected_generation != Some(self.generation) {
            return 0;
        }
        let is_terminal = matches!(state, SandboxState::Stopped | SandboxState::Failed);
        if !self.active {
            if state == SandboxState::Running
                && self
                    .ttl_us()
                    .is_none_or(|ttl| self.settled_runtime_us < ttl)
            {
                let cur_us = self.now_epoch_us(now);
                self.created_at_epoch_us = Some(cur_us.saturating_sub(self.settled_runtime_us));
                self.active = true;
                self.generation = self.generation.saturating_add(1);
            }
            return 0;
        }
        self.settle_active_delta_us(0, authoritative_stop_ms, is_terminal, now)
    }

    /// Atomically settles teardown and permanently closes the cursor (`destroyed = true`) so any
    /// late-completing in-flight operation cannot reopen or re-bill post-deallocation GPU time.
    pub(crate) fn settle_teardown_us(
        &mut self,
        teardown_ms: u64,
        authoritative_stop_ms: Option<u64>,
        now: Instant,
    ) -> u64 {
        if self.destroyed {
            return 0;
        }
        let delta = if self.active {
            self.settle_active_delta_us(teardown_ms, authoritative_stop_ms, true, now)
        } else {
            0
        };
        self.active = false;
        self.destroyed = true;
        self.generation = self.generation.saturating_add(1);
        delta
    }

    fn settle_active_delta_us(
        &mut self,
        reported_op_ms: u64,
        authoritative_stop_ms: Option<u64>,
        is_terminal: bool,
        now: Instant,
    ) -> u64 {
        let cur_us = self.now_epoch_us(now);
        let reported_op_us = reported_op_ms.saturating_mul(1_000);

        let Some(created_us) = self.created_at_epoch_us else {
            let mut bounded = match self.ttl_us() {
                Some(ttl) => reported_op_us.min(ttl),
                None => reported_op_us,
            };
            if let Some(stop_ms) = authoritative_stop_ms.filter(|&m| m > 0) {
                bounded = bounded.min(stop_ms.saturating_mul(1_000));
            }
            self.created_at_epoch_us = Some(cur_us.saturating_sub(bounded));
            self.settled_runtime_us = bounded;
            if is_terminal {
                self.active = false;
                self.generation = self.generation.saturating_add(1);
            }
            return bounded;
        };

        let raw_elapsed_us = cur_us.saturating_sub(created_us);
        let mut target_total_us = raw_elapsed_us.max(reported_op_us);
        if let Some(ttl_us) = self.ttl_us() {
            target_total_us = target_total_us.min(ttl_us);
        }
        if let Some(stop_ms) = authoritative_stop_ms.filter(|&m| m > 0) {
            target_total_us = target_total_us.min(stop_ms.saturating_mul(1_000));
        }

        let delta_us = target_total_us.saturating_sub(self.settled_runtime_us);
        self.settled_runtime_us = self.settled_runtime_us.saturating_add(delta_us);
        if is_terminal {
            self.active = false;
            self.generation = self.generation.saturating_add(1);
        }
        delta_us
    }
}

/// Resolves and validates the GPU allocation for `req` against `capabilities` (and optional
/// `fallback_vram_gb` ceiling for custom/local GPUs).
///
/// - Returns `Ok(None)` when `req` does not request a GPU (`req.resources.gpu` and
///   `req.capabilities.min_resources.gpu` are both `None`).
/// - Returns `Ok(Some(allocated_gpu))` with canonicalized/selected `model` when `capabilities`
///   satisfies the request.
/// - Returns `Err(HourglassError)` (`FailureCode::CapabilityUnsatisfied` at
///   `DiagnosticStep::CapabilityGate` with a scrubbed failure [`Receipt`] attached) when the
///   provider cannot satisfy the GPU requirement or the GPU spec is malformed/contradictory.
pub(crate) fn resolve_provider_gpu_allocation(
    capabilities: &CapabilityDescriptor,
    fallback_billing: BillingModel,
    catalog: Option<&PricingCatalog>,
    req: &CreateSandboxRequest,
    operation: SandboxOperation,
    fallback_vram_gb: Option<u64>,
) -> Result<Option<GpuSpec>, HourglassError> {
    resolve_provider_gpu_allocation_with_ceiling(
        capabilities,
        fallback_billing,
        catalog,
        req,
        operation,
        fallback_vram_gb,
        None,
    )
}

/// Variant of [`resolve_provider_gpu_allocation`] that also constrains GPU SKU selection and
/// eligibility against an optional provider `ceiling` (`max_resources`).
pub(crate) fn resolve_provider_gpu_allocation_with_ceiling(
    capabilities: &CapabilityDescriptor,
    fallback_billing: BillingModel,
    catalog: Option<&PricingCatalog>,
    req: &CreateSandboxRequest,
    operation: SandboxOperation,
    fallback_vram_gb: Option<u64>,
    ceiling: Option<&ResourceSpec>,
) -> Result<Option<GpuSpec>, HourglassError> {
    let provider_id = capabilities.provider_id.as_str();
    let requested = match resolve_requested_gpu(req) {
        Ok(None) => return Ok(None),
        Ok(Some(gpu)) => gpu,
        Err(_) => {
            let err = HourglassError::provider(
                provider_id,
                FailureCode::CapabilityUnsatisfied,
                DiagnosticStep::CapabilityGate,
            );
            let receipt = build_provider_receipt(
                provider_id,
                fallback_billing,
                catalog,
                None,
                req.mode,
                operation,
                false,
                &req.resources,
                0,
                ReceiptTimings::default(),
                err.to_receipt_outcome(),
            );
            return Err(err.with_receipt(receipt));
        }
    };

    let mut receipt_spec = req.resources.clone();
    receipt_spec.gpu = Some(requested.clone());

    if !capabilities.satisfies_gpu_within_ceiling(&requested, fallback_vram_gb, ceiling) {
        let err = HourglassError::provider(
            provider_id,
            FailureCode::CapabilityUnsatisfied,
            DiagnosticStep::CapabilityGate,
        );
        let receipt = build_provider_receipt(
            provider_id,
            fallback_billing,
            catalog,
            None,
            req.mode,
            operation,
            false,
            &receipt_spec,
            0,
            ReceiptTimings::default(),
            err.to_receipt_outcome(),
        );
        return Err(err.with_receipt(receipt));
    }

    let selected_model =
        capabilities.select_gpu_model_within_ceiling(&requested, fallback_vram_gb, ceiling);
    Ok(Some(GpuSpec {
        model: selected_model,
        count: requested.count,
        min_vram_gb: requested.min_vram_gb,
    }))
}

/// Formats a canonical [`GpuSpec`] (whose `model` has been resolved) as `<MODEL>` when `count == 1`
/// or `<MODEL>:<COUNT>` when `count > 1` (used by Modal and Tensorlake control-plane payloads).
pub(crate) fn format_colon_gpu_spec(gpu: &GpuSpec) -> Option<String> {
    let model = gpu.model.as_deref()?;
    if gpu.count <= 1 {
        Some(model.to_string())
    } else {
        Some(format!("{model}:{}", gpu.count))
    }
}

/// Maps a client-side wall-clock deadline expiration to a scrubbed [`HourglassError`].
pub(crate) fn map_client_deadline_exceeded(
    provider_id: &str,
    step: DiagnosticStep,
) -> HourglassError {
    let code = match step {
        DiagnosticStep::Exec => FailureCode::ExecTimeout,
        DiagnosticStep::FileIo => FailureCode::FileIoError,
        DiagnosticStep::Drain => FailureCode::DrainDeadlineExceeded,
        _ => FailureCode::ProvisionTimeout,
    };
    HourglassError::provider(provider_id, code, step)
}

/// Sends a `reqwest::RequestBuilder` under a strict wall-clock deadline and returns both the
/// [`reqwest::Response`] and the shared `tokio::time::Instant` deadline for subsequent body reads.
pub(crate) async fn send_with_client_deadline(
    provider_id: &str,
    req: reqwest::RequestBuilder,
    deadline: std::time::Duration,
    step: DiagnosticStep,
) -> Result<(reqwest::Response, tokio::time::Instant), HourglassError> {
    let effective = deadline.max(std::time::Duration::from_millis(1));
    let deadline_at = tokio::time::Instant::now() + effective;
    match tokio::time::timeout_at(deadline_at, req.timeout(effective).send()).await {
        Ok(Ok(resp)) => Ok((resp, deadline_at)),
        Ok(Err(err)) => Err(map_reqwest_transport_error(provider_id, &err, step)),
        Err(_) => Err(map_client_deadline_exceeded(provider_id, step)),
    }
}

/// Decodes a JSON response body within a shared wall-clock `deadline_at`, mapping stalled streams
/// to [`map_client_deadline_exceeded`] and malformed payloads to `FailureCode::Provider5xx`.
pub(crate) async fn json_with_client_deadline<T: serde::de::DeserializeOwned>(
    provider_id: &str,
    resp: reqwest::Response,
    deadline_at: tokio::time::Instant,
    step: DiagnosticStep,
) -> Result<T, HourglassError> {
    match tokio::time::timeout_at(deadline_at, resp.json::<T>()).await {
        Ok(Ok(parsed)) => Ok(parsed),
        Ok(Err(err)) if err.is_timeout() => Err(map_client_deadline_exceeded(provider_id, step)),
        Ok(Err(_)) => Err(HourglassError::provider(
            provider_id,
            FailureCode::Provider5xx,
            step,
        )),
        Err(_) => Err(map_client_deadline_exceeded(provider_id, step)),
    }
}

/// Reads a response body within a shared wall-clock `deadline_at`, failing with
/// [`map_client_deadline_exceeded`] if the body stream stalls past the deadline.
pub(crate) async fn bytes_with_client_deadline(
    provider_id: &str,
    resp: reqwest::Response,
    deadline_at: tokio::time::Instant,
    step: DiagnosticStep,
) -> Result<bytes::Bytes, HourglassError> {
    match tokio::time::timeout_at(deadline_at, resp.bytes()).await {
        Ok(Ok(b)) => Ok(b),
        Ok(Err(err)) if err.is_timeout() => Err(map_client_deadline_exceeded(provider_id, step)),
        Ok(Err(_)) => Err(HourglassError::provider(
            provider_id,
            FailureCode::Provider5xx,
            step,
        )),
        Err(_) => Err(map_client_deadline_exceeded(provider_id, step)),
    }
}

/// Best-effort drains a response body up to `deadline_at` (e.g. on non-2xx error responses)
/// without blocking past the caller's deadline.
pub(crate) async fn drain_bytes_until(
    resp: reqwest::Response,
    deadline_at: tokio::time::Instant,
) -> bytes::Bytes {
    tokio::time::timeout_at(deadline_at, resp.bytes())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// Maps a `reqwest::Error` to a scrubbed [`HourglassError`] without formatting URLs, headers, or payloads.
pub(crate) fn map_reqwest_transport_error(
    provider_id: &str,
    err: &reqwest::Error,
    step: DiagnosticStep,
) -> HourglassError {
    let code = if err.is_timeout() {
        match step {
            DiagnosticStep::Exec => FailureCode::ExecTimeout,
            DiagnosticStep::FileIo => FailureCode::FileIoError,
            DiagnosticStep::Drain => FailureCode::DrainDeadlineExceeded,
            _ => FailureCode::ProvisionTimeout,
        }
    } else if err.is_connect() {
        FailureCode::NetworkBlocked
    } else {
        match step {
            DiagnosticStep::FileIo => FailureCode::FileIoError,
            _ => FailureCode::InternalError,
        }
    };
    HourglassError::provider(provider_id, code, step)
}

/// Maps an upstream non-2xx HTTP status code to a scrubbed [`HourglassError`].
pub(crate) fn map_upstream_http_status(
    provider_id: &str,
    status_code: u16,
    sandbox_id: Option<&str>,
    step: DiagnosticStep,
) -> HourglassError {
    if status_code == 404
        && matches!(
            step,
            DiagnosticStep::Status | DiagnosticStep::Drain | DiagnosticStep::Teardown
        )
    {
        let safe_id = sandbox_id
            .filter(|id| is_valid_sandbox_id(id))
            .unwrap_or("<unknown>")
            .to_string();
        let mut not_found = HourglassError::config(ConfigErrorKind::SandboxNotFound {
            provider_id: provider_id.to_string(),
            sandbox_id: safe_id,
        });
        not_found.provider_id = Some(provider_id.to_string());
        not_found.step = step;
        not_found.upstream_status = Some(404);
        return not_found;
    }

    if status_code == 404 && step == DiagnosticStep::FileIo {
        let mut err = HourglassError::provider(provider_id, FailureCode::FileIoError, step);
        err.upstream_status = Some(404);
        return err;
    }

    HourglassError::from_upstream_status(provider_id, status_code, step)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::{
        blaxel::BlaxelProvider, boat::BoatProvider, daytona::DaytonaProvider,
        daytona_windows::DaytonaWindowsProvider, modal::ModalProvider,
        namespace::NamespaceProvider, namespace_windows::NamespaceWindowsProvider,
        smolmachines::SmolMachinesProvider, tensorlake::TensorlakeProvider,
    };
    use crate::config::HourglassConfig;
    use crate::router::filter_eligible_providers;
    use crate::traits::{CredentialSource, EnvConfigCredentialSource, SandboxProvider};
    use crate::types::{
        CapabilityRequirements, CreateSandboxRequest, EgressPolicy, IsolationTier, OsEnvironment,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[test]
    fn workspace_path_confinement_and_posix_quoting_invariants_hold() {
        assert_eq!(
            normalize_workspace_path("/workspace/sub/a.bin", "modal").unwrap(),
            ("/workspace/sub/a.bin".to_string(), "sub/a.bin".to_string())
        );
        assert_eq!(
            normalize_workspace_path("sub/./b.txt", "daytona").unwrap(),
            ("/workspace/sub/b.txt".to_string(), "sub/b.txt".to_string())
        );
        for bad in [
            "",
            "/",
            "/workspace/",
            "/etc/passwd",
            "../etc/passwd",
            "/workspace/../etc/passwd",
            "/workspace/a\0b",
        ] {
            let err = normalize_workspace_path(bad, "boat").unwrap_err();
            assert_eq!(err.failure_code(), FailureCode::FileIoError);
        }

        assert!(is_valid_sandbox_id("sb-01_test:ok.1"));
        assert!(!is_valid_sandbox_id(".."));
        assert!(!is_valid_sandbox_id("sb/../../bad"));

        let quoted = argv_to_posix_command(
            &[
                "/bin/sh".into(),
                "-c".into(),
                "printf 'hi' && echo $HOME".into(),
            ],
            Some("/workspace/dir with space"),
        );
        assert!(quoted.starts_with("cd '/workspace/dir with space' && /bin/sh -c "));
        let expected_b64 = BASE64_STANDARD.encode([0u8, 255, 104, 103]);
        let write_cmd = build_base64_write_command("/workspace/sub/f.bin", &[0, 255, 104, 103]);
        assert!(write_cmd.contains(&expected_b64));
        assert!(build_base64_read_command("/workspace/sub/f.bin").contains("tr -d"));
    }

    #[test]
    fn capability_gate_routes_across_all_v0_2_providers_by_os_isolation_and_egress() {
        let creds: Arc<dyn CredentialSource> = Arc::new(
            EnvConfigCredentialSource::with_env_map(HourglassConfig::default(), BTreeMap::new())
                .unwrap(),
        );
        let modal = ModalProvider::new(Arc::clone(&creds));
        let daytona = DaytonaProvider::new(Arc::clone(&creds));
        let blaxel = BlaxelProvider::new(Arc::clone(&creds));
        let tensorlake = TensorlakeProvider::new(Arc::clone(&creds));
        let boat = BoatProvider::new(Arc::clone(&creds));
        let namespace = NamespaceProvider::new(Arc::clone(&creds));
        let smolmachines = SmolMachinesProvider::new(Arc::clone(&creds));
        let namespace_windows = NamespaceWindowsProvider::new(Arc::clone(&creds));
        let daytona_windows = DaytonaWindowsProvider::new(Arc::clone(&creds));

        let modal_windows = ModalProvider::new_windows(Arc::clone(&creds));
        let all: [&dyn SandboxProvider; 10] = [
            &modal,
            &daytona,
            &blaxel,
            &tensorlake,
            &boat,
            &namespace,
            &smolmachines,
            &namespace_windows,
            &daytona_windows,
            &modal_windows,
        ];

        // 1. macOS requirement selects exclusively Namespace Cloud (`OsEnvironment::Macos`).
        let mut macos_req = CreateSandboxRequest::command("macos-sequoia-xcode:latest");
        macos_req.egress = EgressPolicy::Full;
        macos_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Macos),
            ..CapabilityRequirements::default()
        };
        let macos_eligible = filter_eligible_providers(&all, &macos_req);
        assert_eq!(macos_eligible.len(), 1);
        assert_eq!(macos_eligible[0].provider_id(), "namespace");

        // 2. Domain allowlist egress on Linux selects Tensorlake and Smol Machines (`EgressCapability::Allowlist`).
        let mut allowlist_req = CreateSandboxRequest::command("ubuntu:24.04");
        allowlist_req.egress = EgressPolicy::Allowlist(vec!["api.openai.com".to_string()]);
        allowlist_req.capabilities.os_environment = Some(OsEnvironment::Linux);
        let allowlist_ids: Vec<&str> = filter_eligible_providers(&all, &allowlist_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(allowlist_ids, vec!["tensorlake", "smolmachines"]);

        // 3. Secret-substituting egress proxy + MicroVm + snapshot pause selects Smol Machines.
        let mut secret_proxy_req = CreateSandboxRequest::command("alpine:3.20");
        secret_proxy_req.egress = EgressPolicy::Allowlist(vec!["api.anthropic.com".to_string()]);
        secret_proxy_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Linux),
            min_isolation_tier: Some(IsolationTier::MicroVm),
            require_secret_proxy: true,
            require_snapshot_pause: true,
            ..CapabilityRequirements::default()
        };
        let secret_proxy_ids: Vec<&str> = filter_eligible_providers(&all, &secret_proxy_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(secret_proxy_ids, vec!["smolmachines"]);

        // 4. Linux + GVisor floor includes Modal + microVM Linux providers (Blaxel, Tensorlake, Boat, Smol Machines) and excludes Container Daytona + macOS Namespace.
        let mut gvisor_req = CreateSandboxRequest::command("alpine:3.20");
        gvisor_req.egress = EgressPolicy::Full;
        gvisor_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Linux),
            min_isolation_tier: Some(IsolationTier::GVisor),
            ..CapabilityRequirements::default()
        };
        let gvisor_ids: Vec<&str> = filter_eligible_providers(&all, &gvisor_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(
            gvisor_ids,
            vec!["modal", "blaxel", "tensorlake", "boat", "smolmachines"]
        );

        // 5. All three Windows providers support commands. Modal has no worker route.
        let mut windows_req = CreateSandboxRequest::command("");
        windows_req.egress = EgressPolicy::None;
        windows_req.capabilities = CapabilityRequirements {
            os_environment: Some(OsEnvironment::Windows),
            ..CapabilityRequirements::default()
        };
        let windows_ids: Vec<&str> = filter_eligible_providers(&all, &windows_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(
            windows_ids,
            vec!["namespace_windows", "daytona_windows", "modal_windows"]
        );
        windows_req.mode = WorkloadMode::Worker;
        let workers: Vec<&str> = filter_eligible_providers(&all, &windows_req)
            .into_iter()
            .map(|p| p.provider_id())
            .collect();
        assert_eq!(workers, vec!["namespace_windows", "daytona_windows"]);
    }

    #[test]
    fn windows_workspace_confinement_and_powershell_utf16le_bootstrap_invariants_hold() {
        assert_eq!(
            normalize_windows_workspace_path("/workspace/sub/conformance.bin", "namespace_windows")
                .unwrap(),
            (
                "/workspace/sub/conformance.bin".to_string(),
                r"C:\workspace\sub\conformance.bin".to_string()
            )
        );
        for bad in [
            "",
            "/",
            "/workspace/",
            r"\workspace\a.bin",
            r"..\Windows\win.ini",
            r"/workspace/..\secret.txt",
            "/workspace/.. /outside.txt",
            r"/workspace/.. \outside.txt",
            "../outside.txt",
            ".. /outside.txt",
            r".. \outside.txt",
            "/workspace/.../outside.txt",
            r"/workspace\...\outside.txt",
            "/workspace/.. ./outside.txt",
            r"/workspace\.. .\outside.txt",
            "/workspace/. /outside.txt",
            r"/workspace\. \outside.txt",
            "/workspace/sub/.. /.. /outside.txt",
            r"/workspace\sub\.. \.. \outside.txt",
            "/workspace/trailing_space /file.txt",
            "/workspace/trailing_dot./file.txt",
            "/workspace/file.txt ",
            "/workspace/file.txt.",
            "/workspace/NUL",
            "/workspace/nul.txt",
            "/workspace/NUL   .txt",
            "/workspace/sub/CON",
            "/workspace/sub/prn.log",
            "/workspace/sub/aux",
            "/workspace/sub/com1.json",
            "/workspace/sub/LPT9",
            "/workspace/sub/conin$",
            "/workspace/sub/clock$.dat",
            "/workspace/sub/COM\u{00b9}.txt",
            "/workspace/sub/LPT\u{00b3}",
            "/workspace/wild*card.txt",
            "/workspace/quest?ion.txt",
            "/workspace/pi|pe.txt",
            "/workspace/ang<le>.txt",
            "/workspace/quo\"te.txt",
            "/workspace/ctrl\x1fchar.txt",
            r"C:\Windows\System32\cmd.exe",
            "/workspace/file.txt:$DATA",
            "/workspace/a\0b",
        ] {
            let err = normalize_windows_workspace_path(bad, "daytona_windows")
                .expect_err(&format!("expected path rejection for {bad:?}"));
            assert_eq!(err.failure_code(), FailureCode::FileIoError);
        }

        // Legitimate leading-dot and internal-double-dot filenames remain valid and canonicalize
        // strictly beneath `C:\workspace\` under Win32 DOS path normalization rules.
        for (good_in, expected_posix, expected_win) in [
            ("/workspace/.env", "/workspace/.env", r"C:\workspace\.env"),
            (
                "/workspace/.hourglass_stdin_01.tmp",
                "/workspace/.hourglass_stdin_01.tmp",
                r"C:\workspace\.hourglass_stdin_01.tmp",
            ),
            (
                "/workspace/sub/archive..tar.gz",
                "/workspace/sub/archive..tar.gz",
                r"C:\workspace\sub\archive..tar.gz",
            ),
            (
                "/workspace/sub/console.log",
                "/workspace/sub/console.log",
                r"C:\workspace\sub\console.log",
            ),
            (
                "/workspace/O'Brien.txt",
                "/workspace/O'Brien.txt",
                r"C:\workspace\O'Brien.txt",
            ),
            (
                "/workspace/dir'1;v2&3`ok/run'it;1&2`ok.cmd",
                "/workspace/dir'1;v2&3`ok/run'it;1&2`ok.cmd",
                r"C:\workspace\dir'1;v2&3`ok\run'it;1&2`ok.cmd",
            ),
        ] {
            let (canon, win) =
                normalize_windows_workspace_path(good_in, "namespace_windows").unwrap();
            assert_eq!(canon, expected_posix);
            assert_eq!(win, expected_win);
            assert_eq!(
                rewrite_windows_workspace_arg(good_in),
                expected_win,
                "standalone exec path token must translate identically to write_file target for {good_in}"
            );
        }

        // Connect `normalize_windows_workspace_path` (`write_file`) and `populate_windows_exec_env`
        // (`exec` executable + arguments) for valid Windows filenames containing `'`, `;`, `&`, and `` ` ``.
        let (_, written_script_win) = normalize_windows_workspace_path(
            "/workspace/dir'1;v2&3`ok/run'it;1&2`ok.cmd",
            "daytona_windows",
        )
        .unwrap();
        let (_, written_data_win) =
            normalize_windows_workspace_path("/workspace/O'Brien;v1&2`data.txt", "daytona_windows")
                .unwrap();
        let mut special_exec_env = BTreeMap::new();
        populate_windows_exec_env(
            &mut special_exec_env,
            &BTreeMap::new(),
            &[
                "/workspace/dir'1;v2&3`ok/run'it;1&2`ok.cmd".to_string(),
                "/workspace/O'Brien;v1&2`data.txt".to_string(),
                "Get-Content '/workspace/O''Brien.txt'".to_string(),
            ],
            Some("/workspace/dir'1;v2&3`ok"),
            WindowsStdinSource::None,
        );
        assert_eq!(special_exec_env["HG_EXEC_EXE"], written_script_win);
        assert_eq!(
            special_exec_env["HG_EXEC_CWD"],
            r"C:\workspace\dir'1;v2&3`ok"
        );
        assert!(!special_exec_env.contains_key("HG_EXEC_BATCH_UNSAFE"));
        assert_eq!(
            parse_command_line_to_argv_w_for_test(&special_exec_env["HG_EXEC_ARGS_LINE"]),
            vec![
                written_data_win,
                "Get-Content '/workspace/O''Brien.txt'".to_string(),
            ]
        );

        assert_eq!(map_windows_workspace_cwd(None), r"C:\workspace");
        assert_eq!(map_windows_workspace_cwd(Some(".")), r"C:\workspace");
        assert_eq!(map_windows_workspace_cwd(Some("./")), r"C:\workspace");
        assert_eq!(
            map_windows_workspace_cwd(Some("/workspace")),
            r"C:\workspace"
        );
        assert_eq!(
            map_windows_workspace_cwd(Some("/workspace/nested/dir/")),
            r"C:\workspace\nested\dir"
        );
        assert_eq!(
            map_windows_workspace_cwd(Some("./sub/nested")),
            r"C:\workspace\sub\nested"
        );
        assert_eq!(
            map_windows_workspace_cwd(Some(r"C:\workspace\nested")),
            r"C:\workspace\nested"
        );
        for (raw, exp_posix, exp_win) in [
            (".", "/workspace", r"C:\workspace"),
            ("./", "/workspace", r"C:\workspace"),
            ("/workspace/.", "/workspace", r"C:\workspace"),
            ("sub/", "/workspace/sub", r"C:\workspace\sub"),
            (r"C:\workspace", "/workspace", r"C:\workspace"),
            (r"c:/workspace/sub/", "/workspace/sub", r"C:\workspace\sub"),
        ] {
            assert_eq!(
                normalize_windows_workspace_cwd(raw, "modal_windows").unwrap(),
                (exp_posix.to_string(), exp_win.to_string()),
                "cwd={raw:?}"
            );
        }
        for bad_cwd in ["..", "../Windows", "/etc", r"C:\Windows", "C:", r"\\srv\s", "CON"] {
            assert_eq!(
                normalize_windows_workspace_cwd(bad_cwd, "modal_windows")
                    .unwrap_err()
                    .failure_code(),
                FailureCode::FileIoError,
                "expected rejection for {bad_cwd:?}"
            );
        }
        assert_eq!(
            normalize_posix_workdir(".", "modal").unwrap().as_deref(),
            Some("/workspace")
        );
        assert_eq!(
            normalize_posix_workdir("./sub/", "modal").unwrap().as_deref(),
            Some("/workspace/sub")
        );
        assert_eq!(
            normalize_posix_workdir("/tmp", "modal").unwrap().as_deref(),
            Some("/tmp")
        );
        assert_eq!(
            normalize_posix_workdir("../etc", "modal")
                .unwrap_err()
                .failure_code(),
            FailureCode::FileIoError
        );
        assert_eq!(
            rewrite_windows_workspace_arg("/workspace/a/b.ps1"),
            r"C:\workspace\a\b.ps1"
        );
        assert_eq!(
            rewrite_windows_workspace_arg("/workspace/my dir/file.txt"),
            r"C:\workspace\my dir\file.txt"
        );
        assert_eq!(
            rewrite_windows_workspace_arg("Get-Content '/workspace/a/b.txt'"),
            "Get-Content '/workspace/a/b.txt'"
        );
        assert_eq!(
            rewrite_windows_workspace_arg("print('/workspace/test.txt')"),
            "print('/workspace/test.txt')"
        );
        assert_eq!(
            rewrite_windows_workspace_arg(r#"{"path":"/workspace/test.txt"}"#),
            r#"{"path":"/workspace/test.txt"}"#
        );
        for non_rewritten in [
            "/c",
            "/workspace/../outside.txt",
            "/workspace/NUL",
            "/workspace/file:ads",
            r#"/workspace/bad"quote.txt"#,
        ] {
            assert_eq!(rewrite_windows_workspace_arg(non_rewritten), non_rewritten);
        }

        let argv = build_powershell_encoded_argv(PS_EXEC_BOOTSTRAP_SCRIPT);
        assert_eq!(argv[0], "powershell.exe");
        assert_eq!(argv[3], "-EncodedCommand");
        let decoded = decode_powershell_utf16le_b64(&argv[4]).expect("decode UTF-16LE PowerShell");
        assert_eq!(decoded, PS_EXEC_BOOTSTRAP_SCRIPT);
        assert!(decoded.contains("System.Diagnostics.ProcessStartInfo"));
        assert!(decoded.contains("CopyToAsync"));
        assert!(decoded.contains("HG_EXEC_STDIN_PATH"));
        assert!(decoded.contains("OpenRead"));
        assert!(decoded.contains("Remove-Item -LiteralPath $stdinPath"));
        assert!(decoded.contains("exit 127"));
        assert!(decoded.contains("exit 126"));
        assert!(decoded.contains("exit 125"));
        assert!(!decoded.contains("& $exe"));

        let write_argv = build_powershell_encoded_argv(PS_WRITE_FILE_SCRIPT);
        let decoded_write =
            decode_powershell_utf16le_b64(&write_argv[4]).expect("decode PS_WRITE_FILE_SCRIPT");
        assert_eq!(decoded_write, PS_WRITE_FILE_SCRIPT);
        assert!(decoded_write.contains("HG_IO_MODE"));
        assert!(decoded_write.contains("CreateFileW"));
        assert!(decoded_write.contains("GetFinalPathNameByHandleW"));
        assert!(decoded_write.contains("$fs.SetLength(0)"));
        assert!(decoded_write.contains("$fs.Dispose()"));
        assert!(!decoded_write.contains("FileMode]::Create"));
        assert!(write_argv[4].len() < 16_000);

        let read_argv = build_powershell_encoded_argv(PS_READ_FILE_SCRIPT);
        let decoded_read =
            decode_powershell_utf16le_b64(&read_argv[4]).expect("decode PS_READ_FILE_SCRIPT");
        assert_eq!(decoded_read, PS_READ_FILE_SCRIPT);
        assert!(decoded_read.contains("CreateFileW"));
        assert!(decoded_read.contains("GetFinalPathNameByHandleW"));
        assert!(read_argv[4].len() < 16_000);

        let del_argv = build_powershell_encoded_argv(PS_DELETE_FILE_SCRIPT);
        let decoded_del =
            decode_powershell_utf16le_b64(&del_argv[4]).expect("decode PS_DELETE_FILE_SCRIPT");
        assert_eq!(decoded_del, PS_DELETE_FILE_SCRIPT);
        assert!(decoded_del.contains("SetFileInformationByHandle"));
        assert!(decoded_del.contains("GetFinalPathNameByHandleW"));
        assert!(del_argv[4].len() < 16_000);

        let write_env_argv = build_powershell_encoded_argv(PS_WRITE_GUEST_ENV_SCRIPT);
        let decoded_write_env = decode_powershell_utf16le_b64(&write_env_argv[4])
            .expect("decode PS_WRITE_GUEST_ENV_SCRIPT");
        assert_eq!(decoded_write_env, PS_WRITE_GUEST_ENV_SCRIPT);
        assert!(decoded_write_env.contains("guest_env.json"));

        let read_env_argv = build_powershell_encoded_argv(PS_READ_GUEST_ENV_SCRIPT);
        let decoded_read_env = decode_powershell_utf16le_b64(&read_env_argv[4])
            .expect("decode PS_READ_GUEST_ENV_SCRIPT");
        assert_eq!(decoded_read_env, PS_READ_GUEST_ENV_SCRIPT);
        assert!(decoded_read_env.contains("1048576"));

        assert_eq!(WINDOWS_MAX_INLINE_PAYLOAD_BYTES, 16 * 1024);
        let max_b64 = BASE64_STANDARD.encode(vec![0xABu8; WINDOWS_MAX_INLINE_PAYLOAD_BYTES]);
        assert_eq!(max_b64.encode_utf16().count(), 21_848);
        assert!(max_b64.encode_utf16().count() < 32_767);
    }

    #[test]
    fn windows_command_line_to_argv_w_quoting_roundtrips_edge_cases_and_populates_exec_env() {
        assert_eq!(quote_windows_argv_token(""), "\"\"");
        assert_eq!(quote_windows_argv_token("plain-flag"), "plain-flag");
        assert_eq!(
            quote_windows_argv_token(r"C:\workspace\dir\"),
            r"C:\workspace\dir\"
        );
        assert_eq!(
            quote_windows_argv_token(r"C:\workspace\my dir\"),
            r#""C:\workspace\my dir\\""#
        );

        let corpus: Vec<Vec<String>> = vec![
            vec![],
            vec!["".to_string()],
            vec!["".to_string(), "".to_string(), "non-empty".to_string()],
            vec![
                "--json".to_string(),
                r#"{"key":"value","nested":"a\"b","empty":""}"#.to_string(),
                "".to_string(),
                "with spaces and\ttabs".to_string(),
                "line1\nline2\r\nline3\x0b\x0c".to_string(),
                r"C:\workspace\dir\".to_string(),
                r"C:\workspace\dir with space\".to_string(),
                r#"\\\"#.to_string(),
                r#"\"leading_and_trailing\""#.to_string(),
                r#""""#.to_string(),
                r#"a\\b\\\"c\\\\"#.to_string(),
            ],
        ];

        for args in corpus {
            let encoded = build_windows_command_line_args(&args);
            let decoded = parse_command_line_to_argv_w_for_test(&encoded);
            assert_eq!(decoded, args, "failed roundtrip for encoded={encoded}");
        }

        let mut merged_env = BTreeMap::from([
            ("HG_EXEC_STALE".to_string(), "must_be_removed".to_string()),
            ("EXISTING_KEY".to_string(), "keep".to_string()),
        ]);
        let guest_exec_env = BTreeMap::from([
            ("HG_EXEC_SMUGGLED".to_string(), "blocked".to_string()),
            ("CALLER_VAR".to_string(), "ok".to_string()),
        ]);
        let raw_argv = vec![
            "/workspace/bin/runner.exe".to_string(),
            "".to_string(),
            "/workspace/in/data.json".to_string(),
            r#"{"msg":"hello \"world\"","path":"/workspace/in/data.json"}"#.to_string(),
            r"C:\workspace\trailing space\".to_string(),
        ];
        let stdin_payload = b"binary\x00stdin\xffpayload";
        let mapped_cwd = populate_windows_exec_env(
            &mut merged_env,
            &guest_exec_env,
            &raw_argv,
            Some("/workspace/sub"),
            WindowsStdinSource::Inline(stdin_payload),
        );
        assert_eq!(mapped_cwd, r"C:\workspace\sub");
        assert_eq!(merged_env["HOURGLASS_WORKSPACE"], r"C:\workspace");
        assert_eq!(merged_env["HG_EXEC_CWD"], r"C:\workspace\sub");
        assert_eq!(merged_env["HG_EXEC_EXE"], r"C:\workspace\bin\runner.exe");
        assert_eq!(
            merged_env["HG_EXEC_STDIN_B64"],
            BASE64_STANDARD.encode(stdin_payload)
        );
        assert!(!merged_env.contains_key("HG_EXEC_STDIN_PATH"));
        assert!(!merged_env.contains_key("HG_EXEC_STALE"));
        assert!(!merged_env.contains_key("HG_EXEC_SMUGGLED"));
        assert!(!merged_env.contains_key("HG_EXEC_ARGC"));

        let parsed_tail = parse_command_line_to_argv_w_for_test(&merged_env["HG_EXEC_ARGS_LINE"]);
        assert_eq!(
            parsed_tail,
            vec![
                "".to_string(),
                r"C:\workspace\in\data.json".to_string(),
                r#"{"msg":"hello \"world\"","path":"/workspace/in/data.json"}"#.to_string(),
                r"C:\workspace\trailing space\".to_string(),
            ]
        );

        let staged_path = r"C:\workspace\.hourglass_stdin_test.tmp";
        populate_windows_exec_env(
            &mut merged_env,
            &guest_exec_env,
            &raw_argv,
            None,
            WindowsStdinSource::GuestFile(staged_path),
        );
        assert_eq!(merged_env["HG_EXEC_STDIN_PATH"], staged_path);
        assert!(!merged_env.contains_key("HG_EXEC_STDIN_B64"));

        // Mixed-case `hg_exec_*` / `hg_io_*` in create-time and exec-time env must be stripped
        // case-insensitively even when `WindowsStdinSource::None` is used.
        let raw_create_env = BTreeMap::from([
            (
                "hg_exec_stdin_path".to_string(),
                r"C:\Windows\win.ini".to_string(),
            ),
            (
                "Hg_Io_Path".to_string(),
                r"C:\Windows\system.ini".to_string(),
            ),
            ("App_Mode".to_string(), "create_val".to_string()),
        ]);
        let mut session_env = sanitize_windows_guest_env(&raw_create_env);
        assert!(!session_env
            .keys()
            .any(|k| is_reserved_windows_helper_env(k)));
        assert_eq!(session_env["App_Mode"], "create_val");

        // Simulate mixed-case helper injection directly in `merged_env` + `guest_exec_env` with `None` stdin.
        session_env.insert(
            "hg_exec_stdin_path".to_string(),
            r"C:\workspace\victim.txt".to_string(),
        );
        let mixed_exec_env = BTreeMap::from([
            (
                "hG_eXeC_sTdIn_B64".to_string(),
                BASE64_STANDARD.encode(b"smuggled"),
            ),
            ("HG_exec_batch_unsafe".to_string(), "0".to_string()),
            ("app_mode".to_string(), "exec_override".to_string()),
        ]);
        let batch_argv = vec![
            "/workspace/scripts/build.cmd".to_string(),
            "".to_string(),
            "arg with spaces & a | b < c > d ^ e (f) [g] {h} !bang! ; , = + ~ 'single'".to_string(),
            r"C:\workspace\plain_trailing_slash\".to_string(),
            r"C:\workspace\spaced trailing slash\".to_string(),
        ];
        populate_windows_exec_env(
            &mut session_env,
            &mixed_exec_env,
            &batch_argv,
            Some("/workspace"),
            WindowsStdinSource::None,
        );
        assert!(!session_env.contains_key("hg_exec_stdin_path"));
        assert!(!session_env.contains_key("HG_EXEC_STDIN_PATH"));
        assert!(!session_env.contains_key("hG_eXeC_sTdIn_B64"));
        assert!(!session_env.contains_key("HG_EXEC_STDIN_B64"));
        assert!(!session_env.contains_key("App_Mode"));
        assert_eq!(session_env["app_mode"], "exec_override");
        assert_eq!(
            session_env["HG_EXEC_EXE"],
            r"C:\workspace\scripts\build.cmd"
        );
        assert!(!session_env.contains_key("HG_EXEC_BATCH_UNSAFE"));

        // Emulate `cmd.exe`'s batch parameter splitter (`%N` and `%~N`): `"` toggles quote mode,
        // `\` is strictly literal, and unquoted batch delimiters (` `, `\t`, `,`, `;`, `=`, `\x0b`, `\x0c`)
        // separate positional parameters while `%~N` strips a single outer pair of quotes.
        let parse_cmd_batch_tilde_args = |line: &str| -> Vec<String> {
            let is_delim = |c: char| matches!(c, ' ' | '\t' | ',' | ';' | '=' | '\x0b' | '\x0c');
            let mut params = Vec::new();
            let mut chars = line.chars().peekable();
            while let Some(&ch) = chars.peek() {
                if is_delim(ch) {
                    chars.next();
                    continue;
                }
                let mut raw = String::new();
                let mut in_quotes = false;
                for c in chars.by_ref() {
                    if c == '"' {
                        in_quotes = !in_quotes;
                        raw.push(c);
                    } else if !in_quotes && is_delim(c) {
                        break;
                    } else {
                        raw.push(c);
                    }
                }
                assert!(
                    !in_quotes,
                    "batch command line left unclosed quote in token: {raw}"
                );
                let tilde = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
                    raw[1..raw.len() - 1].to_string()
                } else {
                    raw
                };
                params.push(tilde);
            }
            params
        };

        assert_eq!(
            quote_windows_batch_argv_token(r"C:\tmp\").as_deref(),
            Some(r"C:\tmp\")
        );
        assert_eq!(
            quote_windows_batch_argv_token(r"C:\dir with space\").as_deref(),
            Some(r#""C:\dir with space\""#)
        );
        assert!(quote_windows_batch_argv_token(r#"a\"b\"#).is_none());

        let batch_line = &session_env["HG_EXEC_BATCH_ARGS_LINE"];
        let expected_tilde_params: Vec<String> = batch_argv[1..]
            .iter()
            .map(|a| rewrite_windows_workspace_arg(a))
            .collect();
        assert_eq!(
            parse_cmd_batch_tilde_args(batch_line),
            expected_tilde_params
        );

        // Un-escapable batch characters (`%`, `"`, `\r`, `\n`, `\0`) mark `HG_EXEC_BATCH_UNSAFE=1`
        // (rejected with exit 126 for `.cmd`/`.bat`) while preserving `HG_EXEC_ARGS_LINE` verbatim
        // for native `.exe` targets.
        for unsafe_arg in [
            "%PATH%",
            "100%",
            r#"say "hi" & whoami"#,
            r#"{"quote":"inner \"val\"","trail":"C:\workspace\dir\"}"#,
            "line1\nline2",
            "line1\rline2",
        ] {
            assert!(quote_windows_batch_argv_token(unsafe_arg).is_none());
            let mut env_check = BTreeMap::new();
            populate_windows_exec_env(
                &mut env_check,
                &BTreeMap::new(),
                &[
                    "cmd.exe".to_string(),
                    "/c".to_string(),
                    unsafe_arg.to_string(),
                ],
                None,
                WindowsStdinSource::None,
            );
            assert_eq!(
                env_check.get("HG_EXEC_BATCH_UNSAFE").map(String::as_str),
                Some("1")
            );
            assert!(!env_check.contains_key("HG_EXEC_BATCH_ARGS_LINE"));
            assert_eq!(
                parse_command_line_to_argv_w_for_test(&env_check["HG_EXEC_ARGS_LINE"]),
                vec!["/c".to_string(), unsafe_arg.to_string()]
            );
        }

        // Verify PS_EXEC_BOOTSTRAP_SCRIPT dispatches `.cmd` / `.bat` through `cmd.exe /d /v:off /s /c`.
        let bootstrap_decoded = decode_powershell_utf16le_b64(
            &build_powershell_encoded_argv(PS_EXEC_BOOTSTRAP_SCRIPT)[4],
        )
        .unwrap();
        assert!(bootstrap_decoded.contains("HG_EXEC_BATCH_ARGS_LINE"));
        assert!(bootstrap_decoded.contains("HG_EXEC_BATCH_UNSAFE"));
        assert!(bootstrap_decoded.contains("/d /v:off /s /c"));
        assert!(bootstrap_decoded.contains("^(?i)HG_(EXEC|IO)_"));
        assert!(bootstrap_decoded.contains("New-Object System.Text.UTF8Encoding($false)"));
        assert!(bootstrap_decoded.contains("$proc.StandardInput.BaseStream.Close()"));

        // Verify PS_WRITE_FILE_SCRIPT guards empty `$b64` without PowerShell `@()` pipeline
        // unrolling to `$null`, and strongly types `[string[]]$parts` across all handle I/O scripts.
        let write_decoded =
            decode_powershell_utf16le_b64(&build_powershell_encoded_argv(PS_WRITE_FILE_SCRIPT)[4])
                .unwrap();
        assert!(!write_decoded.contains("[byte[]]@()"));
        assert!(write_decoded.contains("if (-not [string]::IsNullOrEmpty($b64))"));
        assert!(write_decoded.contains("if ($bytes.Length -gt 0)"));
        assert!(write_decoded.contains("if ((Get-Links $hl) -ne [uint32]1) { exit 2 }"));
        let read_decoded =
            decode_powershell_utf16le_b64(&build_powershell_encoded_argv(PS_READ_FILE_SCRIPT)[4])
                .unwrap();
        assert!(read_decoded.contains("if ((Get-Links $hl) -ne [uint32]1) { exit 2 }"));
        for io_script in [
            PS_WRITE_FILE_SCRIPT,
            PS_READ_FILE_SCRIPT,
            PS_DELETE_FILE_SCRIPT,
        ] {
            let decoded =
                decode_powershell_utf16le_b64(&build_powershell_encoded_argv(io_script)[4])
                    .unwrap();
            assert!(decoded.contains(r"[string[]]$parts = $full.Substring(13).Split([char]'\')"));
            assert!(
                decoded.contains("[System.AppDomain]::CurrentDomain.DefineDynamicAssembly"),
                "preamble must support Windows PowerShell 5.1 (.NET Framework) AppDomain.DefineDynamicAssembly"
            );
            assert!(
                decoded.contains("[System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly"),
                "preamble must retain PowerShell 7+ (.NET) AssemblyBuilder.DefineDynamicAssembly fallback"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_powershell_scripts_execute_live_empty_and_nonempty_roundtrip() {
        if std::env::var_os("HG_RUN_WINDOWS_PS_LIVE_TEST").is_none() {
            return;
        }
        let run_ps = |script: &str, env_pairs: &[(&str, &str)]| -> std::process::Output {
            let argv = build_powershell_encoded_argv(script);
            let mut cmd = std::process::Command::new(&argv[0]);
            cmd.args(&argv[1..]);
            cmd.current_dir(std::env::temp_dir());
            for (k, v) in env_pairs {
                cmd.env(k, v);
            }
            cmd.output().expect("spawn powershell.exe")
        };

        // 0. Before any file I/O touches C:\workspace, verify PS_EXEC_BOOTSTRAP_SCRIPT launched
        //    outside C:\workspace creates C:\workspace, scrubs HG_EXEC_* env vars, and pipes stdin.
        let mut boot_env = BTreeMap::new();
        let mapped_cwd = populate_windows_exec_env(
            &mut boot_env,
            &BTreeMap::from([("USER_VISIBLE_KEY".to_string(), "ok-val".to_string())]),
            &[
                "powershell.exe".to_string(),
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                "$inText = [Console]::In.ReadToEnd(); $leaked = @(Get-ChildItem Env: | Where-Object { $_.Name -match '^(?i)HG_(EXEC|IO)_' }).Count; [Console]::Write(\"$((Get-Location).Path)|$env:USER_VISIBLE_KEY|$leaked|$inText\")".to_string(),
            ],
            None,
            WindowsStdinSource::Inline(b"live-stdin"),
        );
        assert_eq!(mapped_cwd, r"C:\workspace");
        let boot_pairs: Vec<(&str, &str)> = boot_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let boot_out = run_ps(PS_EXEC_BOOTSTRAP_SCRIPT, &boot_pairs);
        assert!(
            boot_out.status.success(),
            "PS_EXEC_BOOTSTRAP_SCRIPT failed: stderr={}",
            String::from_utf8_lossy(&boot_out.stderr)
        );
        let boot_stdout = String::from_utf8_lossy(&boot_out.stdout);
        let boot_parts: Vec<&str> = boot_stdout.split('|').collect();
        assert_eq!(
            boot_parts.len(),
            4,
            "unexpected bootstrap output: {boot_stdout}"
        );
        assert!(boot_parts[0].eq_ignore_ascii_case(r"C:\workspace"));
        assert_eq!(&boot_parts[1..], &["ok-val", "0", "live-stdin"]);

        // Verify empty stdin (`WindowsStdinSource::None`) and arbitrary binary stdin (`[0x00, 0xff, 0xfe, b'Z']`)
        // never receive a leading UTF-8 BOM (`0xEF 0xBB 0xBF`) from `[Console]::InputEncoding`.
        let mut empty_in_env = BTreeMap::new();
        populate_windows_exec_env(
            &mut empty_in_env,
            &BTreeMap::new(),
            &[
                "powershell.exe".to_string(),
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                "$ms = New-Object System.IO.MemoryStream; [Console]::OpenStandardInput().CopyTo($ms); [Console]::Write($ms.Length)".to_string(),
            ],
            None,
            WindowsStdinSource::None,
        );
        let empty_in_pairs: Vec<(&str, &str)> = empty_in_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let empty_in_out = run_ps(PS_EXEC_BOOTSTRAP_SCRIPT, &empty_in_pairs);
        assert!(empty_in_out.status.success());
        assert_eq!(String::from_utf8_lossy(&empty_in_out.stdout), "0");

        let raw_bin_stdin = [0x00u8, 0xff, 0xfe, b'Z'];
        let mut bin_in_env = BTreeMap::new();
        populate_windows_exec_env(
            &mut bin_in_env,
            &BTreeMap::new(),
            &[
                "powershell.exe".to_string(),
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                "$ms = New-Object System.IO.MemoryStream; [Console]::OpenStandardInput().CopyTo($ms); [Console]::Write([Convert]::ToBase64String($ms.ToArray()))".to_string(),
            ],
            None,
            WindowsStdinSource::Inline(&raw_bin_stdin),
        );
        let bin_in_pairs: Vec<(&str, &str)> = bin_in_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let bin_in_out = run_ps(PS_EXEC_BOOTSTRAP_SCRIPT, &bin_in_pairs);
        assert!(bin_in_out.status.success());
        assert_eq!(
            BASE64_STANDARD
                .decode(bin_in_out.stdout.as_slice())
                .unwrap(),
            raw_bin_stdin
        );

        let sub = format!("hg_live_ps_{}", std::process::id());
        let guest_empty = format!(r"C:\workspace\{sub}\empty.txt");
        let guest_root_empty = format!(r"C:\workspace\hg_root_empty_{}.txt", std::process::id());

        // 1. Create empty files both at workspace root and nested subdirectory (`HG_IO_B64 = ""`).
        for target in [&guest_root_empty, &guest_empty] {
            let out = run_ps(
                PS_WRITE_FILE_SCRIPT,
                &[
                    ("HG_IO_PATH", target.as_str()),
                    ("HG_IO_B64", ""),
                    ("HG_IO_MODE", "truncate"),
                ],
            );
            assert!(
                out.status.success(),
                "empty write failed for {target}: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let read_out = run_ps(PS_READ_FILE_SCRIPT, &[("HG_IO_PATH", target.as_str())]);
            assert!(read_out.status.success());
            assert_eq!(
                BASE64_STANDARD.decode(read_out.stdout.as_slice()).unwrap(),
                b""
            );
        }

        // 2. Write nonempty + append chunk, then replace nonempty file with empty contents (`b""`).
        let w1 = run_ps(
            PS_WRITE_FILE_SCRIPT,
            &[
                ("HG_IO_PATH", guest_empty.as_str()),
                ("HG_IO_B64", &BASE64_STANDARD.encode(b"hello")),
                ("HG_IO_MODE", "truncate"),
            ],
        );
        assert!(w1.status.success());
        let w2 = run_ps(
            PS_WRITE_FILE_SCRIPT,
            &[
                ("HG_IO_PATH", guest_empty.as_str()),
                ("HG_IO_B64", &BASE64_STANDARD.encode(b"-world")),
                ("HG_IO_MODE", "append"),
            ],
        );
        assert!(w2.status.success());
        let read_nonempty = run_ps(PS_READ_FILE_SCRIPT, &[("HG_IO_PATH", guest_empty.as_str())]);
        assert_eq!(
            BASE64_STANDARD
                .decode(read_nonempty.stdout.as_slice())
                .unwrap(),
            b"hello-world"
        );

        let overwrite_empty = run_ps(
            PS_WRITE_FILE_SCRIPT,
            &[
                ("HG_IO_PATH", guest_empty.as_str()),
                ("HG_IO_B64", ""),
                ("HG_IO_MODE", "truncate"),
            ],
        );
        assert!(
            overwrite_empty.status.success(),
            "nonempty->empty overwrite failed: stderr={}",
            String::from_utf8_lossy(&overwrite_empty.stderr)
        );
        let read_truncated = run_ps(PS_READ_FILE_SCRIPT, &[("HG_IO_PATH", guest_empty.as_str())]);
        assert!(read_truncated.status.success());
        assert_eq!(
            BASE64_STANDARD
                .decode(read_truncated.stdout.as_slice())
                .unwrap(),
            b""
        );

        // 3. Invoke a real `.cmd` script through `PS_EXEC_BOOTSTRAP_SCRIPT` (`cmd.exe /d /v:off /s /c`)
        //    verifying exact original argument preservation (trailing backslashes, spaces, and batch
        //    metacharacters) AND explicit rejection (`exit 126`) when an embedded `"` is passed.
        let guest_cmd = format!(r"C:\workspace\{sub}\capture_args.cmd");
        let cmd_source = "@echo off\r\n\
setlocal DisableDelayedExpansion\r\n\
set \"a1=%~1\"\r\n\
set \"a2=%~2\"\r\n\
set \"a3=%~3\"\r\n\
set \"a4=%~4\"\r\n\
setlocal EnableDelayedExpansion\r\n\
echo(!a1!^|!a2!^|!a3!^|!a4!\r\n";
        let write_cmd = run_ps(
            PS_WRITE_FILE_SCRIPT,
            &[
                ("HG_IO_PATH", guest_cmd.as_str()),
                ("HG_IO_B64", &BASE64_STANDARD.encode(cmd_source.as_bytes())),
                ("HG_IO_MODE", "truncate"),
            ],
        );
        assert!(
            write_cmd.status.success(),
            "failed writing capture_args.cmd: stderr={}",
            String::from_utf8_lossy(&write_cmd.stderr)
        );
        let cmd_inputs = [
            r"C:\tmp\",
            r"C:\dir with space\",
            "say 'hi' & a ^ b (c) !bang! ; , =",
            r"a\b\c\",
        ];
        let mut cmd_exec_env = BTreeMap::new();
        populate_windows_exec_env(
            &mut cmd_exec_env,
            &BTreeMap::new(),
            &[
                guest_cmd.clone(),
                cmd_inputs[0].to_string(),
                cmd_inputs[1].to_string(),
                cmd_inputs[2].to_string(),
                cmd_inputs[3].to_string(),
            ],
            None,
            WindowsStdinSource::None,
        );
        assert!(!cmd_exec_env.contains_key("HG_EXEC_BATCH_UNSAFE"));
        let cmd_pairs: Vec<(&str, &str)> = cmd_exec_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let cmd_out = run_ps(PS_EXEC_BOOTSTRAP_SCRIPT, &cmd_pairs);
        assert!(
            cmd_out.status.success(),
            "capture_args.cmd failed: stderr={}",
            String::from_utf8_lossy(&cmd_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&cmd_out.stdout).trim_end_matches(['\r', '\n']),
            cmd_inputs.join("|")
        );

        // 3b. End-to-end live Windows roundtrip where both the `.cmd` executable and target file path
        //     use `/workspace/...` names containing `'`, `;`, `&`, and `` ` ``.
        let special_script_posix = format!("/workspace/{sub}/run'it;1&2`ok.cmd");
        let special_data_posix = format!("/workspace/{sub}/O'Brien;v1&2`data.txt");
        let (_, special_script_win) =
            normalize_windows_workspace_path(&special_script_posix, "daytona_windows").unwrap();
        let (_, special_data_win) =
            normalize_windows_workspace_path(&special_data_posix, "daytona_windows").unwrap();
        let w_special_data = run_ps(
            PS_WRITE_FILE_SCRIPT,
            &[
                ("HG_IO_PATH", special_data_win.as_str()),
                ("HG_IO_B64", &BASE64_STANDARD.encode(b"obrien-live-ok")),
                ("HG_IO_MODE", "truncate"),
            ],
        );
        assert!(w_special_data.status.success());
        let w_special_script = run_ps(
            PS_WRITE_FILE_SCRIPT,
            &[
                ("HG_IO_PATH", special_script_win.as_str()),
                (
                    "HG_IO_B64",
                    &BASE64_STANDARD.encode(b"@echo off\r\ntype \"%~1\"\r\n"),
                ),
                ("HG_IO_MODE", "truncate"),
            ],
        );
        assert!(w_special_script.status.success());
        let mut special_live_env = BTreeMap::new();
        populate_windows_exec_env(
            &mut special_live_env,
            &BTreeMap::new(),
            &[special_script_posix, special_data_posix],
            None,
            WindowsStdinSource::None,
        );
        let special_live_pairs: Vec<(&str, &str)> = special_live_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let special_live_out = run_ps(PS_EXEC_BOOTSTRAP_SCRIPT, &special_live_pairs);
        assert!(
            special_live_out.status.success(),
            "special-char .cmd exec failed: stderr={}",
            String::from_utf8_lossy(&special_live_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&special_live_out.stdout).trim_end_matches(['\r', '\n']),
            "obrien-live-ok"
        );

        // Embedded `"` in `.cmd` arguments must be rejected explicitly (exit 126) rather than rewritten.
        let mut unsafe_quote_env = BTreeMap::new();
        populate_windows_exec_env(
            &mut unsafe_quote_env,
            &BTreeMap::new(),
            &[guest_cmd.clone(), r#"say "hi" & whoami"#.to_string()],
            None,
            WindowsStdinSource::None,
        );
        assert_eq!(
            unsafe_quote_env
                .get("HG_EXEC_BATCH_UNSAFE")
                .map(String::as_str),
            Some("1")
        );
        let unsafe_pairs: Vec<(&str, &str)> = unsafe_quote_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let unsafe_out = run_ps(PS_EXEC_BOOTSTRAP_SCRIPT, &unsafe_pairs);
        assert_eq!(
            unsafe_out.status.code(),
            Some(126),
            "embedded quote in .cmd argv must exit 126: stdout={}, stderr={}",
            String::from_utf8_lossy(&unsafe_out.stdout),
            String::from_utf8_lossy(&unsafe_out.stderr)
        );

        // 4. Reject NTFS hard links inside C:\workspace pointing to an external file on C:\
        //    before SetLength(0)/Write or Read, leaving the external file untouched.
        let ext_dir = format!(r"C:\hg_ext_hardlink_{}", std::process::id());
        std::fs::create_dir_all(&ext_dir).expect("create external C: test dir");
        let ext_target = format!(r"{ext_dir}\external_secret.txt");
        std::fs::write(&ext_target, b"external-untouched").expect("seed external target");
        let ws_hardlink = format!(r"C:\workspace\{sub}\alias_hardlink.txt");
        std::fs::hard_link(&ext_target, &ws_hardlink).expect("create NTFS hard link");

        for mode in ["truncate", "append"] {
            let hl_write = run_ps(
                PS_WRITE_FILE_SCRIPT,
                &[
                    ("HG_IO_PATH", ws_hardlink.as_str()),
                    ("HG_IO_B64", &BASE64_STANDARD.encode(b"overwrite-attempt")),
                    ("HG_IO_MODE", mode),
                ],
            );
            assert_eq!(
                hl_write.status.code(),
                Some(2),
                "hard-link {mode} write must exit 2"
            );
            assert_eq!(
                std::fs::read(&ext_target).expect("read external target"),
                b"external-untouched",
                "external hard-link target must remain unchanged after rejected {mode} write"
            );
        }
        let hl_read = run_ps(PS_READ_FILE_SCRIPT, &[("HG_IO_PATH", ws_hardlink.as_str())]);
        assert_eq!(hl_read.status.code(), Some(2), "hard-link read must exit 2");
        assert!(hl_read.stdout.is_empty());
        let _ = std::fs::remove_file(&ws_hardlink);
        let _ = std::fs::remove_dir_all(&ext_dir);

        // 5. Delete files and verify subsequent read exits 44.
        for target in [
            &guest_root_empty,
            &guest_empty,
            &guest_cmd,
            &special_script_win,
            &special_data_win,
        ] {
            let del = run_ps(PS_DELETE_FILE_SCRIPT, &[("HG_IO_PATH", target.as_str())]);
            assert!(del.status.success());
            let missing = run_ps(PS_READ_FILE_SCRIPT, &[("HG_IO_PATH", target.as_str())]);
            assert_eq!(missing.status.code(), Some(44));
        }

        // 6. If PowerShell 7+ (`pwsh.exe` on .NET) is also installed on the host, verify the
        //    `AssemblyBuilder::DefineDynamicAssembly` branch executes identically alongside PS 5.1.
        if std::process::Command::new("pwsh.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", "exit 0"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            let run_pwsh = |script: &str, env_pairs: &[(&str, &str)]| -> std::process::Output {
                let argv = build_powershell_encoded_argv(script);
                let mut cmd = std::process::Command::new("pwsh.exe");
                cmd.args(&argv[1..]);
                cmd.current_dir(std::env::temp_dir());
                for (k, v) in env_pairs {
                    cmd.env(k, v);
                }
                cmd.output().expect("spawn pwsh.exe")
            };
            let pwsh_target = format!(r"C:\workspace\{sub}\pwsh7_check.txt");
            let pwsh_write = run_pwsh(
                PS_WRITE_FILE_SCRIPT,
                &[
                    ("HG_IO_PATH", pwsh_target.as_str()),
                    ("HG_IO_B64", &BASE64_STANDARD.encode(b"pwsh7-ok")),
                    ("HG_IO_MODE", "truncate"),
                ],
            );
            assert!(
                pwsh_write.status.success(),
                "pwsh.exe write failed: stderr={}",
                String::from_utf8_lossy(&pwsh_write.stderr)
            );
            let pwsh_read = run_pwsh(PS_READ_FILE_SCRIPT, &[("HG_IO_PATH", pwsh_target.as_str())]);
            assert!(pwsh_read.status.success());
            assert_eq!(
                BASE64_STANDARD.decode(pwsh_read.stdout.as_slice()).unwrap(),
                b"pwsh7-ok"
            );
            let pwsh_del = run_pwsh(
                PS_DELETE_FILE_SCRIPT,
                &[("HG_IO_PATH", pwsh_target.as_str())],
            );
            assert!(pwsh_del.status.success());
        }

        let _ = std::fs::remove_dir_all(format!(r"C:\workspace\{sub}"));
    }

    #[test]
    fn gpu_runtime_cursor_does_not_reopen_stopped_allocation_or_accept_stale_generation() {
        use std::time::Duration;

        let t0 = Instant::now();
        let mut cursor = GpuRuntimeCursor::from_provisioned(SandboxState::Running, 0, t0);
        let gen0 = cursor.generation();
        assert_eq!(gen0, 0);

        // Sandbox stops at t = 10s; status closes the cursor at 10s (10,000,000 us).
        let t10 = t0 + Duration::from_secs(10);
        let stop_delta_us =
            cursor.settle_status_us(Some(gen0), SandboxState::Stopped, Some(10_000), t10);
        assert_eq!(stop_delta_us, 10_000_000);
        assert!(!cursor.snapshot().active);
        let gen1 = cursor.generation();
        assert_eq!(gen1, 1);

        // An already-in-flight operation OR delayed `Running` status from gen0 completing late at
        // t = 11s must NOT reopen the stopped allocation or wipe `settled_runtime_us`.
        let t11 = t0 + Duration::from_secs(11);
        assert_eq!(cursor.settle_operation_us(Some(gen0), 3_000, false, t11), 0);
        assert_eq!(cursor.settle_operation_us(None, 3_000, false, t11), 0);
        assert_eq!(
            cursor.settle_status_us(Some(gen0), SandboxState::Running, None, t11),
            0
        );
        assert_eq!(
            cursor.settle_status_us(None, SandboxState::Running, None, t11),
            0
        );
        assert!(!cursor.snapshot().active);
        assert_eq!(cursor.generation(), gen1);

        // Subsequent terminal status at t = 20s and teardown at t = 25s must emit 0 (total = 10s,
        // never 19s).
        let t20 = t0 + Duration::from_secs(20);
        assert_eq!(
            cursor.settle_status_us(Some(gen1), SandboxState::Stopped, Some(10_000), t20),
            0
        );

        // Even if a fresh post-stop observation (`Some(gen1)`) confirms a real upstream resume at
        // t = 20s, `settled_runtime_us` (10s) is preserved, the stopped gap [10s, 20s] bills 0,
        // and stale gen0/gen1 settlements are rejected.
        assert_eq!(
            cursor.settle_status_us(Some(gen1), SandboxState::Running, None, t20),
            0
        );
        let gen2 = cursor.generation();
        assert_eq!(gen2, 2);
        assert_eq!(
            cursor.settle_status_us(
                Some(gen1),
                SandboxState::Stopped,
                Some(10_000),
                t20 + Duration::from_millis(500)
            ),
            0
        );
        assert!(cursor.snapshot().active);
        assert_eq!(
            cursor.settle_operation_us(Some(gen0), 5_000, false, t20 + Duration::from_secs(1)),
            0
        );
        let t23 = t0 + Duration::from_secs(23);
        assert_eq!(
            cursor.settle_operation_us(Some(gen2), 1_000, false, t23),
            3_000_000
        );
        assert_eq!(
            cursor.settle_teardown_us(100, Some(13_000), t0 + Duration::from_secs(25)),
            0
        );
    }
}
