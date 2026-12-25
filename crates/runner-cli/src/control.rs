// SPDX-License-Identifier: MIT OR Apache-2.0

//! Headless VM control plane (`wait-ready`, `ssh`, `exec`, and `logs`).
//!
//! Uses `virtio-net` loopback (`127.0.0.1:<ssh_port>`) SSH as the primary
//! command execution transport and treats `vhost-vsock-pci` as a strictly
//! optional diagnostic probe (`--probe-vsock`):
//! - [`wait_ready`] monitors `<instance_dir>/console.log` for macOS kernel
//!   panics (`panic(cpu` / `Debugger called:`) while polling loopback TCP SSH
//!   banner readiness (`SSH-2.0-`), failing fast on panic without waiting for
//!   the full timeout.
//! - [`exec_command`] and [`run_ssh_session`] invoke OpenSSH strictly against
//!   `127.0.0.1:<ssh_port>` with non-interactive, host-key-ephemeral options
//!   (`BatchMode=yes`, `StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null`,
//!   `ConnectTimeout`, `LogLevel=ERROR`) and propagate remote exit codes verbatim.
//! - [`read_logs`] and [`follow_logs`] inspect `<instance_dir>/console.log`
//!   with `--tail`, `--follow`, and structured `--json` panic-annotated output.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::import::validate_image_name;
use crate::lifecycle::{InstanceState, is_pid_alive};
use crate::provision::DEFAULT_PROVISION_USERNAME;
use crate::qemu::LOOPBACK_IPV4;

/// Default OpenSSH client executable resolved via `PATH`.
pub const DEFAULT_SSH_BIN: &str = "ssh";

/// Default OpenSSH `scp` executable resolved via `PATH`.
pub const DEFAULT_SCP_BIN: &str = "scp";

/// Default guest SSH username matching single-user provisioning.
pub const DEFAULT_SSH_USER: &str = DEFAULT_PROVISION_USERNAME;

/// Default `wait-ready` timeout in seconds.
pub const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 120;

/// Default per-probe TCP connect + SSH banner read timeout in seconds.
pub const DEFAULT_WAIT_PROBE_TIMEOUT_SECS: u64 = 15;

/// Default `wait-ready` poll interval in milliseconds.
pub const DEFAULT_WAIT_POLL_MS: u64 = 250;

/// Default OpenSSH `ConnectTimeout` in seconds.
pub const DEFAULT_SSH_CONNECT_TIMEOUT_SECS: u64 = 10;

/// Kernel panic signatures scanned in `<instance_dir>/console.log`.
pub const KERNEL_PANIC_MARKERS: &[&str] = &["panic(cpu", "Debugger called:"];

/// Maximum excerpt length captured from `console.log` on panic detection.
const MAX_PANIC_EXCERPT_CHARS: usize = 512;

/// Structured errors returned by control plane operations.
#[derive(Debug)]
pub enum ControlError {
    /// Invalid CLI or request parameter.
    InvalidArgument(String),
    /// Unsafe or malformed VM instance name.
    InvalidVmName(String),
    /// Target VM instance directory or `instance.json` does not exist.
    InstanceNotFound {
        /// Requested VM instance name.
        name: String,
        /// Expected instance path.
        path: PathBuf,
    },
    /// `instance.json` is malformed or missing required fields.
    InvalidInstanceMetadata {
        /// VM instance name.
        name: String,
        /// Validation failure description.
        reason: String,
    },
    /// Refusing to connect over a non-loopback SSH host address.
    NonLoopbackSshHost {
        /// VM instance name.
        name: String,
        /// Invalid host address found in metadata.
        host: String,
    },
    /// Guest macOS kernel panic detected in `console.log`.
    GuestKernelPanic {
        /// VM instance name.
        vm: String,
        /// Matched panic marker (`panic(cpu` or `Debugger called:`).
        marker: String,
        /// Short excerpt surrounding the panic marker.
        excerpt: String,
        /// Path to the `console.log` file where the panic was observed.
        console_log: PathBuf,
    },
    /// Readiness timeout expired before SSH banner became reachable.
    ReadinessTimeout {
        /// VM instance name.
        vm: String,
        /// Loopback SSH host.
        ssh_host: String,
        /// Forwarded SSH TCP port.
        ssh_port: u16,
        /// Elapsed timeout duration.
        timeout: Duration,
    },
    /// Failed to spawn or wait on the `ssh` binary.
    SshSpawnFailed {
        /// Configured `ssh` binary path.
        bin: PathBuf,
        /// Underlying failure detail.
        detail: String,
    },
    /// Filesystem or network I/O error.
    Io {
        /// Operation description.
        context: String,
        /// Underlying I/O error.
        source: io::Error,
    },
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidVmName(name) => write!(
                f,
                "invalid VM name '{name}' (must be 1..=64 chars of [A-Za-z0-9._-], starting with alphanumeric, with no path separators or '..')"
            ),
            Self::InstanceNotFound { name, path } => {
                write!(f, "VM instance '{name}' not found at '{}'", path.display())
            }
            Self::InvalidInstanceMetadata { name, reason } => {
                write!(f, "invalid instance metadata for VM '{name}': {reason}")
            }
            Self::NonLoopbackSshHost { name, host } => write!(
                f,
                "refusing non-loopback SSH host '{host}' for VM '{name}' (only '{LOOPBACK_IPV4}' is permitted)"
            ),
            Self::GuestKernelPanic {
                vm,
                marker,
                excerpt,
                console_log,
            } => write!(
                f,
                "guest kernel panic detected for VM '{vm}' (marker '{marker}' in '{}'): {excerpt}",
                console_log.display()
            ),
            Self::ReadinessTimeout {
                vm,
                ssh_host,
                ssh_port,
                timeout,
            } => write!(
                f,
                "timed out after {}ms waiting for VM '{vm}' SSH readiness on {ssh_host}:{ssh_port}",
                timeout.as_millis()
            ),
            Self::SshSpawnFailed { bin, detail } => {
                write!(f, "failed to invoke ssh '{}': {detail}", bin.display())
            }
            Self::Io { context, source } => write!(f, "I/O error during {context}: {source}"),
        }
    }
}

impl std::error::Error for ControlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Parsed instance metadata required by the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceMetadata {
    /// Safe VM instance name.
    pub name: String,
    /// Instance directory (`<state_dir>/instances/<vm>/`).
    pub instance_dir: PathBuf,
    /// Loopback SSH host (`127.0.0.1`).
    pub ssh_host: String,
    /// Loopback forwarded SSH TCP port.
    pub ssh_port: u16,
    /// Path to `<instance_dir>/console.log`.
    pub console_log: PathBuf,
    /// Recorded QEMU process ID, if present.
    pub pid: Option<u32>,
    /// Whether `vhost-vsock-pci` was enabled when the instance was launched.
    pub probe_vsock: bool,
    /// Last recorded lifecycle state in `instance.json`.
    pub state: InstanceState,
}

/// Loads and validates `<state_dir>/instances/<vm>/instance.json`.
///
/// # Errors
/// Returns [`ControlError::InvalidVmName`], [`ControlError::InstanceNotFound`],
/// [`ControlError::InvalidInstanceMetadata`], [`ControlError::NonLoopbackSshHost`],
/// or [`ControlError::Io`].
pub fn load_instance_metadata(
    state_dir: &Path,
    vm: &str,
) -> Result<InstanceMetadata, ControlError> {
    let vm_name =
        validate_image_name(vm).map_err(|_| ControlError::InvalidVmName(vm.to_string()))?;
    let instance_dir = state_dir.join("instances").join(&vm_name);
    let json_path = instance_dir.join("instance.json");
    if !json_path.is_file() {
        return Err(ControlError::InstanceNotFound {
            name: vm_name,
            path: json_path,
        });
    }

    let raw = fs::read_to_string(&json_path).map_err(|source| ControlError::Io {
        context: format!("read '{}'", json_path.display()),
        source,
    })?;

    let ssh_host =
        extract_json_string(&raw, "ssh_host").unwrap_or_else(|| LOOPBACK_IPV4.to_string());
    if ssh_host != LOOPBACK_IPV4 {
        return Err(ControlError::NonLoopbackSshHost {
            name: vm_name,
            host: ssh_host,
        });
    }

    let ssh_port = extract_json_u64(&raw, "ssh_port")
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&port| port != 0)
        .ok_or_else(|| ControlError::InvalidInstanceMetadata {
            name: vm_name.clone(),
            reason: "missing or zero 'ssh_port' field in instance.json".to_string(),
        })?;

    let console_log = extract_json_string(&raw, "console_log")
        .map_or_else(|| instance_dir.join("console.log"), PathBuf::from);
    let pid = extract_json_u64(&raw, "pid").and_then(|v| u32::try_from(v).ok());
    let probe_vsock = extract_json_bool(&raw, "probe_vsock").unwrap_or(false);
    let state = extract_json_string(&raw, "state")
        .and_then(|s| InstanceState::parse(&s))
        .unwrap_or(InstanceState::Booting);

    Ok(InstanceMetadata {
        name: vm_name,
        instance_dir,
        ssh_host,
        ssh_port,
        console_log,
        pid,
        probe_vsock,
        state,
    })
}

/// Scans `console.log` text for known macOS kernel panic markers.
///
/// Returns `Some((marker, excerpt))` on the first matching line.
#[must_use]
pub fn detect_kernel_panic(log_content: &str) -> Option<(String, String)> {
    let lines: Vec<&str> = log_content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        for &marker in KERNEL_PANIC_MARKERS {
            if line.contains(marker) {
                let end = (idx + 4).min(lines.len());
                let raw_excerpt = lines[idx..end].join(" | ");
                let trimmed = raw_excerpt.trim();
                let excerpt = if trimmed.chars().count() > MAX_PANIC_EXCERPT_CHARS {
                    let mut shortened: String =
                        trimmed.chars().take(MAX_PANIC_EXCERPT_CHARS).collect();
                    shortened.push_str("...");
                    shortened
                } else {
                    trimmed.to_string()
                };
                return Some((marker.to_string(), excerpt));
            }
        }
    }
    None
}

/// Request parameters for `arm-mac-kvm wait-ready`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitReadyRequest {
    /// Target VM instance name.
    pub vm: String,
    /// Root state directory containing `instances/`.
    pub state_dir: PathBuf,
    /// Maximum time to wait for SSH banner readiness.
    pub timeout: Duration,
    /// Per-probe timeout for TCP connect + `SSH-2.0-` banner read.
    pub probe_timeout: Duration,
    /// Polling interval between console panic checks and TCP probes.
    pub poll_interval: Duration,
}

impl WaitReadyRequest {
    /// Creates a `WaitReadyRequest` with standard timeout, probe timeout, and poll interval defaults.
    #[must_use]
    pub fn new(vm: impl Into<String>, state_dir: PathBuf) -> Self {
        Self {
            vm: vm.into(),
            state_dir,
            timeout: Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS),
            probe_timeout: Duration::from_secs(DEFAULT_WAIT_PROBE_TIMEOUT_SECS),
            poll_interval: Duration::from_millis(DEFAULT_WAIT_POLL_MS),
        }
    }
}

/// Readiness report returned when [`wait_ready`] observes a valid SSH banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyReport {
    /// VM instance name.
    pub vm: String,
    /// Loopback SSH host (`127.0.0.1`).
    pub ssh_host: String,
    /// Loopback forwarded SSH port.
    pub ssh_port: u16,
    /// Elapsed milliseconds until SSH readiness succeeded.
    pub elapsed_ms: u128,
    /// Observed SSH server banner (e.g. `SSH-2.0-OpenSSH_9.9`).
    pub banner: String,
}

/// Waits for a VM instance's loopback SSH endpoint to serve an `SSH-2.0-` banner
/// while continuously monitoring `console.log` for guest kernel panics.
///
/// Immediately aborts with [`ControlError::GuestKernelPanic`] if `panic(cpu` or
/// `Debugger called:` appears in `console.log`, updating `instance.json` state
/// to `failed`. On success, updates `instance.json` state to `ready`.
///
/// # Errors
/// Returns [`ControlError::GuestKernelPanic`], [`ControlError::ReadinessTimeout`],
/// or metadata/validation errors.
pub fn wait_ready(req: &WaitReadyRequest) -> Result<ReadyReport, ControlError> {
    if req.timeout.is_zero() {
        return Err(ControlError::InvalidArgument(
            "wait-ready --timeout must be greater than 0".to_string(),
        ));
    }
    if req.probe_timeout < Duration::from_secs(1) {
        return Err(ControlError::InvalidArgument(
            "wait-ready --probe-timeout must be >= 1 second".to_string(),
        ));
    }
    if req.poll_interval.is_zero() {
        return Err(ControlError::InvalidArgument(
            "wait-ready --poll-ms must be greater than 0".to_string(),
        ));
    }

    let meta = load_instance_metadata(&req.state_dir, &req.vm)?;
    let start = Instant::now();
    let deadline = start + req.timeout;
    let addr: SocketAddr = format!("{}:{}", meta.ssh_host, meta.ssh_port)
        .parse()
        .map_err(|_| ControlError::InvalidInstanceMetadata {
            name: meta.name.clone(),
            reason: format!(
                "invalid socket address '{}:{}'",
                meta.ssh_host, meta.ssh_port
            ),
        })?;

    loop {
        // 1. Check console.log for guest kernel panics first so we fast-fail immediately.
        if let Ok(console_text) = fs::read_to_string(&meta.console_log)
            && let Some((marker, excerpt)) = detect_kernel_panic(&console_text)
        {
            let _ = update_instance_state(&meta.instance_dir, InstanceState::Failed);
            return Err(ControlError::GuestKernelPanic {
                vm: meta.name,
                marker,
                excerpt,
                console_log: meta.console_log,
            });
        }

        // 2. Probe loopback TCP port and verify an SSH banner (`SSH-2.0-...`).
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if !remaining.is_zero() {
            let probe_timeout = remaining.min(req.probe_timeout);
            if let Some(banner) = probe_ssh_banner(addr, probe_timeout) {
                let _ = update_instance_state(&meta.instance_dir, InstanceState::Ready);
                return Ok(ReadyReport {
                    vm: meta.name,
                    ssh_host: meta.ssh_host,
                    ssh_port: meta.ssh_port,
                    elapsed_ms: start.elapsed().as_millis(),
                    banner,
                });
            }
        }

        // 3. Re-check console.log after the probe in case a panic landed during connect/read.
        if let Ok(console_text) = fs::read_to_string(&meta.console_log)
            && let Some((marker, excerpt)) = detect_kernel_panic(&console_text)
        {
            let _ = update_instance_state(&meta.instance_dir, InstanceState::Failed);
            return Err(ControlError::GuestKernelPanic {
                vm: meta.name,
                marker,
                excerpt,
                console_log: meta.console_log,
            });
        }

        let after_probe = Instant::now();
        if after_probe >= deadline {
            return Err(ControlError::ReadinessTimeout {
                vm: meta.name,
                ssh_host: meta.ssh_host,
                ssh_port: meta.ssh_port,
                timeout: req.timeout,
            });
        }

        let sleep_for = req
            .poll_interval
            .min(deadline.saturating_duration_since(after_probe));
        thread::sleep(sleep_for);
    }
}

fn probe_ssh_banner(addr: SocketAddr, timeout: Duration) -> Option<String> {
    let probe_deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;

    let mut buf = [0u8; 256];
    let mut collected = Vec::with_capacity(64);

    while collected.len() < 256 {
        let remaining = probe_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                collected.extend_from_slice(&buf[..n]);
                if collected.contains(&b'\n') {
                    break;
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                if Instant::now() >= probe_deadline {
                    break;
                }
            }
            Err(_) => return None,
        }
    }

    let text = String::from_utf8_lossy(&collected);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("SSH-2.0-") || trimmed.starts_with("SSH-") {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Optional `vhost-vsock-pci` diagnostic probe status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockProbeStatus {
    /// Whether the caller explicitly requested `--probe-vsock`.
    pub requested: bool,
    /// Whether `vhost-vsock-pci` was enabled in the instance metadata.
    pub enabled_on_instance: bool,
    /// Human-readable diagnostic status message.
    pub status: String,
}

/// Evaluates optional `--probe-vsock` status without affecting primary loopback SSH.
#[must_use]
pub fn evaluate_vsock_probe(meta: &InstanceMetadata) -> VsockProbeStatus {
    if meta.probe_vsock {
        VsockProbeStatus {
            requested: true,
            enabled_on_instance: true,
            status: "vhost-vsock-pci enabled on instance (optional diagnostic; primary transport remains virtio-net 127.0.0.1 SSH)".to_string(),
        }
    } else {
        VsockProbeStatus {
            requested: true,
            enabled_on_instance: false,
            status: "vhost-vsock-pci not enabled on instance (launch with `up --probe-vsock` to attach; continuing over primary virtio-net 127.0.0.1 SSH)".to_string(),
        }
    }
}

/// Builds strict loopback OpenSSH client arguments for `ssh` and `exec`.
///
/// Enforces:
/// - `-o BatchMode=yes`
/// - `-o StrictHostKeyChecking=no`
/// - `-o UserKnownHostsFile=/dev/null`
/// - `-o ConnectTimeout=<secs>`
/// - `-o LogLevel=ERROR`
/// - `-p <ssh_port>`
/// - optional `-i <identity>`
/// - `<user>@127.0.0.1`
///
/// # Errors
/// Returns [`ControlError::NonLoopbackSshHost`] or [`ControlError::InvalidArgument`]
/// if `ssh_host` is not `127.0.0.1`, `ssh_port == 0`, or `user` is empty/unsafe.
pub fn build_ssh_args(
    vm_name: &str,
    ssh_host: &str,
    ssh_port: u16,
    user: &str,
    identity: Option<&Path>,
    connect_timeout_secs: u64,
    remote_command: &[String],
) -> Result<Vec<String>, ControlError> {
    if ssh_host != LOOPBACK_IPV4 {
        return Err(ControlError::NonLoopbackSshHost {
            name: vm_name.to_string(),
            host: ssh_host.to_string(),
        });
    }
    if ssh_port == 0 {
        return Err(ControlError::InvalidArgument(
            "SSH port must be non-zero".to_string(),
        ));
    }
    let trimmed_user = user.trim();
    if trimmed_user.is_empty()
        || trimmed_user
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '@')
    {
        return Err(ControlError::InvalidArgument(format!(
            "invalid SSH user '{user}'"
        )));
    }
    if connect_timeout_secs == 0 {
        return Err(ControlError::InvalidArgument(
            "SSH connect timeout must be >= 1 second".to_string(),
        ));
    }

    let mut args = Vec::with_capacity(16 + remote_command.len());
    args.push("-o".to_string());
    args.push("BatchMode=yes".to_string());
    args.push("-o".to_string());
    args.push("StrictHostKeyChecking=no".to_string());
    args.push("-o".to_string());
    args.push("UserKnownHostsFile=/dev/null".to_string());
    args.push("-o".to_string());
    args.push(format!("ConnectTimeout={connect_timeout_secs}"));
    args.push("-o".to_string());
    args.push("LogLevel=ERROR".to_string());
    args.push("-p".to_string());
    args.push(ssh_port.to_string());

    if let Some(id_path) = identity {
        let id_text = id_path.to_str().ok_or_else(|| {
            ControlError::InvalidArgument("SSH identity path is not valid UTF-8".to_string())
        })?;
        if id_text.trim().is_empty() {
            return Err(ControlError::InvalidArgument(
                "SSH identity path must not be empty".to_string(),
            ));
        }
        args.push("-i".to_string());
        args.push(id_text.to_string());
    }

    args.push(format!("{trimmed_user}@{LOOPBACK_IPV4}"));
    args.extend(remote_command.iter().cloned());

    Ok(args)
}

/// Request parameters for `arm-mac-kvm ssh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshRequest {
    /// Target VM instance name.
    pub vm: String,
    /// Guest SSH username.
    pub user: String,
    /// Optional SSH private key path (`-i <key>`).
    pub identity: Option<PathBuf>,
    /// OpenSSH `ConnectTimeout` in seconds.
    pub connect_timeout_secs: u64,
    /// Root state directory containing `instances/`.
    pub state_dir: PathBuf,
    /// Configurable OpenSSH binary path (defaults to `ssh`).
    pub ssh_bin: PathBuf,
}

impl SshRequest {
    /// Creates an `SshRequest` with standard defaults.
    #[must_use]
    pub fn new(vm: impl Into<String>, state_dir: PathBuf) -> Self {
        Self {
            vm: vm.into(),
            user: DEFAULT_SSH_USER.to_string(),
            identity: None,
            connect_timeout_secs: DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
            state_dir,
            ssh_bin: PathBuf::from(DEFAULT_SSH_BIN),
        }
    }
}

/// Launches an interactive SSH session against `127.0.0.1:<ssh_port>` and returns
/// the child process exit code verbatim.
///
/// # Errors
/// Returns [`ControlError`] if instance metadata is invalid or `ssh` cannot be spawned.
pub fn run_ssh_session(req: &SshRequest) -> Result<i32, ControlError> {
    let meta = load_instance_metadata(&req.state_dir, &req.vm)?;
    let ssh_args = build_ssh_args(
        &meta.name,
        &meta.ssh_host,
        meta.ssh_port,
        &req.user,
        req.identity.as_deref(),
        req.connect_timeout_secs,
        &[],
    )?;

    let status = Command::new(&req.ssh_bin)
        .args(&ssh_args)
        .status()
        .map_err(|err| ControlError::SshSpawnFailed {
            bin: req.ssh_bin.clone(),
            detail: err.to_string(),
        })?;

    Ok(extract_exit_code(&status))
}

/// Request parameters for `arm-mac-kvm exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// Target VM instance name.
    pub vm: String,
    /// Guest SSH username.
    pub user: String,
    /// Optional SSH private key path (`-i <key>`).
    pub identity: Option<PathBuf>,
    /// OpenSSH `ConnectTimeout` in seconds.
    pub timeout_secs: u64,
    /// Optional `--probe-vsock` diagnostic probe flag.
    pub probe_vsock: bool,
    /// Remote command arguments executed over SSH.
    pub command: Vec<String>,
    /// Root state directory containing `instances/`.
    pub state_dir: PathBuf,
    /// Configurable OpenSSH binary path (defaults to `ssh`).
    pub ssh_bin: PathBuf,
}

impl ExecRequest {
    /// Creates an `ExecRequest` with standard defaults.
    #[must_use]
    pub fn new(vm: impl Into<String>, command: Vec<String>, state_dir: PathBuf) -> Self {
        Self {
            vm: vm.into(),
            user: DEFAULT_SSH_USER.to_string(),
            identity: None,
            timeout_secs: DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
            probe_vsock: false,
            command,
            state_dir,
            ssh_bin: PathBuf::from(DEFAULT_SSH_BIN),
        }
    }
}

/// Captured output and exact remote exit code returned by [`exec_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    /// Exact exit code returned by the remote command (`0`, `1`, `42`, etc.).
    pub exit_code: i32,
    /// Captured UTF-8 (lossy) standard output.
    pub stdout: String,
    /// Captured UTF-8 (lossy) standard error.
    pub stderr: String,
    /// Exact arguments passed to the `ssh` executable.
    pub ssh_args: Vec<String>,
    /// Optional `vhost-vsock-pci` probe status when `--probe-vsock` was requested.
    pub vsock_probe: Option<VsockProbeStatus>,
}

/// Executes a command inside the guest over loopback `127.0.0.1:<ssh_port>` SSH,
/// propagating the exact remote exit code, stdout, and stderr.
///
/// # Errors
/// Returns [`ControlError`] if validation fails, instance metadata is missing,
/// or the `ssh` binary cannot be spawned. Non-zero remote exit codes are
/// returned in [`ExecResult::exit_code`] rather than as `Err`.
pub fn exec_command(req: &ExecRequest) -> Result<ExecResult, ControlError> {
    if req.command.is_empty() {
        return Err(ControlError::InvalidArgument(
            "exec requires a remote command after `--`".to_string(),
        ));
    }

    let meta = load_instance_metadata(&req.state_dir, &req.vm)?;
    let vsock_probe = if req.probe_vsock {
        Some(evaluate_vsock_probe(&meta))
    } else {
        None
    };

    let ssh_args = build_ssh_args(
        &meta.name,
        &meta.ssh_host,
        meta.ssh_port,
        &req.user,
        req.identity.as_deref(),
        req.timeout_secs,
        &req.command,
    )?;

    let output = Command::new(&req.ssh_bin)
        .args(&ssh_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| ControlError::SshSpawnFailed {
            bin: req.ssh_bin.clone(),
            detail: err.to_string(),
        })?;

    let exit_code = extract_exit_code(&output.status);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    Ok(ExecResult {
        exit_code,
        stdout,
        stderr,
        ssh_args,
        vsock_probe,
    })
}

/// Transfer direction for `arm-mac-kvm sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncDirection {
    /// Copy from host `local_path` to guest `remote_path` (default).
    #[default]
    Push,
    /// Copy from guest `remote_path` to host `local_path`.
    Pull,
}

impl SyncDirection {
    /// Parses CLI `--direction` value (`push` | `pull`).
    ///
    /// # Errors
    /// Returns [`ControlError::InvalidArgument`] for unrecognized directions.
    pub fn from_cli_str(value: &str) -> Result<Self, ControlError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "push" => Ok(Self::Push),
            "pull" => Ok(Self::Pull),
            other => Err(ControlError::InvalidArgument(format!(
                "invalid --direction '{other}' (expected 'push' or 'pull')"
            ))),
        }
    }

    /// Returns canonical lowercase CLI identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Pull => "pull",
        }
    }
}

impl fmt::Display for SyncDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Request parameters for `arm-mac-kvm sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRequest {
    /// Target VM instance name.
    pub vm: String,
    /// Host local file or directory path.
    pub local_path: PathBuf,
    /// Guest remote file or directory path.
    pub remote_path: String,
    /// Transfer direction (`Push` = host -> guest, `Pull` = guest -> host).
    pub direction: SyncDirection,
    /// Guest SSH username.
    pub user: String,
    /// Optional SSH private key path (`-i <key>`).
    pub identity: Option<PathBuf>,
    /// OpenSSH `ConnectTimeout` in seconds.
    pub timeout_secs: u64,
    /// Root state directory containing `instances/`.
    pub state_dir: PathBuf,
    /// Configurable `scp` binary path (defaults to `scp`).
    pub scp_bin: PathBuf,
}

impl SyncRequest {
    /// Creates a `SyncRequest` with standard defaults (`Push`, default user/timeout/`scp`).
    #[must_use]
    pub fn new(
        vm: impl Into<String>,
        local_path: PathBuf,
        remote_path: impl Into<String>,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            vm: vm.into(),
            local_path,
            remote_path: remote_path.into(),
            direction: SyncDirection::Push,
            user: DEFAULT_SSH_USER.to_string(),
            identity: None,
            timeout_secs: DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
            state_dir,
            scp_bin: PathBuf::from(DEFAULT_SCP_BIN),
        }
    }
}

/// Captured output and exit code returned by [`sync_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncResult {
    /// Exact exit code returned by `scp`.
    pub exit_code: i32,
    /// Captured UTF-8 (lossy) standard output.
    pub stdout: String,
    /// Captured UTF-8 (lossy) standard error.
    pub stderr: String,
    /// Exact arguments passed to the `scp` executable.
    pub scp_args: Vec<String>,
}

/// Builds strict loopback `scp -r -P <ssh_port>` arguments for host<->guest file sync.
///
/// Enforces:
/// - `-r`
/// - `-o BatchMode=yes`
/// - `-o StrictHostKeyChecking=no`
/// - `-o UserKnownHostsFile=/dev/null`
/// - `-o ConnectTimeout=<secs>`
/// - `-o LogLevel=ERROR`
/// - `-P <ssh_port>`
/// - optional `-i <identity>`
/// - `<local>` `<user>@127.0.0.1:<remote>` for [`SyncDirection::Push`] or reversed for [`SyncDirection::Pull`]
///
/// # Errors
/// Returns [`ControlError::NonLoopbackSshHost`] or [`ControlError::InvalidArgument`]
/// if validation fails.
#[allow(clippy::too_many_arguments)]
pub fn build_scp_args(
    vm_name: &str,
    ssh_host: &str,
    ssh_port: u16,
    user: &str,
    identity: Option<&Path>,
    connect_timeout_secs: u64,
    local_path: &Path,
    remote_path: &str,
    direction: SyncDirection,
) -> Result<Vec<String>, ControlError> {
    if ssh_host != LOOPBACK_IPV4 {
        return Err(ControlError::NonLoopbackSshHost {
            name: vm_name.to_string(),
            host: ssh_host.to_string(),
        });
    }
    if ssh_port == 0 {
        return Err(ControlError::InvalidArgument(
            "SSH port must be non-zero".to_string(),
        ));
    }
    let trimmed_user = user.trim();
    if trimmed_user.is_empty()
        || trimmed_user
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '@')
    {
        return Err(ControlError::InvalidArgument(format!(
            "invalid SSH user '{user}'"
        )));
    }
    if connect_timeout_secs == 0 {
        return Err(ControlError::InvalidArgument(
            "SSH connect timeout must be >= 1 second".to_string(),
        ));
    }

    let local_str = local_path.to_str().ok_or_else(|| {
        ControlError::InvalidArgument("local_path is not valid UTF-8".to_string())
    })?;
    if local_str.trim().is_empty() {
        return Err(ControlError::InvalidArgument(
            "local_path must not be empty".to_string(),
        ));
    }

    let trimmed_remote = remote_path.trim();
    if trimmed_remote.is_empty()
        || trimmed_remote
            .chars()
            .any(|c| c == '\n' || c == '\r' || c == '\0')
    {
        return Err(ControlError::InvalidArgument(
            "remote_path must not be empty or contain control characters".to_string(),
        ));
    }

    let mut args = Vec::with_capacity(18);
    args.push("-r".to_string());
    args.push("-o".to_string());
    args.push("BatchMode=yes".to_string());
    args.push("-o".to_string());
    args.push("StrictHostKeyChecking=no".to_string());
    args.push("-o".to_string());
    args.push("UserKnownHostsFile=/dev/null".to_string());
    args.push("-o".to_string());
    args.push(format!("ConnectTimeout={connect_timeout_secs}"));
    args.push("-o".to_string());
    args.push("LogLevel=ERROR".to_string());
    args.push("-P".to_string());
    args.push(ssh_port.to_string());

    if let Some(id_path) = identity {
        let id_text = id_path.to_str().ok_or_else(|| {
            ControlError::InvalidArgument("SSH identity path is not valid UTF-8".to_string())
        })?;
        if id_text.trim().is_empty() {
            return Err(ControlError::InvalidArgument(
                "SSH identity path must not be empty".to_string(),
            ));
        }
        args.push("-i".to_string());
        args.push(id_text.to_string());
    }

    let remote_spec = format!("{trimmed_user}@{LOOPBACK_IPV4}:{trimmed_remote}");
    match direction {
        SyncDirection::Push => {
            args.push(local_str.to_string());
            args.push(remote_spec);
        }
        SyncDirection::Pull => {
            args.push(remote_spec);
            args.push(local_str.to_string());
        }
    }

    Ok(args)
}

/// Transfers files or directories between host and guest over loopback `127.0.0.1:<ssh_port>`
/// using `scp -r -P <port>`.
///
/// # Errors
/// Returns [`ControlError`] if validation fails, instance metadata is missing,
/// or `scp` cannot be spawned.
pub fn sync_files(req: &SyncRequest) -> Result<SyncResult, ControlError> {
    let meta = load_instance_metadata(&req.state_dir, &req.vm)?;
    let scp_args = build_scp_args(
        &meta.name,
        &meta.ssh_host,
        meta.ssh_port,
        &req.user,
        req.identity.as_deref(),
        req.timeout_secs,
        &req.local_path,
        &req.remote_path,
        req.direction,
    )?;

    let output = Command::new(&req.scp_bin)
        .args(&scp_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| ControlError::SshSpawnFailed {
            bin: req.scp_bin.clone(),
            detail: err.to_string(),
        })?;

    let exit_code = extract_exit_code(&output.status);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    Ok(SyncResult {
        exit_code,
        stdout,
        stderr,
        scp_args,
    })
}

fn extract_exit_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(signal) = status.signal() {
        128 + signal
    } else {
        1
    }
}

/// Request parameters for `arm-mac-kvm logs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogsRequest {
    /// Target VM instance name.
    pub vm: String,
    /// Root state directory containing `instances/`.
    pub state_dir: PathBuf,
    /// Optional maximum number of trailing lines to return.
    pub tail: Option<usize>,
    /// When `true`, streams newly appended log lines until the VM stops or idle limit expires.
    pub follow: bool,
    /// When `true`, emits structured JSON output.
    pub json: bool,
    /// Polling interval when `follow` is `true`.
    pub follow_poll_interval: Duration,
    /// Optional idle stop duration for bounded follow streaming (primarily for tests).
    pub follow_idle_stop: Option<Duration>,
}

impl LogsRequest {
    /// Creates a `LogsRequest` with standard defaults.
    #[must_use]
    pub fn new(vm: impl Into<String>, state_dir: PathBuf) -> Self {
        Self {
            vm: vm.into(),
            state_dir,
            tail: None,
            follow: false,
            json: false,
            follow_poll_interval: Duration::from_millis(100),
            follow_idle_stop: None,
        }
    }
}

/// Structured console log snapshot returned by [`read_logs`] and [`follow_logs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogsReport {
    /// VM instance name.
    pub vm: String,
    /// Path to `<instance_dir>/console.log`.
    pub console_log: PathBuf,
    /// Whether a macOS kernel panic marker was detected anywhere in `console.log`.
    pub panic_detected: bool,
    /// Panic excerpt when `panic_detected` is `true`.
    pub panic_excerpt: Option<String>,
    /// Number of returned lines (after applying `--tail`, if any).
    pub line_count: usize,
    /// Returned log lines.
    pub lines: Vec<String>,
}

impl LogsReport {
    /// Formats this report as deterministic JSON matching:
    /// `{ "vm", "panic_detected", "panic_excerpt", "line_count", "lines": [...] }`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let excerpt_json = self
            .panic_excerpt
            .as_deref()
            .map_or_else(|| "null".to_string(), json_string);

        let lines_json = if self.lines.is_empty() {
            "[]".to_string()
        } else {
            let mut buf = String::from("[\n");
            for (idx, line) in self.lines.iter().enumerate() {
                buf.push_str("    ");
                buf.push_str(&json_string(line));
                if idx + 1 < self.lines.len() {
                    buf.push(',');
                }
                buf.push('\n');
            }
            buf.push_str("  ]");
            buf
        };

        format!(
            "{{\n  \"vm\": {},\n  \"panic_detected\": {},\n  \"panic_excerpt\": {},\n  \"line_count\": {},\n  \"lines\": {}\n}}\n",
            json_string(&self.vm),
            self.panic_detected,
            excerpt_json,
            self.line_count,
            lines_json,
        )
    }

    /// Formats the returned lines as plain text (one line per entry with trailing newline).
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        if self.lines.is_empty() {
            return String::new();
        }
        let mut out = self.lines.join("\n");
        out.push('\n');
        out
    }
}

/// Reads `<instance_dir>/console.log`, applies optional `--tail`, and detects
/// any macOS kernel panic markers.
///
/// # Errors
/// Returns [`ControlError`] if instance metadata is missing or `console.log` cannot be read.
pub fn read_logs(req: &LogsRequest) -> Result<LogsReport, ControlError> {
    let meta = load_instance_metadata(&req.state_dir, &req.vm)?;
    let full_text = if meta.console_log.is_file() {
        fs::read_to_string(&meta.console_log).map_err(|source| ControlError::Io {
            context: format!("read '{}'", meta.console_log.display()),
            source,
        })?
    } else {
        String::new()
    };

    let panic = detect_kernel_panic(&full_text);
    let all_lines: Vec<String> = full_text.lines().map(ToOwned::to_owned).collect();
    let lines = match req.tail {
        Some(limit) if limit < all_lines.len() => all_lines[all_lines.len() - limit..].to_vec(),
        _ => all_lines,
    };

    Ok(LogsReport {
        vm: meta.name,
        console_log: meta.console_log,
        panic_detected: panic.is_some(),
        panic_excerpt: panic.map(|(_, excerpt)| excerpt),
        line_count: lines.len(),
        lines,
    })
}

/// Streams `<instance_dir>/console.log` to `writer` (handling `--tail` and `--follow`).
///
/// When `req.follow` is `false`, behaves identically to [`read_logs`] and writes
/// the formatted output (`--json` or plain text) to `writer`.
/// When `req.follow` is `true`, writes initial lines, then polls for newly appended
/// data until the VM process is no longer alive (with no new data) or
/// `req.follow_idle_stop` elapses.
///
/// # Errors
/// Returns [`ControlError`] on instance lookup or I/O failure.
pub fn follow_logs<W: Write>(
    req: &LogsRequest,
    writer: &mut W,
) -> Result<LogsReport, ControlError> {
    let meta = load_instance_metadata(&req.state_dir, &req.vm)?;
    let report = read_logs(req)?;

    if !req.follow {
        let output = if req.json {
            report.to_json()
        } else {
            report.to_plain_text()
        };
        writer
            .write_all(output.as_bytes())
            .map_err(|source| ControlError::Io {
                context: "write logs output".to_string(),
                source,
            })?;
        writer.flush().map_err(|source| ControlError::Io {
            context: "flush logs output".to_string(),
            source,
        })?;
        return Ok(report);
    }

    if !req.json {
        let initial = report.to_plain_text();
        if !initial.is_empty() {
            writer
                .write_all(initial.as_bytes())
                .map_err(|source| ControlError::Io {
                    context: "write initial logs output".to_string(),
                    source,
                })?;
            writer.flush().map_err(|source| ControlError::Io {
                context: "flush initial logs output".to_string(),
                source,
            })?;
        }
    }

    let mut offset = fs::metadata(&meta.console_log).map_or(0, |m| m.len());
    let mut last_activity = Instant::now();
    let poll_interval = if req.follow_poll_interval.is_zero() {
        Duration::from_millis(100)
    } else {
        req.follow_poll_interval
    };

    loop {
        let mut grew = false;
        if let Ok(mut file) = File::open(&meta.console_log)
            && let Ok(file_len) = file.metadata().map(|m| m.len())
            && file_len > offset
            && file.seek(SeekFrom::Start(offset)).is_ok()
        {
            let mut chunk = Vec::new();
            if file.read_to_end(&mut chunk).is_ok() && !chunk.is_empty() {
                offset += chunk.len() as u64;
                grew = true;
                last_activity = Instant::now();
                if !req.json {
                    writer
                        .write_all(&chunk)
                        .map_err(|source| ControlError::Io {
                            context: "stream console.log chunk".to_string(),
                            source,
                        })?;
                    writer.flush().map_err(|source| ControlError::Io {
                        context: "flush console.log stream".to_string(),
                        source,
                    })?;
                }
            }
        }

        if !grew {
            let vm_alive = meta.pid.is_some_and(is_pid_alive);
            if !vm_alive {
                break;
            }
            if let Some(idle_limit) = req.follow_idle_stop
                && last_activity.elapsed() >= idle_limit
            {
                break;
            }
        }

        thread::sleep(poll_interval);
    }

    let final_report = read_logs(req)?;
    if req.json {
        writer
            .write_all(final_report.to_json().as_bytes())
            .map_err(|source| ControlError::Io {
                context: "write JSON logs output".to_string(),
                source,
            })?;
        writer.flush().map_err(|source| ControlError::Io {
            context: "flush JSON logs output".to_string(),
            source,
        })?;
    }

    Ok(final_report)
}

/// Updates the `"state"` field (and appends to `"state_history"`, if present)
/// in `<instance_dir>/instance.json`.
fn update_instance_state(
    instance_dir: &Path,
    new_state: InstanceState,
) -> Result<(), ControlError> {
    let json_path = instance_dir.join("instance.json");
    let raw = fs::read_to_string(&json_path).map_err(|source| ControlError::Io {
        context: format!("read '{}'", json_path.display()),
        source,
    })?;

    let mut updated = replace_json_string_field(&raw, "state", new_state.as_str()).unwrap_or(raw);
    updated = append_state_history(&updated, new_state.as_str());

    fs::write(&json_path, updated).map_err(|source| ControlError::Io {
        context: format!("write '{}'", json_path.display()),
        source,
    })
}

fn replace_json_string_field(json: &str, key: &str, new_value: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let key_pos = json.find(&needle)?;
    let after_key_idx = key_pos + needle.len();
    let colon_rel = json[after_key_idx..].find(':')?;
    let after_colon_idx = after_key_idx + colon_rel + 1;
    let rest = &json[after_colon_idx..];
    let trimmed_offset = rest.len() - rest.trim_start().len();
    let quote_start = after_colon_idx + trimmed_offset;
    if !json[quote_start..].starts_with('"') {
        return None;
    }

    let mut escaped = false;
    let mut quote_end = None;
    for (rel_idx, ch) in json[quote_start + 1..].char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => {
                quote_end = Some(quote_start + 1 + rel_idx + 1);
                break;
            }
            _ => {}
        }
    }
    let quote_end = quote_end?;

    let mut out = String::with_capacity(json.len() + new_value.len());
    out.push_str(&json[..quote_start]);
    out.push_str(&json_string(new_value));
    out.push_str(&json[quote_end..]);
    Some(out)
}

fn append_state_history(json: &str, new_state: &str) -> String {
    let needle = "\"state_history\"";
    let Some(key_pos) = json.find(needle) else {
        return json.to_string();
    };
    let after_key = key_pos + needle.len();
    let Some(open_rel) = json[after_key..].find('[') else {
        return json.to_string();
    };
    let open_idx = after_key + open_rel;
    let Some(close_rel) = json[open_idx..].find(']') else {
        return json.to_string();
    };
    let close_idx = open_idx + close_rel;

    let inner = json[open_idx + 1..close_idx].trim();
    let quoted_new = json_string(new_state);
    if inner.ends_with(&quoted_new) {
        return json.to_string();
    }

    let mut out = String::with_capacity(json.len() + quoted_new.len() + 2);
    out.push_str(&json[..close_idx]);
    if !inner.is_empty() {
        out.push_str(", ");
    }
    out.push_str(&quoted_new);
    out.push_str(&json[close_idx..]);
    out
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let key_pos = json.find(&needle)?;
    let after_key = &json[key_pos + needle.len()..];
    let colon_pos = after_key.find(':')?;
    let rest = after_key[colon_pos + 1..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }

    let mut out = String::new();
    let mut chars = rest[1..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => {
                let escaped = chars.next()?;
                match escaped {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let key_pos = json.find(&needle)?;
    let after_key = &json[key_pos + needle.len()..];
    let colon_pos = after_key.find(':')?;
    let rest = after_key[colon_pos + 1..].trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let key_pos = json.find(&needle)?;
    let after_key = &json[key_pos + needle.len()..];
    let colon_pos = after_key.find(':')?;
    let rest = after_key[colon_pos + 1..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
