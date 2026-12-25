// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ephemeral Copy-on-Write (`qcow2` + reflink) VM instance store and lifecycle engine.
//!
//! Manages `arm-mac-kvm up`, `status`, and `destroy` over read-only base images
//! stored in `<state_dir>/images/<image>/` and ephemeral per-instance state in
//! `<state_dir>/instances/<vm>/`:
//! - Runs `host-doctor` preflight validation BEFORE creating overlays or spawning
//!   QEMU (failing fast with [`LifecycleError::HostPreflightFailed`] on 4 KiB
//!   kernels or missing `/dev/kvm` when `--accel kvm` is requested).
//! - Creates metadata-only `qcow2` backing-file overlays via `qemu-img` and
//!   copies `aux.img` via `cp --reflink=auto` with `fs::copy` fallback, never
//!   modifying the read-only (`0444`) base image.
//! - Generates per-instance `ambrosia-config.toml` and spawns headless QEMU
//!   tracking state transitions (`creating -> booting -> ready | failed`).
//! - Lists live instance status (`--json` or human table) with PID liveness checks.
//! - Cleanly tears down instances via QMP `quit` -> `SIGTERM` -> bounded `SIGKILL`
//!   and removes `<state_dir>/instances/<vm>/` without touching base images.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use host_doctor::{
    DoctorReport, HostProbe, LinuxHostProbe, REQUIRED_PAGE_SIZE_BYTES, run_diagnostics,
};

use crate::ambrosia::{AmbrosiaBundle, AmbrosiaBundleConfig, AmbrosiaError};
use crate::import::validate_image_name;
use crate::qemu::{
    Accel, DEFAULT_AMBROSIA_BIOS, DEFAULT_QEMU_BIN, DEFAULT_QEMU_IMG_BIN, DEFAULT_VSOCK_GUEST_CID,
    LOOPBACK_IPV4, QemuArgError, QemuLaunchConfig, build_qemu_args,
};
use crate::restore::XlateMode;
use crate::timer::APPLE_SILICON_FREQ_HZ;

/// Default vCPU count for `arm-mac-kvm up`.
pub const DEFAULT_CPUS: u32 = 4;

/// Default guest memory in GiB for `arm-mac-kvm up`.
pub const DEFAULT_MEM_GB: u32 = 8;

/// Default graceful shutdown timeout before escalating from `SIGTERM` to `SIGKILL`.
pub const DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Lifecycle state of an ephemeral VM instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceState {
    /// Instance directory, CoW overlay, and `Ambrosia` bundle are being prepared.
    Creating,
    /// Headless QEMU process is being spawned and initialized.
    Booting,
    /// Headless QEMU process is running with `127.0.0.1` SSH forwarding active.
    Ready,
    /// Instance process is no longer running.
    Stopped,
    /// Instance creation or QEMU startup failed.
    Failed,
}

impl InstanceState {
    /// Returns the canonical lowercase state identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Booting => "booting",
            Self::Ready => "ready",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }

    /// Parses a state string from `instance.json`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "creating" => Some(Self::Creating),
            "booting" => Some(Self::Booting),
            "ready" => Some(Self::Ready),
            "stopped" => Some(Self::Stopped),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

impl fmt::Display for InstanceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured errors returned by [`up_instance`], [`list_instances`], and [`destroy_instance`].
#[derive(Debug)]
pub enum LifecycleError {
    /// Invalid CLI or request parameter.
    InvalidArgument(String),
    /// Unsafe or malformed VM instance name.
    InvalidVmName(String),
    /// `host-doctor` preflight blocked KVM launch (e.g., 4 KiB pages or missing `/dev/kvm`).
    HostPreflightFailed {
        /// Specific blocking prerequisite failures.
        reasons: Vec<String>,
        /// Full diagnostic report produced by `host-doctor`.
        report: Box<DoctorReport>,
    },
    /// Requested base image directory does not exist under `<state_dir>/images/<image>/`.
    BaseImageNotFound {
        /// Base image identifier.
        image: String,
        /// Expected directory path.
        path: PathBuf,
    },
    /// Base image directory is missing `metadata.json`, disk image, or `aux.img`.
    InvalidBaseImage {
        /// Base image identifier.
        image: String,
        /// Reason validation failed.
        reason: String,
    },
    /// An instance with the requested name already exists.
    InstanceAlreadyExists {
        /// Instance identifier.
        name: String,
        /// Existing instance directory path.
        path: PathBuf,
    },
    /// Target instance does not exist under `<state_dir>/instances/<name>/`.
    InstanceNotFound {
        /// Instance identifier.
        name: String,
        /// Expected directory path.
        path: PathBuf,
    },
    /// Headless QEMU argument validation failed.
    QemuArgs(QemuArgError),
    /// `Ambrosia` configuration generation failed.
    Ambrosia(AmbrosiaError),
    /// `qemu-img` failed to create the ephemeral CoW backing-file overlay.
    OverlayFailed {
        /// Invoked `qemu-img` binary path.
        bin: PathBuf,
        /// Optional exit code (`None` if spawn failed or terminated by signal).
        exit_code: Option<i32>,
        /// Captured stderr or diagnostic details.
        detail: String,
    },
    /// Headless QEMU process failed to spawn or exited immediately on launch.
    SpawnFailed {
        /// Invoked QEMU binary path.
        bin: PathBuf,
        /// Diagnostic detail.
        detail: String,
    },
    /// Failed to terminate or clean up an instance during `destroy`.
    DestroyFailed {
        /// Instance identifier.
        name: String,
        /// Failure detail.
        reason: String,
    },
    /// Filesystem or network I/O error.
    Io {
        /// Operation description.
        context: String,
        /// Underlying I/O error.
        source: io::Error,
    },
}

impl From<QemuArgError> for LifecycleError {
    fn from(err: QemuArgError) -> Self {
        Self::QemuArgs(err)
    }
}

impl From<AmbrosiaError> for LifecycleError {
    fn from(err: AmbrosiaError) -> Self {
        Self::Ambrosia(err)
    }
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidVmName(name) => write!(
                f,
                "invalid VM name '{name}' (must be 1..=64 chars of [A-Za-z0-9._-], starting with alphanumeric, with no path separators or '..')"
            ),
            Self::HostPreflightFailed { reasons, .. } => write!(
                f,
                "host-doctor preflight failed for KVM mode: {}",
                reasons.join("; ")
            ),
            Self::BaseImageNotFound { image, path } => {
                write!(f, "base image '{image}' not found at '{}'", path.display())
            }
            Self::InvalidBaseImage { image, reason } => {
                write!(f, "invalid base image '{image}': {reason}")
            }
            Self::InstanceAlreadyExists { name, path } => write!(
                f,
                "VM instance '{name}' already exists at '{}'",
                path.display()
            ),
            Self::InstanceNotFound { name, path } => {
                write!(f, "VM instance '{name}' not found at '{}'", path.display())
            }
            Self::QemuArgs(err) => write!(f, "QEMU argument error: {err}"),
            Self::Ambrosia(err) => write!(f, "Ambrosia config error: {err}"),
            Self::OverlayFailed {
                bin,
                exit_code,
                detail,
            } => match exit_code {
                Some(code) => write!(
                    f,
                    "qemu-img '{}' failed with exit code {code}: {detail}",
                    bin.display()
                ),
                None => write!(f, "failed to run qemu-img '{}': {detail}", bin.display()),
            },
            Self::SpawnFailed { bin, detail } => {
                write!(f, "failed to launch QEMU '{}': {detail}", bin.display())
            }
            Self::DestroyFailed { name, reason } => {
                write!(f, "failed to destroy VM '{name}': {reason}")
            }
            Self::Io { context, source } => write!(f, "I/O error during {context}: {source}"),
        }
    }
}

impl std::error::Error for LifecycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::QemuArgs(err) => Some(err),
            Self::Ambrosia(err) => Some(err),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Request parameters for `arm-mac-kvm up`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpRequest {
    /// Name of the read-only base image under `<state_dir>/images/<image>/`.
    pub image: String,
    /// Safe instance name under `<state_dir>/instances/<name>/`.
    pub name: String,
    /// Number of vCPUs (`>= 1`).
    pub cpus: u32,
    /// Guest RAM in GiB (`>= 1`).
    pub mem_gb: u32,
    /// Virtualization accelerator (`Kvm` or `Tcg`).
    pub accel: Accel,
    /// `xlate` mode (`Auto`, `Force`, `Off`).
    pub xlate_mode: XlateMode,
    /// Optional explicit `127.0.0.1` SSH port; when `None`, an ephemeral port is allocated.
    pub ssh_port: Option<u16>,
    /// Optional `--probe-vsock` flag attaching `vhost-vsock-pci`.
    pub probe_vsock: bool,
    /// Root state directory containing `images/` and `instances/`.
    pub state_dir: PathBuf,
    /// Path or executable name of `qemu-system-aarch64`.
    pub qemu_bin: PathBuf,
    /// Path or executable name of `qemu-img`.
    pub qemu_img_bin: PathBuf,
    /// Optional explicit path to Ambrosia firmware binary (`-bios <path>`).
    /// When `None`, auto-resolves `ambrosia.bin` from `ARM_MAC_KVM_BIOS`, host-stack, or assets.
    pub bios_path: Option<PathBuf>,
    /// Optional override for host `CNTFRQ_EL0` frequency in Hz.
    pub host_cntfrq_hz: Option<u64>,
}

impl UpRequest {
    /// Creates a standard `UpRequest` with sensible defaults for the given image, VM name, and state dir.
    #[must_use]
    pub fn new(image: impl Into<String>, name: impl Into<String>, state_dir: PathBuf) -> Self {
        Self {
            image: image.into(),
            name: name.into(),
            cpus: DEFAULT_CPUS,
            mem_gb: DEFAULT_MEM_GB,
            accel: Accel::Kvm,
            xlate_mode: XlateMode::Auto,
            ssh_port: None,
            probe_vsock: false,
            state_dir,
            qemu_bin: PathBuf::from(DEFAULT_QEMU_BIN),
            qemu_img_bin: PathBuf::from(DEFAULT_QEMU_IMG_BIN),
            bios_path: None,
            host_cntfrq_hz: None,
        }
    }
}

/// Resolves the Ambrosia firmware (`ambrosia.bin`) path for `-bios`.
///
/// Precedence:
/// 1. Explicit `bios_path` (`--bios <path>`).
/// 2. `ARM_MAC_KVM_BIOS` environment variable (when non-empty).
/// 3. Host-stack sibling `<prefix>/ambrosia/ambrosia.bin` derived from
///    `<prefix>/qemu/bin/qemu-system-aarch64`.
/// 4. `<state_dir>/ambrosia/ambrosia.bin` or `<state_dir>/assets/ambrosia.bin`.
/// 5. `$HOME/host-stack/ambrosia/ambrosia.bin`.
/// 6. Fallback filename [`DEFAULT_AMBROSIA_BIOS`] (`ambrosia.bin`).
#[must_use]
pub fn resolve_ambrosia_bios_path(
    explicit: Option<&Path>,
    qemu_bin: &Path,
    state_dir: &Path,
) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }

    if let Ok(env_bios) = std::env::var("ARM_MAC_KVM_BIOS") {
        let trimmed = env_bios.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    // Check host-stack layout: <root>/qemu/bin/qemu-system-aarch64 -> <root>/ambrosia/ambrosia.bin
    if let Some(bin_dir) = qemu_bin.parent()
        && let Some(qemu_dir) = bin_dir.parent()
        && let Some(stack_root) = qemu_dir.parent()
    {
        let candidate = stack_root.join("ambrosia").join(DEFAULT_AMBROSIA_BIOS);
        if candidate.is_file() {
            return candidate;
        }
    }

    for candidate in [
        state_dir.join("ambrosia").join(DEFAULT_AMBROSIA_BIOS),
        state_dir.join("assets").join(DEFAULT_AMBROSIA_BIOS),
    ] {
        if candidate.is_file() {
            return candidate;
        }
    }

    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        let candidate = PathBuf::from(home)
            .join("host-stack")
            .join("ambrosia")
            .join(DEFAULT_AMBROSIA_BIOS);
        if candidate.is_file() {
            return candidate;
        }
    }

    PathBuf::from(DEFAULT_AMBROSIA_BIOS)
}

/// Builds the exact QEMU launch argument vector for `arm-mac-kvm up --dry-run`
/// without creating instance directories, CoW overlays, or spawning QEMU.
///
/// # Errors
/// Returns [`LifecycleError`] if request validation, base image lookup, or QEMU
/// argument validation fails.
pub fn plan_qemu_launch_args(req: &UpRequest) -> Result<Vec<String>, LifecycleError> {
    let vm_name = validate_image_name(&req.name)
        .map_err(|_| LifecycleError::InvalidVmName(req.name.clone()))?;
    if req.cpus == 0 {
        return Err(LifecycleError::QemuArgs(QemuArgError::InvalidCpus(0)));
    }
    if req.mem_gb == 0 {
        return Err(LifecycleError::QemuArgs(QemuArgError::InvalidMemoryGb(0)));
    }
    if req.ssh_port == Some(0) {
        return Err(LifecycleError::QemuArgs(QemuArgError::InvalidSshPort(0)));
    }

    let base = load_base_image(&req.state_dir, &req.image)?;
    let instance_dir = req.state_dir.join("instances").join(&vm_name);
    let overlay_disk = instance_dir.join("overlay.qcow2");
    let aux_image = instance_dir.join("aux.img");
    let ambrosia_firmware =
        resolve_ambrosia_bios_path(req.bios_path.as_deref(), &req.qemu_bin, &req.state_dir);
    let ssh_port = req.ssh_port.unwrap_or(2222);

    let qemu_cfg = QemuLaunchConfig {
        instance_name: vm_name,
        instance_dir,
        root_disk_overlay: overlay_disk,
        aux_image,
        ambrosia_firmware,
        cpus: req.cpus,
        mem_gb: req.mem_gb,
        accel: req.accel,
        ssh_bind_host: LOOPBACK_IPV4.to_string(),
        ssh_port,
        ecid: base.ecid,
        probe_vsock: req.probe_vsock,
        vsock_guest_cid: DEFAULT_VSOCK_GUEST_CID,
    };

    build_qemu_args(&qemu_cfg).map_err(LifecycleError::QemuArgs)
}

/// Parsed read-only base image descriptor loaded from `<state_dir>/images/<image>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseImageManifest {
    /// Base image directory path.
    pub image_dir: PathBuf,
    /// Path to read-only base disk file (`disk.qcow2` or `disk.img`).
    pub disk_path: PathBuf,
    /// Backing format (`"qcow2"` or `"raw"`).
    pub disk_format: String,
    /// Path to read-only `aux.img`.
    pub aux_path: PathBuf,
    /// Optional ECID recorded in `metadata.json`.
    pub ecid: Option<String>,
    /// Whether SSV/AMFI bypass is required at boot.
    pub ssv_bypass: bool,
}

/// Persistent per-instance state written to `<state_dir>/instances/<vm>/instance.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceRecord {
    /// Instance name.
    pub name: String,
    /// Base image name.
    pub base_image: String,
    /// Current lifecycle state.
    pub state: InstanceState,
    /// Ordered history of state transitions (`creating -> booting -> ready | failed`).
    pub state_history: Vec<InstanceState>,
    /// Spawned QEMU process PID, once launched.
    pub pid: Option<u32>,
    /// Loopback SSH bind host (`127.0.0.1`).
    pub ssh_host: String,
    /// Loopback SSH forwarded TCP port.
    pub ssh_port: u16,
    /// Virtualization accelerator (`kvm` or `tcg`).
    pub accel: Accel,
    /// vCPU count.
    pub cpus: u32,
    /// Memory in GiB.
    pub mem_gb: u32,
    /// `xlate` mode.
    pub xlate_mode: XlateMode,
    /// Whether `vhost-vsock-pci` probe was enabled.
    pub probe_vsock: bool,
    /// UNIX epoch timestamp (seconds) when the instance was created.
    pub created_epoch_secs: u64,
    /// Instance runtime directory path.
    pub instance_dir: PathBuf,
    /// PL011 serial log path.
    pub console_log: PathBuf,
    /// QMP/monitor Unix socket path.
    pub qmp_socket: PathBuf,
    /// Ephemeral CoW `qcow2` root disk overlay path.
    pub overlay_disk: PathBuf,
    /// Ephemeral CoW `aux.img` path.
    pub aux_image: PathBuf,
    /// Generated `ambrosia-config.toml` path.
    pub ambrosia_config: PathBuf,
}

impl InstanceRecord {
    /// Serializes this record as deterministic pretty-printed JSON using only `std`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let history_items: Vec<String> = self
            .state_history
            .iter()
            .map(|s| json_string(s.as_str()))
            .collect();
        let pid_json = self
            .pid
            .map_or_else(|| "null".to_string(), |p| p.to_string());

        format!(
            "{{\n  \"name\": {},\n  \"base_image\": {},\n  \"state\": {},\n  \"state_history\": [{}],\n  \"pid\": {},\n  \"ssh_host\": {},\n  \"ssh_port\": {},\n  \"accel\": {},\n  \"cpus\": {},\n  \"mem_gb\": {},\n  \"xlate_mode\": {},\n  \"probe_vsock\": {},\n  \"created_epoch_secs\": {},\n  \"instance_dir\": {},\n  \"console_log\": {},\n  \"qmp_socket\": {},\n  \"overlay_disk\": {},\n  \"aux_image\": {},\n  \"ambrosia_config\": {}\n}}\n",
            json_string(&self.name),
            json_string(&self.base_image),
            json_string(self.state.as_str()),
            history_items.join(", "),
            pid_json,
            json_string(&self.ssh_host),
            self.ssh_port,
            json_string(self.accel.as_str()),
            self.cpus,
            self.mem_gb,
            json_string(self.xlate_mode.as_str()),
            self.probe_vsock,
            self.created_epoch_secs,
            json_string(&self.instance_dir.to_string_lossy()),
            json_string(&self.console_log.to_string_lossy()),
            json_string(&self.qmp_socket.to_string_lossy()),
            json_string(&self.overlay_disk.to_string_lossy()),
            json_string(&self.aux_image.to_string_lossy()),
            json_string(&self.ambrosia_config.to_string_lossy()),
        )
    }

    fn write_to_instance_dir(&self) -> Result<(), LifecycleError> {
        let path = self.instance_dir.join("instance.json");
        fs::write(&path, self.to_json()).map_err(|source| LifecycleError::Io {
            context: format!("write '{}'", path.display()),
            source,
        })
    }
}

/// Output returned by a successful [`up_instance`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpResult {
    /// Persisted instance state record.
    pub record: InstanceRecord,
    /// Exact headless QEMU arguments passed to the spawned process.
    pub qemu_args: Vec<String>,
    /// Elapsed milliseconds for CoW overlay + `aux.img` creation.
    pub overlay_elapsed_ms: u128,
}

/// Live status snapshot of a single VM instance returned by [`list_instances`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceStatus {
    /// Instance name.
    pub name: String,
    /// Base image name.
    pub base_image: String,
    /// Effective lifecycle state (transitions to `Stopped` if PID is no longer alive).
    pub state: InstanceState,
    /// Whether the recorded QEMU PID is currently alive.
    pub alive: bool,
    /// Recorded QEMU PID, if any.
    pub pid: Option<u32>,
    /// Loopback SSH bind host (`127.0.0.1`).
    pub ssh_host: String,
    /// Loopback SSH forwarded TCP port.
    pub ssh_port: u16,
    /// Virtualization accelerator (`kvm` or `tcg`).
    pub accel: Accel,
    /// vCPU count.
    pub cpus: u32,
    /// Guest RAM in GiB.
    pub mem_gb: u32,
    /// PL011 serial log path.
    pub console_log: PathBuf,
    /// QMP/monitor Unix socket path.
    pub qmp_socket: PathBuf,
}

/// Request parameters for `arm-mac-kvm destroy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyRequest {
    /// Target VM instance name.
    pub name: String,
    /// Root state directory containing `instances/`.
    pub state_dir: PathBuf,
    /// When `true`, escalates aggressively to `SIGKILL` if QEMU does not exit promptly.
    pub force: bool,
    /// Graceful shutdown timeout between `SIGTERM` and `SIGKILL`.
    pub graceful_timeout: Duration,
}

impl DestroyRequest {
    /// Creates a `DestroyRequest` with default graceful shutdown timeout.
    #[must_use]
    pub fn new(name: impl Into<String>, state_dir: PathBuf, force: bool) -> Self {
        Self {
            name: name.into(),
            state_dir,
            force,
            graceful_timeout: DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT,
        }
    }
}

/// Result returned by [`destroy_instance`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyResult {
    /// Destroyed VM instance name.
    pub name: String,
    /// PID that was inspected/terminated, if present.
    pub pid: Option<u32>,
    /// Whether a QMP `quit` command was attempted over `qmp.sock`.
    pub qmp_attempted: bool,
    /// Whether the process exited cleanly via QMP or `SIGTERM`.
    pub terminated_gracefully: bool,
    /// Whether `SIGKILL` was required to terminate the process.
    pub forced_kill: bool,
    /// Whether `<state_dir>/instances/<vm>/` was completely removed.
    pub instance_dir_removed: bool,
}

/// Validates host prerequisites for the requested [`Accel`] mode against a [`DoctorReport`].
///
/// In [`Accel::Kvm`] mode, enforces:
/// - `aarch64` host architecture
/// - `16384` B (16 KiB) host kernel page size
/// - accessible `/dev/kvm`
///
/// # Errors
/// Returns [`LifecycleError::HostPreflightFailed`] if any hard KVM prerequisite fails.
pub fn check_host_preflight(accel: Accel, report: &DoctorReport) -> Result<(), LifecycleError> {
    if accel != Accel::Kvm {
        return Ok(());
    }

    let mut reasons = Vec::new();
    if report.arch != "aarch64" {
        reasons.push(format!(
            "host architecture is '{}' (KVM requires 'aarch64')",
            report.arch
        ));
    }

    match report.page_size_bytes {
        Some(REQUIRED_PAGE_SIZE_BYTES) => {}
        Some(other) => {
            reasons.push(format!(
                "host kernel page size is {other} B (KVM requires {REQUIRED_PAGE_SIZE_BYTES} B / 16 KiB)"
            ));
        }
        None => {
            reasons.push(format!(
                "host kernel page size could not be determined (KVM requires {REQUIRED_PAGE_SIZE_BYTES} B / 16 KiB)"
            ));
        }
    }

    if !report.kvm_accessible {
        reasons.push("/dev/kvm is not accessible".to_string());
    }

    if reasons.is_empty() {
        Ok(())
    } else {
        Err(LifecycleError::HostPreflightFailed {
            reasons,
            report: Box::new(report.clone()),
        })
    }
}

/// Loads and validates a read-only base image from `<state_dir>/images/<image>/`.
///
/// # Errors
/// Returns [`LifecycleError::BaseImageNotFound`] or [`LifecycleError::InvalidBaseImage`]
/// if the base image directory, `metadata.json`, disk image, or `aux.img` is missing.
pub fn load_base_image(state_dir: &Path, image: &str) -> Result<BaseImageManifest, LifecycleError> {
    let safe_image = validate_image_name(image).map_err(|_| {
        LifecycleError::InvalidArgument(format!("invalid base image name '{image}'"))
    })?;

    let image_dir = state_dir.join("images").join(&safe_image);
    if !image_dir.is_dir() {
        return Err(LifecycleError::BaseImageNotFound {
            image: safe_image,
            path: image_dir,
        });
    }

    let meta_path = image_dir.join("metadata.json");
    let meta_raw =
        fs::read_to_string(&meta_path).map_err(|err| LifecycleError::InvalidBaseImage {
            image: safe_image.clone(),
            reason: format!("missing or unreadable metadata.json ({err})"),
        })?;

    let disk_file = extract_json_string(&meta_raw, "disk_file").ok_or_else(|| {
        LifecycleError::InvalidBaseImage {
            image: safe_image.clone(),
            reason: "metadata.json missing required 'disk_file' field".to_string(),
        }
    })?;
    let aux_file =
        extract_json_string(&meta_raw, "aux_file").unwrap_or_else(|| "aux.img".to_string());
    let disk_format = extract_json_string(&meta_raw, "disk_format").unwrap_or_else(|| {
        if disk_file.ends_with(".qcow2") {
            "qcow2".to_string()
        } else {
            "raw".to_string()
        }
    });
    let ecid = extract_json_string(&meta_raw, "ecid");
    let ssv_bypass = extract_json_bool(&meta_raw, "ssv_bypass").unwrap_or(false);

    let disk_path = image_dir.join(&disk_file);
    let aux_path = image_dir.join(&aux_file);

    if !disk_path.is_file() {
        return Err(LifecycleError::InvalidBaseImage {
            image: safe_image.clone(),
            reason: format!("missing base disk file '{}'", disk_path.display()),
        });
    }
    if !aux_path.is_file() {
        return Err(LifecycleError::InvalidBaseImage {
            image: safe_image,
            reason: format!("missing base aux image '{}'", aux_path.display()),
        });
    }

    Ok(BaseImageManifest {
        image_dir,
        disk_path,
        disk_format,
        aux_path,
        ecid,
        ssv_bypass,
    })
}

/// Allocates an ephemeral loopback TCP port on `127.0.0.1:0`.
///
/// # Errors
/// Returns [`LifecycleError::Io`] if binding `127.0.0.1:0` fails.
pub fn allocate_loopback_port() -> Result<u16, LifecycleError> {
    let listener = TcpListener::bind((LOOPBACK_IPV4, 0)).map_err(|source| LifecycleError::Io {
        context: "allocate ephemeral 127.0.0.1 TCP port".to_string(),
        source,
    })?;
    let port = listener
        .local_addr()
        .map_err(|source| LifecycleError::Io {
            context: "inspect allocated 127.0.0.1 TCP port".to_string(),
            source,
        })?
        .port();
    drop(listener);
    Ok(port)
}

/// Launches an ephemeral CoW VM instance using the live host [`LinuxHostProbe`].
///
/// # Errors
/// Returns [`LifecycleError`] on preflight failure, missing base image, overlay failure,
/// or QEMU launch error.
pub fn up_instance(req: &UpRequest) -> Result<UpResult, LifecycleError> {
    let probe = LinuxHostProbe::new();
    up_instance_with_probe(req, &probe)
}

/// Launches an ephemeral CoW VM instance using an injected [`HostProbe`] for testing.
///
/// # Errors
/// Returns [`LifecycleError`] on preflight failure, missing base image, overlay failure,
/// or QEMU launch error.
pub fn up_instance_with_probe(
    req: &UpRequest,
    probe: &dyn HostProbe,
) -> Result<UpResult, LifecycleError> {
    let report = run_diagnostics(probe);
    up_instance_with_report(req, &report)
}

/// Launches an ephemeral CoW VM instance using a precomputed [`DoctorReport`].
///
/// Strictly enforces `host-doctor` preflight BEFORE creating any instance directory,
/// CoW overlay, or spawning QEMU.
///
/// # Errors
/// Returns [`LifecycleError`] if preflight, validation, overlay creation, `Ambrosia`
/// bundle generation, or QEMU spawn fails.
pub fn up_instance_with_report(
    req: &UpRequest,
    report: &DoctorReport,
) -> Result<UpResult, LifecycleError> {
    // 1. Validate request inputs.
    let vm_name = validate_image_name(&req.name)
        .map_err(|_| LifecycleError::InvalidVmName(req.name.clone()))?;
    if req.cpus == 0 {
        return Err(LifecycleError::QemuArgs(QemuArgError::InvalidCpus(0)));
    }
    if req.mem_gb == 0 {
        return Err(LifecycleError::QemuArgs(QemuArgError::InvalidMemoryGb(0)));
    }
    if req.ssh_port == Some(0) {
        return Err(LifecycleError::QemuArgs(QemuArgError::InvalidSshPort(0)));
    }

    // 2. Host preflight check MUST run BEFORE creating overlays or spawning QEMU.
    check_host_preflight(req.accel, report)?;

    // 3. Verify read-only base image exists and is well-formed.
    let base = load_base_image(&req.state_dir, &req.image)?;

    // 4. Create <state_dir>/instances/<vm>/ directory.
    let instances_root = req.state_dir.join("instances");
    fs::create_dir_all(&instances_root).map_err(|source| LifecycleError::Io {
        context: format!("create instances directory '{}'", instances_root.display()),
        source,
    })?;

    let instance_dir = instances_root.join(&vm_name);
    if instance_dir.exists() {
        return Err(LifecycleError::InstanceAlreadyExists {
            name: vm_name,
            path: instance_dir,
        });
    }
    fs::create_dir_all(&instance_dir).map_err(|source| LifecycleError::Io {
        context: format!("create instance directory '{}'", instance_dir.display()),
        source,
    })?;

    let ssh_port = match req.ssh_port {
        Some(port) => port,
        None => allocate_loopback_port()?,
    };

    let console_log = instance_dir.join("console.log");
    let qmp_socket = instance_dir.join("qmp.sock");
    let overlay_disk = instance_dir.join("overlay.qcow2");
    let aux_image = instance_dir.join("aux.img");
    let ambrosia_config = instance_dir.join("ambrosia-config.toml");

    let created_epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let mut record = InstanceRecord {
        name: vm_name,
        base_image: req.image.clone(),
        state: InstanceState::Creating,
        state_history: vec![InstanceState::Creating],
        pid: None,
        ssh_host: LOOPBACK_IPV4.to_string(),
        ssh_port,
        accel: req.accel,
        cpus: req.cpus,
        mem_gb: req.mem_gb,
        xlate_mode: req.xlate_mode,
        probe_vsock: req.probe_vsock,
        created_epoch_secs,
        instance_dir: instance_dir.clone(),
        console_log,
        qmp_socket,
        overlay_disk: overlay_disk.clone(),
        aux_image: aux_image.clone(),
        ambrosia_config: ambrosia_config.clone(),
    };
    record.write_to_instance_dir()?;

    // 5. Create CoW qcow2 backing-file overlay and reflink-copied aux.img.
    let overlay_start = Instant::now();
    if let Err(err) = create_qcow2_overlay(
        &req.qemu_img_bin,
        &base.disk_path,
        &base.disk_format,
        &overlay_disk,
    ) {
        mark_instance_failed(&mut record);
        return Err(err);
    }

    if let Err(err) = copy_aux_reflink_or_fallback(&base.aux_path, &aux_image) {
        mark_instance_failed(&mut record);
        return Err(err);
    }
    let overlay_elapsed_ms = overlay_start.elapsed().as_millis();

    // 6. Generate Ambrosia headless config inside the instance directory.
    let cntfrq_hz = req
        .host_cntfrq_hz
        .or(report.cntfrq_hz)
        .filter(|&hz| hz > 0)
        .unwrap_or(APPLE_SILICON_FREQ_HZ);
    let ssv_bypass = match req.xlate_mode {
        XlateMode::Force => true,
        XlateMode::Off => base.ssv_bypass,
        XlateMode::Auto => base.ssv_bypass || report.xlate_required,
    };
    let ambrosia_cfg = AmbrosiaBundleConfig::headless_27_2_1(cntfrq_hz, ssv_bypass);
    let bundle = match AmbrosiaBundle::generate(&ambrosia_cfg) {
        Ok(b) => b,
        Err(err) => {
            mark_instance_failed(&mut record);
            return Err(LifecycleError::Ambrosia(err));
        }
    };
    if let Err(source) = bundle.write_to_dir(&instance_dir) {
        mark_instance_failed(&mut record);
        return Err(LifecycleError::Io {
            context: format!("write '{}'", ambrosia_config.display()),
            source,
        });
    }

    // 7. Build verified headless QEMU arguments.
    let ambrosia_firmware =
        resolve_ambrosia_bios_path(req.bios_path.as_deref(), &req.qemu_bin, &req.state_dir);
    let qemu_cfg = QemuLaunchConfig {
        instance_name: record.name.clone(),
        instance_dir: instance_dir.clone(),
        root_disk_overlay: overlay_disk,
        aux_image,
        ambrosia_firmware,
        cpus: req.cpus,
        mem_gb: req.mem_gb,
        accel: req.accel,
        ssh_bind_host: LOOPBACK_IPV4.to_string(),
        ssh_port,
        ecid: base.ecid,
        probe_vsock: req.probe_vsock,
        vsock_guest_cid: DEFAULT_VSOCK_GUEST_CID,
    };
    let qemu_args = match build_qemu_args(&qemu_cfg) {
        Ok(args) => args,
        Err(err) => {
            mark_instance_failed(&mut record);
            return Err(LifecycleError::QemuArgs(err));
        }
    };

    // 8. Transition creating -> booting and spawn headless QEMU.
    record.state = InstanceState::Booting;
    record.state_history.push(InstanceState::Booting);
    record.write_to_instance_dir()?;

    let stderr_log_path = instance_dir.join("qemu.stderr.log");
    let stderr_file = File::create(&stderr_log_path).map_err(|source| LifecycleError::Io {
        context: format!("create '{}'", stderr_log_path.display()),
        source,
    })?;

    let mut child = match Command::new(&req.qemu_bin)
        .args(&qemu_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            mark_instance_failed(&mut record);
            return Err(LifecycleError::SpawnFailed {
                bin: req.qemu_bin.clone(),
                detail: err.to_string(),
            });
        }
    };

    let pid = child.id();
    let pid_path = instance_dir.join("qemu.pid");
    if let Err(source) = fs::write(&pid_path, format!("{pid}\n")) {
        let _ = child.kill();
        let _ = child.wait();
        mark_instance_failed(&mut record);
        return Err(LifecycleError::Io {
            context: format!("write '{}'", pid_path.display()),
            source,
        });
    }

    // Brief non-blocking check to catch immediate exec/flag errors.
    if let Ok(Some(exit_status)) = child.try_wait() {
        mark_instance_failed(&mut record);
        let stderr_preview = fs::read_to_string(&stderr_log_path).unwrap_or_default();
        return Err(LifecycleError::SpawnFailed {
            bin: req.qemu_bin.clone(),
            detail: format!(
                "QEMU exited immediately with status {exit_status}: {}",
                stderr_preview.trim()
            ),
        });
    }

    // Transition booting -> ready.
    record.pid = Some(pid);
    record.state = InstanceState::Ready;
    record.state_history.push(InstanceState::Ready);
    record.write_to_instance_dir()?;

    Ok(UpResult {
        record,
        qemu_args,
        overlay_elapsed_ms,
    })
}

fn mark_instance_failed(record: &mut InstanceRecord) {
    record.state = InstanceState::Failed;
    record.state_history.push(InstanceState::Failed);
    let _ = record.write_to_instance_dir();
}

fn create_qcow2_overlay(
    qemu_img_bin: &Path,
    base_disk: &Path,
    backing_fmt: &str,
    overlay_path: &Path,
) -> Result<(), LifecycleError> {
    let output = Command::new(qemu_img_bin)
        .arg("create")
        .arg("-f")
        .arg("qcow2")
        .arg("-b")
        .arg(base_disk)
        .arg("-F")
        .arg(backing_fmt)
        .arg(overlay_path)
        .output()
        .map_err(|err| LifecycleError::OverlayFailed {
            bin: qemu_img_bin.to_path_buf(),
            exit_code: None,
            detail: err.to_string(),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(LifecycleError::OverlayFailed {
            bin: qemu_img_bin.to_path_buf(),
            exit_code: output.status.code(),
            detail,
        });
    }

    Ok(())
}

fn copy_aux_reflink_or_fallback(base_aux: &Path, dest_aux: &Path) -> Result<(), LifecycleError> {
    // Prefer filesystem CoW reflink on Linux (Btrfs/XFS) via `cp --reflink=auto`.
    let reflink_ok = Command::new("cp")
        .arg("--reflink=auto")
        .arg(base_aux)
        .arg(dest_aux)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    if !reflink_ok {
        fs::copy(base_aux, dest_aux).map_err(|source| LifecycleError::Io {
            context: format!(
                "copy aux image '{}' -> '{}'",
                base_aux.display(),
                dest_aux.display()
            ),
            source,
        })?;
    }

    // Ensure the per-instance copy is writable (the base image is 0444 read-only).
    let perms = fs::Permissions::from_mode(0o644);
    fs::set_permissions(dest_aux, perms).map_err(|source| LifecycleError::Io {
        context: format!("chmod 0644 '{}'", dest_aux.display()),
        source,
    })?;

    Ok(())
}

/// Lists all VM instances under `<state_dir>/instances/`, checking live PID status.
///
/// # Errors
/// Returns [`LifecycleError::Io`] if `<state_dir>/instances/` cannot be read.
pub fn list_instances(state_dir: &Path) -> Result<Vec<InstanceStatus>, LifecycleError> {
    let instances_root = state_dir.join("instances");
    if !instances_root.is_dir() {
        return Ok(Vec::new());
    }

    let entries = fs::read_dir(&instances_root).map_err(|source| LifecycleError::Io {
        context: format!("read instances directory '{}'", instances_root.display()),
        source,
    })?;

    let mut statuses = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|source| LifecycleError::Io {
            context: format!("iterate instances directory '{}'", instances_root.display()),
            source,
        })?;
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let json_path = dir.join("instance.json");
        if !json_path.is_file() {
            continue;
        }
        if let Ok(status) = load_instance_status(&dir) {
            statuses.push(status);
        }
    }

    statuses.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(statuses)
}

fn load_instance_status(instance_dir: &Path) -> Result<InstanceStatus, LifecycleError> {
    let json_path = instance_dir.join("instance.json");
    let raw = fs::read_to_string(&json_path).map_err(|source| LifecycleError::Io {
        context: format!("read '{}'", json_path.display()),
        source,
    })?;

    let name = extract_json_string(&raw, "name").unwrap_or_else(|| {
        instance_dir
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    });
    let base_image = extract_json_string(&raw, "base_image").unwrap_or_default();
    let stored_state = extract_json_string(&raw, "state")
        .and_then(|s| InstanceState::parse(&s))
        .unwrap_or(InstanceState::Stopped);
    let pid = extract_json_u64(&raw, "pid")
        .and_then(|v| u32::try_from(v).ok())
        .or_else(|| read_pid_file(&instance_dir.join("qemu.pid")));
    let ssh_host =
        extract_json_string(&raw, "ssh_host").unwrap_or_else(|| LOOPBACK_IPV4.to_string());
    let ssh_port = extract_json_u64(&raw, "ssh_port")
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(0);
    let accel = extract_json_string(&raw, "accel")
        .and_then(|s| Accel::from_cli_str(&s).ok())
        .unwrap_or(Accel::Kvm);
    let cpus = extract_json_u64(&raw, "cpus")
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(DEFAULT_CPUS);
    let mem_gb = extract_json_u64(&raw, "mem_gb")
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(DEFAULT_MEM_GB);
    let console_log = extract_json_string(&raw, "console_log")
        .map_or_else(|| instance_dir.join("console.log"), PathBuf::from);
    let qmp_socket = extract_json_string(&raw, "qmp_socket")
        .map_or_else(|| instance_dir.join("qmp.sock"), PathBuf::from);

    let alive = pid.is_some_and(is_pid_alive);
    let state = match (stored_state, alive) {
        (InstanceState::Failed, false) => InstanceState::Failed,
        (InstanceState::Ready | InstanceState::Booting | InstanceState::Creating, false) => {
            InstanceState::Stopped
        }
        (other, _) => other,
    };

    Ok(InstanceStatus {
        name,
        base_image,
        state,
        alive,
        pid,
        ssh_host,
        ssh_port,
        accel,
        cpus,
        mem_gb,
        console_log,
        qmp_socket,
    })
}

/// Formats a list of [`InstanceStatus`] entries as an aligned human-readable ASCII table.
#[must_use]
pub fn format_status_table(instances: &[InstanceStatus]) -> String {
    if instances.is_empty() {
        return "No VM instances found.\n".to_string();
    }

    let headers = [
        "NAME", "IMAGE", "STATE", "PID", "ACCEL", "SSH", "CPUS", "MEM",
    ];
    let rows: Vec<[String; 8]> = instances
        .iter()
        .map(|inst| {
            [
                inst.name.clone(),
                inst.base_image.clone(),
                inst.state.as_str().to_string(),
                inst.pid.map_or_else(|| "-".to_string(), |p| p.to_string()),
                inst.accel.as_str().to_string(),
                format!("{}:{}", inst.ssh_host, inst.ssh_port),
                inst.cpus.to_string(),
                format!("{}G", inst.mem_gb),
            ]
        })
        .collect();

    let mut widths = [0usize; 8];
    for (i, h) in headers.iter().enumerate() {
        widths[i] = h.len();
    }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{:<w0$} | {:<w1$} | {:<w2$} | {:<w3$} | {:<w4$} | {:<w5$} | {:<w6$} | {:<w7$}\n",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        headers[5],
        headers[6],
        headers[7],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
        w4 = widths[4],
        w5 = widths[5],
        w6 = widths[6],
        w7 = widths[7],
    ));
    out.push_str(&format!(
        "{}-+-{}-+-{}-+-{}-+-{}-+-{}-+-{}-+-{}\n",
        "-".repeat(widths[0]),
        "-".repeat(widths[1]),
        "-".repeat(widths[2]),
        "-".repeat(widths[3]),
        "-".repeat(widths[4]),
        "-".repeat(widths[5]),
        "-".repeat(widths[6]),
        "-".repeat(widths[7]),
    ));

    for row in &rows {
        out.push_str(&format!(
            "{:<w0$} | {:<w1$} | {:<w2$} | {:<w3$} | {:<w4$} | {:<w5$} | {:<w6$} | {:<w7$}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            row[6],
            row[7],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
            w5 = widths[5],
            w6 = widths[6],
            w7 = widths[7],
        ));
    }

    out
}

/// Formats a list of [`InstanceStatus`] entries as deterministic pretty-printed JSON.
#[must_use]
pub fn format_status_json(instances: &[InstanceStatus]) -> String {
    if instances.is_empty() {
        return "[]\n".to_string();
    }

    let mut out = String::from("[\n");
    for (idx, inst) in instances.iter().enumerate() {
        let pid_json = inst
            .pid
            .map_or_else(|| "null".to_string(), |p| p.to_string());
        out.push_str(&format!(
            "  {{\n    \"name\": {},\n    \"base_image\": {},\n    \"state\": {},\n    \"alive\": {},\n    \"pid\": {},\n    \"ssh_host\": {},\n    \"ssh_port\": {},\n    \"accel\": {},\n    \"cpus\": {},\n    \"mem_gb\": {},\n    \"console_log\": {},\n    \"qmp_socket\": {}\n  }}",
            json_string(&inst.name),
            json_string(&inst.base_image),
            json_string(inst.state.as_str()),
            inst.alive,
            pid_json,
            json_string(&inst.ssh_host),
            inst.ssh_port,
            json_string(inst.accel.as_str()),
            inst.cpus,
            inst.mem_gb,
            json_string(&inst.console_log.to_string_lossy()),
            json_string(&inst.qmp_socket.to_string_lossy()),
        ));
        if idx + 1 < instances.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("]\n");
    out
}

/// Cleanly shuts down a VM instance and removes `<state_dir>/instances/<vm>/`
/// without ever touching `<state_dir>/images/<base>/`.
///
/// Shutdown sequence:
/// 1. If `qmp.sock` exists, send QMP `qmp_capabilities` + `quit` (and wait briefly).
/// 2. If still alive, send `SIGTERM` and wait up to `req.graceful_timeout`.
/// 3. If still alive, escalate to `SIGKILL` and verify termination.
/// 4. Recursively remove `<state_dir>/instances/<vm>/`.
///
/// # Errors
/// Returns [`LifecycleError::InstanceNotFound`], [`LifecycleError::DestroyFailed`],
/// or [`LifecycleError::Io`].
pub fn destroy_instance(req: &DestroyRequest) -> Result<DestroyResult, LifecycleError> {
    let vm_name = validate_image_name(&req.name)
        .map_err(|_| LifecycleError::InvalidVmName(req.name.clone()))?;

    let instance_dir = req.state_dir.join("instances").join(&vm_name);
    if !instance_dir.is_dir() {
        return Err(LifecycleError::InstanceNotFound {
            name: vm_name,
            path: instance_dir,
        });
    }

    let pid = read_pid_file(&instance_dir.join("qemu.pid")).or_else(|| {
        fs::read_to_string(instance_dir.join("instance.json"))
            .ok()
            .and_then(|raw| extract_json_u64(&raw, "pid"))
            .and_then(|v| u32::try_from(v).ok())
    });

    let qmp_socket = instance_dir.join("qmp.sock");
    let mut qmp_attempted = false;
    let mut terminated_gracefully = true;
    let mut forced_kill = false;

    if let Some(pid) = pid
        && is_pid_alive(pid)
    {
        // Step 1: Attempt QMP quit if qmp.sock is present.
        if qmp_socket.exists() {
            qmp_attempted = true;
            let _ = send_qmp_quit(&qmp_socket);
            let qmp_wait = req.graceful_timeout.min(Duration::from_millis(500));
            let _ = wait_for_pid_exit(pid, qmp_wait);
        }

        // Step 2: Send SIGTERM if still alive.
        if is_pid_alive(pid) {
            let _ = send_signal(pid, "-TERM");
            let term_wait = if req.force {
                req.graceful_timeout.min(Duration::from_millis(300))
            } else {
                req.graceful_timeout
            };
            if !wait_for_pid_exit(pid, term_wait) {
                // Step 3: Escalate to SIGKILL.
                terminated_gracefully = false;
                forced_kill = true;
                let _ = send_signal(pid, "-KILL");
                if !wait_for_pid_exit(pid, Duration::from_secs(2)) {
                    return Err(LifecycleError::DestroyFailed {
                        name: vm_name,
                        reason: format!("QEMU process {pid} survived SIGKILL"),
                    });
                }
            }
        }
    }

    // Step 4: Remove instance directory completely; NEVER touch <state_dir>/images/.
    fs::remove_dir_all(&instance_dir).map_err(|source| LifecycleError::Io {
        context: format!("remove instance directory '{}'", instance_dir.display()),
        source,
    })?;

    Ok(DestroyResult {
        name: vm_name,
        pid,
        qmp_attempted,
        terminated_gracefully,
        forced_kill,
        instance_dir_removed: !instance_dir.exists(),
    })
}

/// Checks whether a Unix process ID is currently alive (and not a zombie `Z`).
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    // `ps -o stat= -p <pid>` works on both Linux and macOS and distinguishes
    // zombie (`Z`) processes from live processes, unlike raw `kill -0`.
    if let Ok(output) = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if !output.status.success() {
            return false;
        }
        let stat = String::from_utf8_lossy(&output.stdout);
        let trimmed = stat.trim();
        return !trimmed.is_empty() && !trimmed.starts_with('Z');
    }

    // Fallback to `kill -0 <pid>` if `ps` is unavailable.
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn send_signal(pid: u32, signal: &str) -> bool {
    Command::new("kill")
        .args([signal, &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !is_pid_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn send_qmp_quit(socket_path: &Path) -> io::Result<()> {
    let mut stream = UnixStream::connect(socket_path)?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    stream.write_all(b"{\"execute\":\"qmp_capabilities\"}\n{\"execute\":\"quit\"}\nquit\n")?;
    stream.flush()?;
    Ok(())
}

fn read_pid_file(path: &Path) -> Option<u32> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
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
