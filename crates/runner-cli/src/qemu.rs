// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verified headless `qemu-system-aarch64 -machine vmapple` argument builder.
//!
//! Enforces the headless server invariants for `arm-mac-kvm` (QEMU 11.2.0 + Ambrosia 0.1.5):
//! - Uses `-machine vmapple,uuid=<ecid>` (or `-machine vmapple` when ECID is absent).
//! - Uses `-accel kvm -cpu host` for KVM and `-accel tcg -cpu max,sme=off` for TCG.
//! - Always passes `-display none -nodefaults`, `-serial file:<instance_dir>/console.log`,
//!   and `-monitor unix:<instance_dir>/qmp.sock,server,nowait`.
//! - Explicitly omits `-nographic` to avoid QEMU's `mon:stdio` conflict.
//! - Loads Ambrosia firmware via `-bios <ambrosia_firmware>` and wires both pflash
//!   and `vmapple-virtio-blk-pci` (`aux` and `root`) drives with `file.locking=off`.
//! - Restricts `virtio-net-pci` (`romfile=`) user-mode SSH port forwarding strictly to
//!   loopback `127.0.0.1:<ssh_port>` (never `0.0.0.0`).
//! - Emits `vhost-vsock-pci` only when `probe_vsock` is explicitly enabled.
//! - Emits zero `reims-vgpu`, `mac-pvg`, or Vulkan flags.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

/// Default `qemu-system-aarch64` executable name resolved via `PATH`.
pub const DEFAULT_QEMU_BIN: &str = "qemu-system-aarch64";

/// Default `qemu-img` executable name resolved via `PATH`.
pub const DEFAULT_QEMU_IMG_BIN: &str = "qemu-img";

/// Default Ambrosia firmware filename when no host-stack path is resolved.
pub const DEFAULT_AMBROSIA_BIOS: &str = "ambrosia.bin";

/// Required loopback IPv4 bind address for user-mode SSH forwarding.
pub const LOOPBACK_IPV4: &str = "127.0.0.1";

/// Default guest CID used when `--probe-vsock` is explicitly enabled.
pub const DEFAULT_VSOCK_GUEST_CID: u32 = 3;

/// QEMU virtualization accelerator mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accel {
    /// Hardware-assisted ARM64 Linux KVM (`-accel kvm -cpu host`).
    Kvm,
    /// Software emulation fallback (`-accel tcg -cpu max,sme=off`).
    Tcg,
}

impl Accel {
    /// Parses CLI `--accel` value (`kvm` | `tcg`).
    ///
    /// # Errors
    /// Returns [`QemuArgError::InvalidAccel`] for unrecognized values.
    pub fn from_cli_str(value: &str) -> Result<Self, QemuArgError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "kvm" => Ok(Self::Kvm),
            "tcg" => Ok(Self::Tcg),
            other => Err(QemuArgError::InvalidAccel(other.to_string())),
        }
    }

    /// Returns canonical lowercase CLI/JSON identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Tcg => "tcg",
        }
    }
}

impl fmt::Display for Accel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Discard/TRIM policy for the root `virtio-blk` drive (`discard=<mode>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskDiscard {
    /// Forward guest discard/TRIM requests to unmap host blocks (default).
    #[default]
    Unmap,
    /// Ignore guest discard/TRIM requests.
    Ignore,
}

impl DiskDiscard {
    /// Parses CLI `--discard` value (`unmap` | `ignore`).
    ///
    /// # Errors
    /// Returns [`QemuArgError::InvalidDiskDiscard`] for unrecognized values.
    pub fn from_cli_str(value: &str) -> Result<Self, QemuArgError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "unmap" => Ok(Self::Unmap),
            "ignore" => Ok(Self::Ignore),
            other => Err(QemuArgError::InvalidDiskDiscard(other.to_string())),
        }
    }

    /// Returns canonical lowercase QEMU/CLI identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unmap => "unmap",
            Self::Ignore => "ignore",
        }
    }
}

impl fmt::Display for DiskDiscard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Host page-cache mode for the root `virtio-blk` drive (`cache=<mode>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskCache {
    /// Host page cache writeback (default; safe on ext4, tmpfs, and overlayfs).
    #[default]
    Writeback,
    /// Direct host I/O bypassing host page cache (`O_DIRECT`; opt-in).
    None,
    /// Ignore guest flush requests for maximum ephemeral CI speed (data-loss risk on crash).
    Unsafe,
}

impl DiskCache {
    /// Parses CLI `--disk-cache` value (`writeback` | `none` | `unsafe`).
    ///
    /// # Errors
    /// Returns [`QemuArgError::InvalidDiskCache`] for unrecognized values.
    pub fn from_cli_str(value: &str) -> Result<Self, QemuArgError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "writeback" => Ok(Self::Writeback),
            "none" => Ok(Self::None),
            "unsafe" => Ok(Self::Unsafe),
            other => Err(QemuArgError::InvalidDiskCache(other.to_string())),
        }
    }

    /// Returns canonical lowercase QEMU/CLI identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Writeback => "writeback",
            Self::None => "none",
            Self::Unsafe => "unsafe",
        }
    }
}

impl fmt::Display for DiskCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Loopback-only TCP port forwarding specification (`127.0.0.1:<host_port>-:<guest_port>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortForward {
    /// Host loopback TCP port on `127.0.0.1` (`1..=65535`).
    pub host_port: u16,
    /// Guest TCP port (`1..=65535`).
    pub guest_port: u16,
}

impl PortForward {
    /// Parses a `<HOST_PORT>:<GUEST_PORT>` CLI specification.
    ///
    /// # Errors
    /// Returns [`QemuArgError::InvalidPortForward`] if malformed or either port is `0`.
    pub fn from_cli_str(value: &str) -> Result<Self, QemuArgError> {
        let trimmed = value.trim();
        let mut parts = trimmed.split(':');
        let (Some(host_str), Some(guest_str), None) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(QemuArgError::InvalidPortForward(format!(
                "'{value}' (expected HOST_PORT:GUEST_PORT)"
            )));
        };
        let host_port = host_str.parse::<u16>().map_err(|_| {
            QemuArgError::InvalidPortForward(format!("'{value}' (invalid host port '{host_str}')"))
        })?;
        let guest_port = guest_str.parse::<u16>().map_err(|_| {
            QemuArgError::InvalidPortForward(format!(
                "'{value}' (invalid guest port '{guest_str}')"
            ))
        })?;
        if host_port == 0 || guest_port == 0 {
            return Err(QemuArgError::InvalidPortForward(format!(
                "'{value}' (ports must be 1..=65535)"
            )));
        }
        Ok(Self {
            host_port,
            guest_port,
        })
    }
}

impl fmt::Display for PortForward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host_port, self.guest_port)
    }
}

/// Validation errors returned by [`validate_qemu_config`] and [`build_qemu_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QemuArgError {
    /// Unrecognized `--accel` mode.
    InvalidAccel(String),
    /// Unrecognized `--discard` mode.
    InvalidDiskDiscard(String),
    /// Unrecognized `--disk-cache` mode.
    InvalidDiskCache(String),
    /// Malformed or zero `--port-forward` specification.
    InvalidPortForward(String),
    /// Duplicate host port across `--port-forward` entries.
    DuplicateHostPort(u16),
    /// A `--port-forward` host port collides with `--ssh-port`.
    PortForwardSshCollision(u16),
    /// vCPU count must be non-zero.
    InvalidCpus(u32),
    /// Memory size in GiB must be non-zero.
    InvalidMemoryGb(u32),
    /// SSH host forwarding port must be non-zero.
    InvalidSshPort(u16),
    /// SSH host forwarding address must be strictly loopback (`127.0.0.1`).
    NonLoopbackBind(String),
    /// Invalid or unsafe `vhost-vsock-pci` guest CID (must be `>= 3`).
    InvalidVsockCid(u32),
    /// Empty or unsafe path (e.g. containing commas or control characters).
    InvalidPath {
        /// Configuration field name.
        field: &'static str,
        /// Validation failure reason.
        reason: String,
    },
    /// Empty or unsafe instance name.
    InvalidInstanceName(String),
}

impl fmt::Display for QemuArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAccel(val) => {
                write!(f, "invalid accelerator '{val}' (expected 'kvm' or 'tcg')")
            }
            Self::InvalidDiskDiscard(val) => {
                write!(
                    f,
                    "invalid --discard '{val}' (expected 'unmap' or 'ignore')"
                )
            }
            Self::InvalidDiskCache(val) => {
                write!(
                    f,
                    "invalid --disk-cache '{val}' (expected 'writeback', 'none', or 'unsafe')"
                )
            }
            Self::InvalidPortForward(val) => {
                write!(f, "invalid --port-forward {val}")
            }
            Self::DuplicateHostPort(port) => {
                write!(f, "duplicate --port-forward host port {port}")
            }
            Self::PortForwardSshCollision(port) => {
                write!(
                    f,
                    "--port-forward host port {port} collides with SSH host port {port}"
                )
            }
            Self::InvalidCpus(cpus) => {
                write!(f, "invalid vCPU count {cpus} (must be >= 1)")
            }
            Self::InvalidMemoryGb(mem) => {
                write!(f, "invalid memory size {mem} GiB (must be >= 1)")
            }
            Self::InvalidSshPort(port) => {
                write!(f, "invalid SSH port {port} (must be 1..=65535)")
            }
            Self::NonLoopbackBind(host) => write!(
                f,
                "refusing non-loopback SSH bind address '{host}' (only '{LOOPBACK_IPV4}' is permitted)"
            ),
            Self::InvalidVsockCid(cid) => {
                write!(f, "invalid vsock guest CID {cid} (must be >= 3)")
            }
            Self::InvalidPath { field, reason } => {
                write!(f, "invalid QEMU path for '{field}': {reason}")
            }
            Self::InvalidInstanceName(name) => {
                write!(f, "invalid QEMU instance name '{name}'")
            }
        }
    }
}

impl std::error::Error for QemuArgError {}

/// Complete launch specification for headless `qemu-system-aarch64 -machine vmapple`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuLaunchConfig {
    /// Safe VM instance name passed to `-name`.
    pub instance_name: String,
    /// Per-instance runtime directory holding `console.log` and `qmp.sock`.
    pub instance_dir: PathBuf,
    /// Ephemeral CoW `qcow2` overlay disk path.
    pub root_disk_overlay: PathBuf,
    /// Ephemeral CoW `aux.img` path wired to pflash and aux `vmapple-virtio-blk-pci`.
    pub aux_image: PathBuf,
    /// Path to Ambrosia firmware binary passed to `-bios <path>`.
    pub ambrosia_firmware: PathBuf,
    /// Number of guest vCPUs (`-smp <cpus>`).
    pub cpus: u32,
    /// Guest RAM in GiB (`-m <mem_gb>G`).
    pub mem_gb: u32,
    /// Virtualization accelerator (`Kvm` or `Tcg`).
    pub accel: Accel,
    /// Host IPv4 address for SSH port forwarding (MUST be `127.0.0.1`).
    pub ssh_bind_host: String,
    /// Host TCP port forwarded to guest port `22`.
    pub ssh_port: u16,
    /// Additional loopback-only TCP port forwards (`127.0.0.1:<host>-:<guest>`).
    pub port_forwards: Vec<PortForward>,
    /// Discard/TRIM policy for the root `virtio-blk` drive (`unmap` | `ignore`).
    pub disk_discard: DiskDiscard,
    /// Host page-cache mode for the root `virtio-blk` drive (`writeback` | `none` | `unsafe`).
    pub disk_cache: DiskCache,
    /// Optional canonical ECID string passed via `-machine vmapple,uuid=<ecid>`.
    pub ecid: Option<String>,
    /// When `true`, attaches optional `vhost-vsock-pci` device for diagnostics.
    pub probe_vsock: bool,
    /// Guest CID for `vhost-vsock-pci` when `probe_vsock` is `true` (default `3`).
    pub vsock_guest_cid: u32,
}

impl QemuLaunchConfig {
    /// Returns the per-instance PL011 serial log path (`<instance_dir>/console.log`).
    #[must_use]
    pub fn console_log_path(&self) -> PathBuf {
        self.instance_dir.join("console.log")
    }

    /// Returns the per-instance monitor/QMP Unix socket path (`<instance_dir>/qmp.sock`).
    #[must_use]
    pub fn qmp_socket_path(&self) -> PathBuf {
        self.instance_dir.join("qmp.sock")
    }
}

/// Validates all headless QEMU launch parameters before constructing arguments.
///
/// # Errors
/// Returns [`QemuArgError`] if any parameter is zero, non-loopback, empty, or
/// contains characters that would corrupt QEMU option syntax.
pub fn validate_qemu_config(cfg: &QemuLaunchConfig) -> Result<(), QemuArgError> {
    if cfg.instance_name.trim().is_empty()
        || cfg
            .instance_name
            .chars()
            .any(|c| c == ',' || c.is_control() || c.is_whitespace())
    {
        return Err(QemuArgError::InvalidInstanceName(cfg.instance_name.clone()));
    }

    if cfg.cpus == 0 {
        return Err(QemuArgError::InvalidCpus(0));
    }

    if cfg.mem_gb == 0 {
        return Err(QemuArgError::InvalidMemoryGb(0));
    }

    if cfg.ssh_port == 0 {
        return Err(QemuArgError::InvalidSshPort(0));
    }

    if cfg.ssh_bind_host != LOOPBACK_IPV4 {
        return Err(QemuArgError::NonLoopbackBind(cfg.ssh_bind_host.clone()));
    }

    let mut seen_host_ports = HashSet::with_capacity(cfg.port_forwards.len());
    for pf in &cfg.port_forwards {
        if pf.host_port == 0 || pf.guest_port == 0 {
            return Err(QemuArgError::InvalidPortForward(format!(
                "'{pf}' (ports must be 1..=65535)"
            )));
        }
        if pf.host_port == cfg.ssh_port {
            return Err(QemuArgError::PortForwardSshCollision(pf.host_port));
        }
        if !seen_host_ports.insert(pf.host_port) {
            return Err(QemuArgError::DuplicateHostPort(pf.host_port));
        }
    }

    if cfg.probe_vsock && cfg.vsock_guest_cid < 3 {
        return Err(QemuArgError::InvalidVsockCid(cfg.vsock_guest_cid));
    }

    validate_qemu_path("instance_dir", &cfg.instance_dir)?;
    validate_qemu_path("root_disk_overlay", &cfg.root_disk_overlay)?;
    validate_qemu_path("aux_image", &cfg.aux_image)?;
    validate_qemu_path("ambrosia_firmware", &cfg.ambrosia_firmware)?;

    Ok(())
}

fn validate_qemu_path(field: &'static str, path: &Path) -> Result<String, QemuArgError> {
    let text = path.to_str().ok_or_else(|| QemuArgError::InvalidPath {
        field,
        reason: "path is not valid UTF-8".to_string(),
    })?;

    if text.trim().is_empty() {
        return Err(QemuArgError::InvalidPath {
            field,
            reason: "path must not be empty".to_string(),
        });
    }

    if text.contains(',') || text.contains('\n') || text.contains('\r') || text.contains('\0') {
        return Err(QemuArgError::InvalidPath {
            field,
            reason: format!("path '{text}' contains forbidden delimiter or control character"),
        });
    }

    Ok(text.to_string())
}

/// Builds verified headless `qemu-system-aarch64` arguments for QEMU 11.2.0 `-machine vmapple`.
///
/// Guarantees:
/// - `-machine vmapple,uuid=<ecid>` (or `-machine vmapple` when `cfg.ecid` is absent).
/// - `-accel kvm -cpu host` for KVM and `-accel tcg -cpu max,sme=off` for TCG.
/// - `-display none -nodefaults`, `-serial file:<instance_dir>/console.log`, and
///   `-monitor unix:<instance_dir>/qmp.sock,server,nowait`.
/// - Explicitly omits `-nographic` to prevent `mon:stdio` conflict.
/// - Passes `-bios <ambrosia_firmware>`, pflash drives (`aux` raw + `root` qcow2 readonly),
///   and `vmapple-virtio-blk-pci` (`aux` and `root`) drives with `file.locking=off`.
/// - Restricts `virtio-net-pci` (`romfile=`) `hostfwd` strictly to `127.0.0.1:<port>-:22`.
/// - Emits `vhost-vsock-pci` only when `cfg.probe_vsock` is `true`.
/// - Emits zero `reims-vgpu`, `mac-pvg`, or Vulkan flags.
///
/// # Errors
/// Returns [`QemuArgError`] if [`validate_qemu_config`] fails.
pub fn build_qemu_args(cfg: &QemuLaunchConfig) -> Result<Vec<String>, QemuArgError> {
    validate_qemu_config(cfg)?;

    let console_log = validate_qemu_path("console_log", &cfg.console_log_path())?;
    let qmp_sock = validate_qemu_path("qmp_socket", &cfg.qmp_socket_path())?;
    let root_overlay = validate_qemu_path("root_disk_overlay", &cfg.root_disk_overlay)?;
    let aux_image = validate_qemu_path("aux_image", &cfg.aux_image)?;
    let ambrosia_firmware = validate_qemu_path("ambrosia_firmware", &cfg.ambrosia_firmware)?;

    let mut args = Vec::with_capacity(40);

    // Instance identity and Apple vmapple machine type (QEMU 11.2.0).
    args.push("-name".to_string());
    args.push(cfg.instance_name.clone());

    let machine = match cfg.ecid.as_deref().map(str::trim).filter(|s| {
        !s.is_empty() && !s.contains(',') && !s.chars().any(|c| c.is_control() || c.is_whitespace())
    }) {
        Some(ecid) => format!("vmapple,uuid={ecid}"),
        None => "vmapple".to_string(),
    };
    args.push("-machine".to_string());
    args.push(machine);

    // Accelerator and CPU model.
    match cfg.accel {
        Accel::Kvm => {
            args.push("-accel".to_string());
            args.push("kvm".to_string());
            args.push("-cpu".to_string());
            args.push("host".to_string());
        }
        Accel::Tcg => {
            args.push("-accel".to_string());
            args.push("tcg".to_string());
            args.push("-cpu".to_string());
            args.push("max,sme=off".to_string());
        }
    }

    // Compute and memory sizing.
    args.push("-smp".to_string());
    args.push(cfg.cpus.to_string());

    args.push("-m".to_string());
    args.push(format!("{}G", cfg.mem_gb));

    // Strictly headless display + no defaults + file-backed PL011 serial + Unix monitor socket.
    // Intentionally omits `-nographic` to avoid QEMU's `mon:stdio` conflict.
    args.push("-display".to_string());
    args.push("none".to_string());

    args.push("-nodefaults".to_string());

    args.push("-serial".to_string());
    args.push(format!("file:{console_log}"));

    args.push("-monitor".to_string());
    args.push(format!("unix:{qmp_sock},server,nowait"));

    // Ambrosia 0.1.5 firmware image.
    args.push("-bios".to_string());
    args.push(ambrosia_firmware);

    // pflash drives required by Ambrosia 0.1.5 + QEMU 11.2.0 vmapple.
    args.push("-drive".to_string());
    args.push(format!(
        "file={aux_image},if=pflash,format=raw,file.locking=off"
    ));

    args.push("-drive".to_string());
    args.push(format!(
        "file={root_overlay},if=pflash,format=qcow2,readonly=on,file.locking=off"
    ));

    // Auxiliary storage wired to Apple virtio-blk aux variant.
    args.push("-drive".to_string());
    args.push(format!(
        "file={aux_image},if=none,id=aux,format=raw,file.locking=off"
    ));

    args.push("-device".to_string());
    args.push("vmapple-virtio-blk-pci,drive=aux,variant=aux".to_string());

    // Ephemeral CoW qcow2 root disk overlay wired to Apple virtio-blk root variant.
    args.push("-drive".to_string());
    args.push(format!(
        "file={root_overlay},if=none,id=root,format=qcow2,discard={},cache={},file.locking=off",
        cfg.disk_discard.as_str(),
        cfg.disk_cache.as_str(),
    ));

    args.push("-device".to_string());
    args.push("vmapple-virtio-blk-pci,drive=root,variant=root".to_string());

    // Loopback-only user-mode networking for SSH control plane and optional extra port forwards.
    let mut netdev = format!(
        "user,id=net0,hostfwd=tcp:{LOOPBACK_IPV4}:{}-:22",
        cfg.ssh_port
    );
    for pf in &cfg.port_forwards {
        let _ = write!(
            netdev,
            ",hostfwd=tcp:{LOOPBACK_IPV4}:{}-:{}",
            pf.host_port, pf.guest_port
        );
    }
    args.push("-netdev".to_string());
    args.push(netdev);

    args.push("-device".to_string());
    args.push("virtio-net-pci,netdev=net0,romfile=".to_string());

    // Optional vsock diagnostic probe device.
    if cfg.probe_vsock {
        args.push("-device".to_string());
        args.push(format!("vhost-vsock-pci,guest-cid={}", cfg.vsock_guest_cid));
    }

    Ok(args)
}
