// SPDX-License-Identifier: MIT OR Apache-2.0

//! Linux-native IPSW restore pipeline (`reims-restore` subprocess, synthetic
//! `ECID`/`aux.img`, pre-seal `xlate` staging, and PL011 SSH bootstrap).
//!
//! # Safety & Licensing Architecture
//! - `reims-restore` is invoked strictly as an external subprocess via
//!   `std::process::Command` (never linked as a Rust library dependency).
//! - Sealed APFS volumes are never mounted or mutated read-write from Linux.
//!   Instead, when `xlate` is required, userland Mach-Os and `dyld_shared_cache`
//!   files are staged and translated **before** `reims-restore` seals the disk
//!   image (pre-seal `xlate` staging contract).
//! - All work occurs inside an atomic staging directory
//!   `<state_dir>/.staging/<name>-<pid>-<nonce>/` guarded by an RAII rollback
//!   drop guard that deletes all partial files on any error prior to the final
//!   atomic `fs::rename` into `<state_dir>/images/<name>/`.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xlate::macho::{FAT_CIGAM, FAT_MAGIC, FAT_MAGIC_64, MH_MAGIC_64};
use xlate::{
    DyldTranslateOptions, XlateError, is_dyld_shared_cache_magic, translate_dyld_cache_file,
    translate_macho_in_place,
};

use crate::import::{
    DiskFormat, HostXlatePolicy, ImportError, detect_disk_format, validate_image_name,
};
use crate::provision::{
    ProvisionConfig, ProvisionError, ProvisionTranscript, load_ssh_pubkey_from_file,
    run_pl011_single_user_provision,
};

/// Default external `reims-restore` binary name looked up on `PATH`.
pub const DEFAULT_REIMS_RESTORE_BIN: &str = "reims-restore";

/// Synthetic `aux.img` magic header (`AMKVAUX1` — never uses Apple magic bytes).
const SYNTHETIC_AUX_MAGIC: &[u8; 8] = b"AMKVAUX1";

/// Size of generated synthetic `aux.img` NVRAM defaults blob when `reims-restore`
/// does not emit one directly.
const SYNTHETIC_AUX_SIZE: usize = 4096;

/// ZIP local file header signature (`PK\x03\x04`).
const ZIP_LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];

/// ZIP central directory file header signature (`PK\x01\x02`).
const ZIP_CENTRAL_DIR_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];

/// ZIP end-of-central-directory signature (`PK\x05\x06`).
const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];

/// Monotonic nonce counter for unique atomic staging directories.
static STAGING_NONCE: AtomicU64 = AtomicU64::new(1);

/// Controls whether pre-seal `xlate` translation is applied to staged IPSW payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XlateMode {
    /// Apply `xlate` automatically when the host policy requires it
    /// (`HostXlatePolicy::Arm64XlateRequired`).
    Auto,
    /// Always apply pre-seal `xlate` translation regardless of host policy.
    Force,
    /// Disable pre-seal `xlate` translation (for native Apple Silicon or allowlisted PAC hosts).
    Off,
}

impl XlateMode {
    /// Parses CLI `--xlate` value (`auto` | `force` | `off`).
    ///
    /// # Errors
    /// Returns [`RestoreError::InvalidArgument`] for unrecognized values.
    pub fn from_cli_str(value: &str) -> Result<Self, RestoreError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "force" => Ok(Self::Force),
            "off" => Ok(Self::Off),
            other => Err(RestoreError::InvalidArgument(format!(
                "invalid --xlate '{other}' (expected 'auto', 'force', or 'off')"
            ))),
        }
    }

    /// Returns canonical lowercase CLI string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Force => "force",
            Self::Off => "off",
        }
    }

    /// Evaluates whether pre-seal `xlate` translation should run for the given host policy.
    #[must_use]
    pub const fn should_apply(self, host_policy: HostXlatePolicy) -> bool {
        match self {
            Self::Force => true,
            Self::Off => false,
            Self::Auto => host_policy.xlate_required(),
        }
    }
}

impl fmt::Display for XlateMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured errors returned by [`restore_ipsw`].
#[derive(Debug)]
pub enum RestoreError {
    /// CLI or configuration argument error.
    InvalidArgument(String),
    /// Invalid or unsafe base image name.
    InvalidImageName(String),
    /// IPSW file does not exist or is not a regular file.
    MissingIpsw(PathBuf),
    /// IPSW archive failed ZIP integrity verification or contains unsafe paths.
    InvalidIpsw {
        /// Path to the IPSW file.
        path: PathBuf,
        /// Reason integrity validation failed.
        reason: String,
    },
    /// IPSW archive does not contain `BuildManifest.plist`.
    MissingBuildManifest(PathBuf),
    /// `BuildManifest.plist` is missing `ProductBuildVersion` or `ProductVersion`.
    InvalidBuildManifest {
        /// Path to the IPSW file.
        path: PathBuf,
        /// Reason manifest parsing failed.
        reason: String,
    },
    /// Target base image directory already exists in `<state_dir>/images/<name>/`.
    ImageAlreadyExists(PathBuf),
    /// Provided SSH public key failed validation.
    InvalidSshPubkey(ProvisionError),
    /// Pre-seal `xlate` translation of a staged Mach-O or `dyld_shared_cache` failed.
    XlateFailed {
        /// Staged payload file being translated.
        path: PathBuf,
        /// Underlying translator error.
        source: XlateError,
    },
    /// External `reims-restore` subprocess failed to spawn or exited non-zero.
    ReimsRestoreFailed {
        /// Invoked binary path.
        bin: PathBuf,
        /// Optional exit code (`None` if failed to spawn or terminated by signal).
        exit_code: Option<i32>,
        /// Captured stderr / diagnostic message.
        detail: String,
    },
    /// Disk image produced by `reims-restore` failed header validation.
    InvalidRestoredDisk(ImportError),
    /// PL011 single-user SSH bootstrap failed.
    ProvisionFailed(ProvisionError),
    /// Filesystem I/O error during staging, extraction, or atomic commit.
    Io {
        /// Operation description.
        context: String,
        /// Underlying I/O error.
        source: io::Error,
    },
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidImageName(name) => write!(
                f,
                "invalid image name '{name}' (must be 1..=64 chars of [A-Za-z0-9._-], starting with alphanumeric, with no path separators or '..')"
            ),
            Self::MissingIpsw(path) => {
                write!(
                    f,
                    "IPSW file not found or not a regular file: {}",
                    path.display()
                )
            }
            Self::InvalidIpsw { path, reason } => {
                write!(f, "invalid IPSW archive '{}': {reason}", path.display())
            }
            Self::MissingBuildManifest(path) => write!(
                f,
                "IPSW archive '{}' is missing required BuildManifest.plist",
                path.display()
            ),
            Self::InvalidBuildManifest { path, reason } => write!(
                f,
                "invalid BuildManifest.plist in '{}': {reason}",
                path.display()
            ),
            Self::ImageAlreadyExists(path) => {
                write!(f, "base image already exists at '{}'", path.display())
            }
            Self::InvalidSshPubkey(err) => write!(f, "SSH public key validation failed: {err}"),
            Self::XlateFailed { path, source } => write!(
                f,
                "pre-seal xlate translation failed on '{}': {source}",
                path.display()
            ),
            Self::ReimsRestoreFailed {
                bin,
                exit_code,
                detail,
            } => match exit_code {
                Some(code) => write!(
                    f,
                    "reims-restore subprocess '{}' failed with exit code {code}: {detail}",
                    bin.display()
                ),
                None => write!(
                    f,
                    "failed to execute reims-restore subprocess '{}': {detail}",
                    bin.display()
                ),
            },
            Self::InvalidRestoredDisk(err) => {
                write!(f, "reims-restore produced invalid disk image: {err}")
            }
            Self::ProvisionFailed(err) => {
                write!(f, "PL011 single-user SSH bootstrap failed: {err}")
            }
            Self::Io { context, source } => write!(f, "I/O error during {context}: {source}"),
        }
    }
}

impl std::error::Error for RestoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSshPubkey(err) | Self::ProvisionFailed(err) => Some(err),
            Self::XlateFailed { source, .. } => Some(source),
            Self::InvalidRestoredDisk(err) => Some(err),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Parsed identity metadata extracted from `BuildManifest.plist` inside an IPSW.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpswManifestInfo {
    /// Apple build identifier (`ProductBuildVersion`, e.g. `"27B101"`).
    pub build_id: String,
    /// Marketing OS version (`ProductVersion`, e.g. `"27.2.1"`).
    pub product_version: String,
}

/// Summary of pre-seal `xlate` binary translation performed on staged payloads.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct XlateStagingSummary {
    /// Number of `dyld_shared_cache` primary files translated.
    pub dyld_caches_translated: usize,
    /// Number of standalone Mach-O (thin or Fat/Universal) files translated.
    pub machos_translated: usize,
    /// Total 32-bit ARM64 PAC instructions rewritten across all staged payloads.
    pub instructions_rewritten: u64,
    /// Total `corecrypto` FIPS integrity sites patched across `dyld_shared_cache` files.
    pub fips_sites_patched: usize,
}

/// Input parameters for [`restore_ipsw`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRequest {
    /// Path to the input macOS IPSW archive.
    pub ipsw_path: PathBuf,
    /// Safe base image name under `<state_dir>/images/<name>/`.
    pub name: String,
    /// Pre-seal `xlate` mode (`Auto`, `Force`, or `Off`).
    pub xlate_mode: XlateMode,
    /// Target host `xlate` requirement policy (used when `xlate_mode == XlateMode::Auto`).
    pub host_xlate_policy: HostXlatePolicy,
    /// Optional OpenSSH public key (`.pub`) for SSH bootstrap.
    pub ssh_pubkey_path: Option<PathBuf>,
    /// Root state directory (base images are committed to `<state_dir>/images/<name>/`).
    pub state_dir: PathBuf,
    /// Path or executable name of external `reims-restore` subprocess.
    pub reims_restore_bin: PathBuf,
    /// Optional PL011 Unix serial socket path for live or mocked single-user (`-s`)
    /// SSH bootstrap via [`run_pl011_single_user_provision`].
    pub pl011_socket_path: Option<PathBuf>,
    /// Optional timeout override for PL011 single-user serial provisioning.
    pub provision_timeout: Option<Duration>,
}

/// Deterministic base image manifest written to `<state_dir>/images/<name>/metadata.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreMetadata {
    /// Base image identifier.
    pub image_name: String,
    /// Apple build version parsed from `BuildManifest.plist` (`ProductBuildVersion`).
    pub build_id: String,
    /// macOS version parsed from `BuildManifest.plist` (`ProductVersion`).
    pub product_version: String,
    /// Synthetic non-Apple 64-bit lowercase hex ECID (`0x...`).
    pub ecid: String,
    /// Detected disk image format (`qcow2` or `raw`).
    pub disk_format: DiskFormat,
    /// Normalized disk filename inside the image directory.
    pub disk_file: String,
    /// Normalized auxiliary storage filename inside the image directory.
    pub aux_file: String,
    /// Whether pre-seal `xlate` translation was applied before `reims-restore`.
    pub xlate_applied: bool,
    /// Whether SSV/AMFI bypass is required at boot (true when `xlate_applied` is true).
    pub ssv_bypass: bool,
    /// Whether PL011 single-user SSH bootstrap completed successfully.
    pub ssh_provisioned: bool,
    /// Provenance marker (`"ipsw-restore"`).
    pub source: String,
}

impl RestoreMetadata {
    /// Serializes this metadata record as deterministic pretty-printed JSON using only `std`.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"image_name\": {},\n  \"build_id\": {},\n  \"product_version\": {},\n  \"ecid\": {},\n  \"disk_format\": {},\n  \"disk_file\": {},\n  \"aux_file\": {},\n  \"xlate_applied\": {},\n  \"ssv_bypass\": {},\n  \"ssh_provisioned\": {},\n  \"source\": {}\n}}\n",
            json_string(&self.image_name),
            json_string(&self.build_id),
            json_string(&self.product_version),
            json_string(&self.ecid),
            json_string(self.disk_format.as_str()),
            json_string(&self.disk_file),
            json_string(&self.aux_file),
            self.xlate_applied,
            self.ssv_bypass,
            self.ssh_provisioned,
            json_string(&self.source),
        )
    }
}

/// Output paths, metadata, and telemetry returned by a successful [`restore_ipsw`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreResult {
    /// Final read-only base image directory (`<state_dir>/images/<name>`).
    pub image_dir: PathBuf,
    /// Path to normalized read-only disk artifact.
    pub disk_path: PathBuf,
    /// Path to normalized read-only `aux.img` artifact.
    pub aux_path: PathBuf,
    /// Path to deterministic read-only `metadata.json`.
    pub metadata_path: PathBuf,
    /// Optional path to saved validated SSH public key (`authorized_keys.pub`).
    pub ssh_pubkey_path: Option<PathBuf>,
    /// Written manifest metadata.
    pub metadata: RestoreMetadata,
    /// Pre-seal `xlate` translation summary.
    pub xlate_summary: XlateStagingSummary,
    /// Optional PL011 single-user provisioning audit transcript.
    pub provision_transcript: Option<ProvisionTranscript>,
}

/// RAII rollback guard that deletes the atomic staging directory on drop.
///
/// Even after the final `image/` subdirectory is atomically renamed into
/// `<state_dir>/images/<name>/`, dropping this guard removes the outer staging
/// workspace (including intermediate `root-payload/`). If any error occurs
/// before `fs::rename`, every partial file (including read-only `0444` files)
/// is cleaned up automatically.
struct StagingRollbackGuard {
    staging_dir: PathBuf,
    active: bool,
}

impl StagingRollbackGuard {
    fn new(staging_dir: PathBuf) -> Self {
        Self {
            staging_dir,
            active: true,
        }
    }

    fn path(&self) -> &Path {
        &self.staging_dir
    }

    /// Explicitly removes the staging workspace and disarms the guard.
    fn cleanup_now(&mut self) {
        if self.active {
            remove_tree_force(&self.staging_dir);
            self.active = false;
        }
    }
}

impl Drop for StagingRollbackGuard {
    fn drop(&mut self) {
        if self.active {
            remove_tree_force(&self.staging_dir);
            self.active = false;
        }
    }
}

fn remove_tree_force(path: &Path) {
    if !path.exists() {
        return;
    }
    make_tree_writable(path);
    let _ = fs::remove_dir_all(path);
}

fn make_tree_writable(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_dir() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    make_tree_writable(&entry.path());
                }
            }
        } else if meta.is_file() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        }
    }
}

/// Metadata for a single entry inside a ZIP/IPSW archive.
#[derive(Debug, Clone)]
struct ZipEntry {
    name: String,
    compression_method: u16,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
}

/// Validates ZIP magic (`PK\x03\x04`) and parses all entries in an IPSW archive.
fn inspect_ipsw_zip(ipsw_path: &Path) -> Result<Vec<ZipEntry>, RestoreError> {
    let meta =
        fs::metadata(ipsw_path).map_err(|_| RestoreError::MissingIpsw(ipsw_path.to_path_buf()))?;
    if !meta.is_file() {
        return Err(RestoreError::MissingIpsw(ipsw_path.to_path_buf()));
    }
    let file_len = meta.len();
    if file_len < 22 {
        return Err(RestoreError::InvalidIpsw {
            path: ipsw_path.to_path_buf(),
            reason: format!("file too small to be a valid ZIP/IPSW archive ({file_len} bytes)"),
        });
    }

    let mut file = File::open(ipsw_path).map_err(|source| RestoreError::Io {
        context: format!("open IPSW '{}'", ipsw_path.display()),
        source,
    })?;

    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|source| RestoreError::Io {
            context: format!("read IPSW magic '{}'", ipsw_path.display()),
            source,
        })?;
    if magic != ZIP_LOCAL_HEADER_SIG {
        return Err(RestoreError::InvalidIpsw {
            path: ipsw_path.to_path_buf(),
            reason: format!("invalid ZIP magic {:02x?}: expected PK\\x03\\x04", magic),
        });
    }

    // Search tail of file (up to 65,557 bytes) for End of Central Directory (EOCD).
    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|source| RestoreError::Io {
            context: format!("seek IPSW EOCD '{}'", ipsw_path.display()),
            source,
        })?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|source| RestoreError::Io {
            context: format!("read IPSW tail '{}'", ipsw_path.display()),
            source,
        })?;

    let eocd_pos = find_eocd(&tail).ok_or_else(|| RestoreError::InvalidIpsw {
        path: ipsw_path.to_path_buf(),
        reason: "missing ZIP End of Central Directory (EOCD) record".to_string(),
    })?;

    let entry_count = read_u16_le(&tail, eocd_pos + 10) as usize;
    let cd_size = read_u32_le(&tail, eocd_pos + 12) as u64;
    let cd_offset = read_u32_le(&tail, eocd_pos + 16) as u64;

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| RestoreError::InvalidIpsw {
            path: ipsw_path.to_path_buf(),
            reason: "ZIP central directory offset overflow".to_string(),
        })?;
    if cd_end > file_len {
        return Err(RestoreError::InvalidIpsw {
            path: ipsw_path.to_path_buf(),
            reason: format!(
                "ZIP central directory (offset={cd_offset}, size={cd_size}) exceeds file size {file_len}"
            ),
        });
    }

    file.seek(SeekFrom::Start(cd_offset))
        .map_err(|source| RestoreError::Io {
            context: format!("seek IPSW central directory '{}'", ipsw_path.display()),
            source,
        })?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd_buf)
        .map_err(|source| RestoreError::Io {
            context: format!("read IPSW central directory '{}'", ipsw_path.display()),
            source,
        })?;

    let mut entries = Vec::with_capacity(entry_count);
    let mut cursor = 0usize;
    for _ in 0..entry_count {
        if cursor + 46 > cd_buf.len() || cd_buf[cursor..cursor + 4] != ZIP_CENTRAL_DIR_SIG {
            return Err(RestoreError::InvalidIpsw {
                path: ipsw_path.to_path_buf(),
                reason: "corrupted ZIP central directory header".to_string(),
            });
        }
        let compression_method = read_u16_le(&cd_buf, cursor + 10);
        let compressed_size = read_u32_le(&cd_buf, cursor + 20) as u64;
        let uncompressed_size = read_u32_le(&cd_buf, cursor + 24) as u64;
        let name_len = read_u16_le(&cd_buf, cursor + 28) as usize;
        let extra_len = read_u16_le(&cd_buf, cursor + 30) as usize;
        let comment_len = read_u16_le(&cd_buf, cursor + 32) as usize;
        let local_header_offset = read_u32_le(&cd_buf, cursor + 42) as u64;

        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        let next_cursor = name_end + extra_len + comment_len;
        if next_cursor > cd_buf.len() {
            return Err(RestoreError::InvalidIpsw {
                path: ipsw_path.to_path_buf(),
                reason: "truncated ZIP central directory entry".to_string(),
            });
        }

        let name = String::from_utf8_lossy(&cd_buf[name_start..name_end]).into_owned();
        validate_zip_entry_name(ipsw_path, &name)?;

        entries.push(ZipEntry {
            name,
            compression_method,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
        cursor = next_cursor;
    }

    Ok(entries)
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    let mut idx = tail.len() - 22;
    loop {
        if tail[idx..idx + 4] == ZIP_EOCD_SIG {
            let comment_len = read_u16_le(tail, idx + 20) as usize;
            if idx + 22 + comment_len == tail.len() {
                return Some(idx);
            }
        }
        if idx == 0 {
            return None;
        }
        idx -= 1;
    }
}

fn validate_zip_entry_name(ipsw_path: &Path, name: &str) -> Result<(), RestoreError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.split('/').any(|seg| seg == "..")
    {
        return Err(RestoreError::InvalidIpsw {
            path: ipsw_path.to_path_buf(),
            reason: format!("unsafe ZIP entry path '{name}'"),
        });
    }
    Ok(())
}

/// Reads the uncompressed payload bytes of a single ZIP entry.
///
/// Uses pure `std` Rust for Stored (`method == 0`) entries and falls back to
/// `unzip -p` for Deflate (`method == 8`) entries.
fn read_zip_entry_bytes(ipsw_path: &Path, entry: &ZipEntry) -> Result<Vec<u8>, RestoreError> {
    if entry.compression_method == 0 {
        let mut file = File::open(ipsw_path).map_err(|source| RestoreError::Io {
            context: format!("open IPSW '{}'", ipsw_path.display()),
            source,
        })?;
        file.seek(SeekFrom::Start(entry.local_header_offset))
            .map_err(|source| RestoreError::Io {
                context: format!("seek ZIP entry '{}'", entry.name),
                source,
            })?;
        let mut lfh = [0u8; 30];
        file.read_exact(&mut lfh)
            .map_err(|source| RestoreError::Io {
                context: format!("read local header for '{}'", entry.name),
                source,
            })?;
        if lfh[0..4] != ZIP_LOCAL_HEADER_SIG {
            return Err(RestoreError::InvalidIpsw {
                path: ipsw_path.to_path_buf(),
                reason: format!("corrupted local header signature for '{}'", entry.name),
            });
        }
        let name_len = read_u16_le(&lfh, 26) as u64;
        let extra_len = read_u16_le(&lfh, 28) as u64;
        let data_offset = entry
            .local_header_offset
            .checked_add(30 + name_len + extra_len)
            .ok_or_else(|| RestoreError::InvalidIpsw {
                path: ipsw_path.to_path_buf(),
                reason: format!("ZIP entry data offset overflow for '{}'", entry.name),
            })?;
        file.seek(SeekFrom::Start(data_offset))
            .map_err(|source| RestoreError::Io {
                context: format!("seek data for '{}'", entry.name),
                source,
            })?;
        let size =
            usize::try_from(entry.uncompressed_size.max(entry.compressed_size)).map_err(|_| {
                RestoreError::InvalidIpsw {
                    path: ipsw_path.to_path_buf(),
                    reason: format!("ZIP entry '{}' too large for memory", entry.name),
                }
            })?;
        let mut buf = vec![0u8; size];
        file.read_exact(&mut buf)
            .map_err(|source| RestoreError::Io {
                context: format!("read stored ZIP entry '{}'", entry.name),
                source,
            })?;
        return Ok(buf);
    }

    // Fallback for compressed ZIP entries (e.g. Deflate method 8) using `unzip -p`.
    let output = Command::new("unzip")
        .arg("-p")
        .arg(ipsw_path)
        .arg(&entry.name)
        .output()
        .map_err(|source| RestoreError::Io {
            context: format!(
                "extract compressed IPSW entry '{}' via unzip -p",
                entry.name
            ),
            source,
        })?;

    if !output.status.success() {
        return Err(RestoreError::InvalidIpsw {
            path: ipsw_path.to_path_buf(),
            reason: format!(
                "unzip -p failed for '{}': {}",
                entry.name,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }

    Ok(output.stdout)
}

/// Verifies an IPSW ZIP archive and parses `ProductBuildVersion` and `ProductVersion`
/// from `BuildManifest.plist`.
///
/// # Errors
/// Returns [`RestoreError::MissingIpsw`], [`RestoreError::InvalidIpsw`],
/// [`RestoreError::MissingBuildManifest`], or [`RestoreError::InvalidBuildManifest`].
pub fn verify_ipsw_and_parse_manifest(ipsw_path: &Path) -> Result<IpswManifestInfo, RestoreError> {
    let entries = inspect_ipsw_zip(ipsw_path)?;
    let manifest_entry = entries
        .iter()
        .find(|e| e.name == "BuildManifest.plist" || e.name.ends_with("/BuildManifest.plist"))
        .ok_or_else(|| RestoreError::MissingBuildManifest(ipsw_path.to_path_buf()))?;

    let bytes = read_zip_entry_bytes(ipsw_path, manifest_entry)?;
    let text = String::from_utf8(bytes).map_err(|_| RestoreError::InvalidBuildManifest {
        path: ipsw_path.to_path_buf(),
        reason: "BuildManifest.plist is not valid UTF-8 XML plist".to_string(),
    })?;

    parse_build_manifest_plist(&text).map_err(|reason| RestoreError::InvalidBuildManifest {
        path: ipsw_path.to_path_buf(),
        reason,
    })
}

/// Parses `<key>ProductBuildVersion</key><string>...</string>` and
/// `<key>ProductVersion</key><string>...</string>` from an XML `BuildManifest.plist`.
///
/// # Errors
/// Returns a descriptive error string if either required key is missing or empty.
pub fn parse_build_manifest_plist(xml: &str) -> Result<IpswManifestInfo, String> {
    let build_id = extract_plist_string_value(xml, "ProductBuildVersion")
        .ok_or_else(|| "missing <key>ProductBuildVersion</key><string>...</string>".to_string())?;
    let product_version = extract_plist_string_value(xml, "ProductVersion")
        .ok_or_else(|| "missing <key>ProductVersion</key><string>...</string>".to_string())?;

    Ok(IpswManifestInfo {
        build_id,
        product_version,
    })
}

fn extract_plist_string_value(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let key_pos = xml.find(&needle)?;
    let after_key = &xml[key_pos + needle.len()..];
    let trimmed = after_key.trim_start();
    let after_open = trimmed.strip_prefix("<string>")?;
    let end_pos = after_open.find("</string>")?;
    let value = after_open[..end_pos].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Generates a synthetic non-Apple 64-bit lowercase hexadecimal ECID (`0x...`).
///
/// Reads 8 random bytes from `/dev/urandom` (falling back to monotonic time +
/// PID + counter entropy if `/dev/urandom` is unavailable) and maps the value
/// into the locally administered non-Apple range (`0x8000_0000_0000_0000..=0xBFFF_FFFF_FFFF_FFFF`),
/// guaranteeing it is never zero, never all-ones, and never collides with Apple's
/// hardware ECID allocation space.
#[must_use]
pub fn generate_synthetic_ecid() -> String {
    let raw = read_urandom_u64().unwrap_or_else(fallback_entropy_u64);
    let masked = (raw & 0x3FFF_FFFF_FFFF_FFFF) | 0x8000_0000_0000_0000;
    format!("0x{masked:016x}")
}

fn read_urandom_u64() -> Option<u64> {
    let mut file = File::open("/dev/urandom").ok()?;
    let mut buf = [0u8; 8];
    file.read_exact(&mut buf).ok()?;
    Some(u64::from_le_bytes(buf))
}

fn fallback_entropy_u64() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let pid = u64::from(process::id());
    let nonce = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut x = nanos ^ pid.rotate_left(17) ^ nonce.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    // SplitMix64 finalizer
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Builds a deterministic synthetic `aux.img` NVRAM defaults blob (`4096` bytes)
/// using a non-Apple `AMKVAUX1` header.
#[must_use]
pub fn generate_synthetic_aux_image(ecid: &str, build_id: &str, product_version: &str) -> Vec<u8> {
    let mut buf = vec![0u8; SYNTHETIC_AUX_SIZE];
    buf[0..8].copy_from_slice(SYNTHETIC_AUX_MAGIC);
    let header_text = format!(
        "ecid={ecid}\nbuild_id={build_id}\nproduct_version={product_version}\nboot-args=-v serial=3\n"
    );
    let bytes = header_text.as_bytes();
    let copy_len = bytes.len().min(SYNTHETIC_AUX_SIZE - 16);
    buf[16..16 + copy_len].copy_from_slice(&bytes[..copy_len]);
    buf
}

/// Extracts non-manifest payload entries from an IPSW ZIP into `root_payload_dir`.
fn stage_ipsw_root_payload(
    ipsw_path: &Path,
    entries: &[ZipEntry],
    root_payload_dir: &Path,
) -> Result<(), RestoreError> {
    fs::create_dir_all(root_payload_dir).map_err(|source| RestoreError::Io {
        context: format!(
            "create staged root payload dir '{}'",
            root_payload_dir.display()
        ),
        source,
    })?;

    for entry in entries {
        if entry.name.ends_with('/') {
            let dir_path = root_payload_dir.join(&entry.name);
            fs::create_dir_all(&dir_path).map_err(|source| RestoreError::Io {
                context: format!("create staged dir '{}'", dir_path.display()),
                source,
            })?;
            continue;
        }
        if entry.name == "BuildManifest.plist" || entry.name.ends_with("/BuildManifest.plist") {
            continue;
        }

        let target = root_payload_dir.join(&entry.name);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|source| RestoreError::Io {
                context: format!("create parent dir '{}'", parent.display()),
                source,
            })?;
        }
        let data = read_zip_entry_bytes(ipsw_path, entry)?;
        fs::write(&target, &data).map_err(|source| RestoreError::Io {
            context: format!("write staged payload '{}'", target.display()),
            source,
        })?;
    }

    Ok(())
}

/// Applies pre-seal `xlate` translation in place to all `dyld_shared_cache` and
/// ARM64e Mach-O files under `root_payload_dir`.
fn translate_staged_payload_tree(
    root_payload_dir: &Path,
) -> Result<XlateStagingSummary, RestoreError> {
    let mut files = Vec::new();
    collect_files_recursive(root_payload_dir, &mut files)?;
    files.sort();

    let mut summary = XlateStagingSummary::default();

    for path in files {
        if is_dyld_subcache_suffix(&path) {
            // Subcaches (.01, .02, .symbols) are translated alongside their primary cache.
            continue;
        }

        let mut head = [0u8; 16];
        let n = {
            let mut f = File::open(&path).map_err(|source| RestoreError::Io {
                context: format!("inspect staged payload '{}'", path.display()),
                source,
            })?;
            read_up_to(&mut f, &mut head).map_err(|source| RestoreError::Io {
                context: format!("read header of '{}'", path.display()),
                source,
            })?
        };

        if n >= 16 && is_dyld_shared_cache_magic(&head) {
            let tmp_out = append_path_suffix(&path, ".xlate-tmp");
            let report =
                translate_dyld_cache_file(&path, &tmp_out, DyldTranslateOptions::default())
                    .map_err(|source| RestoreError::XlateFailed {
                        path: path.clone(),
                        source,
                    })?;

            // Atomically replace primary cache and any translated sibling subcaches.
            fs::rename(&tmp_out, &path).map_err(|source| RestoreError::Io {
                context: format!(
                    "replace staged dyld cache '{}' -> '{}'",
                    tmp_out.display(),
                    path.display()
                ),
                source,
            })?;
            for suffix in &report.subcache_names {
                let sc_tmp = append_path_suffix(&tmp_out, suffix);
                let sc_dst = append_path_suffix(&path, suffix);
                if sc_tmp.exists() {
                    fs::rename(&sc_tmp, &sc_dst).map_err(|source| RestoreError::Io {
                        context: format!(
                            "replace staged dyld subcache '{}' -> '{}'",
                            sc_tmp.display(),
                            sc_dst.display()
                        ),
                        source,
                    })?;
                }
            }

            summary.dyld_caches_translated += 1;
            summary.instructions_rewritten += report.instructions_rewritten;
            summary.fips_sites_patched += report.fips_sites_patched;
            continue;
        }

        if n >= 4 && is_macho_magic(&head[..4]) {
            let mut bytes = fs::read(&path).map_err(|source| RestoreError::Io {
                context: format!("read staged Mach-O '{}'", path.display()),
                source,
            })?;
            let stats = translate_macho_in_place(&mut bytes).map_err(|source| {
                RestoreError::XlateFailed {
                    path: path.clone(),
                    source,
                }
            })?;
            fs::write(&path, &bytes).map_err(|source| RestoreError::Io {
                context: format!("write translated Mach-O '{}'", path.display()),
                source,
            })?;
            summary.machos_translated += 1;
            summary.instructions_rewritten += stats.instructions_rewritten;
        }
    }

    Ok(summary)
}

fn is_macho_magic(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    let le = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    le == MH_MAGIC_64 || be == FAT_MAGIC || le == FAT_CIGAM || be == FAT_MAGIC_64
}

fn is_dyld_subcache_suffix(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !name.contains("dyld_shared_cache") {
        return false;
    }
    if name.ends_with(".symbols") {
        return true;
    }
    if let Some((_, ext)) = name.rsplit_once('.')
        && ext.len() == 2
        && ext.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), RestoreError> {
    let entries = fs::read_dir(dir).map_err(|source| RestoreError::Io {
        context: format!("read staged directory '{}'", dir.display()),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| RestoreError::Io {
            context: format!("iterate staged directory '{}'", dir.display()),
            source,
        })?;
        let path = entry.path();
        let meta = entry.metadata().map_err(|source| RestoreError::Io {
            context: format!("stat staged entry '{}'", path.display()),
            source,
        })?;
        if meta.is_dir() {
            collect_files_recursive(&path, out)?;
        } else if meta.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Runs the Linux-native IPSW restore pipeline end-to-end.
///
/// Steps:
/// 1. Validates base image name, target non-existence, optional SSH public key,
///    and IPSW ZIP integrity + `BuildManifest.plist`.
/// 2. Creates an atomic staging workspace `<state_dir>/.staging/<name>-<pid>-<nonce>/`
///    protected by an RAII rollback drop guard.
/// 3. Stages the IPSW root OS payload and runs pre-seal `xlate` translation
///    when `xlate_mode` resolves to active (BEFORE invoking `reims-restore`).
/// 4. Generates a synthetic non-Apple 64-bit hex `ECID` and invokes external
///    `reims-restore` strictly as a subprocess (`--offline-local-policy`).
/// 5. Verifies the restored disk image header, generates synthetic `aux.img`
///    defaults if needed, and executes PL011 single-user (`-s`) SSH bootstrap
///    when `--ssh-pubkey` and a PL011 serial socket are provided.
/// 6. Writes deterministic `metadata.json`, applies `chmod 0444` to all base
///    artifacts, and atomically commits via `fs::rename` into
///    `<state_dir>/images/<name>/`.
///
/// # Errors
/// Returns [`RestoreError`] on any validation, translation, subprocess,
/// provisioning, or I/O failure, rolling back the staging directory cleanly
/// with zero partial images left behind.
pub fn restore_ipsw(req: &RestoreRequest) -> Result<RestoreResult, RestoreError> {
    // 1. Validate inputs fail-fast before creating any staging directories.
    let name = validate_image_name(&req.name)
        .map_err(|_| RestoreError::InvalidImageName(req.name.clone()))?;

    let validated_pubkey = match &req.ssh_pubkey_path {
        Some(pubkey_path) => {
            Some(load_ssh_pubkey_from_file(pubkey_path).map_err(RestoreError::InvalidSshPubkey)?)
        }
        None => None,
    };

    let entries = inspect_ipsw_zip(&req.ipsw_path)?;
    let manifest = verify_ipsw_and_parse_manifest(&req.ipsw_path)?;

    let images_root = req.state_dir.join("images");
    let final_image_dir = images_root.join(&name);
    if final_image_dir.exists() {
        return Err(RestoreError::ImageAlreadyExists(final_image_dir));
    }

    // 2. Create atomic staging workspace guarded by RAII rollback Drop guard.
    let staging_root = req.state_dir.join(".staging");
    fs::create_dir_all(&staging_root).map_err(|source| RestoreError::Io {
        context: format!("create staging root '{}'", staging_root.display()),
        source,
    })?;
    let nonce = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
    let staging_dir = staging_root.join(format!("{name}-{}-{nonce}", process::id()));
    fs::create_dir_all(&staging_dir).map_err(|source| RestoreError::Io {
        context: format!("create staging dir '{}'", staging_dir.display()),
        source,
    })?;
    let mut rollback_guard = StagingRollbackGuard::new(staging_dir);

    let root_payload_dir = rollback_guard.path().join("root-payload");
    let staged_image_dir = rollback_guard.path().join("image");
    fs::create_dir_all(&staged_image_dir).map_err(|source| RestoreError::Io {
        context: format!("create staged image dir '{}'", staged_image_dir.display()),
        source,
    })?;

    // 3. Stage IPSW root payload and apply pre-seal `xlate` BEFORE `reims-restore`.
    stage_ipsw_root_payload(&req.ipsw_path, &entries, &root_payload_dir)?;

    let apply_xlate = req.xlate_mode.should_apply(req.host_xlate_policy);
    let xlate_summary = if apply_xlate {
        translate_staged_payload_tree(&root_payload_dir)?
    } else {
        XlateStagingSummary::default()
    };

    // 4. Generate synthetic non-Apple ECID and invoke external `reims-restore` subprocess.
    let ecid = generate_synthetic_ecid();
    let initial_disk_path = staged_image_dir.join("disk.qcow2");
    let staged_aux_path = staged_image_dir.join("aux.img");

    let output = Command::new(&req.reims_restore_bin)
        .arg("--ipsw")
        .arg(&req.ipsw_path)
        .arg("--root-payload")
        .arg(&root_payload_dir)
        .arg("--output-disk")
        .arg(&initial_disk_path)
        .arg("--output-aux")
        .arg(&staged_aux_path)
        .arg("--ecid")
        .arg(&ecid)
        .arg("--offline-local-policy")
        .output()
        .map_err(|err| RestoreError::ReimsRestoreFailed {
            bin: req.reims_restore_bin.clone(),
            exit_code: None,
            detail: err.to_string(),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            "subprocess exited with non-zero status".to_string()
        };
        return Err(RestoreError::ReimsRestoreFailed {
            bin: req.reims_restore_bin.clone(),
            exit_code: output.status.code(),
            detail,
        });
    }

    // 5. Validate restored disk header and normalize filename (`disk.qcow2` or `disk.img`).
    let disk_format =
        detect_disk_format(&initial_disk_path).map_err(RestoreError::InvalidRestoredDisk)?;
    let disk_file = disk_format.normalized_filename().to_string();
    let normalized_staged_disk = staged_image_dir.join(&disk_file);
    if normalized_staged_disk != initial_disk_path {
        fs::rename(&initial_disk_path, &normalized_staged_disk).map_err(|source| {
            RestoreError::Io {
                context: format!(
                    "normalize restored disk '{}' -> '{}'",
                    initial_disk_path.display(),
                    normalized_staged_disk.display()
                ),
                source,
            }
        })?;
    }

    // Ensure non-empty aux.img exists (falling back to synthetic NVRAM defaults if omitted).
    let aux_needs_synth = match fs::metadata(&staged_aux_path) {
        Ok(meta) => !meta.is_file() || meta.len() == 0,
        Err(_) => true,
    };
    if aux_needs_synth {
        let synth_aux =
            generate_synthetic_aux_image(&ecid, &manifest.build_id, &manifest.product_version);
        fs::write(&staged_aux_path, synth_aux).map_err(|source| RestoreError::Io {
            context: format!("write synthetic aux.img '{}'", staged_aux_path.display()),
            source,
        })?;
    }

    // 6. Optional SSH public key save + PL011 single-user (`-s`) SSH bootstrap.
    let mut ssh_provisioned = false;
    let mut provision_transcript = None;
    if let Some(pubkey) = &validated_pubkey {
        let staged_pubkey = staged_image_dir.join("authorized_keys.pub");
        fs::write(&staged_pubkey, format!("{pubkey}\n")).map_err(|source| RestoreError::Io {
            context: format!("write '{}'", staged_pubkey.display()),
            source,
        })?;

        if let Some(sock_path) = &req.pl011_socket_path {
            let mut prov_cfg = ProvisionConfig::for_builder(pubkey.clone());
            if let Some(timeout) = req.provision_timeout {
                prov_cfg.connect_timeout = timeout;
                prov_cfg.read_timeout = timeout;
                prov_cfg.write_timeout = timeout;
            }
            let transcript = run_pl011_single_user_provision(sock_path, &prov_cfg)
                .map_err(RestoreError::ProvisionFailed)?;
            ssh_provisioned = true;
            provision_transcript = Some(transcript);
        }
    }

    // 7. Write deterministic metadata.json and apply chmod 0444 to all base artifacts.
    let metadata = RestoreMetadata {
        image_name: name.clone(),
        build_id: manifest.build_id,
        product_version: manifest.product_version,
        ecid,
        disk_format,
        disk_file: disk_file.clone(),
        aux_file: "aux.img".to_string(),
        xlate_applied: apply_xlate,
        ssv_bypass: apply_xlate,
        ssh_provisioned,
        source: "ipsw-restore".to_string(),
    };

    let staged_meta_path = staged_image_dir.join("metadata.json");
    fs::write(&staged_meta_path, metadata.to_json()).map_err(|source| RestoreError::Io {
        context: format!("write '{}'", staged_meta_path.display()),
        source,
    })?;

    set_readonly_0444(&normalized_staged_disk)?;
    set_readonly_0444(&staged_aux_path)?;
    set_readonly_0444(&staged_meta_path)?;
    if validated_pubkey.is_some() {
        set_readonly_0444(&staged_image_dir.join("authorized_keys.pub"))?;
    }

    // 8. Atomic commit into <state_dir>/images/<name>/ and cleanup outer staging workspace.
    fs::create_dir_all(&images_root).map_err(|source| RestoreError::Io {
        context: format!("create images root '{}'", images_root.display()),
        source,
    })?;
    fs::rename(&staged_image_dir, &final_image_dir).map_err(|source| RestoreError::Io {
        context: format!(
            "atomic commit '{}' -> '{}'",
            staged_image_dir.display(),
            final_image_dir.display()
        ),
        source,
    })?;

    rollback_guard.cleanup_now();

    let disk_path = final_image_dir.join(&disk_file);
    let aux_path = final_image_dir.join("aux.img");
    let metadata_path = final_image_dir.join("metadata.json");
    let ssh_pubkey_path = if validated_pubkey.is_some() {
        Some(final_image_dir.join("authorized_keys.pub"))
    } else {
        None
    };

    Ok(RestoreResult {
        image_dir: final_image_dir,
        disk_path,
        aux_path,
        metadata_path,
        ssh_pubkey_path,
        metadata,
        xlate_summary,
        provision_transcript,
    })
}

fn set_readonly_0444(path: &Path) -> Result<(), RestoreError> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o444)).map_err(|source| {
        RestoreError::Io {
            context: format!("chmod 0444 '{}'", path.display()),
            source,
        }
    })
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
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
