// SPDX-License-Identifier: MIT OR Apache-2.0

//! Mac `Virtualization.framework` image importer with strict SSV/APFS boundary enforcement.
//!
//! Validates imported macOS ARM64 disk (`qcow2` or `raw`) and `aux.img` artifacts,
//! enforces the SSV/APFS safety boundary (refusing untranslated images on hosts
//! requiring `xlate` with exit code `2` rather than touching sealed APFS from
//! Linux), normalizes base images into `<state_dir>/images/<name>/` with
//! deterministic `metadata.json`, and marks base artifacts read-only (`0444`).

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};

use crate::provision::{ProvisionError, load_ssh_pubkey_from_file};
use crate::qemu::DEFAULT_QEMU_IMG_BIN;

/// Maximum allowed QCOW2 backing chain depth on `import` unless `--allow-deep-backing` is passed.
pub const MAX_QCOW2_BACKING_CHAIN_DEPTH: usize = 1;

/// Exit code returned when an untranslated sealed APFS/SSV image is rejected on
/// a host requiring `arm64e` binary translation (`xlate`).
pub const EXIT_CODE_UNTRANSLATED_SSV: i32 = 2;

/// QCOW2 magic header bytes (`"QFI\xfb"`).
pub const QCOW2_MAGIC: [u8; 4] = *b"QFI\xfb";

/// Minimum QCOW2 v2 header size in bytes.
const QCOW2_MIN_HEADER_BYTES: usize = 72;

/// Minimum raw disk image size in bytes (1 sector).
const RAW_MIN_DISK_BYTES: usize = 512;

/// Translation state of an imported macOS disk image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XlateStatus {
    /// Image has already been pre-translated (e.g. via `scripts/mac-pretranslate-image.sh`
    /// on macOS or `arm-mac-kvm restore --ipsw` on Linux).
    PreTranslated,
    /// Image contains unmodified `arm64e` userland on a sealed APFS SSV volume.
    Untranslated,
}

impl XlateStatus {
    /// Parses CLI `--xlate-status` value (`pre-translated` | `untranslated`).
    ///
    /// # Errors
    /// Returns [`ImportError::InvalidArgument`] for unrecognized values.
    pub fn from_cli_str(value: &str) -> Result<Self, ImportError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "pre-translated" => Ok(Self::PreTranslated),
            "untranslated" => Ok(Self::Untranslated),
            other => Err(ImportError::InvalidArgument(format!(
                "invalid --xlate-status '{other}' (expected 'pre-translated' or 'untranslated')"
            ))),
        }
    }

    /// Returns canonical kebab-case string representation for JSON and CLI output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreTranslated => "pre-translated",
            Self::Untranslated => "untranslated",
        }
    }
}

impl fmt::Display for XlateStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Host pointer-authentication / `xlate` requirement policy used during import validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostXlatePolicy {
    /// Native Apple Silicon (`MIDR_EL1` implementer `0x61`): `xlate` not required.
    AppleSiliconNative,
    /// Allowlisted non-Apple ARM64 CPU with verified `paca` + `pacg` + `fpac` + KVM ptrauth.
    Arm64PacAllowlisted,
    /// Default conservative profile for non-Apple ARM64 hosts: `xlate` is required.
    Arm64XlateRequired,
}

impl HostXlatePolicy {
    /// Parses CLI `--host-xlate-policy` value.
    ///
    /// # Errors
    /// Returns [`ImportError::InvalidArgument`] for unrecognized values.
    pub fn from_cli_str(value: &str) -> Result<Self, ImportError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "apple-silicon" => Ok(Self::AppleSiliconNative),
            "arm64-pac-allowlisted" => Ok(Self::Arm64PacAllowlisted),
            "arm64-xlate-required" => Ok(Self::Arm64XlateRequired),
            other => Err(ImportError::InvalidArgument(format!(
                "invalid --host-xlate-policy '{other}' (expected 'apple-silicon', 'arm64-pac-allowlisted', or 'arm64-xlate-required')"
            ))),
        }
    }

    /// Returns canonical kebab-case identifier matching `host-doctor`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppleSiliconNative => "apple-silicon",
            Self::Arm64PacAllowlisted => "arm64-pac-allowlisted",
            Self::Arm64XlateRequired => "arm64-xlate-required",
        }
    }

    /// Returns `true` when this host requires pre-translated `arm64e` payloads.
    #[must_use]
    pub const fn xlate_required(self) -> bool {
        matches!(self, Self::Arm64XlateRequired)
    }

    /// Returns the default conservative host policy (`Arm64XlateRequired`).
    #[must_use]
    pub const fn conservative_default() -> Self {
        Self::Arm64XlateRequired
    }
}

impl fmt::Display for HostXlatePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detected container format of an imported macOS disk image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskFormat {
    /// QEMU Copy-on-Write v2/v3 image (`QFI\xfb`).
    Qcow2,
    /// Raw block disk image (MBR/GPT/APFS container).
    Raw,
}

impl DiskFormat {
    /// Returns canonical lowercase format string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qcow2 => "qcow2",
            Self::Raw => "raw",
        }
    }

    /// Returns normalized filename inside the base image directory.
    #[must_use]
    pub const fn normalized_filename(self) -> &'static str {
        match self {
            Self::Qcow2 => "disk.qcow2",
            Self::Raw => "disk.img",
        }
    }
}

impl fmt::Display for DiskFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured errors returned by [`import_image`].
#[derive(Debug)]
pub enum ImportError {
    /// CLI or configuration argument error.
    InvalidArgument(String),
    /// Unsafe or malformed base image name.
    InvalidImageName(String),
    /// Malformed or overflowing 64-bit hex ECID.
    InvalidEcid(String),
    /// Source disk image file does not exist or is not a regular file.
    MissingDisk(PathBuf),
    /// Disk image header is neither valid QCOW2 (`QFI\xfb`) nor valid raw disk image.
    InvalidDiskHeader {
        /// Path to the inspected disk image.
        path: PathBuf,
        /// Reason the header failed validation.
        reason: String,
    },
    /// Source `aux.img` file does not exist or is empty.
    MissingAux(PathBuf),
    /// Provided SSH public key failed validation (e.g. private key or malformed format).
    InvalidSshPubkey(ProvisionError),
    /// SSV/APFS boundary refusal: untranslated image cannot be imported on a host requiring `xlate`.
    UntranslatedSsvRefused {
        /// Host policy that triggered the refusal.
        host_policy: HostXlatePolicy,
        /// Actionable remediation guidance.
        remediation: String,
    },
    /// Target base image name already exists in the state directory.
    ImageAlreadyExists(PathBuf),
    /// QCOW2 disk image has a backing chain deeper than the allowed 1-level overlay limit.
    DeepBackingChain {
        /// Path to the inspected QCOW2 disk image.
        path: PathBuf,
        /// Observed backing chain depth (`> max_depth`).
        depth: usize,
        /// Maximum permitted backing chain depth (`1`).
        max_depth: usize,
    },
    /// Filesystem I/O error during validation or atomic staging.
    Io {
        /// Operation description.
        context: String,
        /// Underlying I/O error.
        source: io::Error,
    },
}

impl ImportError {
    /// Maps this error to its CLI process exit code.
    ///
    /// Returns [`EXIT_CODE_UNTRANSLATED_SSV`] (`2`) when the SSV/APFS boundary
    /// guard refuses an untranslated image on an `xlate`-required host.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::UntranslatedSsvRefused { .. } => EXIT_CODE_UNTRANSLATED_SSV,
            _ => 1,
        }
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidImageName(name) => write!(
                f,
                "invalid image name '{name}' (must be 1..=64 chars of [A-Za-z0-9._-], starting with alphanumeric, with no path separators or '..')"
            ),
            Self::InvalidEcid(raw) => write!(
                f,
                "invalid ECID '{raw}' (expected non-zero 64-bit hexadecimal value, e.g. 0x0123456789abcdef)"
            ),
            Self::MissingDisk(path) => {
                write!(
                    f,
                    "disk image not found or not a regular file: {}",
                    path.display()
                )
            }
            Self::InvalidDiskHeader { path, reason } => {
                write!(f, "invalid disk header in '{}': {reason}", path.display())
            }
            Self::MissingAux(path) => {
                write!(f, "aux image not found or empty: {}", path.display())
            }
            Self::InvalidSshPubkey(err) => write!(f, "SSH public key validation failed: {err}"),
            Self::UntranslatedSsvRefused {
                host_policy,
                remediation,
            } => write!(
                f,
                "refusing untranslated sealed APFS/SSV image on host policy '{host_policy}' (exit code {EXIT_CODE_UNTRANSLATED_SSV}): {remediation}"
            ),
            Self::ImageAlreadyExists(path) => {
                write!(f, "base image already exists at '{}'", path.display())
            }
            Self::DeepBackingChain {
                path,
                depth,
                max_depth,
            } => write!(
                f,
                "refusing QCOW2 image '{}' with backing chain depth {depth} (max {max_depth}; flatten with `qemu-img convert` or pass --allow-deep-backing)",
                path.display()
            ),
            Self::Io { context, source } => write!(f, "I/O error during {context}: {source}"),
        }
    }
}

impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSshPubkey(err) => Some(err),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Input parameters for [`import_image`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRequest {
    /// Path to source macOS disk image (`qcow2` or `raw`).
    pub disk_path: PathBuf,
    /// Path to source `Virtualization.framework` auxiliary storage (`aux.img`).
    pub aux_path: PathBuf,
    /// 64-bit hexadecimal Apple ECID associated with the auxiliary storage.
    pub ecid: String,
    /// Safe local base image name under `<state_dir>/images/<name>/`.
    pub name: String,
    /// Optional path to an OpenSSH public key file to validate and associate.
    pub ssh_pubkey_path: Option<PathBuf>,
    /// Whether the source disk image has already been pre-translated by `arm-mac-xlate`.
    pub xlate_status: XlateStatus,
    /// Target host `xlate` requirement policy.
    pub host_xlate_policy: HostXlatePolicy,
    /// Root state directory (base images are stored under `<state_dir>/images/<name>/`).
    pub state_dir: PathBuf,
    /// When `true`, allows importing QCOW2 images whose backing chain depth exceeds 1.
    pub allow_deep_backing: bool,
    /// Optional `qemu-img` binary override used for QCOW2 backing-chain inspection.
    pub qemu_img_bin: Option<PathBuf>,
}

/// Deterministic base image manifest written to `<state_dir>/images/<name>/metadata.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportMetadata {
    /// Base image identifier.
    pub name: String,
    /// Canonical `0x`-prefixed 16-digit lowercase hex ECID.
    pub ecid: String,
    /// Detected disk image format (`qcow2` or `raw`).
    pub disk_format: DiskFormat,
    /// Normalized disk filename inside the image directory.
    pub disk_file: String,
    /// Normalized auxiliary storage filename inside the image directory.
    pub aux_file: String,
    /// Translation state of the image (`pre-translated` or `untranslated`).
    pub xlate_status: XlateStatus,
    /// Whether SSH key provisioning metadata was validated/recorded for this image.
    pub ssh_provisioned: bool,
    /// Whether SSV/AMFI bypass is required at boot (true for pre-translated images).
    pub ssv_bypass: bool,
}

impl ImportMetadata {
    /// Serializes this metadata record as deterministic pretty-printed JSON using only `std`.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"name\": {},\n  \"ecid\": {},\n  \"disk_format\": {},\n  \"disk_file\": {},\n  \"aux_file\": {},\n  \"xlate_status\": {},\n  \"ssh_provisioned\": {},\n  \"ssv_bypass\": {}\n}}\n",
            json_string(&self.name),
            json_string(&self.ecid),
            json_string(self.disk_format.as_str()),
            json_string(&self.disk_file),
            json_string(&self.aux_file),
            json_string(self.xlate_status.as_str()),
            self.ssh_provisioned,
            self.ssv_bypass,
        )
    }
}

/// Output paths and metadata returned by a successful [`import_image`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportResult {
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
    pub metadata: ImportMetadata,
}

/// Validates a base image name as a safe single path component.
///
/// # Errors
/// Returns [`ImportError::InvalidImageName`] if the name is empty, too long,
/// contains path separators/`..`, or uses disallowed characters.
pub fn validate_image_name(name: &str) -> Result<String, ImportError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(ImportError::InvalidImageName(name.to_string()));
    }

    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(ImportError::InvalidImageName(name.to_string()));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(ImportError::InvalidImageName(name.to_string()));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
        return Err(ImportError::InvalidImageName(name.to_string()));
    }

    Ok(trimmed.to_string())
}

/// Validates and canonicalizes a 64-bit hexadecimal ECID string.
///
/// Accepts optional `0x`/`0X` prefix, 1..=16 hex digits, and rejects empty,
/// non-hex, overflowing (>64-bit), or all-zero ECIDs.
///
/// # Errors
/// Returns [`ImportError::InvalidEcid`] if parsing or range checks fail.
pub fn validate_ecid(raw: &str) -> Result<String, ImportError> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ImportError::InvalidEcid(raw.to_string()));
    }

    let parsed =
        u64::from_str_radix(hex, 16).map_err(|_| ImportError::InvalidEcid(raw.to_string()))?;
    if parsed == 0 {
        return Err(ImportError::InvalidEcid(raw.to_string()));
    }

    Ok(format!("0x{parsed:016x}"))
}

/// Inspects a disk image file header to detect `qcow2` (`QFI\xfb`) or valid `raw` disk format.
///
/// # Errors
/// - [`ImportError::MissingDisk`] if `path` does not exist or is not a regular file.
/// - [`ImportError::InvalidDiskHeader`] if the file is truncated or lacks a valid
///   QCOW2 (`QFI\xfb` v2/v3) or raw MBR/GPT/APFS disk signature.
pub fn detect_disk_format(path: &Path) -> Result<DiskFormat, ImportError> {
    let meta = fs::metadata(path).map_err(|_| ImportError::MissingDisk(path.to_path_buf()))?;
    if !meta.is_file() {
        return Err(ImportError::MissingDisk(path.to_path_buf()));
    }

    let file_len = meta.len();
    let mut file = File::open(path).map_err(|source| ImportError::Io {
        context: format!("open disk '{}'", path.display()),
        source,
    })?;

    let mut header = [0u8; 4096];
    let n = read_up_to(&mut file, &mut header).map_err(|source| ImportError::Io {
        context: format!("read disk header '{}'", path.display()),
        source,
    })?;

    if n >= 4 && header[..4] == QCOW2_MAGIC {
        if file_len < QCOW2_MIN_HEADER_BYTES as u64 || n < 8 {
            return Err(ImportError::InvalidDiskHeader {
                path: path.to_path_buf(),
                reason: format!(
                    "truncated QCOW2 header ({file_len} bytes; minimum {QCOW2_MIN_HEADER_BYTES})"
                ),
            });
        }
        let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if version != 2 && version != 3 {
            return Err(ImportError::InvalidDiskHeader {
                path: path.to_path_buf(),
                reason: format!("unsupported QCOW2 version {version} (expected 2 or 3)"),
            });
        }
        return Ok(DiskFormat::Qcow2);
    }

    // Reject malformed QFI-like prefix explicitly.
    if n >= 3 && &header[..3] == b"QFI" {
        return Err(ImportError::InvalidDiskHeader {
            path: path.to_path_buf(),
            reason: "corrupted QCOW2 magic bytes".to_string(),
        });
    }

    // Check raw disk image signatures (protective MBR 0x55AA at 510..512,
    // GPT "EFI PART" at 512..520, or APFS container superblock "NXSB" at 32..36).
    if file_len >= RAW_MIN_DISK_BYTES as u64 && n >= RAW_MIN_DISK_BYTES {
        let has_mbr_sig = header[510] == 0x55 && header[511] == 0xAA;
        let has_gpt_sig = n >= 520 && &header[512..520] == b"EFI PART";
        let has_apfs_sig = n >= 36 && &header[32..36] == b"NXSB";
        if has_mbr_sig || has_gpt_sig || has_apfs_sig {
            return Ok(DiskFormat::Raw);
        }
    }

    Err(ImportError::InvalidDiskHeader {
        path: path.to_path_buf(),
        reason: "unrecognized disk header (expected QCOW2 'QFI\\xfb' v2/v3 or raw MBR/GPT/APFS disk image)".to_string(),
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

/// Parses the QCOW2 backing chain depth from `qemu-img info --output=json [--backing-chain]` output.
///
/// - For a JSON array (`--backing-chain`), counts the top-level image objects and returns
///   `count.saturating_sub(1)` (1 standalone image => depth `0`, 2 images => depth `1`,
///   3 images => depth `2`, etc.).
/// - For a single JSON object (without `--backing-chain`), returns `1` if `"backing-filename"`
///   is present and `0` otherwise.
#[must_use]
pub fn parse_qcow2_backing_chain_depth(json: &str) -> Option<usize> {
    let trimmed = json.trim();
    if trimmed.starts_with('[') {
        let mut in_string = false;
        let mut escaped = false;
        let mut brace_depth: usize = 0;
        let mut top_level_objects: usize = 0;

        for ch in trimmed.chars() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
                continue;
            }
            match ch {
                '"' => in_string = true,
                '{' => {
                    if brace_depth == 0 {
                        top_level_objects += 1;
                    }
                    brace_depth += 1;
                }
                '}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                }
                _ => {}
            }
        }

        if top_level_objects == 0 {
            return None;
        }
        return Some(top_level_objects.saturating_sub(1));
    }

    if trimmed.starts_with('{') {
        return Some(usize::from(trimmed.contains("\"backing-filename\"")));
    }

    None
}

/// Inspects a QCOW2 image's backing chain depth using `qemu-img info --output=json --backing-chain`.
///
/// Returns `None` if `qemu-img` is unavailable or fails to parse the image (allowing synthetic
/// unit-test headers and minimal environments without `qemu-img` to proceed gracefully).
#[must_use]
pub fn inspect_qcow2_backing_chain_depth(qemu_img_bin: &Path, disk_path: &Path) -> Option<usize> {
    let output = Command::new(qemu_img_bin)
        .args(["info", "--output=json", "--backing-chain"])
        .arg(disk_path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_qcow2_backing_chain_depth(&stdout)
}

/// Imports a Mac `Virtualization.framework` disk + `aux.img` into the local base image store.
///
/// Enforces the SSV/APFS boundary: if `req.xlate_status == XlateStatus::Untranslated`
/// on a host requiring `xlate` (`HostXlatePolicy::Arm64XlateRequired`), fails fast
/// with [`ImportError::UntranslatedSsvRefused`] (exit code `2`) without modifying
/// any files or attempting Linux RW APFS writes.
///
/// # Errors
/// Returns [`ImportError`] on SSV boundary refusal, invalid inputs, bad disk
/// headers, malformed SSH keys, duplicate image name, or I/O errors.
pub fn import_image(req: &ImportRequest) -> Result<ImportResult, ImportError> {
    // 1. Enforce SSV/APFS boundary first so untranslated sealed APFS images fail fast with exit code 2.
    if req.xlate_status == XlateStatus::Untranslated && req.host_xlate_policy.xlate_required() {
        return Err(ImportError::UntranslatedSsvRefused {
            host_policy: req.host_xlate_policy,
            remediation: "Linux hosts never mount or modify sealed APFS SSV volumes read-write. \
                          Pre-translate the image on macOS with `scripts/mac-pretranslate-image.sh` \
                          (native APFS + `arm-mac-xlate` + SSV re-bless) and re-import with \
                          `--xlate-status pre-translated`, or build a pre-sealed Linux image with \
                          `arm-mac-kvm restore --ipsw <file.ipsw>`."
                .to_string(),
        });
    }

    // 2. Validate image name, ECID, disk header, aux.img, and optional SSH public key.
    let name = validate_image_name(&req.name)?;
    let ecid = validate_ecid(&req.ecid)?;
    let disk_format = detect_disk_format(&req.disk_path)?;

    // 2b. Enforce clean 1-level QCOW2 overlay depth unless explicitly overridden.
    if disk_format == DiskFormat::Qcow2 && !req.allow_deep_backing {
        let qemu_img_bin = req
            .qemu_img_bin
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_QEMU_IMG_BIN));
        if let Some(depth) = inspect_qcow2_backing_chain_depth(qemu_img_bin, &req.disk_path)
            && depth > MAX_QCOW2_BACKING_CHAIN_DEPTH
        {
            return Err(ImportError::DeepBackingChain {
                path: req.disk_path.clone(),
                depth,
                max_depth: MAX_QCOW2_BACKING_CHAIN_DEPTH,
            });
        }
    }

    let aux_meta =
        fs::metadata(&req.aux_path).map_err(|_| ImportError::MissingAux(req.aux_path.clone()))?;
    if !aux_meta.is_file() || aux_meta.len() == 0 {
        return Err(ImportError::MissingAux(req.aux_path.clone()));
    }

    let validated_pubkey = match &req.ssh_pubkey_path {
        Some(pubkey_path) => {
            Some(load_ssh_pubkey_from_file(pubkey_path).map_err(ImportError::InvalidSshPubkey)?)
        }
        None => None,
    };

    // 3. Stage atomically under <state_dir>/images/.staging-<name>-<pid>/ and rename into place.
    let images_root = req.state_dir.join("images");
    fs::create_dir_all(&images_root).map_err(|source| ImportError::Io {
        context: format!("create images directory '{}'", images_root.display()),
        source,
    })?;

    let final_dir = images_root.join(&name);
    if final_dir.exists() {
        return Err(ImportError::ImageAlreadyExists(final_dir));
    }

    let staging_dir = images_root.join(format!(".staging-{name}-{}", process::id()));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    fs::create_dir_all(&staging_dir).map_err(|source| ImportError::Io {
        context: format!("create staging directory '{}'", staging_dir.display()),
        source,
    })?;

    let stage_result = (|| -> Result<ImportMetadata, ImportError> {
        let disk_file = disk_format.normalized_filename().to_string();
        let aux_file = "aux.img".to_string();

        let staged_disk = staging_dir.join(&disk_file);
        fs::copy(&req.disk_path, &staged_disk).map_err(|source| ImportError::Io {
            context: format!(
                "copy disk '{}' -> '{}'",
                req.disk_path.display(),
                staged_disk.display()
            ),
            source,
        })?;
        set_readonly_0444(&staged_disk)?;

        let staged_aux = staging_dir.join(&aux_file);
        fs::copy(&req.aux_path, &staged_aux).map_err(|source| ImportError::Io {
            context: format!(
                "copy aux '{}' -> '{}'",
                req.aux_path.display(),
                staged_aux.display()
            ),
            source,
        })?;
        set_readonly_0444(&staged_aux)?;

        if let Some(pubkey) = &validated_pubkey {
            let staged_pubkey = staging_dir.join("authorized_keys.pub");
            fs::write(&staged_pubkey, format!("{pubkey}\n")).map_err(|source| ImportError::Io {
                context: format!("write '{}'", staged_pubkey.display()),
                source,
            })?;
            set_readonly_0444(&staged_pubkey)?;
        }

        let metadata = ImportMetadata {
            name: name.clone(),
            ecid,
            disk_format,
            disk_file,
            aux_file,
            xlate_status: req.xlate_status,
            ssh_provisioned: validated_pubkey.is_some(),
            ssv_bypass: req.xlate_status == XlateStatus::PreTranslated,
        };

        let staged_meta = staging_dir.join("metadata.json");
        fs::write(&staged_meta, metadata.to_json()).map_err(|source| ImportError::Io {
            context: format!("write '{}'", staged_meta.display()),
            source,
        })?;
        set_readonly_0444(&staged_meta)?;

        fs::rename(&staging_dir, &final_dir).map_err(|source| ImportError::Io {
            context: format!(
                "commit staged image '{}' -> '{}'",
                staging_dir.display(),
                final_dir.display()
            ),
            source,
        })?;

        Ok(metadata)
    })();

    match stage_result {
        Ok(metadata) => {
            let disk_path = final_dir.join(&metadata.disk_file);
            let aux_path = final_dir.join(&metadata.aux_file);
            let metadata_path = final_dir.join("metadata.json");
            let ssh_pubkey_path = if validated_pubkey.is_some() {
                Some(final_dir.join("authorized_keys.pub"))
            } else {
                None
            };
            Ok(ImportResult {
                image_dir: final_dir,
                disk_path,
                aux_path,
                metadata_path,
                ssh_pubkey_path,
                metadata,
            })
        }
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            Err(err)
        }
    }
}

fn set_readonly_0444(path: &Path) -> Result<(), ImportError> {
    let perms = fs::Permissions::from_mode(0o444);
    fs::set_permissions(path, perms).map_err(|source| ImportError::Io {
        context: format!("chmod 0444 '{}'", path.display()),
        source,
    })
}

/// Resolves the default `arm-mac-kvm` state directory (`$XDG_DATA_HOME/arm-mac-kvm`
/// or `$HOME/.local/share/arm-mac-kvm`).
#[must_use]
pub fn default_state_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("arm-mac-kvm");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("share")
                .join("arm-mac-kvm");
        }
    }
    PathBuf::from(".arm-mac-kvm")
}

/// Escapes a string slice into a valid JSON string literal (including quotes).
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
