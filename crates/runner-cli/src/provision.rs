// SPDX-License-Identifier: MIT OR Apache-2.0

//! Automated PL011 single-user serial console SSH provisioner.
//!
//! Solves the fresh-macOS Setup Assistant / SSH-off bootstrap problem in
//! headless KVM environments by booting with `boot-args="-v serial=3 -s"`
//! (`BootMode::SingleUserProvision`) attached to a QEMU PL011 Unix stream
//! socket (`-serial unix:<path>/console.sock,server,nowait`), waiting for the
//! single-user root prompt, and executing a deterministic provisioning
//! sequence without hardcoded passwords or Linux RW APFS drivers.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::ambrosia::{BootMode, SINGLE_USER_PROVISION_BOOT_ARGS};

/// Default local admin username provisioned in the guest.
pub const DEFAULT_PROVISION_USERNAME: &str = "builder";

/// Default APFS Data volume mount point in macOS single-user mode.
pub const DEFAULT_DATA_VOLUME_MOUNT: &str = "/Volumes/Data";

/// Supported OpenSSH public key algorithm prefixes.
const ALLOWED_SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
];

/// Private-key markers that must always be rejected when an SSH public key is expected.
const PRIVATE_KEY_MARKERS: &[&str] = &[
    "PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN DSA PRIVATE KEY",
    "BEGIN PGP PRIVATE KEY",
];

/// Returns the `Ambrosia` [`BootMode`] required for single-user serial provisioning.
#[must_use]
pub const fn provision_boot_mode() -> BootMode {
    BootMode::SingleUserProvision
}

/// Returns the kernel `boot-args` string (`-v serial=3 -s`) for single-user provisioning.
#[must_use]
pub const fn provision_boot_args() -> &'static str {
    SINGLE_USER_PROVISION_BOOT_ARGS
}

/// Formats the QEMU `-serial` argument for the PL011 provisioning Unix socket.
#[must_use]
pub fn qemu_serial_socket_arg(socket_path: &Path) -> String {
    format!("unix:{},server,nowait", socket_path.display())
}

/// Errors returned during SSH public key validation or PL011 single-user provisioning.
#[derive(Debug)]
pub enum ProvisionError {
    /// Caller supplied a private key where an SSH public key is required.
    PrivateKeyRejected,
    /// SSH public key is empty, malformed, uses an unsupported algorithm, or has invalid base64.
    InvalidSshPublicKey(String),
    /// Provisioning username is invalid or unsafe for shell/directory services.
    InvalidUsername(String),
    /// Data volume mount path is invalid or unsafe.
    InvalidMountPath(String),
    /// Failed to connect to the QEMU PL011 Unix domain socket within the timeout.
    SocketConnect {
        /// Target Unix socket path.
        path: PathBuf,
        /// Underlying OS I/O error.
        source: io::Error,
    },
    /// I/O error while reading or writing to the PL011 serial stream.
    Io {
        /// Provisioning step name.
        step: String,
        /// Underlying OS I/O error.
        source: io::Error,
    },
    /// Timed out waiting for a single-user shell prompt acknowledgment.
    PromptTimeout {
        /// Provisioning step name.
        step: String,
        /// Serial output observed before timeout.
        observed: String,
    },
    /// Serial socket closed unexpectedly before completing the step.
    UnexpectedEof {
        /// Provisioning step name.
        step: String,
        /// Serial output observed before EOF.
        observed: String,
    },
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivateKeyRejected => write!(
                f,
                "private key material rejected: provide an SSH public key (.pub), never a private key"
            ),
            Self::InvalidSshPublicKey(reason) => write!(f, "invalid SSH public key: {reason}"),
            Self::InvalidUsername(name) => write!(
                f,
                "invalid provisioning username '{name}' (must start with ASCII lowercase letter and contain only [a-z0-9_-])"
            ),
            Self::InvalidMountPath(path) => {
                write!(f, "invalid data volume mount path '{path}'")
            }
            Self::SocketConnect { path, source } => write!(
                f,
                "failed to connect to PL011 serial socket '{}': {source}",
                path.display()
            ),
            Self::Io { step, source } => {
                write!(f, "PL011 serial I/O error during step '{step}': {source}")
            }
            Self::PromptTimeout { step, observed } => write!(
                f,
                "timed out waiting for single-user root prompt during step '{step}' (observed: {:?})",
                truncate_for_error(observed)
            ),
            Self::UnexpectedEof { step, observed } => write!(
                f,
                "PL011 serial console closed unexpectedly during step '{step}' (observed: {:?})",
                truncate_for_error(observed)
            ),
        }
    }
}

impl std::error::Error for ProvisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SocketConnect { source, .. } | Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn truncate_for_error(s: &str) -> &str {
    const MAX_LEN: usize = 200;
    if s.len() <= MAX_LEN {
        s
    } else {
        let mut idx = s.len() - MAX_LEN;
        while !s.is_char_boundary(idx) && idx < s.len() {
            idx += 1;
        }
        &s[idx..]
    }
}

/// Validates and normalizes an OpenSSH public key string.
///
/// Accepts `ssh-ed25519`, `ssh-rsa`, and `ecdsa-sha2-*` public keys. Rejects
/// private keys, multi-line inputs, control characters, unsupported key types,
/// and malformed base64 payloads.
///
/// # Errors
/// - [`ProvisionError::PrivateKeyRejected`] if private key markers are detected.
/// - [`ProvisionError::InvalidSshPublicKey`] if the key format or base64 payload is invalid.
pub fn validate_ssh_pubkey(raw: &str) -> Result<String, ProvisionError> {
    let upper = raw.to_ascii_uppercase();
    for marker in PRIVATE_KEY_MARKERS {
        if upper.contains(marker) {
            return Err(ProvisionError::PrivateKeyRejected);
        }
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProvisionError::InvalidSshPublicKey(
            "public key is empty".to_string(),
        ));
    }

    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return Err(ProvisionError::InvalidSshPublicKey(
            "public key must be a single line without control characters".to_string(),
        ));
    }

    if trimmed.chars().any(|c| c.is_control() && c != '\t') {
        return Err(ProvisionError::InvalidSshPublicKey(
            "public key contains disallowed control characters".to_string(),
        ));
    }

    let mut parts = trimmed.split_whitespace();
    let key_type = parts.next().ok_or_else(|| {
        ProvisionError::InvalidSshPublicKey("missing SSH key algorithm prefix".to_string())
    })?;

    if !ALLOWED_SSH_KEY_TYPES.contains(&key_type) {
        return Err(ProvisionError::InvalidSshPublicKey(format!(
            "unsupported key type '{key_type}' (expected one of: {})",
            ALLOWED_SSH_KEY_TYPES.join(", ")
        )));
    }

    let key_blob = parts.next().ok_or_else(|| {
        ProvisionError::InvalidSshPublicKey("missing base64 key data".to_string())
    })?;

    if !is_valid_base64(key_blob) {
        return Err(ProvisionError::InvalidSshPublicKey(
            "key payload is not valid base64".to_string(),
        ));
    }

    let comment_parts: Vec<&str> = parts.collect();
    if comment_parts.is_empty() {
        Ok(format!("{key_type} {key_blob}"))
    } else {
        Ok(format!("{key_type} {key_blob} {}", comment_parts.join(" ")))
    }
}

/// Reads and validates an OpenSSH public key from a file on disk.
///
/// # Errors
/// Returns [`ProvisionError::Io`] if the file cannot be read, or validation
/// errors from [`validate_ssh_pubkey`].
pub fn load_ssh_pubkey_from_file(path: &Path) -> Result<String, ProvisionError> {
    let contents = fs::read_to_string(path).map_err(|source| ProvisionError::Io {
        step: format!("read_ssh_pubkey({})", path.display()),
        source,
    })?;
    validate_ssh_pubkey(&contents)
}

fn is_valid_base64(s: &str) -> bool {
    // Minimum plausible OpenSSH key blob length (e.g. ssh-ed25519 is 68 base64 chars;
    // allow >= 16 chars for compact synthetic test keys while rejecting trivial strings).
    if s.len() < 16 || !s.len().is_multiple_of(4) {
        return false;
    }

    let bytes = s.as_bytes();
    let mut padding_seen = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'=' {
            padding_seen += 1;
            if padding_seen > 2 || idx < bytes.len() - 2 {
                return false;
            }
        } else {
            if padding_seen > 0 {
                return false;
            }
            let valid = b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
            if !valid {
                return false;
            }
        }
    }
    true
}

fn validate_username(username: &str) -> Result<(), ProvisionError> {
    if username.is_empty() || username.len() > 32 {
        return Err(ProvisionError::InvalidUsername(username.to_string()));
    }
    let mut chars = username.chars();
    let Some(first) = chars.next() else {
        return Err(ProvisionError::InvalidUsername(username.to_string()));
    };
    if !first.is_ascii_lowercase() {
        return Err(ProvisionError::InvalidUsername(username.to_string()));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return Err(ProvisionError::InvalidUsername(username.to_string()));
    }
    Ok(())
}

fn validate_mount_path(path: &str) -> Result<(), ProvisionError> {
    if !path.starts_with('/')
        || path.contains('\0')
        || path.contains('\n')
        || path.contains('\r')
        || path.contains('\'')
        || path.contains(' ')
    {
        return Err(ProvisionError::InvalidMountPath(path.to_string()));
    }
    Ok(())
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Configuration for [`run_pl011_single_user_provision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionConfig {
    /// Local admin account name to create in the guest (default: `"builder"`).
    pub username: String,
    /// Numeric UID for the local admin user (default: `501`).
    pub uid: u32,
    /// Numeric primary GID for the local admin user (default: `20`, macOS `staff`).
    pub gid: u32,
    /// Validated OpenSSH public key installed into `authorized_keys`.
    pub ssh_public_key: String,
    /// APFS Data volume mount point in single-user mode (default: `"/Volumes/Data"`).
    pub data_volume_mount: String,
    /// Maximum duration to retry connecting to the PL011 Unix socket.
    pub connect_timeout: Duration,
    /// Read timeout per provisioning step while waiting for a root shell prompt.
    pub read_timeout: Duration,
    /// Write timeout per provisioning command.
    pub write_timeout: Duration,
    /// Prompt suffixes recognized as single-user root shell acknowledgments.
    pub prompt_markers: Vec<String>,
}

impl ProvisionConfig {
    /// Builds a default provisioning configuration for the `builder` admin user.
    #[must_use]
    pub fn for_builder(ssh_public_key: impl Into<String>) -> Self {
        Self {
            username: DEFAULT_PROVISION_USERNAME.to_string(),
            uid: 501,
            gid: 20,
            ssh_public_key: ssh_public_key.into(),
            data_volume_mount: DEFAULT_DATA_VOLUME_MOUNT.to_string(),
            connect_timeout: Duration::from_secs(30),
            read_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(5),
            prompt_markers: vec![
                ":/ root# ".to_string(),
                ":/ root#".to_string(),
                "root# ".to_string(),
                "root#".to_string(),
                "# ".to_string(),
            ],
        }
    }
}

/// Transcript record for a single provisioning step sent over PL011 serial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionStepRecord {
    /// Stable step identifier.
    pub name: String,
    /// Command line sent to the single-user root shell.
    pub command: String,
    /// Serial output captured until the next prompt or halt.
    pub output: String,
}

/// Complete audit transcript produced by [`run_pl011_single_user_provision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionTranscript {
    /// `Ambrosia` boot mode used (`BootMode::SingleUserProvision`).
    pub boot_mode: BootMode,
    /// Kernel `boot-args` used (`-v serial=3 -s`).
    pub boot_args: String,
    /// Provisioned admin username.
    pub username: String,
    /// Normalized OpenSSH public key installed in the guest.
    pub ssh_public_key: String,
    /// Ordered step-by-step provisioning records.
    pub steps: Vec<ProvisionStepRecord>,
    /// Combined raw serial transcript (commands + guest output).
    pub raw_log: String,
    /// Whether the final `halt` command was issued and acknowledged/closed cleanly.
    pub halted: bool,
}

/// Builds the deterministic list of `(step_name, shell_command)` pairs for
/// macOS single-user headless SSH provisioning.
fn build_provision_commands(
    config: &ProvisionConfig,
    normalized_pubkey: &str,
) -> Vec<(String, String)> {
    let mount = config.data_volume_mount.trim_end_matches('/');
    let user = &config.username;
    let uid = config.uid;
    let gid = config.gid;
    let dscl_store = format!("{mount}/private/var/db/dslocal/nodes/Default");
    let home_dir = format!("{mount}/Users/{user}");
    let ssh_dir = format!("{home_dir}/.ssh");
    let auth_keys = format!("{ssh_dir}/authorized_keys");
    let sudoers_dir = format!("{mount}/private/etc/sudoers.d");
    let sudoers_file = format!("{sudoers_dir}/{user}");
    let quoted_pubkey = shell_single_quote(normalized_pubkey);

    vec![
        (
            "mount_data".to_string(),
            format!("mount -uw {mount}"),
        ),
        (
            "apple_setup_done".to_string(),
            format!("touch {mount}/private/var/db/.AppleSetupDone"),
        ),
        (
            "create_admin_user".to_string(),
            format!(
                "dscl -f {dscl_store} localonly -create /Local/Default/Users/{user} && \
                 dscl -f {dscl_store} localonly -create /Local/Default/Users/{user} UserShell /bin/zsh && \
                 dscl -f {dscl_store} localonly -create /Local/Default/Users/{user} UniqueID {uid} && \
                 dscl -f {dscl_store} localonly -create /Local/Default/Users/{user} PrimaryGroupID {gid} && \
                 dscl -f {dscl_store} localonly -create /Local/Default/Users/{user} NFSHomeDirectory /Users/{user} && \
                 dscl -f {dscl_store} localonly -append /Local/Default/Groups/admin GroupMembership {user} && \
                 mkdir -p {sudoers_dir} && \
                 printf '{user} ALL=(ALL) NOPASSWD: ALL\\n' > {sudoers_file} && \
                 chmod 0440 {sudoers_file}"
            ),
        ),
        (
            "install_ssh_pubkey".to_string(),
            format!(
                "mkdir -p {ssh_dir} && \
                 chmod 0700 {ssh_dir} && \
                 printf '%s\\n' {quoted_pubkey} > {auth_keys} && \
                 chmod 0600 {auth_keys} && \
                 chown -R {uid}:{gid} {home_dir}"
            ),
        ),
        (
            "enable_sshd".to_string(),
            "launchctl enable system/com.openssh.sshd || launchctl load -w /System/Library/LaunchDaemons/ssh.plist".to_string(),
        ),
        (
            "disable_sleep".to_string(),
            "pmset -a sleep 0 displaysleep 0 disksleep 0".to_string(),
        ),
        (
            "halt_guest".to_string(),
            "sync && halt".to_string(),
        ),
    ]
}

fn connect_with_timeout(
    socket_path: &Path,
    timeout: Duration,
) -> Result<UnixStream, ProvisionError> {
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(socket_path) {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                let retryable = matches!(
                    err.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::WouldBlock
                );
                if !retryable || Instant::now() >= deadline {
                    return Err(ProvisionError::SocketConnect {
                        path: socket_path.to_path_buf(),
                        source: err,
                    });
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn buffer_matches_prompt(buf: &str, markers: &[String]) -> bool {
    let trimmed_cr = buf.trim_end_matches('\r');
    markers.iter().any(|marker| {
        if marker.is_empty() {
            return false;
        }
        trimmed_cr.ends_with(marker.as_str()) || trimmed_cr.trim_end().ends_with(marker.trim_end())
    })
}

fn read_until_prompt(
    stream: &mut UnixStream,
    step: &str,
    markers: &[String],
    timeout: Duration,
    allow_eof_as_done: bool,
) -> Result<String, ProvisionError> {
    let deadline = Instant::now() + timeout;
    let mut collected = String::new();
    let mut chunk = [0u8; 1024];

    loop {
        let now = Instant::now();
        if now >= deadline {
            if allow_eof_as_done && !collected.is_empty() {
                return Ok(collected);
            }
            return Err(ProvisionError::PromptTimeout {
                step: step.to_string(),
                observed: collected,
            });
        }

        let remaining = deadline.saturating_duration_since(now);
        let slice_timeout = remaining.min(Duration::from_millis(250));
        stream
            .set_read_timeout(Some(slice_timeout))
            .map_err(|source| ProvisionError::Io {
                step: step.to_string(),
                source,
            })?;

        match stream.read(&mut chunk) {
            Ok(0) => {
                if allow_eof_as_done {
                    return Ok(collected);
                }
                return Err(ProvisionError::UnexpectedEof {
                    step: step.to_string(),
                    observed: collected,
                });
            }
            Ok(n) => {
                collected.push_str(&String::from_utf8_lossy(&chunk[..n]));
                if buffer_matches_prompt(&collected, markers) {
                    return Ok(collected);
                }
                if allow_eof_as_done {
                    let lower = collected.to_ascii_lowercase();
                    if lower.contains("halted") || lower.contains("halting") {
                        return Ok(collected);
                    }
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(err)
                if allow_eof_as_done
                    && matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                    ) =>
            {
                return Ok(collected);
            }
            Err(source) => {
                return Err(ProvisionError::Io {
                    step: step.to_string(),
                    source,
                });
            }
        }
    }
}

/// Runs the automated PL011 single-user serial console provisioning handshake.
///
/// Connects to `socket_path` (QEMU `-serial unix:<path>/console.sock,server,nowait`),
/// detects the single-user root prompt, executes the deterministic provisioning
/// commands (mount Data volume, `.AppleSetupDone`, local admin `builder` with
/// passwordless sudo, validated SSH public key installation, `com.openssh.sshd`
/// enablement, `pmset` sleep disablement, and clean `halt`), and returns the
/// full [`ProvisionTranscript`].
///
/// # Errors
/// Returns [`ProvisionError`] on invalid SSH public key/username, socket
/// connection failure, I/O error, prompt timeout, or unexpected EOF.
pub fn run_pl011_single_user_provision(
    socket_path: &Path,
    config: &ProvisionConfig,
) -> Result<ProvisionTranscript, ProvisionError> {
    let normalized_pubkey = validate_ssh_pubkey(&config.ssh_public_key)?;
    validate_username(&config.username)?;
    validate_mount_path(&config.data_volume_mount)?;

    let mut stream = connect_with_timeout(socket_path, config.connect_timeout)?;
    stream
        .set_write_timeout(Some(config.write_timeout))
        .map_err(|source| ProvisionError::Io {
            step: "configure_write_timeout".to_string(),
            source,
        })?;

    let mut raw_log = String::new();
    let initial_banner = read_until_prompt(
        &mut stream,
        "wait_initial_prompt",
        &config.prompt_markers,
        config.read_timeout,
        false,
    )?;
    raw_log.push_str(&initial_banner);

    let commands = build_provision_commands(config, &normalized_pubkey);
    let mut steps = Vec::with_capacity(commands.len());

    for (step_name, cmd) in commands {
        let is_halt = step_name == "halt_guest";
        let line = format!("{cmd}\n");

        stream
            .write_all(line.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|source| ProvisionError::Io {
                step: step_name.clone(),
                source,
            })?;

        raw_log.push_str(&line);

        let output = read_until_prompt(
            &mut stream,
            &step_name,
            &config.prompt_markers,
            config.read_timeout,
            is_halt,
        )?;
        raw_log.push_str(&output);

        steps.push(ProvisionStepRecord {
            name: step_name,
            command: cmd,
            output,
        });
    }

    Ok(ProvisionTranscript {
        boot_mode: provision_boot_mode(),
        boot_args: provision_boot_args().to_string(),
        username: config.username.clone(),
        ssh_public_key: normalized_pubkey,
        steps,
        raw_log,
        halted: true,
    })
}
