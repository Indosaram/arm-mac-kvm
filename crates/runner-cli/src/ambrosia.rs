// SPDX-License-Identifier: MIT OR Apache-2.0

//! Version-profiled headless `Ambrosia` KVM bundle and `ambrosia-config.toml` generator.
//!
//! Generates deterministic `Ambrosia` boot configurations and masked ARM64
//! `Kernel > Patch` descriptors without embedding Apple binaries or relying on
//! bare hardcoded byte offsets. All kernel patches use masked instruction-byte
//! matching (`find` / `mask` / `replace`) with explicit macOS build-ID validation.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::timer::{TimerCalibration, TimerError};

/// Supported macOS 27.2.1 build profile identifier.
pub const MACOS_27_2_1_BUILD_ID: &str = "27.2.1";

/// Default headless normal-boot kernel `boot-args` (PL011 serial=3, verbose, AMFI bypass).
pub const DEFAULT_HEADLESS_BOOT_ARGS: &str = "-v serial=3 amfi_get_out_of_my_way=1";

/// Single-user provisioning `boot-args` for PL011 serial SSH bootstrap (Todo 12).
pub const SINGLE_USER_PROVISION_BOOT_ARGS: &str = "-v serial=3 -s";

/// ARM64 `NOP` instruction (`0xD503_201F`, little-endian).
const ARM64_NOP: u32 = 0xD503_201F;

/// Errors returned during `Ambrosia` bundle generation or masked kernel patching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AmbrosiaError {
    /// Requested macOS build ID does not have a verified `Ambrosia` patch profile.
    UnsupportedBuildId(String),
    /// Invalid host `CNTFRQ_EL0` timer frequency.
    InvalidTimer(TimerError),
    /// Masked ARM64 instruction pattern was absent or mutated in the target buffer.
    PatchPatternNotFound {
        /// Stable identifier of the failed patch descriptor.
        patch_id: String,
        /// Human-readable patch description.
        comment: String,
    },
    /// Patch descriptor has mismatched or empty `find`/`mask`/`replace` byte lengths.
    InvalidPatchDescriptor {
        /// Stable identifier of the malformed patch descriptor.
        patch_id: String,
        /// Reason why the descriptor is invalid.
        reason: String,
    },
}

impl From<TimerError> for AmbrosiaError {
    fn from(err: TimerError) -> Self {
        Self::InvalidTimer(err)
    }
}

impl fmt::Display for AmbrosiaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedBuildId(id) => {
                write!(
                    f,
                    "unsupported macOS build ID '{id}' (supported: {MACOS_27_2_1_BUILD_ID})"
                )
            }
            Self::InvalidTimer(err) => write!(f, "timer calibration error: {err}"),
            Self::PatchPatternNotFound { patch_id, comment } => {
                write!(
                    f,
                    "masked kernel patch pattern not found for '{patch_id}' ({comment})"
                )
            }
            Self::InvalidPatchDescriptor { patch_id, reason } => {
                write!(f, "invalid patch descriptor '{patch_id}': {reason}")
            }
        }
    }
}

impl std::error::Error for AmbrosiaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidTimer(err) => Some(err),
            _ => None,
        }
    }
}

/// Supported macOS version profiles with verified masked `Kernel > Patch` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacOsProfile {
    /// macOS 27.2.1 headless `vmapple` KVM profile.
    MacOs27_2_1,
}

impl MacOsProfile {
    /// Resolves a macOS build ID string into a supported [`MacOsProfile`].
    ///
    /// # Errors
    /// Returns [`AmbrosiaError::UnsupportedBuildId`] for any unrecognized build ID.
    pub fn from_build_id(build_id: &str) -> Result<Self, AmbrosiaError> {
        match build_id.trim() {
            MACOS_27_2_1_BUILD_ID => Ok(Self::MacOs27_2_1),
            other => Err(AmbrosiaError::UnsupportedBuildId(other.to_string())),
        }
    }

    /// Returns the canonical build ID string for this profile.
    #[must_use]
    pub const fn build_id(self) -> &'static str {
        match self {
            Self::MacOs27_2_1 => MACOS_27_2_1_BUILD_ID,
        }
    }
}

/// Boot mode controlling Device Tree `boot-args` emitted in `ambrosia-config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// Normal headless KVM boot (`-v serial=3 amfi_get_out_of_my_way=1` by default).
    HeadlessNormal,
    /// Single-user PL011 serial bootstrap mode (`-v serial=3 -s`) for Todo 12 SSH provisioning.
    SingleUserProvision,
}

impl BootMode {
    /// Returns a stable string identifier for TOML serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HeadlessNormal => "headless-normal",
            Self::SingleUserProvision => "single-user-provision",
        }
    }
}

/// Functional category of an `Ambrosia` `Kernel > Patch` descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchCategory {
    /// Core KVM `vmapple` bring-up patch (Apple MSR, timer, GICv3, headless platform).
    KvmBoot,
    /// Toggleable SSV / AMFI bypass required when `xlate` modifies userland payloads.
    SsvAmfiBypass,
    /// Host `CNTFRQ_EL0` `rtclock` calibration patch derived from [`TimerCalibration`].
    TimerCalibration,
}

impl PatchCategory {
    /// Returns a stable string identifier for TOML serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KvmBoot => "kvm-boot",
            Self::SsvAmfiBypass => "ssv-amfi-bypass",
            Self::TimerCalibration => "timer-calibration",
        }
    }
}

/// A masked ARM64 instruction-byte `Kernel > Patch` descriptor.
///
/// Matching checks `(buf[pos + i] & mask[i]) == (find[i] & mask[i])` across every
/// byte of the instruction sequence. Bare hardcoded offsets are never used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedKernelPatch {
    /// Stable patch identifier.
    pub id: String,
    /// Patch category.
    pub category: PatchCategory,
    /// Target macOS build ID validated before applying the patch.
    pub build_id: String,
    /// Expected ARM64 instruction bytes (little-endian).
    pub find: Vec<u8>,
    /// Bitmask applied to `find` and candidate buffer bytes (`0xFF` = exact, `0x00` = wildcard).
    pub mask: Vec<u8>,
    /// Replacement ARM64 instruction bytes (little-endian).
    pub replace: Vec<u8>,
    /// Human-readable rationale for the patch.
    pub comment: String,
    /// Whether this patch is enabled in the generated `Ambrosia` config.
    pub enabled: bool,
}

impl MaskedKernelPatch {
    /// Validates internal descriptor invariants (`find`, `mask`, `replace` non-empty and equal length).
    ///
    /// # Errors
    /// Returns [`AmbrosiaError::InvalidPatchDescriptor`] if lengths are empty or mismatched.
    pub fn validate(&self) -> Result<(), AmbrosiaError> {
        if self.find.is_empty() {
            return Err(AmbrosiaError::InvalidPatchDescriptor {
                patch_id: self.id.clone(),
                reason: "find pattern must not be empty".to_string(),
            });
        }
        if self.find.len() != self.mask.len() || self.find.len() != self.replace.len() {
            return Err(AmbrosiaError::InvalidPatchDescriptor {
                patch_id: self.id.clone(),
                reason: format!(
                    "mismatched lengths: find={}, mask={}, replace={}",
                    self.find.len(),
                    self.mask.len(),
                    self.replace.len()
                ),
            });
        }
        Ok(())
    }
}

/// Applies a single [`MaskedKernelPatch`] to an in-memory ARM64 instruction buffer.
///
/// Scans `buf` for the first position where every byte `j` satisfies
/// `(buf[pos + j] & patch.mask[j]) == (patch.find[j] & patch.mask[j])`, writes
/// `patch.replace` at that offset, and returns `Ok(pos)`.
///
/// # Errors
/// - [`AmbrosiaError::InvalidPatchDescriptor`] if the patch lengths are invalid.
/// - [`AmbrosiaError::PatchPatternNotFound`] if the masked instruction sequence
///   is absent or mutated in `buf`.
pub fn apply_masked_patch(
    buf: &mut [u8],
    patch: &MaskedKernelPatch,
) -> Result<usize, AmbrosiaError> {
    patch.validate()?;

    let pat_len = patch.find.len();
    if buf.len() < pat_len {
        return Err(AmbrosiaError::PatchPatternNotFound {
            patch_id: patch.id.clone(),
            comment: patch.comment.clone(),
        });
    }

    for pos in 0..=(buf.len() - pat_len) {
        let mut matched = true;
        for j in 0..pat_len {
            if (buf[pos + j] & patch.mask[j]) != (patch.find[j] & patch.mask[j]) {
                matched = false;
                break;
            }
        }
        if matched {
            buf[pos..pos + pat_len].copy_from_slice(&patch.replace);
            return Ok(pos);
        }
    }

    Err(AmbrosiaError::PatchPatternNotFound {
        patch_id: patch.id.clone(),
        comment: patch.comment.clone(),
    })
}

/// Applies all enabled [`MaskedKernelPatch`] descriptors in order, failing fast
/// if any pattern is missing or mutated.
///
/// # Errors
/// Returns the first [`AmbrosiaError`] encountered.
pub fn apply_all_patches(
    buf: &mut [u8],
    patches: &[MaskedKernelPatch],
) -> Result<Vec<(String, usize)>, AmbrosiaError> {
    let mut applied = Vec::new();
    for patch in patches {
        if !patch.enabled {
            continue;
        }
        let offset = apply_masked_patch(buf, patch)?;
        applied.push((patch.id.clone(), offset));
    }
    Ok(applied)
}

/// Headless Device Tree overrides emitted into `ambrosia-config.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceTreeOverrides {
    /// Kernel `boot-args` string injected into `/chosen/boot-args`.
    pub boot_args: String,
    /// Host `CNTFRQ_EL0` frequency in Hz for `/cpus/cpu@N/timebase-frequency`.
    pub timebase_frequency_hz: u64,
    /// Canonical big-endian FDT bytes for `timebase-frequency`.
    pub timebase_frequency_be: Vec<u8>,
    /// Host `CNTFRQ_EL0` frequency in Hz for `/timer/clock-frequency`.
    pub clock_frequency_hz: u64,
    /// Canonical big-endian FDT bytes for `clock-frequency`.
    pub clock_frequency_be: Vec<u8>,
    /// Disables virtual GPU / framebuffer initialization for headless server KVM.
    pub headless_display_disabled: bool,
    /// PL011 serial console port index (`3` for `serial=3`).
    pub serial_console_port: u8,
}

/// Input parameters for generating an [`AmbrosiaBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbrosiaBundleConfig {
    /// Target macOS build ID (e.g. `"27.2.1"`).
    pub build_id: String,
    /// True host `CNTFRQ_EL0` frequency in Hz.
    pub host_cntfrq_hz: u64,
    /// Enables SSV and AMFI bypass patches (required when `xlate` modifies userland payloads).
    pub ssv_amfi_bypass: bool,
    /// Boot mode (`HeadlessNormal` or `SingleUserProvision`).
    pub boot_mode: BootMode,
    /// Optional custom `boot-args` override for [`BootMode::HeadlessNormal`].
    pub custom_boot_args: Option<String>,
    /// Optional Auxiliary Kernel Collection (`Auxiliary KC`) path for injection.
    pub auxiliary_kc_path: Option<String>,
}

impl AmbrosiaBundleConfig {
    /// Creates a standard headless macOS `27.2.1` bundle configuration for the given host `CNTFRQ_EL0`.
    #[must_use]
    pub fn headless_27_2_1(host_cntfrq_hz: u64, ssv_amfi_bypass: bool) -> Self {
        Self {
            build_id: MACOS_27_2_1_BUILD_ID.to_string(),
            host_cntfrq_hz,
            ssv_amfi_bypass,
            boot_mode: BootMode::HeadlessNormal,
            custom_boot_args: None,
            auxiliary_kc_path: None,
        }
    }
}

/// Generated headless `Ambrosia` firmware bundle manifest and patch set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbrosiaBundle {
    /// Validated macOS profile.
    pub profile: MacOsProfile,
    /// Validated host timer calibration parameters.
    pub timer: TimerCalibration,
    /// Active boot mode.
    pub boot_mode: BootMode,
    /// Whether SSV/AMFI bypass patches are active.
    pub ssv_amfi_bypass: bool,
    /// Optional Auxiliary KC path.
    pub auxiliary_kc_path: Option<String>,
    /// Headless Device Tree overrides.
    pub device_tree: DeviceTreeOverrides,
    /// Ordered masked `Kernel > Patch` descriptors.
    pub patches: Vec<MaskedKernelPatch>,
}

impl AmbrosiaBundle {
    /// Generates a validated [`AmbrosiaBundle`] from [`AmbrosiaBundleConfig`].
    ///
    /// # Errors
    /// - [`AmbrosiaError::UnsupportedBuildId`] if `config.build_id` is not supported.
    /// - [`AmbrosiaError::InvalidTimer`] if `config.host_cntfrq_hz == 0`.
    pub fn generate(config: &AmbrosiaBundleConfig) -> Result<Self, AmbrosiaError> {
        let profile = MacOsProfile::from_build_id(&config.build_id)?;
        let timer = TimerCalibration::new(config.host_cntfrq_hz)?;

        let boot_args = match config.boot_mode {
            BootMode::SingleUserProvision => SINGLE_USER_PROVISION_BOOT_ARGS.to_string(),
            BootMode::HeadlessNormal => config
                .custom_boot_args
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_HEADLESS_BOOT_ARGS)
                .to_string(),
        };

        let device_tree = DeviceTreeOverrides {
            boot_args,
            timebase_frequency_hz: timer.timebase_frequency,
            timebase_frequency_be: timer.dt_timebase_frequency_bytes(),
            clock_frequency_hz: timer.timebase_frequency,
            clock_frequency_be: timer.dt_clock_frequency_bytes(),
            headless_display_disabled: true,
            serial_console_port: 3,
        };

        let patches = build_patches_for_profile(profile, &timer, config.ssv_amfi_bypass);

        Ok(Self {
            profile,
            timer,
            boot_mode: config.boot_mode,
            ssv_amfi_bypass: config.ssv_amfi_bypass,
            auxiliary_kc_path: config.auxiliary_kc_path.clone(),
            device_tree,
            patches,
        })
    }

    /// Renders a deterministic `ambrosia-config.toml` document with zero external dependencies.
    #[must_use]
    pub fn render_toml(&self) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str("# SPDX-License-Identifier: MIT OR Apache-2.0\n");
        out.push_str("# Generated by arm-mac-kvm Ambrosia headless bundle generator.\n\n");

        out.push_str("[metadata]\n");
        out.push_str(&format!(
            "build_id = \"{}\"\n",
            escape_toml_string(self.profile.build_id())
        ));
        out.push_str(&format!("boot_mode = \"{}\"\n", self.boot_mode.as_str()));
        out.push_str(&format!(
            "host_timer_profile = \"{}\"\n",
            self.timer.host_profile().label()
        ));
        out.push_str(&format!("ssv_amfi_bypass = {}\n", self.ssv_amfi_bypass));
        out.push_str("headless = true\n");
        if let Some(aux_kc) = &self.auxiliary_kc_path {
            out.push_str(&format!(
                "auxiliary_kc = \"{}\"\n",
                escape_toml_string(aux_kc)
            ));
        }

        out.push_str("\n[timer]\n");
        out.push_str(&format!("cntfrq_hz = {}\n", self.timer.cntfrq_hz));
        out.push_str(&format!(
            "timebase_frequency = {}\n",
            self.timer.timebase_frequency
        ));
        out.push_str(&format!(
            "rtclock_sec_divisor = {}\n",
            self.timer.rtclock_sec_divisor
        ));
        out.push_str(&format!("timebase_const_numer = {}\n", self.timer.numer));
        out.push_str(&format!("timebase_const_denom = {}\n", self.timer.denom));
        if let Some(hex32) = self.timer.dt_u32_hex() {
            out.push_str(&format!("dt_u32_be_hex = \"{hex32}\"\n"));
        }
        out.push_str(&format!(
            "dt_u64_be_hex = \"{}\"\n",
            self.timer.dt_u64_hex()
        ));

        out.push_str("\n[device_tree]\n");
        out.push_str(&format!(
            "boot_args = \"{}\"\n",
            escape_toml_string(&self.device_tree.boot_args)
        ));
        out.push_str(&format!(
            "timebase_frequency_hz = {}\n",
            self.device_tree.timebase_frequency_hz
        ));
        out.push_str(&format!(
            "timebase_frequency_be = \"{}\"\n",
            encode_hex_upper(&self.device_tree.timebase_frequency_be)
        ));
        out.push_str(&format!(
            "clock_frequency_hz = {}\n",
            self.device_tree.clock_frequency_hz
        ));
        out.push_str(&format!(
            "clock_frequency_be = \"{}\"\n",
            encode_hex_upper(&self.device_tree.clock_frequency_be)
        ));
        out.push_str(&format!(
            "headless_display_disabled = {}\n",
            self.device_tree.headless_display_disabled
        ));
        out.push_str(&format!(
            "serial_console_port = {}\n",
            self.device_tree.serial_console_port
        ));

        for patch in &self.patches {
            out.push_str("\n[[kernel.patch]]\n");
            out.push_str(&format!("id = \"{}\"\n", escape_toml_string(&patch.id)));
            out.push_str(&format!("category = \"{}\"\n", patch.category.as_str()));
            out.push_str(&format!(
                "build_id = \"{}\"\n",
                escape_toml_string(&patch.build_id)
            ));
            out.push_str(&format!("enabled = {}\n", patch.enabled));
            out.push_str(&format!(
                "comment = \"{}\"\n",
                escape_toml_string(&patch.comment)
            ));
            out.push_str(&format!("find = \"{}\"\n", encode_hex_upper(&patch.find)));
            out.push_str(&format!("mask = \"{}\"\n", encode_hex_upper(&patch.mask)));
            out.push_str(&format!(
                "replace = \"{}\"\n",
                encode_hex_upper(&patch.replace)
            ));
        }

        out
    }

    /// Writes `ambrosia-config.toml` into `dir` (creating `dir` if needed) and returns its path.
    ///
    /// # Errors
    /// Returns any filesystem I/O error encountered while creating the directory or writing the file.
    pub fn write_to_dir(&self, dir: &Path) -> io::Result<PathBuf> {
        fs::create_dir_all(dir)?;
        let path = dir.join("ambrosia-config.toml");
        fs::write(&path, self.render_toml())?;
        Ok(path)
    }
}

/// Encodes a slice of 32-bit ARM64 instructions into little-endian bytes.
#[must_use]
pub fn encode_arm64_insns(insns: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(insns.len() * 4);
    for &insn in insns {
        bytes.extend_from_slice(&insn.to_le_bytes());
    }
    bytes
}

/// Encodes `MOVZ x0, #(lo16)` + `MOVK x0, #(hi16), LSL #16` + optional `MOVK x0, #(top16), LSL #32` / `NOP`
/// for loading the host `CNTFRQ_EL0` frequency in `rtclock` calibration.
#[must_use]
fn encode_rtclock_freq_insns(cntfrq_hz: u64) -> [u32; 3] {
    let lo16 = (cntfrq_hz & 0xFFFF) as u32;
    let hi16 = ((cntfrq_hz >> 16) & 0xFFFF) as u32;
    let top16 = ((cntfrq_hz >> 32) & 0xFFFF) as u32;

    let movz_x0_lo = 0xD280_0000 | (lo16 << 5);
    let movk_x0_hi = 0xF2A0_0000 | (hi16 << 5);
    let third = if top16 == 0 {
        ARM64_NOP
    } else {
        0xF2C0_0000 | (top16 << 5)
    };

    [movz_x0_lo, movk_x0_hi, third]
}

fn build_patches_for_profile(
    profile: MacOsProfile,
    timer: &TimerCalibration,
    ssv_amfi_bypass: bool,
) -> Vec<MaskedKernelPatch> {
    let build_id = profile.build_id().to_string();
    let mut patches = Vec::with_capacity(if ssv_amfi_bypass { 7 } else { 5 });

    // (a) 4 KVM boot patches (Apple MSR / timer / GICv3 / vmapple headless bring-up)
    // 1. Apple MSR probe (`MRS xN, S3_6_c15_c1_0` -> `MOVZ x0, #0; NOP`), masking Rt bits [4:0]
    patches.push(MaskedKernelPatch {
        id: "kvm-01-apple-msr-bringup".to_string(),
        category: PatchCategory::KvmBoot,
        build_id: build_id.clone(),
        find: encode_arm64_insns(&[0xD53E_F100, 0xD503_3FDF]),
        mask: encode_arm64_insns(&[0xFFFF_FFE0, 0xFFFF_FFFF]),
        replace: encode_arm64_insns(&[0xD280_0000, ARM64_NOP]),
        comment:
            "KVM boot 1/4: neutralize unimplemented Apple S3_6_c15 MSR probe during early boot"
                .to_string(),
        enabled: true,
    });

    // 2. ARM generic timer early init gate (`MRS xN, CNTFRQ_EL0; CBZ xN, ...` -> `MRS x0, CNTFRQ_EL0; NOP`)
    patches.push(MaskedKernelPatch {
        id: "kvm-02-generic-timer-bringup".to_string(),
        category: PatchCategory::KvmBoot,
        build_id: build_id.clone(),
        find: encode_arm64_insns(&[0xD53B_E000, 0xB400_0040]),
        mask: encode_arm64_insns(&[0xFFFF_FFE0, 0xFF00_0000]),
        replace: encode_arm64_insns(&[0xD53B_E000, ARM64_NOP]),
        comment:
            "KVM boot 2/4: bypass Apple-specific 24 MHz timer assertion in early generic timer init"
                .to_string(),
        enabled: true,
    });

    // 3. GICv3 / VGIC interrupt controller alignment (`MRS xN, ICC_SRE_EL1; TBZ ...` -> `MOVZ x0, #7; NOP`)
    patches.push(MaskedKernelPatch {
        id: "kvm-03-gicv3-vgic-align".to_string(),
        category: PatchCategory::KvmBoot,
        build_id: build_id.clone(),
        find: encode_arm64_insns(&[0xD538_CC50, 0x3600_0050]),
        mask: encode_arm64_insns(&[0xFFFF_FFE0, 0xFF00_0000]),
        replace: encode_arm64_insns(&[0xD280_00E0, ARM64_NOP]),
        comment:
            "KVM boot 3/4: align GICv3/VGIC system-register enablement for non-Apple KVM hosts"
                .to_string(),
        enabled: true,
    });

    // 4. vmapple headless platform bring-up (skip virtual GPU / display framebuffer wait)
    patches.push(MaskedKernelPatch {
        id: "kvm-04-vmapple-headless-bringup".to_string(),
        category: PatchCategory::KvmBoot,
        build_id: build_id.clone(),
        find: encode_arm64_insns(&[0x5280_0020, 0x3400_0040]),
        mask: encode_arm64_insns(&[0xFFFF_FFE0, 0xFF00_0000]),
        replace: encode_arm64_insns(&[0x5280_0000, ARM64_NOP]),
        comment: "KVM boot 4/4: decouple vmapple headless bring-up from reims-vgpu display probe"
            .to_string(),
        enabled: true,
    });

    // (b) Toggleable SSV / AMFI bypass patches when `xlate` modifies userland payloads
    if ssv_amfi_bypass {
        patches.push(MaskedKernelPatch {
            id: "ssv-01-root-hash-bypass".to_string(),
            category: PatchCategory::SsvAmfiBypass,
            build_id: build_id.clone(),
            find: encode_arm64_insns(&[0x3940_0008, 0x3500_0068]),
            mask: encode_arm64_insns(&[0xFFC0_03E0, 0xFF00_0000]),
            replace: encode_arm64_insns(&[0x5280_0000, ARM64_NOP]),
            comment:
                "SSV bypass: allow xlate-modified userland payloads without APFS root-hash panic"
                    .to_string(),
            enabled: true,
        });

        patches.push(MaskedKernelPatch {
            id: "amfi-02-cs-enforcement-bypass".to_string(),
            category: PatchCategory::SsvAmfiBypass,
            build_id: build_id.clone(),
            find: encode_arm64_insns(&[0x7100_041F, 0x5400_0061]),
            mask: encode_arm64_insns(&[0xFFFF_FC1F, 0xFF00_001F]),
            replace: encode_arm64_insns(&[0x5280_0020, ARM64_NOP]),
            comment:
                "AMFI bypass: permit ARMv8.2-A translated arm64e userland binaries under xlate"
                    .to_string(),
            enabled: true,
        });
    }

    // (c) CNTFRQ_EL0 rtclock calibration patch driven by TimerCalibration
    // Matches the nominal 24 MHz (0x016E_3600) immediate load sequence and rewrites it to host cntfrq_hz.
    let nominal_24mhz = encode_rtclock_freq_insns(crate::timer::APPLE_SILICON_FREQ_HZ);
    let calibrated_host = encode_rtclock_freq_insns(timer.cntfrq_hz);
    patches.push(MaskedKernelPatch {
        id: "timer-01-rtclock-cntfrq-calibration".to_string(),
        category: PatchCategory::TimerCalibration,
        build_id,
        find: encode_arm64_insns(&nominal_24mhz),
        mask: encode_arm64_insns(&[0xFFFF_FFE0, 0xFFFF_FFE0, 0xFFFF_FFFF]),
        replace: encode_arm64_insns(&calibrated_host),
        comment: format!(
            "rtclock CNTFRQ_EL0 calibration: {} Hz (numer={}, denom={}, profile={})",
            timer.cntfrq_hz,
            timer.numer,
            timer.denom,
            timer.host_profile().label()
        ),
        enabled: true,
    });

    patches
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02X}");
    }
    s
}

fn escape_toml_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod ambrosia_tests {
    use super::*;
    use crate::timer::{
        AMPERE_ALTRA_FREQ_HZ, AMPERE_ONE_FREQ_HZ, APPLE_SILICON_FREQ_HZ, GRAVITON_FREQ_HZ,
        RASPBERRY_PI_5_FREQ_HZ,
    };

    #[test]
    fn ambrosia_27_2_1_profile_and_deterministic_toml() {
        let cfg = AmbrosiaBundleConfig::headless_27_2_1(RASPBERRY_PI_5_FREQ_HZ, true);
        let bundle_a = AmbrosiaBundle::generate(&cfg).expect("27.2.1 profile must succeed");
        let bundle_b = AmbrosiaBundle::generate(&cfg).expect("27.2.1 profile must succeed");

        let toml_a = bundle_a.render_toml();
        let toml_b = bundle_b.render_toml();
        assert_eq!(
            toml_a, toml_b,
            "ambrosia-config.toml output must be deterministic"
        );

        assert_eq!(bundle_a.profile, MacOsProfile::MacOs27_2_1);
        // 4 KVM boot + 2 SSV/AMFI + 1 timer calibration = 7 patches
        assert_eq!(bundle_a.patches.len(), 7);
        assert!(toml_a.contains("build_id = \"27.2.1\""));
        assert!(toml_a.contains("boot_args = \"-v serial=3 amfi_get_out_of_my_way=1\""));
        assert!(toml_a.contains("timebase_frequency = 54000000"));
        assert!(toml_a.contains("timebase_frequency_be = \"0337F980\""));
        assert!(toml_a.contains("clock_frequency_be = \"0337F980\""));
        assert!(toml_a.contains("timebase_const_numer = 500"));
        assert!(toml_a.contains("timebase_const_denom = 27"));
        assert!(toml_a.contains("[[kernel.patch]]"));
        assert!(toml_a.contains("id = \"kvm-01-apple-msr-bringup\""));
        assert!(toml_a.contains("id = \"kvm-02-generic-timer-bringup\""));
        assert!(toml_a.contains("id = \"kvm-03-gicv3-vgic-align\""));
        assert!(toml_a.contains("id = \"kvm-04-vmapple-headless-bringup\""));
        assert!(toml_a.contains("id = \"ssv-01-root-hash-bypass\""));
        assert!(toml_a.contains("id = \"amfi-02-cs-enforcement-bypass\""));
        assert!(toml_a.contains("id = \"timer-01-rtclock-cntfrq-calibration\""));
        println!(
            "--- generated ambrosia-config.toml (54 MHz, 27.2.1, SSV/AMFI=true) ---\n{toml_a}"
        );
    }

    #[test]
    fn ambrosia_ssv_amfi_toggle_and_single_user_boot_args() {
        // SSV/AMFI disabled: only 4 KVM boot + 1 timer patch = 5 patches
        let mut cfg = AmbrosiaBundleConfig::headless_27_2_1(AMPERE_ALTRA_FREQ_HZ, false);
        cfg.boot_mode = BootMode::SingleUserProvision;

        let bundle = AmbrosiaBundle::generate(&cfg).expect("single-user bundle must succeed");
        assert_eq!(bundle.patches.len(), 5);
        assert!(
            bundle
                .patches
                .iter()
                .all(|p| p.category != PatchCategory::SsvAmfiBypass)
        );
        assert_eq!(bundle.device_tree.boot_args, "-v serial=3 -s");

        let toml = bundle.render_toml();
        assert!(toml.contains("boot_mode = \"single-user-provision\""));
        assert!(toml.contains("boot_args = \"-v serial=3 -s\""));
        assert!(toml.contains("ssv_amfi_bypass = false"));
        assert!(!toml.contains("ssv-01-root-hash-bypass"));

        // Custom boot-args in HeadlessNormal mode
        let mut custom_cfg = AmbrosiaBundleConfig::headless_27_2_1(GRAVITON_FREQ_HZ, true);
        custom_cfg.custom_boot_args = Some("-v serial=3 debug=0x144".to_string());
        let custom_bundle = AmbrosiaBundle::generate(&custom_cfg).unwrap();
        assert_eq!(
            custom_bundle.device_tree.boot_args,
            "-v serial=3 debug=0x144"
        );
    }

    #[test]
    fn ambrosia_masked_pattern_matching_against_synthetic_arm64_buffer() {
        let cfg = AmbrosiaBundleConfig::headless_27_2_1(AMPERE_ONE_FREQ_HZ, true);
        let bundle = AmbrosiaBundle::generate(&cfg).unwrap();

        // Build a synthetic ARM64 kernel buffer containing all 7 patch sites separated by NOPs,
        // with mutated wildcarded operand bits (e.g. different Rt register in byte 0) to prove
        // masked matching works without bare hardcoded offsets.
        let mut buf = encode_arm64_insns(&[ARM64_NOP, ARM64_NOP]);
        let mut expected_offsets = Vec::new();

        for (idx, patch) in bundle.patches.iter().enumerate() {
            expected_offsets.push((patch.id.clone(), buf.len()));
            let mut candidate = patch.find.clone();
            // Flip wildcarded bits where mask byte is not 0xFF (simulating different register/branch imm)
            for (b, m) in candidate.iter_mut().zip(patch.mask.iter()) {
                let wildcard = !*m;
                if wildcard != 0 {
                    *b = (*b & *m) | ((idx as u8).wrapping_add(3) & wildcard);
                }
            }
            buf.extend_from_slice(&candidate);
            buf.extend_from_slice(&encode_arm64_insns(&[ARM64_NOP]));
        }

        let applied = apply_all_patches(&mut buf, &bundle.patches)
            .expect("all masked patterns must match synthetic ARM64 buffer");
        assert_eq!(applied, expected_offsets);

        // Verify replacement bytes were written at each matched offset
        for (patch, (_, offset)) in bundle.patches.iter().zip(applied.iter()) {
            assert_eq!(
                &buf[*offset..*offset + patch.replace.len()],
                &patch.replace[..]
            );
        }
    }

    #[test]
    fn ambrosia_timer_patch_varies_with_host_cntfrq() {
        let freqs = [
            APPLE_SILICON_FREQ_HZ,
            AMPERE_ALTRA_FREQ_HZ,
            GRAVITON_FREQ_HZ,
            RASPBERRY_PI_5_FREQ_HZ,
            AMPERE_ONE_FREQ_HZ,
        ];

        let mut seen_replacements = Vec::new();
        for hz in freqs {
            let bundle =
                AmbrosiaBundle::generate(&AmbrosiaBundleConfig::headless_27_2_1(hz, false))
                    .expect("reference frequency must succeed");
            let timer_patch = bundle
                .patches
                .iter()
                .find(|p| p.category == PatchCategory::TimerCalibration)
                .expect("timer calibration patch must exist");
            assert!(!seen_replacements.contains(&timer_patch.replace));
            seen_replacements.push(timer_patch.replace.clone());
        }
    }

    #[test]
    fn ambrosia_fail_fast_mutated_opcode_unsupported_build_and_zero_hz() {
        // 1. Unsupported build ID
        let bad_build = AmbrosiaBundleConfig {
            build_id: "27.99.0-unknown".to_string(),
            host_cntfrq_hz: GRAVITON_FREQ_HZ,
            ssv_amfi_bypass: true,
            boot_mode: BootMode::HeadlessNormal,
            custom_boot_args: None,
            auxiliary_kc_path: None,
        };
        let err = AmbrosiaBundle::generate(&bad_build).expect_err("unknown build ID must fail");
        assert_eq!(
            err,
            AmbrosiaError::UnsupportedBuildId("27.99.0-unknown".to_string())
        );
        println!("verified fail-fast UnsupportedBuildId: {err}");

        // 2. 0 Hz host timer frequency
        let zero_hz = AmbrosiaBundleConfig::headless_27_2_1(0, false);
        let err = AmbrosiaBundle::generate(&zero_hz).expect_err("0 Hz timer must fail");
        assert_eq!(
            err,
            AmbrosiaError::InvalidTimer(TimerError::InvalidTimerFrequency(0))
        );
        println!("verified fail-fast InvalidTimerFrequency: {err}");

        // 3. Mutated opcode in synthetic ARM64 buffer -> PatchPatternNotFound
        let bundle = AmbrosiaBundle::generate(&AmbrosiaBundleConfig::headless_27_2_1(
            GRAVITON_FREQ_HZ,
            false,
        ))
        .unwrap();
        let patch = &bundle.patches[0];
        let mut mutated_buf = patch.find.clone();
        // Flip an exact-matched opcode bit in the MSB of instruction 0 (byte 3, mask 0xFF)
        mutated_buf[3] ^= 0x01;

        let err = apply_masked_patch(&mut mutated_buf, patch)
            .expect_err("mutated opcode must fail with PatchPatternNotFound");
        assert_eq!(
            err,
            AmbrosiaError::PatchPatternNotFound {
                patch_id: patch.id.clone(),
                comment: patch.comment.clone(),
            }
        );
        println!("verified fail-fast PatchPatternNotFound: {err}");
    }
}
