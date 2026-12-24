// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host prerequisite diagnostics for `arm-mac-kvm`.
//!
//! Validates that a host environment meets the hard requirements for running
//! headless ARM64 macOS under Linux KVM (`aarch64`, 16 KiB host kernel pages,
//! accessible `/dev/kvm`), classifies CPU pointer-authentication (`PAC`/`FPAC`)
//! compatibility conservatively, and surfaces actionable warnings for timer
//! frequency (`CNTFRQ_EL0`), QEMU `vmapple`, and Copy-on-Write storage.

mod json;
pub mod probe;

use std::fmt;

pub use probe::LinuxHostProbe;

/// Required host page size in bytes (16 KiB) for ARM64 macOS KVM guests.
pub const REQUIRED_PAGE_SIZE_BYTES: usize = 16_384;

/// Native Apple Silicon architectural timer frequency (`CNTFRQ_EL0`) in Hz (24 MHz).
pub const APPLE_NATIVE_CNTFRQ_HZ: u64 = 24_000_000;

/// ARM `MIDR_EL1` implementer ID for Apple Silicon (`0x61`).
pub const IMPLEMENTER_APPLE: u32 = 0x61;

/// Explicitly allowlisted non-Apple `(implementer, part)` CPU families that are
/// permitted to classify as [`PacProfile::Arm64PacAllowlisted`] when `paca`,
/// `pacg`, `fpac`, and `kvm_ptrauth_verified` are all confirmed.
pub const DEFAULT_PAC_ALLOWLIST: &[(u32, u32)] = &[
    // ARM Neoverse V2 (e.g., AWS Graviton4)
    (0x41, 0xd4f),
];

/// Returns the crate identifier for baseline workspace verification.
#[must_use]
pub fn crate_name() -> &'static str {
    "host-doctor"
}

/// CPU identification and pointer-authentication feature flags.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CpuInfo {
    /// ARM `CPU implementer` field (e.g. `0x61` for Apple, `0x41` for ARM Ltd, `0xc0` for Ampere).
    pub implementer: Option<u32>,
    /// ARM `CPU part` field (e.g. `0xd0c` Neoverse N1, `0xd4f` Neoverse V2, `0xd0b` Cortex-A76).
    pub part: Option<u32>,
    /// Human-readable model or hardware string, if available.
    pub model_name: Option<String>,
    /// Feature tokens parsed from `/proc/cpuinfo` (lowercase).
    pub features: Vec<String>,
    /// `HWCAP_PACA` (address pointer authentication).
    pub paca: bool,
    /// `HWCAP_PACG` (generic pointer authentication).
    pub pacg: bool,
    /// `HWCAP2_FPAC` (faulting pointer authentication on failed auth).
    pub fpac: bool,
    /// Explicitly verified KVM pointer-authentication passthrough/guest support.
    pub kvm_ptrauth_verified: bool,
}

impl CpuInfo {
    /// Returns `true` if `paca` is set directly or present in `features`.
    #[must_use]
    pub fn has_paca(&self) -> bool {
        self.paca || self.features.iter().any(|f| f.eq_ignore_ascii_case("paca"))
    }

    /// Returns `true` if `pacg` is set directly or present in `features`.
    #[must_use]
    pub fn has_pacg(&self) -> bool {
        self.pacg || self.features.iter().any(|f| f.eq_ignore_ascii_case("pacg"))
    }

    /// Returns `true` if `fpac` is set directly or present in `features`.
    #[must_use]
    pub fn has_fpac(&self) -> bool {
        self.fpac || self.features.iter().any(|f| f.eq_ignore_ascii_case("fpac"))
    }
}

/// Classification of host CPU pointer-authentication compatibility for `arm64e` macOS guests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacProfile {
    /// Native Apple Silicon (`implementer == 0x61`).
    AppleSilicon,
    /// Non-Apple ARM64 CPU explicitly allowlisted with verified `paca` + `pacg` + `fpac` + KVM ptrauth.
    Arm64PacAllowlisted,
    /// Default conservative profile for all non-Apple CPUs: `xlate` translation is required.
    Arm64XlateRequired,
}

impl PacProfile {
    /// Returns the canonical kebab-case identifier used in CLI and JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppleSilicon => "apple-silicon",
            Self::Arm64PacAllowlisted => "arm64-pac-allowlisted",
            Self::Arm64XlateRequired => "arm64-xlate-required",
        }
    }

    /// Returns `true` when clean-room `arm64e` binary translation (`xlate`) must be enabled.
    #[must_use]
    pub const fn xlate_required(self) -> bool {
        matches!(self, Self::Arm64XlateRequired)
    }
}

impl fmt::Display for PacProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classifies a host CPU using [`DEFAULT_PAC_ALLOWLIST`].
///
/// All non-Apple CPUs default to [`PacProfile::Arm64XlateRequired`] unless
/// `paca`, `pacg`, `fpac`, and `kvm_ptrauth_verified` are all true AND the
/// `(implementer, part)` tuple is explicitly allowlisted.
#[must_use]
pub fn classify_pac_profile(cpu: &CpuInfo) -> PacProfile {
    classify_pac_profile_with_allowlist(cpu, DEFAULT_PAC_ALLOWLIST)
}

/// Classifies a host CPU against a caller-provided `(implementer, part)` allowlist.
#[must_use]
pub fn classify_pac_profile_with_allowlist(cpu: &CpuInfo, allowlist: &[(u32, u32)]) -> PacProfile {
    if cpu.implementer == Some(IMPLEMENTER_APPLE) {
        return PacProfile::AppleSilicon;
    }

    let is_allowlisted = match (cpu.implementer, cpu.part) {
        (Some(imp), Some(part)) => allowlist.contains(&(imp, part)),
        _ => false,
    };

    if is_allowlisted
        && cpu.has_paca()
        && cpu.has_pacg()
        && cpu.has_fpac()
        && cpu.kvm_ptrauth_verified
    {
        PacProfile::Arm64PacAllowlisted
    } else {
        PacProfile::Arm64XlateRequired
    }
}

/// Overall or per-check diagnostic severity status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorStatus {
    /// Prerequisite satisfied; host is ready for this check.
    Ready,
    /// Non-fatal mismatch or missing optional/tunable component; review remediation.
    Warn,
    /// Hard prerequisite failure; KVM boot cannot proceed until resolved.
    Blocked,
}

impl DoctorStatus {
    /// Lowercase JSON status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Warn => "warn",
            Self::Blocked => "blocked",
        }
    }

    /// Uppercase badge for human-readable tables.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Ready => "READY",
            Self::Warn => "WARN",
            Self::Blocked => "BLOCKED",
        }
    }
}

impl fmt::Display for DoctorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.badge())
    }
}

/// Result of a single prerequisite diagnostic check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Stable machine-readable identifier (e.g. `"page_size"`, `"kvm"`).
    pub id: String,
    /// Human-readable check name.
    pub name: String,
    /// Check outcome.
    pub status: DoctorStatus,
    /// Value observed from the host probe.
    pub observed: String,
    /// Expected or recommended value.
    pub expected: String,
    /// Short explanation of the observed result.
    pub message: String,
    /// Actionable fix hint when `status` is [`DoctorStatus::Warn`] or [`DoctorStatus::Blocked`].
    pub remediation: Option<String>,
}

/// Pluggable host capability probe trait enabling deterministic unit tests on any OS.
pub trait HostProbe {
    /// Target CPU architecture (e.g. `"aarch64"`, `"x86_64"`).
    fn arch(&self) -> String;

    /// Operating system identifier (defaults to `"linux"` for Linux host mocks).
    fn os(&self) -> String {
        "linux".to_string()
    }

    /// Host kernel page size in bytes (must be `16384` for ARM64 macOS KVM).
    fn page_size_bytes(&self) -> Option<usize>;

    /// Whether `/dev/kvm` exists and is readable/writable by the current process.
    fn kvm_accessible(&self) -> bool;

    /// Host CPU identification and PAC/FPAC capabilities.
    fn cpu_info(&self) -> CpuInfo;

    /// Host ARM generic timer frequency (`CNTFRQ_EL0`) in Hz.
    fn cntfrq_hz(&self) -> Option<u64>;

    /// Whether `qemu-system-aarch64 -M help` advertises the `vmapple` machine.
    fn qemu_vmapple_available(&self) -> bool;

    /// Whether Copy-on-Write storage (filesystem reflink or `qemu-img` `qcow2`) is available.
    fn cow_supported(&self) -> bool;
}

/// Complete host diagnostic report produced by [`run_diagnostics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// Aggregate host status (`Blocked` > `Warn` > `Ready`).
    pub status: DoctorStatus,
    /// Observed CPU architecture.
    pub arch: String,
    /// Observed operating system.
    pub os: String,
    /// Observed host page size in bytes.
    pub page_size_bytes: Option<usize>,
    /// Whether `/dev/kvm` is accessible R/W.
    pub kvm_accessible: bool,
    /// Observed `CNTFRQ_EL0` frequency in Hz.
    pub cntfrq_hz: Option<u64>,
    /// Classified PAC compatibility profile.
    pub pac_profile: PacProfile,
    /// Canonical string form of `pac_profile` for `xlate` routing.
    pub xlate_profile: String,
    /// Convenience flag indicating whether `xlate` translation is required.
    pub xlate_required: bool,
    /// Whether headless QEMU `vmapple` support was detected.
    pub qemu_vmapple_available: bool,
    /// Whether CoW overlay/reflink support was detected.
    pub cow_supported: bool,
    /// Individual prerequisite check results.
    pub checks: Vec<CheckResult>,
}

impl DoctorReport {
    /// Formats the report as a clean, aligned human-readable ASCII table with remediation hints.
    #[must_use]
    pub fn to_human_table(&self) -> String {
        let mut out = String::new();
        let page_str = self
            .page_size_bytes
            .map_or_else(|| "unknown".to_string(), |b| format!("{b} B"));
        let freq_str = self
            .cntfrq_hz
            .map_or_else(|| "unknown".to_string(), format_hz);

        out.push_str(&format!(
            "arm-mac-kvm host-doctor [{}]\n",
            self.status.badge()
        ));
        out.push_str(&format!(
            "Host: arch={} os={} page_size={} cntfrq={} pac_profile={}\n\n",
            self.arch, self.os, page_str, freq_str, self.xlate_profile
        ));

        let headers = ["CHECK", "STATUS", "OBSERVED", "EXPECTED", "DETAILS"];
        let mut widths = [
            headers[0].len(),
            headers[1].len(),
            headers[2].len(),
            headers[3].len(),
            headers[4].len(),
        ];

        for c in &self.checks {
            widths[0] = widths[0].max(c.name.len());
            widths[1] = widths[1].max(c.status.badge().len());
            widths[2] = widths[2].max(c.observed.len());
            widths[3] = widths[3].max(c.expected.len());
            widths[4] = widths[4].max(c.message.len());
        }

        out.push_str(&format!(
            "{:<w0$} | {:<w1$} | {:<w2$} | {:<w3$} | {:<w4$}\n",
            headers[0],
            headers[1],
            headers[2],
            headers[3],
            headers[4],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
        ));
        out.push_str(&format!(
            "{}-+-{}-+-{}-+-{}-+-{}\n",
            "-".repeat(widths[0]),
            "-".repeat(widths[1]),
            "-".repeat(widths[2]),
            "-".repeat(widths[3]),
            "-".repeat(widths[4]),
        ));

        for c in &self.checks {
            out.push_str(&format!(
                "{:<w0$} | {:<w1$} | {:<w2$} | {:<w3$} | {:<w4$}\n",
                c.name,
                c.status.badge(),
                c.observed,
                c.expected,
                c.message,
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3],
                w4 = widths[4],
            ));
        }

        let remediations: Vec<&CheckResult> = self
            .checks
            .iter()
            .filter(|c| c.remediation.is_some())
            .collect();
        if !remediations.is_empty() {
            out.push_str("\nRemediation:\n");
            for c in remediations {
                if let Some(hint) = &c.remediation {
                    out.push_str(&format!("  - [{}] {}: {}\n", c.status.badge(), c.id, hint));
                }
            }
        }

        out
    }

    /// Serializes the report as pretty-printed JSON with zero external dependencies.
    #[must_use]
    pub fn to_json(&self) -> String {
        json::report_to_json(self)
    }
}

fn format_hz(hz: u64) -> String {
    if hz == 0 {
        return "0 Hz".to_string();
    }
    if hz.is_multiple_of(1_000_000) {
        format!("{} MHz ({hz} Hz)", hz / 1_000_000)
    } else if hz.is_multiple_of(1_000) {
        format!("{} kHz ({hz} Hz)", hz / 1_000)
    } else {
        format!("{hz} Hz")
    }
}

/// Runs all host prerequisite diagnostics against the given [`HostProbe`].
#[must_use]
pub fn run_diagnostics(probe: &dyn HostProbe) -> DoctorReport {
    let arch = probe.arch();
    let os = probe.os();
    let page_size_bytes = probe.page_size_bytes();
    let kvm_accessible = probe.kvm_accessible();
    let cpu = probe.cpu_info();
    let cntfrq_hz = probe.cntfrq_hz();
    let qemu_vmapple_available = probe.qemu_vmapple_available();
    let cow_supported = probe.cow_supported();

    let pac_profile = classify_pac_profile(&cpu);
    let xlate_profile = pac_profile.as_str().to_string();
    let xlate_required = pac_profile.xlate_required();

    let mut checks = Vec::with_capacity(7);

    // 1. CPU Architecture
    if arch == "aarch64" {
        checks.push(CheckResult {
            id: "arch".to_string(),
            name: "CPU Architecture".to_string(),
            status: DoctorStatus::Ready,
            observed: arch.clone(),
            expected: "aarch64".to_string(),
            message: "ARM64 host architecture detected.".to_string(),
            remediation: None,
        });
    } else {
        checks.push(CheckResult {
            id: "arch".to_string(),
            name: "CPU Architecture".to_string(),
            status: DoctorStatus::Blocked,
            observed: arch.clone(),
            expected: "aarch64".to_string(),
            message: format!("Unsupported host architecture `{arch}`."),
            remediation: Some(
                "Run arm-mac-kvm on an ARM64 (aarch64) Linux KVM host; x86_64 hosts are unsupported."
                    .to_string(),
            ),
        });
    }

    // 2. Host Kernel Page Size (16 KiB mandatory)
    match page_size_bytes {
        Some(REQUIRED_PAGE_SIZE_BYTES) => {
            checks.push(CheckResult {
                id: "page_size".to_string(),
                name: "Kernel Page Size".to_string(),
                status: DoctorStatus::Ready,
                observed: "16384 B (16 KiB)".to_string(),
                expected: "16384 B (16 KiB)".to_string(),
                message: "16 KiB host kernel pages match ARM64 macOS XNU.".to_string(),
                remediation: None,
            });
        }
        Some(other) => {
            checks.push(CheckResult {
                id: "page_size".to_string(),
                name: "Kernel Page Size".to_string(),
                status: DoctorStatus::Blocked,
                observed: format!("{other} B ({} KiB)", other / 1024),
                expected: "16384 B (16 KiB)".to_string(),
                message: format!(
                    "Host kernel uses {other}-byte pages; 16 KiB (16384 B) is strictly required."
                ),
                remediation: Some(
                    "Build and boot an ARM64 Linux kernel with CONFIG_ARM64_16K_PAGES=y (e.g., `scripts/build-host-stack.sh --component linux`). 4 KiB page emulation is unsupported."
                        .to_string(),
                ),
            });
        }
        None => {
            checks.push(CheckResult {
                id: "page_size".to_string(),
                name: "Kernel Page Size".to_string(),
                status: DoctorStatus::Blocked,
                observed: "unknown".to_string(),
                expected: "16384 B (16 KiB)".to_string(),
                message: "Unable to determine host kernel page size.".to_string(),
                remediation: Some(
                    "Verify `getconf PAGESIZE` returns 16384 on a Linux kernel built with CONFIG_ARM64_16K_PAGES=y."
                        .to_string(),
                ),
            });
        }
    }

    // 3. KVM Device Access (/dev/kvm R/W mandatory)
    if kvm_accessible {
        checks.push(CheckResult {
            id: "kvm".to_string(),
            name: "KVM Access (/dev/kvm)".to_string(),
            status: DoctorStatus::Ready,
            observed: "/dev/kvm rw".to_string(),
            expected: "/dev/kvm rw".to_string(),
            message: "/dev/kvm is present and readable/writable.".to_string(),
            remediation: None,
        });
    } else {
        checks.push(CheckResult {
            id: "kvm".to_string(),
            name: "KVM Access (/dev/kvm)".to_string(),
            status: DoctorStatus::Blocked,
            observed: "unavailable".to_string(),
            expected: "/dev/kvm rw".to_string(),
            message: "/dev/kvm is missing or inaccessible for read/write.".to_string(),
            remediation: Some(
                "Ensure EL2 virtualization is enabled, load the `kvm` module on Linux, and grant /dev/kvm R/W permissions (e.g., `sudo usermod -aG kvm \"$USER\"`)."
                    .to_string(),
            ),
        });
    }

    // 4. CPU PAC / xlate Profile
    let pac_observed = format!(
        "{} (imp={}, part={}, paca={}, pacg={}, fpac={}, kvm_ptrauth={})",
        pac_profile.as_str(),
        cpu.implementer
            .map_or_else(|| "none".to_string(), |v| format!("0x{v:02x}")),
        cpu.part
            .map_or_else(|| "none".to_string(), |v| format!("0x{v:03x}")),
        cpu.has_paca(),
        cpu.has_pacg(),
        cpu.has_fpac(),
        cpu.kvm_ptrauth_verified
    );
    let pac_message = match pac_profile {
        PacProfile::AppleSilicon => {
            "Apple Silicon CPU detected; native PAC compatible (xlate not required).".to_string()
        }
        PacProfile::Arm64PacAllowlisted => {
            "Allowlisted ARM64 CPU with verified paca/pacg/fpac and KVM ptrauth (xlate optional)."
                .to_string()
        }
        PacProfile::Arm64XlateRequired => {
            "Non-Apple ARM64 CPU defaults to arm64-xlate-required; pre-seal xlate translation will be enabled."
                .to_string()
        }
    };
    checks.push(CheckResult {
        id: "pac_profile".to_string(),
        name: "CPU PAC / xlate Profile".to_string(),
        status: DoctorStatus::Ready,
        observed: pac_observed,
        expected: "apple-silicon | arm64-pac-allowlisted | arm64-xlate-required".to_string(),
        message: pac_message,
        remediation: None,
    });

    // 5. Generic Timer Frequency (CNTFRQ_EL0)
    match cntfrq_hz {
        Some(APPLE_NATIVE_CNTFRQ_HZ) => {
            checks.push(CheckResult {
                id: "cntfrq_el0".to_string(),
                name: "Timer Frequency (CNTFRQ_EL0)".to_string(),
                status: DoctorStatus::Ready,
                observed: format_hz(APPLE_NATIVE_CNTFRQ_HZ),
                expected: "24 MHz (24000000 Hz)".to_string(),
                message: "Host CNTFRQ_EL0 matches native Apple Silicon 24 MHz timebase."
                    .to_string(),
                remediation: None,
            });
        }
        Some(hz) => {
            let ratio = hz as f64 / APPLE_NATIVE_CNTFRQ_HZ as f64;
            checks.push(CheckResult {
                id: "cntfrq_el0".to_string(),
                name: "Timer Frequency (CNTFRQ_EL0)".to_string(),
                status: DoctorStatus::Warn,
                observed: format_hz(hz),
                expected: "24 MHz (24000000 Hz)".to_string(),
                message: format!(
                    "Host CNTFRQ_EL0 ({}) differs from Apple Silicon 24 MHz ({ratio:.2}x ratio); timer calibration required.",
                    format_hz(hz)
                ),
                remediation: Some(
                    "Apply the KVM CNTFRQ_EL0 passthrough patch and generate Ambrosia Device Tree timebase-frequency / XNU rtclock calibration for this host frequency."
                        .to_string(),
                ),
            });
        }
        None => {
            checks.push(CheckResult {
                id: "cntfrq_el0".to_string(),
                name: "Timer Frequency (CNTFRQ_EL0)".to_string(),
                status: DoctorStatus::Warn,
                observed: "unknown".to_string(),
                expected: "24 MHz (24000000 Hz)".to_string(),
                message: "Unable to read host CNTFRQ_EL0 / clocksource frequency.".to_string(),
                remediation: Some(
                    "Verify ARM generic timer clocksource (/sys/devices/system/clocksource) and supply explicit timer frequency calibration."
                        .to_string(),
                ),
            });
        }
    }

    // 6. Headless QEMU vmapple availability
    if qemu_vmapple_available {
        checks.push(CheckResult {
            id: "qemu_vmapple".to_string(),
            name: "QEMU vmapple Machine".to_string(),
            status: DoctorStatus::Ready,
            observed: "available".to_string(),
            expected: "vmapple in `qemu-system-aarch64 -M help`".to_string(),
            message: "qemu-system-aarch64 supports the `vmapple` machine model.".to_string(),
            remediation: None,
        });
    } else {
        checks.push(CheckResult {
            id: "qemu_vmapple".to_string(),
            name: "QEMU vmapple Machine".to_string(),
            status: DoctorStatus::Warn,
            observed: "missing".to_string(),
            expected: "vmapple in `qemu-system-aarch64 -M help`".to_string(),
            message: "qemu-system-aarch64 with `vmapple` machine support was not found in PATH."
                .to_string(),
            remediation: Some(
                "Build headless QEMU vmapple via `scripts/build-host-stack.sh --component qemu` and add it to PATH."
                    .to_string(),
            ),
        });
    }

    // 7. Copy-on-Write (CoW) storage capability
    if cow_supported {
        checks.push(CheckResult {
            id: "cow_storage".to_string(),
            name: "CoW Storage (reflink/qcow2)".to_string(),
            status: DoctorStatus::Ready,
            observed: "supported".to_string(),
            expected: "reflink or qcow2".to_string(),
            message: "Copy-on-Write ephemeral cloning is available.".to_string(),
            remediation: None,
        });
    } else {
        checks.push(CheckResult {
            id: "cow_storage".to_string(),
            name: "CoW Storage (reflink/qcow2)".to_string(),
            status: DoctorStatus::Warn,
            observed: "unavailable".to_string(),
            expected: "reflink or qcow2".to_string(),
            message: "Neither filesystem reflink CoW nor `qemu-img` was detected.".to_string(),
            remediation: Some(
                "Install `qemu-img` for qcow2 backing-file overlays or place VM state on a reflink-capable filesystem (Btrfs, XFS, APFS)."
                    .to_string(),
            ),
        });
    }

    let status = if checks.iter().any(|c| c.status == DoctorStatus::Blocked) {
        DoctorStatus::Blocked
    } else if checks.iter().any(|c| c.status == DoctorStatus::Warn) {
        DoctorStatus::Warn
    } else {
        DoctorStatus::Ready
    };

    DoctorReport {
        status,
        arch,
        os,
        page_size_bytes,
        kvm_accessible,
        cntfrq_hz,
        pac_profile,
        xlate_profile,
        xlate_required,
        qemu_vmapple_available,
        cow_supported,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct MockHostProbe {
        arch: String,
        os: String,
        page_size_bytes: Option<usize>,
        kvm_accessible: bool,
        cpu_info: CpuInfo,
        cntfrq_hz: Option<u64>,
        qemu_vmapple_available: bool,
        cow_supported: bool,
    }

    impl MockHostProbe {
        fn base_16k_linux() -> Self {
            Self {
                arch: "aarch64".to_string(),
                os: "linux".to_string(),
                page_size_bytes: Some(16_384),
                kvm_accessible: true,
                cpu_info: CpuInfo::default(),
                cntfrq_hz: Some(24_000_000),
                qemu_vmapple_available: true,
                cow_supported: true,
            }
        }
    }

    impl HostProbe for MockHostProbe {
        fn arch(&self) -> String {
            self.arch.clone()
        }

        fn os(&self) -> String {
            self.os.clone()
        }

        fn page_size_bytes(&self) -> Option<usize> {
            self.page_size_bytes
        }

        fn kvm_accessible(&self) -> bool {
            self.kvm_accessible
        }

        fn cpu_info(&self) -> CpuInfo {
            self.cpu_info.clone()
        }

        fn cntfrq_hz(&self) -> Option<u64> {
            self.cntfrq_hz
        }

        fn qemu_vmapple_available(&self) -> bool {
            self.qemu_vmapple_available
        }

        fn cow_supported(&self) -> bool {
            self.cow_supported
        }
    }

    fn find_check<'a>(report: &'a DoctorReport, id: &str) -> &'a CheckResult {
        report
            .checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing check `{id}`"))
    }

    #[test]
    fn baseline_crate_identity() {
        assert_eq!(crate_name(), "host-doctor");
    }

    #[test]
    fn test_rejects_4k_kernel_and_missing_kvm() {
        // Both 4K kernel and missing /dev/kvm
        let mut probe = MockHostProbe::base_16k_linux();
        probe.page_size_bytes = Some(4_096);
        probe.kvm_accessible = false;

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Blocked);
        assert_ne!(report.status, DoctorStatus::Ready);

        let page_check = find_check(&report, "page_size");
        assert_eq!(page_check.status, DoctorStatus::Blocked);
        let page_remediation = page_check
            .remediation
            .as_deref()
            .expect("4K page size must include remediation");
        assert!(page_remediation.contains("CONFIG_ARM64_16K_PAGES=y"));

        let kvm_check = find_check(&report, "kvm");
        assert_eq!(kvm_check.status, DoctorStatus::Blocked);
        let kvm_remediation = kvm_check
            .remediation
            .as_deref()
            .expect("missing /dev/kvm must include remediation");
        assert!(kvm_remediation.contains("/dev/kvm"));

        // 4K kernel alone (even with /dev/kvm accessible) must still be Blocked
        let mut probe_4k_only = MockHostProbe::base_16k_linux();
        probe_4k_only.page_size_bytes = Some(4_096);
        let report_4k_only = run_diagnostics(&probe_4k_only);
        assert_eq!(report_4k_only.status, DoctorStatus::Blocked);

        // Missing /dev/kvm alone (even with 16K kernel) must still be Blocked
        let mut probe_no_kvm = MockHostProbe::base_16k_linux();
        probe_no_kvm.kvm_accessible = false;
        let report_no_kvm = run_diagnostics(&probe_no_kvm);
        assert_eq!(report_no_kvm.status, DoctorStatus::Blocked);
    }

    #[test]
    fn test_ampere_altra_16k_profile() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.cpu_info = CpuInfo {
            implementer: Some(0x41),
            part: Some(0xd0c), // Neoverse N1 (Ampere Altra)
            model_name: Some("Ampere Altra".to_string()),
            features: vec!["fp".into(), "asimd".into(), "crc32".into()],
            paca: false,
            pacg: false,
            fpac: false,
            kvm_ptrauth_verified: false,
        };
        probe.cntfrq_hz = Some(25_000_000);

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Warn);
        assert_eq!(report.pac_profile, PacProfile::Arm64XlateRequired);
        assert_eq!(report.xlate_profile, "arm64-xlate-required");
        assert!(report.xlate_required);
        assert_eq!(find_check(&report, "page_size").status, DoctorStatus::Ready);
        assert_eq!(find_check(&report, "kvm").status, DoctorStatus::Ready);
        assert_eq!(find_check(&report, "cntfrq_el0").status, DoctorStatus::Warn);
    }

    #[test]
    fn test_graviton4_16k_bare_pac_defaults_to_xlate_required() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.cpu_info = CpuInfo {
            implementer: Some(0x41),
            part: Some(0xd4f), // Neoverse V2 (Graviton4)
            model_name: Some("AWS Graviton4".to_string()),
            features: vec!["paca".into(), "pacg".into()],
            paca: true,
            pacg: true,
            fpac: false,
            kvm_ptrauth_verified: false,
        };

        let report = run_diagnostics(&probe);
        assert_eq!(report.pac_profile, PacProfile::Arm64XlateRequired);
        assert_eq!(report.xlate_profile, "arm64-xlate-required");
        assert!(report.xlate_required);
        assert_eq!(report.status, DoctorStatus::Ready);
    }

    #[test]
    fn test_graviton4_16k_verified_fpac_allowlisted() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.cpu_info = CpuInfo {
            implementer: Some(0x41),
            part: Some(0xd4f), // Neoverse V2 (Graviton4)
            model_name: Some("AWS Graviton4".to_string()),
            features: vec!["paca".into(), "pacg".into(), "fpac".into()],
            paca: true,
            pacg: true,
            fpac: true,
            kvm_ptrauth_verified: true,
        };

        let report = run_diagnostics(&probe);
        assert_eq!(report.pac_profile, PacProfile::Arm64PacAllowlisted);
        assert_eq!(report.xlate_profile, "arm64-pac-allowlisted");
        assert!(!report.xlate_required);
        assert_eq!(report.status, DoctorStatus::Ready);
    }

    #[test]
    fn test_unallowlisted_cpu_with_verified_fpac_still_requires_xlate() {
        let cpu = CpuInfo {
            implementer: Some(0xc0),
            part: Some(0xac3), // AmpereOne (not in default allowlist)
            model_name: Some("AmpereOne".to_string()),
            features: vec!["paca".into(), "pacg".into(), "fpac".into()],
            paca: true,
            pacg: true,
            fpac: true,
            kvm_ptrauth_verified: true,
        };
        assert_eq!(classify_pac_profile(&cpu), PacProfile::Arm64XlateRequired);
        // Explicitly allowlisting it unlocks Arm64PacAllowlisted
        assert_eq!(
            classify_pac_profile_with_allowlist(&cpu, &[(0xc0, 0xac3)]),
            PacProfile::Arm64PacAllowlisted
        );
    }

    #[test]
    fn test_raspberry_pi_5_16k_profile() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.cpu_info = CpuInfo {
            implementer: Some(0x41),
            part: Some(0xd0b), // Cortex-A76 (Raspberry Pi 5)
            model_name: Some("Raspberry Pi 5".to_string()),
            features: vec!["fp".into(), "asimd".into()],
            paca: false,
            pacg: false,
            fpac: false,
            kvm_ptrauth_verified: false,
        };
        probe.cntfrq_hz = Some(54_000_000);

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Warn);
        assert_eq!(report.pac_profile, PacProfile::Arm64XlateRequired);
        assert_eq!(report.xlate_profile, "arm64-xlate-required");
        let timer = find_check(&report, "cntfrq_el0");
        assert_eq!(timer.status, DoctorStatus::Warn);
        assert!(timer.observed.contains("54 MHz"));
        assert!(timer.remediation.is_some());
    }

    #[test]
    fn test_ampereone_16k_1000mhz_timer_warning() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.cpu_info = CpuInfo {
            implementer: Some(0xc0),
            part: Some(0xac3),
            model_name: Some("AmpereOne".to_string()),
            features: vec!["paca".into(), "pacg".into()],
            paca: true,
            pacg: true,
            fpac: false,
            kvm_ptrauth_verified: false,
        };
        probe.cntfrq_hz = Some(1_000_000_000);

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Warn);
        assert_eq!(report.pac_profile, PacProfile::Arm64XlateRequired);
        let timer = find_check(&report, "cntfrq_el0");
        assert_eq!(timer.status, DoctorStatus::Warn);
        assert!(timer.observed.contains("1000 MHz"));
        assert!(timer.message.contains("41.67x"));
    }

    #[test]
    fn test_apple_silicon_24mhz_ready() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.cpu_info = CpuInfo {
            implementer: Some(0x61),
            part: Some(0x022),
            model_name: Some("Apple M2".to_string()),
            features: vec!["paca".into(), "pacg".into(), "fpac".into()],
            paca: true,
            pacg: true,
            fpac: true,
            kvm_ptrauth_verified: false,
        };
        probe.cntfrq_hz = Some(24_000_000);

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Ready);
        assert_eq!(report.pac_profile, PacProfile::AppleSilicon);
        assert_eq!(report.xlate_profile, "apple-silicon");
        assert!(!report.xlate_required);
        assert_eq!(
            find_check(&report, "cntfrq_el0").status,
            DoctorStatus::Ready
        );
    }

    #[test]
    fn test_non_aarch64_arch_blocked() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.arch = "x86_64".to_string();

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Blocked);
        let arch_check = find_check(&report, "arch");
        assert_eq!(arch_check.status, DoctorStatus::Blocked);
        assert!(
            arch_check
                .remediation
                .as_deref()
                .unwrap()
                .contains("aarch64")
        );
    }

    #[test]
    fn test_missing_qemu_vmapple_emits_warning() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.qemu_vmapple_available = false;

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Warn);
        let qemu_check = find_check(&report, "qemu_vmapple");
        assert_eq!(qemu_check.status, DoctorStatus::Warn);
        assert!(
            qemu_check
                .remediation
                .as_deref()
                .unwrap()
                .contains("build-host-stack.sh")
        );
    }

    #[test]
    fn test_missing_cow_emits_warning() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.cow_supported = false;

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Warn);
        let cow_check = find_check(&report, "cow_storage");
        assert_eq!(cow_check.status, DoctorStatus::Warn);
        assert!(cow_check.remediation.is_some());
    }

    #[test]
    fn test_json_schema_validity_and_escaping() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.page_size_bytes = Some(4_096);
        probe.kvm_accessible = false;
        probe.cntfrq_hz = Some(50_000_000);

        let report = run_diagnostics(&probe);
        let json = report.to_json();

        assert!(json.starts_with('{'));
        assert!(json.ends_with('}'));
        assert!(json.contains("\"status\": \"blocked\""));
        assert!(json.contains("\"arch\": \"aarch64\""));
        assert!(json.contains("\"page_size_bytes\": 4096"));
        assert!(json.contains("\"kvm_accessible\": false"));
        assert!(json.contains("\"cntfrq_hz\": 50000000"));
        assert!(json.contains("\"pac_profile\": \"arm64-xlate-required\""));
        assert!(json.contains("\"xlate_profile\": \"arm64-xlate-required\""));
        assert!(json.contains("\"xlate_required\": true"));
        assert!(json.contains("\"checks\": ["));
        assert!(json.contains("\"id\": \"page_size\""));
        assert!(json.contains("\"id\": \"kvm\""));

        // Verify JSON string escaping handles quotes, backslashes, and control characters
        let escaped = json::json_string("a\"b\\c\nd\te");
        assert_eq!(escaped, "\"a\\\"b\\\\c\\nd\\te\"");
    }

    #[test]
    fn test_human_table_formatting() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.page_size_bytes = Some(4_096);
        probe.cntfrq_hz = Some(54_000_000);

        let report = run_diagnostics(&probe);
        let table = report.to_human_table();

        assert!(table.contains("arm-mac-kvm host-doctor [BLOCKED]"));
        assert!(table.contains("CHECK"));
        assert!(table.contains("STATUS"));
        assert!(table.contains("OBSERVED"));
        assert!(table.contains("EXPECTED"));
        assert!(table.contains("DETAILS"));
        assert!(table.contains("Kernel Page Size"));
        assert!(table.contains("Remediation:"));
        assert!(table.contains("CONFIG_ARM64_16K_PAGES=y"));
    }

    #[test]
    fn test_proc_cpuinfo_and_qemu_help_parsers() {
        let cpuinfo = "\
processor\t: 0
BogoMIPS\t: 2100.00
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics paca pacg fpac
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd4f
CPU revision\t: 0
";
        let parsed = LinuxHostProbe::parse_proc_cpuinfo(cpuinfo, false);
        assert_eq!(parsed.implementer, Some(0x41));
        assert_eq!(parsed.part, Some(0xd4f));
        assert!(parsed.paca);
        assert!(parsed.pacg);
        assert!(parsed.fpac);
        assert!(!parsed.kvm_ptrauth_verified);
        // Without kvm_ptrauth_verified, must still require xlate
        assert_eq!(
            classify_pac_profile(&parsed),
            PacProfile::Arm64XlateRequired
        );

        // Malformed / empty cpuinfo must not panic
        let empty = LinuxHostProbe::parse_proc_cpuinfo("garbage without colons\n", false);
        assert_eq!(empty.implementer, None);
        assert_eq!(classify_pac_profile(&empty), PacProfile::Arm64XlateRequired);

        let qemu_help_ok = "Supported machines are:\nvirt                 QEMU 9.2 ARM Virtual Machine\nvmapple              Apple Virtualization Machine\n";
        assert!(LinuxHostProbe::parse_qemu_machines_has_vmapple(
            qemu_help_ok
        ));

        let qemu_help_missing = "Supported machines are:\nvirt                 QEMU 9.2 ARM Virtual Machine\nraspi4b              Raspberry Pi 4B\n";
        assert!(!LinuxHostProbe::parse_qemu_machines_has_vmapple(
            qemu_help_missing
        ));
    }

    #[test]
    fn test_unknown_page_size_and_zero_cntfrq_edge_cases() {
        let mut probe = MockHostProbe::base_16k_linux();
        probe.page_size_bytes = None;
        probe.cntfrq_hz = Some(0);

        let report = run_diagnostics(&probe);
        assert_eq!(report.status, DoctorStatus::Blocked);
        assert_eq!(
            find_check(&report, "page_size").status,
            DoctorStatus::Blocked
        );
        assert_eq!(find_check(&report, "cntfrq_el0").status, DoctorStatus::Warn);

        let mut probe_none_freq = MockHostProbe::base_16k_linux();
        probe_none_freq.cntfrq_hz = None;
        let report_none_freq = run_diagnostics(&probe_none_freq);
        assert_eq!(report_none_freq.status, DoctorStatus::Warn);
        assert_eq!(
            find_check(&report_none_freq, "cntfrq_el0").status,
            DoctorStatus::Warn
        );
    }
}
