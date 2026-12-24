// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real host probe implementation for Linux (with safe fallbacks on non-Linux hosts).

use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::Command;

use crate::{CpuInfo, HostProbe};

/// Real host system probe targeting ARM64 Linux KVM hosts, with safe non-panicking
/// fallbacks when executed on non-Linux hosts such as macOS (`darwin`).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxHostProbe;

impl LinuxHostProbe {
    /// Creates a new [`LinuxHostProbe`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Parses a `/proc/cpuinfo` text snapshot into [`CpuInfo`].
    ///
    /// Note that `kvm_ptrauth_verified` is explicitly supplied by the caller and
    /// never inferred from `/proc/cpuinfo` alone.
    #[must_use]
    pub fn parse_proc_cpuinfo(content: &str, kvm_ptrauth_verified: bool) -> CpuInfo {
        let mut implementer = None;
        let mut part = None;
        let mut model_name = None;
        let mut features: Vec<String> = Vec::new();

        for line in content.lines() {
            let Some((raw_key, raw_val)) = line.split_once(':') else {
                continue;
            };
            let key = raw_key.trim().to_ascii_lowercase();
            let val = raw_val.trim();
            match key.as_str() {
                "cpu implementer" if implementer.is_none() => {
                    implementer = parse_hex_or_dec_u32(val);
                }
                "cpu part" if part.is_none() => {
                    part = parse_hex_or_dec_u32(val);
                }
                "model name" | "hardware" if model_name.is_none() && !val.is_empty() => {
                    model_name = Some(val.to_string());
                }
                "features" if features.is_empty() => {
                    features = val
                        .split_whitespace()
                        .map(|tok| tok.to_ascii_lowercase())
                        .collect();
                }
                _ => {}
            }
        }

        let paca = features.iter().any(|f| f == "paca");
        let pacg = features.iter().any(|f| f == "pacg");
        let fpac = features.iter().any(|f| f == "fpac");

        CpuInfo {
            implementer,
            part,
            model_name,
            features,
            paca,
            pacg,
            fpac,
            kvm_ptrauth_verified,
        }
    }

    /// Parses `qemu-system-aarch64 -M help` output and returns `true` if `vmapple`
    /// is listed as an available machine type.
    #[must_use]
    pub fn parse_qemu_machines_has_vmapple(output: &str) -> bool {
        output
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .any(|machine| machine == "vmapple")
    }
}

fn parse_hex_or_dec_u32(input: &str) -> Option<u32> {
    let trimmed = input.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

fn probe_page_size_via_getconf() -> Option<usize> {
    let output = Command::new("getconf").arg("PAGESIZE").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    text.trim().parse::<usize>().ok()
}

fn probe_dev_kvm_rw(path: &Path) -> bool {
    OpenOptions::new().read(true).write(true).open(path).is_ok()
}

fn probe_device_tree_timer_hz() -> Option<u64> {
    let candidates = [
        "/sys/firmware/devicetree/base/timer/clock-frequency",
        "/proc/device-tree/timer/clock-frequency",
    ];
    for path in candidates {
        if let Ok(bytes) = fs::read(path)
            && bytes.len() >= 4
        {
            let hz = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if hz > 0 {
                return Some(u64::from(hz));
            }
        }
    }
    None
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn probe_cntfrq_el0_register() -> Option<u64> {
    let freq: u64;
    // SAFETY: `CNTFRQ_EL0` is architecturally readable from EL0 on AArch64.
    unsafe {
        core::arch::asm!(
            "mrs {}, cntfrq_el0",
            out(reg) freq,
            options(nomem, nostack, preserves_flags)
        );
    }
    (freq > 0).then_some(freq)
}

#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
fn probe_cntfrq_el0_register() -> Option<u64> {
    None
}

fn probe_darwin_tbfrequency() -> Option<u64> {
    if std::env::consts::OS != "macos" {
        return None;
    }
    let output = Command::new("sysctl")
        .args(["-n", "hw.tbfrequency"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    text.trim().parse::<u64>().ok()
}

fn probe_darwin_cpu_info() -> CpuInfo {
    let brand = Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let is_apple_silicon = std::env::consts::ARCH == "aarch64"
        && brand
            .as_deref()
            .is_none_or(|b| b.to_ascii_lowercase().contains("apple"));

    CpuInfo {
        implementer: is_apple_silicon.then_some(0x61),
        part: None,
        model_name: brand,
        features: Vec::new(),
        paca: is_apple_silicon,
        pacg: is_apple_silicon,
        fpac: is_apple_silicon,
        kvm_ptrauth_verified: false,
    }
}

fn probe_cow_reflink() -> bool {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let src = dir.join(format!("arm-mac-kvm-host-doctor-cow-src-{pid}"));
    let dst = dir.join(format!("arm-mac-kvm-host-doctor-cow-dst-{pid}"));

    if fs::write(&src, b"cow-probe").is_err() {
        return false;
    }

    let ok = if std::env::consts::OS == "macos" {
        Command::new("cp")
            .arg("-c")
            .arg(&src)
            .arg(&dst)
            .output()
            .is_ok_and(|o| o.status.success())
    } else {
        Command::new("cp")
            .arg("--reflink=always")
            .arg(&src)
            .arg(&dst)
            .output()
            .is_ok_and(|o| o.status.success())
    };

    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    ok
}

fn probe_qemu_img_available() -> bool {
    Command::new("qemu-img")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

impl HostProbe for LinuxHostProbe {
    fn arch(&self) -> String {
        std::env::consts::ARCH.to_string()
    }

    fn os(&self) -> String {
        std::env::consts::OS.to_string()
    }

    fn page_size_bytes(&self) -> Option<usize> {
        probe_page_size_via_getconf()
    }

    fn kvm_accessible(&self) -> bool {
        if std::env::consts::OS != "linux" {
            return false;
        }
        probe_dev_kvm_rw(Path::new("/dev/kvm"))
    }

    fn cpu_info(&self) -> CpuInfo {
        if std::env::consts::OS == "linux"
            && let Ok(content) = fs::read_to_string("/proc/cpuinfo")
        {
            return Self::parse_proc_cpuinfo(&content, false);
        }
        if std::env::consts::OS == "macos" {
            return probe_darwin_cpu_info();
        }
        CpuInfo::default()
    }

    fn cntfrq_hz(&self) -> Option<u64> {
        if std::env::consts::OS == "linux" {
            // Confirm clocksource sysfs exists when available, then read timer frequency.
            let _clocksource = fs::read_to_string(
                "/sys/devices/system/clocksource/clocksource0/current_clocksource",
            )
            .ok();
            return probe_cntfrq_el0_register().or_else(probe_device_tree_timer_hz);
        }
        probe_darwin_tbfrequency()
    }

    fn qemu_vmapple_available(&self) -> bool {
        Command::new("qemu-system-aarch64")
            .args(["-M", "help"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|out| Self::parse_qemu_machines_has_vmapple(&out))
    }

    fn cow_supported(&self) -> bool {
        probe_cow_reflink() || probe_qemu_img_available()
    }
}
