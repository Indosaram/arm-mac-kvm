// SPDX-License-Identifier: MIT OR Apache-2.0

//! Headless ARM64 macOS KVM runner CLI library.

pub mod ambrosia;
pub mod control;
pub mod import;
pub mod lifecycle;
pub mod provision;
pub mod qemu;
pub mod restore;
pub mod timer;

/// Returns the binary name for baseline workspace verification.
pub fn binary_name() -> &'static str {
    "arm-mac-kvm"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_binary_identity() {
        assert_eq!(binary_name(), "arm-mac-kvm");
    }
}
