// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room `arm64e` PAC-to-ARMv8.2-A binary translator for `arm-mac-kvm`.

/// Returns the crate identifier for baseline workspace verification.
pub fn crate_name() -> &'static str {
    "xlate"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_crate_identity() {
        assert_eq!(crate_name(), "xlate");
    }
}
