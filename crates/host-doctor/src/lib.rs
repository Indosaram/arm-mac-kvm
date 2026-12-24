// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host prerequisite diagnostics for `arm-mac-kvm`.

/// Returns the crate identifier for baseline workspace verification.
pub fn crate_name() -> &'static str {
    "host-doctor"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_crate_identity() {
        assert_eq!(crate_name(), "host-doctor");
    }
}
