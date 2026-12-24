// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room `corecrypto` FIPS `__TEXT_EXEC` integrity verification bypass using
//! masked ARM64 instruction pattern signature matching.
//!
//! This module NEVER relies on hardcoded file or virtual offsets. Instead, it scans
//! 4-byte-aligned A64 instruction streams with `(find, mask, replace)` tuples keyed by
//! target macOS profile (`macos-27.2.1` or `auto`) and fails fast with
//! [`XlateError::FipsPatternNotFound`] if no signature matches.

use std::fmt;

use crate::error::XlateError;
use crate::isa::INSN_NOP;

/// Canonical A64 `MOV W0, #0` (`MOVZ W0, #0`), representing FIPS verification success (`0`).
pub const INSN_MOV_W0_ZERO: u32 = 0x5280_0000;

/// Supported macOS target profiles for `corecrypto` FIPS signature matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FipsProfile {
    /// macOS 27.2.1 `corecrypto` FIPS `__TEXT_EXEC` integrity check signatures.
    Macos27_2_1,
    /// Try all supported profiles in priority order.
    #[default]
    Auto,
}

impl FipsProfile {
    /// Parses a CLI or config profile identifier (`"macos-27.2.1"` or `"auto"`).
    pub fn parse(value: &str) -> Result<Self, XlateError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "macos-27.2.1" => Ok(Self::Macos27_2_1),
            "auto" => Ok(Self::Auto),
            other => Err(XlateError::UnsupportedProfile(other.to_string())),
        }
    }

    /// Returns the canonical string identifier for this profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Macos27_2_1 => "macos-27.2.1",
            Self::Auto => "auto",
        }
    }
}

impl fmt::Display for FipsProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Masked ARM64 instruction signature for locating and neutralizing a FIPS integrity check.
#[derive(Debug, Clone, Copy)]
pub struct FipsSignature {
    /// Human-readable signature identifier.
    pub name: &'static str,
    /// Target profile name this signature belongs to.
    pub profile: &'static str,
    /// Expected instruction bits (compared after applying `mask`).
    pub find: &'static [u32],
    /// Per-instruction bitmask (`(word & mask[i]) == (find[i] & mask[i])`).
    pub mask: &'static [u32],
    /// Per-instruction replacement (`Some(insn)` rewrites word `i`, `None` preserves it).
    pub replace: &'static [Option<u32>],
}

/// Audit record describing a single matched and neutralized FIPS integrity check site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FipsPatchSite {
    /// Byte offset within the scanned file or executable buffer.
    pub offset: u64,
    /// Profile name that matched (for example `"macos-27.2.1"`).
    pub profile: String,
    /// Signature name that matched.
    pub signature: String,
    /// Original little-endian instruction bytes before patching.
    pub matched_bytes: Vec<u8>,
    /// Replacement little-endian instruction bytes after patching.
    pub patched_bytes: Vec<u8>,
}

/// Clean-room ARM64 signatures for `macos-27.2.1` `corecrypto` FIPS `__TEXT_EXEC` integrity checks.
///
/// Signature 1 (`corecrypto-fips-hmac-cbz-panic`):
/// Matches the digest-compare + pass-branch + error-string + panic call pattern:
///   0: `BL   <cc_cmp_safe>`    (`0x9400_0000`, mask `0xFC00_0000`) -> `MOV W0, #0`
///   1: `CBZ  W0, <pass_label>` (`0x3400_0000`, mask `0xFF00_001F`) -> preserved (taken because `W0 == 0`)
///   2: `ADRP X0, <err_page>`   (`0x9000_0000`, mask `0x9F00_001F`) -> preserved
///   3: `ADD  X0, X0, #imm12`   (`0x9100_0000`, mask `0xFFC0_03FF`) -> preserved
///   4: `BL   <fips_abort>`     (`0x9400_0000`, mask `0xFC00_0000`) -> `NOP`
///
/// Signature 2 (`corecrypto-fips-post-cmp-bne-ret`):
/// Matches the post-integrity verify-and-return sequence (after PAC `RETAA` -> `RET`):
///   0: `BL   <hmac_verify>`    (`0x9400_0000`, mask `0xFC00_0000`) -> `MOV W0, #0`
///   1: `CMP  W0, #0`           (`0x7100_001F`, mask `0xFFFF_FFFF`) -> preserved
///   2: `B.NE <fail_label>`     (`0x5400_0001`, mask `0xFF00_001F`) -> `NOP`
///   3: `MOV  W0, #0`           (`0x5280_0000`, mask `0xFFFF_FFFF`) -> preserved
///   4: `RET`                   (`0xD65F_03C0`, mask `0xFFFF_FFFF`) -> preserved
static MACOS_27_2_1_SIGNATURES: &[FipsSignature] = &[
    FipsSignature {
        name: "corecrypto-fips-hmac-cbz-panic",
        profile: "macos-27.2.1",
        find: &[
            0x9400_0000, // BL <imm26>
            0x3400_0000, // CBZ W0, <imm19>
            0x9000_0000, // ADRP X0, <page>
            0x9100_0000, // ADD X0, X0, #imm12
            0x9400_0000, // BL <imm26>
        ],
        mask: &[
            0xFC00_0000,
            0xFF00_001F,
            0x9F00_001F,
            0xFFC0_03FF,
            0xFC00_0000,
        ],
        replace: &[Some(INSN_MOV_W0_ZERO), None, None, None, Some(INSN_NOP)],
    },
    FipsSignature {
        name: "corecrypto-fips-post-cmp-bne-ret",
        profile: "macos-27.2.1",
        find: &[
            0x9400_0000, // BL <imm26>
            0x7100_001F, // CMP W0, #0
            0x5400_0001, // B.NE <imm19>
            0x5280_0000, // MOV W0, #0
            0xD65F_03C0, // RET
        ],
        mask: &[
            0xFC00_0000,
            0xFFFF_FFFF,
            0xFF00_001F,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
        ],
        replace: &[Some(INSN_MOV_W0_ZERO), None, Some(INSN_NOP), None, None],
    },
];

/// Returns the ordered list of masked FIPS signatures enabled for `profile`.
pub fn signatures_for_profile(profile: FipsProfile) -> &'static [FipsSignature] {
    match profile {
        FipsProfile::Macos27_2_1 | FipsProfile::Auto => MACOS_27_2_1_SIGNATURES,
    }
}

/// Returns the longest signature length in 32-bit instructions for `profile`.
///
/// Streaming callers use `(max_pattern_words - 1) * 4` as the overlap window across
/// adjacent chunks so a pattern straddling a chunk boundary is never missed.
pub fn max_pattern_words(profile: FipsProfile) -> usize {
    signatures_for_profile(profile)
        .iter()
        .map(|sig| sig.find.len())
        .max()
        .unwrap_or(0)
}

/// Scans a 4-byte-aligned executable buffer for masked `corecrypto` FIPS signatures,
/// patches every match in place, and returns all recorded [`FipsPatchSite`] entries.
///
/// Returns an empty `Vec` when no signature matches in this slice (useful for streaming
/// multi-chunk scans that aggregate matches before checking for zero total hits).
pub fn patch_fips_in_slice(
    buf: &mut [u8],
    base_offset: u64,
    profile: FipsProfile,
) -> Vec<FipsPatchSite> {
    let signatures = signatures_for_profile(profile);
    let word_count = buf.len() / 4;
    let mut sites = Vec::new();
    let mut idx = 0usize;

    while idx < word_count {
        let mut matched_sig: Option<&FipsSignature> = None;

        for sig in signatures {
            let pat_len = sig.find.len();
            if pat_len == 0 || idx + pat_len > word_count {
                continue;
            }
            if matches_signature_at(buf, idx, sig) {
                matched_sig = Some(sig);
                break;
            }
        }

        if let Some(sig) = matched_sig {
            let pat_len = sig.find.len();
            let byte_start = idx * 4;
            let byte_end = byte_start + pat_len * 4;
            let matched_bytes = buf[byte_start..byte_end].to_vec();

            for (j, replacement) in sig.replace.iter().enumerate() {
                if let Some(new_insn) = replacement {
                    let off = (idx + j) * 4;
                    buf[off..off + 4].copy_from_slice(&new_insn.to_le_bytes());
                }
            }

            let patched_bytes = buf[byte_start..byte_end].to_vec();
            sites.push(FipsPatchSite {
                offset: base_offset + byte_start as u64,
                profile: sig.profile.to_string(),
                signature: sig.name.to_string(),
                matched_bytes,
                patched_bytes,
            });
            idx += pat_len;
        } else {
            idx += 1;
        }
    }

    sites
}

/// Scans `buf` for `corecrypto` FIPS integrity verification signatures, patches all matches
/// in place, and returns `Err(XlateError::FipsPatternNotFound)` if no signature matched.
pub fn apply_fips_bypass(
    buf: &mut [u8],
    base_offset: u64,
    profile: FipsProfile,
) -> Result<Vec<FipsPatchSite>, XlateError> {
    let sites = patch_fips_in_slice(buf, base_offset, profile);
    if sites.is_empty() {
        return Err(XlateError::FipsPatternNotFound {
            profile: profile.as_str().to_string(),
            bytes_scanned: buf.len() as u64,
        });
    }
    Ok(sites)
}

#[inline]
fn matches_signature_at(buf: &[u8], word_idx: usize, sig: &FipsSignature) -> bool {
    for (j, (&expected, &mask)) in sig.find.iter().zip(sig.mask.iter()).enumerate() {
        let off = (word_idx + j) * 4;
        let word = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        if (word & mask) != (expected & mask) {
            return false;
        }
    }
    true
}

/// Encodes a byte slice as lowercase hexadecimal (used in JSON audit reports).
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
