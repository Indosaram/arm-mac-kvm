// SPDX-License-Identifier: MIT OR Apache-2.0

//! Structured error types for clean-room ARM64e-to-ARMv8.2-A binary translation.

use std::fmt;

/// Errors returned during ARM64 instruction rewriting or Mach-O translation.
#[derive(Debug)]
pub enum XlateError {
    /// The input buffer does not contain a valid Mach-O or Fat/Universal header/structure.
    MalformedMachO(String),
    /// The Mach-O binary (or all slices of a Fat binary) targets an unsupported CPU architecture.
    UnsupportedArch {
        /// Mach-O `cputype` encountered (for example `0x0100_0007` for `x86_64`).
        cputype: u32,
    },
    /// A header, load command, section, or slice extends past the end of the input buffer.
    TruncatedSlice {
        /// Minimum byte offset or length required.
        expected: usize,
        /// Actual available bytes in the buffer or slice.
        actual: usize,
        /// Human-readable description of the truncated structure.
        context: &'static str,
    },
    /// A `LC_SEGMENT_64` or `section_64` descriptor has invalid bounds or alignment.
    InvalidSegment(String),
    /// An `LDRAA`/`LDRAB` instruction uses a scaled offset outside the single-instruction
    /// ARMv8.2-A `LDR`/`LDUR` immediate range.
    UnsupportedImmediate {
        /// Raw 32-bit A64 instruction word.
        insn: u32,
        /// Decoded signed byte offset (`simm10 * 8`).
        offset: i32,
        /// Whether pre-index writeback (`W=1`) was set.
        writeback: bool,
    },
    /// Underlying I/O error.
    Io(std::io::Error),
}

impl fmt::Display for XlateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedMachO(msg) => write!(f, "malformed Mach-O binary: {msg}"),
            Self::UnsupportedArch { cputype } => {
                write!(f, "unsupported Mach-O CPU architecture: 0x{cputype:08x}")
            }
            Self::TruncatedSlice {
                expected,
                actual,
                context,
            } => write!(
                f,
                "truncated Mach-O {context}: need {expected} bytes, have {actual}"
            ),
            Self::InvalidSegment(msg) => write!(f, "invalid Mach-O segment/section: {msg}"),
            Self::UnsupportedImmediate {
                insn,
                offset,
                writeback,
            } => write!(
                f,
                "LDRAA/LDRAB 0x{insn:08x} offset {offset} (writeback={writeback}) cannot be encoded in a single ARMv8.2-A LDR/LDUR"
            ),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for XlateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for XlateError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
