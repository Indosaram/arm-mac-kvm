// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room ARMv8.3-A / ARMv8.6-A `FEAT_PAuth` 32-bit instruction decoder and
//! ARMv8.2-A rewriter derived from the public ARM Architecture Reference Manual.

use crate::error::XlateError;

/// Canonical A64 `NOP` instruction (`HINT #0`).
pub const INSN_NOP: u32 = 0xD503_201F;

/// Canonical A64 `RET` (`RET X30`).
pub const INSN_RET: u32 = 0xD65F_03C0;

/// Canonical A64 `ERET`.
pub const INSN_ERET: u32 = 0xD69F_03E0;

/// Base encoding for `MOV Xd, XZR` (`ORR Xd, XZR, XZR`), OR'd with `Rd` (`0..=31`).
pub const INSN_MOV_XD_XZR_BASE: u32 = 0xAA1F_03E0;

/// Base encoding for `BR Xn`, OR'd with `Rn << 5`.
pub const INSN_BR_BASE: u32 = 0xD61F_0000;

/// Base encoding for `BLR Xn`, OR'd with `Rn << 5`.
pub const INSN_BLR_BASE: u32 = 0xD63F_0000;

/// Base encoding for 64-bit unsigned-offset `LDR Xt, [Xn, #uimm12*8]`.
pub const INSN_LDR_UOFF_BASE: u32 = 0xF940_0000;

/// Base encoding for 64-bit unscaled signed-offset `LDUR Xt, [Xn, #simm9]`.
pub const INSN_LDUR_BASE: u32 = 0xF840_0000;

/// Base encoding for 64-bit pre-indexed `LDR Xt, [Xn, #simm9]!`.
pub const INSN_LDR_PRE_BASE: u32 = 0xF840_0C00;

/// Classification of an ARMv8.3-A / ARMv8.6-A `FEAT_PAuth` instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacClass {
    /// Data-processing 1-source PAC/AUT/XPAC (`PACIA`..`AUTDB`, `PACIZA`..`AUTDZB`, `XPACI`, `XPACD`).
    Data1Src,
    /// Hint-space PAC/AUT/XPAC (`XPACLRI`, `PACIA1716`..`AUTIB1716`, `PACIAZ`..`AUTIBSP`).
    Hint,
    /// Generic pointer authentication (`PACGA Xd, Xn, Xm`).
    GenericAuth,
    /// Authenticated indirect branch (`BRAA`, `BRAB`, `BRAAZ`, `BRABZ`, `BLRAA`, `BLRAB`, `BLRAAZ`, `BLRABZ`).
    Branch,
    /// Authenticated return (`RETAA`, `RETAB`, `ERETAA`, `ERETAB`).
    Return,
    /// Authenticated load (`LDRAA`, `LDRAB`).
    Load,
}

/// Result of decoding and rewriting a single 32-bit A64 instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewriteResult {
    /// Original 32-bit A64 instruction word.
    pub original: u32,
    /// Rewritten 32-bit ARMv8.2-A instruction word (equal to `original` when non-PAC).
    pub rewritten: u32,
    /// `Some(PacClass)` if the instruction was a `FEAT_PAuth` opcode, `None` otherwise.
    pub pac_class: Option<PacClass>,
}

impl RewriteResult {
    /// Returns `true` if the instruction was classified as a PAC instruction and rewritten.
    #[inline]
    pub const fn is_rewritten(&self) -> bool {
        self.pac_class.is_some()
    }
}

/// Returns `true` if `insn` is a recognized ARMv8.3-A / ARMv8.6-A `FEAT_PAuth` instruction.
#[inline]
pub const fn is_pac_instruction(insn: u32) -> bool {
    classify_pac(insn).is_some()
}

/// Classifies `insn` into a `PacClass`, or returns `None` for non-PAC instructions.
pub const fn classify_pac(insn: u32) -> Option<PacClass> {
    // 1. Data-processing (1 source): sf=1, 1, S=0, 11010110, opcode2=00001 -> 0xDAC1_xxxx
    if (insn & 0xFFFF_0000) == 0xDAC1_0000 {
        let opcode = (insn >> 10) & 0x3F;
        let rn = (insn >> 5) & 0x1F;
        if opcode <= 0x07 {
            // PACIA, PACIB, PACDA, PACDB, AUTIA, AUTIB, AUTDA, AUTDB
            return Some(PacClass::Data1Src);
        }
        if opcode >= 0x08 && opcode <= 0x11 && rn == 0x1F {
            // PACIZA, PACIZB, PACDZA, PACDZB, AUTIZA, AUTIZB, AUTDZA, AUTDZB, XPACI, XPACD
            return Some(PacClass::Data1Src);
        }
        return None;
    }

    // 2. Hint-space PAC/AUT/XPAC instructions (`HINT #7`, `#8/#10/#12/#14`, `#24..=#31`)
    if is_pac_hint(insn) {
        return Some(PacClass::Hint);
    }

    // 3. PACGA Xd, Xn, Xm (Data-processing 2 source): 1001_1010_110_Rm(5)_001100_Rn(5)_Rd(5)
    if (insn & 0xFFE0_FC00) == 0x9AC0_3000 {
        return Some(PacClass::GenericAuth);
    }

    // 4. Authenticated returns: RETAA, RETAB, ERETAA, ERETAB
    if matches!(insn, 0xD65F_0BFF | 0xD65F_0FFF | 0xD69F_0BFF | 0xD69F_0FFF) {
        return Some(PacClass::Return);
    }

    // 5. Authenticated indirect branches:
    //    BRAAZ  (0xD61F_081F), BRABZ  (0xD61F_0C1F)  [mask 0xFFFF_FC1F]
    //    BLRAAZ (0xD63F_081F), BLRABZ (0xD63F_0C1F)  [mask 0xFFFF_FC1F]
    //    BRAA   (0xD71F_0800), BRAB   (0xD71F_0C00)  [mask 0xFFFF_FC00]
    //    BLRAA  (0xD73F_0800), BLRAB  (0xD73F_0C00)  [mask 0xFFFF_FC00]
    let masked_z = insn & 0xFFFF_FC1F;
    if matches!(
        masked_z,
        0xD61F_081F | 0xD61F_0C1F | 0xD63F_081F | 0xD63F_0C1F
    ) {
        return Some(PacClass::Branch);
    }
    let masked_m = insn & 0xFFFF_FC00;
    if matches!(
        masked_m,
        0xD71F_0800 | 0xD71F_0C00 | 0xD73F_0800 | 0xD73F_0C00
    ) {
        return Some(PacClass::Branch);
    }

    // 6. Authenticated loads: LDRAA (M=0), LDRAB (M=1)
    //    1111_1000 | M(1) | S(1) | 1 | imm9(9) | W(1) | 1 | Rn(5) | Rt(5)
    if (insn & 0xFF20_0400) == 0xF820_0400 {
        return Some(PacClass::Load);
    }

    None
}

#[inline]
const fn is_pac_hint(insn: u32) -> bool {
    matches!(
        insn,
        // XPACLRI (HINT #7)
        0xD503_20FF
        // PACIA1716, PACIB1716, AUTIA1716, AUTIB1716 (HINT #8, #10, #12, #14)
        | 0xD503_211F
        | 0xD503_215F
        | 0xD503_219F
        | 0xD503_21DF
        // PACIAZ, PACIASP, PACIBZ, PACIBSP, AUTIAZ, AUTIASP, AUTIBZ, AUTIBSP (HINT #24..=#31)
        | 0xD503_231F
        | 0xD503_233F
        | 0xD503_235F
        | 0xD503_237F
        | 0xD503_239F
        | 0xD503_23BF
        | 0xD503_23DF
        | 0xD503_23FF
    )
}

/// Decodes and rewrites a single 32-bit A64 instruction from `arm64e` (`FEAT_PAuth`)
/// into an ARMv8.2-A equivalent instruction.
///
/// Non-PAC instructions are returned bit-for-bit unchanged with `pac_class: None`.
///
/// # Semantic choices
/// - Data-processing 1-source `PAC*`/`AUT*`/`XPAC*` and hint-space `PAC*`/`AUT*`/`XPACLRI`
///   rewrite to canonical `NOP` (`0xD503_201F`), because pointers carry no PAC signature bits
///   once signing instructions are neutralized.
/// - `PACGA Xd, Xn, Xm` computes a 32-bit generic authentication code in `Xd[63:32]` with
///   `Xd[31:0] == 0`. It rewrites to `MOV Xd, XZR` (`0xAA1F_03E0 | Rd`) so `Xd` deterministically
///   receives `0` rather than stale register contents (and writing `Rd == 31` is a no-op).
/// - `BRAA`/`BRAB`/`BRAAZ`/`BRABZ` rewrite to `BR Xn`; `BLRAA`/`BLRAB`/`BLRAAZ`/`BLRABZ`
///   rewrite to `BLR Xn`; `RETAA`/`RETAB` rewrite to `RET` (`0xD65F_03C0`); `ERETAA`/`ERETAB`
///   rewrite to `ERET` (`0xD69F_03E0`).
/// - `LDRAA`/`LDRAB` preserve `Xt`, `Xn`, the signed 10-bit scaled offset (`simm10 * 8`), and
///   pre-index writeback (`W=1`):
///   - `W=0`, `offset >= 0` (`0..=4088`): `LDR Xt, [Xn, #offset]` (unsigned scaled 12-bit offset)
///   - `W=0`, `-256 <= offset < 0`: `LDUR Xt, [Xn, #offset]` (signed unscaled 9-bit offset)
///   - `W=1`, `-256 <= offset <= 248`: `LDR Xt, [Xn, #offset]!` (pre-indexed signed 9-bit offset)
///   - Out-of-range offsets return `Err(XlateError::UnsupportedImmediate)` rather than silently
///     truncating the displacement.
pub fn rewrite_instruction(insn: u32) -> Result<RewriteResult, XlateError> {
    let Some(class) = classify_pac(insn) else {
        return Ok(RewriteResult {
            original: insn,
            rewritten: insn,
            pac_class: None,
        });
    };

    let rewritten = match class {
        PacClass::Data1Src | PacClass::Hint => INSN_NOP,
        PacClass::GenericAuth => {
            let rd = insn & 0x1F;
            INSN_MOV_XD_XZR_BASE | rd
        }
        PacClass::Return => match insn {
            0xD65F_0BFF | 0xD65F_0FFF => INSN_RET,
            0xD69F_0BFF | 0xD69F_0FFF => INSN_ERET,
            _ => unreachable!("classify_pac only returns Return for RETAA/RETAB/ERETAA/ERETAB"),
        },
        PacClass::Branch => {
            let rn = (insn >> 5) & 0x1F;
            // Bit 21 distinguishes BR* (0) from BLR* (1) across all 8 encodings:
            // BRAAZ/BRABZ/BRAA/BRAB have 0x1F in bits[23:16]; BLR* have 0x3F.
            let is_link = ((insn >> 21) & 1) != 0;
            if is_link {
                INSN_BLR_BASE | (rn << 5)
            } else {
                INSN_BR_BASE | (rn << 5)
            }
        }
        PacClass::Load => rewrite_ldra(insn)?,
    };

    Ok(RewriteResult {
        original: insn,
        rewritten,
        pac_class: Some(class),
    })
}

fn rewrite_ldra(insn: u32) -> Result<u32, XlateError> {
    let s = (insn >> 22) & 1;
    let imm9 = (insn >> 12) & 0x1FF;
    let writeback = ((insn >> 11) & 1) != 0;
    let rn = (insn >> 5) & 0x1F;
    let rt = insn & 0x1F;

    // Sign-extend 10-bit (S:imm9) value and scale by 8 bytes.
    let raw10 = (s << 9) | imm9;
    let simm10: i32 = if s != 0 {
        (raw10 | 0xFFFF_FC00) as i32
    } else {
        raw10 as i32
    };
    let byte_offset = simm10 * 8;

    if writeback {
        // Pre-indexed 64-bit LDR Xt, [Xn, #simm9]! supports signed 9-bit byte offsets (-256..=255).
        if (-256..=255).contains(&byte_offset) {
            let imm9_enc = (byte_offset as u32) & 0x1FF;
            Ok(INSN_LDR_PRE_BASE | (imm9_enc << 12) | (rn << 5) | rt)
        } else {
            Err(XlateError::UnsupportedImmediate {
                insn,
                offset: byte_offset,
                writeback: true,
            })
        }
    } else if byte_offset >= 0 {
        // Non-negative multiple of 8 in 0..=4088 always fits in uimm12 (0..=4095).
        let uimm12 = (byte_offset / 8) as u32;
        Ok(INSN_LDR_UOFF_BASE | (uimm12 << 10) | (rn << 5) | rt)
    } else if byte_offset >= -256 {
        // Negative offset in -256..=-8 fits in LDUR Xt, [Xn, #simm9].
        let imm9_enc = (byte_offset as u32) & 0x1FF;
        Ok(INSN_LDUR_BASE | (imm9_enc << 12) | (rn << 5) | rt)
    } else {
        Err(XlateError::UnsupportedImmediate {
            insn,
            offset: byte_offset,
            writeback: false,
        })
    }
}
