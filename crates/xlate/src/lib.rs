// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room `arm64e` PAC-to-ARMv8.2-A binary translator for `arm-mac-kvm`.
//!
//! This crate provides:
//! - [`isa`]: clean-room ARMv8.3-A / ARMv8.6-A `FEAT_PAuth` 32-bit instruction decoding and
//!   ARMv8.2-A rewriting.
//! - [`macho`]: 64-bit thin and Fat/Universal Mach-O binary parsing, executable-section
//!   rewriting, `CPU_SUBTYPE_ARM64E` -> `CPU_SUBTYPE_ARM64_ALL` downgrading, and
//!   `LC_CODE_SIGNATURE` neutralization.
//! - [`dyld`]: streaming `dyld_shared_cache` (`dyld_v1   arm64e`) parser, multi-subcache
//!   discovery (`.01`, `.02`, `.symbols`), and bounded-memory translator.
//! - [`fips`]: masked ARM64 instruction pattern matcher for `corecrypto` FIPS `__TEXT_EXEC`
//!   integrity check neutralization.
//! - [`error`]: structured [`XlateError`] diagnostics with zero panics on malformed input.

pub mod dyld;
pub mod error;
pub mod fips;
pub mod isa;
pub mod macho;

pub use dyld::{
    DEFAULT_CHUNK_SIZE, DYLD_MAGIC_ARM64, DYLD_MAGIC_ARM64E, DyldCacheHeader, DyldMappingInfo,
    DyldSubcacheEntry, DyldTranslateOptions, DyldTranslationReport, VM_PROT_EXECUTE,
    is_dyld_shared_cache_magic, parse_dyld_header_from_file, translate_dyld_cache_file,
};
pub use error::XlateError;
pub use fips::{
    FipsPatchSite, FipsProfile, FipsSignature, INSN_MOV_W0_ZERO, apply_fips_bypass,
    patch_fips_in_slice, signatures_for_profile,
};
pub use isa::{PacClass, RewriteResult, classify_pac, is_pac_instruction, rewrite_instruction};
pub use macho::{TranslationStats, translate_macho_bytes, translate_macho_in_place};

/// Returns the crate identifier for baseline workspace verification.
pub fn crate_name() -> &'static str {
    "xlate"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isa::{
        INSN_BLR_BASE, INSN_BR_BASE, INSN_ERET, INSN_LDR_PRE_BASE, INSN_LDR_UOFF_BASE,
        INSN_LDUR_BASE, INSN_MOV_XD_XZR_BASE, INSN_NOP, INSN_RET,
    };
    use crate::macho::{
        CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_PTRAUTH_ABI, CPU_TYPE_ARM64,
        CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE, LC_DYLD_CHAINED_FIXUPS,
        LC_SEGMENT_64, MH_MAGIC_64, S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS,
    };

    // --- Synthetic Mach-O fixture builders (constructed purely in memory at test runtime) ---

    struct SectionSpec<'a> {
        segname: &'a str,
        sectname: &'a str,
        flags: u32,
        data: Vec<u8>,
    }

    struct ThinMachOBuilder<'a> {
        cputype: u32,
        cpusubtype: u32,
        sections: Vec<SectionSpec<'a>>,
        chained_fixups: Option<Vec<u8>>,
        code_signature: Option<Vec<u8>>,
        extra_cmd_after_sig: bool,
    }

    impl<'a> ThinMachOBuilder<'a> {
        fn arm64e(insns: &[u32]) -> Self {
            let mut data = Vec::with_capacity(insns.len() * 4);
            for &w in insns {
                data.extend_from_slice(&w.to_le_bytes());
            }
            Self {
                cputype: CPU_TYPE_ARM64,
                cpusubtype: CPU_SUBTYPE_ARM64E,
                sections: vec![SectionSpec {
                    segname: "__TEXT",
                    sectname: "__text",
                    flags: S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                    data,
                }],
                chained_fixups: None,
                code_signature: None,
                extra_cmd_after_sig: false,
            }
        }

        fn build(self) -> Vec<u8> {
            // Group sections into segments in order of appearance.
            let mut seg_order: Vec<&str> = Vec::new();
            for s in &self.sections {
                if !seg_order.contains(&s.segname) {
                    seg_order.push(s.segname);
                }
            }

            let mut ncmds: u32 = seg_order.len() as u32;
            let mut sizeofcmds: usize = 0;
            for seg in &seg_order {
                let count = self.sections.iter().filter(|s| s.segname == *seg).count();
                sizeofcmds += 72 + count * 80;
            }
            if self.chained_fixups.is_some() {
                ncmds += 1;
                sizeofcmds += 16;
            }
            if self.code_signature.is_some() {
                ncmds += 1;
                sizeofcmds += 16;
            }
            if self.extra_cmd_after_sig {
                ncmds += 1;
                sizeofcmds += 16;
            }

            let header_and_cmds = 32 + sizeofcmds;
            let payload_start = (header_and_cmds + 15) & !15;

            let mut payload = Vec::new();
            let mut sect_offsets: Vec<usize> = Vec::new();
            for s in &self.sections {
                while !(payload_start + payload.len()).is_multiple_of(16) {
                    payload.push(0);
                }
                sect_offsets.push(payload_start + payload.len());
                payload.extend_from_slice(&s.data);
            }

            let fixups_loc = self.chained_fixups.as_ref().map(|bytes| {
                while !(payload_start + payload.len()).is_multiple_of(16) {
                    payload.push(0);
                }
                let off = payload_start + payload.len();
                payload.extend_from_slice(bytes);
                (off as u32, bytes.len() as u32)
            });

            let sig_loc = self.code_signature.as_ref().map(|bytes| {
                while !(payload_start + payload.len()).is_multiple_of(16) {
                    payload.push(0);
                }
                let off = payload_start + payload.len();
                payload.extend_from_slice(bytes);
                (off as u32, bytes.len() as u32)
            });

            let mut out = Vec::with_capacity(payload_start + payload.len());
            // mach_header_64 (32 bytes)
            out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
            out.extend_from_slice(&self.cputype.to_le_bytes());
            out.extend_from_slice(&self.cpusubtype.to_le_bytes());
            out.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
            out.extend_from_slice(&ncmds.to_le_bytes());
            out.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // flags
            out.extend_from_slice(&0u32.to_le_bytes()); // reserved

            // LC_SEGMENT_64 commands
            for seg in &seg_order {
                let seg_sects: Vec<(usize, &SectionSpec<'_>)> = self
                    .sections
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.segname == *seg)
                    .collect();
                let cmdsize = (72 + seg_sects.len() * 80) as u32;
                let seg_fileoff = seg_sects
                    .first()
                    .map(|(idx, _)| sect_offsets[*idx] as u64)
                    .unwrap_or(0);
                let seg_end = seg_sects
                    .last()
                    .map(|(idx, s)| (sect_offsets[*idx] + s.data.len()) as u64)
                    .unwrap_or(seg_fileoff);
                let seg_filesize = seg_end.saturating_sub(seg_fileoff);

                out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
                out.extend_from_slice(&cmdsize.to_le_bytes());
                out.extend_from_slice(&pad16(seg));
                out.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
                out.extend_from_slice(&seg_filesize.to_le_bytes()); // vmsize
                out.extend_from_slice(&seg_fileoff.to_le_bytes()); // fileoff
                out.extend_from_slice(&seg_filesize.to_le_bytes()); // filesize
                out.extend_from_slice(&7u32.to_le_bytes()); // maxprot
                out.extend_from_slice(&5u32.to_le_bytes()); // initprot
                out.extend_from_slice(&(seg_sects.len() as u32).to_le_bytes()); // nsects
                out.extend_from_slice(&0u32.to_le_bytes()); // flags

                for (idx, s) in seg_sects {
                    let off = sect_offsets[idx] as u32;
                    out.extend_from_slice(&pad16(s.sectname));
                    out.extend_from_slice(&pad16(s.segname));
                    out.extend_from_slice(&(0x1_0000_0000u64 + off as u64).to_le_bytes()); // addr
                    out.extend_from_slice(&(s.data.len() as u64).to_le_bytes()); // size
                    out.extend_from_slice(&off.to_le_bytes()); // offset
                    out.extend_from_slice(&2u32.to_le_bytes()); // align
                    out.extend_from_slice(&0u32.to_le_bytes()); // reloff
                    out.extend_from_slice(&0u32.to_le_bytes()); // nreloc
                    out.extend_from_slice(&s.flags.to_le_bytes()); // flags
                    out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
                    out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
                    out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
                }
            }

            if let Some((off, sz)) = fixups_loc {
                out.extend_from_slice(&LC_DYLD_CHAINED_FIXUPS.to_le_bytes());
                out.extend_from_slice(&16u32.to_le_bytes());
                out.extend_from_slice(&off.to_le_bytes());
                out.extend_from_slice(&sz.to_le_bytes());
            }

            if let Some((off, sz)) = sig_loc {
                out.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
                out.extend_from_slice(&16u32.to_le_bytes());
                out.extend_from_slice(&off.to_le_bytes());
                out.extend_from_slice(&sz.to_le_bytes());
            }

            if self.extra_cmd_after_sig {
                // Benign LC_UUID (0x1B) with 16-byte total size (Wait: LC_UUID is 24; use LC_FUNCTION_STARTS 0x26 with 0/0)
                out.extend_from_slice(&0x26u32.to_le_bytes());
                out.extend_from_slice(&16u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }

            assert_eq!(out.len(), header_and_cmds);
            out.resize(payload_start, 0);
            out.extend_from_slice(&payload);
            out
        }
    }

    fn pad16(name: &str) -> [u8; 16] {
        let mut buf = [0u8; 16];
        let bytes = name.as_bytes();
        let len = bytes.len().min(16);
        buf[..len].copy_from_slice(&bytes[..len]);
        buf
    }

    fn build_fat_32(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let header_size = 8 + slices.len() * 20;
        let first_off = (header_size + 15) & !15;
        let mut offsets = Vec::new();
        let mut cursor = first_off;
        for (_, _, data) in slices {
            offsets.push(cursor);
            cursor = (cursor + data.len() + 15) & !15;
        }

        let mut out = Vec::with_capacity(cursor);
        out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        for (i, &(cputype, cpusubtype, data)) in slices.iter().enumerate() {
            out.extend_from_slice(&cputype.to_be_bytes());
            out.extend_from_slice(&cpusubtype.to_be_bytes());
            out.extend_from_slice(&(offsets[i] as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(&14u32.to_be_bytes()); // align = 2^14
        }
        for (i, &(_, _, data)) in slices.iter().enumerate() {
            out.resize(offsets[i], 0);
            out.extend_from_slice(data);
        }
        out
    }

    fn build_fat_64(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let header_size = 8 + slices.len() * 32;
        let first_off = (header_size + 15) & !15;
        let mut offsets = Vec::new();
        let mut cursor = first_off;
        for (_, _, data) in slices {
            offsets.push(cursor);
            cursor = (cursor + data.len() + 15) & !15;
        }

        let mut out = Vec::with_capacity(cursor);
        out.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        for (i, &(cputype, cpusubtype, data)) in slices.iter().enumerate() {
            out.extend_from_slice(&cputype.to_be_bytes());
            out.extend_from_slice(&cpusubtype.to_be_bytes());
            out.extend_from_slice(&(offsets[i] as u64).to_be_bytes());
            out.extend_from_slice(&(data.len() as u64).to_be_bytes());
            out.extend_from_slice(&14u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
        }
        for (i, &(_, _, data)) in slices.iter().enumerate() {
            out.resize(offsets[i], 0);
            out.extend_from_slice(data);
        }
        out
    }

    fn encode_ldra(m: u32, simm10: i32, w: u32, rn: u32, rt: u32) -> u32 {
        assert!((-512..=511).contains(&simm10));
        let raw10 = (simm10 as u32) & 0x3FF;
        let s = (raw10 >> 9) & 1;
        let imm9 = raw10 & 0x1FF;
        0xF820_0400 | (m << 23) | (s << 22) | (imm9 << 12) | (w << 11) | (rn << 5) | rt
    }

    fn read_text_words(macho: &[u8], n_words: usize) -> Vec<u32> {
        // Locate first __text section offset from LC_SEGMENT_64
        let ncmds = u32::from_le_bytes(macho[16..20].try_into().unwrap());
        let mut cursor = 32usize;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(macho[cursor..cursor + 4].try_into().unwrap());
            let cmdsize =
                u32::from_le_bytes(macho[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
            if cmd == LC_SEGMENT_64 {
                let nsects = u32::from_le_bytes(macho[cursor + 64..cursor + 68].try_into().unwrap())
                    as usize;
                for i in 0..nsects {
                    let s = cursor + 72 + i * 80;
                    if &macho[s..s + 6] == b"__text" {
                        let off =
                            u32::from_le_bytes(macho[s + 48..s + 52].try_into().unwrap()) as usize;
                        return (0..n_words)
                            .map(|k| {
                                let p = off + k * 4;
                                u32::from_le_bytes(macho[p..p + 4].try_into().unwrap())
                            })
                            .collect();
                    }
                }
            }
            cursor += cmdsize;
        }
        panic!("__text section not found in fixture");
    }

    // --- Unit & property tests (>= 25 tests) ---

    #[test]
    fn baseline_crate_identity() {
        assert_eq!(crate_name(), "xlate");
    }

    #[test]
    fn test_data1src_keyed_pac_and_aut_opcodes() {
        let bases = [
            0xDAC1_0000, // PACIA
            0xDAC1_0400, // PACIB
            0xDAC1_0800, // PACDA
            0xDAC1_0C00, // PACDB
            0xDAC1_1000, // AUTIA
            0xDAC1_1400, // AUTIB
            0xDAC1_1800, // AUTDA
            0xDAC1_1C00, // AUTDB
        ];
        for base in bases {
            for rn in [0u32, 16, 29, 31] {
                for rd in [0u32, 17, 30] {
                    let insn = base | (rn << 5) | rd;
                    assert!(is_pac_instruction(insn), "0x{insn:08x} must be PAC");
                    let res = rewrite_instruction(insn).unwrap();
                    assert_eq!(res.pac_class, Some(PacClass::Data1Src));
                    assert_eq!(res.rewritten, INSN_NOP);
                    assert!(!is_pac_instruction(res.rewritten));
                }
            }
        }
    }

    #[test]
    fn test_data1src_zero_mod_and_xpac_opcodes() {
        let bases = [
            0xDAC1_23E0, // PACIZA
            0xDAC1_27E0, // PACIZB
            0xDAC1_2BE0, // PACDZA
            0xDAC1_2FE0, // PACDZB
            0xDAC1_33E0, // AUTIZA
            0xDAC1_37E0, // AUTIZB
            0xDAC1_3BE0, // AUTDZA
            0xDAC1_3FE0, // AUTDZB
            0xDAC1_43E0, // XPACI
            0xDAC1_47E0, // XPACD
        ];
        for base in bases {
            for rd in [0u32, 1, 16, 30] {
                let insn = base | rd;
                assert!(is_pac_instruction(insn));
                let res = rewrite_instruction(insn).unwrap();
                assert_eq!(res.pac_class, Some(PacClass::Data1Src));
                assert_eq!(res.rewritten, INSN_NOP);
            }
        }
    }

    #[test]
    fn test_data1src_invalid_rn_not_misclassified() {
        // For opcode 0x08..=0x11, Rn must be 31 (0x1F). Rn=0 is unallocated and must pass through.
        let unallocated = 0xDAC1_2001;
        assert!(!is_pac_instruction(unallocated));
        let res = rewrite_instruction(unallocated).unwrap();
        assert_eq!(res.pac_class, None);
        assert_eq!(res.rewritten, unallocated);
    }

    #[test]
    fn test_hint_space_pac_aut_xpaclri() {
        let pac_hints = [
            0xD503_20FF, // XPACLRI
            0xD503_211F, // PACIA1716
            0xD503_215F, // PACIB1716
            0xD503_219F, // AUTIA1716
            0xD503_21DF, // AUTIB1716
            0xD503_231F, // PACIAZ
            0xD503_233F, // PACIASP
            0xD503_235F, // PACIBZ
            0xD503_237F, // PACIBSP
            0xD503_239F, // AUTIAZ
            0xD503_23BF, // AUTIASP
            0xD503_23DF, // AUTIBZ
            0xD503_23FF, // AUTIBSP
        ];
        for insn in pac_hints {
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, Some(PacClass::Hint));
            assert_eq!(res.rewritten, INSN_NOP);
        }

        // Non-PAC hints must pass through untouched.
        let non_pac_hints = [
            0xD503_201F, // NOP
            0xD503_203F, // YIELD
            0xD503_205F, // WFE
            0xD503_207F, // WFI
            0xD503_245F, // BTI c
            0xD503_249F, // BTI j
        ];
        for insn in non_pac_hints {
            assert!(!is_pac_instruction(insn));
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, None);
            assert_eq!(res.rewritten, insn);
        }
    }

    #[test]
    fn test_pacga_rewrites_to_mov_xd_xzr() {
        for rd in [0u32, 7, 16, 30, 31] {
            let insn = 0x9AC0_3000 | (12 << 16) | (3 << 5) | rd;
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, Some(PacClass::GenericAuth));
            assert_eq!(res.rewritten, INSN_MOV_XD_XZR_BASE | rd);
            assert!(!is_pac_instruction(res.rewritten));
        }
    }

    #[test]
    fn test_authenticated_indirect_branches_br() {
        for rn in [0u32, 8, 16, 17, 30] {
            let braaz = 0xD61F_081F | (rn << 5);
            let brabz = 0xD61F_0C1F | (rn << 5);
            let braa = 0xD71F_0800 | (rn << 5) | 17;
            let brab = 0xD71F_0C00 | (rn << 5) | 31;
            let expected = INSN_BR_BASE | (rn << 5);
            for insn in [braaz, brabz, braa, brab] {
                let res = rewrite_instruction(insn).unwrap();
                assert_eq!(res.pac_class, Some(PacClass::Branch));
                assert_eq!(res.rewritten, expected);
                assert!(!is_pac_instruction(res.rewritten));
            }
        }
    }

    #[test]
    fn test_authenticated_indirect_branches_blr() {
        for rn in [0u32, 8, 16, 17, 30] {
            let blraaz = 0xD63F_081F | (rn << 5);
            let blrabz = 0xD63F_0C1F | (rn << 5);
            let blraa = 0xD73F_0800 | (rn << 5) | 2;
            let blrab = 0xD73F_0C00 | (rn << 5) | 31;
            let expected = INSN_BLR_BASE | (rn << 5);
            for insn in [blraaz, blrabz, blraa, blrab] {
                let res = rewrite_instruction(insn).unwrap();
                assert_eq!(res.pac_class, Some(PacClass::Branch));
                assert_eq!(res.rewritten, expected);
                assert!(!is_pac_instruction(res.rewritten));
            }
        }
    }

    #[test]
    fn test_authenticated_returns_ret_and_eret() {
        for insn in [0xD65F_0BFF, 0xD65F_0FFF] {
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, Some(PacClass::Return));
            assert_eq!(res.rewritten, INSN_RET);
            assert!(!is_pac_instruction(res.rewritten));
        }
        for insn in [0xD69F_0BFF, 0xD69F_0FFF] {
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, Some(PacClass::Return));
            assert_eq!(res.rewritten, INSN_ERET);
            assert!(!is_pac_instruction(res.rewritten));
        }
    }

    #[test]
    fn test_ldraa_ldrab_positive_offset_no_writeback() {
        for m in [0u32, 1] {
            // LDRAA/LDRAB X5, [X10, #64]  (simm10 = +8 -> 64 bytes)
            let insn = encode_ldra(m, 8, 0, 10, 5);
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, Some(PacClass::Load));
            assert_eq!(
                res.rewritten,
                INSN_LDR_UOFF_BASE | (8 << 10) | (10 << 5) | 5
            );
            assert!(!is_pac_instruction(res.rewritten));
        }
    }

    #[test]
    fn test_ldraa_ldrab_zero_and_max_positive_offset() {
        // simm10 = 0 (0 bytes) and simm10 = 511 (+4088 bytes)
        let zero = encode_ldra(0, 0, 0, 29, 0);
        assert_eq!(
            rewrite_instruction(zero).unwrap().rewritten,
            INSN_LDR_UOFF_BASE | (29 << 5)
        );

        let max_pos = encode_ldra(1, 511, 0, 16, 17);
        assert_eq!(
            rewrite_instruction(max_pos).unwrap().rewritten,
            INSN_LDR_UOFF_BASE | (511 << 10) | (16 << 5) | 17
        );
    }

    #[test]
    fn test_ldraa_ldrab_negative_offset_no_writeback() {
        // simm10 = -1 (-8 bytes) and simm10 = -32 (-256 bytes) -> LDUR Xt, [Xn, #simm9]
        for (simm10, bytes) in [(-1, -8i32), (-32, -256i32)] {
            let insn = encode_ldra(0, simm10, 0, 3, 4);
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, Some(PacClass::Load));
            let imm9 = (bytes as u32) & 0x1FF;
            assert_eq!(res.rewritten, INSN_LDUR_BASE | (imm9 << 12) | (3 << 5) | 4);
        }
    }

    #[test]
    fn test_ldraa_ldrab_preindex_writeback_positive_and_negative() {
        for (m, simm10, bytes) in [
            (0, 1, 8i32),
            (1, 31, 248),
            (0, 0, 0),
            (1, -1, -8),
            (0, -32, -256),
        ] {
            let insn = encode_ldra(m, simm10, 1, 19, 20);
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, Some(PacClass::Load));
            let imm9 = (bytes as u32) & 0x1FF;
            assert_eq!(
                res.rewritten,
                INSN_LDR_PRE_BASE | (imm9 << 12) | (19 << 5) | 20
            );
            assert!(!is_pac_instruction(res.rewritten));
        }
    }

    #[test]
    fn test_ldraa_ldrab_out_of_range_offset_returns_error() {
        // W=0, simm10 = -33 (-264 bytes) -> cannot encode in single LDUR
        let neg_oob = encode_ldra(0, -33, 0, 1, 2);
        let err1 = rewrite_instruction(neg_oob).unwrap_err();
        assert!(matches!(
            err1,
            XlateError::UnsupportedImmediate {
                offset: -264,
                writeback: false,
                ..
            }
        ));

        // W=1, simm10 = +32 (+256 bytes) -> cannot encode in single pre-index LDR
        let wb_oob = encode_ldra(1, 32, 1, 1, 2);
        let err2 = rewrite_instruction(wb_oob).unwrap_err();
        assert!(matches!(
            err2,
            XlateError::UnsupportedImmediate {
                offset: 256,
                writeback: true,
                ..
            }
        ));
    }

    #[test]
    fn test_non_pac_instructions_pass_through_unchanged() {
        let non_pac = [
            0x9100_03FD, // MOV X29, SP (ADD X29, SP, #0)
            0xA9BF_7BFD, // STP X29, X30, [SP, #-16]!
            0xA8C1_7BFD, // LDP X29, X30, [SP], #16
            0xD65F_03C0, // RET
            0xD69F_03E0, // ERET
            0xD61F_0200, // BR X16
            0xD63F_0200, // BLR X16
            0xF940_0400, // LDR X0, [X0, #8]
            0xF861_6800, // LDR X0, [X0, X1] (register offset, bits[11:10]=10)
            0xF821_0000, // LDADD X1, X0, [X0] (atomic, bits[11:10]=00)
            0x8B01_0000, // ADD X0, X0, X1
            0xD400_1001, // SVC #0x80
            0x9000_0000, // ADRP X0, #0
            0x1400_0004, // B +16
            0x9400_0004, // BL +16
            0xB400_0040, // CBZ X0, +8
        ];
        for insn in non_pac {
            assert!(!is_pac_instruction(insn), "0x{insn:08x} must NOT be PAC");
            let res = rewrite_instruction(insn).unwrap();
            assert_eq!(res.pac_class, None);
            assert_eq!(res.rewritten, insn);
        }
    }

    #[test]
    fn test_property_register_sweep_zero_pac_remaining() {
        for reg in 0u32..=30 {
            let candidates = [
                0xDAC1_0000 | (reg << 5) | reg,
                0xDAC1_1C00 | (reg << 5) | ((reg + 1) % 31),
                0xDAC1_23E0 | reg,
                0xDAC1_43E0 | reg,
                0x9AC0_3000 | (reg << 16) | (reg << 5) | reg,
                0xD61F_081F | (reg << 5),
                0xD73F_0C00 | (reg << 5) | ((reg + 3) % 31),
                encode_ldra(0, 4, 0, reg, (reg + 1) % 31),
                encode_ldra(1, -2, 1, reg, (reg + 2) % 31),
            ];
            for insn in candidates {
                let res = rewrite_instruction(insn).unwrap();
                assert!(res.is_rewritten());
                assert!(
                    !is_pac_instruction(res.rewritten),
                    "rewritten 0x{:08x} (from 0x{:08x}) still classified as PAC",
                    res.rewritten,
                    insn
                );
            }
        }
    }

    #[test]
    fn test_full_pac_opcode_matrix() {
        // Every single supported ARMv8.3-A / ARMv8.6-A FEAT_PAuth opcode (46 total)
        // plus 4 non-PAC sentinel instructions interleaved.
        let non_pac_sentinels = [
            0x9100_03FDu32, // MOV X29, SP
            0x8B01_0000,    // ADD X0, X0, X1
            0xF940_0400,    // LDR X0, [X0, #8]
            0xD65F_03C0,    // RET
        ];

        let mut stream: Vec<u32> = Vec::new();
        stream.push(non_pac_sentinels[0]);

        // 18 Data-processing 1-source opcodes
        stream.extend_from_slice(&[
            0xDAC1_0000 | (1 << 5), // PACIA X0, X1
            0xDAC1_0400 | (2 << 5), // PACIB X0, X2
            0xDAC1_0800 | (3 << 5), // PACDA X0, X3
            0xDAC1_0C00 | (4 << 5), // PACDB X0, X4
            0xDAC1_1000 | (1 << 5), // AUTIA X0, X1
            0xDAC1_1400 | (2 << 5), // AUTIB X0, X2
            0xDAC1_1800 | (3 << 5), // AUTDA X0, X3
            0xDAC1_1C00 | (4 << 5), // AUTDB X0, X4
            0xDAC1_23E0 | 5,        // PACIZA X5
            0xDAC1_27E0 | 6,        // PACIZB X6
            0xDAC1_2BE0 | 7,        // PACDZA X7
            0xDAC1_2FE0 | 8,        // PACDZB X8
            0xDAC1_33E0 | 5,        // AUTIZA X5
            0xDAC1_37E0 | 6,        // AUTIZB X6
            0xDAC1_3BE0 | 7,        // AUTDZA X7
            0xDAC1_3FE0 | 8,        // AUTDZB X8
            0xDAC1_43E0 | 9,        // XPACI X9
            0xDAC1_47E0 | 10,       // XPACD X10
        ]);

        stream.push(non_pac_sentinels[1]);

        // 13 Hint-space opcodes
        stream.extend_from_slice(&[
            0xD503_20FF, // XPACLRI
            0xD503_211F, // PACIA1716
            0xD503_215F, // PACIB1716
            0xD503_219F, // AUTIA1716
            0xD503_21DF, // AUTIB1716
            0xD503_231F, // PACIAZ
            0xD503_233F, // PACIASP
            0xD503_235F, // PACIBZ
            0xD503_237F, // PACIBSP
            0xD503_239F, // AUTIAZ
            0xD503_23BF, // AUTIASP
            0xD503_23DF, // AUTIBZ
            0xD503_23FF, // AUTIBSP
        ]);

        // 1 GenericAuth opcode
        stream.push(0x9AC0_3000 | (2 << 16) | (1 << 5)); // PACGA X0, X1, X2

        stream.push(non_pac_sentinels[2]);

        // 8 Authenticated indirect branches
        stream.extend_from_slice(&[
            0xD61F_081F | (16 << 5),      // BRAAZ X16
            0xD61F_0C1F | (16 << 5),      // BRABZ X16
            0xD71F_0800 | (16 << 5) | 17, // BRAA X16, X17
            0xD71F_0C00 | (16 << 5) | 17, // BRAB X16, X17
            0xD63F_081F | (16 << 5),      // BLRAAZ X16
            0xD63F_0C1F | (16 << 5),      // BLRABZ X16
            0xD73F_0800 | (16 << 5) | 17, // BLRAA X16, X17
            0xD73F_0C00 | (16 << 5) | 17, // BLRAB X16, X17
        ]);

        // 4 Authenticated returns
        stream.extend_from_slice(&[
            0xD65F_0BFF, // RETAA
            0xD65F_0FFF, // RETAB
            0xD69F_0BFF, // ERETAA
            0xD69F_0FFF, // ERETAB
        ]);

        // 2 Authenticated loads (plus writeback variants = 4 instructions)
        stream.extend_from_slice(&[
            encode_ldra(0, 4, 0, 10, 11),  // LDRAA X11, [X10, #32]
            encode_ldra(1, -2, 0, 10, 12), // LDRAB X12, [X10, #-16]
            encode_ldra(0, 2, 1, 10, 13),  // LDRAA X13, [X10, #16]!
            encode_ldra(1, -4, 1, 10, 14), // LDRAB X14, [X10, #-32]!
        ]);

        stream.push(non_pac_sentinels[3]);

        let raw = ThinMachOBuilder::arm64e(&stream).build();
        let (translated, stats) = translate_macho_bytes(&raw).unwrap();

        assert_eq!(stats.slices_translated, 1);
        assert_eq!(stats.sections_scanned, 1);
        assert_eq!(stats.instructions_scanned, stream.len() as u64);
        assert_eq!(stats.pac_data_1src, 18);
        assert_eq!(stats.pac_hint, 13);
        assert_eq!(stats.pac_ga, 1);
        assert_eq!(stats.pac_branch, 8);
        assert_eq!(stats.pac_return, 4);
        assert_eq!(stats.pac_load, 4);
        assert_eq!(stats.instructions_rewritten, 48);
        assert!(stats.subtype_downgraded);

        // Verify CPU_SUBTYPE_ARM64E downgraded to CPU_SUBTYPE_ARM64_ALL
        let new_subtype = u32::from_le_bytes(translated[8..12].try_into().unwrap());
        assert_eq!(new_subtype, CPU_SUBTYPE_ARM64_ALL);

        // Round-trip verification: ZERO PAC opcodes remain in __text, and sentinels are intact.
        let words = read_text_words(&translated, stream.len());
        for (idx, &w) in words.iter().enumerate() {
            assert!(
                !is_pac_instruction(w),
                "word {idx} (0x{w:08x}) is still a PAC instruction after translation"
            );
        }
        assert_eq!(words[0], non_pac_sentinels[0]);
        assert_eq!(words[19], non_pac_sentinels[1]);
        assert_eq!(words[34], non_pac_sentinels[2]);
        assert_eq!(*words.last().unwrap(), non_pac_sentinels[3]);
    }

    #[test]
    fn test_macho_arm64e_with_ptrauth_abi_mask_downgraded() {
        let mut builder = ThinMachOBuilder::arm64e(&[0xD503_237F, 0xD65F_0FFF]);
        builder.cpusubtype = CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI;
        let raw = builder.build();

        let (translated, stats) = translate_macho_bytes(&raw).unwrap();
        assert!(stats.subtype_downgraded);
        assert_eq!(stats.instructions_rewritten, 2);
        let subtype = u32::from_le_bytes(translated[8..12].try_into().unwrap());
        assert_eq!(subtype, CPU_SUBTYPE_ARM64_ALL);
    }

    #[test]
    fn test_macho_text_exec_translated_and_data_untouched() {
        let pac_word = 0xD503_237Fu32; // PACIBSP
        let mut data_bytes = Vec::new();
        data_bytes.extend_from_slice(&pac_word.to_le_bytes());
        data_bytes.extend_from_slice(&0xD65F_0FFFu32.to_le_bytes());

        let builder = ThinMachOBuilder {
            cputype: CPU_TYPE_ARM64,
            cpusubtype: CPU_SUBTYPE_ARM64E,
            sections: vec![
                SectionSpec {
                    segname: "__TEXT_EXEC",
                    sectname: "__text",
                    flags: S_ATTR_PURE_INSTRUCTIONS,
                    data: pac_word.to_le_bytes().to_vec(),
                },
                SectionSpec {
                    segname: "__DATA",
                    sectname: "__data",
                    flags: 0,
                    data: data_bytes.clone(),
                },
            ],
            chained_fixups: None,
            code_signature: None,
            extra_cmd_after_sig: false,
        };
        let raw = builder.build();
        let (translated, stats) = translate_macho_bytes(&raw).unwrap();
        assert_eq!(stats.sections_scanned, 1);
        assert_eq!(stats.instructions_rewritten, 1);
        // __DATA bytes must still appear verbatim at the end of the binary.
        assert!(translated.ends_with(&data_bytes));
    }

    #[test]
    fn test_macho_cstring_in_text_segment_untouched() {
        // Construct a __cstring whose 4-byte pattern happens to match RETAA (0xD65F_0BFF).
        let fake_cstr = 0xD65F_0BFFu32.to_le_bytes().to_vec();
        let builder = ThinMachOBuilder {
            cputype: CPU_TYPE_ARM64,
            cpusubtype: CPU_SUBTYPE_ARM64E,
            sections: vec![
                SectionSpec {
                    segname: "__TEXT",
                    sectname: "__text",
                    flags: S_ATTR_PURE_INSTRUCTIONS,
                    data: 0xD503_233Fu32.to_le_bytes().to_vec(), // PACIASP
                },
                SectionSpec {
                    segname: "__TEXT",
                    sectname: "__cstring",
                    flags: 0x2, // S_CSTRING_LITERALS, no instruction attributes
                    data: fake_cstr.clone(),
                },
            ],
            chained_fixups: None,
            code_signature: None,
            extra_cmd_after_sig: false,
        };
        let raw = builder.build();
        let (translated, stats) = translate_macho_bytes(&raw).unwrap();
        assert_eq!(stats.sections_scanned, 1);
        assert_eq!(stats.instructions_rewritten, 1);
        assert!(translated.ends_with(&fake_cstr));
    }

    #[test]
    fn test_macho_code_signature_invalidated_when_last_cmd() {
        let mut builder = ThinMachOBuilder::arm64e(&[0xD503_237F, 0xD65F_0FFF]);
        builder.code_signature = Some(vec![0xFA, 0xDE, 0x0C, 0xC0, 1, 2, 3, 4]);
        let raw = builder.build();
        let orig_ncmds = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let orig_sizeofcmds = u32::from_le_bytes(raw[20..24].try_into().unwrap());

        let (translated, stats) = translate_macho_bytes(&raw).unwrap();
        assert!(stats.signature_invalidated);
        let new_ncmds = u32::from_le_bytes(translated[16..20].try_into().unwrap());
        let new_sizeofcmds = u32::from_le_bytes(translated[20..24].try_into().unwrap());
        assert_eq!(new_ncmds, orig_ncmds - 1);
        assert_eq!(new_sizeofcmds, orig_sizeofcmds - 16);
        assert_eq!(&translated[translated.len() - 8..], &[0u8; 8]);
    }

    #[test]
    fn test_macho_code_signature_neutralized_when_not_last_cmd() {
        let mut builder = ThinMachOBuilder::arm64e(&[0xD503_237F, 0xD65F_0FFF]);
        builder.code_signature = Some(vec![0xFA, 0xDE, 0x0C, 0xC0, 9, 8, 7, 6]);
        builder.extra_cmd_after_sig = true;
        let raw = builder.build();
        let orig_ncmds = u32::from_le_bytes(raw[16..20].try_into().unwrap());

        let (translated, stats) = translate_macho_bytes(&raw).unwrap();
        assert!(stats.signature_invalidated);
        let new_ncmds = u32::from_le_bytes(translated[16..20].try_into().unwrap());
        assert_eq!(new_ncmds, orig_ncmds);
        assert_eq!(&translated[translated.len() - 8..], &[0u8; 8]);
    }

    #[test]
    fn test_macho_chained_fixups_validated() {
        let mut builder = ThinMachOBuilder::arm64e(&[0xD503_233F, 0xD65F_0BFF]);
        builder.chained_fixups = Some(vec![0u8; 32]);
        let raw = builder.build();

        let (_translated, stats) = translate_macho_bytes(&raw).unwrap();
        assert!(stats.has_chained_fixups);
        assert_eq!(stats.instructions_rewritten, 2);
    }

    #[test]
    fn test_macho_fat_universal_arm64e_and_x86_64() {
        let x86_slice = ThinMachOBuilder {
            cputype: CPU_TYPE_X86_64,
            cpusubtype: 3,
            sections: vec![SectionSpec {
                segname: "__TEXT",
                sectname: "__text",
                flags: S_ATTR_PURE_INSTRUCTIONS,
                data: vec![0x90, 0x90, 0xC3, 0x90], // x86 NOPs + RET
            }],
            chained_fixups: None,
            code_signature: None,
            extra_cmd_after_sig: false,
        }
        .build();

        let arm64e_slice = ThinMachOBuilder::arm64e(&[0xD503_237F, 0xD65F_0FFF]).build();

        let fat = build_fat_32(&[
            (CPU_TYPE_X86_64, 3, &x86_slice),
            (
                CPU_TYPE_ARM64,
                CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI,
                &arm64e_slice,
            ),
        ]);

        let (translated, stats) = translate_macho_bytes(&fat).unwrap();
        assert_eq!(stats.slices_translated, 1);
        assert_eq!(stats.slices_skipped, 1);
        assert_eq!(stats.instructions_rewritten, 2);
        assert!(stats.subtype_downgraded);

        // Fat arch entry 1 cpusubtype should now be CPU_SUBTYPE_ARM64_ALL (0)
        let fat_arm_subtype =
            u32::from_be_bytes(translated[8 + 20 + 4..8 + 20 + 8].try_into().unwrap());
        assert_eq!(fat_arm_subtype, CPU_SUBTYPE_ARM64_ALL);

        // x86_64 slice must remain bit-for-bit identical.
        let x86_off = u32::from_be_bytes(translated[8 + 8..8 + 12].try_into().unwrap()) as usize;
        assert_eq!(
            &translated[x86_off..x86_off + x86_slice.len()],
            &x86_slice[..]
        );
    }

    #[test]
    fn test_macho_fat64_universal_arm64e() {
        let arm64e_slice = ThinMachOBuilder::arm64e(&[0xDAC1_0000, 0xD65F_0BFF]).build();
        let fat64 = build_fat_64(&[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &arm64e_slice)]);

        let (translated, stats) = translate_macho_bytes(&fat64).unwrap();
        assert_eq!(stats.slices_translated, 1);
        assert_eq!(stats.instructions_rewritten, 2);
        assert!(stats.subtype_downgraded);
        let fat_subtype = u32::from_be_bytes(translated[12..16].try_into().unwrap());
        assert_eq!(fat_subtype, CPU_SUBTYPE_ARM64_ALL);
    }

    #[test]
    fn test_macho_idempotent_second_pass() {
        let mut builder = ThinMachOBuilder::arm64e(&[
            0xD503_237F,
            0xDAC1_0000,
            encode_ldra(0, 2, 0, 1, 2),
            0xD65F_0FFF,
        ]);
        builder.code_signature = Some(vec![0xAA; 16]);
        let raw = builder.build();

        let (first, stats1) = translate_macho_bytes(&raw).unwrap();
        assert_eq!(stats1.instructions_rewritten, 4);
        assert!(stats1.signature_invalidated);

        let (second, stats2) = translate_macho_bytes(&first).unwrap();
        assert_eq!(stats2.instructions_rewritten, 0);
        assert!(!stats2.subtype_downgraded);
        assert!(!stats2.signature_invalidated);
        assert_eq!(first, second);
    }

    // --- Failure / malformed / unsupported-arch tests ---

    #[test]
    fn test_malformed_empty_and_short_buffers() {
        for len in [0usize, 1, 3, 4, 16, 31] {
            let mut buf = vec![0u8; len];
            if len >= 4 {
                buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
            }
            let err = translate_macho_bytes(&buf).unwrap_err();
            assert!(
                matches!(err, XlateError::MalformedMachO(_)),
                "len={len} got unexpected error: {err}"
            );
        }
    }

    #[test]
    fn test_malformed_bad_magic_and_corrupted_cmds() {
        // Bad magic
        let err = translate_macho_bytes(&[0x7F, b'E', b'L', b'F', 0, 0, 0, 0]).unwrap_err();
        assert!(matches!(err, XlateError::MalformedMachO(_)));

        // sizeofcmds extends past EOF
        let mut bad_sizeof = ThinMachOBuilder::arm64e(&[INSN_NOP]).build();
        bad_sizeof[20..24].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
        assert!(matches!(
            translate_macho_bytes(&bad_sizeof).unwrap_err(),
            XlateError::MalformedMachO(_)
        ));

        // cmdsize == 0
        let mut zero_cmdsize = ThinMachOBuilder::arm64e(&[INSN_NOP]).build();
        zero_cmdsize[36..40].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            translate_macho_bytes(&zero_cmdsize).unwrap_err(),
            XlateError::MalformedMachO(_)
        ));
    }

    #[test]
    fn test_malformed_unsupported_arch_x86_64_thin_and_fat() {
        let x86_thin = ThinMachOBuilder {
            cputype: CPU_TYPE_X86_64,
            cpusubtype: 3,
            sections: vec![SectionSpec {
                segname: "__TEXT",
                sectname: "__text",
                flags: S_ATTR_PURE_INSTRUCTIONS,
                data: vec![0x90; 8],
            }],
            chained_fixups: None,
            code_signature: None,
            extra_cmd_after_sig: false,
        }
        .build();

        let err = translate_macho_bytes(&x86_thin).unwrap_err();
        assert!(matches!(
            err,
            XlateError::UnsupportedArch {
                cputype: CPU_TYPE_X86_64
            }
        ));

        let x86_only_fat = build_fat_32(&[(CPU_TYPE_X86_64, 3, &x86_thin)]);
        let fat_err = translate_macho_bytes(&x86_only_fat).unwrap_err();
        assert!(matches!(
            fat_err,
            XlateError::UnsupportedArch {
                cputype: CPU_TYPE_X86_64
            }
        ));
    }

    #[test]
    fn test_malformed_truncated_segment_and_code_signature() {
        // Truncate payload so section extends past EOF
        let raw = ThinMachOBuilder::arm64e(&[0xD503_237F, 0xD65F_0FFF]).build();
        let truncated_sect = &raw[..raw.len() - 4];
        assert!(matches!(
            translate_macho_bytes(truncated_sect).unwrap_err(),
            XlateError::InvalidSegment(_)
        ));

        // Truncated LC_CODE_SIGNATURE payload
        let mut with_sig = ThinMachOBuilder::arm64e(&[0xD503_237F]);
        with_sig.code_signature = Some(vec![0xBB; 32]);
        let sig_raw = with_sig.build();
        let truncated_sig = &sig_raw[..sig_raw.len() - 16];
        assert!(matches!(
            translate_macho_bytes(truncated_sig).unwrap_err(),
            XlateError::TruncatedSlice { .. }
        ));

        // Truncated Fat arch slice
        let fat = build_fat_32(&[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &raw)]);
        let truncated_fat = &fat[..fat.len() - 10];
        assert!(matches!(
            translate_macho_bytes(truncated_fat).unwrap_err(),
            XlateError::TruncatedSlice { .. }
        ));
    }
}
